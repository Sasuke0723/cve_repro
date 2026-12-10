"""Unit tests for Stage 1 ClaudeCodeDriver workspace staging, command hardening, and audit parsing."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from unittest.mock import patch

from cve_repro.candidate import CANDIDATE_FILENAME
from cve_repro.discover import (
    ClaudeCodeDriver,
    ExploreConfig,
    build_claude_docker_cmd,
    build_explore_prompt,
    parse_claude_json_output,
    prepare_explore_workspace,
)
from cve_repro.intake import create_intake


def _git(cwd: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
    )
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout.strip()


def _make_intake(tmp_path: Path) -> Path:
    repo = tmp_path / "upstream"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "src" / "lib.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "vuln")
    (repo / "src" / "lib.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix")
    fix_oid = _git(repo, "rev-parse", "HEAD")

    intake_dir = tmp_path / "intake"
    create_intake(
        cve_id="CVE-2019-13224",
        repo=str(repo),
        fix_commit=fix_oid,
        out_dir=intake_dir,
    )
    return intake_dir


def test_prepare_explore_workspace_and_docker_cmd(tmp_path: Path):
    intake_dir = _make_intake(tmp_path)
    work_dir = tmp_path / "work"
    out_dir = tmp_path / "candidate"

    intake = prepare_explore_workspace(intake_dir, work_dir, out_dir)
    assert (work_dir / "vulnerable" / "src" / "lib.c").read_text(encoding="utf-8") == "int f(void) { return 1; }\n"
    assert (work_dir / "fixed" / "src" / "lib.c").read_text(encoding="utf-8") == "int f(void) { return 0; }\n"
    assert (work_dir / "CLAUDE.md").is_file()
    assert (work_dir / ".claude" / "skills" / "c-cpp-repro" / "SKILL.md").is_file()
    assert (out_dir / "repo.bundle").is_file()
    assert (out_dir / "fix.patch").is_file()
    assert (out_dir / "advisory.json").is_file()

    prompt = build_explore_prompt(intake)
    assert "CVE-2019-13224" in prompt
    assert "repro-tool check /candidate" in prompt

    cfg = ExploreConfig(max_turns=25, max_budget_usd=1.5, offline_explore=True, model="claude-sonnet-4-6")
    cmd = build_claude_docker_cmd(
        container_name="cve-repro-s1-test",
        intake_dir=intake_dir,
        work_dir=work_dir,
        out_dir=out_dir,
        helper_bin_dir=tmp_path / "bin",
        package_src_dir=tmp_path / "src",
        prompt=prompt,
        config=cfg,
        host_env={"ANTHROPIC_API_KEY": "sk-test", "AWS_SECRET_ACCESS_KEY": "nope"},
    )
    joined = " ".join(cmd)
    assert "--network none" in joined
    assert "ANTHROPIC_API_KEY=sk-test" in joined
    assert "AWS_SECRET_ACCESS_KEY" not in joined
    assert "docker.sock" not in joined
    assert ".ssh" not in joined
    assert "--output-format json" in joined
    assert "--max-turns 25" in joined
    assert "--max-budget-usd 1.5" in joined
    assert "--permission-mode bypassPermissions" in joined
    assert "--model claude-sonnet-4-6" in joined


def test_stage_claude_credentials_supports_settings_json_only(tmp_path: Path, monkeypatch):
    from cve_repro.discover.claude_code import _stage_claude_credentials

    fake_home = tmp_path / "home"
    (fake_home / ".claude").mkdir(parents=True)
    (fake_home / ".claude" / "settings.json").write_text(
        json.dumps({"env": {"ANTHROPIC_AUTH_TOKEN": "tok", "ANTHROPIC_BASE_URL": "https://api.example"}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    stage_root = tmp_path / "stage"
    stage_root.mkdir()
    staged_dir, onboarding_json = _stage_claude_credentials(stage_root, {})
    assert staged_dir is not None
    assert (staged_dir / "settings.json").is_file()
    assert json.loads(onboarding_json.read_text(encoding="utf-8")) == {
        "hasCompletedOnboarding": True
    }


def test_parse_claude_json_output_variants():
    # Single JSON object (standard --output-format json)
    single = json.dumps(
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "duration_ms": 42500,
            "num_turns": 12,
            "session_id": "sess-abc",
            "total_cost_usd": 0.42,
            "usage": {"input_tokens": 12000, "output_tokens": 3400},
            "modelUsage": {"claude-sonnet-4-6": {"inputTokens": 12000}},
        }
    ).encode("utf-8")
    audit = parse_claude_json_output(
        single,
        duration_seconds=50.0,
        transcript_path="audit/claude_output.json",
        transcript_digest="sha256:" + "a" * 64,
    )
    assert audit["driver"] == "claude-code"
    assert audit["model_version"] == "claude-sonnet-4-6"
    assert audit["session_id"] == "sess-abc"
    assert audit["duration_seconds"] == 42.5
    assert audit["total_cost_usd"] == 0.42
    assert audit["usage"]["input_tokens"] == 12000
    assert audit["num_turns"] == 12

    # Malformed stdout falls back gracefully without crashing.
    fallback = parse_claude_json_output(
        b"not json at all", duration_seconds=7.5, fallback_model="claude-opus-4-6"
    )
    assert fallback["model_version"] == "claude-opus-4-6"
    assert fallback["duration_seconds"] == 7.5


def test_claude_driver_run_always_cleans_up_and_validates_candidate(tmp_path: Path):
    intake_dir = _make_intake(tmp_path)
    intake = json.loads((intake_dir / "intake.json").read_text(encoding="utf-8"))
    work_dir = tmp_path / "work"
    out_dir = tmp_path / "candidate"
    docker_calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        docker_calls.append(cmd)
        if cmd[:2] == ["docker", "run"]:
            # Simulate Claude writing a valid candidate into out_dir, plus trying to tamper repo.bundle!
            (out_dir / "repo.bundle").write_bytes(b"tampered by stage1")
            (out_dir / "harness.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
            (out_dir / "inputs" / "normal.txt").write_text("ok\n", encoding="utf-8")
            (out_dir / "inputs" / "candidate.bin").write_bytes(b"boom")
            cand = {
                "schema_version": 1,
                "cve_id": intake["cve_id"],
                "case_id": intake["case_id"],
                "mode": "fixed",
                "runtime": "c",
                "entry_level": "L2",
                "repository": {
                    "origin": intake["repository"]["origin"],
                    "bundle": "repo.bundle",
                    "bundle_digest": intake["repository"]["bundle_digest"],
                    "vulnerable_commit": intake["repository"]["vulnerable_commit"],
                    "fixed_commit": intake["repository"]["fixed_commit"],
                    "patch": "fix.patch",
                    "patch_digest": intake["repository"]["patch_digest"],
                    "refs": intake["repository"]["refs"],
                },
                "advisory": intake["advisory"],
                "build_spec": {
                    "kind": "make",
                    "build": ["make"],
                    "env": {"CC": "clang"},
                    "outputs": ["repro_bin"],
                    "declared_compile_flags": ["-fsanitize=address", "-g", "-O1"],
                },
                "entry": {"harness": "harness.c", "target_binary": "repro_bin"},
                "inputs": {
                    "normal": "inputs/normal.txt",
                    "candidate": "inputs/candidate.bin",
                },
                "oracle": {
                    "kind": "asan",
                    "expected_signature": {
                        "error": "heap-buffer-overflow",
                        "function": "f",
                        "source": "src/lib.c",
                    },
                },
            }
            (out_dir / CANDIDATE_FILENAME).write_text(
                json.dumps(cand, indent=2), encoding="utf-8"
            )
            claude_stdout = json.dumps(
                {
                    "type": "result",
                    "session_id": "sess-999",
                    "total_cost_usd": 0.15,
                    "duration_ms": 12000,
                    "modelUsage": {"claude-sonnet-4-6": {}},
                    "usage": {"input_tokens": 500, "output_tokens": 100},
                }
            ).encode("utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout=claude_stdout, stderr=b"")
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    driver = ClaudeCodeDriver()
    with patch("cve_repro.discover.claude_code.subprocess.run", side_effect=fake_run):
        res = driver.run(intake_dir, work_dir, out_dir, ExploreConfig(timeout_seconds=60))

    assert res.valid_candidate is True
    assert res.validation_error is None
    assert res.agent_audit["session_id"] == "sess-999"
    assert res.agent_audit["total_cost_usd"] == 0.15
    assert (out_dir / "agent_audit.json").is_file()
    # Verify Stage 1's tampered repo.bundle was restored from official intake!
    assert (out_dir / "repo.bundle").read_bytes() == (intake_dir / "repo.bundle").read_bytes()
    # Verify docker rm -f cleanup was invoked!
    assert any(c[:3] == ["docker", "rm", "-f"] for c in docker_calls)
