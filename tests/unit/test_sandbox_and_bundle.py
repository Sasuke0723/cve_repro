"""Unit tests for Stage 2 sandbox flags, log-cap draining, verifier, bundle tamper checks, and real gcc ASan local check."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from cve_repro import cli, jsonutil, tool_cli
from cve_repro.candidate import CANDIDATE_FILENAME
from cve_repro.intake import create_intake
from cve_repro.verify.bundle import verify_evidence_bundle
from cve_repro.verify.sandbox import (
    ExecutionResult,
    MountSpec,
    SandboxLimits,
    _stream_process,
    build_docker_create_cmd,
    compute_dep_cache_tag,
    default_seccomp_path,
)
from cve_repro.verify.verifier import verify_candidate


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


def _create_c_asan_repo(tmp_path: Path) -> tuple[Path, str, str]:
    """Create a tiny real C repo with a heap-buffer-overflow fixed in commit 2."""
    repo = tmp_path / "mini-c-lib"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "src" / "parser.h").write_text(
        "#ifndef PARSER_H\n#define PARSER_H\n#include <stddef.h>\n"
        "int parse_packet(const unsigned char *buf, size_t len);\n#endif\n",
        encoding="utf-8",
    )
    (repo / "src" / "parser.c").write_text(
        "#include <stdlib.h>\n#include <string.h>\n#include \"parser.h\"\n"
        "static volatile int sink;\n"
        "int parse_packet(const unsigned char *buf, size_t len) {\n"
        "    if (len < 1) return 0;\n"
        "    size_t declared = (size_t)buf[0];\n"
        "    char *dst = (char *)malloc(8);\n"
        "    if (!dst) return -1;\n"
        "    /* Vulnerable: trusts declared length without bounds check. */\n"
        "    for (size_t i = 0; i < declared && i + 1 < len; ++i) {\n"
        "        dst[i] = (char)buf[i + 1];\n"
        "    }\n"
        "    sink = (int)dst[0];\n"
        "    free(dst);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Makefile").write_text(
        "CC ?= gcc\n"
        "CFLAGS ?= -fsanitize=address -g -O1 -fno-omit-frame-pointer\n"
        "all: libparser.a\n"
        "parser.o: src/parser.c src/parser.h\n"
        "\t$(CC) $(CFLAGS) -Isrc -c src/parser.c -o parser.o\n"
        "libparser.a: parser.o\n"
        "\tar rcs libparser.a parser.o\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "vulnerable")
    vuln_oid = _git(repo, "rev-parse", "HEAD")

    (repo / "src" / "parser.c").write_text(
        "#include <stdlib.h>\n#include <string.h>\n#include \"parser.h\"\n"
        "static volatile int sink;\n"
        "int parse_packet(const unsigned char *buf, size_t len) {\n"
        "    if (len < 1) return 0;\n"
        "    size_t declared = (size_t)buf[0];\n"
        "    if (declared > 8) return 0;\n"
        "    char *dst = (char *)malloc(8);\n"
        "    if (!dst) return -1;\n"
        "    for (size_t i = 0; i < declared && i + 1 < len; ++i) {\n"
        "        dst[i] = (char)buf[i + 1];\n"
        "    }\n"
        "    sink = (int)dst[0];\n"
        "    free(dst);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "src/parser.c")
    _git(repo, "commit", "-m", "fix bounds check")
    fix_oid = _git(repo, "rev-parse", "HEAD")
    return repo, vuln_oid, fix_oid


def _build_candidate_from_intake(tmp_path: Path, intake_dir: Path, cc: str = "gcc") -> Path:
    intake = json.loads((intake_dir / "intake.json").read_text(encoding="utf-8"))
    cand_dir = tmp_path / "candidate"
    (cand_dir / "inputs").mkdir(parents=True)
    for rel in ("repo.bundle", "fix.patch", "advisory.json"):
        shutil.copy2(intake_dir / rel, cand_dir / rel)

    (cand_dir / "harness.c").write_text(
        "#include <stdio.h>\n#include <stdlib.h>\n#include \"parser.h\"\n"
        "int main(int argc, char **argv) {\n"
        "    if (argc < 2) return 1;\n"
        "    FILE *f = fopen(argv[1], \"rb\");\n"
        "    if (!f) return 1;\n"
        "    unsigned char buf[128];\n"
        "    size_t n = fread(buf, 1, sizeof(buf), f);\n"
        "    fclose(f);\n"
        "    return parse_packet(buf, n);\n"
        "}\n",
        encoding="utf-8",
    )
    (cand_dir / "inputs" / "normal.bin").write_bytes(b"\x04abcd")
    (cand_dir / "inputs" / "candidate.bin").write_bytes(b"\x20" + b"A" * 40)

    cand_doc = {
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
            "source_path": "src/parser.c",
            "refs": intake["repository"]["refs"],
        },
        "advisory": intake["advisory"],
        "environment": {"apt_packages": [], "env": {"CC": cc}},
        "build_spec": {
            "kind": "make",
            "source_tree": True,
            "build": ["make", f"CC={cc}"],
            "install": [
                cc,
                "-fsanitize=address",
                "-g",
                "-O1",
                "-fno-omit-frame-pointer",
                "-Isrc",
                "harness.c",
                "libparser.a",
                "-o",
                "repro_bin",
            ],
            "env": {"CC": cc},
            "outputs": ["repro_bin"],
            "declared_compile_flags": [
                "-fsanitize=address",
                "-g",
                "-O1",
                "-fno-omit-frame-pointer",
            ],
        },
        "entry": {"harness": "harness.c", "target_binary": "repro_bin"},
        "inputs": {"normal": "inputs/normal.bin", "candidate": "inputs/candidate.bin"},
        "oracle": {
            "kind": "asan",
            "expected_signature": {
                "error": "heap-buffer-overflow",
                "function": "parse_packet",
                "source": "src/parser.c",
                "operation": "WRITE",
                "access_size": 1,
            },
        },
    }
    (cand_dir / CANDIDATE_FILENAME).write_text(
        json.dumps(cand_doc, indent=2) + "\n", encoding="utf-8"
    )
    return cand_dir


def test_build_docker_create_cmd_enforces_all_stage2_hardening_flags(tmp_path: Path):
    seccomp = default_seccomp_path()
    cmd = build_docker_create_cmd(
        container_name="cve-repro-s2-test",
        image="cve-repro-verify-c:latest",
        command=["/work/src/repro_bin", "/work/input"],
        workdir="/work/src",
        mounts=[MountSpec(tmp_path, "/work/src", read_only=True)],
        env={"ASAN_OPTIONS": "exitcode=86"},
        limits=SandboxLimits(
            timeout_seconds=30.0,
            memory="1g",
            cpus="1",
            pids_limit=64,
            tmpfs_size="256m",
        ),
        seccomp_path=seccomp,
        with_stdin=True,
    )
    joined = " ".join(cmd)
    assert "--network none" in joined
    assert "--user 65534:65534" in joined
    assert "--read-only" in joined
    assert "--tmpfs /tmp:rw,noexec,nosuid,size=256m" in joined
    assert "--cap-drop ALL" in joined
    assert "--security-opt no-new-privileges" in joined
    assert f"--security-opt seccomp={seccomp}" in joined
    assert "--pids-limit 64" in joined
    assert "--memory 1g --memory-swap 1g" in joined
    assert "--cpus 1" in joined
    assert "--log-driver none" in joined
    assert "-i" in cmd


def test_stream_process_drains_without_deadlock_on_log_truncation():
    # Child emits 512 KiB to stdout and 512 KiB to stderr; cap is 256 bytes.
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'A'*524288); sys.stderr.buffer.write(b'B'*524288)",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    out, err, timed_out, truncated = _stream_process(
        proc, timeout_seconds=10.0, max_log_bytes=256
    )
    assert timed_out is False
    assert truncated is True
    assert len(out) + len(err) == 256
    assert proc.returncode == 0


def test_dep_cache_tag_is_deterministic():
    t1 = compute_dep_cache_tag("sha256:" + "a" * 64, ["zlib1g-dev", "autoconf"])
    t2 = compute_dep_cache_tag("sha256:" + "a" * 64, ["autoconf", "zlib1g-dev", "autoconf"])
    t3 = compute_dep_cache_tag("sha256:" + "b" * 64, ["autoconf", "zlib1g-dev"])
    assert t1 == t2
    assert t1.startswith("cve-repro-dep:")
    assert t1 != t3


class _FakeDockerBackend:
    """Simulates Stage 2 build + 6 replays without needing a running Docker daemon."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def run(
        self,
        *,
        image: str,  # noqa: ARG002
        command: Sequence[str],
        workdir: str,  # noqa: ARG002
        mounts: Sequence[MountSpec],
        env: Mapping[str, str],  # noqa: ARG002
        limits: SandboxLimits,  # noqa: ARG002
        stdin_bytes: bytes | None = None,
    ) -> ExecutionResult:
        self.calls.append(list(command))
        if command == ["python3", "/work/_run_build.py"]:
            work_host = mounts[0].host_path
            src_host = work_host / "src"
            (src_host / "repro_bin").write_bytes(b"fake-bin")
            shim_log = work_host / "_logs" / "cc-shim.log"
            shim_log.write_text(
                json.dumps(
                    {
                        "compiler": "gcc",
                        "cwd": "/work/src",
                        "argv": [
                            "gcc",
                            "-fsanitize=address",
                            "-g",
                            "-O1",
                            "-fno-omit-frame-pointer",
                            "-Isrc",
                            "-c",
                            "src/parser.c",
                            "-o",
                            "parser.o",
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            return ExecutionResult(0, b"built ok\n", b"", 0.05)

        src_host = mounts[0].host_path
        is_vuln = "work-vulnerable" in str(src_host)
        is_candidate = stdin_bytes is not None and len(stdin_bytes) > 10
        if is_vuln and is_candidate:
            err = (
                b"==99==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
                b"WRITE of size 1 at 0x1 thread T0\n"
                b"    #0 0x401000 in parse_packet /work/src/src/parser.c:11\n"
                b"    #1 0x401200 in main /work/src/harness.c:10\n"
            )
            return ExecutionResult(86, b"", err, 0.02)
        return ExecutionResult(0, b"", b"", 0.01)


def test_verify_candidate_and_offline_bundle_tamper_detection(tmp_path: Path, capsys):
    repo, _v, fix = _create_c_asan_repo(tmp_path)
    intake_dir = tmp_path / "intake"
    create_intake(cve_id="CVE-2024-12345", repo=str(repo), fix_commit=fix, out_dir=intake_dir)
    cand_dir = _build_candidate_from_intake(tmp_path, intake_dir)
    bundle_dir = tmp_path / "bundle"

    backend = _FakeDockerBackend()
    outcome = verify_candidate(cand_dir, bundle_dir, backend=backend)
    assert outcome.decision.verdict == "REPRODUCED"
    assert outcome.decision.reason_code == "ORACLE_MATCHED"
    assert len(backend.calls) == 8  # 2 builds + 6 isolated replays

    # Offline verification passes cleanly via CLI and API.
    res = verify_evidence_bundle(bundle_dir)
    assert res.ok is True
    assert res.verdict == "REPRODUCED"
    assert cli.main(["verify-bundle", str(bundle_dir)]) == 0
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["ok"] is True

    # 1. Tampering 1 byte of replay stderr must fail digest check.
    err_log = bundle_dir / "replay" / "vulnerable" / "candidate_1" / "stderr.log"
    orig_err = err_log.read_bytes()
    err_log.write_bytes(orig_err + b" ")
    res_tamper = verify_evidence_bundle(bundle_dir)
    assert res_tamper.ok is False
    assert any("mismatch" in e for e in res_tamper.errors)
    assert cli.main(["verify-bundle", str(bundle_dir)]) == 2
    capsys.readouterr()

    # 2. Even if an attacker clears stderr AND rewrites manifest.json, semantic verdict
    # recomputation catches the forged REPRODUCED verdict!
    err_log.write_bytes(b"")
    manifest_path = bundle_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"]["replay/vulnerable/candidate_1/stderr.log"] = {
        "sha256": jsonutil.sha256_file(err_log),
        "size": 0,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    res_forged = verify_evidence_bundle(bundle_dir)
    assert res_forged.ok is False
    assert any("recomputed verdict" in e for e in res_forged.errors)

    # 3. Restore and verify extra unmanifested file fails.
    err_log.write_bytes(orig_err)
    manifest["files"]["replay/vulnerable/candidate_1/stderr.log"] = {
        "sha256": jsonutil.sha256_file(err_log),
        "size": len(orig_err),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    assert verify_evidence_bundle(bundle_dir).ok is True
    (bundle_dir / "sneaky.txt").write_text("hi", encoding="utf-8")
    res_extra = verify_evidence_bundle(bundle_dir)
    assert res_extra.ok is False
    assert any("unmanifested" in e for e in res_extra.errors)


@pytest.mark.skipif(
    shutil.which("gcc") is None or shutil.which("make") is None,
    reason="requires local gcc and make",
)
def test_repro_tool_check_local_real_gcc_asan_e2e(tmp_path: Path, capsys):
    """End-to-end real C compilation + ASan heap-buffer-overflow differential check."""
    repo, _v, fix = _create_c_asan_repo(tmp_path)
    intake_dir = tmp_path / "intake"
    create_intake(cve_id="CVE-2024-54321", repo=str(repo), fix_commit=fix, out_dir=intake_dir)
    cand_dir = _build_candidate_from_intake(tmp_path, intake_dir, cc="gcc")

    rc = tool_cli.main(["check", "--local", str(cand_dir)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0, f"repro-tool check failed: {out}"
    assert out["ok"] is True
    assert out["verdict"] == "REPRODUCED"
    assert out["comparable"] is True
    assert out["anti_cheat"]["ok"] is True
    assert out["attribution"]["vulnerable/candidate_1"]["matched_repo_path"] == "src/parser.c"


def test_verify_candidate_anti_cheat_failure_produces_verifiable_inconclusive_bundle(
    tmp_path: Path,
):
    repo, _v, fix = _create_c_asan_repo(tmp_path)
    intake_dir = tmp_path / "intake"
    create_intake(cve_id="CVE-2024-88888", repo=str(repo), fix_commit=fix, out_dir=intake_dir)
    cand_dir = _build_candidate_from_intake(tmp_path, intake_dir)
    # Inject a forbidden self-crash primitive into harness.c.
    (cand_dir / "harness.c").write_text(
        "#include <stdlib.h>\nint main(void) { abort(); return 0; }\n", encoding="utf-8"
    )
    bundle_dir = tmp_path / "bundle_cheat"
    backend = _FakeDockerBackend()
    outcome = verify_candidate(cand_dir, bundle_dir, backend=backend)

    assert outcome.decision.verdict == "INCONCLUSIVE"
    assert outcome.decision.reason_code == "ANTI_CHEAT_FAILED"
    assert backend.calls == []  # No build or replay containers should even be spawned!
    checked = verify_evidence_bundle(bundle_dir)
    assert checked.ok is True
    assert checked.verdict == "INCONCLUSIVE"
    assert checked.reason_code == "ANTI_CHEAT_FAILED"


def test_cli_run_end_to_end_orchestration(tmp_path: Path, capsys, monkeypatch):
    repo, _v, fix = _create_c_asan_repo(tmp_path)
    run_dir = tmp_path / "run_out"

    from cve_repro.discover.driver import ExploreResult

    def fake_driver_run(self, intake_dir: Path, work_dir: Path, out_dir: Path, config):  # noqa: ARG001
        staged = _build_candidate_from_intake(tmp_path / "staged_cand", intake_dir)
        shutil.copytree(staged, out_dir, dirs_exist_ok=True)
        audit = {
            "driver": "claude-code",
            "model_version": "claude-sonnet-4-6",
            "session_id": "sess-run-1",
            "duration_seconds": 5.0,
            "total_cost_usd": 0.05,
        }
        (out_dir / "agent_audit.json").write_text(json.dumps(audit), encoding="utf-8")
        return ExploreResult(
            candidate_dir=out_dir,
            agent_audit=audit,
            exit_code=0,
            timed_out=False,
            duration_seconds=5.0,
            transcript_path=None,
            valid_candidate=True,
            validation_error=None,
        )

    fake_backend = _FakeDockerBackend()
    orig_verify = verify_candidate

    def fake_verify(cand_dir: Path, out_dir: Path, *, config=None):
        return orig_verify(cand_dir, out_dir, config=config, backend=fake_backend)

    monkeypatch.setattr("cve_repro.discover.claude_code.ClaudeCodeDriver.run", fake_driver_run)
    monkeypatch.setattr("cve_repro.cli.verify_candidate", fake_verify)

    rc = cli.main(
        [
            "run",
            "--cve",
            "CVE-2024-90001",
            "--repo",
            str(repo),
            "--fix-commit",
            fix,
            "--out",
            str(run_dir),
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0, out
    assert out["ok"] is True
    assert out["verdict"] == "REPRODUCED"
    assert out["bundle_verified"] is True
    assert (run_dir / "intake" / "intake.json").is_file()
    assert (run_dir / "candidate" / "candidate.json").is_file()
    assert (run_dir / "bundle" / "manifest.json").is_file()
    assert (run_dir / "bundle" / "report.md").is_file()
