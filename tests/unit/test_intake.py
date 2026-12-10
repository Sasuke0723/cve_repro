"""Unit tests for Step 0 Intake (repo.bundle, fix.patch, advisory.json, intake.json)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

from cve_repro import cli
from cve_repro.intake import IntakeError, create_intake, load_intake_bundle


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
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return proc.stdout.strip()


def _make_sample_repo(tmp_path: Path) -> tuple[Path, str, str, str]:
    repo = tmp_path / "sample-proj"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.16)\n", encoding="utf-8")
    (repo / "src" / "parser.c").write_text("int parse(int n) { return n; }\n", encoding="utf-8")
    (repo / "tests" / "basic.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    c0 = _git(repo, "rev-parse", "HEAD")

    (repo / "src" / "parser.c").write_text("int parse(int n) { return n + 1; }\n", encoding="utf-8")
    _git(repo, "add", "src/parser.c")
    _git(repo, "commit", "-m", "vulnerable version")
    vuln = _git(repo, "rev-parse", "HEAD")

    (repo / "src" / "parser.c").write_text(
        "int parse(int n) { return n > 0 ? n : 0; }\n", encoding="utf-8"
    )
    _git(repo, "add", "src/parser.c")
    _git(repo, "commit", "-m", "fix bug")
    fix = _git(repo, "rev-parse", "HEAD")
    return repo, c0, vuln, fix


def test_create_intake_defaults_vuln_to_fix_parent_and_detects_hints(tmp_path):
    repo, _c0, vuln, fix = _make_sample_repo(tmp_path)
    out = tmp_path / "intake"

    bundle = create_intake(
        cve_id="CVE-2019-13224",
        repo=str(repo),
        fix_commit=fix,
        out_dir=out,
    )
    assert bundle.cve_id == "CVE-2019-13224"
    assert bundle.case_id == "sample-proj-cve-2019-13224"
    assert bundle.repository["vulnerable_commit"] == vuln
    assert bundle.repository["fixed_commit"] == fix
    assert bundle.repository["changed_paths"] == ["src/parser.c"]
    assert "cmake" in bundle.build_hints
    assert "has-tests" in bundle.build_hints
    assert (out / "repo.bundle").is_file()
    assert (out / "fix.patch").is_file()
    assert (out / "advisory.json").is_file()
    assert (out / "intake.json").is_file()

    reloaded = load_intake_bundle(out)
    assert reloaded.digest == bundle.digest


def test_create_intake_explicit_vuln_and_custom_advisory_and_tamper_detection(tmp_path):
    repo, c0, _vuln, fix = _make_sample_repo(tmp_path)
    adv_file = tmp_path / "adv.json"
    adv_file.write_text(
        json.dumps({"id": "CVE-2024-99999", "summary": "Sample OOB"}), encoding="utf-8"
    )
    out = tmp_path / "intake_custom"
    bundle = create_intake(
        cve_id="CVE-2024-99999",
        repo=str(repo),
        fix_commit=fix,
        vuln_commit=c0,
        out_dir=out,
        advisory_file=adv_file,
        advisory_url="https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
    )
    assert bundle.repository["vulnerable_commit"] == c0
    assert bundle.advisory["source_url"] == "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz"

    # Tampering with fix.patch must fail closed on reload.
    (out / "fix.patch").write_bytes(b"tampered patch\n")
    with pytest.raises(IntakeError, match="digest mismatch"):
        load_intake_bundle(out)


def test_cli_intake_subcommand(tmp_path, capsys):
    repo, _c0, vuln, fix = _make_sample_repo(tmp_path)
    out = tmp_path / "cli_intake"
    rc = cli.main(
        [
            "intake",
            "--cve",
            "CVE-2019-13224",
            "--repo",
            str(repo),
            "--fix-commit",
            fix,
            "--out",
            str(out),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["vulnerable_commit"] == vuln
    assert payload["fixed_commit"] == fix

    # Invalid CVE format fails with exit code 2.
    rc_bad = cli.main(
        [
            "intake",
            "--cve",
            "NOT-A-CVE",
            "--repo",
            str(repo),
            "--fix-commit",
            fix,
            "--out",
            str(tmp_path / "bad"),
        ]
    )
    assert rc_bad == 2
    err = json.loads(capsys.readouterr().out)
    assert err["ok"] is False
