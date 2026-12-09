"""Unit tests for CandidateBundle validation and the repro CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cve_repro import cli, jsonutil
from cve_repro.candidate import (
    CANDIDATE_FILENAME,
    CandidateBundleError,
    load_candidate_bundle,
    parse_candidate_bundle,
)


def _write_bundle_files(root: Path) -> dict[str, str]:
    files = {
        "repo.bundle": b"fake-git-bundle-bytes\n",
        "fix.patch": b"--- a/src/regparse.c\n+++ b/src/regparse.c\n",
        "advisory.json": b'{"cve_id":"CVE-2019-13224"}\n',
        "harness.c": b"int main(void) { return 0; }\n",
        "inputs/normal.txt": b"hello\n",
        "inputs/candidate.txt": b"(?~\\x00)\n",
        "audit/transcript.jsonl": b'{"type":"result","total_cost_usd":0.12}\n',
    }
    digests: dict[str, str] = {}
    for rel, data in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        digests[rel] = jsonutil.digest_bytes(data)
    return digests


def _fixed_payload(digests: dict[str, str]) -> dict[str, object]:
    return {
        "schema_version": 1,
        "cve_id": "CVE-2019-13224",
        "case_id": "oniguruma-cve-2019-13224",
        "mode": "fixed",
        "runtime": "c",
        "entry_level": "L2",
        "repository": {
            "origin": "https://github.com/kkos/oniguruma",
            "bundle": "repo.bundle",
            "bundle_digest": digests["repo.bundle"],
            "vulnerable_commit": "a" * 40,
            "fixed_commit": "b" * 40,
            "patch": "fix.patch",
            "patch_digest": digests["fix.patch"],
            "source_path": "src/regparse.c",
        },
        "advisory": {
            "path": "advisory.json",
            "digest": digests["advisory.json"],
            "source_url": "https://osv.dev/vulnerability/CVE-2019-13224",
            "license": "CC-BY-4.0",
            "permitted_uses": ["reproduction"],
        },
        "environment": {
            "apt_packages": ["cmake", "ninja-build", "autoconf=2.71-3"],
            "env": {"CC": "clang"},
        },
        "build_spec": {
            "kind": "cmake",
            "source_tree": True,
            "configure": ["cmake", "-S", ".", "-B", "build"],
            "build": ["cmake", "--build", "build"],
            "env": {"CC": "clang"},
            "outputs": ["parser"],
            "declared_compile_flags": ["-fsanitize=address", "-g", "-O1"],
        },
        "entry": {"harness": "harness.c", "target_binary": "parser"},
        "inputs": {
            "normal": "inputs/normal.txt",
            "candidate": "inputs/candidate.txt",
        },
        "oracle": {
            "kind": "asan",
            "expected_signature": {
                "error": "heap-use-after-free",
                "function": "onig_new_deluxe",
                "source": "src/regparse.c",
                "operation": "READ",
                "access_size": 4,
            },
        },
        "agent_audit": {
            "driver": "claude-code",
            "model_version": "claude-sonnet-4-6",
            "skill_version": "c-cpp-repro-v1",
            "session_id": "sess-001",
            "duration_seconds": 38.2,
            "total_cost_usd": 0.12,
            "transcript_path": "audit/transcript.jsonl",
            "transcript_digest": digests["audit/transcript.jsonl"],
        },
    }


def test_load_fixed_and_guided_candidate_bundles(tmp_path):
    digests = _write_bundle_files(tmp_path)
    payload = _fixed_payload(digests)
    (tmp_path / CANDIDATE_FILENAME).write_text(json.dumps(payload), encoding="utf-8")

    bundle = load_candidate_bundle(tmp_path)
    assert bundle.cve_id == "CVE-2019-13224"
    assert bundle.mode == "fixed"
    assert bundle.digest.startswith("sha256:")

    guided = _fixed_payload(digests)
    guided["mode"] = "guided"
    guided["inputs"] = {
        "normal": "inputs/normal.txt",
        "seed_corpus": ["inputs/normal.txt", "inputs/candidate.txt"],
    }
    guided["exploration"] = {"max_fuzz_seconds": 120, "max_total_seconds": 600}
    (tmp_path / CANDIDATE_FILENAME).write_text(json.dumps(guided), encoding="utf-8")

    guided_bundle = load_candidate_bundle(tmp_path)
    assert guided_bundle.mode == "guided"
    assert guided_bundle.inputs["candidate"] is None
    assert guided_bundle.exploration["max_fuzz_seconds"] == 120


def test_candidate_validation_rejects_bad_apt_env_and_tampering(tmp_path):
    digests = _write_bundle_files(tmp_path)

    bad_apt = _fixed_payload(digests)
    bad_apt["environment"] = {"apt_packages": ["--force-yes"]}
    with pytest.raises(CandidateBundleError, match="Debian package name"):
        parse_candidate_bundle(bad_apt)

    bad_env = _fixed_payload(digests)
    bad_env["environment"] = {"env": {"ANTHROPIC_API_KEY": "sk-ant-leak"}}
    with pytest.raises(CandidateBundleError, match="forbidden"):
        parse_candidate_bundle(bad_env)

    payload = _fixed_payload(digests)
    (tmp_path / CANDIDATE_FILENAME).write_text(json.dumps(payload), encoding="utf-8")
    (tmp_path / "repo.bundle").write_bytes(b"tampered\n")
    with pytest.raises(CandidateBundleError, match="digest mismatch"):
        load_candidate_bundle(tmp_path)


def test_cli_validate_candidate(tmp_path, capsys):
    digests = _write_bundle_files(tmp_path)
    (tmp_path / CANDIDATE_FILENAME).write_text(
        json.dumps(_fixed_payload(digests)), encoding="utf-8"
    )
    assert cli.main(["validate-candidate", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["cve_id"] == "CVE-2019-13224"

    (tmp_path / "inputs" / "normal.txt").unlink()
    assert cli.main(["validate-candidate", str(tmp_path)]) == 2
    err = json.loads(capsys.readouterr().out)
    assert err["ok"] is False
