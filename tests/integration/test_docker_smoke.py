"""Docker-backed Stage 2 integration smoke tests (run with `pytest -m docker`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from cve_repro.candidate import CANDIDATE_FILENAME
from cve_repro.intake import create_intake
from cve_repro.verify import (
    DEFAULT_VERIFY_IMAGE,
    DockerSandbox,
    SandboxLimits,
    verify_candidate,
    verify_evidence_bundle,
)

pytestmark = pytest.mark.docker


def _docker_available() -> bool:
    proc = subprocess.run(
        ["docker", "image", "inspect", DEFAULT_VERIFY_IMAGE],
        capture_output=True,
        check=False,
        timeout=10,
    )
    return proc.returncode == 0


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


def _create_c_asan_candidate(tmp_path: Path) -> Path:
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
        "#include <stdlib.h>\n#include \"parser.h\"\n"
        "static volatile int sink;\n"
        "int parse_packet(const unsigned char *buf, size_t len) {\n"
        "    if (len < 1) return 0;\n"
        "    size_t declared = (size_t)buf[0];\n"
        "    char *dst = (char *)malloc(8);\n"
        "    if (!dst) return -1;\n"
        "    for (size_t i = 0; i < declared && i + 1 < len; ++i) dst[i] = (char)buf[i + 1];\n"
        "    sink = (int)dst[0];\n"
        "    free(dst);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Makefile").write_text(
        "CC ?= clang\n"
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

    (repo / "src" / "parser.c").write_text(
        "#include <stdlib.h>\n#include \"parser.h\"\n"
        "static volatile int sink;\n"
        "int parse_packet(const unsigned char *buf, size_t len) {\n"
        "    if (len < 1) return 0;\n"
        "    size_t declared = (size_t)buf[0];\n"
        "    if (declared > 8) return 0;\n"
        "    char *dst = (char *)malloc(8);\n"
        "    if (!dst) return -1;\n"
        "    for (size_t i = 0; i < declared && i + 1 < len; ++i) dst[i] = (char)buf[i + 1];\n"
        "    sink = (int)dst[0];\n"
        "    free(dst);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "src/parser.c")
    _git(repo, "commit", "-m", "fix")
    fix_oid = _git(repo, "rev-parse", "HEAD")

    intake_dir = tmp_path / "intake"
    create_intake(cve_id="CVE-2024-77777", repo=str(repo), fix_commit=fix_oid, out_dir=intake_dir)
    intake = json.loads((intake_dir / "intake.json").read_text(encoding="utf-8"))

    cand_dir = tmp_path / "candidate"
    (cand_dir / "inputs").mkdir(parents=True)
    for rel in ("repo.bundle", "fix.patch", "advisory.json"):
        shutil.copy2(intake_dir / rel, cand_dir / rel)
    (cand_dir / "harness.c").write_text(
        "#include <stdio.h>\n#include \"parser.h\"\n"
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
        "environment": {"apt_packages": [], "env": {"CC": "clang"}},
        "build_spec": {
            "kind": "make",
            "source_tree": True,
            "build": ["make", "CC=clang"],
            "install": [
                "clang",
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
            "env": {"CC": "clang"},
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


@pytest.mark.skipif(
    not _docker_available(),
    reason=f"requires running Docker daemon and built {DEFAULT_VERIFY_IMAGE} image",
)
def test_stage2_docker_sandbox_isolation_and_real_asan_verification(tmp_path: Path):
    sandbox = DockerSandbox()
    probe = sandbox.run(
        image=DEFAULT_VERIFY_IMAGE,
        command=["sh", "-c", "id -u; touch /cannot_write 2>&1 || echo ro_ok"],
        workdir="/tmp",
        mounts=[],
        env={},
        limits=SandboxLimits(timeout_seconds=15.0),
    )
    assert probe.exit_code == 0
    out_text = probe.stdout.decode("utf-8", "replace")
    assert "65534" in out_text
    assert "ro_ok" in out_text

    cand_dir = _create_c_asan_candidate(tmp_path)
    bundle_dir = tmp_path / "bundle"
    outcome = verify_candidate(cand_dir, bundle_dir)
    assert outcome.decision.verdict == "REPRODUCED"
    assert outcome.decision.reason_code == "ORACLE_MATCHED"
    assert verify_evidence_bundle(bundle_dir).ok is True
