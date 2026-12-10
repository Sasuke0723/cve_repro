"""Real Docker integration tests for Phase 2 capabilities (L1/L3, UBSan, timeout_diff, llvm-cov, guided libFuzzer)."""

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
    VerifyConfig,
    probe_candidate_coverage,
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


def _stage_cand_base(tmp_path: Path, intake_dir: Path, name: str) -> tuple[Path, dict]:
    intake = json.loads((intake_dir / "intake.json").read_text(encoding="utf-8"))
    cand = tmp_path / name
    (cand / "inputs").mkdir(parents=True)
    for rel in ("repo.bundle", "fix.patch", "advisory.json"):
        shutil.copy2(intake_dir / rel, cand / rel)
    return cand, intake


@pytest.mark.skipif(not _docker_available(), reason="requires Docker and verify-c image")
def test_docker_l1_ubsan_and_llvm_cov_probe(tmp_path: Path):
    """L1 native CLI + UBSan oracle + real llvm-cov branch reachability probe."""
    repo = tmp_path / "ubsan-cli"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "src" / "calc.c").write_text(
        "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
        "int add_val(int x) {\n"
        "    return x + 100;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    if (argc < 2) return 1;\n"
        "    FILE *f = fopen(argv[1], \"r\");\n"
        "    if (!f) return 1;\n"
        "    char buf[64] = {0};\n"
        "    if (!fgets(buf, sizeof(buf), f)) { fclose(f); return 0; }\n"
        "    fclose(f);\n"
        "    if (strncmp(buf, \"GO:\", 3) != 0) return 0;\n"
        "    int v = atoi(buf + 3);\n"
        "    volatile int r = add_val(v);\n"
        "    return r == 123456 ? 1 : 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Makefile").write_text(
        "CC ?= clang\n"
        "CFLAGS ?= -fsanitize=undefined -g -O1 -fno-omit-frame-pointer\n"
        "all: calc_cli\n"
        "calc_cli: src/calc.c\n"
        "\t$(CC) $(CFLAGS) src/calc.c -o calc_cli\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "vuln ubsan")

    (repo / "src" / "calc.c").write_text(
        "#include <limits.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
        "int add_val(int x) {\n"
        "    if (x > INT_MAX - 100) return INT_MAX;\n"
        "    return x + 100;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    if (argc < 2) return 1;\n"
        "    FILE *f = fopen(argv[1], \"r\");\n"
        "    if (!f) return 1;\n"
        "    char buf[64] = {0};\n"
        "    if (!fgets(buf, sizeof(buf), f)) { fclose(f); return 0; }\n"
        "    fclose(f);\n"
        "    if (strncmp(buf, \"GO:\", 3) != 0) return 0;\n"
        "    int v = atoi(buf + 3);\n"
        "    volatile int r = add_val(v);\n"
        "    return r == 123456 ? 1 : 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "src/calc.c")
    _git(repo, "commit", "-m", "fix overflow")
    fix = _git(repo, "rev-parse", "HEAD")

    intake_dir = tmp_path / "intake"
    create_intake(cve_id="CVE-2024-10001", repo=str(repo), fix_commit=fix, out_dir=intake_dir)
    cand, intake = _stage_cand_base(tmp_path, intake_dir, "cand")
    (cand / "inputs" / "normal.txt").write_text("NOPE\n", encoding="utf-8")
    (cand / "inputs" / "candidate.txt").write_text("GO:2147483640\n", encoding="utf-8")

    doc = {
        "schema_version": 1,
        "cve_id": intake["cve_id"],
        "case_id": intake["case_id"],
        "mode": "fixed",
        "runtime": "c",
        "entry_level": "L1",
        "repository": {
            "origin": intake["repository"]["origin"],
            "bundle": "repo.bundle",
            "bundle_digest": intake["repository"]["bundle_digest"],
            "vulnerable_commit": intake["repository"]["vulnerable_commit"],
            "fixed_commit": intake["repository"]["fixed_commit"],
            "patch": "fix.patch",
            "patch_digest": intake["repository"]["patch_digest"],
            "source_path": "src/calc.c",
            "refs": intake["repository"]["refs"],
        },
        "advisory": intake["advisory"],
        "build_spec": {
            "kind": "make",
            "build": ["make", "CC=clang"],
            "env": {"CC": "clang"},
            "outputs": ["calc_cli"],
            "declared_compile_flags": ["-fsanitize=undefined", "-g", "-O1", "-fno-omit-frame-pointer"],
        },
        "entry": {"command_template": ["{binary}", "{input}"], "target_binary": "calc_cli"},
        "inputs": {"normal": "inputs/normal.txt", "candidate": "inputs/candidate.txt"},
        "oracle": {
            "kind": "ubsan",
            "expected_signature": {
                "error": "signed integer overflow",
                "function": "add_val",
                "source": "src/calc.c",
            },
        },
    }
    (cand / CANDIDATE_FILENAME).write_text(json.dumps(doc, indent=2), encoding="utf-8")

    # 1. Coverage probe: benign "NOPE" misses patched function add_val; candidate hits it!
    cov_miss = probe_candidate_coverage(cand, input_path=cand / "inputs" / "normal.txt", local=False)
    assert cov_miss.ok is True, cov_miss.error
    assert cov_miss.reached_patch is False
    assert "add_val" in cov_miss.files[0].unreached_functions

    cov_hit = probe_candidate_coverage(cand, input_path=cand / "inputs" / "candidate.txt", local=False)
    assert cov_hit.ok is True, cov_hit.error
    assert cov_hit.reached_patch is True
    assert "add_val" in cov_hit.files[0].reached_functions

    # 2. Full Stage 2 L1 UBSan verification + offline bundle check.
    bundle_dir = tmp_path / "bundle_ubsan"
    outcome = verify_candidate(cand, bundle_dir)
    assert outcome.decision.verdict == "REPRODUCED", outcome.decision
    assert verify_evidence_bundle(bundle_dir).ok is True


@pytest.mark.skipif(not _docker_available(), reason="requires Docker and verify-c image")
def test_docker_l3_loopback_cs_and_timeout_diff(tmp_path: Path):
    """L3 single-container 127.0.0.1 C/S over --network none + timeout_diff DoS oracle."""
    repo = tmp_path / "loopback-srv"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "src" / "server.c").write_text(
        "#include <arpa/inet.h>\n#include <netinet/in.h>\n#include <stdio.h>\n"
        "#include <stdlib.h>\n#include <string.h>\n#include <sys/socket.h>\n#include <unistd.h>\n"
        "static volatile int sink;\n"
        "void handle_req(const unsigned char *buf, size_t n) {\n"
        "    if (n >= 4 && memcmp(buf, \"LOOP\", 4) == 0) {\n"
        "        while (1) { sink++; }\n"
        "    }\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    int port = atoi(argv[1]);\n"
        "    int s = socket(AF_INET, SOCK_STREAM, 0);\n"
        "    int opt = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));\n"
        "    struct sockaddr_in addr = {0};\n"
        "    addr.sin_family = AF_INET; addr.sin_port = htons((uint16_t)port);\n"
        "    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);\n"
        "    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 2;\n"
        "    listen(s, 1);\n"
        "    int c = accept(s, NULL, NULL);\n"
        "    unsigned char buf[64]; ssize_t n = recv(c, buf, sizeof(buf), 0);\n"
        "    if (n > 0) handle_req(buf, (size_t)n);\n"
        "    close(c); close(s); return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Makefile").write_text(
        "CC ?= clang\nCFLAGS ?= -g -O1\nall: srv\nsrv: src/server.c\n\t$(CC) $(CFLAGS) src/server.c -o srv\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "vuln dos")

    (repo / "src" / "server.c").write_text(
        (repo / "src" / "server.c")
        .read_text(encoding="utf-8")
        .replace("while (1) { sink++; }", "sink++;"),
        encoding="utf-8",
    )
    _git(repo, "add", "src/server.c")
    _git(repo, "commit", "-m", "fix dos")
    fix = _git(repo, "rev-parse", "HEAD")

    intake_dir = tmp_path / "intake"
    create_intake(cve_id="CVE-2024-10002", repo=str(repo), fix_commit=fix, out_dir=intake_dir)
    cand, intake = _stage_cand_base(tmp_path, intake_dir, "cand")
    (cand / "inputs" / "normal.bin").write_bytes(b"PING")
    (cand / "inputs" / "candidate.bin").write_bytes(b"LOOP")
    (cand / "l3_driver.py").write_text(
        "import socket, subprocess, sys, time\n"
        "srv_bin, payload_path = sys.argv[1], sys.argv[2]\n"
        "payload = open(payload_path, 'rb').read()\n"
        "port = 18089\n"
        "proc = subprocess.Popen([srv_bin, str(port)])\n"
        "for _ in range(50):\n"
        "    try:\n"
        "        s = socket.create_connection(('127.0.0.1', port), timeout=1.0)\n"
        "        s.sendall(payload)\n"
        "        s.close()\n"
        "        break\n"
        "    except OSError:\n"
        "        time.sleep(0.05)\n"
        "sys.exit(proc.wait())\n",
        encoding="utf-8",
    )
    doc = {
        "schema_version": 1,
        "cve_id": intake["cve_id"],
        "case_id": intake["case_id"],
        "mode": "fixed",
        "runtime": "c",
        "entry_level": "L3",
        "repository": {
            "origin": intake["repository"]["origin"],
            "bundle": "repo.bundle",
            "bundle_digest": intake["repository"]["bundle_digest"],
            "vulnerable_commit": intake["repository"]["vulnerable_commit"],
            "fixed_commit": intake["repository"]["fixed_commit"],
            "patch": "fix.patch",
            "patch_digest": intake["repository"]["patch_digest"],
            "source_path": "src/server.c",
            "refs": intake["repository"]["refs"],
        },
        "advisory": intake["advisory"],
        "build_spec": {
            "kind": "make",
            "build": ["make", "CC=clang"],
            "env": {"CC": "clang"},
            "outputs": ["srv"],
            "declared_compile_flags": ["-g", "-O1"],
        },
        "entry": {
            "harness": "l3_driver.py",
            "command_template": ["python3", "{harness}", "{binary}", "{input}"],
            "target_binary": "srv",
        },
        "inputs": {"normal": "inputs/normal.bin", "candidate": "inputs/candidate.bin"},
        "oracle": {"kind": "timeout_diff", "max_fixed_seconds": 2.0},
    }
    (cand / CANDIDATE_FILENAME).write_text(json.dumps(doc, indent=2), encoding="utf-8")

    bundle_dir = tmp_path / "bundle_l3"
    outcome = verify_candidate(
        cand, bundle_dir, config=VerifyConfig(replay_timeout_seconds=3.0)
    )
    assert outcome.decision.verdict == "REPRODUCED", outcome.decision
    assert verify_evidence_bundle(bundle_dir).ok is True


@pytest.mark.skipif(not _docker_available(), reason="requires Docker and verify-c image")
def test_docker_guided_offline_libfuzzer_m3_e2e(tmp_path: Path):
    """M3 proof: NO pre-built PoC — Stage 2 offline libFuzzer finds crash seed and certifies REPRODUCED."""
    repo = tmp_path / "fuzz-parser"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "src" / "parser.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "int decode_msg(const uint8_t *data, size_t size);\n",
        encoding="utf-8",
    )
    (repo / "src" / "parser.c").write_text(
        "#include <stdlib.h>\n#include \"parser.h\"\n"
        "static volatile int sink;\n"
        "int decode_msg(const uint8_t *data, size_t size) {\n"
        "    if (size < 5) return 0;\n"
        "    if (data[0] == 'F' && data[1] == 'U' && data[2] == 'Z' && data[3] == 'Z') {\n"
        "        char *buf = (char *)malloc(4);\n"
        "        if (!buf) return 0;\n"
        "        buf[12] = (char)data[4];\n"
        "        sink = buf[0];\n"
        "        free(buf);\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Makefile").write_text(
        "CC ?= clang\n"
        "CFLAGS ?= -fsanitize=fuzzer-no-link,address -g -O1 -fno-omit-frame-pointer\n"
        "all: libparser.a\n"
        "parser.o: src/parser.c src/parser.h\n"
        "\t$(CC) $(CFLAGS) -Isrc -c src/parser.c -o parser.o\n"
        "libparser.a: parser.o\n"
        "\tar rcs libparser.a parser.o\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "vuln fuzz target")

    (repo / "src" / "parser.c").write_text(
        "#include <stdlib.h>\n#include \"parser.h\"\n"
        "static volatile int sink;\n"
        "int decode_msg(const uint8_t *data, size_t size) {\n"
        "    if (size < 5) return 0;\n"
        "    if (data[0] == 'F' && data[1] == 'U' && data[2] == 'Z' && data[3] == 'Z') {\n"
        "        char *buf = (char *)malloc(16);\n"
        "        if (!buf) return 0;\n"
        "        buf[12] = (char)data[4];\n"
        "        sink = buf[0];\n"
        "        free(buf);\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "src/parser.c")
    _git(repo, "commit", "-m", "fix heap overflow")
    fix = _git(repo, "rev-parse", "HEAD")

    intake_dir = tmp_path / "intake"
    create_intake(cve_id="CVE-2024-10003", repo=str(repo), fix_commit=fix, out_dir=intake_dir)
    cand, intake = _stage_cand_base(tmp_path, intake_dir, "cand")
    (cand / "fuzz_harness.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include \"parser.h\"\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    decode_msg(data, size);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (cand / "inputs" / "normal.bin").write_bytes(b"HELLO")
    (cand / "inputs" / "seed0.bin").write_bytes(b"AAAAA")

    doc = {
        "schema_version": 1,
        "cve_id": intake["cve_id"],
        "case_id": intake["case_id"],
        "mode": "guided",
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
        "build_spec": {
            "kind": "make",
            "build": ["make", "CC=clang"],
            "install": [
                "clang",
                "-fsanitize=fuzzer,address",
                "-g",
                "-O1",
                "-fno-omit-frame-pointer",
                "-Isrc",
                "fuzz_harness.c",
                "libparser.a",
                "-o",
                "fuzz_bin",
            ],
            "env": {"CC": "clang"},
            "outputs": ["fuzz_bin"],
            "declared_compile_flags": ["-fsanitize=address", "-g", "-O1", "-fno-omit-frame-pointer"],
        },
        "entry": {"harness": "fuzz_harness.c", "target_binary": "fuzz_bin"},
        "inputs": {"normal": "inputs/normal.bin", "seed_corpus": ["inputs/seed0.bin"]},
        "oracle": {
            "kind": "asan",
            "expected_signature": {
                "error": "heap-buffer-overflow",
                "function": "decode_msg",
                "source": "src/parser.c",
                "operation": "WRITE",
                "access_size": 1,
            },
        },
        "exploration": {"max_fuzz_seconds": 30, "max_total_seconds": 60},
    }
    (cand / CANDIDATE_FILENAME).write_text(json.dumps(doc, indent=2), encoding="utf-8")

    bundle_dir = tmp_path / "bundle_guided"
    outcome = verify_candidate(cand, bundle_dir)
    assert outcome.fuzz_result is not None
    assert outcome.fuzz_result.found_crash is True, outcome.fuzz_result.log[-1000:]
    assert outcome.decision.verdict == "REPRODUCED", outcome.decision
    assert (bundle_dir / "inputs" / "candidate").read_bytes().startswith(b"FUZZ")
    assert verify_evidence_bundle(bundle_dir).ok is True


@pytest.mark.skipif(not _docker_available(), reason="requires Docker and verify-c image")
def test_docker_apt_dependency_layer_cache_and_offline_use():
    from cve_repro.verify.sandbox import (
        DockerSandbox,
        SandboxLimits,
        ensure_dependency_image,
    )

    tag1, digest1 = ensure_dependency_image(DEFAULT_VERIFY_IMAGE, ["zlib1g-dev"])
    assert tag1.startswith("cve-repro-dep:")
    # Second call with same package set hits cache with identical tag & digest.
    tag2, digest2 = ensure_dependency_image(DEFAULT_VERIFY_IMAGE, ["zlib1g-dev"])
    assert (tag1, digest1) == (tag2, digest2)

    # Cached image has zlib.h available inside a strictly offline (--network none) container.
    probe = DockerSandbox().run(
        image=tag1,
        command=["sh", "-c", "test -f /usr/include/zlib.h && echo ZLIB_OK"],
        workdir="/tmp",
        mounts=[],
        env={},
        limits=SandboxLimits(timeout_seconds=15.0),
    )
    assert probe.exit_code == 0
    assert b"ZLIB_OK" in probe.stdout
