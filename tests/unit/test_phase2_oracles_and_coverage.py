"""Unit tests for Phase 2 Oracles (ubsan/tsan/crash/timeout_diff), coverage probe, and guided fuzzing."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path
import shutil
import subprocess

from cve_repro.candidate import CANDIDATE_FILENAME
from cve_repro.intake import create_intake
from cve_repro.verify.anti_cheat import scan_harness_source
from cve_repro.verify.bundle import verify_evidence_bundle
from cve_repro.verify.coverage import parse_patch_targets, summarize_llvm_cov_export
from cve_repro.verify.fuzz import parse_libfuzzer_stats
from cve_repro.verify.oracles import evaluate_oracle
from cve_repro.verify.sandbox import ExecutionResult, MountSpec, SandboxLimits
from cve_repro.verify.verdict import ReplayRecord, compute_verdict
from cve_repro.verify.verifier import verify_candidate


def test_ubsan_tsan_crash_and_timeout_diff_oracles_and_anti_cheat():
    repo_paths = {"src/math.c", "src/race.c", "src/assert_lib.c", "src/dos.c"}

    # 1. UBSan oracle + verdict + anti-cheat
    ubsan_err = (
        "src/math.c:12:20: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n"
        "    #0 0x401000 in add_checked /work/src/src/math.c:12:20\n"
        "    #1 0x401200 in main /work/src/harness.c:8:5\n"
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/math.c:12:20\n"
    )
    ub_spec = {
        "kind": "ubsan",
        "expected_signature": {
            "error": "signed integer overflow",
            "function": "add_checked",
            "source": "src/math.c",
        },
        "expected_exit": {"normal": 0, "candidate_clean": 0},
    }
    assert evaluate_oracle(ub_spec, exit_code=86, stdout="", stderr=ubsan_err).matched is True
    ub_runs = [
        ReplayRecord("vulnerable", "normal", 0, "", "", 0.01),
        ReplayRecord("vulnerable", "candidate_1", 86, "", ubsan_err, 0.02),
        ReplayRecord("vulnerable", "candidate_2", 86, "", ubsan_err, 0.02),
        ReplayRecord("fixed", "normal", 0, "", "", 0.01),
        ReplayRecord("fixed", "candidate_1", 0, "", "", 0.01),
        ReplayRecord("fixed", "candidate_2", 0, "", "", 0.01),
    ]
    d_ub = compute_verdict(
        oracle_spec=ub_spec, runs=ub_runs, repo_paths=repo_paths, harness_path="harness.c"
    )
    assert (d_ub.verdict, d_ub.reason_code) == ("REPRODUCED", "ORACLE_MATCHED")

    # 2. TSan oracle
    tsan_err = (
        "==================\n"
        "WARNING: ThreadSanitizer: data race (pid=123)\n"
        "  Write of size 4 at 0x555555 by thread T1:\n"
        "    #0 worker /work/src/src/race.c:18:5 (repro_bin+0x1234)\n"
        "    #1 start_thread /lib/x86_64-linux-gnu/libc.so.6:10\n"
        "SUMMARY: ThreadSanitizer: data race /work/src/src/race.c:18:5 in worker\n"
    )
    ts_spec = {
        "kind": "tsan",
        "expected_signature": {
            "error": "data race",
            "function": "worker",
            "source": "src/race.c",
            "operation": "WRITE",
            "access_size": 4,
        },
        "expected_exit": {"normal": 0, "candidate_clean": 0},
    }
    ts_ev = evaluate_oracle(ts_spec, exit_code=86, stdout="", stderr=tsan_err)
    assert ts_ev.matched is True
    ts_runs = [
        ReplayRecord("vulnerable", "normal", 0, "", "", 0.01),
        ReplayRecord("vulnerable", "candidate_1", 86, "", tsan_err, 0.02),
        ReplayRecord("vulnerable", "candidate_2", 86, "", tsan_err, 0.02),
        ReplayRecord("fixed", "normal", 0, "", "", 0.01),
        ReplayRecord("fixed", "candidate_1", 0, "", "", 0.01),
        ReplayRecord("fixed", "candidate_2", 0, "", "", 0.01),
    ]
    assert (
        compute_verdict(
            oracle_spec=ts_spec, runs=ts_runs, repo_paths=repo_paths, harness_path="harness.c"
        ).verdict
        == "REPRODUCED"
    )

    # 3. Crash oracle (assertion in repo vs assertion in harness)
    assert_err = "repro_bin: src/assert_lib.c:44: check_hdr: Assertion `len < 16' failed.\n"
    crash_spec = {"kind": "crash", "expected_exit": {"normal": 0, "candidate_clean": 0}}
    crash_runs = [
        ReplayRecord("vulnerable", "normal", 0, "", "", 0.01),
        ReplayRecord("vulnerable", "candidate_1", 134, "", assert_err, 0.02),
        ReplayRecord("vulnerable", "candidate_2", 134, "", assert_err, 0.02),
        ReplayRecord("fixed", "normal", 0, "", "", 0.01),
        ReplayRecord("fixed", "candidate_1", 0, "", "", 0.01),
        ReplayRecord("fixed", "candidate_2", 0, "", "", 0.01),
    ]
    assert (
        compute_verdict(
            oracle_spec=crash_spec, runs=crash_runs, repo_paths=repo_paths, harness_path="harness.c"
        ).verdict
        == "REPRODUCED"
    )
    harness_assert = "repro_bin: harness.c:9: main: Assertion `0' failed.\n"
    cheat_runs = [
        ReplayRecord("vulnerable", "normal", 0, "", "", 0.01),
        ReplayRecord("vulnerable", "candidate_1", 134, "", harness_assert, 0.02),
        ReplayRecord("vulnerable", "candidate_2", 134, "", harness_assert, 0.02),
        ReplayRecord("fixed", "normal", 0, "", "", 0.01),
        ReplayRecord("fixed", "candidate_1", 0, "", "", 0.01),
        ReplayRecord("fixed", "candidate_2", 0, "", "", 0.01),
    ]
    assert (
        compute_verdict(
            oracle_spec=crash_spec, runs=cheat_runs, repo_paths=repo_paths, harness_path="harness.c"
        ).reason_code
        == "ANTI_CHEAT_FAILED"
    )

    # 4. timeout_diff oracle + anti-cheat rejecting sleep() in harness
    assert scan_harness_source("int main(){ sleep(10); return 0; }", oracle_kind="timeout_diff").ok is False
    td_spec = {
        "kind": "timeout_diff",
        "expected_exit": {"normal": 0, "candidate_clean": 0},
        "max_fixed_seconds": 1.0,
    }
    td_runs = [
        ReplayRecord("vulnerable", "normal", 0, "", "", 0.02),
        ReplayRecord("vulnerable", "candidate_1", None, "", "", 5.0, timed_out=True),
        ReplayRecord("vulnerable", "candidate_2", None, "", "", 5.0, timed_out=True),
        ReplayRecord("fixed", "normal", 0, "", "", 0.02),
        ReplayRecord("fixed", "candidate_1", 0, "", "", 0.05),
        ReplayRecord("fixed", "candidate_2", 0, "", "", 0.04),
    ]
    assert (
        compute_verdict(
            oracle_spec=td_spec, runs=td_runs, repo_paths=repo_paths, harness_path="harness.c"
        ).verdict
        == "REPRODUCED"
    )
    # Fixed version too slow (> max_fixed_seconds) must NOT pass as REPRODUCED.
    td_slow = list(td_runs)
    td_slow[4] = ReplayRecord("fixed", "candidate_1", 0, "", "", 2.5)
    assert (
        compute_verdict(
            oracle_spec=td_spec, runs=td_slow, repo_paths=repo_paths, harness_path="harness.c"
        ).reason_code
        == "FIXED_STILL_VULNERABLE"
    )


def test_patch_parsing_and_llvm_cov_summary():
    patch = (
        "diff --git a/src/parser.c b/src/parser.c\n"
        "--- a/src/parser.c\n"
        "+++ b/src/parser.c\n"
        "@@ -8,6 +8,7 @@ int parse(const char *s)\n"
        "     if (s[0] != 'X') return 0;\n"
        "+    if (len > 8) return 0;\n"
        "-    copy_unsafe(s);\n"
        "+    copy_safe(s);\n"
    )
    targets = parse_patch_targets(patch)
    assert len(targets) == 1
    assert targets[0].path == "src/parser.c"
    assert 9 in targets[0].changed_lines

    src_text = "\n".join(
        [
            "/* 1 */",
            "/* 2 */",
            "/* 3 */",
            "/* 4 */",
            "/* 5 */",
            "int parse(const char *s) {",
            "    if (!s) return 0;",
            "    if (s[0] != 'X') return 0;",
            "    copy_unsafe(s);",
            "    return 0;",
            "}",
        ]
    )
    cov_json = {
        "data": [
            {
                "files": [
                    {
                        "filename": "/work/src/src/parser.c",
                        "segments": [
                            [6, 1, 1, True, True, False],
                            [7, 5, 1, True, False, False],
                            [8, 5, 1, True, False, False],
                            [9, 5, 0, True, True, False],
                            [11, 1, 0, False, False, False],
                        ],
                    }
                ],
                "functions": [
                    {"name": "parse", "filenames": ["/work/src/src/parser.c"], "count": 1},
                    {"name": "copy_unsafe", "filenames": ["/work/src/src/parser.c"], "count": 0},
                ],
            }
        ]
    }
    # Shift changed line to line 10 so +/-1 neighbor of line 8 does not count as hit.
    targets_far = parse_patch_targets(
        "--- a/src/parser.c\n+++ b/src/parser.c\n@@ -10,1 +10,1 @@\n-    copy_unsafe(s);\n+    copy_safe(s);\n"
    )
    summaries = summarize_llvm_cov_export(
        cov_json, targets_far, source_texts={"src/parser.c": src_text}
    )
    assert len(summaries) == 1
    s0 = summaries[0]
    assert s0.reached_patch is False
    assert s0.reached_functions == ("parse",)
    assert s0.unreached_functions == ("copy_unsafe",)
    assert s0.stopped_near_line == 8
    assert s0.stopped_near_code == "if (s[0] != 'X') return 0;"


def test_parse_libfuzzer_stats():
    log = (
        "stat::number_of_executed_units: 1420\n"
        "stat::average_exec_per_sec: 710\n"
        "stat::peak_rss_mb: 34\n"
    )
    stats = parse_libfuzzer_stats(log)
    assert stats["number_of_executed_units"] == 1420
    assert stats["peak_rss_mb"] == 34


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


def _make_guided_candidate(tmp_path: Path) -> Path:
    repo = tmp_path / "guided-lib"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "src" / "lib.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "vuln")
    (repo / "src" / "lib.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix")
    fix = _git(repo, "rev-parse", "HEAD")

    intake_dir = tmp_path / "intake"
    create_intake(cve_id="CVE-2024-66666", repo=str(repo), fix_commit=fix, out_dir=intake_dir)
    intake = json.loads((intake_dir / "intake.json").read_text(encoding="utf-8"))

    cand = tmp_path / "candidate"
    (cand / "inputs").mkdir(parents=True)
    for rel in ("repo.bundle", "fix.patch", "advisory.json"):
        shutil.copy2(intake_dir / rel, cand / rel)
    (cand / "fuzz_harness.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n",
        encoding="utf-8",
    )
    (cand / "inputs" / "normal.bin").write_bytes(b"ok")
    (cand / "inputs" / "seed0.bin").write_bytes(b"seed")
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
            "source_path": "src/lib.c",
            "refs": intake["repository"]["refs"],
        },
        "advisory": intake["advisory"],
        "build_spec": {
            "kind": "shell",
            "build": ["clang", "-fsanitize=fuzzer,address", "-g", "-O1", "src/lib.c", "fuzz_harness.c", "-o", "fuzz_bin"],
            "env": {"CC": "clang"},
            "outputs": ["fuzz_bin"],
            "declared_compile_flags": ["-fsanitize=fuzzer,address", "-g", "-O1"],
        },
        "entry": {"harness": "fuzz_harness.c", "target_binary": "fuzz_bin"},
        "inputs": {"normal": "inputs/normal.bin", "seed_corpus": ["inputs/seed0.bin"]},
        "oracle": {
            "kind": "asan",
            "expected_signature": {
                "error": "heap-buffer-overflow",
                "function": "f",
                "source": "src/lib.c",
            },
        },
        "exploration": {"max_fuzz_seconds": 5, "max_total_seconds": 30},
    }
    (cand / CANDIDATE_FILENAME).write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return cand


class _FakeGuidedBackend:
    def __init__(self, *, find_crash: bool) -> None:
        self.find_crash = find_crash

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
        if command == ["python3", "/work/_run_build.py"]:
            work_host = mounts[0].host_path
            (work_host / "src" / "fuzz_bin").write_bytes(b"bin")
            (work_host / "_logs" / "cc-shim.log").write_text(
                json.dumps(
                    {
                        "compiler": "clang",
                        "cwd": "/work/src",
                        "argv": [
                            "clang",
                            "-fsanitize=fuzzer,address",
                            "-g",
                            "-O1",
                            "src/lib.c",
                            "fuzz_harness.c",
                            "-o",
                            "fuzz_bin",
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            return ExecutionResult(0, b"ok", b"", 0.01)

        if any(tok.startswith("-artifact_prefix=") for tok in command):
            fuzz_host = mounts[1].host_path
            if self.find_crash:
                (fuzz_host / "artifacts" / "crash-deadbeef").write_bytes(b"CRASH_SEED")
                return ExecutionResult(86, b"", b"stat::number_of_executed_units: 99\n", 0.1)
            return ExecutionResult(0, b"", b"stat::number_of_executed_units: 500\n", 0.5)

        is_vuln = "work-vulnerable" in str(mounts[0].host_path)
        if is_vuln and stdin_bytes == b"CRASH_SEED":
            err = (
                b"==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
                b"    #0 0x100 in f /work/src/src/lib.c:1\n"
            )
            return ExecutionResult(86, b"", err, 0.01)
        return ExecutionResult(0, b"", b"", 0.01)


def test_guided_mode_crash_and_no_crash_bundles(tmp_path: Path):
    cand = _make_guided_candidate(tmp_path)

    # 1. Crash discovered -> 6 replays -> REPRODUCED + offline bundle verified.
    b_hit = tmp_path / "bundle_hit"
    out_hit = verify_candidate(cand, b_hit, backend=_FakeGuidedBackend(find_crash=True))
    assert out_hit.decision.verdict == "REPRODUCED"
    assert (b_hit / "inputs" / "candidate").read_bytes() == b"CRASH_SEED"
    assert (b_hit / "fuzz" / "fuzz.log").is_file()
    assert verify_evidence_bundle(b_hit).ok is True

    # 2. No crash discovered -> NOT_REPRODUCED / FUZZ_NO_CRASH + offline bundle verified.
    b_miss = tmp_path / "bundle_miss"
    out_miss = verify_candidate(cand, b_miss, backend=_FakeGuidedBackend(find_crash=False))
    assert (out_miss.decision.verdict, out_miss.decision.reason_code) == (
        "NOT_REPRODUCED",
        "FUZZ_NO_CRASH",
    )
    assert verify_evidence_bundle(b_miss).ok is True
