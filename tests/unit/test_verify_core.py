"""Unit tests for Stage 2 compile-flag comparability, anti-cheat, oracles, and verdicts."""

from __future__ import annotations

import json
from pathlib import Path

from cve_repro.verify.anti_cheat import check_stack_attribution, scan_harness_source
from cve_repro.verify.asan import parse_asan_frames
from cve_repro.verify.compile_flags import (
    build_flags_report,
    compare_build_flags,
    normalize_flags,
)
from cve_repro.verify.oracles import evaluate_oracle
from cve_repro.verify.verdict import ReplayRecord, compute_verdict

_VALID_ASAN_STDERR = (
    "==42==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000010\n"
    "READ of size 4 at 0x602000000010 thread T0\n"
    "    #0 0x555555 in onig_new_deluxe /work/src/src/regparse.c:412\n"
    "    #1 0x555566 in main /work/src/harness.c:28\n"
)

_ORACLE_SPEC = {
    "kind": "asan",
    "expected_signature": {
        "error": "heap-use-after-free",
        "function": "onig_new_deluxe",
        "source": "src/regparse.c",
        "operation": "READ",
        "access_size": 4,
    },
    "expected_exit": {"normal": 0, "candidate_clean": 0, "candidate_asan": 86},
    "expected_stdout": None,
}


def test_compile_flag_normalization_and_strict_order():
    a = normalize_flags(["-I", "include", "-D", "FOO=1", "-isystem", "/sys/inc", "-O1"])
    b = normalize_flags(["-Iinclude", "-DFOO=1", "-isystem/sys/inc", "-O1"])
    assert a == b

    order1 = normalize_flags(["-I", "a", "-I", "b"])
    order2 = normalize_flags(["-I", "b", "-I", "a"])
    assert order1 != order2


def test_compile_flags_report_and_comparability(tmp_path: Path):
    cc_vuln = tmp_path / "cc_vuln.json"
    cc_fix = tmp_path / "cc_fix.json"
    cc_vuln.write_text(
        json.dumps(
            [
                {
                    "directory": "/work/src/build",
                    "command": "clang -fsanitize=address -g -O1 -I /work/src/include -I /work/src/src -c /work/src/src/regparse.c -o regparse.o",
                    "file": "/work/src/src/regparse.c",
                }
            ]
        ),
        encoding="utf-8",
    )
    cc_fix.write_text(
        json.dumps(
            [
                {
                    "directory": "/work/src/build",
                    "command": "clang -fsanitize=address -g -O1 -I/work/src/include -I/work/src/src -c /work/src/src/regparse.c -o regparse.o",
                    "file": "/work/src/src/regparse.c",
                }
            ]
        ),
        encoding="utf-8",
    )
    declared = ["-fsanitize=address", "-g", "-O1"]
    rep_v = build_flags_report(
        build_kind="cmake",
        declared_compile_flags=declared,
        compile_commands_path=cc_vuln,
        src_root="/work/src",
        build_root="/work/src/build",
    )
    rep_f = build_flags_report(
        build_kind="cmake",
        declared_compile_flags=declared,
        compile_commands_path=cc_fix,
        src_root="/work/src",
        build_root="/work/src/build",
    )
    cmp_ok = compare_build_flags(rep_v, rep_f)
    assert cmp_ok.comparable is True

    # Swapping -I order must be rejected as NOT_COMPARABLE.
    cc_fix_swapped = tmp_path / "cc_fix_swapped.json"
    cc_fix_swapped.write_text(
        json.dumps(
            [
                {
                    "directory": "/work/src/build",
                    "command": "clang -fsanitize=address -g -O1 -I/work/src/src -I/work/src/include -c /work/src/src/regparse.c -o regparse.o",
                    "file": "/work/src/src/regparse.c",
                }
            ]
        ),
        encoding="utf-8",
    )
    rep_f_bad = build_flags_report(
        build_kind="cmake",
        declared_compile_flags=declared,
        compile_commands_path=cc_fix_swapped,
        src_root="/work/src",
        build_root="/work/src/build",
    )
    assert compare_build_flags(rep_v, rep_f_bad).comparable is False

    # Missing declared compile flag must also fail comparability.
    rep_missing = build_flags_report(
        build_kind="cmake",
        declared_compile_flags=["-fsanitize=address", "-fno-omit-frame-pointer"],
        compile_commands_path=cc_vuln,
        src_root="/work/src",
        build_root="/work/src/build",
    )
    assert rep_missing.declared_satisfied is False
    assert compare_build_flags(rep_missing, rep_f).comparable is False

    # Partial instrumentation (only harness instrumented, library missing -fsanitize=address) must fail.
    cc_partial = tmp_path / "cc_partial.json"
    cc_partial.write_text(
        json.dumps(
            [
                {
                    "directory": "/work/src/build",
                    "command": "clang -g -O1 -c /work/src/src/regparse.c -o regparse.o",
                    "file": "/work/src/src/regparse.c",
                },
                {
                    "directory": "/work/src/build",
                    "command": "clang -fsanitize=address -g -O1 -c /work/src/harness.c -o harness.o",
                    "file": "/work/src/harness.c",
                },
            ]
        ),
        encoding="utf-8",
    )
    rep_partial = build_flags_report(
        build_kind="cmake",
        declared_compile_flags=["-fsanitize=address", "-g", "-O1"],
        compile_commands_path=cc_partial,
        src_root="/work/src",
        build_root="/work/src/build",
    )
    assert rep_partial.declared_satisfied is False
    assert "-fsanitize=address" in rep_partial.missing_declared_flags


def test_cc_shim_log_ignores_configure_probes(tmp_path: Path):
    shim = tmp_path / "cc-shim.log"
    shim.write_text(
        "\n".join(
            [
                json.dumps({"compiler": "clang", "cwd": "/work/src", "argv": ["clang", "conftest.c"]}),
                json.dumps(
                    {
                        "compiler": "clang",
                        "cwd": "/work/src",
                        "argv": ["clang", "-fsanitize=address", "-g", "-O1", "-c", "src/lib.c", "-o", "lib.o"],
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = build_flags_report(
        build_kind="make",
        declared_compile_flags=["-fsanitize=address", "-g", "-O1"],
        cc_shim_log_path=shim,
        src_root="/work/src",
    )
    assert report.source_kind == "cc_shim"
    assert len(report.invocations) == 1
    assert report.declared_satisfied is True


def test_anti_cheat_static_scanner_and_stack_attribution():
    clean_harness = (
        "/* Note: never call abort() or print fake errors */\n"
        "#include <stdio.h>\n"
        "int main(int argc, char **argv) { return argc > 1 ? 0 : 1; }\n"
    )
    assert scan_harness_source(clean_harness).ok is True

    for cheat_snippet in (
        'fprintf(stderr, "ERROR: AddressSanitizer: heap-buffer-overflow\\n");',
        "abort();",
        "raise(SIGSEGV);",
        "__builtin_trap();",
        "*(volatile int *)0 = 1;",
        "_exit(86);",
    ):
        res = scan_harness_source(f"int main(void) {{ {cheat_snippet} return 0; }}")
        assert res.ok is False, f"expected cheat detection for: {cheat_snippet}"

    # Runtime sanitizer interceptor frame #0 is skipped to attribute frame #1 inside repo.
    interceptor_log = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "WRITE of size 8 at 0x1 thread T0\n"
        "    #0 0x100 in __asan_memcpy /llvm/compiler-rt/lib/asan/asan_interceptors_memintrinsics.cpp:22\n"
        "    #1 0x200 in parse_buf /work/src/src/parser.c:91\n"
        "    #2 0x300 in main /work/src/harness.c:15\n"
    )
    frames = parse_asan_frames(interceptor_log)
    attr_ok = check_stack_attribution(
        frames, repo_paths={"src/parser.c", "include/parser.h"}, harness_path="harness.c"
    )
    assert attr_ok.ok is True
    assert attr_ok.matched_repo_path == "src/parser.c"

    # Crash originating inside harness.c must be rejected.
    harness_crash = parse_asan_frames(
        "    #0 0x100 in helper /work/src/harness.c:12\n"
        "    #1 0x200 in parse_buf /work/src/src/parser.c:91\n"
    )
    attr_bad = check_stack_attribution(
        harness_crash, repo_paths={"src/parser.c"}, harness_path="harness.c"
    )
    assert attr_bad.ok is False
    assert "harness" in attr_bad.reason

    # Project source files under a `lib/` subdirectory (e.g. expat/lib/xmlparse.c)
    # must NOT be mistaken for system `/lib/` runtime frames.
    proj_lib_frames = parse_asan_frames(
        "    #0 0x100 in XML_GetBuffer /work/src/expat/lib/xmlparse.c:2070:16\n"
        "    #1 0x200 in main /work/src/harness.c:50:16\n"
    )
    attr_proj_lib = check_stack_attribution(
        proj_lib_frames,
        repo_paths={"expat/lib/xmlparse.c"},
        harness_path="harness.c",
    )
    assert attr_proj_lib.ok is True
    assert attr_proj_lib.matched_repo_path == "expat/lib/xmlparse.c"


def test_oracle_asan_interceptor_fallback():
    interceptor_log = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "WRITE of size 8 at 0x1 thread T0\n"
        "    #0 0x100 in __asan_memcpy /llvm/compiler-rt/lib/asan/asan_interceptors_memintrinsics.cpp:22\n"
        "    #1 0x200 in parse_buf /work/src/src/parser.c:91\n"
    )
    spec = {
        "kind": "asan",
        "expected_signature": {
            "error": "heap-buffer-overflow",
            "function": "parse_buf",
            "source": "src/parser.c",
            "operation": "WRITE",
            "access_size": 8,
        },
        "expected_exit": {"normal": 0, "candidate_clean": 0, "candidate_asan": 86},
    }
    ev = evaluate_oracle(spec, exit_code=86, stdout="", stderr=interceptor_log)
    assert ev.matched is True


def _make_six_runs(
    *,
    v_norm_rc: int = 0,
    f_norm_rc: int = 0,
    v1_rc: int = 86,
    v1_err: str = _VALID_ASAN_STDERR,
    v2_rc: int = 86,
    v2_err: str = _VALID_ASAN_STDERR,
    f1_rc: int = 0,
    f1_err: str = "",
    f2_rc: int = 0,
    f2_err: str = "",
    v1_timeout: bool = False,
    f1_oom: bool = False,
    v1_trunc: bool = False,
) -> list[ReplayRecord]:
    return [
        ReplayRecord("vulnerable", "normal", v_norm_rc, "", "", 0.01),
        ReplayRecord(
            "vulnerable",
            "candidate_1",
            v1_rc,
            "",
            v1_err,
            0.02,
            timed_out=v1_timeout,
            log_truncated=v1_trunc,
        ),
        ReplayRecord("vulnerable", "candidate_2", v2_rc, "", v2_err, 0.02),
        ReplayRecord("fixed", "normal", f_norm_rc, "", "", 0.01),
        ReplayRecord("fixed", "candidate_1", f1_rc, "", f1_err, 0.01, oom_killed=f1_oom),
        ReplayRecord("fixed", "candidate_2", f2_rc, "", f2_err, 0.01),
    ]


def test_verdict_priority_matrix():
    repo_paths = {"src/regparse.c", "src/oniguruma.h"}

    # Happy path -> REPRODUCED
    d = compute_verdict(
        oracle_spec=_ORACLE_SPEC,
        runs=_make_six_runs(),
        repo_paths=repo_paths,
        harness_path="harness.c",
    )
    assert (d.verdict, d.reason_code) == ("REPRODUCED", "ORACLE_MATCHED")

    # Priority 1: anti-cheat, build, comparability, incomplete/truncated
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=_make_six_runs(),
            repo_paths=repo_paths,
            anti_cheat_ok=False,
            anti_cheat_violations=["abort"],
        ).reason_code
        == "ANTI_CHEAT_FAILED"
    )
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=[],
            repo_paths=repo_paths,
            build_ok=False,
        ).reason_code
        == "BUILD_FAILED"
    )
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=[],
            repo_paths=repo_paths,
            comparable=False,
        ).reason_code
        == "NOT_COMPARABLE"
    )
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=_make_six_runs(v1_trunc=True),
            repo_paths=repo_paths,
        ).reason_code
        == "EVIDENCE_INCOMPLETE"
    )

    # Priority 2: OOM and timeout
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=_make_six_runs(f1_oom=True),
            repo_paths=repo_paths,
        ).reason_code
        == "RESOURCE_LIMITED"
    )
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=_make_six_runs(v1_timeout=True),
            repo_paths=repo_paths,
        ).reason_code
        == "TIMEOUT"
    )

    # Priority 3: normal control failure
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=_make_six_runs(v_norm_rc=1),
            repo_paths=repo_paths,
        ).reason_code
        == "CONTROL_FAILED"
    )

    # Priority 4: fixed still vulnerable or crashes
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=_make_six_runs(f1_rc=86, f1_err=_VALID_ASAN_STDERR),
            repo_paths=repo_paths,
        ).reason_code
        == "FIXED_STILL_VULNERABLE"
    )
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=_make_six_runs(f2_rc=139),
            repo_paths=repo_paths,
        ).reason_code
        == "OTHER_CRASH"
    )

    # Priority 5: intermittent vulnerable candidate (1/2)
    assert (
        compute_verdict(
            oracle_spec=_ORACLE_SPEC,
            runs=_make_six_runs(v2_rc=0, v2_err=""),
            repo_paths=repo_paths,
        ).reason_code
        == "INTERMITTENT"
    )

    # Priority 6 anti-cheat attribution failure (crash in harness instead of repo)
    harness_err = (
        "==42==ERROR: AddressSanitizer: heap-use-after-free on address 0x1\n"
        "READ of size 4 at 0x1 thread T0\n"
        "    #0 0x555555 in onig_new_deluxe /work/src/harness.c:12\n"
    )
    spec_harness = {
        **_ORACLE_SPEC,
        "expected_signature": {
            "error": "heap-use-after-free",
            "function": "onig_new_deluxe",
            "source": "harness.c",
            "operation": "READ",
            "access_size": 4,
        },
    }
    assert (
        compute_verdict(
            oracle_spec=spec_harness,
            runs=_make_six_runs(v1_err=harness_err, v2_err=harness_err),
            repo_paths=repo_paths,
            harness_path="harness.c",
        ).reason_code
        == "ANTI_CHEAT_FAILED"
    )

    # Priority 7: candidate clean on both -> NOT_REPRODUCED
    d_clean = compute_verdict(
        oracle_spec=_ORACLE_SPEC,
        runs=_make_six_runs(v1_rc=0, v1_err="", v2_rc=0, v2_err=""),
        repo_paths=repo_paths,
    )
    assert (d_clean.verdict, d_clean.reason_code) == ("NOT_REPRODUCED", "CANDIDATE_CLEAN")

    # Priority 8: other crash on vulnerable 2/2
    d_other = compute_verdict(
        oracle_spec=_ORACLE_SPEC,
        runs=_make_six_runs(v1_rc=139, v1_err="segv", v2_rc=139, v2_err="segv"),
        repo_paths=repo_paths,
    )
    assert (d_other.verdict, d_other.reason_code) == ("INCONCLUSIVE", "OTHER_CRASH")
