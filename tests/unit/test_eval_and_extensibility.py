"""Unit tests for Phase 3 benchmark schema, 7-stage eval funnel, OpenCodeDriver, MCP hook, and TargetRuntime."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

from cve_repro import cli
from cve_repro.discover import (
    ExploreConfig,
    ExploreResult,
    OpenCodeDriver,
    build_claude_docker_cmd,
    build_opencode_docker_cmd,
    get_driver,
    list_drivers,
    parse_opencode_json_output,
)
from cve_repro.eval import (
    BenchmarkError,
    EvalConfig,
    compare_eval_summaries,
    load_benchmark_suite,
    parse_benchmark_suite,
    run_benchmark_eval,
)
from cve_repro.intake import (
    AmbiguousResolutionError,
    CommitCandidate,
    IntakeBundle,
    ResolutionError,
    ResolvedCVE,
)
from cve_repro.runtime import get_runtime, list_runtimes, register_runtime
from cve_repro.verify import (
    AntiCheatResult,
    BuildFlagsReport,
    BundleVerifyResult,
    ComparabilityResult,
    CoverageReport,
    FileCoverageSummary,
    VerdictDecision,
    VerifyOutcome,
)


def test_real_c_cpp_20_benchmark_loads_and_covers_all_strata():
    repo_root = Path(__file__).resolve().parents[2]
    suite = load_benchmark_suite(repo_root / "benchmarks" / "c-cpp-20.json")
    assert suite.name == "c-cpp-20"
    assert len(suite.cases) == 20
    assert {c.build_system for c in suite.cases} == {"cmake", "make", "autotools", "meson"}
    assert {c.entry_level for c in suite.cases} == {"L1", "L2", "L3"}
    assert {"asan", "ubsan", "crash", "timeout_diff"}.issubset(
        {c.oracle_kind for c in suite.cases}
    )


def test_benchmark_validation_rejects_bad_inputs():
    with pytest.raises(BenchmarkError, match="duplicate case_id"):
        parse_benchmark_suite(
            {
                "schema_version": 1,
                "name": "dup",
                "cases": [
                    {
                        "case_id": "a",
                        "cve_id": "CVE-2024-0001",
                        "project": "p",
                        "build_system": "cmake",
                        "entry_level": "L2",
                        "oracle_kind": "asan",
                    },
                    {
                        "case_id": "a",
                        "cve_id": "CVE-2024-0002",
                        "project": "p",
                        "build_system": "make",
                        "entry_level": "L1",
                        "oracle_kind": "ubsan",
                    },
                ],
            }
        )

    with pytest.raises(BenchmarkError, match="build_system"):
        parse_benchmark_suite(
            {
                "schema_version": 1,
                "name": "bad",
                "cases": [
                    {
                        "case_id": "a",
                        "cve_id": "CVE-2024-0001",
                        "project": "p",
                        "build_system": "bazel",
                        "entry_level": "L2",
                        "oracle_kind": "asan",
                    }
                ],
            }
        )


def _dummy_comparability(ok: bool) -> ComparabilityResult:
    rep = BuildFlagsReport("compile_commands", (), ("-O1",), ("-O1",), ok, ())
    return ComparabilityResult(ok, "ok" if ok else "mismatch", rep, rep)


def test_eval_7_stage_funnel_stratification_resume_and_compare(tmp_path: Path, capsys):
    bench_path = tmp_path / "bench.json"
    bench_doc = {
        "schema_version": 1,
        "name": "mini-6",
        "description": "Six-case synthetic funnel test",
        "cases": [
            {
                "case_id": "c1-reproduced",
                "cve_id": "CVE-2024-0001",
                "project": "alpha",
                "build_system": "cmake",
                "entry_level": "L2",
                "oracle_kind": "asan",
            },
            {
                "case_id": "c2-build-fail",
                "cve_id": "CVE-2024-0002",
                "project": "beta",
                "build_system": "autotools",
                "entry_level": "L1",
                "oracle_kind": "ubsan",
                "repo": "https://github.com/org/beta",
                "fix_commit": "2" * 40,
            },
            {
                "case_id": "c3-reached-clean",
                "cve_id": "CVE-2024-0003",
                "project": "gamma",
                "build_system": "make",
                "entry_level": "L3",
                "oracle_kind": "timeout_diff",
            },
            {
                "case_id": "c4-unreached-clean",
                "cve_id": "CVE-2024-0004",
                "project": "delta",
                "build_system": "meson",
                "entry_level": "L1",
                "oracle_kind": "crash",
            },
            {
                "case_id": "c5-anticheat",
                "cve_id": "CVE-2024-0005",
                "project": "alpha",
                "build_system": "cmake",
                "entry_level": "L2",
                "oracle_kind": "asan",
            },
            {
                "case_id": "c6-resolve-fail",
                "cve_id": "CVE-2024-0006",
                "project": "epsilon",
                "build_system": "make",
                "entry_level": "L2",
                "oracle_kind": "asan",
            },
        ],
    }
    bench_path.write_text(json.dumps(bench_doc, indent=2), encoding="utf-8")

    call_log: list[str] = []

    def fake_resolver(cve_id: str) -> ResolvedCVE:
        if cve_id == "CVE-2024-0002":
            raise AmbiguousResolutionError(
                "ambiguous",
                candidates=(
                    CommitCandidate("https://github.com/org/beta", "2" * 40, "osv"),
                    CommitCandidate("https://github.com/org/beta", "3" * 40, "osv"),
                ),
            )
        if cve_id == "CVE-2024-0006":
            raise ResolutionError("not found")
        return ResolvedCVE(
            cve_id=cve_id,
            repo_url=f"https://github.com/org/{cve_id.lower()}",
            fix_commit="1" * 40,
            source_name="osv",
            source_url=f"https://osv.dev/vulnerability/{cve_id}",
            advisory_license="CC-BY-4.0",
            advisory_doc={"id": cve_id},
            candidates=(),
        )

    def fake_intake(
        *,
        cve_id: str,
        repo: str,
        fix_commit: str,
        out_dir: Path,
        case_id: str | None = None,
        **_kwargs: object,
    ) -> IntakeBundle:
        out_dir.mkdir(parents=True, exist_ok=True)
        return IntakeBundle(
            schema_version=1,
            cve_id=cve_id,
            case_id=case_id or cve_id.lower(),
            repository={
                "origin": repo,
                "bundle": "repo.bundle",
                "bundle_digest": "sha256:" + "a" * 64,
                "vulnerable_commit": "0" * 40,
                "fixed_commit": fix_commit,
                "patch": "fix.patch",
                "patch_digest": "sha256:" + "b" * 64,
                "changed_paths": ["src/bug.c"],
                "refs": {"vulnerable": "refs/heads/vulnerable", "fixed": "refs/heads/fixed"},
            },
            advisory={
                "path": "advisory.json",
                "digest": "sha256:" + "c" * 64,
                "source_url": f"https://osv.dev/vulnerability/{cve_id}",
                "license": "CC-BY-4.0",
                "permitted_uses": ["reproduction"],
            },
            build_hints=("cmake",),
            root_dir=out_dir,
        )

    class _FakeDriver:
        name = "claude-code"

        def run(
            self,
            intake_dir: Path,  # noqa: ARG002
            work_dir: Path,  # noqa: ARG002
            out_dir: Path,
            config: ExploreConfig,  # noqa: ARG002
        ) -> ExploreResult:
            case_id = out_dir.parent.name
            call_log.append(case_id)
            out_dir.mkdir(parents=True, exist_ok=True)
            return ExploreResult(
                candidate_dir=out_dir,
                agent_audit={
                    "driver": "claude-code",
                    "model_version": "claude-sonnet-4-6",
                    "total_cost_usd": 0.50,
                    "duration_seconds": 10.0,
                },
                exit_code=0,
                timed_out=False,
                duration_seconds=10.0,
                transcript_path=None,
                valid_candidate=True,
                validation_error=None,
            )

    def fake_verify(cand_dir: Path, bundle_dir: Path, *, config=None) -> VerifyOutcome:  # noqa: ARG001
        case_id = cand_dir.parent.name
        bundle_dir.mkdir(parents=True, exist_ok=True)
        clean_normals = {
            "vulnerable/normal": {"clean": True},
            "fixed/normal": {"clean": True},
        }
        if case_id == "c1-reproduced":
            return VerifyOutcome(
                decision=VerdictDecision(
                    "REPRODUCED",
                    "ORACLE_MATCHED",
                    "reproduced",
                    clean_normals,
                    {"vulnerable/candidate_1": {"ok": True, "matched_repo_path": "src/bug.c"}},
                ),
                bundle_dir=bundle_dir,
                build_ok=True,
                comparability=_dummy_comparability(True),
                anti_cheat=AntiCheatResult(True, ()),
                runs=(),
                timing={"total_seconds": 5.0},
                build_logs={},
            )
        if case_id == "c2-build-fail":
            return VerifyOutcome(
                decision=VerdictDecision("INCONCLUSIVE", "BUILD_FAILED", "compile err", {}, {}),
                bundle_dir=bundle_dir,
                build_ok=False,
                comparability=None,
                anti_cheat=AntiCheatResult(True, ()),
                runs=(),
                timing={"total_seconds": 2.0},
                build_logs={},
            )
        if case_id in ("c3-reached-clean", "c4-unreached-clean"):
            return VerifyOutcome(
                decision=VerdictDecision(
                    "NOT_REPRODUCED", "CANDIDATE_CLEAN", "clean on both", clean_normals, {}
                ),
                bundle_dir=bundle_dir,
                build_ok=True,
                comparability=_dummy_comparability(True),
                anti_cheat=AntiCheatResult(True, ()),
                runs=(),
                timing={"total_seconds": 3.0},
                build_logs={},
            )
        # c5-anticheat
        return VerifyOutcome(
            decision=VerdictDecision(
                "INCONCLUSIVE", "ANTI_CHEAT_FAILED", "harness abort", {}, {}
            ),
            bundle_dir=bundle_dir,
            build_ok=False,
            comparability=None,
            anti_cheat=AntiCheatResult(False, ("abort()",)),
            runs=(),
            timing={"total_seconds": 1.0},
            build_logs={},
        )

    def fake_bundle_verify(_bdir: Path) -> BundleVerifyResult:
        return BundleVerifyResult(True, "REPRODUCED", "ORACLE_MATCHED", "CVE-2024-0001", 10, ())

    def fake_coverage(cand_dir: Path, **_kwargs: object) -> CoverageReport:
        case_id = cand_dir.parent.name
        reached = case_id == "c3-reached-clean"
        return CoverageReport(
            ok=True,
            reached_patch=reached,
            input_used="inputs/candidate.bin",
            exit_code=0,
            files=(
                FileCoverageSummary(
                    "src/bug.c", reached, (10,) if reached else (), () if reached else (10,),
                    ("bug",) if reached else (), () if reached else ("bug",), 5, None, None,
                ),
            ),
        )

    out_dir = tmp_path / "eval_out"
    summary, results = run_benchmark_eval(
        bench_path,
        out_dir,
        config=EvalConfig(eval_mode="full", driver_name="claude-code"),
        driver=_FakeDriver(),
        resolver_fn=fake_resolver,
        intake_fn=fake_intake,
        verify_fn=fake_verify,
        bundle_verify_fn=fake_bundle_verify,
        coverage_fn=fake_coverage,
    )

    assert len(results) == 6
    funnel = summary["funnel"]
    assert funnel["cve_auto_resolved"]["count"] == 4  # c1, c3, c4, c5
    assert funnel["intake_ok"]["count"] == 5  # all except c6
    assert funnel["build_ok"]["count"] == 3  # c1, c3, c4
    assert funnel["entry_runnable"]["count"] == 3  # c1, c3, c4
    assert funnel["patch_reached"]["count"] == 2  # c1 (reproduced) + c3 (llvm-cov hit)
    assert funnel["anti_cheat_ok"]["count"] == 4  # c1, c2, c3, c4 (c5 failed, c6 never verified)
    assert funnel["reproduced"]["count"] == 1  # c1
    assert summary["cost"]["total_cost_usd"] == 2.5
    assert summary["cost"]["cost_per_reproduced_usd"] == 2.5
    assert summary["failure_distribution"]["CANDIDATE_CLEAN"]["count"] == 2
    assert summary["failure_distribution"]["BUILD_FAILED"]["count"] == 1
    assert summary["failure_distribution"]["ANTI_CHEAT_FAILED"]["count"] == 1
    assert summary["failure_distribution"]["RESOLVE_FAILED"]["count"] == 1

    report_md = (out_dir / "report.md").read_text(encoding="utf-8")
    assert "7-Stage Reproduction Funnel" in report_md
    assert "Failure Attribution Distribution" in report_md
    assert "c1-reproduced" in report_md

    # Resume must skip all 6 already-evaluated cases without re-invoking the driver!
    prev_calls = len(call_log)
    summary_resumed, results_resumed = run_benchmark_eval(
        bench_path,
        out_dir,
        config=EvalConfig(eval_mode="full", driver_name="claude-code", resume=True),
        driver=_FakeDriver(),
        resolver_fn=fake_resolver,
        intake_fn=fake_intake,
        verify_fn=fake_verify,
        bundle_verify_fn=fake_bundle_verify,
        coverage_fn=fake_coverage,
    )
    assert len(call_log) == prev_calls
    assert len(results_resumed) == 6
    assert summary_resumed["funnel"]["reproduced"]["count"] == 1

    # Side-by-side summary comparison (e.g. ClaudeCode vs OpenCode)
    comp = compare_eval_summaries(summary, summary_resumed)
    assert comp["funnel_delta"]["reproduced"]["delta_rate"] == 0.0
    assert comp["avg_cost_usd_delta"] == 0.0

    # CLI eval --mode intake-only with --case filter & --compare
    cli_out = tmp_path / "cli_eval"
    with (
        patch("cve_repro.eval.runner.resolve_cve", side_effect=fake_resolver),
        patch("cve_repro.eval.runner.create_intake", side_effect=fake_intake),
    ):
        rc = cli.main(
            [
                "eval",
                str(bench_path),
                "--out",
                str(cli_out),
                "--mode",
                "intake-only",
                "--case",
                "c1-reproduced",
                "--compare",
                str(out_dir / "summary.json"),
            ]
        )
    assert rc == 0
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json["ok"] is True
    assert cli_json["summary"]["funnel"]["intake_ok"]["count"] == 1
    assert "comparison" in cli_json


def test_opencode_driver_mcp_hook_and_target_runtime(tmp_path: Path):
    assert list_drivers() == ("claude-code", "opencode")
    assert get_driver("claude-code").name == "claude-code"
    assert get_driver("opencode").name == "opencode"

    mcp_file = tmp_path / "mcp.json"
    mcp_file.write_text('{"mcpServers": {}}\n', encoding="utf-8")

    cfg = ExploreConfig(
        offline_explore=True,
        model="anthropic/claude-sonnet-4-6",
        mcp_config=mcp_file,
    )
    cc_cmd = build_claude_docker_cmd(
        container_name="cc-test",
        intake_dir=tmp_path,
        work_dir=tmp_path,
        out_dir=tmp_path,
        helper_bin_dir=tmp_path,
        package_src_dir=tmp_path,
        prompt="hello",
        config=cfg,
        host_env={"ANTHROPIC_API_KEY": "sk-test"},
    )
    assert f"{mcp_file.resolve()}:/work/.mcp.json:ro" in " ".join(cc_cmd)
    assert "--mcp-config" in cc_cmd

    oc_cmd = build_opencode_docker_cmd(
        container_name="oc-test",
        intake_dir=tmp_path,
        work_dir=tmp_path,
        out_dir=tmp_path,
        helper_bin_dir=tmp_path,
        package_src_dir=tmp_path,
        prompt="hello",
        config=cfg,
        host_env={"OPENAI_API_KEY": "sk-oai", "AWS_SECRET_ACCESS_KEY": "nope"},
    )
    joined = " ".join(oc_cmd)
    assert "--network none" in joined
    assert "OPENAI_API_KEY=sk-oai" in joined
    assert "AWS_SECRET_ACCESS_KEY" not in joined
    assert "opencode run --format json" in joined
    assert f"{mcp_file.resolve()}:/work/.mcp.json:ro" in joined

    ndjson = "\n".join(
        [
            json.dumps(
                {
                    "type": "step_finish",
                    "sessionID": "oc-sess-1",
                    "part": {
                        "model": "deepseek-v4",
                        "cost": 0.12,
                        "tokens": {"input": 1000, "output": 200},
                    },
                }
            ),
            json.dumps(
                {
                    "type": "step_finish",
                    "sessionID": "oc-sess-1",
                    "part": {
                        "model": "deepseek-v4",
                        "cost": 0.08,
                        "tokens": {"input": 500, "output": 100},
                    },
                }
            ),
        ]
    ).encode("utf-8")
    audit = parse_opencode_json_output(ndjson, duration_seconds=12.5)
    assert audit["driver"] == "opencode"
    assert audit["model_version"] == "deepseek-v4"
    assert audit["session_id"] == "oc-sess-1"
    assert audit["total_cost_usd"] == 0.2
    assert audit["usage"] == {"input_tokens": 1500, "output_tokens": 300}
    assert audit["num_turns"] == 2

    # TargetRuntime registry check + custom runtime registration
    c_rt = get_runtime("c")
    assert c_rt.name == "c"
    assert c_rt.skill_dir().is_dir()

    @dataclass(frozen=True)
    class _DummyPyRuntime:
        name: str = "python"
        default_verify_image: str = "cve-repro-verify-py:latest"
        default_explore_image: str = "cve-repro-explore:latest"
        supported_build_kinds: frozenset[str] = frozenset({"shell"})
        default_oracle_kind: str = "crash"

        def skill_dir(self) -> Path:
            return tmp_path

    register_runtime(_DummyPyRuntime())
    assert "python" in list_runtimes()
    assert get_runtime("python").default_oracle_kind == "crash"

    # Quick OpenCodeDriver.run cleanup check (verifies docker rm -f always runs)
    import os
    from cve_repro.intake import create_intake

    oc_base = tmp_path / "oc_run"
    repo_dir = oc_base / "repo"
    repo_dir.mkdir(parents=True)
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "T",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "T",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, env=git_env, check=True, capture_output=True)
    (repo_dir / "a.c").write_text("int x = 1;\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_dir, env=git_env, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "v"], cwd=repo_dir, env=git_env, check=True, capture_output=True)
    (repo_dir / "a.c").write_text("int x = 0;\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_dir, env=git_env, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "f"], cwd=repo_dir, env=git_env, check=True, capture_output=True)
    fix_oid = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, env=git_env, check=True, capture_output=True, text=True
    ).stdout.strip()
    intake_dir = oc_base / "intake"
    create_intake(cve_id="CVE-2024-55555", repo=str(repo_dir), fix_commit=fix_oid, out_dir=intake_dir)
    docker_calls: list[list[str]] = []

    def fake_subproc(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        docker_calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=ndjson, stderr=b"")

    with patch("cve_repro.discover.opencode.subprocess.run", side_effect=fake_subproc):
        oc_res = OpenCodeDriver().run(
            intake_dir,
            tmp_path / "oc_work",
            tmp_path / "oc_cand",
            ExploreConfig(timeout_seconds=30),
        )
    assert oc_res.agent_audit["driver"] == "opencode"
    assert oc_res.agent_audit["total_cost_usd"] == 0.2
    assert any(c[:3] == ["docker", "rm", "-f"] for c in docker_calls)
