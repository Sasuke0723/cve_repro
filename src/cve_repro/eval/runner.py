"""Zero-database resumable benchmark evaluator powering ``repro eval`` (§6 Phase 3)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import json
from pathlib import Path
import tempfile
import time
from typing import Any, Final

from cve_repro import jsonutil
from cve_repro.discover import AgentDriver, ExploreConfig, get_driver
from cve_repro.eval.benchmark import BenchmarkCase, BenchmarkSuite, load_benchmark_suite
from cve_repro.eval.report import (
    CaseEvalResult,
    aggregate_eval_summary,
    render_eval_markdown,
)
from cve_repro.intake import (
    AmbiguousResolutionError,
    IntakeBundle,
    IntakeError,
    ResolutionError,
    ResolvedCVE,
    create_intake,
    resolve_cve,
)
from cve_repro.verify import (
    BundleVerifyResult,
    CoverageReport,
    SandboxError,
    VerifyConfig,
    VerifyOutcome,
    probe_candidate_coverage,
    verify_candidate,
    verify_evidence_bundle,
)

EVAL_MODES: Final[frozenset[str]] = frozenset({"full", "intake-only"})


@dataclass(frozen=True)
class EvalConfig:
    """Configuration for a batch ``repro eval`` benchmark run."""

    eval_mode: str = "full"  # "full" | "intake-only"
    driver_name: str = "claude-code"
    explore_config: ExploreConfig = field(default_factory=ExploreConfig)
    verify_config: VerifyConfig = field(default_factory=VerifyConfig)
    strict_auto_resolve: bool = False
    probe_coverage_on_miss: bool = True
    resume: bool = False
    case_filter: tuple[str, ...] = ()
    limit: int | None = None


def _load_existing_results(results_jsonl: Path) -> dict[str, CaseEvalResult]:
    existing: dict[str, CaseEvalResult] = {}
    if not results_jsonl.is_file():
        return existing
    for raw_line in results_jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            doc = jsonutil.loads_strict(line)
        except jsonutil.StrictJsonError:
            continue
        if isinstance(doc, dict) and isinstance(doc.get("case_id"), str):
            existing[doc["case_id"]] = CaseEvalResult.from_dict(doc)
    return existing


def _extract_cost_and_model(audit: dict[str, Any]) -> tuple[float | None, str | None]:
    raw_cost = audit.get("total_cost_usd")
    cost = (
        float(raw_cost)
        if isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool)
        else None
    )
    raw_model = audit.get("model_version")
    model = str(raw_model) if isinstance(raw_model, str) and raw_model.strip() else None
    return cost, model


def _normal_controls_clean(outcome: VerifyOutcome) -> bool:
    evals = outcome.decision.run_evaluations
    if not evals:
        return False
    v_norm = evals.get("vulnerable/normal")
    f_norm = evals.get("fixed/normal")
    return bool(
        isinstance(v_norm, dict)
        and v_norm.get("clean") is True
        and isinstance(f_norm, dict)
        and f_norm.get("clean") is True
    )


def _attribution_hits_changed_paths(
    outcome: VerifyOutcome, changed_paths: set[str]
) -> bool:
    for entry in outcome.decision.attribution.values():
        if not isinstance(entry, dict) or entry.get("ok") is not True:
            continue
        matched = entry.get("matched_repo_path")
        if not changed_paths or (isinstance(matched, str) and matched in changed_paths):
            return True
    return False


def evaluate_case(
    case: BenchmarkCase,
    case_dir: Path,
    *,
    config: EvalConfig,
    driver: AgentDriver,
    resolver_fn: Callable[..., ResolvedCVE] | None = None,
    intake_fn: Callable[..., IntakeBundle] | None = None,
    verify_fn: Callable[..., VerifyOutcome] | None = None,
    bundle_verify_fn: Callable[[Path], BundleVerifyResult] | None = None,
    coverage_fn: Callable[..., CoverageReport] | None = None,
) -> CaseEvalResult:
    """Execute one benchmark case and classify all 7 funnel stages deterministically."""
    _resolve = resolver_fn if resolver_fn is not None else resolve_cve
    _intake = intake_fn if intake_fn is not None else create_intake
    _verify = verify_fn if verify_fn is not None else verify_candidate
    _bundle_verify = (
        bundle_verify_fn if bundle_verify_fn is not None else verify_evidence_bundle
    )
    _coverage = coverage_fn if coverage_fn is not None else probe_candidate_coverage

    t0 = time.monotonic()
    case_dir.mkdir(parents=True, exist_ok=True)
    intake_dir = case_dir / "intake"
    candidate_dir = case_dir / "candidate"
    bundle_dir = case_dir / "bundle"

    # Stage 1: Probe pure CVE auto-resolution (CVE 自动解析率)
    t_intake_start = time.monotonic()
    auto_resolved = False
    resolved_repo: str | None = None
    resolved_fix: str | None = None
    resolved_url: str | None = None
    resolved_license = "CC-BY-4.0"
    resolved_advisory: dict[str, Any] | None = None
    resolve_reason: str | None = None
    resolve_error: str | None = None

    try:
        res = _resolve(case.cve_id)
        auto_resolved = True
        resolved_repo = res.repo_url
        resolved_fix = res.fix_commit
        resolved_url = res.source_url
        resolved_license = res.advisory_license
        resolved_advisory = res.advisory_doc
    except AmbiguousResolutionError as error:
        resolve_reason = "RESOLVE_AMBIGUOUS"
        resolve_error = str(error)
    except (ResolutionError, ValueError, OSError) as error:
        resolve_reason = "RESOLVE_FAILED"
        resolve_error = str(error)

    # Decide repo / fix_commit for Stage 2 intake (honor pinned fallback unless strict).
    use_repo = resolved_repo if auto_resolved else (None if config.strict_auto_resolve else case.repo)
    use_fix = resolved_fix if auto_resolved else (None if config.strict_auto_resolve else case.fix_commit)
    # If benchmark explicitly pins repo/fix_commit/vuln_commit and auto-resolve failed or
    # differs when pinned commits are provided, prefer explicit pinned commit when auto_resolved is False.
    if not auto_resolved and (use_repo is None or use_fix is None):
        elapsed = time.monotonic() - t0
        return CaseEvalResult(
            case_id=case.case_id,
            cve_id=case.cve_id,
            project=case.project,
            build_system=case.build_system,
            entry_level=case.entry_level,
            oracle_kind=case.oracle_kind,
            driver=config.driver_name,
            eval_mode=config.eval_mode,
            cve_auto_resolved=False,
            reason_code=resolve_reason or "RESOLVE_FAILED",
            failure_stage="resolve",
            intake_seconds=time.monotonic() - t_intake_start,
            total_seconds=elapsed,
            error=resolve_error,
        )

    assert use_repo is not None and use_fix is not None

    # Stage 2: Materialize immutable Intake bundle (材料准备率)
    try:
        intake = _intake(
            cve_id=case.cve_id,
            repo=use_repo,
            fix_commit=use_fix,
            vuln_commit=case.vuln_commit,
            out_dir=intake_dir,
            case_id=case.case_id,
            advisory_url=resolved_url,
            advisory_license=resolved_license,
            advisory_doc=resolved_advisory,
        )
    except (IntakeError, ValueError, OSError) as error:
        t_now = time.monotonic()
        return CaseEvalResult(
            case_id=case.case_id,
            cve_id=case.cve_id,
            project=case.project,
            build_system=case.build_system,
            entry_level=case.entry_level,
            oracle_kind=case.oracle_kind,
            driver=config.driver_name,
            eval_mode=config.eval_mode,
            cve_auto_resolved=auto_resolved,
            intake_ok=False,
            reason_code="INTAKE_FAILED",
            failure_stage="intake",
            resolved_repo=use_repo,
            resolved_fix_commit=use_fix,
            intake_seconds=t_now - t_intake_start,
            total_seconds=t_now - t0,
            error=str(error),
        )

    intake_seconds = time.monotonic() - t_intake_start
    if config.eval_mode == "intake-only":
        return CaseEvalResult(
            case_id=case.case_id,
            cve_id=case.cve_id,
            project=case.project,
            build_system=case.build_system,
            entry_level=case.entry_level,
            oracle_kind=case.oracle_kind,
            driver=config.driver_name,
            eval_mode=config.eval_mode,
            cve_auto_resolved=auto_resolved,
            intake_ok=True,
            reason_code="INTAKE_ONLY_OK",
            failure_stage=None,
            resolved_repo=use_repo,
            resolved_fix_commit=intake.repository["fixed_commit"],
            intake_seconds=intake_seconds,
            total_seconds=time.monotonic() - t0,
        )

    # Stage 3 (Stage 1 Exploration): Run AgentDriver
    t_disc_start = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix=f"cve-repro-eval-{case.case_id[:20]}-") as tmp:
            explore_res = driver.run(
                intake_dir, Path(tmp) / "work", candidate_dir, config.explore_config
            )
    except Exception as error:
        t_now = time.monotonic()
        return CaseEvalResult(
            case_id=case.case_id,
            cve_id=case.cve_id,
            project=case.project,
            build_system=case.build_system,
            entry_level=case.entry_level,
            oracle_kind=case.oracle_kind,
            driver=config.driver_name,
            eval_mode=config.eval_mode,
            cve_auto_resolved=auto_resolved,
            intake_ok=True,
            reason_code="DISCOVER_ERROR",
            failure_stage="discover",
            resolved_repo=use_repo,
            resolved_fix_commit=intake.repository["fixed_commit"],
            intake_seconds=intake_seconds,
            discover_seconds=t_now - t_disc_start,
            total_seconds=t_now - t0,
            error=str(error),
        )

    discover_seconds = time.monotonic() - t_disc_start
    cost_usd, model_version = _extract_cost_and_model(explore_res.agent_audit)

    if not explore_res.valid_candidate:
        reason = (
            "DISCOVER_TIMEOUT"
            if explore_res.timed_out
            else (
                "DISCOVER_NO_CANDIDATE"
                if explore_res.validation_error
                and "missing: candidate.json" in explore_res.validation_error
                else "DISCOVER_INVALID_CANDIDATE"
            )
        )
        return CaseEvalResult(
            case_id=case.case_id,
            cve_id=case.cve_id,
            project=case.project,
            build_system=case.build_system,
            entry_level=case.entry_level,
            oracle_kind=case.oracle_kind,
            driver=config.driver_name,
            eval_mode=config.eval_mode,
            cve_auto_resolved=auto_resolved,
            intake_ok=True,
            discover_valid_candidate=False,
            reason_code=reason,
            failure_stage="discover",
            resolved_repo=use_repo,
            resolved_fix_commit=intake.repository["fixed_commit"],
            intake_seconds=intake_seconds,
            discover_seconds=discover_seconds,
            total_seconds=time.monotonic() - t0,
            cost_usd=cost_usd,
            model_version=model_version,
            error=explore_res.validation_error,
        )

    # Stage 4 (Stage 2 Offline Deterministic Verification)
    t_ver_start = time.monotonic()
    try:
        outcome = _verify(candidate_dir, bundle_dir, config=config.verify_config)
    except (SandboxError, ValueError, OSError) as error:
        t_now = time.monotonic()
        return CaseEvalResult(
            case_id=case.case_id,
            cve_id=case.cve_id,
            project=case.project,
            build_system=case.build_system,
            entry_level=case.entry_level,
            oracle_kind=case.oracle_kind,
            driver=config.driver_name,
            eval_mode=config.eval_mode,
            cve_auto_resolved=auto_resolved,
            intake_ok=True,
            discover_valid_candidate=True,
            reason_code="VERIFY_ERROR",
            failure_stage="verify",
            resolved_repo=use_repo,
            resolved_fix_commit=intake.repository["fixed_commit"],
            intake_seconds=intake_seconds,
            discover_seconds=discover_seconds,
            verify_seconds=t_now - t_ver_start,
            total_seconds=t_now - t0,
            cost_usd=cost_usd,
            model_version=model_version,
            error=str(error),
        )

    bundle_check = _bundle_verify(bundle_dir)
    decision = outcome.decision
    comparable = bool(
        outcome.comparability is not None and outcome.comparability.comparable
    )
    two_ver_build_ok = bool(outcome.build_ok and comparable)
    entry_runnable = bool(two_ver_build_ok and _normal_controls_clean(outcome))
    anti_cheat_ok = bool(
        outcome.anti_cheat.ok and decision.reason_code != "ANTI_CHEAT_FAILED"
    )
    reproduced = bool(decision.verdict == "REPRODUCED" and bundle_check.ok)

    changed_paths = set(intake.repository.get("changed_paths", ()))
    patch_reached = False
    if reproduced or _attribution_hits_changed_paths(outcome, changed_paths):
        patch_reached = True
    elif entry_runnable and config.probe_coverage_on_miss:
        try:
            cov = _coverage(
                candidate_dir,
                local=False,
                base_image=config.verify_config.base_image,
                seccomp_path=config.verify_config.seccomp_path,
                build_timeout_seconds=config.verify_config.build_timeout_seconds,
                replay_timeout_seconds=config.verify_config.replay_timeout_seconds,
            )
            patch_reached = bool(cov.ok and cov.reached_patch)
        except Exception:
            patch_reached = False

    verify_seconds = time.monotonic() - t_ver_start

    failure_stage: str | None = None
    reason_code = decision.reason_code
    err_msg: str | None = None
    if not reproduced:
        if decision.verdict == "REPRODUCED" and not bundle_check.ok:
            failure_stage = "bundle"
            reason_code = "BUNDLE_VERIFY_FAILED"
            err_msg = "; ".join(bundle_check.errors)
        elif not outcome.build_ok or not comparable:
            failure_stage = "build"
            err_msg = decision.explanation
        else:
            failure_stage = "verify"
            err_msg = decision.explanation

    return CaseEvalResult(
        case_id=case.case_id,
        cve_id=case.cve_id,
        project=case.project,
        build_system=case.build_system,
        entry_level=case.entry_level,
        oracle_kind=case.oracle_kind,
        driver=config.driver_name,
        eval_mode=config.eval_mode,
        cve_auto_resolved=auto_resolved,
        intake_ok=True,
        build_ok=two_ver_build_ok,
        entry_runnable=entry_runnable,
        patch_reached=patch_reached,
        anti_cheat_ok=anti_cheat_ok,
        reproduced=reproduced,
        discover_valid_candidate=True,
        raw_build_ok=outcome.build_ok,
        comparable=comparable,
        bundle_verified=bundle_check.ok,
        verdict=decision.verdict,
        reason_code=reason_code,
        failure_stage=failure_stage,
        resolved_repo=use_repo,
        resolved_fix_commit=intake.repository["fixed_commit"],
        intake_seconds=intake_seconds,
        discover_seconds=discover_seconds,
        verify_seconds=verify_seconds,
        total_seconds=time.monotonic() - t0,
        cost_usd=cost_usd,
        model_version=model_version,
        error=err_msg,
    )


def run_benchmark_eval(
    benchmark_path: Path,
    out_dir: Path,
    *,
    config: EvalConfig | None = None,
    driver: AgentDriver | None = None,
    resolver_fn: Callable[..., ResolvedCVE] | None = None,
    intake_fn: Callable[..., IntakeBundle] | None = None,
    verify_fn: Callable[..., VerifyOutcome] | None = None,
    bundle_verify_fn: Callable[[Path], BundleVerifyResult] | None = None,
    coverage_fn: Callable[..., CoverageReport] | None = None,
) -> tuple[dict[str, Any], tuple[CaseEvalResult, ...]]:
    """Run a benchmark suite and write ``results.jsonl``, ``summary.json``, and ``report.md``."""
    cfg = config or EvalConfig()
    if cfg.eval_mode not in EVAL_MODES:
        raise ValueError(
            f"invalid eval_mode {cfg.eval_mode!r}; expected one of {sorted(EVAL_MODES)}"
        )

    suite: BenchmarkSuite = load_benchmark_suite(benchmark_path)
    selected: list[BenchmarkCase] = list(suite.cases)
    if cfg.case_filter:
        wanted = set(cfg.case_filter)
        selected = [c for c in selected if c.case_id in wanted or c.cve_id in wanted]
        if not selected:
            raise ValueError(f"no benchmark cases matched filter: {sorted(wanted)}")
    if cfg.limit is not None:
        if cfg.limit <= 0:
            raise ValueError("limit must be a positive integer")
        selected = selected[: cfg.limit]

    out_path = Path(out_dir)
    jsonutil.reject_symlink_ancestors(out_path, label="eval_out_dir")
    out_path.mkdir(parents=True, exist_ok=True)
    root = out_path.resolve()

    (root / "benchmark_snapshot.json").write_text(
        json.dumps(suite.as_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    results_jsonl = root / "results.jsonl"
    existing_map = _load_existing_results(results_jsonl) if cfg.resume else {}
    if not cfg.resume and results_jsonl.exists():
        results_jsonl.unlink()

    resolved_driver = driver if driver is not None else get_driver(cfg.driver_name)

    ordered_results: list[CaseEvalResult] = []
    for case in selected:
        if cfg.resume and case.case_id in existing_map:
            ordered_results.append(existing_map[case.case_id])
            continue

        case_dir = root / "cases" / case.case_id
        res = evaluate_case(
            case,
            case_dir,
            config=cfg,
            driver=resolved_driver,
            resolver_fn=resolver_fn,
            intake_fn=intake_fn,
            verify_fn=verify_fn,
            bundle_verify_fn=bundle_verify_fn,
            coverage_fn=coverage_fn,
        )
        ordered_results.append(res)
        (case_dir / "case_result.json").write_text(
            json.dumps(res.as_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        with results_jsonl.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(res.as_dict(), ensure_ascii=False) + "\n")

        # Update summary.json and report.md incrementally so partial runs stay inspectable.
        partial_summary = aggregate_eval_summary(
            suite, ordered_results, eval_mode=cfg.eval_mode, driver=cfg.driver_name
        )
        (root / "summary.json").write_text(
            json.dumps(partial_summary, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        (root / "report.md").write_text(
            render_eval_markdown(partial_summary, ordered_results), encoding="utf-8"
        )

    final_summary = aggregate_eval_summary(
        suite, ordered_results, eval_mode=cfg.eval_mode, driver=cfg.driver_name
    )
    (root / "summary.json").write_text(
        json.dumps(final_summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (root / "report.md").write_text(
        render_eval_markdown(final_summary, ordered_results), encoding="utf-8"
    )
    return final_summary, tuple(ordered_results)
