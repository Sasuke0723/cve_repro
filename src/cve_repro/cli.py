"""CLI entry point for ``repro``."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile

from cve_repro import __version__, jsonutil
from cve_repro.candidate import CandidateBundleError, load_candidate_bundle
from cve_repro.discover import (
    DEFAULT_EXPLORE_IMAGE,
    ExploreConfig,
    get_driver,
    list_drivers,
)
from cve_repro.eval import (
    BenchmarkError,
    EvalConfig,
    compare_eval_summaries,
    run_benchmark_eval,
)
from cve_repro.intake import IntakeError, ResolutionError, create_intake
from cve_repro.verify import (
    DEFAULT_VERIFY_IMAGE,
    SandboxError,
    VerifyConfig,
    verify_candidate,
    verify_evidence_bundle,
)


def _print_json(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _cmd_intake(args: argparse.Namespace) -> int:
    try:
        intake = create_intake(
            cve_id=args.cve,
            repo=args.repo,
            fix_commit=args.fix_commit,
            vuln_commit=args.vuln_commit,
            out_dir=args.out,
            case_id=args.case_id,
            advisory_file=args.advisory_file,
            advisory_url=args.advisory_url,
        )
    except IntakeError as error:
        payload: dict[str, object] = {"ok": False, "error": str(error)}
        cause = error.__cause__
        if isinstance(cause, ResolutionError):
            if cause.candidates:
                payload["candidates"] = [c.as_dict() for c in cause.candidates]
            if cause.references:
                payload["references"] = list(cause.references)
        _print_json(payload)
        return 2
    _print_json(
        {
            "ok": True,
            "cve_id": intake.cve_id,
            "case_id": intake.case_id,
            "out_dir": str(intake.root_dir),
            "vulnerable_commit": intake.repository["vulnerable_commit"],
            "fixed_commit": intake.repository["fixed_commit"],
            "changed_paths": intake.repository.get("changed_paths", []),
            "build_hints": list(intake.build_hints),
            "digest": intake.digest,
        }
    )
    return 0


def _cmd_discover(args: argparse.Namespace) -> int:
    config = ExploreConfig(
        image=args.explore_image,
        max_turns=args.max_turns,
        max_budget_usd=args.max_budget_usd,
        timeout_seconds=args.timeout,
        offline_explore=args.offline_explore,
        model=args.model,
        skill_dir=args.skill_dir,
        mcp_config=args.mcp_config,
    )
    try:
        driver = get_driver(args.driver)
        if args.work_dir is not None:
            result = driver.run(args.intake_dir, args.work_dir, args.out, config)
        else:
            with tempfile.TemporaryDirectory(prefix="cve-repro-discover-") as tmp:
                result = driver.run(
                    args.intake_dir, Path(tmp) / "work", args.out, config
                )
    except (IntakeError, FileNotFoundError, RuntimeError, ValueError) as error:
        _print_json({"ok": False, "error": str(error)})
        return 2
    _print_json({"ok": result.valid_candidate, **result.as_dict()})
    return 0 if result.valid_candidate else 1


def _cmd_validate_candidate(args: argparse.Namespace) -> int:
    try:
        bundle = load_candidate_bundle(args.bundle_dir)
    except CandidateBundleError as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=False))
        return 2
    _print_json(
        {
            "ok": True,
            "cve_id": bundle.cve_id,
            "case_id": bundle.case_id,
            "mode": bundle.mode,
            "entry_level": bundle.entry_level,
            "digest": bundle.digest,
        }
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    config = VerifyConfig(
        base_image=args.verify_image,
        seccomp_path=args.seccomp,
        build_timeout_seconds=args.build_timeout,
        replay_timeout_seconds=args.replay_timeout,
    )
    try:
        outcome = verify_candidate(args.candidate_dir, args.out, config=config)
    except (CandidateBundleError, SandboxError, ValueError) as error:
        _print_json({"ok": False, "error": str(error)})
        return 2
    decision = outcome.decision
    _print_json(
        {
            "ok": decision.verdict == "REPRODUCED",
            "verdict": decision.verdict,
            "reason_code": decision.reason_code,
            "explanation": decision.explanation,
            "bundle_dir": str(outcome.bundle_dir),
            "build_ok": outcome.build_ok,
            "comparable": (
                outcome.comparability.comparable
                if outcome.comparability is not None
                else False
            ),
            "timing": {k: round(v, 4) for k, v in outcome.timing.items()},
        }
    )
    return 0 if decision.verdict == "REPRODUCED" else 1


def _cmd_verify_bundle(args: argparse.Namespace) -> int:
    result = verify_evidence_bundle(args.bundle_dir)
    _print_json(result.as_dict())
    return 0 if result.ok else 2


def _cmd_run(args: argparse.Namespace) -> int:
    run_dir = Path(args.out)
    run_dir.mkdir(parents=True, exist_ok=True)
    intake_dir = run_dir / "intake"
    candidate_dir = run_dir / "candidate"
    bundle_dir = run_dir / "bundle"

    try:
        intake = create_intake(
            cve_id=args.cve,
            repo=args.repo,
            fix_commit=args.fix_commit,
            vuln_commit=args.vuln_commit,
            out_dir=intake_dir,
            case_id=args.case_id,
            advisory_file=args.advisory_file,
            advisory_url=args.advisory_url,
        )
    except IntakeError as error:
        payload: dict[str, object] = {
            "ok": False,
            "stage": "intake",
            "error": str(error),
        }
        cause = error.__cause__
        if isinstance(cause, ResolutionError):
            if cause.candidates:
                payload["candidates"] = [c.as_dict() for c in cause.candidates]
            if cause.references:
                payload["references"] = list(cause.references)
        _print_json(payload)
        return 2

    explore_config = ExploreConfig(
        image=args.explore_image,
        max_turns=args.max_turns,
        max_budget_usd=args.max_budget_usd,
        timeout_seconds=args.timeout,
        offline_explore=args.offline_explore,
        model=args.model,
        skill_dir=args.skill_dir,
        mcp_config=args.mcp_config,
    )
    try:
        driver = get_driver(args.driver)
        with tempfile.TemporaryDirectory(prefix="cve-repro-run-work-") as tmp:
            explore_result = driver.run(
                intake_dir, Path(tmp) / "work", candidate_dir, explore_config
            )
    except (IntakeError, FileNotFoundError, RuntimeError, ValueError) as error:
        _print_json({"ok": False, "stage": "discover", "error": str(error)})
        return 2

    if not explore_result.valid_candidate:
        _print_json(
            {
                "ok": False,
                "stage": "discover",
                "cve_id": intake.cve_id,
                "intake_dir": str(intake_dir.resolve()),
                "candidate_dir": str(candidate_dir.resolve()),
                "validation_error": explore_result.validation_error,
                "agent_audit": explore_result.agent_audit,
            }
        )
        return 1

    verify_config = VerifyConfig(
        base_image=args.verify_image,
        seccomp_path=args.seccomp,
        build_timeout_seconds=args.build_timeout,
        replay_timeout_seconds=args.replay_timeout,
    )
    try:
        outcome = verify_candidate(candidate_dir, bundle_dir, config=verify_config)
    except (CandidateBundleError, SandboxError, ValueError) as error:
        _print_json({"ok": False, "stage": "verify", "error": str(error)})
        return 2

    bundle_check = verify_evidence_bundle(bundle_dir)
    decision = outcome.decision
    ok = decision.verdict == "REPRODUCED" and bundle_check.ok
    _print_json(
        {
            "ok": ok,
            "cve_id": intake.cve_id,
            "case_id": intake.case_id,
            "verdict": decision.verdict,
            "reason_code": decision.reason_code,
            "explanation": decision.explanation,
            "bundle_verified": bundle_check.ok,
            "bundle_verify_errors": list(bundle_check.errors),
            "intake_dir": str(intake_dir.resolve()),
            "candidate_dir": str(candidate_dir.resolve()),
            "bundle_dir": str(bundle_dir.resolve()),
            "agent_audit": explore_result.agent_audit,
            "timing": {k: round(v, 4) for k, v in outcome.timing.items()},
        }
    )
    return 0 if ok else 1


def _cmd_eval(args: argparse.Namespace) -> int:
    explore_config = ExploreConfig(
        image=args.explore_image,
        max_turns=args.max_turns,
        max_budget_usd=args.max_budget_usd,
        timeout_seconds=args.timeout,
        offline_explore=args.offline_explore,
        model=args.model,
        skill_dir=args.skill_dir,
        mcp_config=args.mcp_config,
    )
    verify_config = VerifyConfig(
        base_image=args.verify_image,
        seccomp_path=args.seccomp,
        build_timeout_seconds=args.build_timeout,
        replay_timeout_seconds=args.replay_timeout,
    )
    eval_config = EvalConfig(
        eval_mode=args.mode,
        driver_name=args.driver,
        explore_config=explore_config,
        verify_config=verify_config,
        strict_auto_resolve=args.strict_auto_resolve,
        probe_coverage_on_miss=not args.no_coverage_probe,
        resume=args.resume,
        case_filter=tuple(args.case or ()),
        limit=args.limit,
    )
    try:
        summary, _results = run_benchmark_eval(
            args.benchmark, args.out, config=eval_config
        )
    except (BenchmarkError, ValueError, OSError) as error:
        _print_json({"ok": False, "error": str(error)})
        return 2

    output: dict[str, object] = {
        "ok": True,
        "out_dir": str(Path(args.out).resolve()),
        "summary_path": str((Path(args.out) / "summary.json").resolve()),
        "report_path": str((Path(args.out) / "report.md").resolve()),
        "summary": summary,
    }
    if args.compare is not None:
        try:
            baseline = jsonutil.loads_strict(Path(args.compare).read_bytes())
            if not isinstance(baseline, dict):
                raise ValueError("baseline summary.json must be a JSON object")
            output["comparison"] = compare_eval_summaries(baseline, summary)
        except (jsonutil.StrictJsonError, ValueError, OSError) as error:
            _print_json({"ok": False, "error": f"compare failed: {error}"})
            return 2

    _print_json(output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repro",
        description="Minimal CVE auto-reproduction (Claude Code) and offline verifier",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # intake
    intake_p = sub.add_parser(
        "intake",
        help="Pin official repo.bundle, fix.patch, advisory.json, and intake.json",
    )
    intake_p.add_argument("--cve", required=True, help="CVE ID (e.g. CVE-2019-13224)")
    intake_p.add_argument(
        "--repo",
        default=None,
        help="Optional repository HTTPS URL or local path (auto-resolved from CVE if omitted)",
    )
    intake_p.add_argument(
        "--fix-commit",
        default=None,
        help="Optional commit SHA/ref containing the fix (auto-resolved from CVE if omitted)",
    )
    intake_p.add_argument(
        "--vuln-commit",
        default=None,
        help="Vulnerable commit SHA/ref (defaults to <fix-commit>^1)",
    )
    intake_p.add_argument("--case-id", default=None, help="Optional case identifier")
    intake_p.add_argument(
        "--advisory-file",
        type=Path,
        default=None,
        help="Optional local JSON advisory snapshot to embed",
    )
    intake_p.add_argument(
        "--advisory-url",
        default=None,
        help="HTTPS advisory source URL (defaults to OSV URL for CVE)",
    )
    intake_p.add_argument("--out", type=Path, required=True, help="Output intake dir")
    intake_p.set_defaults(func=_cmd_intake)

    # discover
    disc_p = sub.add_parser(
        "discover",
        help="Run Stage 1 exploration inside a disposable container",
    )
    disc_p.add_argument("intake_dir", type=Path)
    disc_p.add_argument("--out", type=Path, required=True, help="Output candidate dir")
    disc_p.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Optional persistent exploration work dir (default: disposable temp dir)",
    )
    disc_p.add_argument("--driver", choices=list_drivers(), default="claude-code")
    disc_p.add_argument("--explore-image", default=DEFAULT_EXPLORE_IMAGE)
    disc_p.add_argument("--max-turns", type=int, default=60)
    disc_p.add_argument("--max-budget-usd", type=float, default=5.0)
    disc_p.add_argument("--timeout", type=int, default=900)
    disc_p.add_argument("--offline-explore", action="store_true")
    disc_p.add_argument("--model", default=None)
    disc_p.add_argument("--skill-dir", type=Path, default=None)
    disc_p.add_argument(
        "--mcp-config",
        type=Path,
        default=None,
        help="Optional MCP servers JSON config mounted read-only into Stage 1 container",
    )
    disc_p.set_defaults(func=_cmd_discover)

    # validate-candidate
    validate = sub.add_parser(
        "validate-candidate",
        help="Validate a Stage 1 CandidateBundle directory (fail-closed)",
    )
    validate.add_argument("bundle_dir", type=Path)
    validate.set_defaults(func=_cmd_validate_candidate)

    # verify
    verify_p = sub.add_parser(
        "verify",
        help="Run Stage 2 offline isolated two-version verification and emit evidence bundle",
    )
    verify_p.add_argument("candidate_dir", type=Path)
    verify_p.add_argument("--out", type=Path, required=True, help="Output bundle dir")
    verify_p.add_argument("--verify-image", default=DEFAULT_VERIFY_IMAGE)
    verify_p.add_argument("--seccomp", type=Path, default=None)
    verify_p.add_argument("--build-timeout", type=float, default=300.0)
    verify_p.add_argument("--replay-timeout", type=float, default=30.0)
    verify_p.set_defaults(func=_cmd_verify)

    # verify-bundle
    vb_p = sub.add_parser(
        "verify-bundle",
        help="Offline verify manifest.json digests, symlinks, and report.json consistency",
    )
    vb_p.add_argument("bundle_dir", type=Path)
    vb_p.set_defaults(func=_cmd_verify_bundle)

    # run
    run_p = sub.add_parser(
        "run",
        help="Run full end-to-end pipeline: intake -> discover -> verify -> verify-bundle",
    )
    run_p.add_argument("--cve", required=True)
    run_p.add_argument("--repo", default=None)
    run_p.add_argument("--fix-commit", default=None)
    run_p.add_argument("--vuln-commit", default=None)
    run_p.add_argument("--case-id", default=None)
    run_p.add_argument("--advisory-file", type=Path, default=None)
    run_p.add_argument("--advisory-url", default=None)
    run_p.add_argument("--out", type=Path, required=True, help="Run output directory")
    run_p.add_argument("--driver", choices=list_drivers(), default="claude-code")
    run_p.add_argument("--explore-image", default=DEFAULT_EXPLORE_IMAGE)
    run_p.add_argument("--verify-image", default=DEFAULT_VERIFY_IMAGE)
    run_p.add_argument("--seccomp", type=Path, default=None)
    run_p.add_argument("--max-turns", type=int, default=60)
    run_p.add_argument("--max-budget-usd", type=float, default=5.0)
    run_p.add_argument("--timeout", type=int, default=900)
    run_p.add_argument("--offline-explore", action="store_true")
    run_p.add_argument("--model", default=None)
    run_p.add_argument("--skill-dir", type=Path, default=None)
    run_p.add_argument("--mcp-config", type=Path, default=None)
    run_p.add_argument("--build-timeout", type=float, default=300.0)
    run_p.add_argument("--replay-timeout", type=float, default=30.0)
    run_p.set_defaults(func=_cmd_run)

    # eval
    eval_p = sub.add_parser(
        "eval",
        help="Batch-evaluate a benchmark JSON suite and emit 7-stage funnel reports",
    )
    eval_p.add_argument("benchmark", type=Path, help="Path to benchmark.json")
    eval_p.add_argument("--out", type=Path, required=True, help="Eval output directory")
    eval_p.add_argument(
        "--mode",
        choices=("full", "intake-only"),
        default="full",
        help="full (intake -> discover -> verify) or intake-only (resolve + intake dry run)",
    )
    eval_p.add_argument("--driver", choices=list_drivers(), default="claude-code")
    eval_p.add_argument("--explore-image", default=DEFAULT_EXPLORE_IMAGE)
    eval_p.add_argument("--verify-image", default=DEFAULT_VERIFY_IMAGE)
    eval_p.add_argument("--seccomp", type=Path, default=None)
    eval_p.add_argument("--max-turns", type=int, default=60)
    eval_p.add_argument("--max-budget-usd", type=float, default=5.0)
    eval_p.add_argument("--timeout", type=int, default=900)
    eval_p.add_argument("--offline-explore", action="store_true")
    eval_p.add_argument("--model", default=None)
    eval_p.add_argument("--skill-dir", type=Path, default=None)
    eval_p.add_argument("--mcp-config", type=Path, default=None)
    eval_p.add_argument("--build-timeout", type=float, default=300.0)
    eval_p.add_argument("--replay-timeout", type=float, default=30.0)
    eval_p.add_argument(
        "--strict-auto-resolve",
        action="store_true",
        help="Fail a case immediately if --cve alone cannot auto-resolve without benchmark fallbacks",
    )
    eval_p.add_argument(
        "--no-coverage-probe",
        action="store_true",
        help="Skip llvm-cov probe on runnable non-reproduced cases",
    )
    eval_p.add_argument(
        "--resume",
        action="store_true",
        help="Resume from existing <out>/results.jsonl and skip already-evaluated cases",
    )
    eval_p.add_argument(
        "--case",
        action="append",
        default=None,
        help="Filter to specific case_id or CVE ID (repeatable)",
    )
    eval_p.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Evaluate only the first N selected cases",
    )
    eval_p.add_argument(
        "--compare",
        type=Path,
        default=None,
        help="Optional baseline summary.json path for side-by-side funnel & cost comparison",
    )
    eval_p.set_defaults(func=_cmd_eval)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
