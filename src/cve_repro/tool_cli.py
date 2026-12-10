"""Stage 1 helper CLI (``repro-tool``) providing Stage-2-faithful self-checks (§4)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

from cve_repro import __version__
from cve_repro.candidate import CandidateBundleError
from cve_repro.verify.coverage import probe_candidate_coverage
from cve_repro.verify.sandbox import DEFAULT_VERIFY_IMAGE, SandboxError
from cve_repro.verify.verifier import VerifyConfig, quick_check_candidate


def _default_local_mode() -> bool:
    return (
        os.environ.get("CVE_REPRO_IN_CONTAINER") == "1"
        or Path("/.dockerenv").exists()
    )


def _cmd_check(args: argparse.Namespace) -> int:
    use_local = (
        True
        if args.local
        else (False if args.docker else _default_local_mode())
    )
    config = VerifyConfig(
        base_image=args.verify_image,
        build_timeout_seconds=args.build_timeout,
        replay_timeout_seconds=args.replay_timeout,
    )
    try:
        outcome = quick_check_candidate(
            args.candidate_dir, local=use_local, config=config
        )
    except (CandidateBundleError, SandboxError, ValueError) as error:
        print(json.dumps({"ok": False, "stage": "validate", "error": str(error)}, ensure_ascii=False, indent=2))
        return 2

    decision = outcome.decision
    payload: dict[str, Any] = {
        "ok": decision.verdict == "REPRODUCED",
        "mode": "local" if use_local else "docker",
        "verdict": decision.verdict,
        "reason_code": decision.reason_code,
        "explanation": decision.explanation,
        "build_ok": outcome.build_ok,
        "comparable": (
            outcome.comparability.comparable if outcome.comparability is not None else False
        ),
        "comparability_reason": (
            outcome.comparability.reason if outcome.comparability is not None else ""
        ),
        "anti_cheat": outcome.anti_cheat.as_dict(),
        "attribution": decision.attribution,
        "runs": decision.run_evaluations,
        "timing": {k: round(v, 4) for k, v in outcome.timing.items()},
    }
    if not outcome.build_ok:
        payload["build_log_tails"] = {
            ver: log[-3000:] for ver, log in outcome.build_logs.items() if log
        }
    elif decision.verdict != "REPRODUCED":
        payload["replay_stderr_tails"] = {
            f"{rec.version}/{rec.slot}": rec.stderr[-2000:]
            for rec in outcome.runs
            if rec.slot != "candidate_2" and rec.stderr
        }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if decision.verdict == "REPRODUCED" else 1


def _cmd_coverage(args: argparse.Namespace) -> int:
    use_local = (
        True
        if args.local
        else (False if args.docker else _default_local_mode())
    )
    try:
        report = probe_candidate_coverage(
            args.candidate_dir,
            input_path=args.input,
            local=use_local,
            base_image=args.verify_image,
            build_timeout_seconds=args.build_timeout,
            replay_timeout_seconds=args.replay_timeout,
        )
    except (CandidateBundleError, SandboxError, ValueError) as error:
        print(
            json.dumps(
                {"ok": False, "stage": "validate", "error": str(error)},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 2
    print(json.dumps(report.as_dict(), ensure_ascii=False, indent=2))
    if not report.ok:
        return 2
    return 0 if report.reached_patch else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repro-tool",
        description="Deterministic self-check and coverage helper for Stage 1 exploration",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser(
        "check",
        help="Validate candidate, rebuild pristine trees, scan anti-cheat, and run 1-round diff check",
    )
    check.add_argument("candidate_dir", type=Path)
    mode_group = check.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--local",
        action="store_true",
        help="Run build and replay locally in-process (for inside exploration container)",
    )
    mode_group.add_argument(
        "--docker",
        action="store_true",
        help="Run build and replay inside Stage 2 offline Docker containers",
    )
    check.add_argument("--verify-image", default=DEFAULT_VERIFY_IMAGE)
    check.add_argument("--build-timeout", type=float, default=300.0)
    check.add_argument("--replay-timeout", type=float, default=30.0)
    check.set_defaults(func=_cmd_check)

    cov = sub.add_parser(
        "coverage",
        help="Check via llvm-cov whether an input reaches fix.patch functions and lines",
    )
    cov.add_argument("candidate_dir", type=Path)
    cov.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional input file to trace (defaults to candidate/seed/normal input)",
    )
    cov_mode = cov.add_mutually_exclusive_group()
    cov_mode.add_argument("--local", action="store_true")
    cov_mode.add_argument("--docker", action="store_true")
    cov.add_argument("--verify-image", default=DEFAULT_VERIFY_IMAGE)
    cov.add_argument("--build-timeout", type=float, default=300.0)
    cov.add_argument("--replay-timeout", type=float, default=30.0)
    cov.set_defaults(func=_cmd_coverage)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
