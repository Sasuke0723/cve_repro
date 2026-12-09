"""CLI entry point for ``repro``."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from cve_repro import __version__
from cve_repro.candidate import CandidateBundleError, load_candidate_bundle


def _cmd_validate_candidate(args: argparse.Namespace) -> int:
    try:
        bundle = load_candidate_bundle(args.bundle_dir)
    except CandidateBundleError as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=False))
        return 2
    print(
        json.dumps(
            {
                "ok": True,
                "cve_id": bundle.cve_id,
                "case_id": bundle.case_id,
                "mode": bundle.mode,
                "entry_level": bundle.entry_level,
                "digest": bundle.digest,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repro",
        description="Minimal CVE auto-reproduction (Claude Code) and offline verifier",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser(
        "validate-candidate",
        help="Validate a Stage 1 CandidateBundle directory (fail-closed)",
    )
    validate.add_argument("bundle_dir", type=Path)
    validate.set_defaults(func=_cmd_validate_candidate)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
