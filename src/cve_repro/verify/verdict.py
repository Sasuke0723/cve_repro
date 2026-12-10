"""Deterministic 6-replay verdict engine (§5.5)."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from cve_repro.verify.anti_cheat import AttributionResult, check_stack_attribution
from cve_repro.verify.oracles import (
    DEFAULT_TIMEOUT_DIFF_MAX_FIXED_SECONDS,
    OracleEvaluation,
    evaluate_oracle,
    is_clean_run,
)

REQUIRED_RUN_KEYS: Final[tuple[tuple[str, str], ...]] = (
    ("vulnerable", "normal"),
    ("vulnerable", "candidate_1"),
    ("vulnerable", "candidate_2"),
    ("fixed", "normal"),
    ("fixed", "candidate_1"),
    ("fixed", "candidate_2"),
)


@dataclass(frozen=True)
class ReplayRecord:
    """Observed outcome of a single isolated replay container execution."""

    version: str  # "vulnerable" | "fixed"
    slot: str  # "normal" | "candidate_1" | "candidate_2"
    exit_code: int | None
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    oom_killed: bool = False
    log_truncated: bool = False
    error: str | None = None

    @property
    def key(self) -> tuple[str, str]:
        return (self.version, self.slot)

    def meta_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "slot": self.slot,
            "exit_code": self.exit_code,
            "duration_seconds": round(self.duration_seconds, 6),
            "timed_out": self.timed_out,
            "oom_killed": self.oom_killed,
            "log_truncated": self.log_truncated,
            "error": self.error,
        }


@dataclass(frozen=True)
class VerdictDecision:
    """Final deterministic verdict following the §5.5 priority order."""

    verdict: str  # "REPRODUCED" | "NOT_REPRODUCED" | "INCONCLUSIVE"
    reason_code: str
    explanation: str
    run_evaluations: dict[str, dict[str, Any]]
    attribution: dict[str, dict[str, Any]]

    def as_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "explanation": self.explanation,
            "run_evaluations": self.run_evaluations,
            "attribution": self.attribution,
        }


def compute_verdict(
    *,
    oracle_spec: Mapping[str, Any],
    runs: Sequence[ReplayRecord],
    repo_paths: Collection[str],
    harness_path: str | None = None,
    build_ok: bool = True,
    build_error: str | None = None,
    comparable: bool = True,
    comparability_reason: str = "",
    anti_cheat_ok: bool = True,
    anti_cheat_violations: Sequence[str] = (),
) -> VerdictDecision:
    """Compute the authoritative verdict strictly following §5.5 priority rules."""
    run_map: dict[tuple[str, str], ReplayRecord] = {r.key: r for r in runs}
    eval_summary: dict[str, dict[str, Any]] = {}
    attribution_summary: dict[str, dict[str, Any]] = {}

    def finish(verdict: str, reason_code: str, explanation: str) -> VerdictDecision:
        return VerdictDecision(
            verdict=verdict,
            reason_code=reason_code,
            explanation=explanation,
            run_evaluations=eval_summary,
            attribution=attribution_summary,
        )

    # Priority 1: Build failure, non-comparable builds, static anti-cheat failure,
    # missing replays, collection errors, or truncated critical logs.
    if not anti_cheat_ok:
        detail = "; ".join(anti_cheat_violations) or "static anti-cheat check failed"
        return finish("INCONCLUSIVE", "ANTI_CHEAT_FAILED", detail)
    if not build_ok:
        return finish(
            "INCONCLUSIVE", "BUILD_FAILED", build_error or "two-version build failed"
        )
    if not comparable:
        return finish(
            "INCONCLUSIVE",
            "NOT_COMPARABLE",
            comparability_reason or "vulnerable and fixed compile flags are not comparable",
        )

    missing_keys = [k for k in REQUIRED_RUN_KEYS if k not in run_map]
    if missing_keys:
        labels = ", ".join(f"{v}/{s}" for v, s in missing_keys)
        return finish(
            "INCONCLUSIVE", "EVIDENCE_INCOMPLETE", f"missing required replay(s): {labels}"
        )

    for key in REQUIRED_RUN_KEYS:
        rec = run_map[key]
        label = f"{rec.version}/{rec.slot}"
        if rec.error:
            return finish(
                "INCONCLUSIVE",
                "EVIDENCE_INCOMPLETE",
                f"replay collection error in {label}: {rec.error}",
            )
        if rec.log_truncated:
            return finish(
                "INCONCLUSIVE",
                "EVIDENCE_INCOMPLETE",
                f"replay output truncated in {label}",
            )

    # Evaluate every run once up front so run_evaluations is always populated cleanly.
    oracle_kind = str(oracle_spec.get("kind", ""))
    evals: dict[tuple[str, str], OracleEvaluation] = {}
    clean_checks: dict[tuple[str, str], tuple[bool, str]] = {}
    for key in REQUIRED_RUN_KEYS:
        rec = run_map[key]
        label = f"{rec.version}/{rec.slot}"
        role = "normal" if rec.slot == "normal" else "candidate_clean"
        clean_ok, clean_reason = is_clean_run(
            oracle_spec,
            role=role,
            exit_code=rec.exit_code,
            stdout=rec.stdout,
            stderr=rec.stderr,
            timed_out=rec.timed_out,
            oom_killed=rec.oom_killed,
        )
        ev = evaluate_oracle(
            oracle_spec,
            exit_code=rec.exit_code,
            stdout=rec.stdout,
            stderr=rec.stderr,
            timed_out=rec.timed_out,
        )
        clean_checks[key] = (clean_ok, clean_reason)
        evals[key] = ev
        eval_summary[label] = {
            **rec.meta_dict(),
            "clean": clean_ok,
            "clean_reason": clean_reason,
            "oracle": ev.as_dict(),
        }

    # Priority 2: OOM / resource limits or unexpected timeout.
    for key in REQUIRED_RUN_KEYS:
        rec = run_map[key]
        label = f"{rec.version}/{rec.slot}"
        if rec.oom_killed:
            return finish(
                "INCONCLUSIVE",
                "RESOURCE_LIMITED",
                f"replay {label} exceeded container memory/resource limits",
            )
        allow_timeout = (
            oracle_kind == "timeout_diff"
            and rec.version == "vulnerable"
            and rec.slot in ("candidate_1", "candidate_2")
        )
        if rec.timed_out and not allow_timeout:
            return finish(
                "INCONCLUSIVE", "TIMEOUT", f"replay {label} timed out"
            )

    # Priority 3: Control (`normal`) runs must exit cleanly on both versions.
    for version in ("vulnerable", "fixed"):
        clean_ok, clean_reason = clean_checks[(version, "normal")]
        if not clean_ok:
            return finish(
                "INCONCLUSIVE",
                "CONTROL_FAILED",
                f"{version}/normal control failed: {clean_reason}",
            )

    # Priority 4: Fixed version must remain clean on both candidate replays.
    max_fixed_seconds = float(
        oracle_spec.get("max_fixed_seconds", DEFAULT_TIMEOUT_DIFF_MAX_FIXED_SECONDS)
    )
    for slot in ("candidate_1", "candidate_2"):
        key = ("fixed", slot)
        rec = run_map[key]
        if evals[key].matched:
            return finish(
                "INCONCLUSIVE",
                "FIXED_STILL_VULNERABLE",
                f"fixed/{slot} still matched vulnerability oracle",
            )
        clean_ok, clean_reason = clean_checks[key]
        if not clean_ok:
            return finish(
                "INCONCLUSIVE",
                "OTHER_CRASH",
                f"fixed/{slot} was not clean: {clean_reason}",
            )
        if oracle_kind == "timeout_diff" and rec.duration_seconds > max_fixed_seconds:
            return finish(
                "INCONCLUSIVE",
                "FIXED_STILL_VULNERABLE",
                (
                    f"fixed/{slot} took {rec.duration_seconds:.3f}s, exceeding "
                    f"timeout_diff threshold {max_fixed_seconds:.3f}s"
                ),
            )

    # Priority 5 & 6: Vulnerable candidate_1 and candidate_2 consistency + attribution.
    v1_key = ("vulnerable", "candidate_1")
    v2_key = ("vulnerable", "candidate_2")
    v1_eval, v2_eval = evals[v1_key], evals[v2_key]
    v1_clean, _ = clean_checks[v1_key]
    v2_clean, _ = clean_checks[v2_key]

    if v1_eval.matched != v2_eval.matched or v1_clean != v2_clean:
        return finish(
            "INCONCLUSIVE",
            "INTERMITTENT",
            "vulnerable candidate_1 and candidate_2 produced inconsistent results",
        )

    if v1_eval.matched and v2_eval.matched:
        if v1_eval.requires_attribution or v2_eval.requires_attribution:
            attrs: dict[str, AttributionResult] = {}
            for slot, ev in (("candidate_1", v1_eval), ("candidate_2", v2_eval)):
                attr = check_stack_attribution(
                    ev.frames, repo_paths=repo_paths, harness_path=harness_path
                )
                attrs[slot] = attr
                attribution_summary[f"vulnerable/{slot}"] = attr.as_dict()
            for slot in ("candidate_1", "candidate_2"):
                if not attrs[slot].ok:
                    return finish(
                        "INCONCLUSIVE",
                        "ANTI_CHEAT_FAILED",
                        f"vulnerable/{slot} failed stack attribution: {attrs[slot].reason}",
                    )
        return finish(
            "REPRODUCED",
            "ORACLE_MATCHED",
            "vulnerable 2/2 matched target oracle with valid repository attribution and fixed 2/2 exited cleanly",
        )

    # Priority 7: Both vulnerable candidate runs clean (and fixed already verified clean).
    if v1_clean and v2_clean:
        return finish(
            "NOT_REPRODUCED",
            "CANDIDATE_CLEAN",
            "candidate input exited cleanly on both vulnerable and fixed versions",
        )

    # Priority 8: Any remaining non-clean vulnerable behavior (different crash/signature).
    return finish(
        "INCONCLUSIVE",
        "OTHER_CRASH",
        f"vulnerable candidate did not match expected oracle ({v1_eval.reason})",
    )
