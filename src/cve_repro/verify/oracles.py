"""Pluggable differential Oracle evaluation (Phase 1: ASan; extensible for Phase 2)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import re
from typing import Any, Final

from cve_repro.verify.anti_cheat import first_attribution_frame
from cve_repro.verify.asan import (
    ASanFrame,
    ASanSignature,
    has_asan_diagnostic,
    parse_asan,
    parse_asan_frames,
    signature_matches,
)

_ANY_SANITIZER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:ERROR|SUMMARY):\s*(?:AddressSanitizer|LeakSanitizer|ThreadSanitizer|"
    r"MemorySanitizer|UndefinedBehaviorSanitizer):|"
    r"WARNING:\s*ThreadSanitizer:|"
    r":\d+:\d+:\s*runtime error:"
)


@dataclass(frozen=True)
class OracleEvaluation:
    """Structured result of evaluating one replay run against an Oracle spec."""

    kind: str
    matched: bool
    has_diagnostic: bool
    observed_signature: dict[str, Any] | None
    frames: tuple[ASanFrame, ...]
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "matched": self.matched,
            "has_diagnostic": self.has_diagnostic,
            "observed_signature": self.observed_signature,
            "frame_count": len(self.frames),
            "reason": self.reason,
        }


def has_any_sanitizer_diagnostic(stdout: str, stderr: str) -> bool:
    """Return True if either stream contains any sanitizer diagnostic banner."""
    return bool(
        has_asan_diagnostic(stderr)
        or has_asan_diagnostic(stdout)
        or _ANY_SANITIZER_RE.search(stderr)
        or _ANY_SANITIZER_RE.search(stdout)
    )


def _evaluate_asan(
    oracle_spec: Mapping[str, Any],
    *,
    exit_code: int | None,
    stdout: str,
    stderr: str,
    timed_out: bool,
) -> OracleEvaluation:
    combined = stderr if has_asan_diagnostic(stderr) else f"{stderr}\n{stdout}"
    has_diag = has_any_sanitizer_diagnostic(stdout, stderr)
    if timed_out:
        return OracleEvaluation(
            kind="asan",
            matched=False,
            has_diagnostic=has_diag,
            observed_signature=None,
            frames=(),
            reason="run timed out",
        )
    if not has_asan_diagnostic(combined):
        return OracleEvaluation(
            kind="asan",
            matched=False,
            has_diagnostic=has_diag,
            observed_signature=None,
            frames=(),
            reason="no AddressSanitizer diagnostic observed",
        )

    primary_sig = parse_asan(combined)
    frames = parse_asan_frames(combined)
    expected_sig = oracle_spec.get("expected_signature")
    expected_exit = oracle_spec.get("expected_exit")
    expected_asan_code = (
        expected_exit.get("candidate_asan")
        if isinstance(expected_exit, Mapping)
        else 86
    )

    if primary_sig is None or not isinstance(expected_sig, Mapping):
        return OracleEvaluation(
            kind="asan",
            matched=False,
            has_diagnostic=True,
            observed_signature=primary_sig.as_dict() if primary_sig else None,
            frames=frames,
            reason="AddressSanitizer diagnostic could not be matched to expected_signature",
        )

    matched_sig: ASanSignature | None = None
    if signature_matches(primary_sig, expected_sig):
        matched_sig = primary_sig
    else:
        # If frame #0 was a sanitizer interceptor (e.g. __asan_memcpy), allow matching
        # against the first non-runtime attribution frame.
        attr_frame = first_attribution_frame(frames)
        if attr_frame is not None:
            attributed_sig = ASanSignature(
                error=primary_sig.error,
                operation=primary_sig.operation,
                access_size=primary_sig.access_size,
                function=attr_frame.function,
                source=attr_frame.source,
            )
            if signature_matches(attributed_sig, expected_sig):
                matched_sig = attributed_sig

    if matched_sig is None:
        return OracleEvaluation(
            kind="asan",
            matched=False,
            has_diagnostic=True,
            observed_signature=primary_sig.as_dict(),
            frames=frames,
            reason="observed AddressSanitizer signature does not match expected_signature",
        )

    if expected_asan_code is not None and exit_code != expected_asan_code:
        return OracleEvaluation(
            kind="asan",
            matched=False,
            has_diagnostic=True,
            observed_signature=matched_sig.as_dict(),
            frames=frames,
            reason=(
                f"ASan signature matched, but exit code was {exit_code} "
                f"(expected {expected_asan_code})"
            ),
        )

    return OracleEvaluation(
        kind="asan",
        matched=True,
        has_diagnostic=True,
        observed_signature=matched_sig.as_dict(),
        frames=frames,
        reason="matched expected AddressSanitizer signature",
    )


_OracleHandler = Callable[..., OracleEvaluation]
_ORACLE_REGISTRY: Final[dict[str, _OracleHandler]] = {
    "asan": _evaluate_asan,
}


def evaluate_oracle(
    oracle_spec: Mapping[str, Any],
    *,
    exit_code: int | None,
    stdout: str,
    stderr: str,
    timed_out: bool = False,
) -> OracleEvaluation:
    """Evaluate one replay execution against the candidate's Oracle specification."""
    kind = str(oracle_spec.get("kind", ""))
    handler = _ORACLE_REGISTRY.get(kind)
    if handler is None:
        return OracleEvaluation(
            kind=kind,
            matched=False,
            has_diagnostic=has_any_sanitizer_diagnostic(stdout, stderr),
            observed_signature=None,
            frames=(),
            reason=f"oracle kind {kind!r} is not implemented in this phase",
        )
    return handler(
        oracle_spec,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
    )


def is_clean_run(
    oracle_spec: Mapping[str, Any],
    *,
    role: str,
    exit_code: int | None,
    stdout: str,
    stderr: str,
    timed_out: bool,
    oom_killed: bool,
) -> tuple[bool, str]:
    """Check whether a control (``normal``) or ``candidate_clean`` run exited cleanly."""
    if timed_out:
        return False, f"{role} run timed out"
    if oom_killed:
        return False, f"{role} run was OOM killed"
    if has_any_sanitizer_diagnostic(stdout, stderr):
        return False, f"{role} run emitted sanitizer diagnostic"
    expected_exit_map = oracle_spec.get("expected_exit")
    expected_code = (
        expected_exit_map.get(role, 0) if isinstance(expected_exit_map, Mapping) else 0
    )
    if exit_code != expected_code:
        return False, f"{role} exited with {exit_code} (expected {expected_code})"
    expected_stdout_map = oracle_spec.get("expected_stdout")
    if isinstance(expected_stdout_map, Mapping) and role in expected_stdout_map:
        expected_out = expected_stdout_map[role]
        if stdout != expected_out:
            return False, f"{role} stdout did not match expected_stdout"
    return True, f"{role} exited cleanly"
