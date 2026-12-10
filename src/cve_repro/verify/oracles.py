"""Pluggable differential Oracle evaluation (§5.6: asan, ubsan, tsan, crash, timeout_diff)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import re
from typing import Any, Final

from cve_repro.verify.anti_cheat import first_attribution_frame
from cve_repro.verify.asan import (
    ASanFrame,
    ASanSignature,
    _source_matches,
    has_asan_diagnostic,
    parse_asan,
    parse_asan_frames,
    signature_matches,
)

DEFAULT_TIMEOUT_DIFF_MAX_FIXED_SECONDS: Final[float] = 2.0

_ANY_SANITIZER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:ERROR|SUMMARY):\s*(?:AddressSanitizer|LeakSanitizer|ThreadSanitizer|"
    r"MemorySanitizer|UndefinedBehaviorSanitizer):|"
    r"WARNING:\s*ThreadSanitizer:|"
    r":\d+:\d+:\s*runtime error:|"
    r"Assertion\s+[`'\"]?.*?[`'\"]?\s+failed\."
)

_UBSAN_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<source>[^\s:][^:]*):(?P<line>[0-9]+):(?P<col>[0-9]+):\s*runtime error:\s*(?P<detail>[^\n]+)",
    re.MULTILINE,
)

_TSAN_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"WARNING:\s*ThreadSanitizer:\s*(?P<error>[^\n(]+)"
)
_TSAN_ACCESS_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(Read|Write)\s+of\s+size\s+([0-9]+)\b", re.IGNORECASE
)
_TSAN_FRAME_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*#(?P<index>[0-9]+)\s+(?:0x[0-9a-fA-F]+\s+in\s+)?(?P<function>[^\s]+)\s+"
    r"(?P<source>[^\s:][^:]*):(?P<line>[0-9]+)",
    re.MULTILINE,
)

_GLIBC_ASSERT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?P<source>[^\s:][^:]*):(?P<line>[0-9]+):\s*(?P<function>[^:\n]+?):\s*Assertion\s+[`'\"]?.*?[`'\"]?\s+failed\."
)
_MUSL_ASSERT_RE: Final[re.Pattern[str]] = re.compile(
    r"Assertion failed:.*?\((?P<source>[^\s:][^:]*):\s*(?P<function>[^:\n]+?):\s*(?P<line>[0-9]+)\)"
)

_CRASH_SIGNAL_CODES: Final[dict[int, str]] = {
    139: "SIGSEGV",
    -11: "SIGSEGV",
    134: "SIGABRT",
    -6: "SIGABRT",
    136: "SIGFPE",
    -8: "SIGFPE",
    135: "SIGBUS",
    -7: "SIGBUS",
    132: "SIGILL",
    -4: "SIGILL",
}


@dataclass(frozen=True)
class OracleEvaluation:
    """Structured result of evaluating one replay run against an Oracle spec."""

    kind: str
    matched: bool
    has_diagnostic: bool
    observed_signature: dict[str, Any] | None
    frames: tuple[ASanFrame, ...]
    reason: str
    requires_attribution: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "matched": self.matched,
            "has_diagnostic": self.has_diagnostic,
            "observed_signature": self.observed_signature,
            "frame_count": len(self.frames),
            "requires_attribution": self.requires_attribution,
            "reason": self.reason,
        }


def has_any_sanitizer_diagnostic(stdout: str, stderr: str) -> bool:
    """Return True if either stream contains any sanitizer or assertion diagnostic."""
    return bool(
        has_asan_diagnostic(stderr)
        or has_asan_diagnostic(stdout)
        or _ANY_SANITIZER_RE.search(stderr)
        or _ANY_SANITIZER_RE.search(stdout)
    )


def _match_optional_signature(
    *,
    observed_error: str,
    observed_function: str | None,
    observed_source: str | None,
    observed_operation: str | None = None,
    observed_access_size: int | None = None,
    expected: Mapping[str, Any] | None,
    allow_error_substring: bool = False,
) -> bool:
    if expected is None:
        return True
    exp_err = expected.get("error")
    if isinstance(exp_err, str):
        if allow_error_substring:
            if exp_err.lower() not in observed_error.lower():
                return False
        elif observed_error != exp_err:
            return False
    exp_func = expected.get("function")
    if isinstance(exp_func, str) and observed_function != exp_func:
        return False
    exp_src = expected.get("source")
    if isinstance(exp_src, str) and not _source_matches(exp_src, observed_source):
        return False
    if "operation" in expected and observed_operation != expected["operation"]:
        return False
    if "access_size" in expected and observed_access_size != expected["access_size"]:
        return False
    return True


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


def _evaluate_ubsan(
    oracle_spec: Mapping[str, Any],
    *,
    exit_code: int | None,
    stdout: str,
    stderr: str,
    timed_out: bool,
) -> OracleEvaluation:
    combined = f"{stderr}\n{stdout}"
    has_diag = has_any_sanitizer_diagnostic(stdout, stderr)
    if timed_out:
        return OracleEvaluation("ubsan", False, has_diag, None, (), "run timed out")

    match = _UBSAN_RE.search(combined)
    if match is None:
        return OracleEvaluation(
            "ubsan", False, has_diag, None, (), "no UBSan runtime error observed"
        )

    source = match.group("source").strip()
    line = int(match.group("line"))
    detail = match.group("detail").strip()
    error_kind = detail.split(":", 1)[0].strip()

    frames = parse_asan_frames(combined)
    if not frames:
        frames = (ASanFrame(index=0, function="<ubsan>", source=source, line=line),)

    attr = first_attribution_frame(frames)
    obs_func = attr.function if attr is not None else None
    obs_src = attr.source if attr is not None else source
    obs_sig = {
        "error": error_kind,
        "detail": detail[:256],
        "function": obs_func,
        "source": obs_src,
        "line": line,
    }

    expected_sig = oracle_spec.get("expected_signature")
    expected_map = expected_sig if isinstance(expected_sig, Mapping) else None
    if not _match_optional_signature(
        observed_error=detail,
        observed_function=obs_func,
        observed_source=obs_src,
        expected=expected_map,
        allow_error_substring=True,
    ):
        return OracleEvaluation(
            "ubsan",
            False,
            True,
            obs_sig,
            frames,
            "observed UBSan diagnostic does not match expected_signature",
        )

    if exit_code == 0:
        return OracleEvaluation(
            "ubsan",
            False,
            True,
            obs_sig,
            frames,
            "UBSan diagnostic emitted but process exited 0",
        )

    return OracleEvaluation(
        "ubsan", True, True, obs_sig, frames, "matched UBSan runtime error"
    )


def parse_tsan_frames(text: str) -> tuple[ASanFrame, ...]:
    """Parse ThreadSanitizer stack frames (handles both with and without 0x addr)."""
    frames: list[ASanFrame] = []
    for match in _TSAN_FRAME_RE.finditer(text):
        frames.append(
            ASanFrame(
                index=int(match.group("index")),
                function=match.group("function")[:512],
                source=match.group("source")[:1024],
                line=int(match.group("line")),
            )
        )
        if len(frames) >= 64:
            break
    return tuple(frames)


def _evaluate_tsan(
    oracle_spec: Mapping[str, Any],
    *,
    exit_code: int | None,
    stdout: str,
    stderr: str,
    timed_out: bool,
) -> OracleEvaluation:
    combined = f"{stderr}\n{stdout}"
    has_diag = has_any_sanitizer_diagnostic(stdout, stderr)
    if timed_out:
        return OracleEvaluation("tsan", False, has_diag, None, (), "run timed out")

    header = _TSAN_HEADER_RE.search(combined)
    if header is None:
        return OracleEvaluation(
            "tsan", False, has_diag, None, (), "no ThreadSanitizer warning observed"
        )

    error_kind = header.group("error").strip()
    access = _TSAN_ACCESS_RE.search(combined)
    operation = access.group(1).upper() if access else None
    access_size = int(access.group(2)) if access else None
    frames = parse_tsan_frames(combined)
    attr = first_attribution_frame(frames)

    obs_sig: dict[str, Any] = {
        "error": error_kind,
        "function": attr.function if attr else None,
        "source": attr.source if attr else None,
    }
    if operation is not None:
        obs_sig["operation"] = operation
    if access_size is not None:
        obs_sig["access_size"] = access_size

    expected_sig = oracle_spec.get("expected_signature")
    expected_map = expected_sig if isinstance(expected_sig, Mapping) else None
    if not _match_optional_signature(
        observed_error=error_kind,
        observed_function=obs_sig["function"],
        observed_source=obs_sig["source"],
        observed_operation=operation,
        observed_access_size=access_size,
        expected=expected_map,
        allow_error_substring=True,
    ):
        return OracleEvaluation(
            "tsan",
            False,
            True,
            obs_sig,
            frames,
            "observed ThreadSanitizer warning does not match expected_signature",
        )

    if exit_code == 0:
        return OracleEvaluation(
            "tsan",
            False,
            True,
            obs_sig,
            frames,
            "ThreadSanitizer warning emitted but process exited 0",
        )

    return OracleEvaluation(
        "tsan", True, True, obs_sig, frames, "matched ThreadSanitizer warning"
    )


def _evaluate_crash(
    oracle_spec: Mapping[str, Any],
    *,
    exit_code: int | None,
    stdout: str,
    stderr: str,
    timed_out: bool,
) -> OracleEvaluation:
    combined = f"{stderr}\n{stdout}"
    has_diag = has_any_sanitizer_diagnostic(stdout, stderr)
    if timed_out:
        return OracleEvaluation(
            "crash", False, has_diag, None, (), "run timed out", requires_attribution=False
        )

    assert_match = _GLIBC_ASSERT_RE.search(combined) or _MUSL_ASSERT_RE.search(combined)
    frames = parse_asan_frames(combined)
    if assert_match is not None:
        a_src = assert_match.group("source").strip()
        a_func = assert_match.group("function").strip()
        a_line = int(assert_match.group("line"))
        if not frames:
            frames = (ASanFrame(index=0, function=a_func, source=a_src, line=a_line),)

    expected_exit = oracle_spec.get("expected_exit")
    expected_crash_code = (
        expected_exit.get("candidate_crash")
        if isinstance(expected_exit, Mapping)
        else None
    )

    sig_name = _CRASH_SIGNAL_CODES.get(exit_code) if exit_code is not None else None
    is_crash_exit = (
        sig_name is not None
        or (expected_crash_code is not None and exit_code == expected_crash_code)
        or (assert_match is not None and exit_code not in (None, 0))
    )
    if not is_crash_exit:
        return OracleEvaluation(
            "crash",
            False,
            has_diag,
            None,
            frames,
            f"exit code {exit_code} is not a fatal crash signal or assertion failure",
            requires_attribution=bool(frames),
        )

    error_label = "assertion-failed" if assert_match is not None else (sig_name or f"exit-{exit_code}")
    attr = first_attribution_frame(frames)
    obs_sig: dict[str, Any] = {
        "error": error_label,
        "exit_code": exit_code,
        "function": attr.function if attr else None,
        "source": attr.source if attr else None,
    }

    expected_sig = oracle_spec.get("expected_signature")
    expected_map = expected_sig if isinstance(expected_sig, Mapping) else None
    if expected_map is not None:
        if not _match_optional_signature(
            observed_error=error_label,
            observed_function=obs_sig["function"],
            observed_source=obs_sig["source"],
            expected=expected_map,
            allow_error_substring=True,
        ):
            return OracleEvaluation(
                "crash",
                False,
                True,
                obs_sig,
                frames,
                "observed crash does not match expected_signature",
                requires_attribution=bool(frames),
            )

    return OracleEvaluation(
        "crash",
        True,
        True,
        obs_sig,
        frames,
        f"matched fatal crash ({error_label})",
        requires_attribution=bool(frames),
    )


def _evaluate_timeout_diff(
    oracle_spec: Mapping[str, Any],  # noqa: ARG001
    *,
    exit_code: int | None,
    stdout: str,
    stderr: str,
    timed_out: bool,
) -> OracleEvaluation:
    has_diag = has_any_sanitizer_diagnostic(stdout, stderr)
    if timed_out:
        return OracleEvaluation(
            "timeout_diff",
            True,
            has_diag,
            {"error": "timeout"},
            (),
            "run hit hard replay timeout as expected for DoS oracle",
            requires_attribution=False,
        )
    return OracleEvaluation(
        "timeout_diff",
        False,
        has_diag,
        None,
        (),
        f"run completed without timing out (exit_code={exit_code})",
        requires_attribution=False,
    )


_OracleHandler = Callable[..., OracleEvaluation]
_ORACLE_REGISTRY: Final[dict[str, _OracleHandler]] = {
    "asan": _evaluate_asan,
    "ubsan": _evaluate_ubsan,
    "tsan": _evaluate_tsan,
    "crash": _evaluate_crash,
    "timeout_diff": _evaluate_timeout_diff,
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
            reason=f"unsupported oracle kind {kind!r}",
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
        return False, f"{role} run emitted sanitizer/assertion diagnostic"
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
