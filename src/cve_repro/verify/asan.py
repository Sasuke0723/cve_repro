"""Parse AddressSanitizer diagnostics into structured signatures and frames.

Raw sanitizer logs are untrusted data. Only structured fields are extracted;
the raw log is retained separately in the offline evidence bundle.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import posixpath
import re
from typing import Any

_ERROR = re.compile(r"ERROR:\s*AddressSanitizer:\s*([A-Za-z0-9_.-]+)")
_SUMMARY = re.compile(r"SUMMARY:\s*AddressSanitizer:\s*([A-Za-z0-9_.-]+)")
_ACCESS = re.compile(r"\b(READ|WRITE)\s+of\s+size\s+([0-9]+)\b")
_FRAME = re.compile(
    r"^\s*#(?P<index>[0-9]+)\s+0x[0-9a-fA-F]+\s+in\s+"
    r"(?P<function>[^\s]+)\s+(?P<source>[^\s:][^:]*):(?P<line>[0-9]+)",
    re.MULTILINE,
)
_HAS_DIAGNOSTIC = re.compile(r"(?:ERROR|SUMMARY):\s*AddressSanitizer:")
MAX_SOURCE_LENGTH = 1024
MAX_FUNCTION_LENGTH = 512
MAX_FRAMES = 64


@dataclass(frozen=True)
class ASanFrame:
    index: int
    function: str
    source: str
    line: int


@dataclass(frozen=True)
class ASanSignature:
    error: str
    operation: str | None
    access_size: int | None
    function: str | None
    source: str | None

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"error": self.error}
        if self.operation is not None:
            result["operation"] = self.operation
        if self.access_size is not None:
            result["access_size"] = self.access_size
        if self.function is not None:
            result["function"] = self.function
        if self.source is not None:
            result["source"] = self.source
        return result


def has_asan_diagnostic(text: str | None) -> bool:
    return bool(text and _HAS_DIAGNOSTIC.search(text))


def parse_asan_frames(text: str | None) -> tuple[ASanFrame, ...]:
    """Extract structured stack frames (capped defensively)."""
    if not text:
        return ()
    frames: list[ASanFrame] = []
    for match in _FRAME.finditer(text):
        frames.append(
            ASanFrame(
                index=int(match.group("index")),
                function=match.group("function")[:MAX_FUNCTION_LENGTH],
                source=match.group("source")[:MAX_SOURCE_LENGTH],
                line=int(match.group("line")),
            )
        )
        if len(frames) >= MAX_FRAMES:
            break
    return tuple(frames)


def parse_asan(text: str | None) -> ASanSignature | None:
    """Return the first ASan diagnostic signature, or ``None``."""
    if not text or not _HAS_DIAGNOSTIC.search(text):
        return None
    match = _ERROR.search(text) or _SUMMARY.search(text)
    if match is None:
        return None
    error = match.group(1)[:128]
    access = _ACCESS.search(text)
    operation = access.group(1) if access else None
    access_size = int(access.group(2)) if access else None
    frames = parse_asan_frames(text)
    first = frames[0] if frames else None
    return ASanSignature(
        error=error,
        operation=operation,
        access_size=access_size,
        function=first.function if first else None,
        source=first.source if first else None,
    )


def _normalize_source(value: str) -> str:
    normalized = value.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return posixpath.normpath(normalized)


def _source_matches(expected: str, observed: str | None) -> bool:
    """Match a source path without accepting a forged relative directory prefix."""
    if not observed:
        return False
    expected_path = _normalize_source(expected)
    observed_path = _normalize_source(observed)
    if expected_path.startswith("../") or observed_path.startswith("../"):
        return False
    if observed_path == expected_path:
        return True
    expected_base = posixpath.basename(expected_path)
    observed_base = posixpath.basename(observed_path)
    if expected_path == expected_base:
        return observed_base == expected_base and (
            observed_path == observed_base or posixpath.isabs(observed_path)
        )
    if observed_path == observed_base:
        return observed_base == expected_base
    return observed_path.endswith("/" + expected_path)


def signature_matches(
    observed: ASanSignature | Mapping[str, Any] | None,
    expected: Mapping[str, Any],
) -> bool:
    """Return whether an observed ASan signature matches ``expected``."""
    if observed is None or not isinstance(expected, Mapping):
        return False
    if isinstance(observed, Mapping):
        observed = ASanSignature(
            error=str(observed.get("error", "")),
            operation=observed.get("operation"),
            access_size=observed.get("access_size"),
            function=observed.get("function"),
            source=observed.get("source"),
        )
    expected_error = expected.get("error")
    if not isinstance(expected_error, str) or observed.error != expected_error:
        return False
    expected_function = expected.get("function")
    if not isinstance(expected_function, str) or observed.function != expected_function:
        return False
    expected_source = expected.get("source")
    if not isinstance(expected_source, str) or not _source_matches(
        expected_source, observed.source
    ):
        return False
    if "operation" in expected and observed.operation != expected["operation"]:
        return False
    if "access_size" in expected and observed.access_size != expected["access_size"]:
        return False
    return True
