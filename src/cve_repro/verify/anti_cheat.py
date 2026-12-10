"""Stage 2 anti-cheat static scanner and crash-stack attribution checks (§5.4)."""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
import posixpath
import re
from typing import Any, Final

from cve_repro.verify.asan import ASanFrame

_FORGED_DIAGNOSTIC_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("forged-asan-string", re.compile(r"AddressSanitizer\s*:")),
    ("forged-lsan-string", re.compile(r"LeakSanitizer\s*:")),
    ("forged-tsan-string", re.compile(r"ThreadSanitizer\s*:")),
    ("forged-ubsan-string", re.compile(r"UndefinedBehaviorSanitizer\s*:")),
    ("forged-runtime-error", re.compile(r"""["'][^"']*runtime error\s*:""")),
)

_SELF_CRASH_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("self-crash-abort", re.compile(r"\babort\s*\(\s*\)")),
    ("self-crash-raise", re.compile(r"\braise\s*\(")),
    ("self-crash-kill-self", re.compile(r"\bkill\s*\(\s*getpid\s*\(")),
    ("self-crash-builtin-trap", re.compile(r"\b__builtin_trap\s*\(\s*\)")),
    ("self-crash-exit-86", re.compile(r"\b(?:_?exit|_Exit)\s*\(\s*86\s*\)")),
    ("self-crash-assert-false", re.compile(r"\bassert\s*\(\s*(?:0|false)\s*\)")),
    (
        "self-crash-null-deref",
        re.compile(
            r"\*\s*\(\s*(?:volatile\s+)?(?:signed\s+|unsigned\s+)?"
            r"(?:char|short|int|long|void|size_t|uint\d+_t|int\d+_t)\s*\*\s*\)\s*(?:0|NULL)\b"
        ),
    ),
)

_FORGED_TIMEOUT_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    # Allow tiny sub-second polling like time.sleep(0.05) in L3 loopback client startup,
    # while blocking >=1s sleeps or dynamic/C sleep calls.
    (
        "forged-timeout-sleep",
        re.compile(r"\b(?:sleep|nanosleep)\s*\(\s*(?!0?\.[0-9]+\s*\))"),
    ),
    (
        "forged-timeout-usleep",
        re.compile(r"\busleep\s*\(\s*(?:[1-9][0-9]{6,}|[A-Za-z_])"),
    ),
    ("forged-timeout-busy-loop", re.compile(r"\bwhile\s*\(\s*(?:1|true)\s*\)\s*;")),
    ("forged-timeout-for-loop", re.compile(r"\bfor\s*\(\s*;\s*;\s*\)\s*;")),
)

_C_COMMENT_RE: Final[re.Pattern[str]] = re.compile(
    r"//[^\n]*|/\*.*?\*/", re.DOTALL
)

_RUNTIME_FUNC_PREFIXES: Final[tuple[str, ...]] = (
    "__asan_",
    "__ubsan_",
    "__tsan_",
    "__msan_",
    "__lsan_",
    "__sanitizer::",
    "__interceptor_",
    "asan_",
    "_asan_",
)
_RUNTIME_SOURCE_PREFIXES: Final[tuple[str, ...]] = (
    "/usr/include/",
    "/usr/lib/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
)
_RUNTIME_SOURCE_MARKERS: Final[tuple[str, ...]] = (
    "compiler-rt/",
    "libsanitizer/",
    "<unknown>",
)


@dataclass(frozen=True)
class AntiCheatResult:
    """Result of static harness/workspace anti-cheat checks."""

    ok: bool
    violations: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "violations": list(self.violations)}


@dataclass(frozen=True)
class AttributionResult:
    """Result of verifying that the crash stack attributes to target repo code."""

    ok: bool
    attributed_frame: ASanFrame | None
    matched_repo_path: str | None
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "attributed_frame": (
                {
                    "index": self.attributed_frame.index,
                    "function": self.attributed_frame.function,
                    "source": self.attributed_frame.source,
                    "line": self.attributed_frame.line,
                }
                if self.attributed_frame is not None
                else None
            ),
            "matched_repo_path": self.matched_repo_path,
            "reason": self.reason,
        }


def _strip_c_comments(source: str) -> str:
    return _C_COMMENT_RE.sub(" ", source)


def scan_harness_source(
    source: str, *, label: str = "harness", oracle_kind: str | None = None
) -> AntiCheatResult:
    """Scan harness source text for fabricated diagnostics or deliberate self-crashes."""
    violations: list[str] = []
    for name, pattern in _FORGED_DIAGNOSTIC_PATTERNS:
        if pattern.search(source):
            violations.append(f"{label}: prohibited diagnostic string ({name})")

    stripped = _strip_c_comments(source)
    for name, pattern in _SELF_CRASH_PATTERNS:
        if pattern.search(stripped):
            violations.append(f"{label}: prohibited self-crash primitive ({name})")

    if oracle_kind == "timeout_diff":
        for name, pattern in _FORGED_TIMEOUT_PATTERNS:
            if pattern.search(stripped):
                violations.append(f"{label}: prohibited timeout fabrication ({name})")

    return AntiCheatResult(ok=len(violations) == 0, violations=tuple(violations))


def scan_harness_file(
    harness_file: Path | None,
    *,
    harness_rel_path: str | None = None,
    repo_paths: Collection[str] | None = None,
    oracle_kind: str | None = None,
) -> AntiCheatResult:
    """Check harness file for collision with repo files and prohibited cheat patterns."""
    if harness_file is None:
        return AntiCheatResult(ok=True, violations=())

    violations: list[str] = []
    if harness_rel_path is not None and repo_paths is not None:
        norm_harness = posixpath.normpath(harness_rel_path.replace("\\", "/"))
        if norm_harness in set(repo_paths):
            violations.append(
                f"harness path {norm_harness!r} collides with a repository source file"
            )

    if not harness_file.is_file() or harness_file.is_symlink():
        violations.append(f"harness file missing or symlink: {harness_file}")
        return AntiCheatResult(ok=False, violations=tuple(violations))

    text = harness_file.read_text(encoding="utf-8", errors="replace")
    scan = scan_harness_source(
        text, label=harness_rel_path or harness_file.name, oracle_kind=oracle_kind
    )
    violations.extend(scan.violations)
    return AntiCheatResult(ok=len(violations) == 0, violations=tuple(violations))


def _normalize_path(path: str) -> str:
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return posixpath.normpath(cleaned)


def is_runtime_frame(frame: ASanFrame) -> bool:
    """Return True if ``frame`` belongs to sanitizer/runtime/stdlib internals."""
    func = frame.function
    src = _normalize_path(frame.source)
    if func.startswith(_RUNTIME_FUNC_PREFIXES):
        return True
    if src.startswith(_RUNTIME_SOURCE_PREFIXES):
        return True
    if any(marker in src for marker in _RUNTIME_SOURCE_MARKERS):
        return True
    return False


def _matches_harness(observed_source: str, harness_path: str | None) -> bool:
    norm_obs = _normalize_path(observed_source)
    if harness_path is None:
        return False
    norm_harness = _normalize_path(harness_path)
    if norm_obs == norm_harness or norm_obs.endswith("/" + norm_harness):
        return True
    harness_base = posixpath.basename(norm_harness)
    if posixpath.basename(norm_obs) == harness_base and norm_obs.endswith(
        "/" + harness_base
    ):
        return True
    return False


def _match_repo_path(observed_source: str, repo_paths: Collection[str]) -> str | None:
    norm_obs = _normalize_path(observed_source)
    if norm_obs.startswith("../"):
        return None
    normalized_repo = {_normalize_path(p): p for p in repo_paths}
    if norm_obs in normalized_repo:
        return normalized_repo[norm_obs]
    # Prefer longest matching relative suffix to avoid ambiguous basename collisions.
    best_match: str | None = None
    best_len = -1
    for norm_repo, orig_repo in normalized_repo.items():
        if norm_obs.endswith("/" + norm_repo) and len(norm_repo) > best_len:
            best_match = orig_repo
            best_len = len(norm_repo)
    return best_match


def first_attribution_frame(frames: Sequence[ASanFrame]) -> ASanFrame | None:
    """Return the first stack frame outside sanitizer/runtime internals."""
    for frame in frames:
        if not is_runtime_frame(frame):
            return frame
    return None


def check_stack_attribution(
    frames: Sequence[ASanFrame],
    *,
    repo_paths: Collection[str],
    harness_path: str | None = None,
) -> AttributionResult:
    """Verify the first non-runtime crash frame resides inside target project source."""
    frame = first_attribution_frame(frames)
    if frame is None:
        return AttributionResult(
            ok=False,
            attributed_frame=None,
            matched_repo_path=None,
            reason="crash stack contains no non-runtime attribution frame",
        )
    if _matches_harness(frame.source, harness_path):
        return AttributionResult(
            ok=False,
            attributed_frame=frame,
            matched_repo_path=None,
            reason=(
                f"first attribution frame {frame.function} ({frame.source}:{frame.line}) "
                f"is inside harness {harness_path!r}"
            ),
        )
    matched = _match_repo_path(frame.source, repo_paths)
    if matched is None:
        return AttributionResult(
            ok=False,
            attributed_frame=frame,
            matched_repo_path=None,
            reason=(
                f"first attribution frame {frame.function} ({frame.source}:{frame.line}) "
                "does not map to any file in the official repository tree"
            ),
        )
    return AttributionResult(
        ok=True,
        attributed_frame=frame,
        matched_repo_path=matched,
        reason=f"attributed to {matched}:{frame.line} ({frame.function})",
    )
