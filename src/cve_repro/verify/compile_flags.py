"""Compile-flag extraction, normalization, and two-version comparability checks (§5.3).

Normalizes joined/split forms of ``-I``, ``-L``, ``-l``, ``-D``, ``-U``,
``-isystem``, and ``-include`` while strictly preserving flag order.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import posixpath
import shlex
from typing import Any, Final

from cve_repro import jsonutil

SPLITTABLE_FLAGS: Final[frozenset[str]] = frozenset(
    {"-I", "-L", "-l", "-D", "-U", "-isystem", "-include"}
)
_SKIP_SINGLE_FLAGS: Final[frozenset[str]] = frozenset({"-c", "-MD", "-MMD", "-MP", "-E", "-S"})
_SKIP_WITH_ARG: Final[frozenset[str]] = frozenset(
    {"-o", "-MF", "-MT", "-MQ", "-MJ", "-x", "--dependency-file"}
)
_SOURCE_EXTENSIONS: Final[tuple[str, ...]] = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".c++",
    ".s",
    ".S",
    ".m",
    ".mm",
)
_CONFIGURE_PROBE_MARKERS: Final[tuple[str, ...]] = (
    "CMakeFiles/CMakeTmp",
    "CMakeCCompilerId",
    "CMakeCXXCompilerId",
    "CompilerIdC",
    "CompilerIdCXX",
    "testCCompiler.c",
    "testCXXCompiler.cxx",
    "conftest.",
    "CheckSymbolExists",
    "CheckFunctionExists",
    "CheckIncludeFile",
    "CheckCCompilerFlag",
    "CheckCXXCompilerFlag",
)
SHIM_COMPILERS: Final[tuple[str, ...]] = ("clang", "clang++", "cc", "c++", "gcc", "g++")


@dataclass(frozen=True)
class CompileInvocation:
    """One recorded compiler command normalized for cross-version comparison."""

    compiler: str
    source_file: str | None
    is_compile: bool
    flags: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "compiler": self.compiler,
            "source_file": self.source_file,
            "is_compile": self.is_compile,
            "flags": list(self.flags),
        }


@dataclass(frozen=True)
class BuildFlagsReport:
    """Extracted compile-flag evidence for one version (vulnerable or fixed)."""

    source_kind: str  # "compile_commands" | "cc_shim" | "shell_fallback"
    invocations: tuple[CompileInvocation, ...]
    effective_flags: tuple[str, ...]
    declared_compile_flags: tuple[str, ...]
    declared_satisfied: bool
    missing_declared_flags: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_kind": self.source_kind,
            "invocation_count": len(self.invocations),
            "effective_flags": list(self.effective_flags),
            "declared_compile_flags": list(self.declared_compile_flags),
            "declared_satisfied": self.declared_satisfied,
            "missing_declared_flags": list(self.missing_declared_flags),
            "invocations": [inv.as_dict() for inv in self.invocations],
        }


@dataclass(frozen=True)
class ComparabilityResult:
    """Two-version build comparability verdict."""

    comparable: bool
    reason: str
    vulnerable: BuildFlagsReport
    fixed: BuildFlagsReport

    def as_dict(self) -> dict[str, Any]:
        return {
            "comparable": self.comparable,
            "reason": self.reason,
            "vulnerable": self.vulnerable.as_dict(),
            "fixed": self.fixed.as_dict(),
        }


def _rewrite_root(value: str, src_root: str | None, build_root: str | None) -> str:
    result = value.replace("\\", "/")
    if build_root:
        norm_build = build_root.replace("\\", "/").rstrip("/")
        if norm_build and norm_build in result:
            result = result.replace(norm_build, "<BUILD>")
    if src_root:
        norm_src = src_root.replace("\\", "/").rstrip("/")
        if norm_src and norm_src in result:
            result = result.replace(norm_src, "<SRC>")
    return result


def normalize_flags(
    tokens: Sequence[str],
    *,
    src_root: str | None = None,
    build_root: str | None = None,
) -> tuple[str, ...]:
    """Normalize split/joined flags while strictly preserving argument order."""
    normalized: list[str] = []
    index = 0
    total = len(tokens)
    while index < total:
        token = tokens[index]
        if token in SPLITTABLE_FLAGS and index + 1 < total:
            joined = f"{token}{tokens[index + 1]}"
            normalized.append(_rewrite_root(joined, src_root, build_root))
            index += 2
            continue
        normalized.append(_rewrite_root(token, src_root, build_root))
        index += 1
    return tuple(normalized)


def _is_source_arg(token: str) -> bool:
    lower = token.lower()
    return not token.startswith("-") and lower.endswith(_SOURCE_EXTENSIONS)


def _is_configure_probe(argv: Sequence[str], source_file: str | None) -> bool:
    haystack = " ".join(argv)
    if source_file:
        haystack = f"{haystack} {source_file}"
    return any(marker in haystack for marker in _CONFIGURE_PROBE_MARKERS)


def extract_invocation(
    argv: Sequence[str],
    *,
    source_file: str | None = None,
    cwd: str | None = None,
    src_root: str | None = None,
    build_root: str | None = None,
) -> CompileInvocation | None:
    """Extract normalized compile flags from one compiler command line."""
    if not argv:
        return None
    compiler = posixpath.basename(argv[0].replace("\\", "/"))
    raw_flags: list[str] = []
    detected_sources: list[str] = []
    saw_compile_flag = False

    index = 1
    total = len(argv)
    while index < total:
        token = argv[index]
        if token in _SKIP_SINGLE_FLAGS:
            if token == "-c":
                saw_compile_flag = True
            index += 1
            continue
        if token in _SKIP_WITH_ARG:
            index += 2
            continue
        if token.startswith(("-o", "-MF", "-MT", "-MQ", "-MJ")) and len(token) > 2:
            index += 1
            continue
        if token in SPLITTABLE_FLAGS and index + 1 < total:
            raw_flags.append(token)
            raw_flags.append(argv[index + 1])
            index += 2
            continue
        if token.startswith("-"):
            raw_flags.append(token)
            index += 1
            continue
        if _is_source_arg(token):
            detected_sources.append(token)
        index += 1

    resolved_source = source_file or (detected_sources[0] if detected_sources else None)
    if _is_configure_probe(argv, resolved_source):
        return None

    norm_source: str | None = None
    if resolved_source is not None:
        candidate = resolved_source.replace("\\", "/")
        if cwd and not candidate.startswith("/"):
            candidate = posixpath.normpath(
                posixpath.join(cwd.replace("\\", "/"), candidate)
            )
        norm_source = _rewrite_root(candidate, src_root, build_root)

    is_compile = saw_compile_flag or bool(detected_sources) or (source_file is not None)
    flags = normalize_flags(raw_flags, src_root=src_root, build_root=build_root)
    return CompileInvocation(
        compiler=compiler,
        source_file=norm_source,
        is_compile=is_compile,
        flags=flags,
    )


def parse_compile_commands(
    path: Path,
    *,
    src_root: str | None = None,
    build_root: str | None = None,
) -> list[CompileInvocation]:
    """Parse a CMake ``compile_commands.json`` file into normalized invocations."""
    if not path.is_file():
        return []
    raw = jsonutil.loads_strict(path.read_bytes())
    if not isinstance(raw, list):
        return []
    invocations: list[CompileInvocation] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        directory = entry.get("directory")
        cwd = directory if isinstance(directory, str) else None
        source = entry.get("file")
        source_file = source if isinstance(source, str) else None
        arguments = entry.get("arguments")
        command = entry.get("command")
        argv: list[str]
        if isinstance(arguments, list) and all(isinstance(a, str) for a in arguments):
            argv = arguments
        elif isinstance(command, str):
            argv = shlex.split(command)
        else:
            continue
        inv = extract_invocation(
            argv,
            source_file=source_file,
            cwd=cwd,
            src_root=src_root,
            build_root=build_root,
        )
        if inv is not None:
            invocations.append(inv)
    return invocations


def parse_cc_shim_log(
    path: Path,
    *,
    src_root: str | None = None,
    build_root: str | None = None,
) -> list[CompileInvocation]:
    """Parse JSONL records emitted by the build ``cc-shim`` wrapper."""
    if not path.is_file():
        return []
    invocations: list[CompileInvocation] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        argv = record.get("argv")
        cwd = record.get("cwd")
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            continue
        inv = extract_invocation(
            argv,
            cwd=cwd if isinstance(cwd, str) else None,
            src_root=src_root,
            build_root=build_root,
        )
        if inv is not None:
            invocations.append(inv)
    return invocations


def _ordered_unique(items: Sequence[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return tuple(result)


def _flag_present(declared: str, observed: Sequence[str]) -> bool:
    if declared in observed:
        return True
    # Allow comma-joined sanitizer flags, e.g. declared "-fsanitize=address" satisfied
    # by "-fsanitize=address,undefined".
    if declared.startswith("-fsanitize="):
        wanted = set(declared[len("-fsanitize=") :].split(","))
        for flag in observed:
            if flag.startswith("-fsanitize="):
                present = set(flag[len("-fsanitize=") :].split(","))
                if wanted.issubset(present):
                    return True
    return False


def build_flags_report(
    *,
    build_kind: str,
    declared_compile_flags: Sequence[str],
    compile_commands_path: Path | None = None,
    cc_shim_log_path: Path | None = None,
    build_argv: Sequence[str] = (),
    src_root: str | None = None,
    build_root: str | None = None,
) -> BuildFlagsReport:
    """Collect compile flags for one version and verify ``declared ⊆ effective``."""
    declared_norm = normalize_flags(
        declared_compile_flags, src_root=src_root, build_root=build_root
    )
    cc_invocations = (
        parse_compile_commands(
            compile_commands_path, src_root=src_root, build_root=build_root
        )
        if compile_commands_path is not None
        else []
    )
    shim_invocations = (
        parse_cc_shim_log(cc_shim_log_path, src_root=src_root, build_root=build_root)
        if cc_shim_log_path is not None
        else []
    )

    source_kind: str
    invocations: list[CompileInvocation]
    if build_kind == "cmake" and cc_invocations:
        source_kind = "compile_commands"
        # Include any extra compile invocations from cc-shim (e.g., harness compilation
        # during an install step) not covered by compile_commands.json.
        covered_sources = {inv.source_file for inv in cc_invocations if inv.source_file}
        extras = [
            inv
            for inv in shim_invocations
            if inv.is_compile and inv.source_file not in covered_sources
        ]
        invocations = [*cc_invocations, *extras]
    elif shim_invocations:
        source_kind = "cc_shim"
        invocations = shim_invocations
    elif cc_invocations:
        source_kind = "compile_commands"
        invocations = cc_invocations
    else:
        source_kind = "shell_fallback"
        fallback_flags = normalize_flags(
            [tok for tok in build_argv if tok.startswith("-")],
            src_root=src_root,
            build_root=build_root,
        )
        invocations = (
            [
                CompileInvocation(
                    compiler="shell",
                    source_file=None,
                    is_compile=True,
                    flags=fallback_flags,
                )
            ]
            if fallback_flags
            else []
        )

    compile_invs = [inv for inv in invocations if inv.is_compile]
    effective_source = compile_invs or invocations
    effective_ordered = _ordered_unique(
        [flag for inv in effective_source for flag in inv.flags]
    )

    missing: list[str] = []
    if not effective_source and declared_norm:
        missing = list(declared_norm)
    else:
        # Every compilation unit must satisfy declared_compile_flags so an uninstrumented
        # library cannot slip through alongside an instrumented harness.
        for flag in declared_norm:
            if not all(_flag_present(flag, inv.flags) for inv in effective_source):
                missing.append(flag)

    return BuildFlagsReport(
        source_kind=source_kind,
        invocations=tuple(invocations),
        effective_flags=effective_ordered,
        declared_compile_flags=declared_norm,
        declared_satisfied=len(missing) == 0,
        missing_declared_flags=tuple(missing),
    )


def compare_build_flags(
    vulnerable: BuildFlagsReport, fixed: BuildFlagsReport
) -> ComparabilityResult:
    """Verify declared flags are active and both versions built with equivalent flags."""
    if not vulnerable.declared_satisfied:
        return ComparabilityResult(
            comparable=False,
            reason=(
                "vulnerable build is missing declared compile flags: "
                + ", ".join(vulnerable.missing_declared_flags)
            ),
            vulnerable=vulnerable,
            fixed=fixed,
        )
    if not fixed.declared_satisfied:
        return ComparabilityResult(
            comparable=False,
            reason=(
                "fixed build is missing declared compile flags: "
                + ", ".join(fixed.missing_declared_flags)
            ),
            vulnerable=vulnerable,
            fixed=fixed,
        )

    vuln_compiles = [inv for inv in vulnerable.invocations if inv.is_compile]
    fix_compiles = [inv for inv in fixed.invocations if inv.is_compile]
    if not vuln_compiles or not fix_compiles:
        if vulnerable.effective_flags != fixed.effective_flags:
            return ComparabilityResult(
                comparable=False,
                reason="vulnerable and fixed effective compile flags differ",
                vulnerable=vulnerable,
                fixed=fixed,
            )
        return ComparabilityResult(
            comparable=True,
            reason="effective compile flags match",
            vulnerable=vulnerable,
            fixed=fixed,
        )

    # Compare per-source-file ordered flags for every source file compiled in both versions.
    vuln_by_file: dict[str, tuple[str, ...]] = {
        inv.source_file: inv.flags for inv in vuln_compiles if inv.source_file is not None
    }
    fix_by_file: dict[str, tuple[str, ...]] = {
        inv.source_file: inv.flags for inv in fix_compiles if inv.source_file is not None
    }
    shared_files = sorted(set(vuln_by_file) & set(fix_by_file))
    for src_file in shared_files:
        if vuln_by_file[src_file] != fix_by_file[src_file]:
            return ComparabilityResult(
                comparable=False,
                reason=f"compile flags differ for {src_file}",
                vulnerable=vulnerable,
                fixed=fixed,
            )

    # Also compare ordered unique flag sequences (preserves flag ordering strictly,
    # e.g. `-I a -I b` != `-I b -I a`, and covers anonymous/unnamed invocations).
    vuln_profiles = sorted({inv.flags for inv in vuln_compiles})
    fix_profiles = sorted({inv.flags for inv in fix_compiles})
    if vuln_profiles != fix_profiles:
        return ComparabilityResult(
            comparable=False,
            reason="vulnerable and fixed compile flag profiles are not equivalent",
            vulnerable=vulnerable,
            fixed=fixed,
        )

    return ComparabilityResult(
        comparable=True,
        reason="two-version compile flags are strictly equivalent",
        vulnerable=vulnerable,
        fixed=fixed,
    )


def install_cc_shims(shim_dir: Path, log_path: Path) -> dict[str, str]:
    """Write lightweight compiler shim scripts that log argv and exec the real compiler."""
    shim_dir.mkdir(parents=True, exist_ok=True)
    script_body = """#!/usr/bin/env python3
import json
import os
import sys

def find_real(name: str, shim_dir: str) -> str:
    path_env = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    norm_shim = os.path.realpath(shim_dir)
    for entry in path_env.split(os.pathsep):
        if not entry:
            continue
        if os.path.realpath(entry) == norm_shim:
            continue
        candidate = os.path.join(entry, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise FileNotFoundError(f"real compiler not found in PATH: {name}")

def main() -> None:
    name = os.path.basename(sys.argv[0])
    shim_dir = os.path.dirname(os.path.abspath(sys.argv[0]))
    real = find_real(name, shim_dir)
    args = list(sys.argv[1:])
    extra_raw = os.environ.get("CVE_REPRO_EXTRA_CFLAGS", "").strip()
    if extra_raw and args and not any(a in ("--version", "-v", "-V", "-E", "-M", "-MM") for a in args):
        import shlex as _shlex
        args = [*_shlex.split(extra_raw), *args]
    log_file = os.environ.get("CVE_REPRO_CC_SHIM_LOG")
    if log_file:
        try:
            record = {
                "compiler": name,
                "cwd": os.getcwd(),
                "argv": [name, *args],
            }
            with open(log_file, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\\n")
        except OSError:
            pass
    os.execv(real, [real, *args])

if __name__ == "__main__":
    main()
"""
    for compiler in SHIM_COMPILERS:
        target = shim_dir / compiler
        target.write_text(script_body, encoding="utf-8")
        target.chmod(0o755)
    return {"CVE_REPRO_CC_SHIM_LOG": str(log_path)}


def build_flags_from_dict(data: Mapping[str, Any]) -> ComparabilityResult | None:
    """Reconstruct minimal comparability status from serialized ``report.json``."""
    comparable = data.get("comparable")
    reason = data.get("reason")
    if not isinstance(comparable, bool) or not isinstance(reason, str):
        return None
    empty = BuildFlagsReport(
        source_kind="recorded",
        invocations=(),
        effective_flags=(),
        declared_compile_flags=(),
        declared_satisfied=comparable,
        missing_declared_flags=(),
    )
    return ComparabilityResult(
        comparable=comparable, reason=reason, vulnerable=empty, fixed=empty
    )
