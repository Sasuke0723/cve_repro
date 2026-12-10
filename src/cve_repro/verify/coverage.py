"""LLVM source-based coverage probe (``repro-tool coverage``) for Stage 1 (§4 & §6 Phase 2).

Parses ``fix.patch`` to identify patched files, functions, and vulnerable-side line
numbers, rebuilds the pristine ``vulnerable`` commit with Clang source-based
coverage (``-fprofile-instr-generate -fcoverage-mapping``), runs the target input,
and summarizes via ``llvm-cov export`` whether execution reached the patched lines
and where execution stopped before missed hunks.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import posixpath
import re
import tempfile
from typing import Any, Final

from cve_repro import jsonutil
from cve_repro.candidate import load_candidate_bundle
from cve_repro.git_bundle import GitBundleError, GitRepository
from cve_repro.verify.sandbox import (
    DEFAULT_VERIFY_IMAGE,
    DockerSandbox,
    ExecutionBackend,
    LocalProcessRunner,
    MountSpec,
    SandboxLimits,
    ensure_dependency_image,
)

COVERAGE_CFLAGS: Final[str] = (
    "-fprofile-instr-generate -fcoverage-mapping -fsanitize-recover=address,undefined"
)
_HUNK_RE: Final[re.Pattern[str]] = re.compile(
    r"^@@\s+-([0-9]+)(?:,([0-9]+))?\s+\+([0-9]+)(?:,([0-9]+))?\s+@@(?:\s*(.*))?$"
)


@dataclass(frozen=True)
class PatchTarget:
    """Patched file and vulnerable-side line numbers extracted from ``fix.patch``."""

    path: str
    changed_lines: tuple[int, ...]
    hunk_contexts: tuple[str, ...]


@dataclass(frozen=True)
class FileCoverageSummary:
    file: str
    reached_patch: bool
    patched_lines_hit: tuple[int, ...]
    patched_lines_missed: tuple[int, ...]
    reached_functions: tuple[str, ...]
    unreached_functions: tuple[str, ...]
    executed_line_count: int
    stopped_near_line: int | None
    stopped_near_code: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "reached_patch": self.reached_patch,
            "patched_lines_hit": list(self.patched_lines_hit),
            "patched_lines_missed": list(self.patched_lines_missed),
            "reached_functions": list(self.reached_functions),
            "unreached_functions": list(self.unreached_functions),
            "executed_line_count": self.executed_line_count,
            "stopped_near_line": self.stopped_near_line,
            "stopped_near_code": self.stopped_near_code,
        }


@dataclass(frozen=True)
class CoverageReport:
    ok: bool
    reached_patch: bool
    input_used: str
    exit_code: int | None
    files: tuple[FileCoverageSummary, ...]
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "reached_patch": self.reached_patch,
            "input_used": self.input_used,
            "exit_code": self.exit_code,
            "files": [f.as_dict() for f in self.files],
            "error": self.error,
        }


def parse_patch_targets(patch_text: str) -> tuple[PatchTarget, ...]:
    """Extract vulnerable-side patched file paths and changed line numbers from unified diff."""
    per_file_lines: dict[str, set[int]] = {}
    per_file_ctx: dict[str, list[str]] = {}
    current_file: str | None = None
    old_line = 0
    in_hunk = False

    for raw_line in patch_text.splitlines():
        if raw_line.startswith("--- "):
            path_part = raw_line[4:].strip().split("\t", 1)[0]
            if path_part == "/dev/null":
                current_file = None
            else:
                cleaned = path_part[2:] if path_part.startswith("a/") else path_part
                current_file = posixpath.normpath(cleaned.replace("\\", "/"))
                per_file_lines.setdefault(current_file, set())
                per_file_ctx.setdefault(current_file, [])
            in_hunk = False
            continue
        if raw_line.startswith("+++ "):
            continue
        hunk = _HUNK_RE.match(raw_line)
        if hunk and current_file is not None:
            old_line = int(hunk.group(1))
            in_hunk = True
            ctx = (hunk.group(5) or "").strip()
            if ctx and ctx not in per_file_ctx[current_file]:
                per_file_ctx[current_file].append(ctx)
            continue
        if not in_hunk or current_file is None:
            continue
        if raw_line.startswith("-"):
            per_file_lines[current_file].add(old_line)
            old_line += 1
        elif raw_line.startswith("+"):
            # Pure insertion: mark the vulnerable line right at the insertion point.
            if old_line > 0:
                per_file_lines[current_file].add(old_line)
        elif raw_line.startswith(" "):
            old_line += 1
        elif raw_line.startswith("diff "):
            in_hunk = False
            current_file = None

    targets: list[PatchTarget] = []
    for path in sorted(per_file_lines):
        targets.append(
            PatchTarget(
                path=path,
                changed_lines=tuple(sorted(per_file_lines[path])),
                hunk_contexts=tuple(per_file_ctx.get(path, ())),
            )
        )
    return tuple(targets)


def _line_counts_from_segments(segments: Sequence[Sequence[Any]]) -> dict[int, int]:
    """Derive per-line max execution count from ``llvm-cov export`` segments."""
    line_counts: dict[int, int] = {}
    prev_line: int | None = None
    prev_count = 0
    prev_has_count = False
    for seg in segments:
        if len(seg) < 4:
            continue
        line = int(seg[0])
        count = int(seg[2])
        has_count = bool(seg[3])
        is_gap = bool(seg[5]) if len(seg) >= 6 else False
        if prev_line is not None and prev_has_count and line > prev_line:
            for mid in range(prev_line + 1, line):
                line_counts[mid] = max(line_counts.get(mid, 0), prev_count)
        if has_count and not is_gap:
            line_counts[line] = max(line_counts.get(line, 0), count)
        prev_line = line
        prev_count = count
        prev_has_count = has_count and not is_gap
    return line_counts


def summarize_llvm_cov_export(
    cov_json: Mapping[str, Any],
    targets: Sequence[PatchTarget],
    *,
    source_texts: Mapping[str, str] | None = None,
) -> tuple[FileCoverageSummary, ...]:
    """Summarize ``llvm-cov export`` JSON against ``fix.patch`` targets."""
    data_list = cov_json.get("data")
    if not isinstance(data_list, list) or not data_list:
        return ()
    data0 = data_list[0]
    if not isinstance(data0, Mapping):
        return ()

    files_entries = data0.get("files") or []
    funcs_entries = data0.get("functions") or []

    def _matches_target(full_name: str, rel_target: str) -> bool:
        norm = posixpath.normpath(full_name.replace("\\", "/"))
        norm_t = posixpath.normpath(rel_target.replace("\\", "/"))
        return norm == norm_t or norm.endswith("/" + norm_t)

    summaries: list[FileCoverageSummary] = []
    for target in targets:
        line_counts: dict[int, int] = {}
        for entry in files_entries:
            if not isinstance(entry, Mapping):
                continue
            fname = entry.get("filename")
            if isinstance(fname, str) and _matches_target(fname, target.path):
                segments = entry.get("segments")
                if isinstance(segments, list):
                    for ln, cnt in _line_counts_from_segments(segments).items():
                        line_counts[ln] = max(line_counts.get(ln, 0), cnt)

        reached_funcs: list[str] = []
        unreached_funcs: list[str] = []
        for fn in funcs_entries:
            if not isinstance(fn, Mapping):
                continue
            fn_files = fn.get("filenames")
            fn_name = fn.get("name")
            fn_count = fn.get("count", 0)
            if not isinstance(fn_name, str) or not isinstance(fn_files, list):
                continue
            if any(isinstance(f, str) and _matches_target(f, target.path) for f in fn_files):
                if int(fn_count) > 0:
                    reached_funcs.append(fn_name)
                else:
                    unreached_funcs.append(fn_name)

        hit: list[int] = []
        missed: list[int] = []
        for ln in target.changed_lines:
            # Also treat immediate +/-1 neighbor line as hit for brace/macro alignment.
            if (
                line_counts.get(ln, 0) > 0
                or line_counts.get(ln - 1, 0) > 0
                or line_counts.get(ln + 1, 0) > 0
            ):
                hit.append(ln)
            else:
                missed.append(ln)

        executed_lines = sorted(ln for ln, cnt in line_counts.items() if cnt > 0)
        stopped_line: int | None = None
        stopped_code: str | None = None
        if missed and executed_lines:
            first_miss = missed[0]
            before = [ln for ln in executed_lines if ln < first_miss]
            if before:
                stopped_line = before[-1]
                if source_texts and target.path in source_texts:
                    src_lines = source_texts[target.path].splitlines()
                    if 1 <= stopped_line <= len(src_lines):
                        stopped_code = src_lines[stopped_line - 1].strip()[:200]

        summaries.append(
            FileCoverageSummary(
                file=target.path,
                reached_patch=len(hit) > 0,
                patched_lines_hit=tuple(hit),
                patched_lines_missed=tuple(missed),
                reached_functions=tuple(sorted(set(reached_funcs))),
                unreached_functions=tuple(sorted(set(unreached_funcs))),
                executed_line_count=len(executed_lines),
                stopped_near_line=stopped_line,
                stopped_near_code=stopped_code,
            )
        )
    return tuple(summaries)


def probe_candidate_coverage(
    candidate_dir: Path,
    *,
    input_path: Path | None = None,
    local: bool = True,
    base_image: str = DEFAULT_VERIFY_IMAGE,
    seccomp_path: Path | None = None,
    backend: ExecutionBackend | None = None,
    build_timeout_seconds: float = 300.0,
    replay_timeout_seconds: float = 30.0,
) -> CoverageReport:
    """Build ``vulnerable`` with ``llvm-cov`` instrumentation and report patch reachability."""
    from cve_repro.verify.verifier import (
        _build_replay_command,
        _chmod_tree_for_nonroot,
        _prepare_build_workspace,
    )

    resolved_cand = Path(candidate_dir).resolve()
    candidate = load_candidate_bundle(resolved_cand)

    patch_file = jsonutil.resolve_inside(resolved_cand, candidate.repository["patch"])
    targets = parse_patch_targets(patch_file.read_text(encoding="utf-8", errors="replace"))
    if not targets:
        return CoverageReport(
            ok=False,
            reached_patch=False,
            input_used="",
            exit_code=None,
            files=(),
            error="no patched file hunks could be parsed from fix.patch",
        )

    # Pick input: explicit --input > inputs.candidate > inputs.seed_corpus[0] > inputs.normal
    if input_path is not None:
        chosen_input = Path(input_path).resolve()
        if not chosen_input.is_file():
            return CoverageReport(
                ok=False,
                reached_patch=False,
                input_used=str(input_path),
                exit_code=None,
                files=(),
                error=f"input file not found: {input_path}",
            )
        input_label = str(chosen_input)
    elif candidate.inputs.get("candidate") is not None:
        rel = str(candidate.inputs["candidate"])
        chosen_input = jsonutil.resolve_inside(resolved_cand, rel)
        input_label = rel
    elif candidate.inputs.get("seed_corpus"):
        rel = str(candidate.inputs["seed_corpus"][0])
        chosen_input = jsonutil.resolve_inside(resolved_cand, rel)
        input_label = rel
    else:
        rel = str(candidate.inputs["normal"])
        chosen_input = jsonutil.resolve_inside(resolved_cand, rel)
        input_label = rel

    with tempfile.TemporaryDirectory(prefix="cve-repro-cov-") as tmp:
        tmp_root = Path(tmp)
        bundle_file = jsonutil.resolve_inside(
            resolved_cand, candidate.repository["bundle"]
        )
        refs_map = candidate.repository.get("refs") or {
            "vulnerable": "refs/heads/vulnerable",
            "fixed": "refs/heads/fixed",
        }
        vuln_ref = str(refs_map["vulnerable"])
        try:
            git_repo = GitRepository.from_bundle(
                bundle_file, tmp_root / "bare.git", refs=(vuln_ref,)
            )
            vuln_oid = git_repo.resolve_commit(
                vuln_ref, candidate.repository["vulnerable_commit"]
            )
            vuln_tree = git_repo.export_tree(vuln_oid, resolve_internal_symlinks=True)
        except GitBundleError as error:
            return CoverageReport(
                ok=False,
                reached_patch=False,
                input_used=input_label,
                exit_code=None,
                files=(),
                error=f"failed to export vulnerable commit: {error}",
            )

        work_root = tmp_root / "work-cov"
        src_dir, _ = _prepare_build_workspace(
            work_root,
            src_tree=vuln_tree,
            candidate=candidate,
            candidate_dir=resolved_cand,
            local_mode=local,
            extra_cflags=COVERAGE_CFLAGS,
        )
        cov_dir = work_root / "_cov"
        cov_dir.mkdir(parents=True, exist_ok=True)
        if not local:
            _chmod_tree_for_nonroot(work_root)

        runner: ExecutionBackend
        image_ref: str
        if local:
            runner = backend if backend is not None else LocalProcessRunner()
            image_ref = "local-cov"
        else:
            sandbox = (
                backend
                if isinstance(backend, DockerSandbox)
                else DockerSandbox(seccomp_path=seccomp_path)
            )
            runner = backend if backend is not None else sandbox
            req_base = candidate.environment.get("base_image") or base_image
            if backend is not None and not isinstance(backend, DockerSandbox):
                image_ref = req_base
            else:
                image_ref, _ = ensure_dependency_image(
                    req_base, candidate.environment.get("apt_packages", [])
                )

        build_res = runner.run(
            image=image_ref,
            command=["python3", "/work/_run_build.py"],
            workdir="/work/src",
            mounts=[MountSpec(work_root, "/work", read_only=False)],
            env={"HOME": "/tmp"},
            limits=SandboxLimits(
                timeout_seconds=build_timeout_seconds,
                memory="4g",
                cpus="2",
                pids_limit=256,
                tmpfs_size="512m",
            ),
        )
        if build_res.exit_code != 0 or build_res.error or build_res.timed_out:
            err_tail = (
                build_res.stderr.decode("utf-8", "replace")[-1500:]
                or build_res.stdout.decode("utf-8", "replace")[-1500:]
            )
            return CoverageReport(
                ok=False,
                reached_patch=False,
                input_used=input_label,
                exit_code=build_res.exit_code,
                files=(),
                error=f"coverage build failed (exit={build_res.exit_code}): {err_tail}",
            )

        # Stage input and execute instrumented binary to collect .profraw.
        input_stage = tmp_root / "input.bin"
        raw_input = chosen_input.read_bytes()
        input_stage.write_bytes(raw_input)
        input_stage.chmod(0o644)

        replay_cmd, use_stdin = _build_replay_command(candidate)
        run_env = dict(candidate.environment.get("env", {}))
        run_env.update(
            {
                "HOME": "/tmp",
                "ASAN_OPTIONS": "halt_on_error=0:detect_leaks=0:symbolize=1",
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=0",
                "LLVM_PROFILE_FILE": "/work/_cov/default.profraw",
            }
        )
        run_res = runner.run(
            image=image_ref,
            command=replay_cmd,
            workdir="/work/src",
            mounts=[
                MountSpec(work_root, "/work", read_only=False),
                MountSpec(input_stage, "/work/input", read_only=True),
            ],
            env=run_env,
            limits=SandboxLimits(
                timeout_seconds=replay_timeout_seconds,
                memory="1g",
                cpus="1",
                pids_limit=64,
            ),
            stdin_bytes=raw_input if use_stdin else None,
        )

        profraw = cov_dir / "default.profraw"
        if not profraw.is_file() or profraw.stat().st_size == 0:
            return CoverageReport(
                ok=False,
                reached_patch=False,
                input_used=input_label,
                exit_code=run_res.exit_code,
                files=(),
                error=(
                    "no LLVM profile data generated (ensure build uses clang so "
                    "-fprofile-instr-generate -fcoverage-mapping emits .profraw)"
                ),
            )

        # Merge profraw -> profdata and export JSON via llvm-cov.
        target_bin = f"/work/src/{candidate.entry['target_binary']}"
        export_script = (
            "llvm-profdata merge -sparse /work/_cov/default.profraw -o /work/_cov/merged.profdata "
            f"&& llvm-cov export --format=text --instr-profile=/work/_cov/merged.profdata {target_bin}"
        )
        cov_res = runner.run(
            image=image_ref,
            command=["sh", "-ec", export_script],
            workdir="/work/src",
            mounts=[MountSpec(work_root, "/work", read_only=False)],
            env={"HOME": "/tmp"},
            limits=SandboxLimits(timeout_seconds=60.0, memory="1g", cpus="1", pids_limit=64),
        )
        if cov_res.exit_code != 0:
            return CoverageReport(
                ok=False,
                reached_patch=False,
                input_used=input_label,
                exit_code=run_res.exit_code,
                files=(),
                error=f"llvm-cov export failed: {cov_res.stderr.decode('utf-8', 'replace')[:500]}",
            )

        try:
            cov_doc = json.loads(cov_res.stdout.decode("utf-8", "replace"))
        except ValueError as error:
            return CoverageReport(
                ok=False,
                reached_patch=False,
                input_used=input_label,
                exit_code=run_res.exit_code,
                files=(),
                error=f"failed to parse llvm-cov JSON output: {error}",
            )

        source_texts: dict[str, str] = {}
        for target in targets:
            src_file = src_dir / target.path
            if src_file.is_file():
                source_texts[target.path] = src_file.read_text(
                    encoding="utf-8", errors="replace"
                )

        summaries = summarize_llvm_cov_export(
            cov_doc, targets, source_texts=source_texts
        )
        return CoverageReport(
            ok=True,
            reached_patch=any(s.reached_patch for s in summaries),
            input_used=input_label,
            exit_code=run_res.exit_code,
            files=summaries,
        )
