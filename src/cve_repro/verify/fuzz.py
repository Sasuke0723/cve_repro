"""Stage 2 offline libFuzzer handoff for ``mode="guided"`` candidates (§6 Phase 2)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
import re
import time
from typing import Any, Final

from cve_repro.verify.sandbox import (
    ExecutionBackend,
    MountSpec,
    SandboxLimits,
)

_STAT_RE: Final[re.Pattern[str]] = re.compile(
    r"^stat::([A-Za-z0-9_]+):\s*([0-9]+)\s*$", re.MULTILINE
)


@dataclass(frozen=True)
class FuzzResult:
    """Outcome of a bounded offline libFuzzer run inside Stage 2."""

    found_crash: bool
    crash_bytes: bytes | None
    artifact_name: str | None
    duration_seconds: float
    exit_code: int | None
    timed_out: bool
    log_truncated: bool
    stats: dict[str, int]
    log: str
    error: str | None = None

    def summary_dict(self) -> dict[str, Any]:
        return {
            "found_crash": self.found_crash,
            "artifact_name": self.artifact_name,
            "crash_size_bytes": len(self.crash_bytes) if self.crash_bytes is not None else None,
            "duration_seconds": round(self.duration_seconds, 6),
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "log_truncated": self.log_truncated,
            "stats": self.stats,
            "error": self.error,
        }


def parse_libfuzzer_stats(text: str) -> dict[str, int]:
    """Extract ``stat::*`` counters printed by libFuzzer ``-print_final_stats=1``."""
    stats: dict[str, int] = {}
    for match in _STAT_RE.finditer(text):
        stats[match.group(1)] = int(match.group(2))
    return stats


def _pick_crash_artifact(artifacts_dir: Path) -> Path | None:
    if not artifacts_dir.is_dir():
        return None
    files = sorted(
        p for p in artifacts_dir.iterdir() if p.is_file() and not p.is_symlink()
    )
    if not files:
        return None
    # Prefer memory-safety crash-* artifacts over timeout-/oom- artifacts.
    for prefix in ("crash-", "leak-", "oom-", "timeout-"):
        for candidate in files:
            if candidate.name.startswith(prefix):
                return candidate
    return files[0]


def run_offline_fuzzer(
    *,
    runner: ExecutionBackend,
    image_ref: str,
    vuln_src_dir: Path,
    target_binary: str,
    seed_files: Sequence[Path],
    fuzz_work_dir: Path,
    max_fuzz_seconds: int,
    env: dict[str, str],
    local_mode: bool = False,
    memory: str = "2g",
    cpus: str = "1",
    pids_limit: int = 128,
) -> FuzzResult:
    """Run libFuzzer inside an isolated offline Stage 2 container to find a crash seed."""
    corpus_dir = fuzz_work_dir / "corpus"
    artifacts_dir = fuzz_work_dir / "artifacts"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    for index, seed in enumerate(seed_files):
        dest = corpus_dir / f"seed_{index:04d}_{seed.name}"
        dest.write_bytes(seed.read_bytes())
        dest.chmod(0o644)

    if not local_mode:
        fuzz_work_dir.chmod(0o777)
        corpus_dir.chmod(0o777)
        artifacts_dir.chmod(0o777)

    fuzz_cmd = [
        f"/work/src/{target_binary}",
        "/work/fuzz/corpus",
        "-artifact_prefix=/work/fuzz/artifacts/",
        f"-max_total_time={max(1, int(max_fuzz_seconds))}",
        "-print_final_stats=1",
        "-error_exitcode=86",
    ]
    limits = SandboxLimits(
        timeout_seconds=float(max(1, int(max_fuzz_seconds))) + 30.0,
        memory=memory,
        cpus=cpus,
        pids_limit=pids_limit,
        tmpfs_size="256m",
    )

    started = time.monotonic()
    res = runner.run(
        image=image_ref,
        command=fuzz_cmd,
        workdir="/work/src",
        mounts=[
            MountSpec(vuln_src_dir, "/work/src", read_only=True),
            MountSpec(fuzz_work_dir, "/work/fuzz", read_only=False),
        ],
        env=env,
        limits=limits,
    )
    elapsed = time.monotonic() - started
    combined_log = (
        res.stdout.decode("utf-8", "replace")
        + ("\n--- STDERR ---\n" if res.stderr else "")
        + res.stderr.decode("utf-8", "replace")
    )
    stats = parse_libfuzzer_stats(combined_log)
    artifact = _pick_crash_artifact(artifacts_dir)
    if artifact is not None:
        return FuzzResult(
            found_crash=True,
            crash_bytes=artifact.read_bytes(),
            artifact_name=artifact.name,
            duration_seconds=elapsed,
            exit_code=res.exit_code,
            timed_out=res.timed_out,
            log_truncated=res.log_truncated,
            stats=stats,
            log=combined_log,
            error=res.error,
        )
    return FuzzResult(
        found_crash=False,
        crash_bytes=None,
        artifact_name=None,
        duration_seconds=elapsed,
        exit_code=res.exit_code,
        timed_out=res.timed_out,
        log_truncated=res.log_truncated,
        stats=stats,
        log=combined_log,
        error=res.error,
    )
