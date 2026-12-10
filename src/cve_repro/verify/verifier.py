"""Stage 2 deterministic verifier orchestration (§5)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any, Final

from cve_repro import jsonutil
from cve_repro.candidate import CandidateBundle, load_candidate_bundle
from cve_repro.git_bundle import GitBundleError, GitRepository, write_exported_tree
from cve_repro.verify.anti_cheat import AntiCheatResult, scan_harness_file
from cve_repro.verify.bundle import write_evidence_bundle
from cve_repro.verify.compile_flags import (
    BuildFlagsReport,
    ComparabilityResult,
    build_flags_report,
    compare_build_flags,
    install_cc_shims,
)
from cve_repro.verify.fuzz import FuzzResult, run_offline_fuzzer
from cve_repro.verify.sandbox import (
    DEFAULT_VERIFY_IMAGE,
    DockerSandbox,
    ExecutionBackend,
    ExecutionResult,
    LocalProcessRunner,
    MountSpec,
    SandboxError,
    SandboxLimits,
    ensure_dependency_image,
)
from cve_repro.verify.verdict import ReplayRecord, VerdictDecision, compute_verdict

STAGE2_ASAN_OPTIONS: Final[str] = (
    "exitcode=86:abort_on_error=0:detect_leaks=0:symbolize=1:print_stacktrace=1"
)
STAGE2_UBSAN_OPTIONS: Final[str] = "print_stacktrace=1:halt_on_error=1:exitcode=86"
STAGE2_TSAN_OPTIONS: Final[str] = "halt_on_error=1:exitcode=86:symbolize=1"

_BUILD_DRIVER_SCRIPT: Final[str] = """#!/usr/bin/env python3
import json
import os
import subprocess
import sys

def run_step(name: str, argv: list[str], env: dict[str, str]) -> int:
    print(f"=== [cve-repro] step: {name}: {argv} ===", flush=True)
    proc = subprocess.run(argv, cwd="/work/src", env=env, check=False)
    return int(proc.returncode)

def main() -> int:
    os.umask(0o000)
    with open("/work/_build_plan.json", "r", encoding="utf-8") as handle:
        plan = json.load(handle)
    base_env = os.environ.copy()
    base_env.update(plan.get("env", {}))
    shim_dir = "/work/_shim"
    base_env["PATH"] = shim_dir + os.pathsep + base_env.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    base_env["HOME"] = "/tmp"
    log_file = "/work/_logs/cc-shim.log"

    configure = plan.get("configure")
    if configure:
        cfg_env = dict(base_env)
        cfg_env.pop("CVE_REPRO_CC_SHIM_LOG", None)
        rc = run_step("configure", configure, cfg_env)
        if rc != 0:
            return rc

    build_env = dict(base_env)
    build_env["CVE_REPRO_CC_SHIM_LOG"] = log_file
    extra_cflags = plan.get("extra_cflags")
    if extra_cflags:
        build_env["CVE_REPRO_EXTRA_CFLAGS"] = extra_cflags
    rc = run_step("build", plan["build"], build_env)
    if rc != 0:
        return rc

    install = plan.get("install")
    if install:
        rc = run_step("install", install, build_env)
        if rc != 0:
            return rc

    for rel_out in plan.get("outputs", []):
        out_path = os.path.join("/work/src", rel_out)
        if not os.path.isfile(out_path):
            print(f"[cve-repro] missing expected build output: {rel_out}", file=sys.stderr, flush=True)
            return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
"""


@dataclass(frozen=True)
class VerifyConfig:
    base_image: str = DEFAULT_VERIFY_IMAGE
    seccomp_path: Path | None = None
    build_timeout_seconds: float = 300.0
    build_memory: str = "4g"
    build_cpus: str = "2"
    build_pids_limit: int = 256
    replay_timeout_seconds: float = 30.0
    replay_memory: str = "1g"
    replay_cpus: str = "1"
    replay_pids_limit: int = 64


@dataclass(frozen=True)
class VerifyOutcome:
    decision: VerdictDecision
    bundle_dir: Path | None
    build_ok: bool
    comparability: ComparabilityResult | None
    anti_cheat: AntiCheatResult
    runs: tuple[ReplayRecord, ...]
    timing: dict[str, float]
    build_logs: dict[str, str]
    fuzz_result: FuzzResult | None = None


def _chmod_tree_for_nonroot(root: Path) -> None:
    """Make staged scratch files readable/writable by container UID 65534:65534."""
    root.chmod(0o777)
    for current, dirs, files in os.walk(root):
        cur_path = Path(current)
        cur_path.chmod(0o777)
        for dirname in dirs:
            (cur_path / dirname).chmod(0o777)
        for filename in files:
            fpath = cur_path / filename
            mode = fpath.stat().st_mode
            is_exec = bool(mode & 0o111)
            fpath.chmod(0o777 if is_exec else 0o666)


def _find_compile_commands(src_dir: Path) -> Path | None:
    preferred = [
        src_dir / "build" / "compile_commands.json",
        src_dir / "compile_commands.json",
    ]
    for candidate in preferred:
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    for found in sorted(src_dir.rglob("compile_commands.json")):
        if found.is_file() and not found.is_symlink():
            return found
    return None


def _build_replay_command(
    candidate: CandidateBundle, *, container_src_root: str = "/work/src"
) -> tuple[list[str], bool]:
    """Return ``(argv, send_input_on_stdin)`` for L1/L2/L3 replay execution."""
    target_bin = f"{container_src_root}/{candidate.entry['target_binary']}"
    harness_rel = candidate.entry.get("harness")
    harness_abs = f"{container_src_root}/{harness_rel}" if harness_rel else ""
    input_path = "/work/input"
    template = candidate.entry.get("command_template")
    if template:
        uses_input_placeholder = any("{input}" in tok for tok in template)
        cmd = [
            tok.replace("{binary}", target_bin)
            .replace("{input}", input_path)
            .replace("{harness}", harness_abs)
            for tok in template
        ]
        return cmd, not uses_input_placeholder
    # Default: pass input file as argv[1] AND feed its bytes on stdin so harnesses
    # reading either argv[1] or stdin (and libFuzzer targets taking a file arg) work.
    return [target_bin, input_path], True


def _load_agent_audit(candidate_dir: Path, candidate: CandidateBundle) -> dict[str, Any]:
    audit_file = candidate_dir / "agent_audit.json"
    if audit_file.is_file() and not audit_file.is_symlink():
        try:
            loaded = jsonutil.loads_strict(audit_file.read_bytes())
            if isinstance(loaded, dict):
                return loaded
        except jsonutil.StrictJsonError:
            pass
    if candidate.agent_audit is not None:
        return dict(candidate.agent_audit)
    return {"driver": "manual", "model_version": "unknown"}


def _prepare_build_workspace(
    work_root: Path,
    *,
    src_tree: Any,
    candidate: CandidateBundle,
    candidate_dir: Path,
    local_mode: bool,
    extra_cflags: str | None = None,
) -> tuple[Path, Path]:
    """Materialize pristine source tree, optional harness, build plan, and cc-shims."""
    work_root.mkdir(parents=True, exist_ok=True)
    src_dir = work_root / "src"
    write_exported_tree(src_tree, src_dir, read_only=False)

    if candidate.entry["harness"] is not None:
        harness_src = jsonutil.resolve_inside(candidate_dir, candidate.entry["harness"])
        harness_dst = jsonutil.resolve_inside(src_dir, candidate.entry["harness"])
        harness_dst.parent.mkdir(parents=True, exist_ok=True)
        harness_dst.write_bytes(harness_src.read_bytes())

    shim_dir = work_root / "_shim"
    logs_dir = work_root / "_logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    shim_log = logs_dir / "cc-shim.log"
    shim_log.write_text("", encoding="utf-8")
    install_cc_shims(shim_dir, shim_log)

    merged_env: dict[str, str] = {}
    merged_env.update(candidate.environment.get("env", {}))
    merged_env.update(candidate.build_spec.get("env", {}))

    plan: dict[str, Any] = {
        "configure": candidate.build_spec.get("configure"),
        "build": candidate.build_spec["build"],
        "install": candidate.build_spec.get("install"),
        "outputs": candidate.build_spec["outputs"],
        "env": merged_env,
    }
    if extra_cflags:
        plan["extra_cflags"] = extra_cflags
    (work_root / "_build_plan.json").write_text(
        json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    driver_script = _BUILD_DRIVER_SCRIPT
    if local_mode:
        driver_script = driver_script.replace("/work", str(work_root.resolve()))
    driver_path = work_root / "_run_build.py"
    driver_path.write_text(driver_script, encoding="utf-8")
    driver_path.chmod(0o755)

    if not local_mode:
        _chmod_tree_for_nonroot(work_root)
    return src_dir, shim_log


def _run_verification_pipeline(
    candidate_dir: Path,
    *,
    out_dir: Path | None,
    config: VerifyConfig,
    backend: ExecutionBackend | None,
    local_mode: bool,
    single_round: bool,
) -> VerifyOutcome:
    t_start = time.monotonic()
    resolved_cand_dir = Path(candidate_dir).resolve()
    candidate = load_candidate_bundle(resolved_cand_dir)

    if candidate.runtime != "c":
        raise ValueError(
            f"runtime={candidate.runtime!r} is not supported yet (currently 'c')"
        )

    agent_audit = _load_agent_audit(resolved_cand_dir, candidate)

    # 1. Export pristine double-version source trees from the official read-only repo.bundle.
    with tempfile.TemporaryDirectory(prefix="cve-repro-verify-") as tmp:
        tmp_root = Path(tmp)
        bundle_file = jsonutil.resolve_inside(
            resolved_cand_dir, candidate.repository["bundle"]
        )
        refs_map = candidate.repository.get("refs") or {
            "vulnerable": "refs/heads/vulnerable",
            "fixed": "refs/heads/fixed",
        }
        vuln_ref = str(refs_map["vulnerable"])
        fix_ref = str(refs_map["fixed"])

        try:
            git_repo = GitRepository.from_bundle(
                bundle_file,
                tmp_root / "bare.git",
                refs=(vuln_ref, fix_ref),
            )
            vuln_oid = git_repo.resolve_commit(
                vuln_ref, candidate.repository["vulnerable_commit"]
            )
            fix_oid = git_repo.resolve_commit(
                fix_ref, candidate.repository["fixed_commit"]
            )
            vuln_tree = git_repo.export_tree(vuln_oid, resolve_internal_symlinks=True)
            fix_tree = git_repo.export_tree(fix_oid, resolve_internal_symlinks=True)
        except GitBundleError as error:
            raise ValueError(f"official repo.bundle export failed: {error}") from error

        repo_paths = set(vuln_tree.files) | set(fix_tree.files)

        # 2. Static anti-cheat check on harness.* (and collision with repo files).
        harness_file = (
            jsonutil.resolve_inside(resolved_cand_dir, candidate.entry["harness"])
            if candidate.entry["harness"] is not None
            else None
        )
        anti_cheat = scan_harness_file(
            harness_file,
            harness_rel_path=candidate.entry["harness"],
            repo_paths=repo_paths,
            oracle_kind=candidate.oracle["kind"],
        )

        # Resolve execution backend, image digest, and seccomp digest.
        runner: ExecutionBackend
        image_ref: str
        image_digest: str
        seccomp_digest: str
        if local_mode:
            runner = backend if backend is not None else LocalProcessRunner()
            image_ref = "local-self-check"
            image_digest = "local-self-check"
            seccomp_digest = "local-self-check"
        else:
            sandbox = (
                backend
                if isinstance(backend, DockerSandbox)
                else DockerSandbox(seccomp_path=config.seccomp_path)
            )
            runner = backend if backend is not None else sandbox
            seccomp_digest = sandbox.seccomp_digest
            requested_base = candidate.environment.get("base_image") or config.base_image
            if backend is not None and not isinstance(backend, DockerSandbox):
                image_ref = requested_base
                image_digest = requested_base
            else:
                image_ref, image_digest = ensure_dependency_image(
                    requested_base, candidate.environment.get("apt_packages", [])
                )

        build_logs: dict[str, str] = {"vulnerable": "", "fixed": ""}
        raw_compile_evidence: dict[str, tuple[str, bytes]] = {}
        flags_reports: dict[str, BuildFlagsReport] = {}
        comparability: ComparabilityResult | None = None
        runs: list[ReplayRecord] = []
        build_ok = False
        build_error: str | None = None
        fuzz_result: FuzzResult | None = None
        cand_bytes_override: bytes | None = None
        t_build_start = time.monotonic()

        if anti_cheat.ok:
            build_dirs: dict[str, Path] = {}
            build_limits = SandboxLimits(
                timeout_seconds=config.build_timeout_seconds,
                memory=config.build_memory,
                cpus=config.build_cpus,
                pids_limit=config.build_pids_limit,
                tmpfs_size="512m",
            )
            build_ok = True
            for version, tree in (("vulnerable", vuln_tree), ("fixed", fix_tree)):
                work_root = tmp_root / f"work-{version}"
                src_dir, shim_log = _prepare_build_workspace(
                    work_root,
                    src_tree=tree,
                    candidate=candidate,
                    candidate_dir=resolved_cand_dir,
                    local_mode=local_mode,
                )
                build_dirs[version] = src_dir

                res: ExecutionResult = runner.run(
                    image=image_ref,
                    command=["python3", "/work/_run_build.py"],
                    workdir="/work/src",
                    mounts=[MountSpec(work_root, "/work", read_only=False)],
                    env={"HOME": "/tmp"},
                    limits=build_limits,
                )
                combined_log = (
                    res.stdout.decode("utf-8", "replace")
                    + ("\n--- STDERR ---\n" if res.stderr else "")
                    + res.stderr.decode("utf-8", "replace")
                )
                build_logs[version] = combined_log
                if res.error or res.timed_out or res.oom_killed or res.exit_code != 0:
                    build_ok = False
                    build_error = (
                        f"{version} build failed "
                        f"(exit={res.exit_code}, timed_out={res.timed_out}, "
                        f"oom={res.oom_killed}, error={res.error})"
                    )
                    break

                cc_path = _find_compile_commands(src_dir)
                if cc_path is not None:
                    raw_compile_evidence[version] = (
                        "compile_commands.json",
                        cc_path.read_bytes(),
                    )
                elif shim_log.is_file() and shim_log.stat().st_size > 0:
                    raw_compile_evidence[version] = (
                        "cc-shim.log",
                        shim_log.read_bytes(),
                    )
                src_root_label = str(src_dir.resolve()) if local_mode else "/work/src"
                flags_reports[version] = build_flags_report(
                    build_kind=candidate.build_spec["kind"],
                    declared_compile_flags=candidate.build_spec["declared_compile_flags"],
                    compile_commands_path=cc_path,
                    cc_shim_log_path=shim_log,
                    build_argv=candidate.build_spec["build"],
                    src_root=src_root_label,
                    build_root=f"{src_root_label}/build",
                )

            t_build_done = time.monotonic()

            if build_ok:
                comparability = compare_build_flags(
                    flags_reports["vulnerable"], flags_reports["fixed"]
                )

            if build_ok and comparability is not None and comparability.comparable:
                normal_src = jsonutil.resolve_inside(
                    resolved_cand_dir, candidate.inputs["normal"]
                )
                replay_env: dict[str, str] = dict(candidate.environment.get("env", {}))
                replay_env.update(
                    {
                        "HOME": "/tmp",
                        "ASAN_OPTIONS": STAGE2_ASAN_OPTIONS,
                        "UBSAN_OPTIONS": STAGE2_UBSAN_OPTIONS,
                        "TSAN_OPTIONS": STAGE2_TSAN_OPTIONS,
                    }
                )

                cand_bytes: bytes | None = None
                if candidate.mode == "fixed":
                    assert candidate.inputs["candidate"] is not None
                    cand_src = jsonutil.resolve_inside(
                        resolved_cand_dir, candidate.inputs["candidate"]
                    )
                    cand_bytes = cand_src.read_bytes()
                else:
                    # Guided mode: run bounded offline libFuzzer on pristine vulnerable build.
                    seed_files = [
                        jsonutil.resolve_inside(resolved_cand_dir, rel)
                        for rel in candidate.inputs["seed_corpus"]
                    ]
                    max_fuzz = int(candidate.exploration.get("max_fuzz_seconds", 300))
                    if single_round:
                        max_fuzz = min(max_fuzz, 30)
                    fuzz_work = tmp_root / "fuzz-work"
                    fuzz_result = run_offline_fuzzer(
                        runner=runner,
                        image_ref=image_ref,
                        vuln_src_dir=build_dirs["vulnerable"],
                        target_binary=candidate.entry["target_binary"],
                        seed_files=seed_files,
                        fuzz_work_dir=fuzz_work,
                        max_fuzz_seconds=max_fuzz,
                        env=replay_env,
                        local_mode=local_mode,
                    )
                    if fuzz_result.found_crash and fuzz_result.crash_bytes is not None:
                        cand_bytes = fuzz_result.crash_bytes
                        cand_bytes_override = fuzz_result.crash_bytes

                if cand_bytes is not None:
                    # Stage inputs with world-readable permissions for UID 65534:65534.
                    inputs_stage = tmp_root / "inputs"
                    inputs_stage.mkdir(mode=0o755)
                    normal_stage = inputs_stage / "normal"
                    cand_stage = inputs_stage / "candidate"
                    normal_bytes = normal_src.read_bytes()
                    normal_stage.write_bytes(normal_bytes)
                    cand_stage.write_bytes(cand_bytes)
                    normal_stage.chmod(0o644)
                    cand_stage.chmod(0o644)

                    replay_cmd, use_stdin = _build_replay_command(candidate)
                    replay_limits = SandboxLimits(
                        timeout_seconds=config.replay_timeout_seconds,
                        memory=config.replay_memory,
                        cpus=config.replay_cpus,
                        pids_limit=config.replay_pids_limit,
                        tmpfs_size="256m",
                    )

                    slots: list[tuple[str, Path, bytes]] = (
                        [("normal", normal_stage, normal_bytes), ("candidate_1", cand_stage, cand_bytes)]
                        if single_round
                        else [
                            ("normal", normal_stage, normal_bytes),
                            ("candidate_1", cand_stage, cand_bytes),
                            ("candidate_2", cand_stage, cand_bytes),
                        ]
                    )

                    for version in ("vulnerable", "fixed"):
                        src_dir = build_dirs[version]
                        for slot, stage_path, raw_bytes in slots:
                            r_res = runner.run(
                                image=image_ref,
                                command=replay_cmd,
                                workdir="/work/src",
                                mounts=[
                                    MountSpec(src_dir, "/work/src", read_only=True),
                                    MountSpec(stage_path, "/work/input", read_only=True),
                                ],
                                env=replay_env,
                                limits=replay_limits,
                                stdin_bytes=raw_bytes if use_stdin else None,
                            )
                            runs.append(
                                ReplayRecord(
                                    version=version,
                                    slot=slot,
                                    exit_code=r_res.exit_code,
                                    stdout=r_res.stdout.decode("utf-8", "replace"),
                                    stderr=r_res.stderr.decode("utf-8", "replace"),
                                    duration_seconds=r_res.duration_seconds,
                                    timed_out=r_res.timed_out,
                                    oom_killed=r_res.oom_killed,
                                    log_truncated=r_res.log_truncated,
                                    error=r_res.error,
                                )
                            )
                            if single_round and slot == "candidate_1":
                                runs.append(
                                    ReplayRecord(
                                        version=version,
                                        slot="candidate_2",
                                        exit_code=r_res.exit_code,
                                        stdout=r_res.stdout.decode("utf-8", "replace"),
                                        stderr=r_res.stderr.decode("utf-8", "replace"),
                                        duration_seconds=r_res.duration_seconds,
                                        timed_out=r_res.timed_out,
                                        oom_killed=r_res.oom_killed,
                                        log_truncated=r_res.log_truncated,
                                        error=r_res.error,
                                    )
                                )
        else:
            t_build_done = time.monotonic()

        if (
            candidate.mode == "guided"
            and fuzz_result is not None
            and not fuzz_result.found_crash
            and anti_cheat.ok
            and build_ok
            and comparability is not None
            and comparability.comparable
        ):
            decision = VerdictDecision(
                verdict="NOT_REPRODUCED",
                reason_code="FUZZ_NO_CRASH",
                explanation=(
                    f"offline libFuzzer ran for {fuzz_result.duration_seconds:.2f}s "
                    "without producing a crashing input"
                ),
                run_evaluations={},
                attribution={},
            )
        else:
            decision = compute_verdict(
                oracle_spec=candidate.oracle,
                runs=runs,
                repo_paths=repo_paths,
                harness_path=candidate.entry["harness"],
                build_ok=build_ok,
                build_error=build_error,
                comparable=comparability.comparable if comparability is not None else False,
                comparability_reason=(
                    comparability.reason if comparability is not None else ""
                ),
                anti_cheat_ok=anti_cheat.ok,
                anti_cheat_violations=anti_cheat.violations,
            )

        t_end = time.monotonic()
        timing = {
            "build_seconds": t_build_done - t_build_start,
            "fuzz_seconds": fuzz_result.duration_seconds if fuzz_result is not None else 0.0,
            "replay_seconds": max(
                0.0,
                (t_end - t_build_done)
                - (fuzz_result.duration_seconds if fuzz_result is not None else 0.0),
            ),
            "total_seconds": t_end - t_start,
        }

        written_bundle: Path | None = None
        if out_dir is not None:
            written_bundle = write_evidence_bundle(
                out_dir=out_dir,
                candidate=candidate,
                candidate_dir=resolved_cand_dir,
                agent_audit=agent_audit,
                decision=decision,
                image_ref=image_ref,
                image_digest=image_digest,
                seccomp_digest=seccomp_digest,
                build_ok=build_ok,
                build_logs=build_logs,
                comparability=comparability,
                anti_cheat=anti_cheat,
                runs=runs,
                timing=timing,
                raw_compile_evidence=raw_compile_evidence,
                candidate_bytes_override=cand_bytes_override,
                fuzz_info=fuzz_result.summary_dict() if fuzz_result is not None else None,
                fuzz_log=fuzz_result.log if fuzz_result is not None else None,
            )

        return VerifyOutcome(
            decision=decision,
            bundle_dir=written_bundle,
            build_ok=build_ok,
            comparability=comparability,
            anti_cheat=anti_cheat,
            runs=tuple(runs),
            timing=timing,
            build_logs=build_logs,
            fuzz_result=fuzz_result,
        )


def verify_candidate(
    candidate_dir: Path,
    out_dir: Path,
    *,
    config: VerifyConfig | None = None,
    backend: ExecutionBackend | None = None,
) -> VerifyOutcome:
    """Run full authoritative Stage 2 verification (6 isolated offline replays) and write bundle."""
    return _run_verification_pipeline(
        candidate_dir,
        out_dir=out_dir,
        config=config or VerifyConfig(),
        backend=backend,
        local_mode=False,
        single_round=False,
    )


def quick_check_candidate(
    candidate_dir: Path,
    *,
    local: bool = True,
    config: VerifyConfig | None = None,
    backend: ExecutionBackend | None = None,
) -> VerifyOutcome:
    """Fast 1-round self-check used by ``repro-tool check`` during Stage 1 exploration."""
    try:
        return _run_verification_pipeline(
            candidate_dir,
            out_dir=None,
            config=config or VerifyConfig(),
            backend=backend,
            local_mode=local,
            single_round=True,
        )
    except SandboxError:
        raise
