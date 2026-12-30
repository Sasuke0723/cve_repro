"""Stage 1 Claude Code headless exploration driver (§4).

Runs Claude Code inside a disposable Docker container without mounting sensitive
host directories (``~/.ssh``, ``~/.aws``, Docker socket), enforces hard wall-clock
timeout / ``--max-turns`` / ``--max-budget-usd`` circuit breakers, extracts the
native JSON billing/session audit into ``agent_audit.json``, and guarantees
``docker rm -f`` cleanup on exit.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Any, Final
import uuid

from cve_repro import jsonutil
from cve_repro.candidate import (
    CANDIDATE_FILENAME,
    CandidateBundleError,
    load_candidate_bundle,
)
from cve_repro.discover.driver import ExploreConfig, ExploreResult
from cve_repro.git_bundle import GitBundleError, GitRepository, write_exported_tree
from cve_repro.intake import IntakeBundle, load_intake_bundle

DEFAULT_EXPLORE_IMAGE: Final[str] = "cve-repro-explore:latest"
DEFAULT_SKILL_VERSION: Final[str] = "c-cpp-repro-v1"
_PASSTHROUGH_AUTH_ENV: Final[tuple[str, ...]] = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_MODEL",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
)
_CANDIDATE_AUDIT_KEYS: Final[frozenset[str]] = frozenset(
    {
        "driver",
        "model_version",
        "skill_version",
        "session_id",
        "duration_seconds",
        "total_cost_usd",
        "transcript_path",
        "transcript_digest",
    }
)


def default_skill_dir() -> Path:
    """Locate the repository's ``skills/c-cpp-repro`` directory."""
    candidates = [
        Path(__file__).resolve().parents[3] / "skills" / "c-cpp-repro",
        Path.cwd() / "skills" / "c-cpp-repro",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate.resolve()
    raise FileNotFoundError("skills/c-cpp-repro directory could not be located")


def _package_src_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _chmod_writable_tree(root: Path) -> None:
    root.chmod(0o777)
    for current, dirs, files in os.walk(root):
        cur = Path(current)
        cur.chmod(0o777)
        for dirname in dirs:
            (cur / dirname).chmod(0o777)
        for filename in files:
            fpath = cur / filename
            is_exec = bool(fpath.stat().st_mode & 0o111)
            fpath.chmod(0o777 if is_exec else 0o666)


def _write_helper_wrappers(bin_dir: Path) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    repro_wrapper = (
        "#!/bin/sh\n"
        'exec python3 -m cve_repro.cli "$@"\n'
    )
    tool_wrapper = (
        "#!/bin/sh\n"
        'exec python3 -m cve_repro.tool_cli "$@"\n'
    )
    for name, body in (("repro", repro_wrapper), ("repro-tool", tool_wrapper)):
        path = bin_dir / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)


def prepare_explore_workspace(
    intake_dir: Path,
    work_dir: Path,
    out_dir: Path,
    *,
    skill_dir: Path | None = None,
) -> IntakeBundle:
    """Prepare Stage 1 ``work_dir`` (editable trees + CLAUDE.md/SKILL.md) and ``out_dir``."""
    resolved_intake = Path(intake_dir).resolve()
    intake = load_intake_bundle(resolved_intake)

    work_path = Path(work_dir)
    out_path = Path(out_dir)
    work_path.mkdir(parents=True, exist_ok=True)
    out_path.mkdir(parents=True, exist_ok=True)

    # Export clean editable copies of vulnerable and fixed commits for exploration.
    bundle_file = jsonutil.resolve_inside(resolved_intake, intake.repository["bundle"])
    refs = intake.repository["refs"]
    with tempfile.TemporaryDirectory(prefix="cve-repro-s1-git-") as tmp:
        try:
            git_repo = GitRepository.from_bundle(
                bundle_file,
                Path(tmp) / "bare.git",
                refs=(str(refs["vulnerable"]), str(refs["fixed"])),
            )
            vuln_tree = git_repo.export_tree(
                intake.repository["vulnerable_commit"], resolve_internal_symlinks=True
            )
            fix_tree = git_repo.export_tree(
                intake.repository["fixed_commit"], resolve_internal_symlinks=True
            )
        except GitBundleError as error:
            raise RuntimeError(f"failed to export intake bundle for Stage 1: {error}") from error

    for sub in ("vulnerable", "fixed"):
        target = work_path / sub
        if target.exists():
            shutil.rmtree(target)
    write_exported_tree(vuln_tree, work_path / "vulnerable", read_only=False)
    write_exported_tree(fix_tree, work_path / "fixed", read_only=False)

    # Inject CLAUDE.md and .claude/skills/c-cpp-repro/SKILL.md into /work.
    resolved_skill = skill_dir.resolve() if skill_dir is not None else default_skill_dir()
    claude_md = resolved_skill / "CLAUDE.md"
    skill_md = resolved_skill / "SKILL.md"
    if claude_md.is_file():
        shutil.copy2(claude_md, work_path / "CLAUDE.md")
    if skill_md.is_file():
        dest_skill_dir = work_path / ".claude" / "skills" / "c-cpp-repro"
        dest_skill_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(skill_md, dest_skill_dir / "SKILL.md")

    # Pre-stage immutable intake files into /candidate so Claude Code has exact digests ready.
    for rel in (
        intake.repository["bundle"],
        intake.repository["patch"],
        intake.advisory["path"],
    ):
        src = jsonutil.resolve_inside(resolved_intake, rel)
        dst = jsonutil.resolve_inside(out_path, rel)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    (out_path / "inputs").mkdir(parents=True, exist_ok=True)
    return intake


def build_explore_prompt(intake: IntakeBundle) -> str:
    """Build the headless Claude Code task prompt for Stage 1."""
    changed = ", ".join(intake.repository.get("changed_paths", ())) or "(see /intake/fix.patch)"
    hints = ", ".join(intake.build_hints) or "none"
    return (
        f"Reproduce {intake.cve_id} (case_id: {intake.case_id}) and deliver a validated "
        f"CandidateBundle in /candidate.\n\n"
        f"Key facts from /intake/intake.json:\n"
        f"- Origin: {intake.repository['origin']}\n"
        f"- Vulnerable commit: {intake.repository['vulnerable_commit']}\n"
        f"- Fixed commit: {intake.repository['fixed_commit']}\n"
        f"- Changed paths in fix.patch: {changed}\n"
        f"- Build hints: {hints}\n"
        f"- Pre-staged immutable digests in /candidate:\n"
        f"  - repo.bundle: {intake.repository['bundle_digest']}\n"
        f"  - fix.patch: {intake.repository['patch_digest']}\n"
        f"  - advisory.json: {intake.advisory['digest']}\n"
        f"  - advisory.source_url: {intake.advisory['source_url']}\n\n"
        f"Workspace layout:\n"
        f"- /intake (read-only): intake.json, repo.bundle, fix.patch, advisory.json\n"
        f"- /work/vulnerable and /work/fixed (writable checkouts for investigation)\n"
        f"- /candidate (output directory for candidate.json, optional harness.*, inputs/*)\n\n"
        f"Instructions:\n"
        f"1. Follow /work/CLAUDE.md and /work/.claude/skills/c-cpp-repro/SKILL.md strictly.\n"
        f"2. Start by reading /intake/fix.patch and the modified source file(s) in /work/vulnerable; "
        f"avoid unnecessary web searches when the root cause is clear from the patch and local code.\n"
        f"3. Record every extra Debian package installed via apt-get into "
        f"candidate.json -> environment.apt_packages.\n"
        f"4. Ensure build_spec compiles BOTH the target library and harness with every flag in "
        f"declared_compile_flags cleanly from a pristine tree (Stage 2 discards /work and rebuilds offline).\n"
        f"5. Write /candidate/candidate.json early, then run:\n"
        f"   - `repro validate-candidate /candidate`\n"
        f"   - `repro-tool coverage /candidate` (to verify your input reaches fix.patch lines/functions)\n"
        f"   - `repro-tool check /candidate`\n"
        f"   and iterate until `repro-tool check /candidate` reports REPRODUCED (or deliver a "
        f"`mode: guided` libFuzzer harness + seed_corpus if hand-crafting fails within budget).\n"
    )


def _stage_claude_credentials(
    stage_root: Path, host_env: Mapping[str, str]
) -> tuple[Path, Path]:
    """Prepare an isolated per-run ``.claude`` home dir and ``claude.json``.

    Copies ONLY Claude Code auth/settings files (when env API keys are unset)
    so host ``~/.ssh``, ``~/.aws``, and ``~/.claude`` history are never exposed.
    Always returns a writable staged ``.claude`` dir so Claude Code's native
    session JSONL transcript can be archived into ``candidate/audit/``.
    """
    onboarding_json = stage_root / "claude.json"
    onboarding_json.write_text('{"hasCompletedOnboarding": true}\n', encoding="utf-8")
    onboarding_json.chmod(0o666)

    staged = stage_root / "claude-home"
    staged.mkdir(mode=0o700, parents=True, exist_ok=True)

    if not (host_env.get("ANTHROPIC_API_KEY") or host_env.get("ANTHROPIC_AUTH_TOKEN")):
        claude_dir = Path.home() / ".claude"
        for name in (".credentials.json", "settings.json"):
            src = claude_dir / name
            if src.is_file():
                shutil.copy2(src, staged / name)

    _chmod_writable_tree(staged)
    return staged, onboarding_json


def build_claude_docker_cmd(
    *,
    container_name: str,
    intake_dir: Path,
    work_dir: Path,
    out_dir: Path,
    helper_bin_dir: Path,
    package_src_dir: Path,
    prompt: str,
    config: ExploreConfig,
    host_env: Mapping[str, str] | None = None,
    staged_claude_dir: Path | None = None,
    staged_claude_json: Path | None = None,
) -> list[str]:
    """Construct the disposable Stage 1 ``docker run`` command (never mounts SSH/AWS/Docker)."""
    env_source = host_env if host_env is not None else os.environ
    argv: list[str] = [
        "docker",
        "run",
        "--name",
        container_name,
        "--memory",
        config.memory,
        "--cpus",
        config.cpus,
        "--pids-limit",
        str(config.pids_limit),
        "-w",
        "/work",
    ]
    if config.offline_explore:
        argv.extend(["--network", "none"])

    argv.extend(
        [
            "-v",
            f"{intake_dir.resolve()}:/intake:ro",
            "-v",
            f"{work_dir.resolve()}:/work:rw",
            "-v",
            f"{out_dir.resolve()}:/candidate:rw",
            "-v",
            f"{package_src_dir.resolve()}:/opt/cve-repro/src:ro",
            "-v",
            f"{helper_bin_dir.resolve()}:/opt/cve-repro/bin:ro",
        ]
    )
    if staged_claude_dir is not None:
        argv.extend(["-v", f"{staged_claude_dir.resolve()}:/home/explorer/.claude:rw"])
    if staged_claude_json is not None:
        argv.extend(
            ["-v", f"{staged_claude_json.resolve()}:/home/explorer/.claude.json:rw"]
        )
    if config.mcp_config is not None:
        mcp_path = Path(config.mcp_config).resolve()
        if not mcp_path.is_file():
            raise FileNotFoundError(f"MCP config file not found: {mcp_path}")
        argv.extend(["-v", f"{mcp_path}:/work/.mcp.json:ro"])

    argv.extend(
        [
            "-e",
            "PYTHONPATH=/opt/cve-repro/src",
            "-e",
            "PATH=/opt/cve-repro/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "-e",
            "CVE_REPRO_IN_CONTAINER=1",
        ]
    )
    for key in _PASSTHROUGH_AUTH_ENV:
        val = env_source.get(key)
        if val:
            argv.extend(["-e", f"{key}={val}"])

    argv.append(config.image)
    argv.extend(
        [
            "claude",
            "-p",
            prompt,
            "--output-format",
            "json",
            "--max-turns",
            str(config.max_turns),
            "--max-budget-usd",
            str(config.max_budget_usd),
            "--permission-mode",
            "bypassPermissions",
        ]
    )
    if config.model:
        argv.extend(["--model", config.model])
    if config.mcp_config is not None:
        argv.extend(["--mcp-config", "/work/.mcp.json"])
    return argv


def _extract_result_record(raw_bytes: bytes) -> dict[str, Any] | None:
    text = raw_bytes.decode("utf-8", "replace").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        # Handle NDJSON fallback where the final line is the result record.
        last_obj: dict[str, Any] | None = None
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item = json.loads(stripped)
            except ValueError:
                continue
            if isinstance(item, dict):
                last_obj = item
                if item.get("type") == "result":
                    return item
        return last_obj

    if isinstance(parsed, dict):
        return parsed
    if isinstance(parsed, list):
        for item in reversed(parsed):
            if isinstance(item, dict) and item.get("type") == "result":
                return item
        for item in reversed(parsed):
            if isinstance(item, dict):
                return item
    return None


def parse_claude_json_output(
    raw_bytes: bytes,
    *,
    duration_seconds: float,
    transcript_path: str | None = None,
    transcript_digest: str | None = None,
    skill_version: str = DEFAULT_SKILL_VERSION,
    fallback_model: str = "unknown",
) -> dict[str, Any]:
    """Extract §3.4 ``agent_audit.json`` from Claude Code's native ``--output-format json``."""
    record = _extract_result_record(raw_bytes)
    model_version = fallback_model
    session_id: str | None = None
    total_cost_usd: float | None = None
    usage: dict[str, Any] | None = None
    measured_duration = max(0.0, float(duration_seconds))
    extra: dict[str, Any] = {}

    if record is not None:
        if isinstance(record.get("model"), str) and record["model"].strip():
            model_version = record["model"].strip()
        elif isinstance(record.get("modelUsage"), dict) and record["modelUsage"]:
            first_model = next(iter(record["modelUsage"].keys()))
            if isinstance(first_model, str) and first_model.strip():
                model_version = first_model.strip()

        if isinstance(record.get("session_id"), str) and record["session_id"].strip():
            session_id = record["session_id"].strip()

        raw_cost = record.get("total_cost_usd")
        if raw_cost is None:
            raw_cost = record.get("cost_usd")
        if isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool) and raw_cost >= 0:
            total_cost_usd = float(raw_cost)

        raw_ms = record.get("duration_ms")
        if isinstance(raw_ms, (int, float)) and not isinstance(raw_ms, bool) and raw_ms >= 0:
            measured_duration = float(raw_ms) / 1000.0

        if isinstance(record.get("usage"), dict):
            usage = dict(record["usage"])
        if isinstance(record.get("num_turns"), int):
            extra["num_turns"] = record["num_turns"]
        if isinstance(record.get("is_error"), bool):
            extra["is_error"] = record["is_error"]
        if isinstance(record.get("subtype"), str):
            extra["subtype"] = record["subtype"]

    audit: dict[str, Any] = {
        "driver": "claude-code",
        "model_version": model_version,
        "skill_version": skill_version,
        "duration_seconds": round(measured_duration, 6),
    }
    if session_id is not None:
        audit["session_id"] = session_id
    if total_cost_usd is not None:
        audit["total_cost_usd"] = round(total_cost_usd, 6)
    if usage is not None:
        audit["usage"] = usage
    if transcript_path is not None:
        audit["transcript_path"] = transcript_path
    if transcript_digest is not None:
        audit["transcript_digest"] = transcript_digest
    audit.update(extra)
    return audit


def _attach_audit_to_candidate(candidate_dir: Path, audit: Mapping[str, Any]) -> None:
    manifest = candidate_dir / CANDIDATE_FILENAME
    if not manifest.is_file() or manifest.is_symlink():
        return
    try:
        doc = jsonutil.loads_strict(manifest.read_bytes())
    except jsonutil.StrictJsonError:
        return
    if not isinstance(doc, dict):
        return
    compact = {k: v for k, v in audit.items() if k in _CANDIDATE_AUDIT_KEYS}
    if "driver" in compact and "model_version" in compact:
        doc["agent_audit"] = compact
        manifest.write_text(
            json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )


class ClaudeCodeDriver:
    """Headless Claude Code Stage 1 driver inside a disposable Docker container."""

    name = "claude-code"

    def run(
        self,
        intake_dir: Path,
        work_dir: Path,
        out_dir: Path,
        config: ExploreConfig,
    ) -> ExploreResult:
        resolved_intake = Path(intake_dir).resolve()
        resolved_work = Path(work_dir).resolve()
        resolved_out = Path(out_dir).resolve()

        intake = prepare_explore_workspace(
            resolved_intake,
            resolved_work,
            resolved_out,
            skill_dir=config.skill_dir,
        )
        _chmod_writable_tree(resolved_work)
        _chmod_writable_tree(resolved_out)

        prompt = build_explore_prompt(intake)
        container_name = f"cve-repro-s1-{uuid.uuid4().hex[:12]}"
        started = time.monotonic()
        stdout_bytes = b""
        stderr_bytes = b""
        exit_code: int | None = None
        timed_out = False

        session_jsonl_bytes: bytes | None = None
        with tempfile.TemporaryDirectory(prefix="cve-repro-s1-stage-") as stage_tmp:
            stage_root = Path(stage_tmp)
            helper_bin = stage_root / "bin"
            _write_helper_wrappers(helper_bin)
            staged_claude, staged_claude_json = _stage_claude_credentials(
                stage_root, os.environ
            )

            cmd = build_claude_docker_cmd(
                container_name=container_name,
                intake_dir=resolved_intake,
                work_dir=resolved_work,
                out_dir=resolved_out,
                helper_bin_dir=helper_bin,
                package_src_dir=_package_src_root(),
                prompt=prompt,
                config=config,
                host_env=os.environ,
                staged_claude_dir=staged_claude,
                staged_claude_json=staged_claude_json,
            )

            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=config.timeout_seconds,
                    check=False,
                )
                exit_code = int(proc.returncode)
                stdout_bytes = proc.stdout
                stderr_bytes = proc.stderr
            except subprocess.TimeoutExpired as error:
                timed_out = True
                stdout_bytes = (
                    error.stdout if isinstance(error.stdout, bytes) else b""
                )
                stderr_bytes = (
                    error.stderr if isinstance(error.stderr, bytes) else b""
                )
                subprocess.run(
                    ["docker", "kill", container_name],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
            finally:
                subprocess.run(
                    ["docker", "rm", "-f", container_name],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )

            # Archive Claude Code's native per-turn JSONL session transcript if produced.
            projects_dir = staged_claude / "projects"
            if projects_dir.is_dir():
                jsonls = sorted(
                    projects_dir.rglob("*.jsonl"),
                    key=lambda p: p.stat().st_size,
                    reverse=True,
                )
                if jsonls:
                    try:
                        session_jsonl_bytes = jsonls[0].read_bytes()
                    except OSError:
                        session_jsonl_bytes = None

        duration = time.monotonic() - started

        # Re-sync immutable baseline files from intake so Stage 1 cannot silently alter them.
        for rel in (
            intake.repository["bundle"],
            intake.repository["patch"],
            intake.advisory["path"],
        ):
            src = jsonutil.resolve_inside(resolved_intake, rel)
            dst = jsonutil.resolve_inside(resolved_out, rel)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

        # Persist raw session output + native JSONL transcript + agent_audit.json.
        audit_dir = resolved_out / "audit"
        audit_dir.mkdir(parents=True, exist_ok=True)
        transcript_rel = "audit/claude_output.json"
        transcript_file = resolved_out / transcript_rel
        transcript_file.write_bytes(stdout_bytes)
        if session_jsonl_bytes:
            (audit_dir / "session.jsonl").write_bytes(session_jsonl_bytes)
        if stderr_bytes:
            (audit_dir / "claude_stderr.log").write_bytes(stderr_bytes)
        transcript_digest = jsonutil.sha256_file(transcript_file)

        agent_audit = parse_claude_json_output(
            stdout_bytes,
            duration_seconds=duration,
            transcript_path=transcript_rel,
            transcript_digest=transcript_digest,
            fallback_model=config.model or "unknown",
        )
        (resolved_out / "agent_audit.json").write_text(
            json.dumps(agent_audit, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        _attach_audit_to_candidate(resolved_out, agent_audit)

        valid = False
        validation_error: str | None = None
        try:
            load_candidate_bundle(resolved_out)
            valid = True
        except CandidateBundleError as error:
            validation_error = str(error)

        return ExploreResult(
            candidate_dir=resolved_out,
            agent_audit=agent_audit,
            exit_code=exit_code,
            timed_out=timed_out,
            duration_seconds=duration,
            transcript_path=transcript_file,
            valid_candidate=valid,
            validation_error=validation_error,
        )
