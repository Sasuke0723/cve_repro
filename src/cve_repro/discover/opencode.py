"""Alternative Stage 1 ``OpenCodeDriver`` for A/B comparison with ``ClaudeCodeDriver`` (§6 Phase 3).

Shares the exact same workspace staging, security isolation (no ``~/.ssh``, ``~/.aws``,
or Docker socket mounts), wall-clock circuit breaker, and ``agent_audit.json`` schema so
``repro eval`` can compare reproduction rates and cost across engines cleanly.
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
from cve_repro.candidate import CandidateBundleError, load_candidate_bundle
from cve_repro.discover.claude_code import (
    DEFAULT_SKILL_VERSION,
    _attach_audit_to_candidate,
    _chmod_writable_tree,
    _package_src_root,
    _write_helper_wrappers,
    build_explore_prompt,
    prepare_explore_workspace,
)
from cve_repro.discover.driver import ExploreConfig, ExploreResult

DEFAULT_OPENCODE_IMAGE: Final[str] = "cve-repro-explore:latest"
_OPENCODE_AUTH_ENV: Final[tuple[str, ...]] = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "DEEPSEEK_API_KEY",
)


def build_opencode_docker_cmd(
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
) -> list[str]:
    """Construct the disposable Stage 1 ``docker run`` command for OpenCode."""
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
    for key in _OPENCODE_AUTH_ENV:
        val = env_source.get(key)
        if val:
            argv.extend(["-e", f"{key}={val}"])

    argv.append(config.image)
    cmd = ["opencode", "run", "--format", "json"]
    if config.model:
        cmd.extend(["--model", config.model])
    cmd.append(prompt)
    argv.extend(cmd)
    return argv


def parse_opencode_json_output(
    raw_bytes: bytes,
    *,
    duration_seconds: float,
    transcript_path: str | None = None,
    transcript_digest: str | None = None,
    skill_version: str = DEFAULT_SKILL_VERSION,
    fallback_model: str = "unknown",
) -> dict[str, Any]:
    """Parse OpenCode JSON/NDJSON event output into the standard ``agent_audit.json`` schema."""
    text = raw_bytes.decode("utf-8", "replace").strip()
    session_id: str | None = None
    model_version = fallback_model
    total_cost = 0.0
    saw_cost = False
    input_tokens = 0
    output_tokens = 0
    saw_tokens = False
    turns = 0

    records: list[dict[str, Any]] = []
    if text:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                records = [parsed]
            elif isinstance(parsed, list):
                records = [r for r in parsed if isinstance(r, dict)]
        except ValueError:
            for line in text.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    item = json.loads(stripped)
                except ValueError:
                    continue
                if isinstance(item, dict):
                    records.append(item)

    for rec in records:
        sid = rec.get("sessionID") or rec.get("session_id")
        if isinstance(sid, str) and sid.strip():
            session_id = sid.strip()
        part = rec.get("part") if isinstance(rec.get("part"), dict) else rec
        assert isinstance(part, dict)
        model = part.get("model") or rec.get("model") or part.get("modelID")
        if isinstance(model, str) and model.strip():
            model_version = model.strip()
        if rec.get("type") in ("step_finish", "result", "assistant"):
            turns += 1
        cost = part.get("cost")
        if cost is None:
            cost = rec.get("total_cost_usd")
        if isinstance(cost, (int, float)) and not isinstance(cost, bool) and cost >= 0:
            total_cost += float(cost)
            saw_cost = True
        tokens = part.get("tokens") or rec.get("usage")
        if isinstance(tokens, dict):
            inp = tokens.get("input") or tokens.get("input_tokens")
            out = tokens.get("output") or tokens.get("output_tokens")
            if isinstance(inp, int):
                input_tokens += inp
                saw_tokens = True
            if isinstance(out, int):
                output_tokens += out
                saw_tokens = True

    audit: dict[str, Any] = {
        "driver": "opencode",
        "model_version": model_version,
        "skill_version": skill_version,
        "duration_seconds": round(max(0.0, float(duration_seconds)), 6),
    }
    if session_id is not None:
        audit["session_id"] = session_id
    if saw_cost:
        audit["total_cost_usd"] = round(total_cost, 6)
    if saw_tokens:
        audit["usage"] = {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
        }
    if turns > 0:
        audit["num_turns"] = turns
    if transcript_path is not None:
        audit["transcript_path"] = transcript_path
    if transcript_digest is not None:
        audit["transcript_digest"] = transcript_digest
    return audit


class OpenCodeDriver:
    """Headless OpenCode Stage 1 driver inside a disposable Docker container."""

    name = "opencode"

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
        container_name = f"cve-repro-s1-oc-{uuid.uuid4().hex[:10]}"
        started = time.monotonic()
        stdout_bytes = b""
        stderr_bytes = b""
        exit_code: int | None = None
        timed_out = False

        with tempfile.TemporaryDirectory(prefix="cve-repro-s1-oc-stage-") as stage_tmp:
            stage_root = Path(stage_tmp)
            helper_bin = stage_root / "bin"
            _write_helper_wrappers(helper_bin)

            cmd = build_opencode_docker_cmd(
                container_name=container_name,
                intake_dir=resolved_intake,
                work_dir=resolved_work,
                out_dir=resolved_out,
                helper_bin_dir=helper_bin,
                package_src_dir=_package_src_root(),
                prompt=prompt,
                config=config,
                host_env=os.environ,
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
                stdout_bytes = error.stdout if isinstance(error.stdout, bytes) else b""
                stderr_bytes = error.stderr if isinstance(error.stderr, bytes) else b""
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

        duration = time.monotonic() - started

        # Re-sync immutable baseline files from intake so Stage 1 cannot alter them.
        for rel in (
            intake.repository["bundle"],
            intake.repository["patch"],
            intake.advisory["path"],
        ):
            src = jsonutil.resolve_inside(resolved_intake, rel)
            dst = jsonutil.resolve_inside(resolved_out, rel)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

        audit_dir = resolved_out / "audit"
        audit_dir.mkdir(parents=True, exist_ok=True)
        transcript_rel = "audit/opencode_output.jsonl"
        transcript_file = resolved_out / transcript_rel
        transcript_file.write_bytes(stdout_bytes)
        if stderr_bytes:
            (audit_dir / "opencode_stderr.log").write_bytes(stderr_bytes)
        transcript_digest = jsonutil.sha256_file(transcript_file)

        agent_audit = parse_opencode_json_output(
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
