"""Disposable container sandbox (§5.1) and dependency-layer image cache (§5.2).

Stage 2 always executes inside ephemeral Docker containers with:
``--network none``, ``--user 65534:65534``, ``--read-only``, bounded ``--tmpfs``,
``--cap-drop ALL``, ``--security-opt no-new-privileges``, explicit pinned
``seccomp``, ``--pids-limit``, ``--memory`` == ``--memory-swap``, ``--cpus``,
``--log-driver none``, concurrent 16 MiB combined stdout/stderr streaming cap
(continuing to drain pipes on truncation), authoritative ``docker wait`` exit
code, and guaranteed ``docker rm -f`` cleanup.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import threading
import time
from typing import Any, Final, Protocol
import uuid

from cve_repro import jsonutil

DEFAULT_VERIFY_IMAGE: Final[str] = "cve-repro-verify-c:latest"
MAX_COMBINED_LOG_BYTES: Final[int] = 16 * 1024 * 1024
_READ_CHUNK_BYTES: Final[int] = 64 * 1024


class SandboxError(RuntimeError):
    """Docker sandbox preparation or execution failed."""


@dataclass(frozen=True)
class MountSpec:
    host_path: Path
    container_path: str
    read_only: bool = True


@dataclass(frozen=True)
class SandboxLimits:
    timeout_seconds: float = 60.0
    memory: str = "1g"
    cpus: str = "1"
    pids_limit: int = 128
    tmpfs_size: str = "256m"
    max_log_bytes: int = MAX_COMBINED_LOG_BYTES


@dataclass(frozen=True)
class ExecutionResult:
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    duration_seconds: float
    timed_out: bool = False
    oom_killed: bool = False
    log_truncated: bool = False
    error: str | None = None


class ExecutionBackend(Protocol):
    """Minimal command execution boundary (DockerSandbox for Stage 2; LocalProcessRunner for self-check)."""

    def run(
        self,
        *,
        image: str,
        command: Sequence[str],
        workdir: str,
        mounts: Sequence[MountSpec],
        env: Mapping[str, str],
        limits: SandboxLimits,
        stdin_bytes: bytes | None = None,
    ) -> ExecutionResult: ...


def default_seccomp_path() -> Path:
    """Locate the repository's pinned ``docker/seccomp-default.json`` profile."""
    candidates = [
        Path(__file__).resolve().parents[3] / "docker" / "seccomp-default.json",
        Path.cwd() / "docker" / "seccomp-default.json",
    ]
    for candidate in candidates:
        if candidate.is_file() and not candidate.is_symlink():
            return candidate.resolve()
    raise SandboxError(
        "pinned seccomp profile docker/seccomp-default.json could not be located"
    )


def build_docker_create_cmd(
    *,
    container_name: str,
    image: str,
    command: Sequence[str],
    workdir: str,
    mounts: Sequence[MountSpec],
    env: Mapping[str, str],
    limits: SandboxLimits,
    seccomp_path: Path,
    with_stdin: bool = False,
) -> list[str]:
    """Construct the hardened Stage 2 ``docker create`` argv per §5.1."""
    if not seccomp_path.is_absolute():
        seccomp_path = seccomp_path.resolve()
    argv: list[str] = [
        "docker",
        "create",
        "--name",
        container_name,
        "--network",
        "none",
        "--user",
        "65534:65534",
        "--read-only",
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,size={limits.tmpfs_size}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--security-opt",
        f"seccomp={seccomp_path}",
        "--pids-limit",
        str(limits.pids_limit),
        "--memory",
        limits.memory,
        "--memory-swap",
        limits.memory,
        "--cpus",
        limits.cpus,
        "--log-driver",
        "none",
        "-w",
        workdir,
    ]
    if with_stdin:
        argv.append("-i")
    for mount in mounts:
        mode = "ro" if mount.read_only else "rw"
        argv.extend(["-v", f"{mount.host_path.resolve()}:{mount.container_path}:{mode}"])
    for key in sorted(env):
        argv.extend(["-e", f"{key}={env[key]}"])
    argv.append(image)
    argv.extend(command)
    return argv


def _stream_process(
    process: subprocess.Popen[bytes],
    *,
    timeout_seconds: float,
    max_log_bytes: int,
    stdin_bytes: bytes | None = None,
    on_timeout: object | None = None,
) -> tuple[bytes, bytes, bool, bool]:
    """Stream stdout/stderr concurrently with combined cap while draining on overflow."""
    stdout_pipe = process.stdout
    stderr_pipe = process.stderr
    if stdout_pipe is None or stderr_pipe is None:
        raise SandboxError("process pipes unavailable")

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    lock = threading.Lock()
    captured = [0]
    truncated = threading.Event()
    timed_out = threading.Event()

    def _drain(pipe: Any, target: bytearray) -> None:
        try:
            while True:
                chunk = pipe.read(_READ_CHUNK_BYTES)
                if not chunk:
                    return
                with lock:
                    remaining = max_log_bytes - captured[0]
                    if remaining <= 0:
                        truncated.set()
                        continue
                    if len(chunk) > remaining:
                        target.extend(chunk[:remaining])
                        captured[0] += remaining
                        truncated.set()
                    else:
                        target.extend(chunk)
                        captured[0] += len(chunk)
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    def _feed_stdin() -> None:
        if process.stdin is None:
            return
        try:
            if stdin_bytes is not None:
                process.stdin.write(stdin_bytes)
                process.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass

    threads = [
        threading.Thread(target=_drain, args=(stdout_pipe, stdout_buf), daemon=True),
        threading.Thread(target=_drain, args=(stderr_pipe, stderr_buf), daemon=True),
    ]
    if stdin_bytes is not None:
        threads.append(threading.Thread(target=_feed_stdin, daemon=True))
    for thread in threads:
        thread.start()

    try:
        process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out.set()
        if callable(on_timeout):
            on_timeout()
        else:
            _kill_group(process)
        try:
            process.wait(timeout=10.0)
        except subprocess.TimeoutExpired:
            _kill_group(process)
            process.wait()
    finally:
        for thread in threads:
            thread.join(timeout=5.0)

    return bytes(stdout_buf), bytes(stderr_buf), timed_out.is_set(), truncated.is_set()


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if os.name == "posix" and process.pid is not None:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            return
        except OSError:
            pass
    try:
        process.kill()
    except OSError:
        pass


def inspect_image_digest(image: str) -> str:
    """Return the digest (or image ID fallback) of a local Docker image."""
    proc = subprocess.run(
        [
            "docker",
            "image",
            "inspect",
            "--format",
            "{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}",
            image,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise SandboxError(
            f"docker image {image!r} not found or daemon unavailable: "
            f"{proc.stderr.strip()[:300]}"
        )
    return proc.stdout.strip()


def compute_dep_cache_tag(base_image_digest: str, apt_packages: Sequence[str]) -> str:
    """Compute the deterministic local dependency-layer cache image tag (§5.2)."""
    key_material = base_image_digest + "\n" + "\n".join(sorted(set(apt_packages)))
    digest16 = hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:16]
    return f"cve-repro-dep:{digest16}"


def ensure_dependency_image(
    base_image: str, apt_packages: Sequence[str]
) -> tuple[str, str]:
    """Return ``(image_ref, image_digest)``, caching an apt layer when ``apt_packages`` is non-empty."""
    base_digest = inspect_image_digest(base_image)
    packages = sorted(set(apt_packages))
    if not packages:
        return base_image, base_digest

    cache_tag = compute_dep_cache_tag(base_digest, packages)
    probe = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", cache_tag],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if probe.returncode == 0 and probe.stdout.strip():
        return cache_tag, inspect_image_digest(cache_tag)

    pkg_line = " ".join(packages)
    dockerfile = (
        f"FROM {base_image}\n"
        "USER root\n"
        "ENV DEBIAN_FRONTEND=noninteractive\n"
        "RUN apt-get update \\\n"
        f"    && apt-get install -y --no-install-recommends {pkg_line} \\\n"
        "    && rm -rf /var/lib/apt/lists/*\n"
        "USER 65534:65534\n"
        "WORKDIR /work\n"
    )
    with tempfile.TemporaryDirectory(prefix="cve-repro-dep-") as tmp:
        ctx = Path(tmp)
        (ctx / "Dockerfile").write_text(dockerfile, encoding="utf-8")
        build = subprocess.run(
            ["docker", "build", "--quiet", "-t", cache_tag, str(ctx)],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        if build.returncode != 0:
            raise SandboxError(
                f"failed to build dependency layer {cache_tag}: "
                f"{build.stderr.strip()[:500]}"
            )
    return cache_tag, inspect_image_digest(cache_tag)


class DockerSandbox:
    """Hardened disposable Stage 2 container executor (§5.1)."""

    def __init__(self, seccomp_path: Path | None = None) -> None:
        self.seccomp_path = (
            seccomp_path.resolve()
            if seccomp_path is not None
            else default_seccomp_path()
        )
        jsonutil.reject_symlink_ancestors(
            self.seccomp_path, label="seccomp_path", error_cls=SandboxError
        )
        if not self.seccomp_path.is_file():
            raise SandboxError(f"seccomp profile not found: {self.seccomp_path}")
        self.seccomp_digest = jsonutil.sha256_file(self.seccomp_path)

    def run(
        self,
        *,
        image: str,
        command: Sequence[str],
        workdir: str,
        mounts: Sequence[MountSpec],
        env: Mapping[str, str],
        limits: SandboxLimits,
        stdin_bytes: bytes | None = None,
    ) -> ExecutionResult:
        container_name = f"cve-repro-s2-{uuid.uuid4().hex[:12]}"
        create_cmd = build_docker_create_cmd(
            container_name=container_name,
            image=image,
            command=command,
            workdir=workdir,
            mounts=mounts,
            env=env,
            limits=limits,
            seccomp_path=self.seccomp_path,
            with_stdin=stdin_bytes is not None,
        )
        started = time.monotonic()
        container_id: str | None = None
        try:
            create_proc = subprocess.run(
                create_cmd,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if create_proc.returncode != 0:
                return ExecutionResult(
                    exit_code=None,
                    stdout=b"",
                    stderr=create_proc.stderr.encode("utf-8", "replace"),
                    duration_seconds=time.monotonic() - started,
                    error=f"docker create failed: {create_proc.stderr.strip()[:300]}",
                )
            container_id = create_proc.stdout.strip() or container_name

            start_cmd = ["docker", "start", "-a"]
            if stdin_bytes is not None:
                start_cmd.append("-i")
            start_cmd.append(container_id)

            process = subprocess.Popen(
                start_cmd,
                stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )

            def kill_container() -> None:
                subprocess.run(
                    ["docker", "kill", container_id],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )

            stdout_bytes, stderr_bytes, timed_out, log_truncated = _stream_process(
                process,
                timeout_seconds=limits.timeout_seconds,
                max_log_bytes=limits.max_log_bytes,
                stdin_bytes=stdin_bytes,
                on_timeout=kill_container,
            )

            # Inspect state: NEVER treat State.Status == "created" as stopped (§5.1).
            inspect = subprocess.run(
                [
                    "docker",
                    "inspect",
                    "--format",
                    "{{.State.Status}} {{.State.OOMKilled}} {{.State.ExitCode}}",
                    container_id,
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            status = ""
            oom_killed = False
            if inspect.returncode == 0:
                parts = inspect.stdout.strip().split()
                if len(parts) >= 2:
                    status = parts[0]
                    oom_killed = parts[1].lower() == "true"

            if status == "created":
                return ExecutionResult(
                    exit_code=None,
                    stdout=stdout_bytes,
                    stderr=stderr_bytes,
                    duration_seconds=time.monotonic() - started,
                    timed_out=timed_out,
                    oom_killed=oom_killed,
                    log_truncated=log_truncated,
                    error="container remained in 'created' state and never started",
                )

            # Authoritative exit code via `docker wait` (§5.1).
            wait_proc = subprocess.run(
                ["docker", "wait", container_id],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            exit_code: int | None = None
            wait_error: str | None = None
            if wait_proc.returncode == 0:
                raw_code = wait_proc.stdout.strip()
                try:
                    exit_code = int(raw_code)
                except ValueError:
                    wait_error = f"docker wait returned non-integer: {raw_code!r}"
            else:
                wait_error = f"docker wait failed: {wait_proc.stderr.strip()[:200]}"

            return ExecutionResult(
                exit_code=exit_code,
                stdout=stdout_bytes,
                stderr=stderr_bytes,
                duration_seconds=time.monotonic() - started,
                timed_out=timed_out,
                oom_killed=oom_killed,
                log_truncated=log_truncated,
                error=wait_error,
            )
        except OSError as error:
            return ExecutionResult(
                exit_code=None,
                stdout=b"",
                stderr=b"",
                duration_seconds=time.monotonic() - started,
                error=f"sandbox execution error: {error}",
            )
        finally:
            target = container_id or container_name
            try:
                subprocess.run(
                    ["docker", "rm", "-f", target],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass


class LocalProcessRunner:
    """In-container / host-local execution helper ONLY for ``repro-tool check --local``.

    Never used for authoritative Stage 2 certification. Translates container-style
    mount paths back to their host paths so the exact same build and replay steps
    can execute inside a Stage 1 exploration container (which has no Docker socket).
    """

    def _translate(self, value: str, mounts: Sequence[MountSpec]) -> str:
        # Longest container prefix first so nested mounts resolve accurately.
        ordered = sorted(mounts, key=lambda m: len(m.container_path), reverse=True)
        for mount in ordered:
            prefix = mount.container_path.rstrip("/")
            if value == prefix or value.startswith(prefix + "/"):
                suffix = value[len(prefix) :].lstrip("/")
                return str(mount.host_path.resolve() / suffix) if suffix else str(mount.host_path.resolve())
        return value

    def run(
        self,
        *,
        image: str,  # noqa: ARG002
        command: Sequence[str],
        workdir: str,
        mounts: Sequence[MountSpec],
        env: Mapping[str, str],
        limits: SandboxLimits,
        stdin_bytes: bytes | None = None,
    ) -> ExecutionResult:
        translated_cmd = [self._translate(tok, mounts) for tok in command]
        translated_cwd = self._translate(workdir, mounts)
        proc_env = os.environ.copy()
        for key, val in env.items():
            proc_env[key] = self._translate(val, mounts)
        started = time.monotonic()
        try:
            process = subprocess.Popen(
                translated_cmd,
                cwd=translated_cwd,
                env=proc_env,
                stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            stdout_bytes, stderr_bytes, timed_out, log_truncated = _stream_process(
                process,
                timeout_seconds=limits.timeout_seconds,
                max_log_bytes=limits.max_log_bytes,
                stdin_bytes=stdin_bytes,
            )
            return ExecutionResult(
                exit_code=process.returncode,
                stdout=stdout_bytes,
                stderr=stderr_bytes,
                duration_seconds=time.monotonic() - started,
                timed_out=timed_out,
                oom_killed=False,
                log_truncated=log_truncated,
                error=None,
            )
        except OSError as error:
            return ExecutionResult(
                exit_code=None,
                stdout=b"",
                stderr=b"",
                duration_seconds=time.monotonic() - started,
                error=f"local execution error: {error}",
            )
