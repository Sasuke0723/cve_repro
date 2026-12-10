"""Constrained Git bundle operations and full source-tree export.

All Git commands run with hooks disabled, external diff drivers disabled,
file-only protocol restriction, bounded stdout/stderr caps, and process-group
timeouts. ``export_tree`` reads blobs directly from ``ls-tree`` rather than
``git archive`` so repository ``.gitattributes`` rules cannot rewrite files.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import signal
import subprocess
import threading

from cve_repro import jsonutil

MAX_SOURCE_BYTES = 4 * 1024 * 1024
MAX_DIFF_BYTES = 8 * 1024 * 1024
MAX_TREE_BYTES = 32 * 1024 * 1024
MAX_TREE_PATHS = 100_000
MAX_EXPORT_TREE_BYTES = 256 * 1024 * 1024
MAX_DIFF_NAMES_BYTES = 4 * 1024 * 1024
MAX_CHANGED_PATHS = 10_000
MAX_GIT_STDERR_BYTES = 64 * 1024
GIT_TIMEOUT_SECONDS = 30.0
_READ_CHUNK_BYTES = 64 * 1024

_REF = re.compile(r"refs/(?:heads|tags)/[A-Za-z0-9][A-Za-z0-9._/-]*")
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_GIT_ENV_REMOVE = (
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
)
_GIT_ENV_PREFIXES = ("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")


class GitBundleError(ValueError):
    """A constrained Git bundle operation failed."""


class TransientGitError(GitBundleError):
    """A Git operation timed out or suffered a transient child-process error."""


@dataclass(frozen=True)
class GitDiff:
    patch: bytes
    changed_paths: tuple[str, ...]
    digest: str


@dataclass(frozen=True)
class ExportedTree:
    """Every regular file of one pinned commit.

    ``files`` maps a safe relative path to ``(bytes, executable)``;
    ``digest`` is the canonical digest of ``path -> sha256``.
    """

    commit: str
    tree_oid: str
    files: Mapping[str, tuple[bytes, bool]]
    digest: str


def _git_environment() -> dict[str, str]:
    environment = os.environ.copy()
    for key in list(environment):
        if key in _GIT_ENV_REMOVE or key.startswith(_GIT_ENV_PREFIXES):
            environment.pop(key, None)
    environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "file",
            "LC_ALL": "C",
            "LANG": "C",
        }
    )
    return environment


def _kill_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if os.name == "posix" and process.pid is not None:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OverflowError, OSError):
            pass
    try:
        process.kill()
    except (ProcessLookupError, OSError):
        pass


def _bounded_run(
    command: list[str],
    *,
    environment: dict[str, str],
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    operation: str,
    output_cap_message: str,
    timeout: float = GIT_TIMEOUT_SECONDS,
) -> tuple[int, bytes, bytes]:
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            start_new_session=True,
        )
    except (FileNotFoundError, PermissionError) as error:
        raise GitBundleError(
            f"git {operation} could not start: {type(error).__name__}"
        ) from error
    except OSError as error:
        raise TransientGitError(
            f"git {operation} could not start: {type(error).__name__}"
        ) from error

    stdout_pipe = process.stdout
    stderr_pipe = process.stderr
    if stdout_pipe is None or stderr_pipe is None:
        _kill_process(process)
        raise GitBundleError(f"git {operation} pipes are unavailable")

    stdout = bytearray()
    stderr = bytearray()
    stdout_overflow = threading.Event()
    timed_out = threading.Event()

    def read_stdout() -> None:
        try:
            while True:
                chunk = stdout_pipe.read(_READ_CHUNK_BYTES)
                if not chunk:
                    return
                remaining = max_stdout_bytes - len(stdout)
                if remaining < len(chunk):
                    if remaining > 0:
                        stdout.extend(chunk[:remaining])
                    stdout_overflow.set()
                    _kill_process(process)
                    return
                stdout.extend(chunk)
        finally:
            try:
                stdout_pipe.close()
            except OSError:
                pass

    def read_stderr() -> None:
        try:
            while True:
                chunk = stderr_pipe.read(_READ_CHUNK_BYTES)
                if not chunk:
                    return
                remaining = max_stderr_bytes - len(stderr)
                if remaining > 0:
                    stderr.extend(chunk[:remaining])
        finally:
            try:
                stderr_pipe.close()
            except OSError:
                pass

    readers = [
        threading.Thread(target=read_stdout, daemon=True),
        threading.Thread(target=read_stderr, daemon=True),
    ]
    for reader in readers:
        reader.start()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out.set()
        _kill_process(process)
        process.wait()
    finally:
        for reader in readers:
            reader.join(timeout=5)
        reader_stalled = any(reader.is_alive() for reader in readers)

    if timed_out.is_set():
        raise TransientGitError(f"git {operation} timed out")
    if stdout_overflow.is_set():
        raise GitBundleError(output_cap_message)
    if reader_stalled:
        raise TransientGitError(f"git {operation} output reader did not stop")
    return process.returncode, bytes(stdout), bytes(stderr)


def _decode_utf8(payload: bytes, message: str) -> str:
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise GitBundleError(message) from error


def _git_failure(operation: str, stderr: bytes, returncode: int) -> GitBundleError:
    message = stderr.decode("utf-8", "replace").strip()[:500]
    error_cls = TransientGitError if returncode < 0 else GitBundleError
    return error_cls(f"git {operation} failed: {message}")


class GitRepository:
    """A read-only bare repository materialized from a pinned Git bundle."""

    def __init__(self, path: Path, hooks: Path):
        self.path = path
        self._hooks = hooks

    @classmethod
    def from_bundle(
        cls,
        bundle: Path,
        destination: Path,
        *,
        refs: tuple[str, ...] = ("refs/heads/vulnerable", "refs/heads/fixed"),
    ) -> "GitRepository":
        if not bundle.is_file() or bundle.is_symlink():
            raise GitBundleError("repository bundle is missing or is a symlink")
        if not refs or any(
            not _REF.fullmatch(ref) or ".." in ref or "@{" in ref for ref in refs
        ):
            raise GitBundleError("repository refs are not allowed")
        hooks = destination.parent / "empty-hooks"
        hooks.mkdir(mode=0o700, parents=True, exist_ok=True)
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
        environment = _git_environment()
        base = [
            "git",
            "-c",
            f"core.hooksPath={hooks}",
            "-c",
            "diff.external=",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "color.ui=false",
            "-C",
            str(destination),
        ]
        commands = [
            ["init", "--quiet", "--bare", "-b", "main"],
            [
                "fetch",
                "--quiet",
                "--no-tags",
                "--no-write-fetch-head",
                str(bundle),
                *(f"+{ref}:{ref}" for ref in refs),
            ],
        ]
        for arguments in commands:
            returncode, _, stderr = _bounded_run(
                [*base, *arguments],
                environment=environment,
                max_stdout_bytes=1024 * 1024,
                max_stderr_bytes=MAX_GIT_STDERR_BYTES,
                operation=arguments[0],
                output_cap_message=f"git {arguments[0]} output exceeds cap",
            )
            if returncode != 0:
                raise _git_failure(arguments[0], stderr, returncode)
        return cls(destination, hooks)

    def _run_limited(
        self,
        *arguments: str,
        max_stdout_bytes: int,
        output_cap_message: str,
    ) -> bytes:
        environment = _git_environment()
        command = [
            "git",
            "-c",
            f"core.hooksPath={self._hooks}",
            "-c",
            "diff.external=",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "color.ui=false",
            "-c",
            "core.quotepath=false",
            "-C",
            str(self.path),
            *arguments,
        ]
        returncode, stdout, stderr = _bounded_run(
            command,
            environment=environment,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=MAX_GIT_STDERR_BYTES,
            operation=arguments[0],
            output_cap_message=output_cap_message,
        )
        if returncode != 0:
            raise _git_failure(arguments[0], stderr, returncode)
        return stdout

    def resolve_commit(self, ref: str, expected: str | None = None) -> str:
        if not isinstance(ref, str) or not _REF.fullmatch(ref):
            raise GitBundleError("revision ref is not allowed")
        try:
            output = self._run_limited(
                "rev-parse",
                "--verify",
                f"{ref}^{{commit}}",
                max_stdout_bytes=1024,
                output_cap_message="git rev-parse output exceeds cap",
            )
        except TransientGitError:
            raise
        except GitBundleError as error:
            raise GitBundleError(f"commit for {ref} is missing") from error
        oid = output.decode("ascii", "strict").strip()
        if not _OID.fullmatch(oid):
            raise GitBundleError("resolved revision is not a commit")
        if expected is not None and oid != expected:
            raise GitBundleError(
                f"{ref} resolves to {oid}, not pinned commit {expected}"
            )
        return oid

    def read_blob(self, commit: str, path: str) -> bytes:
        if not _OID.fullmatch(commit):
            raise GitBundleError("commit must be a full object ID")
        safe = jsonutil.safe_relative_path(path, "source path")
        if ":" in safe:
            raise GitBundleError("source path must not contain ':'")
        object_name = f"{commit}:{safe}"
        raw_size = self._run_limited(
            "cat-file",
            "-s",
            object_name,
            max_stdout_bytes=1024,
            output_cap_message="git object size output exceeds cap",
        )
        try:
            size = int(raw_size.decode("ascii", "strict").strip())
        except (UnicodeDecodeError, ValueError) as error:
            raise GitBundleError("git object size is not an integer") from error
        if size > MAX_SOURCE_BYTES:
            raise GitBundleError("source file exceeds cap")
        data = self._run_limited(
            "cat-file",
            "blob",
            object_name,
            max_stdout_bytes=MAX_SOURCE_BYTES,
            output_cap_message="source file exceeds cap",
        )
        if len(data) > MAX_SOURCE_BYTES:
            raise GitBundleError("source file exceeds cap")
        return data

    def export_tree(
        self, commit: str, *, resolve_internal_symlinks: bool = False
    ) -> ExportedTree:
        """Return every regular file of ``commit`` with its executable bit.

        When ``resolve_internal_symlinks=True``, relative symlinks pointing strictly
        inside the repository tree are materialized as copies of their target blob
        (never writing actual symlinks to disk), while absolute or escaping symlinks
        are still rejected fail-closed.
        """
        if not _OID.fullmatch(commit):
            raise GitBundleError("commit must be a full object ID")
        tree_oid = (
            self._run_limited(
                "rev-parse",
                "--verify",
                f"{commit}^{{tree}}",
                max_stdout_bytes=1024,
                output_cap_message="git rev-parse output exceeds cap",
            )
            .decode("ascii", "replace")
            .strip()
        )
        if not _OID.fullmatch(tree_oid):
            raise GitBundleError("commit has no tree")
        output = self._run_limited(
            "ls-tree",
            "-r",
            "-z",
            "-l",
            commit,
            "--",
            max_stdout_bytes=MAX_TREE_BYTES,
            output_cap_message="repository tree output exceeds cap",
        )
        listing = _decode_utf8(output, "repository tree contains a non-UTF-8 path")
        entries: list[tuple[str, str, bool]] = []
        symlink_entries: list[tuple[str, str]] = []
        total = 0
        for line in listing.split("\x00"):
            if not line:
                continue
            metadata, separator, raw = line.partition("\t")
            fields = metadata.split()
            if not separator or len(fields) != 4:
                raise GitBundleError("repository tree entry is malformed")
            mode, object_type, oid, raw_size = fields
            try:
                path = jsonutil.safe_relative_path(raw, "repository path")
            except ValueError as error:
                raise GitBundleError(f"repository path is not allowed: {error}") from error
            if object_type == "commit":
                raise GitBundleError(f"source tree holds a submodule: {path}")
            if mode == "120000":
                if not resolve_internal_symlinks:
                    raise GitBundleError(f"source tree holds a symlink: {path}")
                symlink_entries.append((path, oid))
                continue
            if object_type != "blob" or mode not in ("100644", "100755"):
                raise GitBundleError(f"source tree entry {path} has mode {mode}")
            try:
                total += int(raw_size)
            except ValueError as error:
                raise GitBundleError("repository tree entry size is malformed") from error
            entries.append((path, oid, mode == "100755"))
            if len(entries) > MAX_TREE_PATHS or total > MAX_EXPORT_TREE_BYTES:
                raise GitBundleError("source tree is too large to export")
        files: dict[str, tuple[bytes, bool]] = {}
        for path, oid, executable in entries:
            data = self._run_limited(
                "cat-file",
                "blob",
                oid,
                max_stdout_bytes=MAX_EXPORT_TREE_BYTES,
                output_cap_message="source tree is too large to export",
            )
            files[path] = (data, executable)
        for link_path, oid in symlink_entries:
            raw_target = self._run_limited(
                "cat-file",
                "blob",
                oid,
                max_stdout_bytes=4096,
                output_cap_message="symlink target exceeds cap",
            )
            target_text = _decode_utf8(
                raw_target, f"symlink target for {link_path} is not UTF-8"
            ).strip()
            if not target_text or target_text.startswith("/") or "\\" in target_text:
                raise GitBundleError(
                    f"source tree holds an unsafe symlink: {link_path} -> {target_text!r}"
                )
            link_parent = posixpath.dirname(link_path)
            joined = posixpath.normpath(
                posixpath.join(link_parent, target_text) if link_parent else target_text
            )
            if (
                joined == "."
                or joined.startswith("../")
                or joined == ".."
                or PurePosixPath(joined).is_absolute()
            ):
                raise GitBundleError(
                    f"source tree symlink escapes root: {link_path} -> {target_text!r}"
                )
            if joined in files:
                target_data, target_exec = files[joined]
                total += len(target_data)
                if total > MAX_EXPORT_TREE_BYTES:
                    raise GitBundleError("source tree is too large to export")
                files[link_path] = (target_data, target_exec)
        digest = jsonutil.digest_json(
            {path: jsonutil.digest_bytes(data) for path, (data, _x) in files.items()}
        )
        return ExportedTree(commit=commit, tree_oid=tree_oid, files=files, digest=digest)

    def diff(self, vulnerable: str, fixed: str) -> GitDiff:
        for oid in (vulnerable, fixed):
            if not _OID.fullmatch(oid):
                raise GitBundleError("diff requires full commit IDs")
        patch = self._run_limited(
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--no-renames",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            vulnerable,
            fixed,
            "--",
            max_stdout_bytes=MAX_DIFF_BYTES,
            output_cap_message="diff exceeds cap",
        )
        names = self._run_limited(
            "diff",
            "--name-only",
            "--no-renames",
            vulnerable,
            fixed,
            "--",
            max_stdout_bytes=MAX_DIFF_NAMES_BYTES,
            output_cap_message="changed path output exceeds cap",
        )
        path_text = _decode_utf8(names, "changed paths contain a non-UTF-8 path")
        paths: list[str] = []
        for raw in path_text.splitlines():
            if not raw:
                continue
            try:
                paths.append(jsonutil.safe_relative_path(raw, "changed path"))
            except ValueError as error:
                raise GitBundleError(f"changed path is not allowed: {error}") from error
            if len(paths) > MAX_CHANGED_PATHS:
                raise GitBundleError("diff changes too many paths")
        if not paths:
            raise GitBundleError("the revisions have no changed paths")
        return GitDiff(
            patch=patch,
            changed_paths=tuple(sorted(set(paths))),
            digest=jsonutil.digest_bytes(patch),
        )


def write_exported_tree(
    tree: ExportedTree, destination: Path, *, read_only: bool = False
) -> Path:
    """Materialize an ``ExportedTree`` cleanly under ``destination``."""
    destination.mkdir(parents=True, exist_ok=True)
    for rel_path, (data, executable) in tree.files.items():
        target = jsonutil.resolve_inside(destination, rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        if read_only:
            target.chmod(0o555 if executable else 0o444)
        else:
            target.chmod(0o755 if executable else 0o644)
    return destination
