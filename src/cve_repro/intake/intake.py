"""Minimal CVE Intake: materialize read-only ``repo.bundle``, ``fix.patch``, and ``advisory.json``.

Phase 1 accepts explicit ``--cve`` + ``--repo`` + ``--fix-commit`` (and optional
``--vuln-commit``, defaulting to ``<fix_commit>^1``), pins the two commits into a
read-only Git bundle, validates it through Stage 2's constrained ``GitRepository``
reader, and writes ``intake.json`` with SHA-256 digests.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any, Final
from urllib.parse import urlparse

from cve_repro import jsonutil
from cve_repro.git_bundle import GitBundleError, GitRepository

INTAKE_SCHEMA_VERSION: Final[int] = 1
INTAKE_FILENAME: Final[str] = "intake.json"
MAX_INTAKE_BYTES: Final[int] = 256 * 1024
INTAKE_GIT_TIMEOUT_SECONDS: Final[float] = 300.0

_CVE_RE: Final[re.Pattern[str]] = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_CASE_ID_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_GIT_OID_RE: Final[re.Pattern[str]] = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_COMMIT_REF_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/^~-]{0,127}")

_TOP_REQUIRED: Final[set[str]] = {
    "schema_version",
    "cve_id",
    "case_id",
    "repository",
    "advisory",
    "build_hints",
}
_REPO_REQUIRED: Final[set[str]] = {
    "origin",
    "bundle",
    "bundle_digest",
    "vulnerable_commit",
    "fixed_commit",
    "patch",
    "patch_digest",
    "refs",
}
_REPO_OPTIONAL: Final[frozenset[str]] = frozenset({"changed_paths"})
_ADVISORY_REQUIRED: Final[set[str]] = {
    "path",
    "digest",
    "source_url",
    "license",
    "permitted_uses",
}

_GIT_ENV_REMOVE: Final[tuple[str, ...]] = (
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
)
_GIT_ENV_PREFIXES: Final[tuple[str, ...]] = ("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")


class IntakeError(ValueError):
    """Creating or validating an Intake directory failed."""


@dataclass(frozen=True)
class IntakeBundle:
    """Validated immutable CVE intake baseline shared by Stage 1 and Stage 2."""

    schema_version: int
    cve_id: str
    case_id: str
    repository: dict[str, Any]
    advisory: dict[str, Any]
    build_hints: tuple[str, ...]
    root_dir: Path | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "cve_id": self.cve_id,
            "case_id": self.case_id,
            "repository": self.repository,
            "advisory": self.advisory,
            "build_hints": list(self.build_hints),
        }

    @property
    def digest(self) -> str:
        return jsonutil.digest_json(self.as_dict())


def _derive_case_id(repo: str, cve_id: str) -> str:
    parsed = urlparse(repo)
    raw_name = Path(parsed.path if parsed.scheme else repo).name
    if raw_name.endswith(".git"):
        raw_name = raw_name[:-4]
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_name.lower()).strip("._-")
    if not slug:
        slug = "target"
    candidate = f"{slug}-{cve_id.lower()}"[:128]
    if not _CASE_ID_RE.fullmatch(candidate):
        candidate = cve_id.lower()
    return candidate


def _intake_git_env(*, allow_https: bool) -> dict[str, str]:
    env = os.environ.copy()
    for key in list(env):
        if key in _GIT_ENV_REMOVE or key.startswith(_GIT_ENV_PREFIXES):
            env.pop(key, None)
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "https:file" if allow_https else "file",
            "LC_ALL": "C",
            "LANG": "C",
        }
    )
    return env


def _run_git(
    repo_dir: Path,
    hooks_dir: Path,
    args: list[str],
    *,
    env: dict[str, str],
    timeout: float = INTAKE_GIT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[bytes]:
    command = [
        "git",
        "-c",
        f"core.hooksPath={hooks_dir}",
        "-c",
        "diff.external=",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "color.ui=false",
        "-C",
        str(repo_dir),
        *args,
    ]
    try:
        return subprocess.run(
            command,
            env=env,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise IntakeError(f"git {args[0]} timed out after {timeout}s") from error
    except OSError as error:
        raise IntakeError(f"git {args[0]} could not start: {error}") from error


def _normalize_repo_source(repo: str) -> tuple[str, str, bool]:
    """Return ``(fetch_url, origin_label, allow_https)``."""
    text = jsonutil.require_text(repo, "repo")
    parsed = urlparse(text)
    if parsed.scheme == "https":
        if not parsed.netloc:
            raise IntakeError(f"invalid https repository URL: {text!r}")
        return text, text, True
    if parsed.scheme == "file":
        local_path = Path(parsed.path)
        if not local_path.exists():
            raise IntakeError(f"local repository not found: {text!r}")
        resolved = str(local_path.resolve())
        return resolved, text, False
    if parsed.scheme:
        raise IntakeError(
            f"unsupported repository URL scheme {parsed.scheme!r}; use https:// or a local path"
        )
    local_path = Path(text)
    if not local_path.exists():
        raise IntakeError(f"local repository not found: {text!r}")
    resolved = str(local_path.resolve())
    return resolved, text, False


def _detect_build_hints(
    repo_dir: Path,
    hooks_dir: Path,
    commit: str,
    *,
    env: dict[str, str],
) -> list[str]:
    proc = _run_git(
        repo_dir,
        hooks_dir,
        ["ls-tree", "-r", "--name-only", commit, "--"],
        env=env,
        timeout=60.0,
    )
    if proc.returncode != 0:
        return []
    paths = [
        line.strip()
        for line in proc.stdout.decode("utf-8", "replace").splitlines()
        if line.strip()
    ]
    top_names = {p.split("/", 1)[0] for p in paths}
    basenames = {p.rsplit("/", 1)[-1] for p in paths}
    hints: list[str] = []
    if "CMakeLists.txt" in top_names or "CMakeLists.txt" in basenames:
        hints.append("cmake")
    if "configure.ac" in top_names or "configure.in" in top_names or "configure" in top_names:
        hints.append("autotools")
    if "meson.build" in top_names:
        hints.append("meson")
    if "Makefile" in top_names or "GNUmakefile" in top_names:
        hints.append("make")
    if any(p.startswith(("fuzz/", "fuzzing/", "tests/fuzz/")) for p in paths):
        hints.append("has-fuzz-targets")
    if any(p.startswith(("test/", "tests/")) for p in paths):
        hints.append("has-tests")
    return hints


def create_intake(
    *,
    cve_id: str,
    repo: str | None = None,
    fix_commit: str | None = None,
    out_dir: Path,
    vuln_commit: str | None = None,
    case_id: str | None = None,
    advisory_file: Path | None = None,
    advisory_url: str | None = None,
    advisory_license: str = "CC-BY-4.0",
    permitted_uses: tuple[str, ...] = ("reproduction",),
    timeout: float = INTAKE_GIT_TIMEOUT_SECONDS,
    advisory_doc: Mapping[str, Any] | None = None,
) -> IntakeBundle:
    """Fetch pinned commits, create read-only ``repo.bundle``, and write ``intake.json``.

    When ``repo`` or ``fix_commit`` is omitted, automatically resolves the CVE across
    OSV.dev -> GHSA -> CVEListV5 -> NVD (fail-closed on missing or ambiguous commits).
    """
    try:
        cve = jsonutil.require_text(cve_id, "cve_id")
    except ValueError as error:
        raise IntakeError(str(error)) from error
    if not _CVE_RE.fullmatch(cve):
        raise IntakeError(f"cve_id must match CVE-YYYY-NNNN+, got {cve!r}")

    resolved_advisory_doc: Mapping[str, Any] | None = advisory_doc
    if repo is None or fix_commit is None:
        from cve_repro.intake.resolver import ResolutionError, resolve_cve

        try:
            resolved = resolve_cve(
                cve,
                repo_override=repo,
                fix_commit_override=fix_commit,
            )
        except ResolutionError as error:
            raise IntakeError(str(error)) from error
        repo = resolved.repo_url
        fix_commit = resolved.fix_commit
        if advisory_url is None:
            advisory_url = resolved.source_url
        if advisory_license == "CC-BY-4.0":
            advisory_license = resolved.advisory_license
        if advisory_file is None and resolved_advisory_doc is None:
            resolved_advisory_doc = resolved.advisory_doc

    fix_ref = jsonutil.require_text(fix_commit, "fix_commit")
    if not _COMMIT_REF_RE.fullmatch(fix_ref):
        raise IntakeError(f"invalid fix_commit revision: {fix_ref!r}")
    vuln_ref: str | None = None
    if vuln_commit is not None:
        vuln_ref = jsonutil.require_text(vuln_commit, "vuln_commit")
        if not _COMMIT_REF_RE.fullmatch(vuln_ref):
            raise IntakeError(f"invalid vuln_commit revision: {vuln_ref!r}")

    resolved_case_id = (
        jsonutil.require_text(case_id, "case_id")
        if case_id is not None
        else _derive_case_id(repo, cve)
    )
    if not _CASE_ID_RE.fullmatch(resolved_case_id):
        raise IntakeError(f"invalid case_id: {resolved_case_id!r}")

    source_url = (
        jsonutil.require_text(advisory_url, "advisory_url")
        if advisory_url is not None
        else f"https://osv.dev/vulnerability/{cve}"
    )
    if not source_url.startswith("https://"):
        raise IntakeError("advisory_url must start with https://")

    fetch_source, origin_label, allow_https = _normalize_repo_source(repo)

    out_path = Path(out_dir)
    jsonutil.reject_symlink_ancestors(out_path, label="out_dir", error_cls=IntakeError)
    out_path.mkdir(parents=True, exist_ok=True)
    resolved_out = out_path.resolve()

    bundle_path = resolved_out / "repo.bundle"
    patch_path = resolved_out / "fix.patch"
    advisory_path = resolved_out / "advisory.json"
    intake_path = resolved_out / INTAKE_FILENAME

    git_env = _intake_git_env(allow_https=allow_https)

    with tempfile.TemporaryDirectory(prefix="cve-repro-intake-") as tmp:
        tmp_root = Path(tmp)
        hooks_dir = tmp_root / "empty-hooks"
        hooks_dir.mkdir(mode=0o700)
        scratch_git = tmp_root / "scratch.git"
        scratch_git.mkdir(mode=0o700)

        init_proc = _run_git(
            scratch_git, hooks_dir, ["init", "--quiet", "--bare", "-b", "main"], env=git_env
        )
        if init_proc.returncode != 0:
            raise IntakeError(
                f"git init failed: {init_proc.stderr.decode('utf-8', 'replace').strip()}"
            )

        # Try targeted commit fetch first (without --depth, because git bundles
        # must include complete ancestor history so Stage 2 can fetch them cleanly).
        # Fall back to fetching all heads/tags if the source does not advertise OIDs.
        fetched = False
        if vuln_ref is None:
            targeted = _run_git(
                scratch_git,
                hooks_dir,
                ["fetch", "--quiet", "--no-tags", fetch_source, fix_ref],
                env=git_env,
                timeout=timeout,
            )
            fetched = targeted.returncode == 0
        else:
            targeted_fix = _run_git(
                scratch_git,
                hooks_dir,
                ["fetch", "--quiet", "--no-tags", fetch_source, fix_ref],
                env=git_env,
                timeout=timeout,
            )
            targeted_vuln = _run_git(
                scratch_git,
                hooks_dir,
                ["fetch", "--quiet", "--no-tags", fetch_source, vuln_ref],
                env=git_env,
                timeout=timeout,
            )
            fetched = targeted_fix.returncode == 0 and targeted_vuln.returncode == 0

        if not fetched:
            full = _run_git(
                scratch_git,
                hooks_dir,
                [
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    fetch_source,
                    "+refs/heads/*:refs/remotes/origin/*",
                    "+refs/tags/*:refs/tags/*",
                ],
                env=git_env,
                timeout=timeout,
            )
            if full.returncode != 0:
                raise IntakeError(
                    f"git fetch from {origin_label} failed: "
                    f"{full.stderr.decode('utf-8', 'replace').strip()[:500]}"
                )

        def resolve_oid(spec: str, label: str) -> str:
            proc = _run_git(
                scratch_git,
                hooks_dir,
                ["rev-parse", "--verify", f"{spec}^{{commit}}"],
                env=git_env,
                timeout=30.0,
            )
            if proc.returncode != 0:
                raise IntakeError(
                    f"could not resolve {label} ({spec}): "
                    f"{proc.stderr.decode('utf-8', 'replace').strip()[:300]}"
                )
            oid = proc.stdout.decode("ascii", "strict").strip()
            if not _GIT_OID_RE.fullmatch(oid):
                raise IntakeError(f"resolved {label} is not a full commit OID: {oid!r}")
            return oid

        fixed_oid = resolve_oid(fix_ref, "fix_commit")
        vuln_oid = (
            resolve_oid(vuln_ref, "vuln_commit")
            if vuln_ref is not None
            else resolve_oid(f"{fixed_oid}^1", "vulnerable parent commit")
        )
        if vuln_oid == fixed_oid:
            raise IntakeError("vulnerable_commit and fixed_commit must differ")

        for ref_name, oid in (
            ("refs/heads/vulnerable", vuln_oid),
            ("refs/heads/fixed", fixed_oid),
        ):
            upd = _run_git(
                scratch_git, hooks_dir, ["update-ref", ref_name, oid], env=git_env
            )
            if upd.returncode != 0:
                raise IntakeError(
                    f"git update-ref {ref_name} failed: "
                    f"{upd.stderr.decode('utf-8', 'replace').strip()}"
                )

        bundle_proc = _run_git(
            scratch_git,
            hooks_dir,
            [
                "bundle",
                "create",
                str(bundle_path),
                "refs/heads/vulnerable",
                "refs/heads/fixed",
            ],
            env=git_env,
            timeout=timeout,
        )
        if bundle_proc.returncode != 0:
            raise IntakeError(
                f"git bundle create failed: "
                f"{bundle_proc.stderr.decode('utf-8', 'replace').strip()}"
            )

        build_hints = _detect_build_hints(scratch_git, hooks_dir, fixed_oid, env=git_env)

        # Validate the bundle immediately via Stage 2's constrained GitRepository reader.
        try:
            verified_repo = GitRepository.from_bundle(bundle_path, tmp_root / "verify.git")
            verified_repo.resolve_commit("refs/heads/vulnerable", vuln_oid)
            verified_repo.resolve_commit("refs/heads/fixed", fixed_oid)
            git_diff = verified_repo.diff(vuln_oid, fixed_oid)
        except GitBundleError as error:
            raise IntakeError(f"generated bundle failed validation: {error}") from error

    patch_path.write_bytes(git_diff.patch)

    if advisory_file is not None:
        adv_src = Path(advisory_file)
        if not adv_src.is_file():
            raise IntakeError(f"advisory file not found: {adv_src}")
        raw_adv = adv_src.read_bytes()
        try:
            parsed_adv = jsonutil.loads_strict(raw_adv)
        except jsonutil.StrictJsonError as error:
            raise IntakeError(f"advisory file is not strict JSON: {error}") from error
        if not isinstance(parsed_adv, dict):
            raise IntakeError("advisory file must contain a JSON object")
        advisory_path.write_bytes(raw_adv)
    elif resolved_advisory_doc is not None:
        advisory_path.write_text(
            json.dumps(dict(resolved_advisory_doc), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    else:
        minimal_advisory = {
            "cve_id": cve,
            "source_url": source_url,
            "repository": origin_label,
            "vulnerable_commit": vuln_oid,
            "fixed_commit": fixed_oid,
            "changed_paths": list(git_diff.changed_paths),
            "fetched_at": jsonutil.timestamp(datetime.now(timezone.utc)),
        }
        advisory_path.write_text(
            json.dumps(minimal_advisory, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    intake_doc = {
        "schema_version": INTAKE_SCHEMA_VERSION,
        "cve_id": cve,
        "case_id": resolved_case_id,
        "repository": {
            "origin": origin_label,
            "bundle": "repo.bundle",
            "bundle_digest": jsonutil.sha256_file(bundle_path),
            "vulnerable_commit": vuln_oid,
            "fixed_commit": fixed_oid,
            "patch": "fix.patch",
            "patch_digest": jsonutil.sha256_file(patch_path),
            "changed_paths": list(git_diff.changed_paths),
            "refs": {
                "vulnerable": "refs/heads/vulnerable",
                "fixed": "refs/heads/fixed",
            },
        },
        "advisory": {
            "path": "advisory.json",
            "digest": jsonutil.sha256_file(advisory_path),
            "source_url": source_url,
            "license": jsonutil.require_text(advisory_license, "advisory_license"),
            "permitted_uses": [
                jsonutil.require_text(u, "permitted_uses") for u in permitted_uses
            ],
        },
        "build_hints": build_hints,
    }
    intake_path.write_text(
        json.dumps(intake_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return load_intake_bundle(resolved_out)


def parse_intake_bundle(
    payload: str | bytes | Mapping[str, Any], *, root_dir: Path | None = None
) -> IntakeBundle:
    """Parse and strictly validate an ``intake.json`` document."""
    try:
        if isinstance(payload, (str, bytes)):
            raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload
            if len(raw_bytes) > MAX_INTAKE_BYTES:
                raise IntakeError(f"intake document exceeds {MAX_INTAKE_BYTES} bytes")
            raw = jsonutil.loads_strict(raw_bytes)
        elif isinstance(payload, Mapping):
            raw = dict(payload)
        else:
            raise IntakeError("intake document must be a JSON object")

        doc = jsonutil.require_object(raw, required=_TOP_REQUIRED, label="intake")
        schema_version = doc["schema_version"]
        if type(schema_version) is not int or schema_version != INTAKE_SCHEMA_VERSION:
            raise IntakeError(f"intake.schema_version must be {INTAKE_SCHEMA_VERSION}")

        cve_id = jsonutil.require_text(doc["cve_id"], "intake.cve_id")
        if not _CVE_RE.fullmatch(cve_id):
            raise IntakeError(f"intake.cve_id must match CVE-YYYY-NNNN+, got {cve_id!r}")
        case_id = jsonutil.require_text(doc["case_id"], "intake.case_id")
        if not _CASE_ID_RE.fullmatch(case_id):
            raise IntakeError(f"intake.case_id is invalid: {case_id!r}")

        repo_doc = jsonutil.require_object(
            doc["repository"],
            required=_REPO_REQUIRED,
            optional=_REPO_OPTIONAL,
            label="intake.repository",
        )
        vuln_oid = jsonutil.require_text(
            repo_doc["vulnerable_commit"], "intake.repository.vulnerable_commit"
        )
        fix_oid = jsonutil.require_text(
            repo_doc["fixed_commit"], "intake.repository.fixed_commit"
        )
        if not _GIT_OID_RE.fullmatch(vuln_oid) or not _GIT_OID_RE.fullmatch(fix_oid):
            raise IntakeError("repository commits must be 40- or 64-hex OIDs")
        if vuln_oid == fix_oid:
            raise IntakeError("vulnerable_commit and fixed_commit must differ")

        refs_doc = jsonutil.require_object(
            repo_doc["refs"], required={"vulnerable", "fixed"}, label="intake.repository.refs"
        )
        repository: dict[str, Any] = {
            "origin": jsonutil.require_text(repo_doc["origin"], "intake.repository.origin"),
            "bundle": jsonutil.safe_relative_path(
                repo_doc["bundle"], "intake.repository.bundle"
            ),
            "bundle_digest": jsonutil.require_digest(
                repo_doc["bundle_digest"], "intake.repository.bundle_digest"
            ),
            "vulnerable_commit": vuln_oid,
            "fixed_commit": fix_oid,
            "patch": jsonutil.safe_relative_path(
                repo_doc["patch"], "intake.repository.patch"
            ),
            "patch_digest": jsonutil.require_digest(
                repo_doc["patch_digest"], "intake.repository.patch_digest"
            ),
            "refs": {
                "vulnerable": jsonutil.require_text(
                    refs_doc["vulnerable"], "intake.repository.refs.vulnerable"
                ),
                "fixed": jsonutil.require_text(
                    refs_doc["fixed"], "intake.repository.refs.fixed"
                ),
            },
        }
        if "changed_paths" in repo_doc:
            raw_changed = repo_doc["changed_paths"]
            if not isinstance(raw_changed, list):
                raise IntakeError("intake.repository.changed_paths must be an array")
            repository["changed_paths"] = [
                jsonutil.safe_relative_path(p, f"intake.repository.changed_paths[{i}]")
                for i, p in enumerate(raw_changed)
            ]

        adv_doc = jsonutil.require_object(
            doc["advisory"], required=_ADVISORY_REQUIRED, label="intake.advisory"
        )
        source_url = jsonutil.require_text(adv_doc["source_url"], "intake.advisory.source_url")
        if not source_url.startswith("https://"):
            raise IntakeError("intake.advisory.source_url must start with https://")
        permitted = adv_doc["permitted_uses"]
        if not isinstance(permitted, list) or not permitted:
            raise IntakeError("intake.advisory.permitted_uses must be a non-empty array")
        advisory = {
            "path": jsonutil.safe_relative_path(adv_doc["path"], "intake.advisory.path"),
            "digest": jsonutil.require_digest(adv_doc["digest"], "intake.advisory.digest"),
            "source_url": source_url,
            "license": jsonutil.require_text(adv_doc["license"], "intake.advisory.license"),
            "permitted_uses": [
                jsonutil.require_text(u, f"intake.advisory.permitted_uses[{i}]")
                for i, u in enumerate(permitted)
            ],
        }

        raw_hints = doc["build_hints"]
        if not isinstance(raw_hints, list):
            raise IntakeError("intake.build_hints must be an array")
        build_hints = tuple(
            jsonutil.require_text(h, f"intake.build_hints[{i}]")
            for i, h in enumerate(raw_hints)
        )
    except IntakeError:
        raise
    except ValueError as error:
        raise IntakeError(str(error)) from error

    return IntakeBundle(
        schema_version=schema_version,
        cve_id=cve_id,
        case_id=case_id,
        repository=repository,
        advisory=advisory,
        build_hints=build_hints,
        root_dir=root_dir,
    )


def _verify_intake_file(
    root: Path, relative: str, *, label: str, expected_digest: str | None = None
) -> Path:
    try:
        resolved = jsonutil.resolve_inside(root, relative)
    except ValueError as error:
        raise IntakeError(f"{label}: {error}") from error
    if not resolved.is_file():
        raise IntakeError(f"{label} file is missing: {relative}")
    if expected_digest is not None:
        actual = jsonutil.sha256_file(resolved)
        if actual != expected_digest:
            raise IntakeError(
                f"{label} digest mismatch for {relative}: "
                f"expected {expected_digest}, got {actual}"
            )
    return resolved


def load_intake_bundle(intake_dir: Path) -> IntakeBundle:
    """Load and verify an Intake directory on disk (fail-closed)."""
    root = Path(intake_dir)
    if not root.is_dir():
        raise IntakeError(f"intake directory not found: {root}")
    jsonutil.reject_symlink_ancestors(root, label="intake_dir", error_cls=IntakeError)
    manifest_path = _verify_intake_file(root, INTAKE_FILENAME, label="intake manifest")
    bundle = parse_intake_bundle(manifest_path.read_bytes(), root_dir=root.resolve())

    _verify_intake_file(
        root,
        bundle.repository["bundle"],
        label="repository.bundle",
        expected_digest=bundle.repository["bundle_digest"],
    )
    _verify_intake_file(
        root,
        bundle.repository["patch"],
        label="repository.patch",
        expected_digest=bundle.repository["patch_digest"],
    )
    _verify_intake_file(
        root,
        bundle.advisory["path"],
        label="advisory.path",
        expected_digest=bundle.advisory["digest"],
    )
    return bundle
