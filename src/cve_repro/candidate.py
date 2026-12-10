"""Stage 1 -> Stage 2 handoff contract: ``CandidateBundle``.

Stage 1 (Claude Code exploration) runs with high freedom inside a disposable
container and produces an *untrusted* proposal directory containing
``candidate.json`` plus its referenced materials (build spec, optional harness,
normal/candidate inputs or seed corpus, pinned repository bundle, advisory
snapshot, and Claude Code session audit).

This module strictly validates ``candidate.json`` and its directory contents
before Stage 2 accepts the bundle for isolated two-version verification.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import math
from pathlib import Path
import re
from typing import Any, Final

from cve_repro import jsonutil

CANDIDATE_SCHEMA_VERSION: Final[int] = 1
CANDIDATE_FILENAME: Final[str] = "candidate.json"
MAX_CANDIDATE_BYTES: Final[int] = 256 * 1024

MODES: Final[frozenset[str]] = frozenset({"fixed", "guided"})
RUNTIMES: Final[frozenset[str]] = frozenset({"c", "python", "go", "java"})
ENTRY_LEVELS: Final[frozenset[str]] = frozenset({"L1", "L2", "L3"})
ORACLE_KINDS: Final[frozenset[str]] = frozenset(
    {"asan", "ubsan", "tsan", "crash", "timeout_diff"}
)
BUILD_KINDS: Final[frozenset[str]] = frozenset({"cmake", "make", "shell"})

_CVE_RE: Final[re.Pattern[str]] = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_CASE_ID_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_GIT_OID_RE: Final[re.Pattern[str]] = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_APT_PKG_RE: Final[re.Pattern[str]] = re.compile(
    r"^[a-z0-9][a-z0-9+.-]{1,127}(?:=[A-Za-z0-9.+:~-]+)?$"
)
_IMAGE_DIGEST_RE: Final[re.Pattern[str]] = re.compile(
    r"^[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$"
)
_ENV_KEY_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FORBIDDEN_ENV_KEYS: Final[frozenset[str]] = frozenset(
    {
        "PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "TMPDIR",
        "HOME",
        "ASAN_OPTIONS",
        "UBSAN_OPTIONS",
        "TSAN_OPTIONS",
        "SHELL",
        "BASH_ENV",
        "ENV",
    }
)
_CREDENTIAL_ENV_PREFIXES: Final[tuple[str, ...]] = (
    "ANTHROPIC_",
    "OPENAI_",
    "GITHUB_",
    "AWS_",
    "TOKEN",
    "SECRET",
)

_TOP_REQUIRED: Final[set[str]] = {
    "schema_version",
    "cve_id",
    "case_id",
    "mode",
    "runtime",
    "entry_level",
    "repository",
    "advisory",
    "build_spec",
    "entry",
    "inputs",
    "oracle",
}
_TOP_OPTIONAL: Final[frozenset[str]] = frozenset(
    {"goal", "environment", "exploration", "agent_audit", "notes"}
)
_REPO_REQUIRED: Final[set[str]] = {
    "origin",
    "bundle",
    "bundle_digest",
    "vulnerable_commit",
    "fixed_commit",
    "patch",
    "patch_digest",
}
_REPO_OPTIONAL: Final[frozenset[str]] = frozenset({"source_path", "refs"})
_ADVISORY_REQUIRED: Final[set[str]] = {
    "path",
    "digest",
    "source_url",
    "license",
    "permitted_uses",
}
_ENV_OPTIONAL: Final[frozenset[str]] = frozenset(
    {"base_image", "apt_packages", "env"}
)
_BUILD_REQUIRED: Final[set[str]] = {
    "kind",
    "build",
    "env",
    "outputs",
    "declared_compile_flags",
}
_BUILD_OPTIONAL: Final[frozenset[str]] = frozenset(
    {"configure", "install", "source_tree", "shell_recipe_digest"}
)
_ENTRY_OPTIONAL: Final[frozenset[str]] = frozenset(
    {"harness", "command_template", "target_binary"}
)
_INPUTS_REQUIRED: Final[set[str]] = {"normal"}
_INPUTS_OPTIONAL: Final[frozenset[str]] = frozenset({"candidate", "seed_corpus"})
_ORACLE_REQUIRED: Final[set[str]] = {"kind"}
_ORACLE_OPTIONAL: Final[frozenset[str]] = frozenset(
    {"expected_signature", "expected_exit", "expected_stdout", "max_fixed_seconds"}
)
_SIG_REQUIRED: Final[set[str]] = {"error", "function", "source"}
_SIG_OPTIONAL: Final[frozenset[str]] = frozenset({"operation", "access_size"})
_EXPLORATION_OPTIONAL: Final[frozenset[str]] = frozenset(
    {
        "max_fuzz_seconds",
        "max_total_seconds",
    }
)
_AGENT_AUDIT_REQUIRED: Final[set[str]] = {"driver", "model_version"}
_AGENT_AUDIT_OPTIONAL: Final[frozenset[str]] = frozenset(
    {
        "skill_version",
        "session_id",
        "duration_seconds",
        "total_cost_usd",
        "transcript_path",
        "transcript_digest",
    }
)


class CandidateBundleError(ValueError):
    """A ``CandidateBundle`` fails Stage 1 -> Stage 2 contract validation."""


def _require_regex(
    value: Any, pattern: re.Pattern[str], label: str, description: str
) -> str:
    text = jsonutil.require_text(value, label)
    if not pattern.fullmatch(text):
        raise CandidateBundleError(f"{label} must be {description}, got {text!r}")
    return text


def _require_str_list(
    value: Any, label: str, *, allow_empty: bool = True, max_items: int = 256
) -> list[str]:
    if not isinstance(value, list):
        raise CandidateBundleError(f"{label} must be a JSON array")
    if not allow_empty and not value:
        raise CandidateBundleError(f"{label} must not be empty")
    if len(value) > max_items:
        raise CandidateBundleError(f"{label} exceeds {max_items} items")
    return [
        jsonutil.require_text(item, f"{label}[{index}]")
        for index, item in enumerate(value)
    ]


def _validate_env_map(raw: Any, label: str) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise CandidateBundleError(f"{label} must be a JSON object")
    cleaned: dict[str, str] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
            raise CandidateBundleError(f"{label} key {key!r} is not a valid env name")
        upper = key.upper()
        if upper in _FORBIDDEN_ENV_KEYS or upper.startswith(_CREDENTIAL_ENV_PREFIXES):
            raise CandidateBundleError(f"{label} key {key!r} is forbidden")
        cleaned[key] = jsonutil.require_text(val, f"{label}.{key}")
    return cleaned


def validate_signature(raw: Any, label: str = "expected_signature") -> dict[str, Any]:
    """Validate a sanitizer signature object (fail-closed)."""
    doc = jsonutil.require_object(
        raw, required=_SIG_REQUIRED, optional=_SIG_OPTIONAL, label=label
    )
    result: dict[str, Any] = {
        "error": jsonutil.require_text(doc["error"], f"{label}.error"),
        "function": jsonutil.require_text(doc["function"], f"{label}.function"),
        "source": jsonutil.safe_relative_path(doc["source"], f"{label}.source"),
    }
    if "operation" in doc:
        op = doc["operation"]
        if op not in ("READ", "WRITE"):
            raise CandidateBundleError(f"{label}.operation must be READ or WRITE")
        result["operation"] = op
    if "access_size" in doc:
        result["access_size"] = jsonutil.require_int(
            doc["access_size"], f"{label}.access_size", minimum=1, maximum=2**31 - 1
        )
    return result


def _validate_repository(raw: Any) -> dict[str, Any]:
    doc = jsonutil.require_object(
        raw, required=_REPO_REQUIRED, optional=_REPO_OPTIONAL, label="repository"
    )
    vulnerable_commit = _require_regex(
        doc["vulnerable_commit"],
        _GIT_OID_RE,
        "repository.vulnerable_commit",
        "a 40- or 64-hex Git commit OID",
    )
    fixed_commit = _require_regex(
        doc["fixed_commit"],
        _GIT_OID_RE,
        "repository.fixed_commit",
        "a 40- or 64-hex Git commit OID",
    )
    if vulnerable_commit == fixed_commit:
        raise CandidateBundleError(
            "repository.vulnerable_commit and repository.fixed_commit must differ"
        )
    result: dict[str, Any] = {
        "origin": jsonutil.require_text(doc["origin"], "repository.origin"),
        "bundle": jsonutil.safe_relative_path(doc["bundle"], "repository.bundle"),
        "bundle_digest": jsonutil.require_digest(
            doc["bundle_digest"], "repository.bundle_digest"
        ),
        "vulnerable_commit": vulnerable_commit,
        "fixed_commit": fixed_commit,
        "patch": jsonutil.safe_relative_path(doc["patch"], "repository.patch"),
        "patch_digest": jsonutil.require_digest(
            doc["patch_digest"], "repository.patch_digest"
        ),
    }
    if doc.get("source_path") is not None:
        result["source_path"] = jsonutil.safe_relative_path(
            doc["source_path"], "repository.source_path"
        )
    if doc.get("refs") is not None:
        refs = jsonutil.require_object(
            doc["refs"], required={"vulnerable", "fixed"}, label="repository.refs"
        )
        result["refs"] = {
            "vulnerable": jsonutil.require_text(
                refs["vulnerable"], "repository.refs.vulnerable"
            ),
            "fixed": jsonutil.require_text(refs["fixed"], "repository.refs.fixed"),
        }
    return result


def _validate_advisory(raw: Any) -> dict[str, Any]:
    doc = jsonutil.require_object(raw, required=_ADVISORY_REQUIRED, label="advisory")
    source_url = jsonutil.require_text(doc["source_url"], "advisory.source_url")
    if not source_url.startswith("https://"):
        raise CandidateBundleError("advisory.source_url must start with https://")
    return {
        "path": jsonutil.safe_relative_path(doc["path"], "advisory.path"),
        "digest": jsonutil.require_digest(doc["digest"], "advisory.digest"),
        "source_url": source_url,
        "license": jsonutil.require_text(doc["license"], "advisory.license"),
        "permitted_uses": _require_str_list(
            doc["permitted_uses"], "advisory.permitted_uses", allow_empty=False
        ),
    }


def _validate_environment(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {"base_image": None, "apt_packages": [], "env": {}}
    doc = jsonutil.require_object(
        raw, required=set(), optional=_ENV_OPTIONAL, label="environment"
    )
    base_image: str | None = None
    if doc.get("base_image") is not None:
        base_image = _require_regex(
            doc["base_image"],
            _IMAGE_DIGEST_RE,
            "environment.base_image",
            "a digest-pinned image reference (<name>@sha256:<64-hex>)",
        )
    apt_packages: list[str] = []
    if doc.get("apt_packages") is not None:
        seen: set[str] = set()
        for index, pkg in enumerate(
            _require_str_list(doc["apt_packages"], "environment.apt_packages")
        ):
            if not _APT_PKG_RE.fullmatch(pkg):
                raise CandidateBundleError(
                    f"environment.apt_packages[{index}] is not a valid Debian "
                    f"package name: {pkg!r}"
                )
            if pkg not in seen:
                seen.add(pkg)
                apt_packages.append(pkg)
    env = (
        _validate_env_map(doc["env"], "environment.env")
        if doc.get("env") is not None
        else {}
    )
    return {"base_image": base_image, "apt_packages": apt_packages, "env": env}


def _validate_build_spec(raw: Any) -> dict[str, Any]:
    doc = jsonutil.require_object(
        raw, required=_BUILD_REQUIRED, optional=_BUILD_OPTIONAL, label="build_spec"
    )
    kind = doc["kind"]
    if not isinstance(kind, str) or kind not in BUILD_KINDS:
        raise CandidateBundleError(
            f"build_spec.kind must be one of {sorted(BUILD_KINDS)}, got {kind!r}"
        )
    if kind == "cmake" and "configure" not in doc:
        raise CandidateBundleError("build_spec.configure is required when kind=cmake")
    if kind != "cmake" and doc.get("configure") is not None:
        raise CandidateBundleError("build_spec.configure is only allowed for kind=cmake")

    result: dict[str, Any] = {
        "kind": kind,
        "build": _require_str_list(doc["build"], "build_spec.build", allow_empty=False),
        "env": _validate_env_map(doc["env"], "build_spec.env"),
        "outputs": [
            jsonutil.safe_relative_path(item, f"build_spec.outputs[{idx}]")
            for idx, item in enumerate(
                _require_str_list(
                    doc["outputs"], "build_spec.outputs", allow_empty=False
                )
            )
        ],
        "declared_compile_flags": _require_str_list(
            doc["declared_compile_flags"], "build_spec.declared_compile_flags"
        ),
        "source_tree": (
            jsonutil.require_bool(doc["source_tree"], "build_spec.source_tree")
            if "source_tree" in doc
            else True
        ),
    }
    if "configure" in doc and doc["configure"] is not None:
        result["configure"] = _require_str_list(
            doc["configure"], "build_spec.configure", allow_empty=False
        )
    if "install" in doc and doc["install"] is not None:
        result["install"] = _require_str_list(doc["install"], "build_spec.install")
    if "shell_recipe_digest" in doc and doc["shell_recipe_digest"] is not None:
        result["shell_recipe_digest"] = jsonutil.require_digest(
            doc["shell_recipe_digest"], "build_spec.shell_recipe_digest"
        )
    return result


def _validate_entry(
    raw: Any, *, mode: str, entry_level: str, build_outputs: list[str]
) -> dict[str, Any]:
    doc = jsonutil.require_object(
        raw, required=set(), optional=_ENTRY_OPTIONAL, label="entry"
    )
    harness: str | None = (
        jsonutil.safe_relative_path(doc["harness"], "entry.harness")
        if doc.get("harness") is not None
        else None
    )
    command_template: list[str] | None = (
        _require_str_list(
            doc["command_template"], "entry.command_template", allow_empty=False
        )
        if doc.get("command_template") is not None
        else None
    )
    target_binary: str | None = None
    if doc.get("target_binary") is not None:
        target_binary = jsonutil.safe_relative_path(
            doc["target_binary"], "entry.target_binary"
        )
        if target_binary not in build_outputs:
            raise CandidateBundleError(
                f"entry.target_binary {target_binary!r} must appear in "
                f"build_spec.outputs ({build_outputs})"
            )

    if entry_level == "L2" and harness is None:
        raise CandidateBundleError("entry.harness is required for entry_level=L2")
    if mode == "guided" and harness is None:
        raise CandidateBundleError("entry.harness is required when mode=guided")
    if entry_level in ("L1", "L3") and harness is None and command_template is None:
        raise CandidateBundleError(
            f"entry.command_template or entry.harness is required for {entry_level}"
        )

    return {
        "harness": harness,
        "command_template": command_template,
        "target_binary": target_binary or build_outputs[0],
    }


def _validate_inputs(raw: Any, *, mode: str) -> dict[str, Any]:
    doc = jsonutil.require_object(
        raw, required=_INPUTS_REQUIRED, optional=_INPUTS_OPTIONAL, label="inputs"
    )
    normal = jsonutil.safe_relative_path(doc["normal"], "inputs.normal")
    candidate = (
        jsonutil.safe_relative_path(doc["candidate"], "inputs.candidate")
        if doc.get("candidate") is not None
        else None
    )
    seed_corpus = (
        [
            jsonutil.safe_relative_path(item, f"inputs.seed_corpus[{idx}]")
            for idx, item in enumerate(
                _require_str_list(doc["seed_corpus"], "inputs.seed_corpus")
            )
        ]
        if doc.get("seed_corpus") is not None
        else []
    )

    if mode == "fixed" and candidate is None:
        raise CandidateBundleError("inputs.candidate is required when mode=fixed")
    if mode == "guided" and not seed_corpus:
        raise CandidateBundleError(
            "inputs.seed_corpus must be non-empty when mode=guided"
        )
    return {"normal": normal, "candidate": candidate, "seed_corpus": seed_corpus}


def _validate_oracle(raw: Any) -> dict[str, Any]:
    doc = jsonutil.require_object(
        raw, required=_ORACLE_REQUIRED, optional=_ORACLE_OPTIONAL, label="oracle"
    )
    kind = doc["kind"]
    if not isinstance(kind, str) or kind not in ORACLE_KINDS:
        raise CandidateBundleError(
            f"oracle.kind must be one of {sorted(ORACLE_KINDS)}, got {kind!r}"
        )
    expected_signature: dict[str, Any] | None = None
    if doc.get("expected_signature") is not None:
        expected_signature = validate_signature(
            doc["expected_signature"], label="oracle.expected_signature"
        )
    elif kind == "asan":
        raise CandidateBundleError(
            "oracle.expected_signature is required when oracle.kind=asan"
        )

    expected_exit: dict[str, int] = {
        "normal": 0,
        "candidate_clean": 0,
        "candidate_asan": 86,
    }
    if doc.get("expected_exit") is not None:
        raw_exit = jsonutil.require_object(
            doc["expected_exit"],
            required={"normal", "candidate_clean"},
            optional={"candidate_asan", "candidate_crash"},
            label="oracle.expected_exit",
        )
        expected_exit = {
            key: jsonutil.require_int(
                val, f"oracle.expected_exit.{key}", minimum=0, maximum=255
            )
            for key, val in raw_exit.items()
        }

    expected_stdout: dict[str, str] | None = None
    if doc.get("expected_stdout") is not None:
        raw_stdout = jsonutil.require_object(
            doc["expected_stdout"],
            required=set(),
            optional={"normal", "candidate_clean"},
            label="oracle.expected_stdout",
        )
        expected_stdout = {}
        for key, val in raw_stdout.items():
            if not isinstance(val, str):
                raise CandidateBundleError(
                    f"oracle.expected_stdout.{key} must be a string"
                )
            expected_stdout[key] = val

    result: dict[str, Any] = {
        "kind": kind,
        "expected_signature": expected_signature,
        "expected_exit": expected_exit,
        "expected_stdout": expected_stdout,
    }
    if doc.get("max_fixed_seconds") is not None:
        max_fixed = _require_non_negative_number(
            doc["max_fixed_seconds"], "oracle.max_fixed_seconds"
        )
        if max_fixed <= 0:
            raise CandidateBundleError("oracle.max_fixed_seconds must be > 0")
        result["max_fixed_seconds"] = max_fixed
    return result


def _validate_exploration(raw: Any, *, mode: str) -> dict[str, Any]:
    if raw is None:
        if mode == "fixed":
            return {"mode": "fixed"}
        return {"mode": "guided", "max_fuzz_seconds": 300, "max_total_seconds": 900}
    doc = jsonutil.require_object(
        raw, required=set(), optional=_EXPLORATION_OPTIONAL, label="exploration"
    )
    if mode == "fixed":
        if doc:
            raise CandidateBundleError(
                "exploration overrides are only allowed when mode=guided"
            )
        return {"mode": "fixed"}
    max_total_seconds = jsonutil.require_int(
        doc.get("max_total_seconds", 900),
        "exploration.max_total_seconds",
        minimum=1,
        maximum=86_400,
    )
    max_fuzz_seconds = jsonutil.require_int(
        doc.get("max_fuzz_seconds", 300),
        "exploration.max_fuzz_seconds",
        minimum=1,
        maximum=max_total_seconds,
    )
    return {
        "mode": "guided",
        "max_fuzz_seconds": max_fuzz_seconds,
        "max_total_seconds": max_total_seconds,
    }


def _require_non_negative_number(value: Any, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise CandidateBundleError(f"{label} must be a finite non-negative number")
    return float(value)


def _validate_agent_audit(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    doc = jsonutil.require_object(
        raw,
        required=_AGENT_AUDIT_REQUIRED,
        optional=_AGENT_AUDIT_OPTIONAL,
        label="agent_audit",
    )
    result: dict[str, Any] = {
        "driver": jsonutil.require_text(doc["driver"], "agent_audit.driver"),
        "model_version": jsonutil.require_text(
            doc["model_version"], "agent_audit.model_version"
        ),
    }
    if doc.get("skill_version") is not None:
        result["skill_version"] = jsonutil.require_text(
            doc["skill_version"], "agent_audit.skill_version"
        )
    if doc.get("session_id") is not None:
        result["session_id"] = jsonutil.require_text(
            doc["session_id"], "agent_audit.session_id"
        )
    if doc.get("duration_seconds") is not None:
        result["duration_seconds"] = _require_non_negative_number(
            doc["duration_seconds"], "agent_audit.duration_seconds"
        )
    if doc.get("total_cost_usd") is not None:
        result["total_cost_usd"] = _require_non_negative_number(
            doc["total_cost_usd"], "agent_audit.total_cost_usd"
        )
    if doc.get("transcript_path") is not None:
        result["transcript_path"] = jsonutil.safe_relative_path(
            doc["transcript_path"], "agent_audit.transcript_path"
        )
    if doc.get("transcript_digest") is not None:
        result["transcript_digest"] = jsonutil.require_digest(
            doc["transcript_digest"], "agent_audit.transcript_digest"
        )
    return result


@dataclass(frozen=True)
class CandidateBundle:
    """Validated Stage 1 proposal ready for Stage 2 deterministic verification."""

    schema_version: int
    cve_id: str
    case_id: str
    mode: str
    runtime: str
    entry_level: str
    goal: str
    repository: dict[str, Any]
    advisory: dict[str, Any]
    environment: dict[str, Any]
    build_spec: dict[str, Any]
    entry: dict[str, Any]
    inputs: dict[str, Any]
    oracle: dict[str, Any]
    exploration: dict[str, Any]
    agent_audit: dict[str, Any] | None = None
    notes: str | None = None
    root_dir: Path | None = None

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "cve_id": self.cve_id,
            "case_id": self.case_id,
            "mode": self.mode,
            "runtime": self.runtime,
            "entry_level": self.entry_level,
            "goal": self.goal,
            "repository": self.repository,
            "advisory": self.advisory,
            "environment": self.environment,
            "build_spec": self.build_spec,
            "entry": self.entry,
            "inputs": self.inputs,
            "oracle": self.oracle,
            "exploration": self.exploration,
        }
        if self.agent_audit is not None:
            payload["agent_audit"] = self.agent_audit
        if self.notes is not None:
            payload["notes"] = self.notes
        return payload

    @property
    def digest(self) -> str:
        return jsonutil.digest_json(self.as_dict())


def parse_candidate_bundle(
    payload: str | bytes | Mapping[str, Any], *, root_dir: Path | None = None
) -> CandidateBundle:
    """Parse and strictly validate a ``CandidateBundle`` JSON document."""
    try:
        if isinstance(payload, (str, bytes)):
            raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload
            if len(raw_bytes) > MAX_CANDIDATE_BYTES:
                raise CandidateBundleError(
                    f"candidate bundle document exceeds {MAX_CANDIDATE_BYTES} bytes"
                )
            raw = jsonutil.loads_strict(raw_bytes)
        elif isinstance(payload, Mapping):
            raw = dict(payload)
        else:
            raise CandidateBundleError("candidate bundle must be a JSON object")

        doc = jsonutil.require_object(
            raw,
            required=_TOP_REQUIRED,
            optional=_TOP_OPTIONAL,
            label="candidate_bundle",
        )
        schema_version = doc["schema_version"]
        if type(schema_version) is not int or schema_version != CANDIDATE_SCHEMA_VERSION:
            raise CandidateBundleError(
                f"candidate_bundle.schema_version must be {CANDIDATE_SCHEMA_VERSION}"
            )
        cve_id = _require_regex(
            doc["cve_id"], _CVE_RE, "candidate_bundle.cve_id", "CVE-YYYY-NNNN+"
        )
        case_id = _require_regex(
            doc["case_id"],
            _CASE_ID_RE,
            "candidate_bundle.case_id",
            "an alphanumeric case identifier",
        )
        mode = doc["mode"]
        if not isinstance(mode, str) or mode not in MODES:
            raise CandidateBundleError(
                f"candidate_bundle.mode must be one of {sorted(MODES)}, got {mode!r}"
            )
        runtime = doc["runtime"]
        if not isinstance(runtime, str) or runtime not in RUNTIMES:
            raise CandidateBundleError(
                f"candidate_bundle.runtime must be one of {sorted(RUNTIMES)}, "
                f"got {runtime!r}"
            )
        entry_level = doc["entry_level"]
        if not isinstance(entry_level, str) or entry_level not in ENTRY_LEVELS:
            raise CandidateBundleError(
                f"candidate_bundle.entry_level must be one of "
                f"{sorted(ENTRY_LEVELS)}, got {entry_level!r}"
            )

        goal = (
            jsonutil.require_text(doc["goal"], "candidate_bundle.goal")
            if doc.get("goal") is not None
            else f"Verify {cve_id} ({mode} candidate)"
        )
        notes = (
            jsonutil.require_text(doc["notes"], "candidate_bundle.notes")
            if doc.get("notes") is not None
            else None
        )

        repository = _validate_repository(doc["repository"])
        advisory = _validate_advisory(doc["advisory"])
        environment = _validate_environment(doc.get("environment"))
        build_spec = _validate_build_spec(doc["build_spec"])
        entry = _validate_entry(
            doc["entry"],
            mode=mode,
            entry_level=entry_level,
            build_outputs=list(build_spec["outputs"]),
        )
        inputs = _validate_inputs(doc["inputs"], mode=mode)
        oracle = _validate_oracle(doc["oracle"])
        exploration = _validate_exploration(doc.get("exploration"), mode=mode)
        agent_audit = _validate_agent_audit(doc.get("agent_audit"))
    except CandidateBundleError:
        raise
    except ValueError as error:
        raise CandidateBundleError(str(error)) from error

    return CandidateBundle(
        schema_version=schema_version,
        cve_id=cve_id,
        case_id=case_id,
        mode=mode,
        runtime=runtime,
        entry_level=entry_level,
        goal=goal,
        repository=repository,
        advisory=advisory,
        environment=environment,
        build_spec=build_spec,
        entry=entry,
        inputs=inputs,
        oracle=oracle,
        exploration=exploration,
        agent_audit=agent_audit,
        notes=notes,
        root_dir=root_dir,
    )


def _verify_file(
    root: Path,
    relative: str,
    *,
    label: str,
    expected_digest: str | None = None,
) -> Path:
    try:
        resolved = jsonutil.resolve_inside(root, relative)
    except ValueError as error:
        raise CandidateBundleError(f"{label}: {error}") from error
    if not resolved.is_file():
        raise CandidateBundleError(f"{label} file is missing: {relative}")
    if expected_digest is not None:
        actual = jsonutil.sha256_file(resolved)
        if actual != expected_digest:
            raise CandidateBundleError(
                f"{label} digest mismatch for {relative}: "
                f"expected {expected_digest}, got {actual}"
            )
    return resolved


def load_candidate_bundle(bundle_dir: Path) -> CandidateBundle:
    """Load and verify a ``CandidateBundle`` directory on disk (fail-closed)."""
    root = Path(bundle_dir)
    if not root.is_dir():
        raise CandidateBundleError(f"candidate bundle directory not found: {root}")
    manifest_path = _verify_file(root, CANDIDATE_FILENAME, label="candidate manifest")
    bundle = parse_candidate_bundle(manifest_path.read_bytes(), root_dir=root.resolve())

    _verify_file(
        root,
        bundle.repository["bundle"],
        label="repository.bundle",
        expected_digest=bundle.repository["bundle_digest"],
    )
    _verify_file(
        root,
        bundle.repository["patch"],
        label="repository.patch",
        expected_digest=bundle.repository["patch_digest"],
    )
    _verify_file(
        root,
        bundle.advisory["path"],
        label="advisory.path",
        expected_digest=bundle.advisory["digest"],
    )
    if bundle.entry["harness"] is not None:
        _verify_file(root, bundle.entry["harness"], label="entry.harness")
    _verify_file(root, bundle.inputs["normal"], label="inputs.normal")
    if bundle.inputs["candidate"] is not None:
        _verify_file(root, bundle.inputs["candidate"], label="inputs.candidate")
    for index, seed in enumerate(bundle.inputs["seed_corpus"]):
        _verify_file(root, seed, label=f"inputs.seed_corpus[{index}]")
    if (
        bundle.agent_audit is not None
        and bundle.agent_audit.get("transcript_path") is not None
    ):
        _verify_file(
            root,
            bundle.agent_audit["transcript_path"],
            label="agent_audit.transcript_path",
            expected_digest=bundle.agent_audit.get("transcript_digest"),
        )
    return bundle
