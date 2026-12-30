"""Benchmark suite schema and fail-closed loader for ``repro eval`` (§6 Phase 3)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Final

from cve_repro import jsonutil
from cve_repro.candidate import ENTRY_LEVELS, ORACLE_KINDS, RUNTIMES

BENCHMARK_SCHEMA_VERSION: Final[int] = 1
MAX_BENCHMARK_BYTES: Final[int] = 2 * 1024 * 1024
BUILD_SYSTEMS: Final[frozenset[str]] = frozenset(
    {"cmake", "make", "autotools", "meson"}
)

_CVE_RE: Final[re.Pattern[str]] = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_CASE_ID_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_COMMIT_REF_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/^~-]{0,127}")

_SUITE_REQUIRED: Final[set[str]] = {"schema_version", "name", "cases"}
_SUITE_OPTIONAL: Final[frozenset[str]] = frozenset({"description"})
_CASE_REQUIRED: Final[set[str]] = {
    "case_id",
    "cve_id",
    "project",
    "build_system",
    "entry_level",
    "oracle_kind",
}
_CASE_OPTIONAL: Final[frozenset[str]] = frozenset(
    {"runtime", "repo", "fix_commit", "vuln_commit", "tags", "notes"}
)


class BenchmarkError(ValueError):
    """A benchmark JSON file failed strict schema validation."""


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    cve_id: str
    project: str
    runtime: str
    build_system: str
    entry_level: str
    oracle_kind: str
    repo: str | None = None
    fix_commit: str | None = None
    vuln_commit: str | None = None
    tags: tuple[str, ...] = ()
    notes: str | None = None

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "case_id": self.case_id,
            "cve_id": self.cve_id,
            "project": self.project,
            "runtime": self.runtime,
            "build_system": self.build_system,
            "entry_level": self.entry_level,
            "oracle_kind": self.oracle_kind,
        }
        if self.repo is not None:
            payload["repo"] = self.repo
        if self.fix_commit is not None:
            payload["fix_commit"] = self.fix_commit
        if self.vuln_commit is not None:
            payload["vuln_commit"] = self.vuln_commit
        if self.tags:
            payload["tags"] = list(self.tags)
        if self.notes is not None:
            payload["notes"] = self.notes
        return payload


@dataclass(frozen=True)
class BenchmarkSuite:
    schema_version: int
    name: str
    description: str
    cases: tuple[BenchmarkCase, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "description": self.description,
            "cases": [c.as_dict() for c in self.cases],
        }

    @property
    def digest(self) -> str:
        return jsonutil.digest_json(self.as_dict())


def _parse_case(raw: Any, index: int) -> BenchmarkCase:
    label = f"benchmark.cases[{index}]"
    doc = jsonutil.require_object(
        raw, required=_CASE_REQUIRED, optional=_CASE_OPTIONAL, label=label
    )
    case_id = jsonutil.require_text(doc["case_id"], f"{label}.case_id")
    if not _CASE_ID_RE.fullmatch(case_id):
        raise BenchmarkError(f"{label}.case_id is invalid: {case_id!r}")
    cve_id = jsonutil.require_text(doc["cve_id"], f"{label}.cve_id")
    if not _CVE_RE.fullmatch(cve_id):
        raise BenchmarkError(f"{label}.cve_id must match CVE-YYYY-NNNN+, got {cve_id!r}")
    project = jsonutil.require_text(doc["project"], f"{label}.project")

    runtime = doc.get("runtime", "c")
    if not isinstance(runtime, str) or runtime not in RUNTIMES:
        raise BenchmarkError(
            f"{label}.runtime must be one of {sorted(RUNTIMES)}, got {runtime!r}"
        )
    build_system = doc["build_system"]
    if not isinstance(build_system, str) or build_system not in BUILD_SYSTEMS:
        raise BenchmarkError(
            f"{label}.build_system must be one of {sorted(BUILD_SYSTEMS)}, got {build_system!r}"
        )
    entry_level = doc["entry_level"]
    if not isinstance(entry_level, str) or entry_level not in ENTRY_LEVELS:
        raise BenchmarkError(
            f"{label}.entry_level must be one of {sorted(ENTRY_LEVELS)}, got {entry_level!r}"
        )
    oracle_kind = doc["oracle_kind"]
    if not isinstance(oracle_kind, str) or oracle_kind not in ORACLE_KINDS:
        raise BenchmarkError(
            f"{label}.oracle_kind must be one of {sorted(ORACLE_KINDS)}, got {oracle_kind!r}"
        )

    repo = (
        jsonutil.require_text(doc["repo"], f"{label}.repo")
        if doc.get("repo") is not None
        else None
    )
    fix_commit: str | None = None
    if doc.get("fix_commit") is not None:
        fix_commit = jsonutil.require_text(doc["fix_commit"], f"{label}.fix_commit")
        if not _COMMIT_REF_RE.fullmatch(fix_commit):
            raise BenchmarkError(f"{label}.fix_commit is invalid: {fix_commit!r}")
    vuln_commit: str | None = None
    if doc.get("vuln_commit") is not None:
        vuln_commit = jsonutil.require_text(doc["vuln_commit"], f"{label}.vuln_commit")
        if not _COMMIT_REF_RE.fullmatch(vuln_commit):
            raise BenchmarkError(f"{label}.vuln_commit is invalid: {vuln_commit!r}")

    tags: tuple[str, ...] = ()
    if doc.get("tags") is not None:
        raw_tags = doc["tags"]
        if not isinstance(raw_tags, list):
            raise BenchmarkError(f"{label}.tags must be an array")
        tags = tuple(
            jsonutil.require_text(t, f"{label}.tags[{i}]")
            for i, t in enumerate(raw_tags)
        )
    notes = (
        jsonutil.require_text(doc["notes"], f"{label}.notes")
        if doc.get("notes") is not None
        else None
    )
    return BenchmarkCase(
        case_id=case_id,
        cve_id=cve_id,
        project=project,
        runtime=runtime,
        build_system=build_system,
        entry_level=entry_level,
        oracle_kind=oracle_kind,
        repo=repo,
        fix_commit=fix_commit,
        vuln_commit=vuln_commit,
        tags=tags,
        notes=notes,
    )


def parse_benchmark_suite(payload: str | bytes | Mapping[str, Any]) -> BenchmarkSuite:
    """Parse and strictly validate a ``benchmark.json`` suite."""
    try:
        if isinstance(payload, (str, bytes)):
            raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload
            if len(raw_bytes) > MAX_BENCHMARK_BYTES:
                raise BenchmarkError(
                    f"benchmark document exceeds {MAX_BENCHMARK_BYTES} bytes"
                )
            raw = jsonutil.loads_strict(raw_bytes)
        elif isinstance(payload, Mapping):
            raw = dict(payload)
        else:
            raise BenchmarkError("benchmark document must be a JSON object")

        doc = jsonutil.require_object(
            raw,
            required=_SUITE_REQUIRED,
            optional=_SUITE_OPTIONAL,
            label="benchmark",
        )
        schema_version = doc["schema_version"]
        if type(schema_version) is not int or schema_version != BENCHMARK_SCHEMA_VERSION:
            raise BenchmarkError(
                f"benchmark.schema_version must be {BENCHMARK_SCHEMA_VERSION}"
            )
        name = jsonutil.require_text(doc["name"], "benchmark.name")
        description = (
            jsonutil.require_text(doc["description"], "benchmark.description")
            if doc.get("description") is not None
            else ""
        )
        raw_cases = doc["cases"]
        if not isinstance(raw_cases, list) or not raw_cases:
            raise BenchmarkError("benchmark.cases must be a non-empty JSON array")

        seen_ids: set[str] = set()
        cases: list[BenchmarkCase] = []
        for idx, item in enumerate(raw_cases):
            case = _parse_case(item, idx)
            if case.case_id in seen_ids:
                raise BenchmarkError(f"duplicate case_id in benchmark: {case.case_id!r}")
            seen_ids.add(case.case_id)
            cases.append(case)
    except BenchmarkError:
        raise
    except ValueError as error:
        raise BenchmarkError(str(error)) from error

    return BenchmarkSuite(
        schema_version=schema_version,
        name=name,
        description=description,
        cases=tuple(cases),
    )


def load_benchmark_suite(path: Path) -> BenchmarkSuite:
    """Load and validate a benchmark JSON file from disk (fail-closed)."""
    target = Path(path)
    jsonutil.reject_symlink_ancestors(target, label="benchmark_path", error_cls=BenchmarkError)
    if not target.is_file():
        raise BenchmarkError(f"benchmark file not found: {target}")
    return parse_benchmark_suite(target.read_bytes())
