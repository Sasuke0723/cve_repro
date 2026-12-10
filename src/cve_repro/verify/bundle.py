"""Offline evidence bundle writer and standalone verifier (§3.4)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from typing import Any, Final

from cve_repro import jsonutil
from cve_repro.candidate import CandidateBundle, CandidateBundleError, parse_candidate_bundle
from cve_repro.verify.anti_cheat import AntiCheatResult, scan_harness_file
from cve_repro.verify.compile_flags import ComparabilityResult
from cve_repro.verify.verdict import (
    REQUIRED_RUN_KEYS,
    ReplayRecord,
    VerdictDecision,
    compute_verdict,
)

MANIFEST_SCHEMA_VERSION: Final[int] = 1
REPORT_SCHEMA_VERSION: Final[int] = 1
MANIFEST_FILENAME: Final[str] = "manifest.json"
REPORT_JSON_FILENAME: Final[str] = "report.json"
REPORT_MD_FILENAME: Final[str] = "report.md"


class BundleVerificationError(ValueError):
    """An offline evidence bundle failed integrity or verdict verification."""


@dataclass(frozen=True)
class BundleVerifyResult:
    ok: bool
    verdict: str | None
    reason_code: str | None
    cve_id: str | None
    file_count: int
    errors: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "cve_id": self.cve_id,
            "file_count": self.file_count,
            "errors": list(self.errors),
        }


def render_report_markdown(report: Mapping[str, Any]) -> str:
    """Render a concise human-readable ``report.md`` summary from ``report.json``."""
    commits = report.get("commits", {})
    timing = report.get("timing", {})
    cost = report.get("cost", {})
    compile_flags = report.get("compile_flags", {})
    lines = [
        f"# Verification Report: {report.get('cve_id', 'unknown')}",
        "",
        f"- **Verdict**: `{report.get('verdict')}` (`{report.get('reason_code')}`)",
        f"- **Explanation**: {report.get('explanation', '')}",
        f"- **Case ID**: `{report.get('case_id', '')}`",
        f"- **Vulnerable Commit**: `{commits.get('vulnerable', '')}`",
        f"- **Fixed Commit**: `{commits.get('fixed', '')}`",
        f"- **Verification Image**: `{report.get('image_digest', '')}`",
        f"- **Seccomp Digest**: `{report.get('seccomp_digest', '')}`",
        f"- **Compile Flags Comparable**: `{compile_flags.get('comparable')}` ({compile_flags.get('reason', '')})",
        f"- **Total Verify Duration**: {timing.get('total_seconds', 0):.2f}s",
    ]
    if isinstance(cost, Mapping) and cost.get("total_cost_usd") is not None:
        lines.append(f"- **Stage 1 Exploration Cost**: ${cost['total_cost_usd']:.4f}")
    runs = report.get("runs", [])
    if isinstance(runs, list) and runs:
        lines.extend(
            [
                "",
                "## Replay Results",
                "",
                "| Version | Slot | Exit | Clean | Oracle Matched | Duration (s) |",
                "| :--- | :--- | ---: | :---: | :---: | ---: |",
            ]
        )
        for run in runs:
            if not isinstance(run, Mapping):
                continue
            oracle = run.get("oracle", {})
            lines.append(
                f"| `{run.get('version')}` | `{run.get('slot')}` | "
                f"`{run.get('exit_code')}` | `{run.get('clean')}` | "
                f"`{oracle.get('matched')}` | {float(run.get('duration_seconds', 0.0)):.3f} |"
            )
    lines.append("")
    return "\n".join(lines)


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def write_evidence_bundle(
    *,
    out_dir: Path,
    candidate: CandidateBundle,
    candidate_dir: Path,
    agent_audit: Mapping[str, Any],
    decision: VerdictDecision,
    image_ref: str,
    image_digest: str,
    seccomp_digest: str,
    build_ok: bool,
    build_logs: Mapping[str, str],
    comparability: ComparabilityResult | None,
    anti_cheat: AntiCheatResult,
    runs: Sequence[ReplayRecord],
    timing: Mapping[str, float],
    raw_compile_evidence: Mapping[str, tuple[str, bytes]] | None = None,
    candidate_bytes_override: bytes | None = None,
    fuzz_info: Mapping[str, Any] | None = None,
    fuzz_log: str | None = None,
) -> Path:
    """Write the complete §3.4 offline evidence bundle and SHA-256 ``manifest.json``."""
    out_path = Path(out_dir)
    jsonutil.reject_symlink_ancestors(
        out_path, label="bundle_dir", error_cls=BundleVerificationError
    )
    if out_path.exists():
        shutil.rmtree(out_path)
    out_path.mkdir(parents=True, exist_ok=True)
    root = out_path.resolve()

    # 1. Snapshots: candidate.json, agent_audit.json, advisory.json, optional harness.*
    candidate_src = jsonutil.resolve_inside(candidate_dir, "candidate.json")
    candidate_bytes = candidate_src.read_bytes()
    (root / "candidate.json").write_bytes(candidate_bytes)
    _write_json(root / "agent_audit.json", dict(agent_audit))

    advisory_src = jsonutil.resolve_inside(candidate_dir, candidate.advisory["path"])
    (root / "advisory.json").write_bytes(advisory_src.read_bytes())

    archived_harness_rel: str | None = None
    if candidate.entry["harness"] is not None:
        harness_src = jsonutil.resolve_inside(candidate_dir, candidate.entry["harness"])
        archived_harness_rel = Path(candidate.entry["harness"]).name
        (root / archived_harness_rel).write_bytes(harness_src.read_bytes())

    # 2. Inputs used during verification
    inputs_dir = root / "inputs"
    inputs_dir.mkdir(parents=True, exist_ok=True)
    normal_src = jsonutil.resolve_inside(candidate_dir, candidate.inputs["normal"])
    (inputs_dir / "normal").write_bytes(normal_src.read_bytes())
    if candidate_bytes_override is not None:
        (inputs_dir / "candidate").write_bytes(candidate_bytes_override)
    elif candidate.inputs["candidate"] is not None:
        cand_src = jsonutil.resolve_inside(candidate_dir, candidate.inputs["candidate"])
        (inputs_dir / "candidate").write_bytes(cand_src.read_bytes())

    if fuzz_log is not None:
        fuzz_dir = root / "fuzz"
        fuzz_dir.mkdir(parents=True, exist_ok=True)
        (fuzz_dir / "fuzz.log").write_text(fuzz_log, encoding="utf-8")

    # 3. Build artifacts: build/{vulnerable,fixed}/build.log & compile_flags.json
    for version in ("vulnerable", "fixed"):
        bdir = root / "build" / version
        bdir.mkdir(parents=True, exist_ok=True)
        (bdir / "build.log").write_text(build_logs.get(version, ""), encoding="utf-8")
        if comparability is not None:
            report_obj = (
                comparability.vulnerable if version == "vulnerable" else comparability.fixed
            )
            _write_json(bdir / "compile_flags.json", report_obj.as_dict())
        else:
            _write_json(bdir / "compile_flags.json", {"source_kind": "not_collected"})
        if raw_compile_evidence and version in raw_compile_evidence:
            filename, content = raw_compile_evidence[version]
            safe_name = Path(filename).name
            (bdir / safe_name).write_bytes(content)

    # 4. Replay logs: replay/{vulnerable,fixed}/{normal,candidate_1,candidate_2}/*
    runs_report: list[dict[str, Any]] = []
    for rec in runs:
        rdir = root / "replay" / rec.version / rec.slot
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / "stdout.log").write_text(rec.stdout, encoding="utf-8")
        (rdir / "stderr.log").write_text(rec.stderr, encoding="utf-8")
        _write_json(rdir / "meta.json", rec.meta_dict())
        label = f"{rec.version}/{rec.slot}"
        eval_entry = decision.run_evaluations.get(label, rec.meta_dict())
        runs_report.append(eval_entry)

    # 5. report.json and report.md
    cost_info: dict[str, Any] = {}
    if agent_audit.get("total_cost_usd") is not None:
        cost_info["total_cost_usd"] = agent_audit["total_cost_usd"]
    if agent_audit.get("duration_seconds") is not None:
        cost_info["discover_duration_seconds"] = agent_audit["duration_seconds"]

    report_doc: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "created_at": jsonutil.timestamp(datetime.now(timezone.utc)),
        "verdict": decision.verdict,
        "reason_code": decision.reason_code,
        "explanation": decision.explanation,
        "cve_id": candidate.cve_id,
        "case_id": candidate.case_id,
        "candidate_digest": jsonutil.digest_bytes(candidate_bytes),
        "commits": {
            "vulnerable": candidate.repository["vulnerable_commit"],
            "fixed": candidate.repository["fixed_commit"],
        },
        "image_ref": image_ref,
        "image_digest": image_digest,
        "seccomp_digest": seccomp_digest,
        "build_ok": build_ok,
        "compile_flags": (
            comparability.as_dict()
            if comparability is not None
            else {"comparable": False, "reason": "build did not complete"}
        ),
        "anti_cheat": {
            **anti_cheat.as_dict(),
            "archived_harness": archived_harness_rel,
            "attribution": decision.attribution,
        },
        "oracle": candidate.oracle,
        "fuzzing": dict(fuzz_info) if fuzz_info is not None else None,
        "runs": runs_report,
        "timing": {k: round(float(v), 6) for k, v in timing.items()},
        "cost": cost_info,
    }
    _write_json(root / REPORT_JSON_FILENAME, report_doc)
    (root / REPORT_MD_FILENAME).write_text(
        render_report_markdown(report_doc), encoding="utf-8"
    )

    # 6. manifest.json covering every file in root except manifest.json itself
    manifest_files: dict[str, dict[str, Any]] = {}
    for file_path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = file_path.relative_to(root).as_posix()
        if rel == MANIFEST_FILENAME:
            continue
        manifest_files[rel] = {
            "sha256": jsonutil.sha256_file(file_path),
            "size": file_path.stat().st_size,
        }
    manifest_doc = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "files": manifest_files,
    }
    _write_json(root / MANIFEST_FILENAME, manifest_doc)
    return root


def verify_evidence_bundle(bundle_dir: Path) -> BundleVerifyResult:
    """Pure offline verification of ``manifest.json``, file digests, symlinks, and ``report.json``."""
    errors: list[str] = []
    root_input = Path(bundle_dir)
    if not root_input.is_dir():
        return BundleVerifyResult(
            ok=False,
            verdict=None,
            reason_code=None,
            cve_id=None,
            file_count=0,
            errors=(f"bundle directory not found: {root_input}",),
        )
    try:
        jsonutil.reject_symlink_ancestors(
            root_input, label="bundle_dir", error_cls=BundleVerificationError
        )
    except BundleVerificationError as error:
        return BundleVerifyResult(
            ok=False,
            verdict=None,
            reason_code=None,
            cve_id=None,
            file_count=0,
            errors=(str(error),),
        )
    root = root_input.resolve()

    # Check for any symlinks anywhere inside the bundle directory.
    actual_files: dict[str, Path] = {}
    for entry in sorted(root.rglob("*")):
        if entry.is_symlink():
            errors.append(f"bundle contains symlink: {entry.relative_to(root).as_posix()}")
            continue
        if entry.is_file():
            rel = entry.relative_to(root).as_posix()
            if rel != MANIFEST_FILENAME:
                actual_files[rel] = entry

    manifest_path = root / MANIFEST_FILENAME
    if not manifest_path.is_file() or manifest_path.is_symlink():
        errors.append("manifest.json is missing or is a symlink")
        return BundleVerifyResult(
            ok=False,
            verdict=None,
            reason_code=None,
            cve_id=None,
            file_count=len(actual_files),
            errors=tuple(errors),
        )

    try:
        manifest_doc = jsonutil.loads_strict(manifest_path.read_bytes())
        manifest_obj = jsonutil.require_object(
            manifest_doc, required={"schema_version", "files"}, label="manifest"
        )
        if manifest_obj["schema_version"] != MANIFEST_SCHEMA_VERSION:
            raise ValueError(
                f"manifest.schema_version must be {MANIFEST_SCHEMA_VERSION}"
            )
        files_map = manifest_obj["files"]
        if not isinstance(files_map, dict):
            raise ValueError("manifest.files must be an object")
    except (jsonutil.StrictJsonError, ValueError) as error:
        errors.append(f"invalid manifest.json: {error}")
        return BundleVerifyResult(
            ok=False,
            verdict=None,
            reason_code=None,
            cve_id=None,
            file_count=len(actual_files),
            errors=tuple(errors),
        )

    manifest_keys: set[str] = set()
    for rel, meta in files_map.items():
        try:
            safe_rel = jsonutil.safe_relative_path(rel, "manifest file path")
        except ValueError as error:
            errors.append(f"unsafe manifest path {rel!r}: {error}")
            continue
        if safe_rel != rel:
            errors.append(f"non-normalized manifest path: {rel!r}")
            continue
        manifest_keys.add(rel)
        try:
            meta_obj = jsonutil.require_object(
                meta, required={"sha256", "size"}, label=f"manifest.files[{rel}]"
            )
            expected_sha = jsonutil.require_digest(
                meta_obj["sha256"], f"manifest.files[{rel}].sha256"
            )
            expected_size = jsonutil.require_int(
                meta_obj["size"],
                f"manifest.files[{rel}].size",
                minimum=0,
                maximum=1024 * 1024 * 1024,
            )
        except ValueError as error:
            errors.append(str(error))
            continue

        file_path = actual_files.get(rel)
        if file_path is None:
            errors.append(f"manifested file is missing on disk: {rel}")
            continue
        actual_size = file_path.stat().st_size
        if actual_size != expected_size:
            errors.append(
                f"size mismatch for {rel}: expected {expected_size}, got {actual_size}"
            )
        actual_sha = jsonutil.sha256_file(file_path)
        if actual_sha != expected_sha:
            errors.append(
                f"sha256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}"
            )

    extra_files = sorted(set(actual_files) - manifest_keys)
    for extra in extra_files:
        errors.append(f"unmanifested extra file present in bundle: {extra}")

    # Semantic verification of report.json + candidate.json + archived replay logs
    verdict: str | None = None
    reason_code: str | None = None
    cve_id: str | None = None

    for req_file in (
        REPORT_JSON_FILENAME,
        REPORT_MD_FILENAME,
        "candidate.json",
        "agent_audit.json",
        "advisory.json",
    ):
        if req_file not in manifest_keys:
            errors.append(f"required bundle file missing from manifest: {req_file}")

    if errors:
        return BundleVerifyResult(
            ok=False,
            verdict=verdict,
            reason_code=reason_code,
            cve_id=cve_id,
            file_count=len(manifest_keys),
            errors=tuple(errors),
        )

    try:
        report_doc = jsonutil.loads_strict((root / REPORT_JSON_FILENAME).read_bytes())
        if not isinstance(report_doc, dict):
            raise ValueError("report.json must be a JSON object")
        candidate_bytes = (root / "candidate.json").read_bytes()
        candidate = parse_candidate_bundle(candidate_bytes)
        advisory_doc = jsonutil.loads_strict((root / "advisory.json").read_bytes())
        if not isinstance(advisory_doc, dict):
            raise ValueError("advisory.json must be a JSON object")
        audit_doc = jsonutil.loads_strict((root / "agent_audit.json").read_bytes())
        if not isinstance(audit_doc, dict):
            raise ValueError("agent_audit.json must be a JSON object")
    except (jsonutil.StrictJsonError, CandidateBundleError, ValueError) as error:
        errors.append(f"bundle metadata parse error: {error}")
        return BundleVerifyResult(
            ok=False,
            verdict=None,
            reason_code=None,
            cve_id=None,
            file_count=len(manifest_keys),
            errors=tuple(errors),
        )

    verdict = str(report_doc.get("verdict", ""))
    reason_code = str(report_doc.get("reason_code", ""))
    cve_id = str(report_doc.get("cve_id", ""))

    if cve_id != candidate.cve_id:
        errors.append(
            f"report.cve_id ({cve_id}) does not match candidate.cve_id ({candidate.cve_id})"
        )
    if report_doc.get("candidate_digest") != jsonutil.digest_bytes(candidate_bytes):
        errors.append("report.candidate_digest does not match archived candidate.json")
    if jsonutil.sha256_file(root / "advisory.json") != candidate.advisory["digest"]:
        errors.append("archived advisory.json digest does not match candidate.advisory.digest")

    commits = report_doc.get("commits", {})
    if not isinstance(commits, dict) or (
        commits.get("vulnerable") != candidate.repository["vulnerable_commit"]
        or commits.get("fixed") != candidate.repository["fixed_commit"]
    ):
        errors.append("report.commits do not match candidate.repository commits")

    # Re-verify static anti-cheat on archived harness if present.
    anti_cheat_doc = report_doc.get("anti_cheat", {})
    anti_cheat_ok = bool(anti_cheat_doc.get("ok", False)) if isinstance(anti_cheat_doc, dict) else False
    archived_harness = (
        anti_cheat_doc.get("archived_harness")
        if isinstance(anti_cheat_doc, dict)
        else None
    )
    if archived_harness is not None:
        harness_file = root / str(archived_harness)
        if not harness_file.is_file():
            errors.append(f"archived harness file missing: {archived_harness}")
        else:
            rescan = scan_harness_file(
                harness_file,
                harness_rel_path=str(archived_harness),
                oracle_kind=candidate.oracle["kind"],
            )
            if not rescan.ok and verdict == "REPRODUCED":
                errors.append(
                    "archived harness failed offline anti-cheat scan: "
                    + "; ".join(rescan.violations)
                )

    build_ok = bool(report_doc.get("build_ok", False))
    compile_flags_doc = report_doc.get("compile_flags", {})
    comparable = (
        bool(compile_flags_doc.get("comparable", False))
        if isinstance(compile_flags_doc, dict)
        else False
    )

    # Re-load all archived replay records and re-compute verdict offline to confirm
    # report.json's verdict matches the raw archived logs.
    replay_records: list[ReplayRecord] = []
    for version, slot in REQUIRED_RUN_KEYS:
        rdir = root / "replay" / version / slot
        meta_path = rdir / "meta.json"
        out_path_log = rdir / "stdout.log"
        err_path_log = rdir / "stderr.log"
        if meta_path.is_file() and out_path_log.is_file() and err_path_log.is_file():
            try:
                meta = jsonutil.loads_strict(meta_path.read_bytes())
                if not isinstance(meta, dict):
                    raise ValueError("meta.json must be an object")
                replay_records.append(
                    ReplayRecord(
                        version=str(meta["version"]),
                        slot=str(meta["slot"]),
                        exit_code=meta.get("exit_code"),
                        stdout=out_path_log.read_text(encoding="utf-8", errors="replace"),
                        stderr=err_path_log.read_text(encoding="utf-8", errors="replace"),
                        duration_seconds=float(meta.get("duration_seconds", 0.0)),
                        timed_out=bool(meta.get("timed_out", False)),
                        oom_killed=bool(meta.get("oom_killed", False)),
                        log_truncated=bool(meta.get("log_truncated", False)),
                        error=meta.get("error"),
                    )
                )
            except (jsonutil.StrictJsonError, KeyError, ValueError) as error:
                errors.append(f"invalid replay metadata at {version}/{slot}: {error}")

    # Collect attributed repo paths from report for offline verdict recomputation.
    repo_paths: set[str] = set()
    if candidate.repository.get("source_path"):
        repo_paths.add(str(candidate.repository["source_path"]))
    expected_sig = candidate.oracle.get("expected_signature")
    if isinstance(expected_sig, dict) and isinstance(expected_sig.get("source"), str):
        repo_paths.add(expected_sig["source"])
    attr_doc = anti_cheat_doc.get("attribution", {}) if isinstance(anti_cheat_doc, dict) else {}
    if isinstance(attr_doc, dict):
        for entry in attr_doc.values():
            if isinstance(entry, dict) and isinstance(entry.get("matched_repo_path"), str):
                repo_paths.add(entry["matched_repo_path"])

    fuzz_doc = report_doc.get("fuzzing")
    if (
        candidate.mode == "guided"
        and isinstance(fuzz_doc, dict)
        and fuzz_doc.get("found_crash") is False
        and build_ok
        and comparable
        and anti_cheat_ok
    ):
        if verdict != "NOT_REPRODUCED" or reason_code != "FUZZ_NO_CRASH":
            errors.append(
                f"guided bundle with found_crash=false must be NOT_REPRODUCED/FUZZ_NO_CRASH, "
                f"got {verdict}/{reason_code}"
            )
    else:
        recomputed = compute_verdict(
            oracle_spec=candidate.oracle,
            runs=replay_records,
            repo_paths=repo_paths,
            harness_path=candidate.entry["harness"],
            build_ok=build_ok,
            build_error="recorded build failure",
            comparable=comparable,
            comparability_reason=str(compile_flags_doc.get("reason", ""))
            if isinstance(compile_flags_doc, dict)
            else "",
            anti_cheat_ok=anti_cheat_ok,
            anti_cheat_violations=(
                anti_cheat_doc.get("violations", [])
                if isinstance(anti_cheat_doc, dict)
                else []
            ),
        )
        if recomputed.verdict != verdict or recomputed.reason_code != reason_code:
            errors.append(
                f"report.json verdict ({verdict}/{reason_code}) does not match "
                f"recomputed verdict from archived logs ({recomputed.verdict}/{recomputed.reason_code})"
            )

    return BundleVerifyResult(
        ok=len(errors) == 0,
        verdict=verdict,
        reason_code=reason_code,
        cve_id=cve_id,
        file_count=len(manifest_keys),
        errors=tuple(errors),
    )
