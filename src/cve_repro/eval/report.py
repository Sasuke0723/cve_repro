"""7-stage funnel aggregation, Markdown reporting, and A/B summary comparison (§6 Phase 3)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Final

from cve_repro import jsonutil
from cve_repro.eval.benchmark import BenchmarkSuite

EVAL_SUMMARY_SCHEMA_VERSION: Final[int] = 1

FUNNEL_STAGES: Final[tuple[tuple[str, str], ...]] = (
    ("cve_auto_resolved", "CVE 自动解析率"),
    ("intake_ok", "材料准备率"),
    ("build_ok", "双版本构建成功率"),
    ("entry_runnable", "入口可运行率"),
    ("patch_reached", "补丁函数到达率"),
    ("anti_cheat_ok", "反作弊通过率"),
    ("reproduced", "最终确定性复现率 (REPRODUCED)"),
)


@dataclass(frozen=True)
class CaseEvalResult:
    """Per-case outcome recorded as one JSONL row in ``results.jsonl``."""

    case_id: str
    cve_id: str
    project: str
    build_system: str
    entry_level: str
    oracle_kind: str
    driver: str
    eval_mode: str

    # 7-stage funnel booleans
    cve_auto_resolved: bool = False
    intake_ok: bool = False
    build_ok: bool = False
    entry_runnable: bool = False
    patch_reached: bool = False
    anti_cheat_ok: bool = False
    reproduced: bool = False

    # Diagnostics
    discover_valid_candidate: bool = False
    raw_build_ok: bool = False
    comparable: bool = False
    bundle_verified: bool = False
    verdict: str | None = None
    reason_code: str = "UNKNOWN"
    failure_stage: str | None = None
    resolved_repo: str | None = None
    resolved_fix_commit: str | None = None
    intake_seconds: float = 0.0
    discover_seconds: float = 0.0
    verify_seconds: float = 0.0
    total_seconds: float = 0.0
    cost_usd: float | None = None
    model_version: str | None = None
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "cve_id": self.cve_id,
            "project": self.project,
            "build_system": self.build_system,
            "entry_level": self.entry_level,
            "oracle_kind": self.oracle_kind,
            "driver": self.driver,
            "eval_mode": self.eval_mode,
            "funnel": {
                "cve_auto_resolved": self.cve_auto_resolved,
                "intake_ok": self.intake_ok,
                "build_ok": self.build_ok,
                "entry_runnable": self.entry_runnable,
                "patch_reached": self.patch_reached,
                "anti_cheat_ok": self.anti_cheat_ok,
                "reproduced": self.reproduced,
            },
            "discover_valid_candidate": self.discover_valid_candidate,
            "raw_build_ok": self.raw_build_ok,
            "comparable": self.comparable,
            "bundle_verified": self.bundle_verified,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "failure_stage": self.failure_stage,
            "resolved_repo": self.resolved_repo,
            "resolved_fix_commit": self.resolved_fix_commit,
            "timing": {
                "intake_seconds": round(self.intake_seconds, 4),
                "discover_seconds": round(self.discover_seconds, 4),
                "verify_seconds": round(self.verify_seconds, 4),
                "total_seconds": round(self.total_seconds, 4),
            },
            "cost_usd": round(self.cost_usd, 6) if self.cost_usd is not None else None,
            "model_version": self.model_version,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CaseEvalResult":
        funnel = data.get("funnel") or {}
        timing = data.get("timing") or {}
        return cls(
            case_id=str(data["case_id"]),
            cve_id=str(data["cve_id"]),
            project=str(data["project"]),
            build_system=str(data["build_system"]),
            entry_level=str(data["entry_level"]),
            oracle_kind=str(data["oracle_kind"]),
            driver=str(data.get("driver", "claude-code")),
            eval_mode=str(data.get("eval_mode", "full")),
            cve_auto_resolved=bool(funnel.get("cve_auto_resolved", False)),
            intake_ok=bool(funnel.get("intake_ok", False)),
            build_ok=bool(funnel.get("build_ok", False)),
            entry_runnable=bool(funnel.get("entry_runnable", False)),
            patch_reached=bool(funnel.get("patch_reached", False)),
            anti_cheat_ok=bool(funnel.get("anti_cheat_ok", False)),
            reproduced=bool(funnel.get("reproduced", False)),
            discover_valid_candidate=bool(data.get("discover_valid_candidate", False)),
            raw_build_ok=bool(data.get("raw_build_ok", False)),
            comparable=bool(data.get("comparable", False)),
            bundle_verified=bool(data.get("bundle_verified", False)),
            verdict=data.get("verdict"),
            reason_code=str(data.get("reason_code", "UNKNOWN")),
            failure_stage=data.get("failure_stage"),
            resolved_repo=data.get("resolved_repo"),
            resolved_fix_commit=data.get("resolved_fix_commit"),
            intake_seconds=float(timing.get("intake_seconds", 0.0)),
            discover_seconds=float(timing.get("discover_seconds", 0.0)),
            verify_seconds=float(timing.get("verify_seconds", 0.0)),
            total_seconds=float(timing.get("total_seconds", 0.0)),
            cost_usd=(
                float(data["cost_usd"]) if data.get("cost_usd") is not None else None
            ),
            model_version=data.get("model_version"),
            error=data.get("error"),
        )


def _rate(count: int, total: int) -> float:
    return round(count / total, 4) if total > 0 else 0.0


def _group_stats(
    results: Sequence[CaseEvalResult], attr: str
) -> dict[str, dict[str, Any]]:
    buckets: dict[str, list[CaseEvalResult]] = {}
    for item in results:
        key = str(getattr(item, attr))
        buckets.setdefault(key, []).append(item)
    summary: dict[str, dict[str, Any]] = {}
    for key in sorted(buckets):
        items = buckets[key]
        n = len(items)
        summary[key] = {
            "total": n,
            "cve_auto_resolved": sum(1 for r in items if r.cve_auto_resolved),
            "intake_ok": sum(1 for r in items if r.intake_ok),
            "build_ok": sum(1 for r in items if r.build_ok),
            "patch_reached": sum(1 for r in items if r.patch_reached),
            "reproduced": sum(1 for r in items if r.reproduced),
            "reproduced_rate": _rate(sum(1 for r in items if r.reproduced), n),
        }
    return summary


def aggregate_eval_summary(
    suite: BenchmarkSuite,
    results: Sequence[CaseEvalResult],
    *,
    eval_mode: str,
    driver: str,
) -> dict[str, Any]:
    """Compute the 7-stage funnel, stratified breakdowns, timing, cost, and failure distribution."""
    total = len(results)
    funnel: dict[str, dict[str, Any]] = {}
    for field_name, label in FUNNEL_STAGES:
        count = sum(1 for r in results if getattr(r, field_name))
        funnel[field_name] = {
            "label": label,
            "count": count,
            "total": total,
            "rate": _rate(count, total),
        }

    sum_intake = sum(r.intake_seconds for r in results)
    sum_discover = sum(r.discover_seconds for r in results)
    sum_verify = sum(r.verify_seconds for r in results)
    sum_total = sum(r.total_seconds for r in results)

    costs = [r.cost_usd for r in results if r.cost_usd is not None]
    total_cost = sum(costs)
    reproduced_count = funnel["reproduced"]["count"]

    failures = Counter(
        r.reason_code
        for r in results
        if not r.reproduced and r.reason_code != "INTAKE_ONLY_OK"
    )
    failure_total = sum(failures.values())
    failure_distribution = {
        code: {
            "count": cnt,
            "rate_of_total": _rate(cnt, total),
            "rate_of_failures": _rate(cnt, failure_total),
        }
        for code, cnt in sorted(failures.items(), key=lambda kv: (-kv[1], kv[0]))
    }

    return {
        "schema_version": EVAL_SUMMARY_SCHEMA_VERSION,
        "generated_at": jsonutil.timestamp(datetime.now(timezone.utc)),
        "benchmark": {
            "name": suite.name,
            "description": suite.description,
            "digest": suite.digest,
            "suite_case_count": len(suite.cases),
            "evaluated_case_count": total,
        },
        "eval_mode": eval_mode,
        "driver": driver,
        "funnel": funnel,
        "timing": {
            "total_seconds": round(sum_total, 4),
            "avg_total_seconds": round(sum_total / total, 4) if total else 0.0,
            "avg_intake_seconds": round(sum_intake / total, 4) if total else 0.0,
            "avg_discover_seconds": round(sum_discover / total, 4) if total else 0.0,
            "avg_verify_seconds": round(sum_verify / total, 4) if total else 0.0,
        },
        "cost": {
            "cases_with_cost": len(costs),
            "total_cost_usd": round(total_cost, 6),
            "avg_cost_usd": round(total_cost / len(costs), 6) if costs else 0.0,
            "cost_per_reproduced_usd": (
                round(total_cost / reproduced_count, 6)
                if reproduced_count > 0 and costs
                else None
            ),
        },
        "failure_distribution": failure_distribution,
        "stratified": {
            "by_build_system": _group_stats(results, "build_system"),
            "by_entry_level": _group_stats(results, "entry_level"),
            "by_oracle_kind": _group_stats(results, "oracle_kind"),
            "by_project": _group_stats(results, "project"),
        },
    }


def _pct(rate: float) -> str:
    return f"{rate * 100:.1f}%"


def render_eval_markdown(
    summary: Mapping[str, Any], results: Sequence[CaseEvalResult]
) -> str:
    """Render a concise human-readable Markdown funnel report."""
    bm = summary["benchmark"]
    timing = summary["timing"]
    cost = summary["cost"]
    lines = [
        f"# Evaluation Funnel Report: {bm['name']}",
        "",
        f"- **Eval Mode**: `{summary['eval_mode']}`",
        f"- **Driver**: `{summary['driver']}`",
        f"- **Evaluated Cases**: `{bm['evaluated_case_count']} / {bm['suite_case_count']}`",
        f"- **Generated At**: `{summary['generated_at']}`",
        f"- **Average Total Time**: {timing['avg_total_seconds']:.2f}s "
        f"(intake {timing['avg_intake_seconds']:.2f}s / discover {timing['avg_discover_seconds']:.2f}s / verify {timing['avg_verify_seconds']:.2f}s)",
        f"- **Total Cost**: \\${cost['total_cost_usd']:.4f} "
        f"(avg \\${cost['avg_cost_usd']:.4f}/case across {cost['cases_with_cost']} metered cases)",
        "",
        "## 7-Stage Reproduction Funnel",
        "",
        "| Stage | Metric | Count | Rate |",
        "| :--- | :--- | ---: | ---: |",
    ]
    funnel = summary["funnel"]
    for idx, (field_name, _label) in enumerate(FUNNEL_STAGES, start=1):
        row = funnel[field_name]
        lines.append(
            f"| {idx} | {row['label']} (`{field_name}`) | "
            f"{row['count']} / {row['total']} | {_pct(float(row['rate']))} |"
        )

    failure_dist = summary.get("failure_distribution", {})
    if failure_dist:
        lines.extend(
            [
                "",
                "## Failure Attribution Distribution",
                "",
                "| Reason Code | Count | Share of Total | Share of Failures |",
                "| :--- | ---: | ---: | ---: |",
            ]
        )
        for code, info in failure_dist.items():
            lines.append(
                f"| `{code}` | {info['count']} | "
                f"{_pct(float(info['rate_of_total']))} | {_pct(float(info['rate_of_failures']))} |"
            )

    stratified = summary.get("stratified", {})
    for title, key in (
        ("By Build System", "by_build_system"),
        ("By Entry Level", "by_entry_level"),
        ("By Oracle Kind", "by_oracle_kind"),
    ):
        group = stratified.get(key, {})
        if not group:
            continue
        lines.extend(
            [
                "",
                f"## Stratified Breakdown: {title}",
                "",
                "| Bucket | Total | Auto-Resolved | Intake OK | Build OK | Patch Reached | Reproduced | Rate |",
                "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for bucket, stats in group.items():
            lines.append(
                f"| `{bucket}` | {stats['total']} | {stats['cve_auto_resolved']} | "
                f"{stats['intake_ok']} | {stats['build_ok']} | {stats['patch_reached']} | "
                f"{stats['reproduced']} | {_pct(float(stats['reproduced_rate']))} |"
            )

    if results:
        lines.extend(
            [
                "",
                "## Per-Case Results",
                "",
                "| Case ID | CVE | Build | Entry | Oracle | Auto | Intake | Built | Runnable | Patch | AntiCheat | Reproduced | Reason | Time (s) | Cost |",
                "| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- | ---: | ---: |",
            ]
        )
        mark = lambda ok: "Y" if ok else "-"  # noqa: E731
        for r in results:
            cost_str = f"\\${r.cost_usd:.4f}" if r.cost_usd is not None else "-"
            lines.append(
                f"| `{r.case_id}` | `{r.cve_id}` | `{r.build_system}` | `{r.entry_level}` | "
                f"`{r.oracle_kind}` | {mark(r.cve_auto_resolved)} | {mark(r.intake_ok)} | "
                f"{mark(r.build_ok)} | {mark(r.entry_runnable)} | {mark(r.patch_reached)} | "
                f"{mark(r.anti_cheat_ok)} | {mark(r.reproduced)} | `{r.reason_code}` | "
                f"{r.total_seconds:.2f} | {cost_str} |"
            )
    lines.append("")
    return "\n".join(lines)


def compare_eval_summaries(
    baseline: Mapping[str, Any], candidate: Mapping[str, Any]
) -> dict[str, Any]:
    """Compare two ``summary.json`` reports side-by-side (e.g. ClaudeCode vs OpenCode)."""
    funnel_diff: dict[str, dict[str, Any]] = {}
    for field_name, label in FUNNEL_STAGES:
        b_row = baseline.get("funnel", {}).get(field_name, {})
        c_row = candidate.get("funnel", {}).get(field_name, {})
        b_rate = float(b_row.get("rate", 0.0))
        c_rate = float(c_row.get("rate", 0.0))
        funnel_diff[field_name] = {
            "label": label,
            "baseline_count": int(b_row.get("count", 0)),
            "baseline_rate": b_rate,
            "candidate_count": int(c_row.get("count", 0)),
            "candidate_rate": c_rate,
            "delta_rate": round(c_rate - b_rate, 4),
        }

    b_cost = float(baseline.get("cost", {}).get("avg_cost_usd", 0.0))
    c_cost = float(candidate.get("cost", {}).get("avg_cost_usd", 0.0))
    b_time = float(baseline.get("timing", {}).get("avg_total_seconds", 0.0))
    c_time = float(candidate.get("timing", {}).get("avg_total_seconds", 0.0))

    return {
        "baseline_driver": baseline.get("driver"),
        "candidate_driver": candidate.get("driver"),
        "funnel_delta": funnel_diff,
        "avg_cost_usd_delta": round(c_cost - b_cost, 6),
        "avg_total_seconds_delta": round(c_time - b_time, 4),
    }
