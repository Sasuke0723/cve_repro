"""Phase 3 benchmark suite evaluation and 7-stage funnel reporting."""

from cve_repro.eval.benchmark import (
    BENCHMARK_SCHEMA_VERSION,
    BUILD_SYSTEMS,
    BenchmarkCase,
    BenchmarkError,
    BenchmarkSuite,
    load_benchmark_suite,
    parse_benchmark_suite,
)
from cve_repro.eval.report import (
    EVAL_SUMMARY_SCHEMA_VERSION,
    FUNNEL_STAGES,
    CaseEvalResult,
    aggregate_eval_summary,
    compare_eval_summaries,
    render_eval_markdown,
)
from cve_repro.eval.runner import (
    EVAL_MODES,
    EvalConfig,
    evaluate_case,
    run_benchmark_eval,
)

__all__ = [
    "BENCHMARK_SCHEMA_VERSION",
    "BUILD_SYSTEMS",
    "BenchmarkCase",
    "BenchmarkError",
    "BenchmarkSuite",
    "CaseEvalResult",
    "EVAL_MODES",
    "EVAL_SUMMARY_SCHEMA_VERSION",
    "EvalConfig",
    "FUNNEL_STAGES",
    "aggregate_eval_summary",
    "compare_eval_summaries",
    "evaluate_case",
    "load_benchmark_suite",
    "parse_benchmark_suite",
    "render_eval_markdown",
    "run_benchmark_eval",
]
