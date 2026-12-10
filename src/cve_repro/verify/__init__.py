"""Stage 2 deterministic verification utilities."""

from cve_repro.verify.anti_cheat import (
    AntiCheatResult,
    AttributionResult,
    check_stack_attribution,
    scan_harness_file,
    scan_harness_source,
)
from cve_repro.verify.asan import (
    ASanFrame,
    ASanSignature,
    has_asan_diagnostic,
    parse_asan,
    parse_asan_frames,
    signature_matches,
)
from cve_repro.verify.bundle import (
    BundleVerificationError,
    BundleVerifyResult,
    verify_evidence_bundle,
    write_evidence_bundle,
)
from cve_repro.verify.compile_flags import (
    BuildFlagsReport,
    ComparabilityResult,
    CompileInvocation,
    build_flags_report,
    compare_build_flags,
    normalize_flags,
)
from cve_repro.verify.oracles import (
    OracleEvaluation,
    evaluate_oracle,
    has_any_sanitizer_diagnostic,
    is_clean_run,
)
from cve_repro.verify.sandbox import (
    DEFAULT_VERIFY_IMAGE,
    DockerSandbox,
    ExecutionResult,
    LocalProcessRunner,
    MountSpec,
    SandboxError,
    SandboxLimits,
    build_docker_create_cmd,
    compute_dep_cache_tag,
    default_seccomp_path,
)
from cve_repro.verify.verdict import (
    REQUIRED_RUN_KEYS,
    ReplayRecord,
    VerdictDecision,
    compute_verdict,
)
from cve_repro.verify.verifier import (
    VerifyConfig,
    VerifyOutcome,
    quick_check_candidate,
    verify_candidate,
)

__all__ = [
    "ASanFrame",
    "ASanSignature",
    "AntiCheatResult",
    "AttributionResult",
    "BuildFlagsReport",
    "BundleVerificationError",
    "BundleVerifyResult",
    "ComparabilityResult",
    "CompileInvocation",
    "DEFAULT_VERIFY_IMAGE",
    "DockerSandbox",
    "ExecutionResult",
    "LocalProcessRunner",
    "MountSpec",
    "OracleEvaluation",
    "REQUIRED_RUN_KEYS",
    "ReplayRecord",
    "SandboxError",
    "SandboxLimits",
    "VerdictDecision",
    "VerifyConfig",
    "VerifyOutcome",
    "build_docker_create_cmd",
    "build_flags_report",
    "check_stack_attribution",
    "compare_build_flags",
    "compute_dep_cache_tag",
    "compute_verdict",
    "default_seccomp_path",
    "evaluate_oracle",
    "has_any_sanitizer_diagnostic",
    "has_asan_diagnostic",
    "is_clean_run",
    "normalize_flags",
    "parse_asan",
    "parse_asan_frames",
    "quick_check_candidate",
    "scan_harness_file",
    "scan_harness_source",
    "signature_matches",
    "verify_candidate",
    "verify_evidence_bundle",
    "write_evidence_bundle",
]
