"""Thin ``AgentDriver`` protocol and registry for Stage 1 CVE exploration (§4 & §6)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol


@dataclass(frozen=True)
class ExploreConfig:
    """Budget, timeout, and container settings for Stage 1 exploration."""

    image: str = "cve-repro-explore:latest"
    max_turns: int = 60
    max_budget_usd: float = 5.0
    timeout_seconds: int = 900
    offline_explore: bool = False
    model: str | None = None
    skill_dir: Path | None = None
    mcp_config: Path | None = None
    memory: str = "4g"
    cpus: str = "2"
    pids_limit: int = 512


@dataclass(frozen=True)
class ExploreResult:
    """Outcome of a Stage 1 exploration session."""

    candidate_dir: Path
    agent_audit: dict[str, Any]
    exit_code: int | None
    timed_out: bool
    duration_seconds: float
    transcript_path: Path | None
    valid_candidate: bool
    validation_error: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "candidate_dir": str(self.candidate_dir),
            "agent_audit": self.agent_audit,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "duration_seconds": round(self.duration_seconds, 6),
            "transcript_path": (
                str(self.transcript_path) if self.transcript_path is not None else None
            ),
            "valid_candidate": self.valid_candidate,
            "validation_error": self.validation_error,
        }


class AgentDriver(Protocol):
    """Minimal Stage 1 exploration engine contract (Claude Code, OpenCode, etc.)."""

    name: str

    def run(
        self,
        intake_dir: Path,
        work_dir: Path,
        out_dir: Path,
        config: ExploreConfig,
    ) -> ExploreResult: ...


def list_drivers() -> tuple[str, ...]:
    """Return all built-in Stage 1 exploration driver names."""
    return ("claude-code", "opencode")


def get_driver(name: str) -> AgentDriver:
    """Instantiate a Stage 1 ``AgentDriver`` by registry name."""
    if name == "claude-code":
        from cve_repro.discover.claude_code import ClaudeCodeDriver

        return ClaudeCodeDriver()
    if name == "opencode":
        from cve_repro.discover.opencode import OpenCodeDriver

        return OpenCodeDriver()
    raise ValueError(
        f"unknown exploration driver {name!r}; expected one of {', '.join(list_drivers())}"
    )
