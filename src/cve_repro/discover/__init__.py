"""Stage 1 exploration driver abstractions and Claude Code headless implementation."""

from cve_repro.discover.claude_code import (
    DEFAULT_EXPLORE_IMAGE,
    DEFAULT_SKILL_VERSION,
    ClaudeCodeDriver,
    build_claude_docker_cmd,
    build_explore_prompt,
    parse_claude_json_output,
    prepare_explore_workspace,
)
from cve_repro.discover.driver import AgentDriver, ExploreConfig, ExploreResult

__all__ = [
    "AgentDriver",
    "ClaudeCodeDriver",
    "DEFAULT_EXPLORE_IMAGE",
    "DEFAULT_SKILL_VERSION",
    "ExploreConfig",
    "ExploreResult",
    "build_claude_docker_cmd",
    "build_explore_prompt",
    "parse_claude_json_output",
    "prepare_explore_workspace",
]
