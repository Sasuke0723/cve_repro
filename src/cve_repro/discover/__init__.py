"""Stage 1 exploration driver abstractions, registry, and Claude Code / OpenCode drivers."""

from cve_repro.discover.claude_code import (
    DEFAULT_EXPLORE_IMAGE,
    DEFAULT_SKILL_VERSION,
    ClaudeCodeDriver,
    build_claude_docker_cmd,
    build_explore_prompt,
    parse_claude_json_output,
    prepare_explore_workspace,
)
from cve_repro.discover.driver import (
    AgentDriver,
    ExploreConfig,
    ExploreResult,
    get_driver,
    list_drivers,
)
from cve_repro.discover.opencode import (
    DEFAULT_OPENCODE_IMAGE,
    OpenCodeDriver,
    build_opencode_docker_cmd,
    parse_opencode_json_output,
)

__all__ = [
    "AgentDriver",
    "ClaudeCodeDriver",
    "DEFAULT_EXPLORE_IMAGE",
    "DEFAULT_OPENCODE_IMAGE",
    "DEFAULT_SKILL_VERSION",
    "ExploreConfig",
    "ExploreResult",
    "OpenCodeDriver",
    "build_claude_docker_cmd",
    "build_explore_prompt",
    "build_opencode_docker_cmd",
    "get_driver",
    "list_drivers",
    "parse_claude_json_output",
    "parse_opencode_json_output",
    "prepare_explore_workspace",
]
