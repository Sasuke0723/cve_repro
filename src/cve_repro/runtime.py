"""Minimal ``TargetRuntime`` boundary reserving clean extension to Python/Go/Java (§1 & §6)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


class TargetRuntime(Protocol):
    """Language-specific runtime metadata shared between Stage 1 and Stage 2."""

    @property
    def name(self) -> str: ...
    @property
    def default_verify_image(self) -> str: ...
    @property
    def default_explore_image(self) -> str: ...
    @property
    def supported_build_kinds(self) -> frozenset[str]: ...
    @property
    def default_oracle_kind(self) -> str: ...

    def skill_dir(self) -> Path: ...


@dataclass(frozen=True)
class CTargetRuntime:
    """First-class C/C++ runtime backed by Clang 19 + ASan/UBSan/TSan/libFuzzer."""

    name: str = "c"
    default_verify_image: str = "cve-repro-verify-c:latest"
    default_explore_image: str = "cve-repro-explore:latest"
    supported_build_kinds: frozenset[str] = frozenset({"cmake", "make", "shell"})
    default_oracle_kind: str = "asan"

    def skill_dir(self) -> Path:
        candidates = [
            Path(__file__).resolve().parents[2] / "skills" / "c-cpp-repro",
            Path.cwd() / "skills" / "c-cpp-repro",
        ]
        for candidate in candidates:
            if candidate.is_dir():
                return candidate.resolve()
        raise FileNotFoundError("skills/c-cpp-repro directory could not be located")


_RUNTIMES: dict[str, TargetRuntime] = {
    "c": CTargetRuntime(),
}


def register_runtime(runtime: TargetRuntime) -> None:
    """Register an additional language runtime (e.g. python, go, java)."""
    _RUNTIMES[runtime.name] = runtime


def get_runtime(name: str) -> TargetRuntime:
    """Look up a registered ``TargetRuntime`` by name."""
    runtime = _RUNTIMES.get(name)
    if runtime is None:
        supported = ", ".join(sorted(_RUNTIMES))
        raise ValueError(
            f"unsupported target runtime {name!r} (registered: {supported})"
        )
    return runtime


def list_runtimes() -> tuple[str, ...]:
    """Return all registered target runtime names."""
    return tuple(sorted(_RUNTIMES))
