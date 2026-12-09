# cve-repro

极简、实战导向的开源 CVE 自动复现与确定性验真工具（主攻 C/C++，零数据库、零重型编排框架）。

## 核心架构

1. **Intake（考题固化）**：根据 CVE ID 或 `--repo` / `--fix-commit`，拉取官方源码打包只读 `repo.bundle` 与 `advisory.json`。
2. **Stage 1（高自由度探索 — Claude Code Headless）**：在一次性探索容器内允许正常联网、复用原生认证、自由调试与装依赖，产出不可信提案 `candidate/`（含 `candidate.json`、`build_spec`、`apt_packages`、可选 `harness.c` 与输入）。
3. **Stage 2（无数据库轻量确定性验真）**：丢弃探索容器，从官方 `repo.bundle` 重新导出纯净双版本源码树，在断网 / 非 root / 只读根 / 固定 seccomp 的一次性容器中重编、反作弊校验并执行六次回放差分判定，输出带 SHA-256 `manifest.json` 的轻量离线证据包。

详细演进路线与架构设计见 [docs/plan.md](docs/plan.md)。

## 快速开始（开发环境）

```bash
uv sync --offline
uv run pytest -q
uv run ruff check src tests
uv run mypy
uv run repro --help
```
