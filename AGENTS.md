# AGENTS.md — cve-repro 开发与协作指南

本文件面向新会话进入本工作区的 AI Agent 与开发者，提供项目的完整上下文、已拍板的架构决策和工程红线。

## 1. 项目定位

`cve-repro`（Python 包 `cve_repro`，CLI `repro`）是一个**极简、实战导向的开源 CVE 自动复现与确定性验真工具**：
- **首期范围**：C/C++ 真实开源 CVE（通过极简 `TargetRuntime` 边界与语言 Skill 保留对 Python / Go / Java 的扩展性）。
- **核心架构**：三段流水线 `Intake（考题固化） -> Stage 1（Claude Code Headless 高自由度探索） -> Stage 2（无数据库断网纯净验真与离线证据包）`。
- **完整设计规范与分阶段路线图**：见 [docs/plan.md](docs/plan.md)。

## 2. 已拍板的架构决策（请勿推翻或重新引入以下复杂度）

1. **零数据库、零重型框架**：
   - 不引入 PostgreSQL、SQLite 状态机、LangGraph、ORM 或消息队列；
   - 运行时优先 100% Python 标准库（`pyproject.toml` 的 `dependencies = []`），所有中间与最终状态直接落盘为人类可读的本地目录结构；
   - 核心代码规模目标控制在 **~2,000–3,500 行**，新增功能前先思考能否以最简代码实现。
2. **Stage 1 探索平面彻底放手（外松）**：
   - 复用 **Claude Code（headless CLI）** 作为探索引擎（通过薄 `AgentDriver` 接口预留未来接 OpenCode 等对照驱动），**不从零自建 ReAct 循环或代码检索框架**；
   - 默认**允许探索容器正常联网**（查 CVE/GitHub Issue/PR/编译文档、用 `apt-get` 安装缺失构建依赖）并**直接复用宿主机原生 Claude Code 认证 / `ANTHROPIC_API_KEY`**；
   - **不自建宿主机 LLM 反向代理**，**不做字段级正则脱敏**；`agent_audit.json` 直接解析 Claude Code 原生 JSON 账单和 transcript 生成；
   - 探索期仅保留两条底线：**一次性 Docker 容器隔离宿主机敏感目录**（不挂 `~/.ssh`、`~/.aws`、Docker socket）+ **硬墙钟超时 / `--max-turns` / `--max-budget-usd` 预算熔断**。
3. **Stage 2 验真平面绝不妥协（内紧）**：
   - 完全不信任 Stage 1 的容器状态与口头结论；
   - 丢弃探索容器，重新从官方只读 `repo.bundle` 导出纯净双版本完整源码树；
   - 在 **`--network none`、非 root、只读根、`--cap-drop ALL`、`no-new-privileges`、显式固定 seccomp、资源封顶** 的一次性容器中完成双版本重编、编译参数等价核对、反作弊校验与六次回放差分判定；
   - 输出轻量自包含离线证据包（~10 类文件 + SHA-256 `manifest.json`），支持 `repro verify-bundle` 纯离线核验。

## 3. 当前代码状态

已完成 **Phase 0**（底座与契约骨架）及 **Phase 1（含 Docker 集成测试与 Oniguruma `CVE-2019-13224` 标杆 M1 实测验收）**：
- [src/cve_repro/jsonutil.py](src/cve_repro/jsonutil.py)：严格 JSON 解析（拒重复键与 NaN/Infinity）、规范化哈希、路径穿越与符号链接安全校验；
- [src/cve_repro/git_bundle.py](src/cve_repro/git_bundle.py)：禁用 hooks / 外部 diff / 仅 `file` 协议的受限 Git 封装，含 `export_tree`（不走 `git archive`）、`write_exported_tree` 与 `diff`；
- [src/cve_repro/candidate.py](src/cve_repro/candidate.py)：Stage 1 -> Stage 2 唯一交接契约 `CandidateBundle`（`candidate.json` 解析、Debian `apt_packages` 校验、防泄露 env 过滤、文件存在性与摘要/符号链接 fail-closed 检查）；
- [src/cve_repro/intake/intake.py](src/cve_repro/intake/intake.py)：Step 0 考题固化（`create_intake`、`load_intake_bundle`），生成并校验 `repo.bundle`、`fix.patch`、`advisory.json`、`intake.json`；
- [src/cve_repro/discover/driver.py](src/cve_repro/discover/driver.py) 与 [src/cve_repro/discover/claude_code.py](src/cve_repro/discover/claude_code.py)：`AgentDriver` 协议、`ClaudeCodeDriver` 探索容器编排（注入 `CLAUDE.md`/`SKILL.md` 及 `repro`/`repro-tool`）与 Claude Code 原生 JSON 账单提取 `agent_audit.json`；
- [src/cve_repro/verify/](src/cve_repro/verify/)：`asan.py`、`compile_flags.py`（`compile_commands.json` / `cc-shim.log` 有序归一化与双版本等价校验）、`anti_cheat.py`（静态扫描与崩溃栈归因）、`oracles.py`、`verdict.py`（§5.5 八级六次回放判定）、`sandbox.py`（§5.1 断网/非 root/只读根/固定 seccomp/16 MiB 流式采集 + §5.2 `apt_packages` 缓存镜像）、`bundle.py`（§3.4 离线证据包写入与 `verify-bundle` 摘要/语义双校验）、`verifier.py`；
- [src/cve_repro/cli.py](src/cve_repro/cli.py) 与 [src/cve_repro/tool_cli.py](src/cve_repro/tool_cli.py)：`repro {intake,discover,validate-candidate,verify,verify-bundle,run}` 与 `repro-tool check`；
- [docker/explore.Dockerfile](docker/explore.Dockerfile)、[docker/verify-c.Dockerfile](docker/verify-c.Dockerfile)、[docker/seccomp-default.json](docker/seccomp-default.json)；
- [skills/c-cpp-repro/CLAUDE.md](skills/c-cpp-repro/CLAUDE.md) 与 [skills/c-cpp-repro/SKILL.md](skills/c-cpp-repro/SKILL.md)。

**下一步任务**：进入 [docs/plan.md](docs/plan.md) 的 **Phase 2**（完善 `L1/L2/L3` 入口、补全 `ubsan`/`tsan`/`crash`/`timeout_diff` 插件化 Oracle、`llvm-cov` 覆盖率探针 + Stage 2 断网 libFuzzer 接力、以及仅传 `--cve` 的 OSV/GHSA/NVD 自动解析）。

## 4. 本地开发与验证命令

本机环境已具备 `uv`、`python3`（3.12+）、`git`、`docker`、`claude` CLI（若当前终端 Docker daemon 未启动，只跑纯离线单测）。

```bash
uv sync --frozen
uv run --frozen ruff check src tests
uv run --frozen mypy
uv run --frozen pytest -q -m "not docker"
uv run --frozen repro --help
```

每次代码改动提交前，必须保证 `ruff`、`mypy` 与非 Docker 单元测试全部 0 失败；涉及容器执行器的改动在 Docker daemon 可用时补跑 `-m docker` 集成测试。
