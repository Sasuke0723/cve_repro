# cve-repro

极简、实战导向的开源 CVE 自动复现与确定性验真工具。主攻 **C/C++ 真实开源 CVE**，零数据库、零重型编排框架，全部状态以人类可读的本地目录落盘。

## 核心工作流

1. **Intake（考题固化）**：根据 CVE ID 或 `--repo` + `--fix-commit`，拉取官方仓库打包为只读 `repo.bundle`、生成 `fix.patch` 与不可变 `advisory.json`，作为探索起点与终审防作弊基准。
2. **Stage 1（高自由度探索 — Claude Code Headless）**：在一次性探索容器内运行 Claude Code，允许正常联网（查资料与 `apt` 装构建依赖）、复用原生认证、自由调试，并产出标准提案目录 `candidate/`（含 `candidate.json`、`build_spec`、`apt_packages`、可选 `harness.c` 与输入）。
3. **Stage 2（无数据库纯净验真与离线证据包）**：彻底丢弃探索容器，按 `apt_packages` 预装缓存依赖层后断网（`--network none`），从官方只读 `repo.bundle` 重新导出双版本源码树重编，执行反作弊检查、六次回放与插件化差分判定，输出带 SHA-256 `manifest.json` 的轻量离线证据包。

完整架构规范、文件契约与分阶段任务清单见 [docs/plan.md](docs/plan.md)；开发约定与当前进度速查见 [AGENTS.md](AGENTS.md)。

## 仓库结构

```text
cve-repro/
├── AGENTS.md                       # 面向开发者与 AI Agent 的工作区上下文和工程红线
├── docs/plan.md                    # 完整架构规格、契约定义与 Phase 1–3 路线图
├── docker/
│   ├── explore.Dockerfile          # Stage 1 探索容器镜像（clang + claude CLI + 调试工具）
│   ├── verify-c.Dockerfile         # Stage 2 断网验真基础镜像（钉死基础镜像 digest）
│   ├── seccomp-default.json        # 显式固定的默认 seccomp profile（moby v27.3.1）
│   └── SECCOMP-README.md           # seccomp 出处与使用说明
├── skills/c-cpp-repro/
│   ├── CLAUDE.md                   # 注入探索容器的硬规则
│   └── SKILL.md                    # C/C++ CVE 复现策略与 candidate.json 规范
├── src/cve_repro/
│   ├── cli.py                      # repro CLI 入口
│   ├── jsonutil.py                 # 严格 JSON、规范哈希、路径/符号链接安全工具
│   ├── git_bundle.py               # 受限 Git 封装与双版本完整源码树导出
│   ├── candidate.py                # Stage 1 -> Stage 2 CandidateBundle 契约与校验
│   ├── intake/                     # [Phase 1/2] CVE 解析与官方基准材料固化
│   ├── discover/                   # [Phase 1] ClaudeCodeDriver、容器编排与自检 helper
│   ├── verify/
│   │   └── asan.py                 # ASan 签名与栈帧解析（后续补 sandbox/anti_cheat/oracles/verifier/bundle）
│   └── eval/                       # [Phase 3] 真实 CVE 批量漏斗评测器
└── tests/unit/                     # 纯离线快速单元测试
```

## 环境依赖

* Python 3.11+ 与 [uv](https://docs.astral.sh/uv/)
* `git`
* Docker（运行 Stage 1 探索容器与 Stage 2 断网验真容器）
* Claude Code CLI（用于 Stage 1 探索，需配置原生登录或 `ANTHROPIC_API_KEY`）

## 本地开发与校验

```bash
uv sync --frozen
uv run --frozen ruff check src tests
uv run --frozen mypy
uv run --frozen pytest -q -m "not docker"

# 校验一份 Stage 1 产出的候选提案目录
uv run --frozen repro validate-candidate path/to/candidate
```

### 构建容器镜像（Docker daemon 启动后）

```bash
docker build -f docker/explore.Dockerfile -t cve-repro-explore:latest docker
docker build -f docker/verify-c.Dockerfile -t cve-repro-verify-c:latest docker
```
