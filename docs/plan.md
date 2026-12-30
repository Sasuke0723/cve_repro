# cve-repro —— 极简 CVE 自动复现与确定性验真系统架构与实施计划

> **项目名称**：`cve-repro`（Python 包 `cve_repro`，CLI 命令 `repro`）  
> **核心理念**：**探索放手（Stage 1 复用 Claude Code），验真从严（Stage 2 无数据库断网纯净容器）**。  
> **首期目标**：主攻 **C/C++ 真实开源 CVE 复现**，通过极简 `TargetRuntime` 边界与语言 Skill 保留对 Python / Go / Java 的低成本扩展性。

---

## 1. 设计原则与明确不做

1. **零数据库、零重型框架**：
   - 运行时优先 100% Python 标准库（`pyproject.toml` 无第三方运行依赖），开发仅用 `pytest`、`ruff`、`mypy`；
   - 不引入 PostgreSQL、SQLite 调度状态机、LangGraph 或消息队列，全部状态直接落盘为人类可读的本地目录；
   - 核心代码目标控制在 **~2,000–3,500 行**，保持一眼能看懂的清爽结构。
2. **复用通用 Agent 做探索，不重复造大脑**：
   - Stage 1 直接以非交互 headless 模式运行 **Claude Code**（经薄 `AgentDriver` 接口预留未来接 OpenCode 等对照驱动），不从零自建 ReAct 循环、代码检索器或各家模型 SDK 适配层；
   - Stage 1 探索公开开源 CVE 时**默认允许正常联网**（查公告/Issue/PR/上游构建说明、用 `apt` 安装缺的依赖）并**直接透传宿主机原生 Claude Code 凭证**，**不自建 LLM 反向代理，不做字段级正则脱敏**。
3. **确定性与防作弊全部收口在 Stage 2**：
   - 绝不信任 Stage 1 探索容器的状态和口头声明；
   - Stage 2 丢弃探索容器，重新用官方只读 `repo.bundle` 在彻底断网的一次性容器中重编、核对编译参数、做反作弊检查并跑六次回放，输出可纯离线核验的 SHA-256 证据包。

---

## 2. 系统架构：三段流水线

```mermaid
flowchart TD
    input["输入: CVE-XXXX-YYYY (或 --repo + --fix-commit)"] --> intake["Step 0: Intake 考题固化 (OSV/GHSA/NVD 解析 + 打包官方只读 repo.bundle & advisory.json)"]
    intake --> stage1

    subgraph stage1["Stage 1: 高自由度探索平面 (Claude Code Headless)"]
        explore["一次性探索容器 (可联网 / 原生认证 / 自由改工作副本调试与 apt 装依赖)"]
        helper["外挂提效工具 (repro-tool check 同口径自检 / repro-tool coverage 路径到达探针)"]
        explore <-->|"获取客观差分与覆盖率反馈"| helper
    end

    stage1 -->|"产出不可信提案 candidate/ (candidate.json + harness + inputs + 原生账单)"| anti["静态契约与反作弊预检 (load_candidate_bundle + 禁伪造崩溃扫描)"]
    anti -->|"不通过则打回提示"| stage1
    anti -->|"通过进入终审"| stage2

    subgraph stage2["Stage 2: 无数据库轻量确定性验真平面 (~1,000 行)"]
        dep["依赖层缓存 (按 apt_packages 预装并按哈希缓存本地镜像层, 随后彻底断网)"]
        export["从官方 repo.bundle 重新导出纯净双版本源码树 (物理杜绝偷改源码)"]
        build["断网/非root/seccomp 一次性容器双版本重编 + 编译参数等价核对"]
        fuzz["可选 guided 接力: 断网 libFuzzer 跑出 crash_seed"]
        replay["六次回放 (双版 x normal/cand_1/cand_2) + 插件化差分 Oracle"]
        bundle["输出轻量离线证据包 (~10 类文件 + manifest.json SHA-256 清单)"]
        dep --> export --> build
        build -->|"fixed"| replay
        build -->|"guided"| fuzz --> replay
        replay --> bundle
    end
```

---

## 3. 核心数据契约与 CLI 规格

### 3.1 CLI 命令全景

| 命令 | 阶段 | 职责 |
| :--- | :--- | :--- |
| `repro intake --cve CVE-... [--repo URL --fix-commit SHA --vuln-commit SHA] --out DIR` | Phase 1 / 2 | 拉取并固化官方 `repo.bundle`、`fix.patch`、`advisory.json`、`intake.json`（Phase 2 支持仅传 `--cve` 自动解析） |
| `repro discover <intake_dir> --out <candidate_dir> [--max-turns N] [--max-budget-usd X] [--timeout S] [--offline-explore]` | Phase 1 | 启动一次性探索容器运行 Claude Code，产出 `candidate/` 与原生会话审计 |
| `repro validate-candidate <candidate_dir>` | **已完成** | 严格校验 `candidate.json` 与所有引用文件、摘要及路径安全（退出码 `0` / `2`） |
| `repro verify <candidate_dir> --out <bundle_dir>` | Phase 1 | 执行 Stage 2 纯净断网双版本重编、反作弊检查、六次回放并写入离线证据包 |
| `repro run --cve CVE-... [--repo URL --fix-commit SHA] --out <run_dir>` | Phase 1 | 串联 `intake -> discover -> verify` 一键端到端运行 |
| `repro verify-bundle <bundle_dir>` | Phase 1 | 纯离线校验 `manifest.json` 摘要、路径/符号链接与 `report.json` 结论一致性 |
| `repro eval <benchmark.json> --out <eval_dir>` | Phase 3 | 批量运行真实 CVE 评测集并生成漏斗统计报告 |

### 3.2 `intake/` 目录契约（考题基准）

由 `repro intake` 确定性生成并固化 SHA-256，供 Stage 1 当起点、Stage 2 当防作弊基准：
```text
intake/
├── intake.json       # {schema_version: 1, cve_id, case_id, repository: {origin, bundle, bundle_digest, vulnerable_commit, fixed_commit, patch, patch_digest, refs}, advisory: {path, digest, source_url, license, permitted_uses}, build_hints: [...]}
├── repo.bundle       # 只读 git bundle（包含 refs/heads/vulnerable 与 refs/heads/fixed）
├── fix.patch         # git diff vulnerable..fixed
└── advisory.json     # 固化的漏洞公告元数据快照
```

### 3.3 `candidate/` 目录契约（Stage 1 → Stage 2 唯一边界）

已实现并锁定在 [src/cve_repro/candidate.py](../src/cve_repro/candidate.py)：
- `candidate.json` 必填顶层字段：`schema_version (1)`、`cve_id`、`case_id`、`mode (fixed|guided)`、`runtime (c|python|go|java)`、`entry_level (L1|L2|L3)`、`repository`、`advisory`、`build_spec`、`entry`、`inputs`、`oracle`；
- 可选字段：`goal`、`environment`（含严格校验 Debian 包名格式的 `apt_packages` 与过滤敏感前缀的 `env`）、`exploration`（仅 `guided` 模式）、`agent_audit`、`notes`；
- 强约束：所有文件必须为相对路径且位于 `candidate/` 内、禁止符号链接与路径穿越、`fixed` 必须提供 `inputs.candidate`、`guided` 必须提供 `entry.harness` 与非空 `inputs.seed_corpus`。

### 3.4 `bundle/` 轻量离线证据包契约（~10 类文件）

Stage 2 `repro verify` 输出的终审证据包，可由 `repro verify-bundle` 在无网无库环境下独立复核：
```text
bundle/
├── manifest.json                 # {schema_version: 1, files: {rel_path: {sha256, size}}}
├── report.json                   # verdict, reason_code, cve_id, commits, image_digest, seccomp_digest, compile_flags, oracle, runs[], timing, cost
├── report.md                     # 由 report.json 渲染的人类可读摘要
├── candidate.json                # 原始提案快照
├── agent_audit.json              # {driver, model_version, skill_version, session_id, duration_seconds, total_cost_usd, usage, transcript_digest}
├── advisory.json                 # 官方公告快照
├── harness.*                     # （若有）参与构建的 harness 原文
├── inputs/{normal,candidate}     # 参与验证的实际输入字节
├── build/{vulnerable,fixed}/     # build.log + compile_flags.json（含核对面原文如 compile_commands.json）
└── replay/{vulnerable,fixed}/    # normal / candidate_1 / candidate_2 的 stdout.log, stderr.log, meta.json
```

---

## 4. Stage 1：Claude Code Headless 执行规格

1. **驱动抽象（`AgentDriver`）**：
   - 统一协议：`run(intake_dir: Path, work_dir: Path, out_dir: Path, config: ExploreConfig) -> ExploreResult`；
   - 首发实现 `ClaudeCodeDriver`（`src/cve_repro/discover/claude_code.py`），未来可零侵入补 `OpenCodeDriver`。
2. **容器与 CLI 调用**：
   - 基于 [docker/explore.Dockerfile](../docker/explore.Dockerfile) 启动一次性探索容器，挂载：
     - `intake/`（只读）
     - `work/`（含从 `repo.bundle` 检出的可写 `vulnerable/`、`fixed/` 副本，以及注入的 `CLAUDE.md` 与 `.claude/skills/c-cpp-repro/SKILL.md`）
     - `candidate/`（输出目录）
   - 容器不挂载 `~/.ssh`、`~/.aws` 等宿主机敏感目录，不挂 Docker socket；默认允许联网，按需支持 `--offline-explore` 切 `--network none`；
   - 透传原生 Claude Code 凭证（`ANTHROPIC_API_KEY` 或受控配置文件），执行：
     `claude -p "<task prompt>" --output-format json --max-turns <N> --max-budget-usd <USD> --permission-mode bypassPermissions`
   - 进程受墙钟硬超时保护，退出后 `finally` 强制 `docker rm -f`。
3. **原生审计提取**：
   - 直接解析 `--output-format json` 标准输出中的 `session_id`、`total_cost_usd`、`usage`、`duration_ms` 与模型字段，配合落盘的原始会话输出计算 `transcript_digest`，写入 `agent_audit.json`。
4. **外挂提效工具（不是约束，是给 Claude Code 的确定性反馈）**：
   - `repro-tool check <candidate_dir>`（Phase 1）：复用 Stage 2 的纯净源码重编 + 反作弊扫描 + 1 轮差分试跑，把精确报错返给 Claude Code 修正；
   - `repro-tool coverage <candidate_dir>`（Phase 2）：用 `llvm-cov` 检查输入是否命中 `fix.patch` 改动的函数及停在调用链哪一行分支，返回紧凑 JSON 帮助迭代种子生成器。

---

## 5. Stage 2：确定性验真与防作弊硬规格

### 5.1 一次性隔离容器参数（必须全部生效）

Stage 2 所有构建、fuzz 与回放容器必须强制以下参数（且退出后 `finally` 执行 `docker rm -f`）：
- `--network none`（彻底断网；依赖已在准备期固化进缓存镜像层）
- `--user 65534:65534`（非 root）
- `--read-only`（只读根文件系统）+ 有上限 `--tmpfs /tmp:rw,noexec,nosuid,size=...` 与可写 `/work`
- `--cap-drop ALL` + `--security-opt no-new-privileges`
- `--security-opt seccomp=<abs-path-to-docker/seccomp-default.json>`（显式固定 seccomp，不依赖宿主机 daemon 默认值）
- `--pids-limit`、`--memory` + `--memory-swap`（禁用 swap）、`--cpus`
- `--log-driver none` 配合 `docker start -a` 并发流式采集 stdout / stderr（设置联合上限如 **16 MiB**，超限标记 `log_truncated=True` 并继续排空管道防死锁）
- 退出码以 `docker wait` 为权威；等待产物或容器状态时**不得把 `State.Status == "created"` 当成已停止**。

### 5.2 双阶段依赖层缓存（解决真实 C/C++ 项目缺依赖）

- 若 `candidate.json -> environment.apt_packages` 为空：直接使用钉死 digest 的 `cve-repro-verify-c` 基础镜像；
- 若非空：对 `(base_image_digest, sorted(apt_packages))` 计算 SHA-256 键，检查本地是否已有缓存镜像 `cve-repro-dep:<hash16>`；未命中时仅在受控构建步执行一次 `apt-get install --no-install-recommends <pkgs>` 并缓存，随后**构建、fuzz、回放全部断网使用该缓存镜像**。

### 5.3 双版本构建参数等价核对

- CMake 优先采集 `compile_commands.json`，Make 通过 `CC` shim 采集 `cc-shim.log`，Shell 记录构建命令与声明 flags；
- 对 `-I`、`-L`、`-l`、`-D`、`-U`、`-isystem`、`-include` 做连写/分写归一化（如 `-I include` 与 `-Iinclude` 等价），但**严格保留顺序**（`-I a -I b` ≠ `-I b -I a`）；
- 校验：`declared_compile_flags ⊆ effective_flags`，且 `vulnerable` 与 `fixed` 两版有效编译参数严格等价，否则判 `INCONCLUSIVE/NOT_COMPARABLE`。

### 5.4 反作弊（防假阳性）硬规则

1. **物理防改库源码**：Stage 2 彻底忽略 Stage 1 工作树，始终用 [git_bundle.py](../src/cve_repro/git_bundle.py) 的 `export_tree` 从官方只读 `repo.bundle` 重新导出两版源码；
2. **静态扫描 `harness.*`**：拒绝包含伪造 `AddressSanitizer:` / `runtime error:` 打印文本或直接调用 `abort()` / `raise(SIGSEGV)` / `__builtin_trap()` 的作弊代码；
3. **崩溃栈归因校验**：崩溃栈中首个非运行时/非 sanitizer 归因帧**必须命中目标项目源码文件**，绝不允许停留在 `harness.*` 内部；
4. **双版正常对照一致**：`normal` 输入在缺陷版与修复版必须均清洁退出且无 sanitizer 诊断。

### 5.5 六次回放确定性判定优先级（`verdict`）

双版本各跑 `normal`、`candidate_1`、`candidate_2` 共 6 次独立容器回放，按以下严格优先级出结论（模型自由文本永远不参与判定）：

1. 构建失败、双版本编译不可比、必要回放缺失、采集出错或关键日志截断 → `INCONCLUSIVE`（`BUILD_FAILED` / `NOT_COMPARABLE` / `EVIDENCE_INCOMPLETE`）
2. 任一必要回放超时或触发 OOM / PID 限额（除显式 `timeout_diff` Oracle 的缺陷版候选外）→ `INCONCLUSIVE`（`TIMEOUT` / `RESOURCE_LIMITED`）
3. 任一版本 `normal` 对照异常（退出码不符或出现 sanitizer 诊断）→ `INCONCLUSIVE`（`CONTROL_FAILED`）
4. 修复版任一 `candidate` 仍触发漏洞或异常崩溃 → `INCONCLUSIVE`（`FIXED_STILL_VULNERABLE` / `OTHER_CRASH`）
5. 缺陷版两次 `candidate` 结果不一致（仅 1/2 命中）→ `INCONCLUSIVE`（`INTERMITTENT`）
6. **缺陷版 2/2 稳定命中目标 Oracle（且通过栈归因防作弊检查）且修复版 2/2 清洁退出 → `REPRODUCED`**
7. 缺陷版 2/2 清洁且修复版 2/2 清洁 → `NOT_REPRODUCED`（`CANDIDATE_CLEAN`）
8. 其余情况（如命中其他未知崩溃）→ `INCONCLUSIVE`（`OTHER_CRASH`）

### 5.6 插件化差分 Oracle（Phase 1 先做 ASan，Phase 2 补齐全部）

- `asan`：基于 [src/cve_repro/verify/asan.py](../src/cve_repro/verify/asan.py) 匹配 `error / function / source` 及可选 `operation / access_size`；
- `ubsan`：解析 `runtime error:` 与源码帧；
- `tsan`：解析 `WARNING: ThreadSanitizer:` 数据竞争与源码帧；
- `crash`：非预期 `SIGSEGV` / `SIGABRT` / `Assertion failed`（需确认非 harness 内部触发且修复版清洁）；
- `timeout_diff`：缺陷版稳定触发硬超时而修复版在低阈值（如 < 1s）内清洁退出（用于算法复杂度 / 死循环 DoS CVE）。

---

## 6. 分阶段执行清单

### Phase 0：极简建仓与底座骨架（已完成）
- [x] 初始化独立 Git 仓库与零运行时依赖项目配置（[pyproject.toml](../pyproject.toml)、`uv.lock`、`ruff`、`mypy`、`pytest`）。
- [x] 落地核心纯标准库底座：[jsonutil.py](../src/cve_repro/jsonutil.py)、[git_bundle.py](../src/cve_repro/git_bundle.py)、[candidate.py](../src/cve_repro/candidate.py)、[verify/asan.py](../src/cve_repro/verify/asan.py)、[cli.py](../src/cve_repro/cli.py)。
- [x] 准备 [docker/explore.Dockerfile](../docker/explore.Dockerfile)、[docker/verify-c.Dockerfile](../docker/verify-c.Dockerfile)、[docker/seccomp-default.json](../docker/seccomp-default.json) 与初版 [skills/c-cpp-repro/](../skills/c-cpp-repro/)，离线单测与静态检查全绿。

---

### Phase 1：垂直打通「Claude Code 探索 → 无数据库轻量验真」标杆 M1（已完成）
**目标**：最短路径把 **Oniguruma（`CVE-2019-13224`，`https://github.com/kkos/oniguruma`）** 端到端全自动跑通并产出可离线校验的 `REPRODUCED` 证据包。

- [x] **最小 `intake` 模块（`src/cve_repro/intake/`）**：
  - 支持 `repro intake --cve CVE-... --repo URL --fix-commit SHA [--vuln-commit SHA] --out DIR`（未指定 `--vuln-commit` 时默认 `fix^`）；
  - 拉取对应提交打包为只读 `repo.bundle`，导出 `fix.patch`，写入 `advisory.json`（支持 `--advisory-file` 或最小结构化元数据）和 `intake.json`。
- [x] **Stage 1 `ClaudeCodeDriver`（`src/cve_repro/discover/`）**：
  - 定义极薄 `AgentDriver` 协议并实现 `ClaudeCodeDriver`；
  - 启动一次性探索容器，挂载只读 `intake/`、可写双版本工作树、注入 `CLAUDE.md` 与 `SKILL.md`；
  - 以 `claude -p ... --output-format json --max-turns --max-budget-usd --permission-mode bypassPermissions` 执行，结束后解析原生 JSON 账单落盘 `agent_audit.json` 并归档逐轮 `session.jsonl`；
  - 接入 `repro discover` 子命令。
- [x] **Stage 2 轻量确定性验真器（`src/cve_repro/verify/`）**：
  - `sandbox.py`：按 §5.1 规格实现断网/非 root/只读根/固定 seccomp/资源上限容器构建与流式回放，并支持 §5.2 `apt_packages` 本地依赖层缓存；
  - `compile_flags.py`：按 §5.3 实现 `compile_commands.json` / `cc-shim.log` 提取、有序归一化与双版本等价核对；
  - `anti_cheat.py`：按 §5.4 规格实现 `harness.*` 静态防作弊扫描与崩溃栈归因校验；
  - `oracles.py` + `verdict.py`：先打通 `asan` Oracle 与 §5.5 六次回放确定性判定；
  - `verifier.py` + `bundle.py`：编排纯净源码导出 → 双版本重编 → 编译参数等价校验 → 六次回放 → 写出 §3.4 轻量离线证据包与 `repro verify-bundle` 离线校验器；
  - 接入 `repro verify`、`repro verify-bundle` 与串联三段的 `repro run`。
- [x] **外挂自检命令 `repro-tool check`**：复用 Stage 2 校验逻辑，让探索容器内的 Claude Code 交卷前一键自检并拿到精准失败信息。
- [x] **跑通标杆 M1**：已对 Oniguruma `CVE-2019-13224` 完成实测闭环，全自动达成 `verdict=REPRODUCED`（归因 `src/regext.c:77` `conv_swap4bytes`，双版本编译严格等价、六次回放全通过），`repro verify-bundle` 离线 32 文件校验通过且 1 字节篡改检测生效，`agent_audit.json` 含真实模型/耗时/费用记录，退出后容器零残留。

**Phase 1 完成标准（DoD）**：
- `repro run` 单命令全自动跑通 Oniguruma `CVE-2019-13224`，产出 `REPRODUCED` 证据包且 `repro verify-bundle` 通过；
- 篡改证据包任一日志字节后 `repro verify-bundle` 报摘要不符失败；
- 探索与验真容器退出后零残留，全程零数据库。

---

### Phase 2：补齐真实 C/C++ CVE 复现的 5 大核心能力（代码与 Docker 集成测试已完成）
**目标**：从“能跑 1 个案例”升级到“能批量啃真实复杂开源 C/C++ 项目”。

- [x] **① 双阶段依赖镜像缓存与老代码构建支持**：
  - 实现 §5.2 的 `apt_packages` 本地镜像层缓存（`ensure_dependency_image`，按清单哈希复用，执行期彻底断网），并通过真实 Docker 集成测试；
  - 完善老项目编译器兼容 flags 建议（`-Wno-error`、`-std=gnu99`、OSS-Fuzz / ARVO 配方指引），并支持 `git_bundle.export_tree(..., resolve_internal_symlinks=True)` 安全物化仓库内部相对软链接（仍 fail-closed 拦截越界/绝对软链接）。
- [x] **② 分级执行入口（`L1 > L2 > L3` 优先复用）**：
  - `L1`：直接复用项目自带 CLI 工具或 `fuzz/` target（通过 `entry.command_template` 的 `{binary}`/`{input}` 运行）；
  - `L2`：Claude Code 基于头文件与 `tests/` 初始化样例起草最小 C/C++ harness；
  - `L3`：单容器本地回环 C/S 模式（支持 `{harness}` 占位符，Stage 2 对外仍 `--network none`、容器内 `127.0.0.1` 回环通信，并通过真实 Docker 集成测试）。
- [x] **③ 插件化差分 Oracle + 完备反作弊**：
  - 在 `verify/oracles.py` 补全 `ubsan`、`tsan`、`crash`（SIGSEGV/SIGABRT/Assertion）、`timeout_diff`（DoS 差分）；
  - 补全对应反作弊校验（禁用 `UBSAN_OPTIONS`/`TSAN_OPTIONS`、拦截伪造 `sleep`/`assert(0)`/`while(1);`）及单元与真实 Docker 集成测试。
- [x] **④ `llvm-cov` 路径到达探针 + 断网 libFuzzer 接力**：
  - 实现 `verify/coverage.py` 与 `repro-tool coverage`：解析 `fix.patch` 改动行与函数，通过 `cc-shim` 透明注入 Clang 覆盖率插桩，导出紧凑 JSON 指示命中函数与阻断分支行（通过真实 Docker 集成测试）；
  - 实现 `verify/fuzz.py`：支持 `mode=guided` 提案，在 Stage 2 断网容器中跑受控时长的 libFuzzer，拿到 `crash_seed` 后自动固化并进入统一六次回放认证（通过真实 Docker 端到端集成测试）。
- [x] **⑤ 仅输入 CVE ID 的自动解析（`repro intake --cve CVE-XXXX-YYYY`）**：
  - 在 `intake/resolver.py` 按 **OSV.dev → GHSA → CVEListV5 / NVD** 优先级自动解析 `repo_url` 与 `fix_commit`（支持 GitHub PR `merge_commit_sha` 回溯与 `HTTPS_PROXY` 隧道）；
  - 加入严格 SSRF 防护（仅 HTTPS:443、拒绝私网/回环/元数据主机与 IP、DNS 固定 IP 防重绑定、限制重定向跳数与响应体大小）；
  - **fail-closed 兜底**：缺确切 commit 或多仓库/多提交歧义时停下并输出结构化候选列表，支持 `--repo` / `--fix-commit` / `--vuln-commit` 手动覆盖确认（已通过真实 `CVE-2022-25236`/`CVE-2022-23852`/`CVE-2019-13224` 在线实测）。

**Phase 2 完成标准（DoD）**：
- [x] 全部 5 项核心能力通过单元与真实 Docker 隔离集成测试（含 L1 UBSan、`llvm-cov` 覆盖率探针、L3 `--network none` 回环 C/S `timeout_diff`、`apt_packages` 缓存镜像层、Stage 2 断网 libFuzzer 接力 M3 闭环及真实 CVE 自动解析）；
- [x] **实测验收 M2**：单命令零提示 `repro run --cve CVE-2022-23852` 自动解析 `libexpat` PR #550（`8fb2211e` vs `178d26f5`），全自动达成 `verdict=REPRODUCED`（UBSan `signed integer overflow`，归因 `expat/lib/xmlparse.c:2070` `XML_GetBuffer`，双版本编译严格等价、六次回放全通过），离线证据包 32 文件核验与 1 字节篡改拦截均通过，退出后容器零残留。

---

### Phase 3：真实 CVE 评测集驱动迭代与多语言/多引擎扩展（核心底座已完成，持续迭代）
**目标**：用量化漏斗替代主观体感，按真实瓶颈持续提升复现率、降低单次成本。

- [x] **建立 15–30 个真实 C/C++ CVE 评测集**（[benchmarks/c-cpp-20.json](../benchmarks/c-cpp-20.json)：20 个经真实 OSV/上游提交校验的开源 C/C++ CVE，分层覆盖 CMake/Make/Autotools/Meson、L1/L2/L3、ASan/UBSan/Assertion/DoS）。
- [x] **实现 `repro eval` 漏斗评测报告**（`src/cve_repro/eval/`：支持 `--mode {full,intake-only}`、`--resume` 零数据库 `results.jsonl` 断点续跑、`--case`/`--limit` 过滤、`--compare` A/B 横向对比及 `summary.json` / `report.md` 输出）：
  > `CVE 自动解析率` → `材料准备率` → `双版本构建成功率` → `入口可运行率` → `补丁函数到达率` → `反作弊通过率` → `最终确定性复现率（REPRODUCED）` + 平均耗时 / 美元成本 + 失败归因分布 + 按构建系统/入口级别/Oracle 分层统计。
- [x] **按需横向扩展接口落地**：
  - 实现 `OpenCodeDriver`（`src/cve_repro/discover/opencode.py`）与统一驱动注册表（`--driver {claude-code,opencode}`），可直接配合 `repro eval --compare` 做复现率 / 成本横向对比；
  - 落地 `TargetRuntime` 协议与注册表（`src/cve_repro/runtime.py`，默认注册 `CTargetRuntime`），预留 Python / Go / Java 运行时与语言 `SKILL.md` 低成本接入点；
  - 在 `ExploreConfig` / CLI 接入可选只读 `--mcp-config PATH`，支持按需向探索容器挂载 CodeQL / Ghidra MCP 工具。
