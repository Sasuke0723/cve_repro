# cve-repro —— 极简 CVE 自动复现与确定性验真系统计划书

> **项目定位**：独立新建的轻量、实战型开源 CVE 自动复现与验真工具（包名 `cve_repro`，CLI 命令 `repro`）  
> **核心理念**：**零数据库、零重型编排框架**；用 **Claude Code（headless）** 承担高自由度探索，用 **~1,000 行无数据库独立验真器** 在彻底断网的纯净容器里铁面兜底。  
> **首期目标**：主攻 **C/C++ 真实开源 CVE 复现**，通过极简 `TargetRuntime` 接口 + 语言 Skill 保留对 Python / Go / Java 的低成本扩展性。

---

## 1. 设计目标与边界

* **零 PostgreSQL、零 LangGraph、零 ORM**：全部状态落在人类直接可读的本地文件目录，安装运行只需 `Python 3.11+` + `Docker` + `Claude Code CLI`；
* **总核心代码控制在 ~2,000–3,500 行**：模块边界清晰，新增 Oracle / 依赖镜像 / 入口类型零羁绊；
* **确定性与防作弊零妥协**：守住「官方原版源码重编 + 断网隔离 + 双版本差分 + 防假崩溃 + 离线 SHA-256 证据包」全部底线。

---

## 2. 系统架构：三段流水线（Intake → Explore → Verify）

```mermaid
flowchart TD
    input["输入: CVE-XXXX-YYYY (或 --repo + --fix-commit)"] --> intake["Step 0: Intake 考题固化 (OSV/GHSA/NVD 解析 + 打包官方只读 repo.bundle & advisory.json)"]
    intake --> stage1

    subgraph stage1["Stage 1: 高自由度探索平面 (Claude Code Headless)"]
        explore["一次性探索容器 (可正常联网 / 原生认证 / 自由改代码调试与 apt 装依赖)"]
        helper["轻量外挂工具 (repro-tool check 同口径自检 / coverage 路径到达探针)"]
        explore <-->|"获取客观差分与覆盖率反馈"| helper
    end

    stage1 -->|"交付不可信提案 candidate/ (build_spec + apt_packages + harness + PoC + 原生账单)"| anti["静态反作弊与契约校验 (CandidateBundle 校验 + 禁伪造崩溃扫描)"]
    anti -->|"不通过则打回提示"| stage1
    anti -->|"通过进入纯净终审"| stage2

    subgraph stage2["Stage 2: 无数据库轻量确定性验真平面 (~1,000 行)"]
        dep["依赖层缓存 (按 apt_packages 预装并缓存项目镜像层, 随后彻底断网)"]
        export["从官方 repo.bundle 重新导出纯净双版本源码树 (物理防改源码)"]
        build["断网/非root/seccomp 一次性容器双版本重编 + 编译参数等价核对"]
        fuzz["可选 guided 接力: 断网 libFuzzer 跑出 crash_seed"]
        replay["六次回放 (双版 x normal/cand_1/cand_2) + 插件化差分 Oracle"]
        bundle["输出轻量离线证据包 (~10 文件 + manifest.json SHA-256 清单)"]
        dep --> export --> build
        build -->|"fixed"| replay
        build -->|"guided"| fuzz --> replay
        replay --> bundle
    end
```

### 2.1 Stage 1 探索平面（彻底放手，只护本机与钱包）

* **执行内核**：容器内运行 **Claude Code headless**（`claude -p "<prompt>" --output-format json --max-turns <N> --max-budget-usd <USD> --permission-mode bypassPermissions`），通过薄 `AgentDriver` 接口预留未来接 OpenCode 等对照驱动。
* **充分自由度**：默认允许正常联网（查 CVE/Issue/PR/文档、用 `apt-get` 装缺失依赖）、直接复用原生认证/API Key（零自建反向代理、零字段级脱敏）、工作副本自由调试（高危闭源样本提供可选 `--offline-explore`）。
* **领域指令载体**：工作区注入 `skills/c-cpp-repro/CLAUDE.md` 与 `SKILL.md`。
* **仅留 2 条底线**：一次性 Docker 容器隔离宿主机敏感目录（无 `~/.ssh` / `~/.aws` / Docker socket）+ 硬墙钟超时与 `--max-turns` / `--max-budget-usd` 费用熔断。

### 2.2 Stage 2 轻量确定性验真平面（绝不信任 Stage 1，无数据库纯 CLI）

执行 `repro verify <candidate_dir> --out <bundle_dir>`，全程无数据库：

1. **反作弊静态校验**：校验 `candidate.json` 严格格式、防路径穿越与符号链接、`apt_packages` 合法 Debian 包名，扫描 `harness.*` 禁止伪造 sanitizer 文本或直接 `abort()`/`raise(SIGSEGV)`。
2. **双阶段环境隔离**：若有 `apt_packages`，按清单生成并缓存本地项目依赖镜像层；随后编译、fuzz、回放全部在 **`--network none`、非 root、只读根、`--cap-drop ALL`、`no-new-privileges`、固定 seccomp profile、CPU/内存/PID 上限** 的一次性容器中执行。
3. **纯净双版本重编与参数校验**：丢弃探索容器，从 `intake/repo.bundle` 重新导出 `vulnerable` / `fixed` 两棵纯净源码树重编，核对双版本编译参数一致。
4. **六次回放 + 插件化差分 Oracle**：支持 `ASan`、`UBSan`、`TSan`、`SIGSEGV/SIGABRT/Assertion`、`Timeout DoS 差分`；要求崩溃栈归因帧落在目标项目源码内（不能停在 `harness.*`），且“缺陷版 2/2 稳定触发 + 修复版 2/2 清洁退出 + `normal` 对照双版一致”才判 `REPRODUCED`。
5. **轻量离线证据包（~10 类文件）**：`manifest.json`、`report.json`、`report.md`、`candidate.json`、`agent_audit.json`、`advisory.json`、`build/{vulnerable,fixed}/`、`replay/{vulnerable,fixed}/`。

---

## 3. 分阶段执行路线

### Phase 0：极简建仓与底座移植（0.5–1 天）
- [x] 初始化独立 Git 仓库与零运行时依赖项目配置（`pyproject.toml`、`uv`、`ruff`、`mypy`、`pytest`）。
- [x] 移植核心底层无包袱模块：`jsonutil.py`、`git_bundle.py`、`candidate.py`、`verify/asan.py`、`docker/seccomp-default.json` 及基础 CLI 骨架。
- [x] 准备 `docker/explore.Dockerfile`、`docker/verify-c.Dockerfile` 与初版 `skills/c-cpp-repro/` 模板，并跑通全部离线单测与静态检查。

### Phase 1：垂直打通「Claude Code 探索 → 无数据库轻量验真」标杆 M1（3–4 天）
- [ ] **最小 `intake` 命令**：支持 `--cve` + `--repo` + `--fix-commit`（默认 `vulnerable = fix^`），固化官方 `repo.bundle`、`fix.patch`、`advisory.json`、`intake.json`。
- [ ] **Stage 1 `ClaudeCodeDriver`**：抽象 `AgentDriver` 接口并实现 `ClaudeCodeDriver`，解析原生 JSON 输出与 transcript 生成 `agent_audit.json`。
- [ ] **Stage 2 轻量验真器核心（`verify` + `verify-bundle`）**：纯净源码导出 + 断网/非 root/seccomp 双版本重编 + 编译参数校验 + 六次回放 + ASan Oracle + 基础反作弊检查 + 轻量离线证据包。
- [ ] **外挂自检 `repro-tool check`**：供容器内 Claude Code 交卷前按 Stage 2 同口径自检。
- [ ] **标杆 M1**：`repro run --cve CVE-2019-13224 --repo https://github.com/kkos/oniguruma --fix-commit <sha>` 全自动输出 `REPRODUCED`，离线 `repro verify-bundle` 通过。

### Phase 2：补齐真实 C/C++ CVE 复现的 5 大核心能力（1.5–2 周）
- [ ] **① 双阶段依赖缓存与 `toolchain:v2`**：按 `apt_packages` 清单缓存项目依赖镜像层，执行期彻底断网；补全常见 C/C++ 工具链与老项目兼容 flags / OSS-Fuzz 配方参考。
- [ ] **② 分级执行入口（`L1 > L2 > L3` 优先复用）**：`L1` 自带 CLI / `fuzz/` target > `L2` 最小 C/C++ harness > `L3` 单容器本地回环 C/S。
- [ ] **③ 插件化差分 Oracle + 完备反作弊规则**：扩展 `UBSan` / `TSan` / `SIGSEGV·SIGABRT·Assertion` / `Timeout DoS 差分` 与完整静态/栈归因防作弊。
- [ ] **④ `llvm-cov` 路径到达探针 + 断网 libFuzzer 接力**：`repro-tool coverage` 反馈到达补丁函数情况；支持 `mode=guided` 接力 Stage 2 断网 libFuzzer。
- [ ] **⑤ 仅输入 CVE ID 自动解析（`repro ingest CVE-XXXX-YYYY`）**：OSV.dev → GHSA → CVEListV5 / NVD 消歧解析，歧义 fail-closed 并支持手动覆盖。
- [ ] **标杆 M2 & M3**：Make/Autotools 真实解析器 CVE；无预置 PoC 经 `coverage` 反馈或 Stage 2 libFuzzer 接力达成 `REPRODUCED`。

### Phase 3：真实 CVE 评测集驱动迭代与多语言/多引擎扩展（持续）
- [ ] 建立 15–30 个真实 C/C++ CVE 评测集，输出漏斗式评测报告（`repro eval`）：解析率 → 材料率 → 构建率 → 入口率 → 路径到达率 → 反作弊率 → 最终复现率 + 平均耗时与美元成本。
- [ ] 按需扩展 `OpenCodeDriver` 对比、Python/Go/Java `TargetRuntime` + `SKILL.md`、CodeQL / Ghidra MCP。
