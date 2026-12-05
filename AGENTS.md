# RatDesk · 本仓入口

本文件适用于整个仓库，供在此项目中工作的 AI 编码助手与开发者阅读。
开始任何开发任务前，先按下方「任务路由」按需加载对应规范 Skill，**不在本文件重复复制各 Skill 正文**，避免多处规则漂移。
本文件是自包含的：仓库里用到的规则都写在仓库里（本文件、各 Skill、决策笔记），不依赖任何人机器上的个人目录或别的仓库。

## 仓库概览

- `pc/`：Windows / Linux（X11）双平台被控端与控制端，核心为单文件 [pc/ratdesk.py](pc/ratdesk.py)（纯 Python 3.8+ 标准库）。
- `android/`：纯 Kotlin 安卓控制端（`android/app/` 界面层 + `android/protocol/` 协议与自测层），与 PC 端逐字节兼容 `PROTO_VER = 2`。
- Rust 重写（`Cargo.toml`、`crates/`）：与 Python/Android 共线路协议，目标是在等价后替换 `pc/ratdesk.py`；在独立的功能分支上推进，合并之前不影响 `main` 上的 Python / Android。

## 任务路由

- **创建、迁移、更新或审查架构决策笔记（`.agents/notes/`）**：先读 [agent-notes](.agents/skills/agent-notes/SKILL.md)
- **记录、检索、回写缺陷台账或轮次测试索引（`docs/bug-records/`）**：先读 [bug-record](.agents/skills/bug-record/SKILL.md)
- **提交 PR 前代码自审或独立审查 diff / 分支**：先读 [code-review](.agents/skills/code-review/SKILL.md)
- **分支选择、原子提交、安全推送、worktree 隔离与 PR 交付**：先读 [git-workflow](.agents/skills/git-workflow/SKILL.md)
- **编写开发计划、开发日志、协议文档与文档链接体检**：先读 [project-docs](.agents/skills/project-docs/SKILL.md)
- **起草面向用户的版本发版说明与发布前校验（`docs/releases`）**：先读 [release-notes](.agents/skills/release-notes/SKILL.md)
- **编写或审查测试代码、异步/并发测试稳定性与静态扫描**：先读 [stable-tests](.agents/skills/stable-tests/SKILL.md)

> 改代码前先按关键词检索 `.agents/notes/implemented/` 中与当前模块相关的决策笔记（不要全文通读）。
> 若本次改动包含明显架构/产品取舍、被否方案或长期约束（含防回归缺陷修复），须在宣布完成前同步新增或更新对应决策笔记。

## 真源

- **线路协议**：[spec/protocol.md](spec/protocol.md)。各端不共享实现，只共享 spec；改协议先改 spec。
- **参考实现**：`pc/ratdesk.py`。Rust 重写达到等价之前，它是行为真值，不删、不改。
  spec 和它冲突时以它为准，并且先修 spec；已经知道的差距和有意偏离记在 spec 的「§0 · 基线与已知差异」，不要另起一处。
- **在途任务**：[docs/proposed/](docs/proposed/)。
- **黄金向量**：`spec/vectors/v2.json`，由 `python -I spec/vectors/gen_vectors.py` 从 `ratdesk.py` 生成。
  这是只读夹具：测试红了只修实现，不改向量；向量错了先改 spec 或生成脚本，再重新生成。

## 兼容底线

- 线路和现有 Android 端（`android/`）逐字节兼容；`PROTO_VER` 只能随 spec 一起改。
- `~/.ratdesk/` 下的证书、`known_hosts.json`、`hosts.json`、`.lpart` 都是持久化契约：
  重写必须能直接读，证书**不得重新生成**（重新生成会让指纹和目标机 ID 都变掉）。

## Rust 部分

- 除 `ratdesk-platform` 外，所有 crate 都 `#![forbid(unsafe_code)]`；`ratdesk-platform` 里每个 `unsafe` 块都要带 `// SAFETY:` 说明。
- 提交前：`cargo fmt --check`、`cargo clippy --workspace -- -D warnings`、`cargo test --workspace`。
- 被控端的行为语义有意偏离参考实现的地方，以及防回归约束，记在决策笔记里，改之前先读：
  [文件系统与路径语义](.agents/notes/implemented/bug-fix/2026-12-04-rust-controlled-end-fs-semantics.md)、
  [只读门控与 caps](.agents/notes/implemented/bug-fix/2026-12-04-rust-read-only-gating-and-caps.md)、
  [不发 TLS 会话票据](.agents/notes/implemented/bug-fix/2026-12-04-rust-server-sends-no-tls-session-tickets.md)。
- Rust 被控端的行为改动，除了内存管道上的契约测试，还要用参考实现的 Python 控制端走一遍真实 TLS 的互操作回环；
  只测契约会漏掉传输层的问题（会话票据导致上传丢数据就是这样一个例子）。

## 全局红线

- **语言约定**：使用简体中文回复与编写项目文档；代码标识符、路径、命令与专业术语保留真实拼写。
- **诚实交付**：只有真实运行过的验证才能报告为「通过」；未运行的检查必须如实写明「未运行及原因」，不得猜测或省略。
- **PC 端零外部依赖**：`pc/ratdesk.py` 必须保持纯 Python 3.8+ 标准库单文件实现（系统集成优先通过标准库或 `ctypes` 调 Win32/X11 API），严禁引入第三方 Python 包；其他模块写通用工具能力前也先确认标准库或既有依赖是否已提供。
- **跨端协议逐字节兼容**：PC 端（`pc/ratdesk.py`）与 Android 端（`android/protocol/`）共用 `PROTO_VER = 2` 及帧空间坐标约定；凡涉及握手、认证、帧流编解码、输入事件、能力协商（`caps`）或中继协议改动，必须双端同步核对兼容性。
- **Android 路径与构建约定**：Windows 下 Android Gradle Plugin 拒绝非 ASCII 工程路径，统一使用 [android/build_apk.bat](android/build_apk.bat) 与 [android/run_check.bat](android/run_check.bat) 在 ASCII 临时目录构建或自测。
- **显式失败处理**：不吞异常、不用异常控制正常业务流；错误需带上下文处理或上抛，对外错误信息可执行且不泄露内部堆栈与敏感值。
- **敏感信息零入库**：严禁在代码、日志、测试夹具、文档、提交信息中写入真实连接密码、中继密码、私钥/证书、Token、公网/内网真实凭据或隐私数据。
- **进程与临时资源精准清理**：除非用户明确要求保留，本次任务中启动的任何本地被控端、中继、测试进程与临时目录，必须在任务结束前关闭并确认无残留；遵循 `ratdesk stop` 原则，只停止本次任务自己启动或核验确属 RatDesk 的进程，严禁按 `python.exe` 等通用进程名批量查杀。
- **Git 与 PR 授权边界**：
  - 本仓库采用单主干默认目标分支 `main`（主仓库为 `flyingsprialrat/ratdesk`，通过 fork 协作时推送前须核实来源仓与目标仓）。
  - 未经用户明确要求，不自动执行 `git commit` 或 `git push`；**新建 PR、重开 PR 或向已有开放 PR 推送新提交前，先向用户确认目标仓库、来源分支、目标分支与操作**。
  - 合并 PR、强推、改写已发布历史、打远程发布 tag 或发布线上 Release 均需另行明确授权。
- **冲突解决顺序**：用户当前明确请求 > 现行代码与自动化测试体现的约束 > 正式跨端协议契约（`PROTO_VER = 2`）与已落地决策笔记 > 未确认提案。

## 最小验证矩阵

日常开发按改动范围跑最小验证，准备发版/提审时按影响范围跑完整验证（未运行的项须如实说明原因）：

| 改动类型 | 最小验证命令 |
| :--- | :--- |
| 决策笔记（`.agents/notes/`） | `node .agents/skills/agent-notes/scripts/verify-agent-notes.mjs` |
| 文档与链接（`README.md`、`AGENTS.md`、`.agents/`、`docs/`、`.github/`） | `node .agents/skills/project-docs/scripts/check-docs-links.mjs` |
| 测试代码稳定性静态扫描（原版支持 TS/Java/Rust/Swift/Go；Python/Kotlin 测试按 `stable-tests` 红线人工自查） | `node .agents/skills/stable-tests/scripts/verify-test-stability.mjs` |
| PC 端语法检查（`pc/ratdesk.py`） | `python -m py_compile pc/ratdesk.py`（涉及画面/输入/拖拽回归时结合 `RATDESK_AUTOTEST_LOCAL=host:port:pw` 本地自连验证） |
| Rust workspace | `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` |
| Android 端构建（`android/`，需 JDK17 + Android SDK 34） | `android\build_apk.bat` |
| Android 协议自测（`android/protocol/`，需连接运行中的被控端） | `android\run_check.bat <ip> <port> <密码> [画质]` |

## 验证

- 互操作：Rust ↔ Python 两个方向都要跑；Android 用 `android/run_check.bat <ip> <port> <密码>`。
- 远程桌面改动要出真机截图，并给帧率 / 延迟数字（v1.15 基线：1080p 29 fps，输入到画面中位 33 ms）。

## 提交纪律

> 分支选择、安全推送、worktree 隔离和 PR 交付的完整流程见 [git-workflow](.agents/skills/git-workflow/SKILL.md)；下面只写提交本身的要求。

**分支**：Rust 重写在独立的功能分支上做，通过 PR 合入；合并之前不改动主仓库 `main` 的 Python / Android 现状。

**标题**：`<type>(<scope>): <中文摘要>`，摘要写做完的结果，不写「修改了 X」。

- type：`feat` `fix` `refactor` `perf` `test` `docs` `build` `chore` `style`，小写。
- 本仓 scope：`proto` `core` `platform` `net` `cli` `relay`（Rust crate 或功能）·
  `pc`（Python 端）· `android` · `spec`。只涉及一个子项目的小改动可以省略 scope。
- 破坏性变更在 type 后加 `!`，正文写影响和迁移办法；**改 `PROTO_VER` 一定算破坏性变更**。

**正文**：中文，每句以句号结尾；写清**为什么**（促成改动的 bug、实测数据、被否掉的方案）。
多项改动用 `-` 列要点；交叉引用写 `参 <doc> §<节>`。目标是一年后只看 `git log` 就能懂。

**粒度**：一个逻辑单元一次提交。判据：回滚它会不会连带回滚不该回滚的东西？会，就拆开。
按「必须一起编译 / 可以独立回滚」拆，不按文件数拆。新增或升级依赖单独一个提交，写清原因。

**提交前**：

1. `git status` + `git diff`，确认实际改了什么。
2. 只 `git add` 本次相关的文件，不用 `git add .`；核对暂存区没有混进无关的删除。
3. 撤掉本地调试用的路径覆盖、临时开关和 `[patch]`。
4. 跑相称的检查（Rust 部分见上文「Rust 部分」），不新增告警。

**边界**：**提交和推送都必须等用户明确指示**（见上文「Git 与 PR 授权边界」）；禁止 force-push、改写已推送历史和绕过 hooks；
tag 和 release 等指示。不建 `*_log.md` 这类流水账：历史看 `git log`，裁定看 `docs/DECISIONS.md`。
