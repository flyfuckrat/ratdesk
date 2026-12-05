# Agent 笔记：Rust 被控端的只读门控与 caps——只读是「可看不可控」，caps 不夸大能力

状态：已实现

## 先说结论

被控端有 `--read-only`（只读）和 `--no-exec`（纯文件模式）两个启动开关。PR 初版的只读只拦文件写入，`exec` 照常可用——能执行命令就什么都能改，等于没有只读；`info` 返回的能力清单（`caps`，控制端据此把不能用的按钮置灰）里 `exec`、`msg` 恒为 true，也不反映这两个开关。

现在定下来：只读模式同时拒绝 `exec`、`clip_set`、`msg`；`caps` 增加 `read_only`、`no_exec`、`clip_write`，并按开关如实取值。以后新增任何能改动被控端的操作，必须同时登记门控、更新 `caps`，否则只读模式会被新操作绕过。这几项与已合并的参考实现 v1.18.1 不同，对齐的是主仓库待合并的审计修复，登记在 `spec/protocol.md` 的 §0.2。

## 问题

- 用户用 `--read-only` 把机器共享给别人看，期望对方不能改动机器。只读下还能 `exec`，这个期望就不成立。
- 控制端（Python GUI、Android）按 `caps` 决定哪些入口可点。`caps` 恒为 true 时，用户要点了才看到「操作已禁用」。
- 被控端以 `--read-only` 启动时，远程桌面会话也应保持只读；控制端发来的「切换为可操作」消息不能把它解除。这一条落在 WP4 的输入循环上，但状态要在这里定下来。

## 决策

1. **门控清单是唯一真源。** `crates/ratdesk-core/src/ops.rs` 里：
   - `NOEXEC_OPS`：`exec screen msg clip_get clip_set desktop desktop_begin`（不变）。
   - `READONLY_OPS`：`put_file put_batch mkdir mkdirs del exec clip_set msg`。

   判据：这个操作会不会改变被控端的文件、剪贴板、屏幕内容或进程？会，就加进 `READONLY_OPS`。没加的后果是只读模式对这个操作不设防。

2. **门控在 `dispatch` 最前面统一做**，先于未知 op 的判断。文案固定：「被控端为只读模式(--read-only)，该写入/控制操作已禁用」。不要在各个 `op_*` 函数里各自判断 `ctx.config.read_only`，那会漏。

3. **`caps` 只有一个来源。** `Platform::caps(read_only, no_exec)`（`crates/ratdesk-core/src/platform.rs`）按下表取值，平台能力和启动开关分开叠加：

   | 键 | 取值 |
   |---|---|
   | `platform` | `win` / `x11` / `cli` |
   | `desktop`、`screen` | 有抓屏器，且不是 `--no-exec` |
   | `clip` | 有剪贴板，且不是 `--no-exec` |
   | `exec` | 两个开关都没开 |
   | `clip_write` | `clip` 为 true，且两个开关都没开 |
   | `msg` | `desktop` 为 true，且两个开关都没开 |
   | `read_only`、`no_exec` | 原样回显开关 |

4. **新增的键向后兼容。** `ratdesk-proto` 的 `Caps` 给 `clip_write`、`read_only`、`no_exec` 加了 `#[serde(default)]`；旧向量（参考实现 v1.15 的 `caps`）照样能解析。

5. **桌面会话继承只读。** `desktop_begin` 把 `force_ro = --read-only` 写进会话状态（`crates/ratdesk-core/src/desktop/mod.rs`）。WP4 实现输入循环时，`force_ro` 为 true 就忽略一切注入，控制端的 `view` 消息不能解除它。

6. **`screen`、`clip_get` 不进只读清单。** 它们只读取信息（截屏、读剪贴板），不改动被控端；只读的本意是「可看」。

### 正确做法

- 新增一个控制类操作：在 `READONLY_OPS`、必要时在 `NOEXEC_OPS` 登记；如果它对应 `caps` 里的一个键，同步改 `Platform::caps`。
- 测试里用 `make_ctx(..., no_exec, read_only)` 起不同开关的被控端，断言被拒绝和 `caps` 取值（见 `server_wp2.rs` 的 `read_only_blocks_writes_and_control`）。

### 不要这样做

- 只拦 `put_file` 这类「名字里带写」的操作，漏掉 `exec`。
- 让 `caps` 的某个键在开关打开时仍然报 true，「反正服务端会拒绝」。
- 在 `op_exec` 之类的函数内部再写一遍开关判断。

## 考虑过的备选方案

### 保持和 v1.18.1 一致，等审计修复合并后再改

任何时刻 Rust 都和已合并的参考实现完全一致，spec 不用记偏离。没采用：这个 PR 自身就要带着只读模式交付，留着 `exec` 是一个已知的洞；而且新语义在主仓库已经定下来了，并行实现不会返工。

### `caps` 保持恒 true，由控制端根据报错自己处理

不用动 `ratdesk-proto`。没采用：用户必须先点了才知道不行；Android 和 Python GUI 都已经按 `caps` 设计置灰逻辑。

### 用「操作类别」表（读 / 写 / 控制）代替两张清单

新增操作只标一次类别。没采用：现在只有两张固定清单，改成类别表的收益小于可读性的损失；操作数量明显增长之后再考虑。

## 后果

- 收益：只读模式下没有办法改动被控端；控制端能提前把不可用的入口置灰。
- 代价：与已合并的参考实现 v1.18.1 不一致，spec 要维护一份偏离清单，等审计修复合并后再对齐说法。
- 需要重新评估的触发条件：主仓库的审计修复合并（届时把 spec §0.2 的这几行改成正文）；新增需要「只读但允许执行」之类更细策略的需求。

## 验证

- `cargo test -p ratdesk-core --test server_wp2`：`read_only_blocks_writes_and_control`、`caps_follow_the_no_exec_and_read_only_switches`、`speed_and_gates`。
- `--read-only` 启动被控端，用参考实现的 Python 控制端发 `exec`，应被拒绝；结果见 `docs/STATE_2026-12-04.md`。

## 适用范围

- `crates/ratdesk-core/src/ops.rs`
- `crates/ratdesk-core/src/platform.rs`
- `crates/ratdesk-proto/src/msg.rs`
- `crates/ratdesk-core/src/desktop/mod.rs`
- `crates/ratdesk-core/tests/server_wp2.rs`
- `spec/protocol.md`
