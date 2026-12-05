# Agent 笔记：操作参数照参考实现——`path` 必填不猜、0 按默认、错误文案与检查顺序逐项对齐

状态：已实现

## 先说结论

Rust 被控端处理控制连接的参数时，有几处默认值和参考实现 `pc/ratdesk.py` 不一致。最危险的是 `path`：PR 初版在缺失时补成空串（解析成会话当前目录），控制端漏发一个字段，`del` 就会去删整个会话目录。这一轮把所有拿参数的地方按参考实现逐项对齐：该必填的必填、该按默认值的按默认值、错误文案和控制端看到的一致、上限检查放在过滤之前、大小比对不经过有符号转换。

改 `crates/ratdesk-core/src/ops.rs` 的参数处理前先读本篇。参考实现的行为不是随手定的：它有 `a["path"]` 和 `a.get(k) or 默认值` 两种写法，前者缺失即拒绝，后者缺失和 0 都取默认值。

## 问题

- **`path` 缺失被猜成当前目录。** PR 初版用 `arg_str(args, "path", "")`，空串解析后就是 `cwd`。参考实现在 `stat`、`mkdir`、`mkdirs`、`del`、`put_file`、`put_end`、`put_batch`、`get_begin`、`get_file` 上写的是 `a["path"]`（py:732 起），缺键会抛 `KeyError`、回错误响应。前者会让 `del` 删掉整个会话目录。
- **显式的 0 被当成真实值。** 参考实现的 `timeout`、`mb` 写的是 `int(a.get("timeout") or 3600)`、`int(a.get("mb") or 256)`（py:867、py:1005）：0 是假值，按默认值处理。PR 初版把 0 当真实值，`exec` 的超时 0 秒会被夹到 1 秒之类。
- **路径不存在的文案对不上。** 参考实现的 `stat`、`get_begin` 先判存在性、回「不存在: <path>」（py:732、py:810），`del` 也是（py:750）；PR 初版直接抛底层 `NotFound`，控制端看到的是英文的系统错误。
- **上限检查的顺序错了。** 参考实现先数 `batch` 是否超过 20000，再看 `only`（py:830）。PR 初版先按 `only` 过滤再检查，带 `only` 就能绕过上限。
- **`put_end` 的大小比对有符号截断。** PR 初版把文件大小转成 `i64`、把「文件不存在」记作 -1，控制端发 `size = 2^64-1` 时会被截成 -1，和「文件不存在」相等，误删 sidecar。

## 决策

1. **必填参数用 `arg_required`。** 缺失或不是字符串就回 `{"ok":false,"error":"缺少参数: path"}`，不猜默认值。适用：`stat`、`mkdir`、`mkdirs`、`del`、`put_file`、`put_end`、`put_batch`、`get_begin`、`get_file`。只有 `ls`、`cd` 可以省略 `path`，默认 `.`（参考实现写的是 `a.get("path") or "."`，py:713、py:720）。
2. **「0 按默认值」用 `arg_u64_or_default`。** `exec` 的 `timeout`（默认 3600，上限 86400）和 `speed_begin` 的 `mb`（默认 256，上限 8192）走它；其他数值参数（`size`、`nstreams`）的 0 有各自的含义，不要套用。
3. **路径不存在时回参考实现的文案。** `stat`、`get_begin` 回 `不存在: <path>`；`get_file` 回 `不是文件: <path>`；`del` 的存在性判断同理。只在 `NotFound` 时换文案，其他错误照常上抛。
4. **`get_begin` 先查上限、再按 `only` 过滤。** 顺序和参考实现一致，`only` 不是绕过 20000 条上限的通道。
5. **`put_end` 用 `u64` 原始值比对。** 文件存在就用真实大小，不存在就是 `None`，不回 -1 再比较；响应里「不存在」才写 -1。不要为了复用旧的 `i64` 接口去转换。
6. **必填不等于非空。** `path: ""` 照样按当前目录解析（参考实现也是），`del` 带空 `path` 会删整个会话目录。这是两端的共同行为，写进了 `spec/protocol.md` §4.4 提醒控制端。

### 正确做法

- 新增拿 `path` 的操作：先想清楚参考实现写的是 `a["path"]` 还是 `a.get("path") or "."`，照抄语义。
- 需要「缺失或 0 都取默认」的数值参数：`arg_u64_or_default`。
- 路径存在性失败要换成中文文案时：用 `missing_as(&path, error)`，它只处理 `NotFound`。

### 不要这样做

- 用 `arg_str(args, "path", "")` 接必填路径：空串解析成当前目录，删除类操作会作用到整个会话目录。
- 把 `arg_u64_or_default` 用在 `size`、`nstreams` 上：它们的 0 有真实含义（0 字节文件、按自动分段）。
- 用 `i64` 中转 `u64` 的文件大小：`2^64-1` 会变成 -1，和「不存在」撞上。

## 考虑过的备选方案

### `path` 缺失时统一按当前目录处理

对控制端最宽容，老版本少发字段也能用。没采用：参考实现是拒绝的，宽容意味着两端行为分叉；而且 `del`、`put_file` 这类操作会对用户没指定的位置动手，猜错的代价远大于一条明确的错误。

### 错误文案保持英文系统错误（`NotFound`）

不用维护中文文案，错误里带更多系统信息。没采用：参考实现的中文文案是控制端和用户已经习惯的界面文字，两端同一操作应该给出同一种提示；`spec/protocol.md` 把文案列成了契约的一部分。

## 后果

- 收益：控制端漏发 `path` 时得到一个明确错误，而不是在错误的目录上执行；`exec timeout:0`、`speed mb:0` 与参考实现一致；`get_begin` 的上限无法被 `only` 绕过；`put_end` 不再把超大 `size` 误判成「文件不存在」。
- 代价：`ops.rs` 多了两个参数辅助函数；错误文案成为契约的一部分，改文案要同步 spec 和控制端预期。
- 需要重新评估的触发条件：参考实现把某个 `a["path"]` 改成可选，或控制端提出要「缺省按当前目录」的兼容行为。

## 验证

- `cargo test -p ratdesk-core --test server_wp2`：`operations_that_need_a_path_do_not_guess_one`（9 个操作 × 缺失 / null / 非字符串）、`missing_paths_are_reported_the_way_the_reference_does`、`too_many_small_files_are_rejected_even_with_only`、`put_end_does_not_mistake_a_huge_size_for_a_missing_file`、`zero_means_the_default_for_timeout_and_speed_size`。
- `node .agents/skills/stable-tests/scripts/verify-test-stability.mjs`

## 适用范围

- `crates/ratdesk-core/src/ops.rs`
- `crates/ratdesk-core/tests/server_wp2.rs`
- `spec/protocol.md`（§4.4）
