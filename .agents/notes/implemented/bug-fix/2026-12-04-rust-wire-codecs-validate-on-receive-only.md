# Agent 笔记：线路编解码只在接收方向校验——发送照原样，接收先查上界

状态：已实现

## 先说结论

批量传输的条目头里是文件名，帧流的数据块头里是长度字段。PR 初版在这两处的校验放错了方向：发送批量条目时用接收规则改写文件名（`\` 换成 `/`、拒绝含 `:` 的名字），接收数据块时不查解压后长度的上界。前者会让类 Unix 上含 `:`、`\` 的合法文件名整批下载失败；后者让对端可以用一个声明值骗出 512 MiB 以上的内存分配。

这一轮定下：**发送方向照原样写出，不校验、不改写；接收方向先查上界再分配、再解压，越界直接拒绝。** 校验规则属于接收方，不属于发送方。

## 问题

- **发送批量条目时按接收规则改写。** `batch::write_entry_header` 先 `validate_rel` 再 `join("/")`。类 Unix 上文件名里带 `:`、`\` 是合法的（`12:30.txt`、`a\b.txt`），参考实现原样发送（py:1117）；被控端一改写，清单里的名字和线上的名字对不上，控制端按改写后的名字收文件，整批下载失败。Windows 上这些名字本来就建不出来，这条规则只伤类 Unix。
- **接收数据块不查上界。** `decode_chunk` 用声明值 `raw_len` 做 `Vec::with_capacity(raw_len.min(1 MiB))` 和 `take(raw_len + 1)`，但没拒绝过大的 `raw_len`。参考实现限制单块解压后不超过 512 MiB（py:5927）；不查的话，一个 8 字节的块头就能让被控端朝 4 GiB 的分配走过去。
- **没有畸形输入的负路径测试。** 帧头、块头、批量条目头的校验写了，但没有用例证明畸形输入会被拒绝，改坏了不会被发现。

## 决策

1. **`write_entry_header` 不校验、不改写 `rel`。** 只做 `u32` 长度转换，名字按字节原样写出。`validate_rel` 只留给接收方向（`get_begin` 的清单由被控端自己产生，接收方按 `safe_join` 规则处理）。
2. **`decode_chunk` 先查 `raw_len` 上界。** 新增 `CHUNK_RAW_MAX = 512 << 20`（同参考实现），超过就回 `ProtoError::TooLarge`，在分配和解压之前。检查位置放在读完 8 字节块头之后、`payload.len()` 校验之前也可以，但**必须在 `with_capacity`/`take` 之前**。
3. **接收方向的校验一条不少。** 批量条目头：名长 ≤ `REL_MAX`（4096）、必须是 UTF-8、读到一半断开回 `Closed`；帧头：首字节 `0x02`、长度与 `nrect` 相符、`raw_total` 等于矩形面积之和；块头：`comp_len` 与实际负载相符、解压后长度等于 `raw_len`。
4. **每类畸形都有测试。** `wire_and_msg.rs` 里按「太短 / 标记错 / 长度不符 / 长度超限 / 非 UTF-8 / 解压长度不符」分组，发送方向的「原样」也有一条正向测试（含 `:`、`\`、`C:/x` 等名字）。

### 正确做法

- 发送路径：把自己掌握的数据原样编码，编码失败只可能是长度转换这类本地问题。
- 接收路径：先看长度字段、再分配、最后解码；每个长度字段都要有上界。
- 新增字段或新的块类型：同时加「刚好合法」和「超界」两个用例。

### 不要这样做

- 在 `write_entry_header` 里调用 `validate_rel`：它会把合法文件名改成另一种样子，或让整批发送失败。
- 用 `raw_len.min(某个常数)` 悄悄截断代替拒绝：截断后解压长度必然对不上，错误信息会指向错误的方向。
- 只在 `decode_chunk` 的调用方查上界：这个函数是公开的，调用方不止一个。

## 考虑过的备选方案

### 发送时校验、接收时放宽

让发送方保证「线上只有规范名字」。没采用：参考实现是原样发送，校验会让合法文件名传不过去；规范化的职责在使用名字的那一端（接收方拼路径时）。

### 用 `take(raw_len + 1)` 加长度比对代替显式上界

现有代码已经这么做，能防「解压出超过声明长度」的炸弹。没采用它替代上界检查：`take` 的上限本身就是攻击者给的 `raw_len`，声明 3 GiB 时照样会一路解压到 3 GiB；必须先拒绝过大的声明值。

## 后果

- 收益：类 Unix 上含 `:`、`\` 的文件名可以整批下载；畸形块头在分配前被拒绝；畸形帧头、块头、条目头有负路径测试兜底。
- 代价：`write_entry_header` 的调用方要自己保证 `rel` 是想要的线上名字（当前唯一的调用方是 `get_begin` 的清单，它产生的是相对路径）。
- 需要重新评估的触发条件：参考实现调整 `CHUNK_RAW_MAX`；控制端提出需要在线上对文件名做统一规范化。

## 验证

- `cargo test -p ratdesk-proto --test wire_and_msg`：`batch_entry_headers_are_sent_verbatim`、`malformed_batch_entry_headers_are_rejected`、`malformed_frame_headers_are_rejected`、`malformed_chunks_are_rejected`（含 `raw_len` 超上界）。
- `cargo test -p ratdesk-core --test server_wp2`：`batch_put_and_get` 等批量路径回归。
- `node .agents/skills/stable-tests/scripts/verify-test-stability.mjs`

## 适用范围

- `crates/ratdesk-proto/src/batch.rs`
- `crates/ratdesk-proto/src/desktop.rs`
- `crates/ratdesk-proto/tests/wire_and_msg.rs`
- `crates/ratdesk-core/src/ops.rs`（`get_begin` 的清单来源）
