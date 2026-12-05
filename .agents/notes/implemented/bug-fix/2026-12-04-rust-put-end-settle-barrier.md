# Agent 笔记：`put_end` 先等在途的 `put` 数据连接写完再比对大小

状态：已实现

## 先说结论

控制端把文件段交给系统发送缓冲之后，马上就可以在控制连接上发 `put_end`（上传收尾）。这时候数据可能还在路上，或者被控端的数据连接线程还没写完盘。PR 初版的 `put_end` 立刻读文件大小，会把传完的文件误判成「大小不符」，并留下断点文件 `.lpart`。

现在定下来：每一条上传令牌带一份共享进度（已完成的分段、正在写这个文件的连接数）。`put_end` 等到「没有在途连接，且所有非空分段都已完成」再比对大小，总上限 30 s，5 s 没有进展也结束。改 `data.rs` 的上传分支或 `ops.rs` 的 `put_end` 时，必须保持「开始写盘前登记在途、结束后注销」的成对关系。

## 问题

- 上传是多条数据连接并发写的。控制端的发送调用一返回它就发 `put_end`，服务端这边分段可能还没落盘。
- `put_end` 读到偏小的大小，回给控制端的是「失败」；控制端于是重传或者报错，但其实文件马上就完整了。
- 等待不能没有上限：对端断线时，控制连接不能被一条永远不会到的数据连接挂死。

## 决策

1. **进度挂在令牌上。** `TokenRec::Put`（`crates/ratdesk-core/src/tokens.rs`）持有一个 `PutSettle`（`crates/ratdesk-core/src/settle.rs`），数据连接和控制连接共用它。
2. **在途计数成对登记。** `data.rs` 的上传分支在写盘之前 `settle.enter()`，写完之后**无论成败**都要 `settle.leave(...)`。少一次 `leave`，`put_end` 就会白等到上限。
3. **只有完整收到的非空段才算完成。** 完成的段在 `leave` 里登记，并在同一把锁内写 sidecar（断点文件）。在锁内写是为了让 sidecar 和内存里的进度一致：两条连接同时结束时，不会把旧的进度写回去。传了一半断掉的段不记，续传时整段重传。
4. **等待节奏和参考实现一致。** `PutSettle::wait_settled`：有在途连接或有新完成的段，每轮最多等 1 s；否则每轮最多等 0.5 s，空闲累计 5 s 就结束；总上限 30 s。到头不报错，按当时的大小比对，成功与否由 `put_end` 的调用结果决定。
5. **怎么找到令牌。** `put_end` 带 `token` 就按 token 找；不带时用 `Tokens::find_put_by_path` 按路径找最近一次上传的令牌，Windows 上不区分大小写（没设 `--root` 时路径只做词法规范化，大小写还是控制端发来的写法）。`put_end` 不消费令牌，重复调用无害。
6. **一起定下来的传输细节。**
   - 数据连接的读写超时是 600 s（`data::DATA_TIMEOUT`），同参考实现。握手期的 30 s 对慢链路上的大文件段太短。
   - `get_file`、`put_file` 的 `nstreams` 缺省或为 0 时按 `auto_streams(size)` 分段；续传优先用 sidecar 里记的分段数。
   - `put_file` 先创建父目录，同参考实现。

### 正确做法

- 新增一种会写上传文件的路径：先 `enter()`，用 `leave` 包住整个写盘过程，结果用 `Result` 传出来决定这一段算不算完成。
- 测试这个时序：用钩子把数据连接卡在「打开文件」这一步，再发 `put_end`，断言它不提前回包（见 `server_wp2.rs` 的 `put_end_waits_for_in_flight_segments`）。

### 不要这样做

- 在 `put_end` 里用固定延迟（比如先睡 1 s）：慢盘或大段时不够用，快的时候白白拖慢，也没有上限语义。
- 在 `leave` 之外的地方写 sidecar。
- 把「已经读了多少字节」当成完成依据；完成的单位是「一整段」。

## 考虑过的备选方案

### 由控制端负责：等所有数据连接结束再发 `put_end`

被控端不需要任何状态。没采用：线路上的 `put` 数据连接是「无回应」的，控制端没有办法确认服务端已经写完；要加确认就得改协议，三端同步。参考实现已经选定由被控端等待。

### 数据连接写完后各发一条确认，`put_end` 数确认

比按分段登记更精确。没采用：同样要改线路；而「分段」本来就是要对齐的单位，按它登记已经够用。

## 后果

- 收益：传完的文件不再被误判为失败；对端断线时最多多等几秒。
- 代价：每条上传令牌多一把锁和一个条件变量；`data.rs` 的上传分支和 `ops.rs` 的 `put_end` 之间有了一层隐式约定（成对的 `enter` / `leave`）。
- 需要重新评估的触发条件：线路给 `put` 数据连接加了确认；或者上传改成单连接串行，不再有在途并发的可能。

## 验证

- `cargo test -p ratdesk-core --lib settle`：等待节奏的四个单元测试（在途时等待、空闲到头、全部到齐即返回、只记完整段）。
- `cargo test -p ratdesk-core --test server_wp2`：`put_end_waits_for_in_flight_segments`、`put_get_and_resume`、`resume_keeps_the_stream_count_recorded_in_the_sidecar`、`stream_count_falls_back_to_auto_when_zero`。
- 与参考实现互操作的续传结果见 `docs/STATE_2026-12-04.md`。

## 适用范围

- `crates/ratdesk-core/src/data.rs`
- `crates/ratdesk-core/src/settle.rs`
- `crates/ratdesk-core/src/tokens.rs`
- `crates/ratdesk-core/src/ops.rs`
- `crates/ratdesk-core/tests/server_wp2.rs`
- `spec/protocol.md`
