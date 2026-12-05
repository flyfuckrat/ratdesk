# Agent 笔记：连接线程的底线——不 panic、不压爆栈、不无限等待

状态：已实现

## 先说结论

被控端每条连接一个线程，线程里发生的三件事都会让「一条连接」升级成「整个被控端不可用」：`expect` 触发的 panic、深目录递归压爆线程栈、没有期限的读写把线程永远挂住。这一轮把这三类都堵上：令牌签发改成返回 `io::Result`（随机数不可用时回错误响应，不 panic）、目录遍历改成显式栈的迭代实现（目录再深也不会压爆栈）、TLS 握手和拨号各环节都有了期限。改 `walk`、`Tokens::issue` 和网络侧超时前先读本篇。

## 问题

- **令牌签发会 panic。** `Tokens::issue` 里 `getrandom::fill(...).expect("系统随机数不可用")`。随机数源出问题时（容器、受限环境），`put_file`、`get_begin` 等操作会让连接线程直接 panic，控制端只看到连接断开。
- **目录遍历受线程栈限制。** PR 初版的 `walk` 是递归的，深度由目录树决定、由被控端决定不了。3000 层的目录树在 128 KiB 的栈上就会溢出；栈溢出中止的是整个进程，不是一条连接。实测同形状的递归实现每层约 800 字节，128 KiB 的栈约 160 层就溢出。
- **握手和对端不回数据的连接没有期限。** PR 初版监听线程接受 TCP 后直接 `complete_io` 做 TLS 握手，对端连上不说话就一直等；中继回拨 `dial_back` 同样没有读写期限。谁都能连几下把线程和套接字耗光。

## 决策

1. **令牌签发返回错误。** `Tokens::issue` 签名是 `io::Result<String>`；`getrandom` 失败时回 `系统随机数不可用: <原因>`，由操作层转成 `{"ok":false,...}`。`ops.rs` 里所有 `ctx.tokens.issue(...)` 调用点都用 `?`。不要恢复 `expect`：这是外部环境问题，不是程序错误。
2. **目录遍历用显式栈。** `ops::walk` 用一个 `Vec<WalkFrame>`（目录 + 未处理的条目迭代器）逐层推进：父目录先压回栈，子目录压在它上面，保证深度优先、访问顺序和递归版一致。以后加遍历功能也用这个栈，不要改回递归、也不要对目录链接递归（见 fs 语义笔记）。
3. **握手有期限。** `ratdesk-net` 的 `accept_tls(tcp, config, timeout)` 在握手前设读写超时；监听路径用 `HANDSHAKE_TIMEOUT = 30 s`（同参考实现 py:1346）。握手完成后连接交给 `server::handle_connection`，它会按阶段重设超时（首条消息 30 s、认证后 1800 s、数据连接 600 s），所以握手的 30 s 不会残留到会话里。
4. **拨号每一段都有期限。** `connect_bounded` 逐个地址用 `connect_timeout(DIAL_TIMEOUT = 15 s)`（同参考实现 `create_connection(timeout=15)`）；中继注册、回拨的握手读写也是 15 s；注册成功后要一直等 `dial` 通知，这时把读写期限清掉（`None`），否则空闲的注册连接会被 15 s 掐断。清期限的位置在 `register_once` 写完 hello 之后，不要提前。
5. **这些期限互不替代。** 握手期限只保护「握手完成」，会话期的期限由 `conn.set_timeout` 按阶段设置；给某一层加期限时，确认下一层会在合适的时候重设。

### 正确做法

- 新的重试、轮询、等待：要么有截止时间，要么能被关闭信号打断；不要写「一直等」。
- 递归处理外部数据（目录、链式结构）前先想栈：深度不可控就用显式栈。
- 系统随机数、文件句柄这类外部资源失败：返回错误，让调用方决定。

### 不要这样做

- 在连接线程里用 `expect`/`unwrap` 处理外部环境失败——panic 杀掉的是线程，控制端只看到断连，排查时没有任何上下文。
- 用「路径长度上限」之类的间接办法防目录成环或防深递归。
- 在注册连接上保留握手的 15 s 期限：空闲时中继不回包，连接会被当成失联反复重连。

## 考虑过的备选方案

### 目录遍历限制深度（例如 64 层）

改动最小，不碰遍历结构。没采用：限制深度会改变 `get_begin` 对合法深目录树的输出，参考实现没有这个限制；显式栈没有这个副作用，代价只是一次性改写。

### 把遍历放到独立的大栈线程里跑

可以让递归版继续用。没采用：每次 `get_begin` 多一个线程，栈大小仍然是个上限；显式栈把「深度」从资源约束里拿掉，更彻底。

## 后果

- 收益：随机数源异常时控制端得到明确错误；深目录树不会让被控端进程崩溃；TLS 握手、中继拨号、注册的全过程都有期限，半开连接不再堆积。
- 代价：`walk` 的实现比递归版长；`Tokens::issue` 的调用点都要处理错误。
- 需要重新评估的触发条件：参考实现给握手换了超时值；控制端提出需要「无限等待」的特定操作。

## 验证

- `cargo test -p ratdesk-core --lib`：`walk_does_not_recurse_into_the_thread_stack`（3000 层、128 KiB 线程栈；同形状的递归实现约 160 层就溢出，见问题一节）。
- `cargo test -p ratdesk-core --test server_wp2`、`--test contracts`：全部通过（`issue` 的调用点已改）。
- `cargo test -p ratdesk-net --test net_units`：`tls_handshake_gives_up_when_the_peer_stays_silent`（对端连上不说话，300 ms 的期限必须生效，且总耗时 < 5 s）。
- `node .agents/skills/stable-tests/scripts/verify-test-stability.mjs`

## 适用范围

- `crates/ratdesk-core/src/tokens.rs`
- `crates/ratdesk-core/src/ops.rs`
- `crates/ratdesk-net/src/tls.rs`
- `crates/ratdesk-net/src/dial.rs`
- `crates/ratdesk-net/src/listen.rs`
- `crates/ratdesk-net/src/relay.rs`
- `crates/ratdesk-core/tests/server_wp2.rs`
- `crates/ratdesk-net/tests/net_units.rs`
