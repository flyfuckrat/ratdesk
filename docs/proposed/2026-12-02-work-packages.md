# 工作包 · Rust 重写填充（WP1–WP7）

> 上游：[任务卡](2026-12-02-rust-rewrite.md) · [裁定](../DECISIONS.md) · 协议正典 [spec/protocol.md](../../spec/protocol.md)。
> 骨架已在 `takahashi-refac` 分支上：每个待填函数都写着 `unimplemented!("WPn：参 spec §x")`，
> 全仓 `rg 'unimplemented!\("WP3'` 这样搜就能列出某个工作包的全部填充点。

## 所有工人共同遵守

1. **先读**：仓根 `AGENTS.md` → 工作台 `AGENTS.md`（读不到就在报告里写「工作台未读到」）→ 本文件你的那一节
   → spec 里相关章节 → `pc/ratdesk.py` 中注释标注的行号。
2. **分支**：从 `takahashi-refac` 拉 `wp/<n>-<名字>`（例：`wp/1-proto`）。只在自己的分支上提交，**不推送、不合并**。
3. **接口**：骨架里的公开签名就是契约。可以加私有函数、私有模块；**改公开签名必须在报告里写明理由**，
   并在同一提交里修好所有调用点。
4. **测试**：
   - 自己工作包的 `#[ignore = "WPn 未实现"]` 测试，**只允许删掉 ignore 这一行**，断言一个字都不能改。
   - `spec/vectors/` 只读。觉得向量或 spec 错了 → 停下写报告，不要自己改。
   - 新写的测试要有独立真值（Python 参考实现、手算、spec），不能拿被测函数的输出当期望值。
5. **不加依赖**：只用 workspace 里已钉的依赖（platform 可以给 `windows`/`x11rb` 开 features）。需要新依赖就停下来问。
6. **骨架期的 allow**：做完后删掉所在 crate `lib.rs` 里的 `#![allow(unused_variables …)]`，clippy 仍须零告警。
7. **提交前**（每个提交都要满足）：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、
   `cargo test --workspace` 全绿。提交格式见 `AGENTS.md`「提交纪律」。
8. **止损**：同一个错误三次没解决，或 spec 和 Python 行为对不上又判断不了哪边是意图 → 停手，写报告。
9. **报告**（交给调度者）：做了什么 / 证据（命令和输出摘要）/ 改了哪些文件 / 改动的公开签名及理由 /
   没做完的项 / 发现的 spec〔未定〕。每项按四态标：✅ 实测 ⚠️ 只编译或没测 ❌ 没做 🚫 不做（附原因）。

## 依赖顺序

```
WP1 proto ──┬─> WP2 core 服务端 ──┬─> WP3 net + serve/relay ──> WP7 控制端 + CLI
            │                     └─> WP4 core 桌面 ──┬─> WP5 Windows 平台
            └─────────────────────────────────────────└─> WP6 X11 平台
```

WP1 必须先合入。WP2 合入之后，WP3 和 WP4 可以并行。

---

## WP1 · `ratdesk-proto`

- **输入**：`crates/ratdesk-proto/src/*` 里的桩函数；spec §1.1、§2、§4.1、§4.5、§5、§6.2、§7。
- **输出**：全部桩函数实现完毕；删掉 crate 级 allow。
- **完成判据**：删掉 `tests/vectors.rs`、`tests/wire_and_msg.rs` 里全部 12 个 ignore 之后，
  `cargo test -p ratdesk-proto` 全绿。
- **禁止**：在 proto 里做任何 I/O（只能用传进来的 `Read`/`Write`）；用 `unsafe`。
- **提示**：`proof_eq` 要常数时间（`hmac` crate 的 `verify_slice`，或手写异或累积）；
  `relay::read_line` 必须逐字节读。

## WP2 · `ratdesk-core` 服务端 + `RealFs` / `CliSystem`

- **输入**：core 的 `session` `tokens` `lockout` `resume` `ops` `data` `server` `platform::caps`；
  platform 的 `realfs.rs` `cli.rs`；spec §3–§5。
- **输出**：被控端的控制连接和全部数据连接（桌面两条连接除外，见 WP4）。
- **完成判据**：
  1. `tests/contracts.rs` 里标 WP2 的 ignore 删掉后全绿。
  2. 新增测试用内存双工管道（自己实现 `Conn`）和内存 `Fs`，覆盖：认证成功 / 失败 / 版本不一致 / 锁定；
     ls / cd / stat / mkdir(s) / del；put 分段并发 + 续传（sidecar 与 Python 互读）；get；batch_put / batch_get；
     speed；NX、RO 门控；`--root` 越界拒绝（含 `..` 和符号链接）。
  3. 认证测试的期望值取自 `spec/vectors/v2.json`。
- **禁止**：core 里直接调 `std::fs`、`std::net`、`std::process`（都走 trait）。

## WP3 · `ratdesk-net` + 二进制的 `serve` / `relay`

- **输入**：net 全部桩函数；`crates/ratdesk/src/main.rs`；spec §1、§7、§8。
- **先做**：按 py:1369 把 `known_hosts.json` 的格式整理进 spec §8（这是 spec 改动，单独一个 `docs(spec)` 提交）。
- **完成判据**（回环地址，都要贴命令和输出摘要）：
  1. `ratdesk serve --password X` 启动后，Python 控制端 `python pc/ratdesk.py 127.0.0.1 -p X -c "<cmd>"`
     能跑通 ls、put（≥100 MB，比对 sha256）、get、目录批量、speedtest。
  2. 证书复用：先用 Python 在一个临时 HOME 下生成证书，再让 Rust 用同一个数据目录启动，指纹一致。
  3. 中继三方测试：Rust 中继 + Rust 被控端 + Python 控制端；中继密码错误时被拒。
- **待决定**：socket 4 MiB 缓冲（见 `tls::tune` 文档）。WP3 先只设 NODELAY，报告里给出 Rust 与 Python 被控端的
  speed 吞吐对比，由调度者决定要不要批准 `socket2`。
- **禁止**：跳过 TLS 握手签名校验；证书已存在时重新生成。

## WP4 · `ratdesk-core` 桌面逻辑

- **输入**：`core/src/desktop/*`；spec §6；py:3278–3810。
- **完成判据**：`max_scale_rule` 的 ignore 删掉后通过；`changed_rects` 有单元测试（无变化、单瓦片、跨瓦片合并、边缘不足 64 px）；
  用假 `Capturer`/`Injector` 跑通 stream 与 input：stream 输出能被 `ratdesk_proto::desktop` 解码还原画面，
  input 的帧空间坐标换算、`paused` 丢弃、`ro` 忽略、`release` 松键都有测试。
- **核对**：spec §9「并发会话共享抓屏」的语义，结论写回 spec（单独的 `docs(spec)` 提交）。

## WP5 · Windows 平台

- **输入**：`platform/src/win.rs`、`detect()`；py 的 Windows 段（GDI、SendInput、剪贴板、光标、锁屏检测、PowerShell 截图）。
- **完成判据**：`android/run_check.bat 127.0.0.1 47777 <密码>` 连 Rust 被控端通过；真机手机控制一次并截图；
  给出 1080p 帧率和输入到画面延迟，和 v1.15 基线（29 fps、中位 33 ms）对比。**需要真机，先约调度者。**
- **规则**：每个 `unsafe` 块写 `// SAFETY:`；探测失败如实报 caps，不静默降级。

## WP6 · X11 平台

同 WP5，换成 Linux/X11 真机；VK → keysym 映射表照 py，整理进 spec §9 的对应项。

## WP7 · 控制端 + CLI

- **输入**：`core/src/client.rs`；二进制里的连接 / 交互命令；py 的 `Cli`（py:3894 起）和 `repl_once`。
- **先做**：核对 spec §9 的 nstreams / k 选择规则，结论写回 spec。
- **完成判据**：Rust CLI 连 **Python** 被控端，跑通与 WP3 相同的命令集；中断后再 put 能续传。
- **不含**：GUI（另开任务卡）。
