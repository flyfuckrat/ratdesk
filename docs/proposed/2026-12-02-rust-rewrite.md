# 任务卡 · RatDesk Rust 重写

> 状态：**已确认**（2026-12-02，参 [DECISIONS](../DECISIONS.md) D3–D5）。协议正典：[spec/protocol.md](../../spec/protocol.md)。

## 目标

用纯 Rust 重写 PC 端（被控端 + 控制端 + 中继），做到**和 v1.15 行为等价、线路逐字节兼容**：

- 现有 Android 控制端不改一行就能连 Rust 被控端。
- Python 控制端和 Rust 被控端能互连；Rust 控制端和 Python 被控端也能互连（过渡期混用）。
- 老用户的 `~/.ratdesk/` 直接接管：证书指纹、目标机 ID、TOFU 记录、主机簿都不变。

**不在本卡范围**：DXGI、H.264/硬件编码、Wayland、协议 v3。这些是等价完成**之后**的独立任务卡，
它们要改 `PROTO_VER`，必须先改 spec。

## 真值（独立于 Rust 代码）

1. **参考实现**：`pc/ratdesk.py` v1.15（提交 `c76e614`）。等价完成之前它**不删、不改**。
2. **黄金向量**：用 Python 生成认证 HMAC、帧头编码、`split_ranges` 的输入和期望输出，
   提交到 `spec/vectors/`（只读夹具，Rust 测试只读不改）。
3. **互操作测试**：Rust ↔ Python 两个方向都要连真实进程跑全流程，跑在回环地址上。
4. **Android 自测**：`android/run_check.bat <ip> <port> <密码>` 连 Rust 被控端跑通。
5. **真机**：Windows 和 Linux/X11 各一台，手机控制一次，出截图。

## 架构（按工作台 08-工程原则）

```
crates/
  ratdesk-proto     纯协议：帧、JSON 消息类型、桌面帧编解码、认证密码学。
                    只依赖 Read/Write trait，不碰网络 / 文件 / OS。#![forbid(unsafe_code)]
  ratdesk-core      会话状态机、操作分派、令牌表、续传 sidecar、路径守卫。
                    文件系统和平台能力都走 trait 注入，测试用假实现。forbid(unsafe)
  ratdesk-platform  抓屏 / 键鼠注入 / 剪贴板 / 光标 / 锁屏状态（Windows GDI+SendInput，Linux X11+XTest）。
                    **全仓唯一允许 unsafe 的地方**，对外只暴露安全 trait。
                    惰性初始化 + 显式门控；能力缺失时响亮报错，并如实写进 caps，不静默降级
  ratdesk-net       TLS（自签名证书加载、TOFU 校验）、直连 / 中继传输、数据连接。forbid(unsafe)
  ratdesk           单二进制：serve / connect / relay / CLI。GUI 另开卡
```

- **Android 保持 Kotlin**，和 Rust 不共享实现、只共享 spec（08 §2）。
  这一点改掉我上一轮「Rust 核心编成 .so 给 Android 用」的建议。
- 并发模型：**同步线程**（`std::thread` + 阻塞 I/O），和 Python 结构一一对应，好对照、好调试。
  连接数是个位数，用不上 async 运行时。
- 工具链：`rust-toolchain.toml` 钉 1.95.0；依赖钉版本，升级单独提交。

## 依赖清单（需要你批准）

| crate | 用途 | 备注 |
|---|---|---|
| `serde` + `serde_json` | JSON 消息 | |
| `rustls` + `rustls-pemfile` | TLS、读现有 PKCS#1 证书 | 控制端用自定义 verifier 做 TOFU |
| `rcgen` | 首次运行生成证书 | 只在 `~/.ratdesk` 没有证书时用 |
| `flate2` | zlib | 默认 miniz_oxide 后端，纯 Rust |
| `sha2` `hmac` `pbkdf2` | 认证 | RustCrypto |
| `getrandom` | 随机数 | |
| `windows`（仅 Windows） | GDI / SendInput / 剪贴板 / DPAPI | 微软官方 |
| `x11rb`（仅 Linux） | XShm / XTest / 剪贴板 | 纯 Rust X11 |
| `clap` | 命令行 | 可选，也可以手写解析 |

## 里程碑与验收

| # | 内容 | 验收命令 / 证据 |
|---|---|---|
| M0 | workspace 骨架、toolchain、黄金向量生成脚本 | `cargo test --workspace`、`cargo clippy --workspace -- -D warnings` 零告警 |
| M1 | `ratdesk-proto`：帧、认证、消息、桌面帧编解码 | 黄金向量全部通过 |
| M2 | 被控端：控制连接 + 文件 / exec / info / speed / 续传 | Python 控制端连 Rust 被控端跑 ls/put/get/batch/续传/speed；校验 sha256 一致 |
| M3 | Windows 桌面被控端（GDI，和 Python 等价） | `run_check.bat` 通过 + 真机截图 + 帧率 / 延迟数字（对比 v1.15：29 fps、中位 33 ms） |
| M4 | Linux/X11 被控端 | 同 M3，Linux 真机 |
| M5 | Rust CLI 控制端 | 连 Python 被控端跑全流程 |
| M6 | 中继 + UPnP | 三方（控制端、中继、被控端）回环测试；中继密码错误时被拒 |
| M7 | GUI 控制端 | 另开卡（选型待定） |

每个里程碑一个或多个本地提交；**不推送**，等你指示。

## 止损

- 同一个错误三次没解决，或连续 3 个提交验收数字没变 → 停手，写报告。
- spec 和 Python 行为对不上、又判断不了哪边是意图 → 记进 spec 的〔未定〕，停下来问你。
- M3 帧率明显低于 Python（< 25 fps）→ 先做量测（抓屏 / 差分 / 压缩 / 发送分段计时），不盲目改实现。

## 已知问题（只记录，本卡不修）

- 经中继进来的连接，认证失败锁定都记在同一个 `"relay"` 键上：一个人连输 8 次错密码，
  所有中继用户都会被锁 30 s（py:1758、py:566）。
- 单条消息上限 PC 是 64 MiB、Kotlin 是 512 MiB，两端不一致。

Rust 端先**照搬现有行为**，修复另开卡，修之前先改 spec。
