# Agent 笔记：凭据与密钥不进日志——拒绝路径不回显原始串，Debug 输出一律脱敏

状态：已实现

## 先说结论

被控端和拨号器里有几类值本身就是凭据或可离线爆破的素材：连接密码、中继密码、用中继密码算出来的 HMAC、TLS 私钥。PR 初版有两处会把它们送进日志或调试输出：中继地址解析失败时打印原始 `--relay` 串（里面可能带着密码），以及几个带敏感字段的结构体直接 `derive(Debug)`。这一轮统一成两条：**错误和日志里只出现「是什么坏了」，不出现原始值**；**带凭据的结构体手写 `Debug`，敏感字段一律 `<redacted>`**。

改 `relay.rs` 的日志、给带凭据的结构体加 `Debug` 前先读本篇。

## 问题

- **中继地址解析失败直接回显。** `target_loop` 原先是 `eprintln!("中继地址格式错误: {relay_addr}")`，`relay_addr` 就是 `--relay host:port:password` 的原始串。格式错最常见的原因恰恰是密码里带了冒号，于是密码被原样写进日志/控制台。
- **结构体 `derive(Debug)` 把凭据带进任何调试输出。** `ServerConfig.password`（连接密码）、`ListenOptions.relay`（含中继密码）、`RelayDialer.relay_password`、`CertBundle.key_der`（TLS 私钥 DER）、中继握手的 `Hello.auth`（用中继密码算的 HMAC）。当前代码不一定打印它们，但 `{:?}` 是随手就会写的东西，日志、panic 信息、后续调试都会带上。
- **认证失败没有日志。** 参考实现会在中继认证失败时记一行带角色的日志（py:1657）；PR 初版静默拒绝，公网中继上的密码爆破没有痕迹。

## 决策

1. **拒绝路径只回「哪类值不合法」。** 中继地址解析失败打印固定文案：`中继地址格式错误：应为 host[:port[:密码]]，密码里不能有冒号`，不回显原始串、也不回显其中任何一段。`parse_relay` 的文档里写明「调用方不要把原始串打进日志」。
2. **认证失败日志只记角色。** `handle_relay` 认证不通过时打印 `中继: 认证失败 (<role>)`；不记 `auth` 值、不记会话内容。角色是 `target`/`client`/`dial`/`ping` 之一，足够定位问题。
3. **带凭据的结构体手写 `Debug`。** `ServerConfig`、`ListenOptions`、`RelayDialer`、`CertBundle`、中继握手的 `Hello`：敏感字段输出 `<redacted>`，其余字段照常。`CertBundle` 额外把 `cert_der` 打成字节长度，便于确认加载到的是哪份证书而不泄露内容。
4. **断言式测试防止回退。** 每个脱敏点都有单测：把敏感值放进结构体，`format!("{x:?}")` 不得包含它、且必须包含 `<redacted>`。以后给这些结构体加字段，测试会提醒你新字段是否也需要脱敏。
5. **日志与错误里的其他值同样遵守这条。** 新写的 `eprintln!`/错误文案不要拼原始凭据、Token、私钥、`--relay` 串；要标识对象就用角色、主机、端口、ID 这类非敏感值。

### 正确做法

- 需要打印带凭据的结构体：先手写 `Debug`，敏感字段用 `<redacted>`（参考 `ServerConfig` 的写法）。
- 拒绝原因要写清楚「格式应该是什么」，而不是「你发的是什么」。

### 不要这样做

- `#[derive(Debug)]` 直接加在含密码/私钥/令牌的结构体上。
- 在错误文案里拼 `--relay`、`known_hosts` 里的指纹以外的原始凭据。
- 为了「方便排查」把 `auth`、`password` 打进日志：日志会被收集、转存、发到聊天工具里。

## 考虑过的备选方案

### 只在「确定会打印」的地方避免输出

改动最少。没采用：`{:?}` 出现在哪里是随时间变化的，结构体自己保证脱敏才不依赖调用方记性；参考实现也没有依赖「小心使用」的做法。

### 把敏感字段包成 `Secret<String>` 类型，统一实现脱敏

类型上更彻底，编译期就防止误用。没采用：字段被读出的地方很多（认证、HMAC 计算、TLS 配置），包装类型要改一圈调用点；当前项目规模下手写 `Debug` 加断言测试已经够用。

## 后果

- 收益：日志、错误、调试输出里不再出现连接密码、中继密码、HMAC 或私钥；中继认证失败有可检索的日志行。
- 代价：五个结构体的 `Debug` 是手写的，加字段时要同步维护；脱敏测试多几个断言。
- 需要重新评估的触发条件：需要把结构体序列化进日志或遥测（那时要在序列化层再挡一次）。

## 验证

- `cargo test -p ratdesk-core --lib`：`server::tests::debug_output_never_shows_the_password`。
- `cargo test -p ratdesk-proto --test wire_and_msg`：`relay_hello_debug_output_never_shows_the_auth`。
- `cargo test -p ratdesk-net`：`listen::tests::debug_output_never_shows_the_relay_password`、`dial::tests::debug_output_never_shows_the_relay_password`、`net_units::debug_output_never_shows_the_private_key`。
- `node .agents/skills/stable-tests/scripts/verify-test-stability.mjs`

## 适用范围

- `crates/ratdesk-core/src/server.rs`
- `crates/ratdesk-net/src/listen.rs`
- `crates/ratdesk-net/src/dial.rs`
- `crates/ratdesk-net/src/relay.rs`
- `crates/ratdesk-net/src/cert.rs`
- `crates/ratdesk-proto/src/relay.rs`
- `crates/ratdesk-net/tests/net_units.rs`
- `crates/ratdesk-proto/tests/wire_and_msg.rs`
