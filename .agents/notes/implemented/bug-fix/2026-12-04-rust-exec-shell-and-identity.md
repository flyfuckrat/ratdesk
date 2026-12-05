# Agent 笔记：`exec` 把命令串原样交给系统 shell，输出按代码页解码，主机名与用户名走系统接口

状态：已实现

## 先说结论

Rust 被控端的 `exec`（`crates/ratdesk-platform/src/cli.rs` 的 `CliSystem`）初版有三处和参考实现 `pc/ratdesk.py` 不一致：整条命令被当作「一个参数」传给 `cmd`，引号被转义，带引号的命令全部失效；子进程输出只按 UTF-8 解码，中文 Windows 上系统命令里的中文全变成替换符；主机名、用户名只读环境变量，服务进程里拿到的是 `unknown`。

现在定下来三条：命令串不经任何转义，原样交给 `cmd /C`（Windows）或 `sh -c`（类 Unix）；输出按参考实现的顺序依次尝试代码页；主机名、用户名优先走系统接口。改 `cli.rs`、`locale.rs`、`identity.rs` 之前先读本篇。

## 问题

- **引号被改坏。** 标准库的 `Command::arg` 按 C 运行库的规则给参数加引号和反斜杠，`cmd.exe` 不认这套规则。`dir "C:\Program Files" /b` 传过去变成了 `dir \"C:\Program Files\" /b`，直接报错；控制端常把整条命令再包一层 `cmd /c "…"`，同样失效。
- **中文乱码。** `cmd` 类工具的输出是系统代码页（中文 Windows 上是 GBK），只按 UTF-8 解码会得到替换符。
- **服务进程里没有环境变量。** Windows 服务、systemd、cron 启动的进程常常没有 `COMPUTERNAME`、`USERNAME`，握手响应里的 `host`、`user` 就成了 `unknown`。

## 决策

1. **命令串原样传递。** Windows 上用 `Command::new("cmd").arg("/C").raw_arg(cmd)`；`raw_arg` 不做任何转义。类 Unix 上是 `sh -c <cmd>`，本来就没有这个问题。不要为了让某个参数「看起来安全」去改写用户发来的命令串——执行任意命令就是 `exec` 的功能，限制它的是 `--no-exec` 和 `--read-only` 开关。
2. **解码顺序对齐参考实现。** `ratdesk_platform::locale::decode_command_output`：先严格按 UTF-8（git 一类工具的输出）；失败后依次尝试 GBK（代码页 936）、系统 ANSI 代码页、系统 OEM 代码页；最后退到 latin-1（对任何字节都成立，不会出替换符）。Windows 上用系统的 `MultiByteToWideChar` 并带 `MB_ERR_INVALID_CHARS`，这样不合法的字节序列才算失败、才会试下一个代码页；标准库不带编码表，不引入第三方的。类 Unix 平台只有 UTF-8 和 latin-1 两档。
3. **身份信息走系统接口。** `ratdesk_platform::identity`：Windows 用 `GetComputerNameW`、`GetUserNameW`；Linux 读 `/proc/sys/kernel/hostname`，并经 `/proc/self/status` 里的 Uid 查 `/etc/passwd`。都取不到才退回环境变量，再不行是 `unknown`。`System` trait 的默认实现仍然是读环境变量，只给没有平台实现的测试替身用。
4. **平台实现覆盖 `host_name` / `user_name`。** `CliSystem` 覆盖了这两个方法；以后 Windows、X11 的 `System` 实现也要覆盖，不要依赖默认实现。
5. **超时与退出码照参考实现（py:867–886）。** `exec` 超时时杀子进程，回 `code:-1`：`out` 是超时前已经产出的 stdout（不能丢），`err` 是 `TIMEOUT after <N>s` 紧接着原 stderr、中间不加换行。类 Unix 上被信号终止时 `code` 是负的信号号（`ExitStatusExt::signal`，同 Python 的 `returncode`）；取不到退出码才是 -1。`timeout` 写的是 `int(a.get("timeout") or 3600)`：缺省和显式的 0 都按 3600，不是「0 = 不限」。`GetUserNameW` 的缓冲是 `UNLEN + 1`（256 + 结尾 NUL），只给 256 时正好差一位。

### 正确做法

- 测试 `exec` 用真实的 shell：带引号的 `echo`、带空格的路径、`cmd /c "…"` 嵌套（见 `crates/ratdesk-platform/tests/cli_exec.rs`）。
- 需要按某个代码页解码时调用 `locale::decode_code_page`，不要自己查表。

### 不要这样做

- 用 `Command::arg(cmd)` 把整条命令交给 `cmd`。
- 在解码里用「有替换符就算成功」的宽松解码：那样永远不会落到下一个代码页。
- 在业务代码里直接读 `COMPUTERNAME`、`USERNAME`。

## 考虑过的备选方案

### 自己拆分命令串里的引号，再逐个参数传给 `cmd`

可以避开 `raw_arg`。没采用：`cmd` 的引号规则和 C 运行库不一样，自己解析就是重新实现 `cmd` 的一部分，迟早和真实行为不一致；参考实现也是整串交给 shell（`shell=True`）。

### 引入编码转换的第三方 crate

能覆盖更多代码页，跨平台行为一致。没采用：参考实现解码顺序里的编码（UTF-8、GBK、locale）在 Windows 上系统接口都有；依赖清单需要另行批准，收益不足以抵掉它。

### 主机名用 `hostname` 命令、用户名用 `whoami`

跨平台一致。没采用：握手响应里要用这两个值，为它们各起一个子进程太重，也多了一个可能缺失的外部命令。

## 后果

- 收益：带引号的命令和参考实现行为一致；中文 Windows 上命令输出不再乱码；服务进程里握手响应的 `host`、`user` 是真实值。
- 代价：`ratdesk-platform` 多了对 `windows` crate 两个特性（`Win32_Globalization`、`Win32_System_WindowsProgramming`）的依赖，`Cargo.lock` 相应多出 `windows` 家族的包；解码结果取决于系统装了哪些代码页。
- 需要重新评估的触发条件：参考实现改了 `_decode_out` 的尝试顺序；需要在没有 GBK 代码页的精简版 Windows 上保证中文输出可读。

## 验证

- `cargo test -p ratdesk-platform`：`cli_exec.rs`（真实 shell，含 `timeout_keeps_the_output_produced_before_it` 与类 Unix 的 `signal_exit_code_is_negative`）、`locale.rs` 与 `identity.rs` 的单元测试。
- `cargo test -p ratdesk-core --test server_wp2`：`zero_means_the_default_for_timeout_and_speed_size`。
- 用参考实现的 Python 控制端连接 Rust 被控端执行带引号、带中文输出的命令；结果见 `docs/STATE_2026-12-04.md`。

## 适用范围

- `crates/ratdesk-platform/src/cli.rs`
- `crates/ratdesk-platform/src/locale.rs`
- `crates/ratdesk-platform/src/identity.rs`
- `crates/ratdesk-core/src/platform.rs`
- `crates/ratdesk-platform/tests/cli_exec.rs`
