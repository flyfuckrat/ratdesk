//! 抓屏、键鼠注入、剪贴板、光标、锁屏状态、exec / 截图 / 消息框、真实文件系统。
//! 实现 `ratdesk_core::platform` 与 `ratdesk_core::fs` 里的 trait。
//!
//! 全仓唯一允许 `unsafe` 的 crate：每个 `unsafe` 块必须带 `// SAFETY:` 注释，
//! 对外只暴露安全接口。初始化惰性 + 显式门控；能力缺失时对应字段为 `None`，
//! `caps` 如实上报，不静默降级（见 .agents/notes/implemented/bug-fix/2026-12-04-rust-read-only-gating-and-caps.md）。
//!
//! **状态：** `RealFs`、`CliSystem`（exec / info）、主机名与用户名、命令输出解码已实现；
//! 抓屏 / 键鼠 / 剪贴板的 Windows 部分归 WP5，X11 部分归 WP6，[`detect`] 还是桩。
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod cli;
pub mod identity;
pub mod locale;
pub mod realfs;
#[cfg(windows)]
pub mod win;
#[cfg(target_os = "linux")]
pub mod x11;

use ratdesk_core::platform::Platform;

/// 探测本机能力并组装 [`Platform`]：Windows → `win`；Linux 且 `DISPLAY` 可连 → `x11`；
/// 否则 `cli`（只有 exec 和文件，没有桌面）。探测本身不得做重活，抓屏器等到会话开始才创建。
pub fn detect() -> Platform {
    unimplemented!("WP5/WP6：参 py:650 `_platform_caps`")
}
