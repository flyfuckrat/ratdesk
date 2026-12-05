//! 会话状态机、操作分派、令牌表、续传 sidecar、路径守卫、桌面管线逻辑、控制端逻辑。
//!
//! 不碰真实世界：网络只见泛型 `Read + Write` 流（TLS 由 `ratdesk-net` 提供），
//! 文件系统走 [`fs::Fs`]，系统能力走 [`platform`] 里的 trait（实现在 `ratdesk-platform`），
//! 时间走 [`clock::Clock`]。测试注入假实现。
//!
//! **状态：骨架（未实现）。** 各模块标注了负责的工作包，
//! 参 `docs/proposed/2026-12-02-work-packages.md`。
#![forbid(unsafe_code)]
// 骨架期：桩函数不使用参数和私有字段。对应工作包完成后删掉这一行，并保证 clippy 仍零告警。
#![allow(unused_variables, dead_code)]

pub mod client;
pub mod clock;
pub mod data;
pub mod desktop;
pub mod fs;
pub mod lockout;
pub mod ops;
pub mod platform;
pub mod resume;
pub mod server;
pub mod session;
pub mod settle;
pub mod tokens;
