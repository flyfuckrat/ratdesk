//! TLS（复用 `~/.ratdesk` 已有证书、TOFU 校验）、监听与接入、直连 / 中继拨号、中继服务器。
//!
//! 只做「把字节流变成已认证的 TLS [`ratdesk_core::server::Conn`]」，协议状态机在 `ratdesk-core`。
#![forbid(unsafe_code)]

pub mod cert;
pub mod dial;
pub mod listen;
pub mod relay;
pub mod tls;
pub mod tofu;
