//! 被控端连接入口：首条消息分流、认证握手、控制循环（spec §3、§4.1–§4.3；py:1128–1215）。

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ratdesk_proto::msg::DataHello;
use ratdesk_proto::{PROTO_VER, auth, hex, wire};
use serde_json::{Map, Value};

use crate::clock::Clock;
use crate::data;
use crate::desktop::DesktopRegistry;
use crate::fs::Fs;
use crate::lockout::Lockout;
use crate::ops;
use crate::platform::Platform;
use crate::session::Session;
use crate::tokens::Tokens;

/// 一条已建立（TLS 已握手）的连接。net 为 TLS 流实现它，测试为内存管道实现它。
pub trait Conn: Read + Write + Send {
    /// 设置读写超时（spec §4.2）；`None` 表示不超时。
    fn set_timeout(&mut self, d: Option<Duration>) -> io::Result<()>;
}

/// 被控端启动参数（对应 `serve` 的命令行开关）。
#[derive(Clone)]
pub struct ServerConfig {
    pub password: String,
    pub root: Option<PathBuf>,
    pub no_exec: bool,
    pub read_only: bool,
    /// 回给控制端的 `app` 版本串。
    pub app_version: String,
}

impl std::fmt::Debug for ServerConfig {
    /// 带着连接密码，不能进 Debug 输出。
    /// Note: 凭据不进日志的统一规则，见 .agents/notes/implemented/bug-fix/2026-12-04-rust-secrets-stay-out-of-logs.md
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("password", &"<redacted>")
            .field("root", &self.root)
            .field("no_exec", &self.no_exec)
            .field("read_only", &self.read_only)
            .field("app_version", &self.app_version)
            .finish()
    }
}

/// 所有连接共享的被控端状态。
pub struct ServerCtx {
    pub config: ServerConfig,
    pub fs: Arc<dyn Fs>,
    pub platform: Arc<Platform>,
    pub clock: Arc<dyn Clock>,
    pub tokens: Tokens,
    pub lockout: Lockout,
    pub desktop: DesktopRegistry,
    /// 进程启动时的工作目录（无 root 时会话从这里开始）。
    pub process_cwd: PathBuf,
}

impl std::fmt::Debug for ServerCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerCtx")
            .field("config", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// 处理一条新连接直到结束。`peer` 是来源标识（IP 字符串；经中继为 `"relay"`）。
/// 首条消息含 `op` → 控制连接（必须是 `auth1`）；否则 → 数据连接，交给 [`crate::data::handle`]。
/// 出错只记日志、关闭连接，不向上抛。
pub fn handle_connection(ctx: &ServerCtx, conn: &mut dyn Conn, peer: &str) {
    if let Err(error) = handle_inner(ctx, conn, peer) {
        eprintln!("连接 {peer} 结束: {error}");
    }
}

fn handle_inner(ctx: &ServerCtx, conn: &mut dyn Conn, peer: &str) -> ratdesk_proto::Result<()> {
    conn.set_timeout(Some(Duration::from_secs(30)))?;
    let first = wire::read_json(conn)?;
    if first.contains_key("op") {
        control(ctx, conn, peer, first)
    } else {
        let hello: DataHello = serde_json::from_value(Value::Object(first))?;
        data::handle(ctx, conn, peer, hello);
        Ok(())
    }
}

fn control(
    ctx: &ServerCtx,
    conn: &mut dyn Conn,
    peer: &str,
    first: Map<String, Value>,
) -> ratdesk_proto::Result<()> {
    if first.get("op").and_then(Value::as_str) != Some("auth1") {
        return Ok(());
    }
    let now = ctx.clock.now();
    if !ctx.lockout.allowed(peer, now) {
        return send(conn, error("失败次数过多，已临时锁定 30s"));
    }

    let nc = hex::decode(first.get("nc").and_then(Value::as_str).unwrap_or("")).unwrap_or_default();
    let client_ver =
        u32::try_from(first.get("ver").and_then(Value::as_u64).unwrap_or(0)).unwrap_or(0);
    if client_ver != PROTO_VER {
        return send(
            conn,
            error(format!(
                "控制端协议版本 v{client_ver} 与服务端 v{PROTO_VER} 不一致，请把两端都更新为同一个版本"
            )),
        );
    }

    let mut salt = [0u8; auth::NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|_| ratdesk_proto::ProtoError::Malformed("随机数不可用"))?;
    let mut hello = ok();
    hello.insert("salt".into(), hex::encode(&salt).into());
    hello.insert("ver".into(), PROTO_VER.into());
    send(conn, hello)?;

    let second = wire::read_json(conn)?;
    if second.get("op").and_then(Value::as_str) != Some("auth2") {
        return Ok(());
    }
    let key = auth::derive_key(&ctx.config.password, &salt);
    let expected = auth::proof_client(&key, &nc, &salt);
    let got = second.get("proof").and_then(Value::as_str).unwrap_or("");
    if !auth::proof_eq(&expected, got) {
        ctx.lockout.record_failure(peer, ctx.clock.now());
        std::thread::sleep(Duration::from_millis(600));
        return send(conn, error("密码错误"));
    }

    let mut session = Session::new(ctx.config.root.clone(), ctx.process_cwd.clone());
    let mut authenticated = ok();
    authenticated.insert("proof".into(), auth::proof_server(&key, &salt, &nc).into());
    authenticated.insert("host".into(), ctx.platform.system.host_name().into());
    authenticated.insert("user".into(), ctx.platform.system.user_name().into());
    authenticated.insert(
        "cwd".into(),
        session.cwd.to_string_lossy().into_owned().into(),
    );
    authenticated.insert("ver".into(), PROTO_VER.into());
    authenticated.insert("app".into(), ctx.config.app_version.clone().into());
    send(conn, authenticated)?;

    conn.set_timeout(Some(Duration::from_secs(1800)))?;
    loop {
        let message = wire::read_json(conn)?;
        let op = message
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if op == "auth1" || op == "auth2" {
            continue;
        }
        if op == "bye" {
            send(conn, ok())?;
            return Ok(());
        }
        let response = ops::dispatch(ctx, &mut session, &op, &message);
        wire::write_json(conn, &response)?;
    }
}

fn send(conn: &mut dyn Conn, message: Map<String, Value>) -> ratdesk_proto::Result<()> {
    wire::write_json(conn, &message)
}

fn ok() -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("ok".into(), Value::Bool(true));
    out
}

fn error(message: impl Into<String>) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("ok".into(), Value::Bool(false));
    out.insert("error".into(), message.into().into());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_shows_the_password() {
        let config = ServerConfig {
            password: "hunter2".to_owned(),
            root: None,
            no_exec: false,
            read_only: false,
            app_version: "rust-test".to_owned(),
        };
        let shown = format!("{config:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }
}
