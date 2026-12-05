//! 控制端拨号：直连 `host:port`，或经中继按目标机 ID（spec §7）。实现 `ratdesk_core::client::Dialer`。

use std::fmt;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ratdesk_core::client::Dialer;
use ratdesk_core::server::Conn;
use ratdesk_proto::relay::{Hello, Reply, Role};

use crate::tls::{connect_tls, tune};

/// 拨号各个环节的上限：建连、写中继握手行、等回包、TLS 握手，每一步读写最多各等这么久。
/// 参考实现是 `socket.create_connection(timeout=15)`（py:1478、py:1522、py:1832）。
/// 没有上限的话，对端连上后不回数据，这条连接的线程就一直挂着。
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// 直连。
#[derive(Debug, Clone)]
pub struct DirectDialer {
    pub host: String,
    pub port: u16,
    pub known_hosts: PathBuf,
    /// 首次见到的指纹是否直接信任（GUI 会先询问用户）。
    pub trust_new: bool,
    pub fingerprint: Arc<Mutex<Option<String>>>,
}

/// 经中继：`relay` 格式 `host[:port[:password]]`（py:1431）。
#[derive(Clone)]
pub struct RelayDialer {
    pub relay_host: String,
    pub relay_port: u16,
    pub relay_password: Option<String>,
    /// 目标机 ID（大写 6 位）。
    pub ident: String,
    pub known_hosts: PathBuf,
    pub trust_new: bool,
    pub fingerprint: Arc<Mutex<Option<String>>>,
}

impl fmt::Debug for RelayDialer {
    /// 带着中继密码，不能进 Debug 输出。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayDialer")
            .field("relay_host", &self.relay_host)
            .field("relay_port", &self.relay_port)
            .field(
                "relay_password",
                &self.relay_password.as_ref().map(|_| "<redacted>"),
            )
            .field("ident", &self.ident)
            .field("known_hosts", &self.known_hosts)
            .field("trust_new", &self.trust_new)
            .finish_non_exhaustive()
    }
}

/// 解析 `host[:port[:password]]`；端口缺省 47780，密码不能含冒号（py:1431）。
/// 格式不对时返回 `None`。调用方不要把原始串打进日志：里面可能带着密码。
pub fn parse_relay(addr: &str) -> Option<(String, u16, Option<String>)> {
    let parts: Vec<&str> = addr.split(':').collect();
    if parts.is_empty() || parts.len() > 3 || parts[0].is_empty() {
        return None;
    }
    let host = parts[0].to_owned();
    let port = match parts.get(1).filter(|part| !part.is_empty()) {
        Some(port) => port.parse().ok()?,
        None => ratdesk_proto::DEFAULT_RELAY_PORT,
    };
    let password = parts
        .get(2)
        .filter(|part| !part.is_empty())
        .map(|part| (*part).to_owned());
    Some((host, port, password))
}

/// 带超时的 TCP 连接：逐个尝试解析出来的地址，同参考实现的 `socket.create_connection(timeout=…)`。
pub fn connect_bounded(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let addrs = (host, port).to_socket_addrs()?;
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "主机名没有解析出地址");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// 给握手阶段的读写设上限。握手完成后由上层按连接类型重新设置。
fn bound_handshake(tcp: &TcpStream, timeout: Duration) -> io::Result<()> {
    tune(tcp)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))
}

/// 探测主机是否在线：直连只做 TCP 连接；中继发 `ping`（py:1496）。认证失败按离线处理。
pub fn probe_direct(host: &str, port: u16) -> bool {
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    addrs
        .into_iter()
        .any(|addr| TcpStream::connect_timeout(&addr, Duration::from_millis(2500)).is_ok())
}

impl Dialer for DirectDialer {
    fn dial(&self) -> io::Result<Box<dyn Conn>> {
        let tcp = connect_bounded(&self.host, self.port, DIAL_TIMEOUT)?;
        bound_handshake(&tcp, DIAL_TIMEOUT)?;
        let label = format!("{}:{}", self.host, self.port);
        let (conn, fingerprint) =
            connect_tls(tcp, &self.known_hosts, &label, &self.host, self.trust_new)?;
        *lock(&self.fingerprint) = Some(fingerprint);
        Ok(Box::new(conn))
    }

    fn fingerprint(&self) -> Option<String> {
        lock(&self.fingerprint).clone()
    }
}

impl Dialer for RelayDialer {
    fn dial(&self) -> io::Result<Box<dyn Conn>> {
        let mut tcp = connect_bounded(&self.relay_host, self.relay_port, DIAL_TIMEOUT)?;
        bound_handshake(&tcp, DIAL_TIMEOUT)?;
        let session = random_session()?;
        let hello = Hello {
            role: Role::Client,
            id: self.ident.clone(),
            session: session.clone(),
            auth: ratdesk_proto::auth::relay_auth(
                self.relay_password.as_deref(),
                "client",
                &session,
                &self.ident,
            ),
        };
        ratdesk_proto::relay::write_line(&mut tcp, &hello).map_err(io::Error::other)?;
        let line = ratdesk_proto::relay::read_line(&mut tcp).map_err(io::Error::other)?;
        let reply: Reply = serde_json::from_str(&line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if reply.ok != Some(true) {
            return Err(io::Error::other(format!(
                "中继连接失败: {}",
                reply.error.unwrap_or_else(|| "未知".into())
            )));
        }

        let label = format!(
            "relay:{}@{}:{}",
            self.ident, self.relay_host, self.relay_port
        );
        let (conn, fingerprint) = connect_tls(
            tcp,
            &self.known_hosts,
            &label,
            &self.relay_host,
            self.trust_new,
        )?;
        *lock(&self.fingerprint) = Some(fingerprint);
        Ok(Box::new(conn))
    }

    fn fingerprint(&self) -> Option<String> {
        lock(&self.fingerprint).clone()
    }
}

fn random_session() -> io::Result<String> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw)
        .map_err(|error| io::Error::other(format!("系统随机数不可用: {error}")))?;
    Ok(ratdesk_proto::hex::encode(&raw))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_shows_the_relay_password() {
        let dialer = RelayDialer {
            relay_host: "relay.example".to_owned(),
            relay_port: 47780,
            relay_password: Some("hunter2".to_owned()),
            ident: "AB12CD".to_owned(),
            known_hosts: PathBuf::from("known_hosts.json"),
            trust_new: false,
            fingerprint: Arc::default(),
        };
        let shown = format!("{dialer:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }
}
