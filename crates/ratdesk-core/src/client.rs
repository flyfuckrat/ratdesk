//! 控制端逻辑：认证、请求、上传 / 下载 / 批量 / 测速编排（spec §4、§5）。
//! 网络连接由 [`Dialer`] 提供（net 实现直连和中继），本模块不碰 socket。

use std::io;

use serde_json::{Map, Value};

use crate::server::Conn;

/// 打开一条到被控端的新连接（TLS 已握手、指纹已按 TOFU 校验）。
pub trait Dialer: Send + Sync {
    fn dial(&self) -> io::Result<Box<dyn Conn>>;
    /// 本次会话固定下来的证书指纹；数据连接的指纹必须与之相同（spec §1.1）。
    fn fingerprint(&self) -> Option<String>;
}

/// 认证成功后对端报告的信息（spec §4.1 auth2 响应）。
#[derive(Debug, Clone, Default)]
pub struct PeerInfo {
    pub host: String,
    pub user: String,
    pub cwd: String,
    pub app: String,
}

/// 控制端错误：被控端返回 `ok:false` 时为 `Remote`。
#[derive(Debug)]
pub enum ClientError {
    Remote(String),
    Proto(ratdesk_proto::ProtoError),
    Io(io::Error),
}

/// 一条已认证的控制连接。
pub struct Client {
    pub peer: PeerInfo,
    conn: Box<dyn Conn>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// 拨号并完成双向认证；必须校验服务端 proof 和 `ver`（spec §4.1）。
    pub fn connect(dialer: &dyn Dialer, password: &str, app: &str) -> Result<Self, ClientError> {
        unimplemented!("WP7：参 spec §4.1")
    }

    /// 发一个请求并等响应；`ok:false` 转成 [`ClientError::Remote`]。
    pub fn call(
        &mut self,
        op: &str,
        args: Map<String, Value>,
    ) -> Result<Map<String, Value>, ClientError> {
        unimplemented!("WP7：参 spec §4.3")
    }

    /// 发 `bye` 并关闭；不无限等待响应（参 Kotlin `RatClient.close` 的死锁教训）。
    pub fn close(self) {
        unimplemented!("WP7")
    }
}
