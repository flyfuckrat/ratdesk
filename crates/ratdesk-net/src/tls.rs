//! rustls 配置与 TLS 连接包装。控制端不做 CA 校验，改用指纹（spec §1）。

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ratdesk_core::server::Conn;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};

use crate::cert::{CertBundle, KeyKind};
use crate::tofu;

/// TLS 上的一条连接，实现 `ratdesk_core::server::Conn`。
#[derive(Debug)]
pub enum TlsConn {
    Server(rustls::StreamOwned<rustls::ServerConnection, TcpStream>),
    Client(rustls::StreamOwned<rustls::ClientConnection, TcpStream>),
}

impl Read for TlsConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Server(stream) => stream.read(buf),
            Self::Client(stream) => stream.read(buf),
        }
    }
}

impl Write for TlsConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Server(stream) => stream.write(buf),
            Self::Client(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Server(stream) => stream.flush(),
            Self::Client(stream) => stream.flush(),
        }
    }
}

impl Conn for TlsConn {
    fn set_timeout(&mut self, duration: Option<Duration>) -> io::Result<()> {
        let socket = match self {
            Self::Server(stream) => &stream.sock,
            Self::Client(stream) => &stream.sock,
        };
        socket.set_read_timeout(duration)?;
        socket.set_write_timeout(duration)
    }
}

/// TLS 握手的上限（监听到的连接）。参考实现在握手期是读写各 30 s（py:1346）。
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// 以 TLS 服务端身份在 `tcp` 上完成握手；读写最多各等 `timeout`。
/// 对端连上之后拖着不握完时必须放弃：否则这条连接的线程和套接字会一直占着。
/// Note: 各层期限怎么分工，见 .agents/notes/implemented/bug-fix/2026-12-04-rust-connection-threads-never-die.md
pub fn accept_tls(
    tcp: TcpStream,
    config: &Arc<rustls::ServerConfig>,
    timeout: Duration,
) -> io::Result<TlsConn> {
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let connection = rustls::ServerConnection::new(Arc::clone(config))
        .map_err(|e| io::Error::other(format!("TLS 服务端配置失败: {e}")))?;
    let mut stream = rustls::StreamOwned::new(connection, tcp);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(|e| io::Error::new(e.kind(), format!("TLS 握手失败: {e}")))?;
    Ok(TlsConn::Server(stream))
}

/// 被控端配置：TLS 1.2+，用已加载的证书；不发会话票据。
///
/// Note: 为什么不能发票据，见
/// .agents/notes/implemented/bug-fix/2026-12-04-rust-server-sends-no-tls-session-tickets.md
pub fn server_config(cert: &CertBundle) -> io::Result<Arc<rustls::ServerConfig>> {
    let chain = vec![CertificateDer::from(cert.cert_der.clone())];
    let key = match cert.key_kind {
        KeyKind::Pkcs1 => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(cert.key_der.clone())),
        KeyKind::Pkcs8 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der.clone())),
        KeyKind::Sec1 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(cert.key_der.clone())),
    };
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| io::Error::other(format!("TLS 私钥加载失败: {e}")))?;
    // Python v1.15 的纯 Python 证书没有 X.509 v3 version 字段；webpki 的
    // with_single_cert 会拒绝它。这里只把证书原样交给客户端，不在服务端重新解析，
    // 以保住老用户的证书指纹与目标机 ID（参 DECISIONS D6）。
    let certified = Arc::new(rustls::sign::CertifiedKey::new(chain, signing_key));
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(StaticResolver { certified }));
    // 不发 TLS 1.3 会话票据（rustls 默认在握手后立刻发 2 张）。参考实现把 `ctx.num_tickets` 设成 0（py:1289），
    // 原因相同：控制端的数据连接发完就关、不读回，票据留在它的接收缓冲里没读，关闭时系统发的是复位包
    // 而不是正常关闭，被控端还没读走的数据随之丢失——表现为上传丢尾、`put_end` 大小不符。
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct StaticResolver {
    certified: Arc<rustls::sign::CertifiedKey>,
}

impl rustls::server::ResolvesServerCert for StaticResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.certified.clone())
    }
}

/// 控制端配置：握手时按 `known_hosts` 校验指纹；首次连接是否信任由 `trust_new` 决定。
pub fn client_config(
    known_hosts: &Path,
    label: &str,
    trust_new: bool,
) -> Arc<rustls::ClientConfig> {
    let verifier = Arc::new(ToFuVerifier {
        known_hosts: known_hosts.to_path_buf(),
        label: label.to_owned(),
        trust_new,
        provider: Arc::new(rustls::crypto::ring::default_provider()),
    });
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Arc::new(config)
}

/// 对 TCP 设 TCP_NODELAY（spec §1；py:1400）。
/// Python 还把收发缓冲设成 4 MiB，但 std 没有这个接口；D8 决定先只设 NODELAY。
pub fn tune(tcp: &TcpStream) -> io::Result<()> {
    tcp.set_nodelay(true)
}

/// 建立一条到 `host:port` 的 TLS 客户端连接。
pub fn connect_tls(
    tcp: TcpStream,
    known_hosts: &Path,
    label: &str,
    host: &str,
    trust_new: bool,
) -> io::Result<(TlsConn, String)> {
    tune(&tcp)?;
    let config = client_config(known_hosts, label, trust_new);
    let server_name = ServerName::try_from(host.to_owned())
        .or_else(|_| ServerName::try_from("ratdesk.local".to_owned()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "非法服务器名"))?;
    let connection = rustls::ClientConnection::new(config, server_name)
        .map_err(|e| io::Error::other(format!("TLS 客户端配置失败: {e}")))?;
    let mut stream = rustls::StreamOwned::new(connection, tcp);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(|e| io::Error::other(format!("TLS 握手失败: {e}")))?;
    let cert = stream
        .conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "对端没有证书"))?;
    let fingerprint = ratdesk_proto::auth::fingerprint(cert.as_ref());
    Ok((TlsConn::Client(stream), fingerprint))
}

#[derive(Debug)]
struct ToFuVerifier {
    known_hosts: PathBuf,
    label: String,
    trust_new: bool,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for ToFuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let fingerprint = ratdesk_proto::auth::fingerprint(end_entity.as_ref());
        match tofu::check(&self.known_hosts, &self.label, &fingerprint, self.trust_new) {
            Ok(tofu::Verdict::Mismatch { recorded }) => Err(Error::General(format!(
                "证书指纹与记录不一致（记录 {recorded}，当前 {fingerprint}）"
            ))),
            Ok(_) => Ok(ServerCertVerified::assertion()),
            Err(e) => Err(Error::General(e.to_string())),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
