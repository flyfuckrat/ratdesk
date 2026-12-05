//! WP3 的小单元：中继地址解析、TOFU 记录、证书生成/复用、TLS 握手的期限。
//!
//! 握手期限一条要用真实套接字（回环地址上的临时端口），其余不碰网络。
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ratdesk_net::cert::load_or_create;
use ratdesk_net::dial::parse_relay;
use ratdesk_net::tls::{accept_tls, server_config};
use ratdesk_net::tofu::{Verdict, check};

/// 系统临时目录下的独立目录，离开作用域时删除——断言失败的路径上也会删。
/// 里面会有测试生成的私钥文件，不能留在磁盘上。
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ratdesk-{tag}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn relay_address_parsing() {
    assert_eq!(
        parse_relay("example.com"),
        Some(("example.com".into(), 47780, None))
    );
    assert_eq!(
        parse_relay("example.com:1234"),
        Some(("example.com".into(), 1234, None))
    );
    assert_eq!(
        parse_relay("example.com:1234:pw"),
        Some(("example.com".into(), 1234, Some("pw".into())))
    );
    assert_eq!(
        parse_relay("example.com::pw"),
        Some(("example.com".into(), 47780, Some("pw".into())))
    );
    assert_eq!(parse_relay(""), None);
    assert_eq!(parse_relay("host:notaport"), None);
    // 密码里带冒号就说不清哪一段是密码：拒绝，由调用方提示改写，不去猜。
    assert_eq!(parse_relay("a:b:c:d"), None);
}

#[test]
fn tofu_first_seen_match_and_mismatch() {
    let dir = TempDir::new("tofu");
    let path = dir.path().join("known_hosts.json");
    assert_eq!(
        check(&path, "1.2.3.4:47777", "aa", true).unwrap(),
        Verdict::FirstSeen
    );
    assert_eq!(
        check(&path, "1.2.3.4:47777", "aa", true).unwrap(),
        Verdict::Match
    );
    assert_eq!(
        check(&path, "1.2.3.4:47777", "bb", true).unwrap(),
        Verdict::Mismatch {
            recorded: "aa".into()
        }
    );
    assert!(check(&path, "new:1", "cc", false).is_err());
}

#[test]
fn cert_generation_is_stable() {
    let dir = TempDir::new("cert");
    let first = load_or_create(dir.path()).unwrap();
    assert_eq!(first.fingerprint.len(), 64);
    assert!(dir.path().join("server_cert.pem").exists());
    assert!(dir.path().join("server_key.pem").exists());
    let second = load_or_create(dir.path()).unwrap();
    assert_eq!(first.cert_der, second.cert_der);
    assert_eq!(first.key_der, second.key_der);
    assert_eq!(first.fingerprint, second.fingerprint);
    let config = server_config(&first).unwrap();
    assert_eq!(config.max_early_data_size, 0);
}

#[test]
fn server_does_not_issue_session_tickets() {
    // 参考实现把 `ctx.num_tickets` 设成 0（py:1289）：控制端的数据连接发完就关、不读回，
    // 留在它接收缓冲里的票据会让关闭变成复位，被控端还没读走的数据就丢了（上传丢尾）。
    // 实测 Python 控制端连 Rust 被控端：不关会话恢复时 5 字节的上传都会传成 0 字节。
    let dir = TempDir::new("cert-tickets");
    let cert = load_or_create(dir.path()).unwrap();
    let config = server_config(&cert).unwrap();
    assert_eq!(
        config.send_tls13_tickets, 0,
        "被控端不能发 TLS 1.3 会话票据"
    );
}

#[test]
fn debug_output_never_shows_the_private_key() {
    let dir = TempDir::new("cert-debug");
    let cert = load_or_create(dir.path()).unwrap();
    let shown = format!("{cert:?}");
    assert!(shown.contains("<redacted>"), "{shown}");
    assert!(!shown.contains(&format!("{:?}", cert.key_der)), "{shown}");
}

/// 对端连上之后一直不说话：握手必须在给定的期限内放弃。
/// 没有期限的话，这样一条连接的线程和套接字会一直占着，谁都能连几下把它们耗光。
#[test]
fn tls_handshake_gives_up_when_the_peer_stays_silent() {
    let dir = TempDir::new("cert-silent");
    let cert = load_or_create(dir.path()).unwrap();
    let tls = Arc::new(server_config(&cert).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // 客户端只连不发，握手的材料永远到不齐。
    let _silent = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server_side, _) = listener.accept().unwrap();

    let started = Instant::now();
    let error = accept_tls(server_side, &tls, Duration::from_millis(300)).unwrap_err();
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ),
        "{error}"
    );
    // 只卡宽松的上界：防止实现退回成「一直等」。不卡下界，慢机器上不会误报。
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "握手等了 {:?}",
        started.elapsed()
    );
}
