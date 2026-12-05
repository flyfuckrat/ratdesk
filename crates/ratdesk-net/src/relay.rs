//! 中继：服务器端（部署在公网 VPS）与被控端注册循环（spec §7；py:1534–1758）。
//! 中继只转发字节，看不到 TLS 内容。

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use ratdesk_core::server::{ServerCtx, handle_connection};
use ratdesk_proto::auth;
use ratdesk_proto::relay::{Hello, Reply, Role, read_line, write_line};

use crate::dial::{DIAL_TIMEOUT, connect_bounded, parse_relay};
use crate::tls::{accept_tls, tune};

/// 中继里暂存的 client 连接，等 target 来 dial。
struct Session {
    client: TcpStream,
    deadline: Instant,
}

/// 运行中继服务器。`password` 为 `None` 时任何人都能用——调用方必须显式确认（`--insecure-relay`）。
/// client 暂存 15 s 等 target 来 dial；桥接后双向泵字节，任一侧断开就两侧都关。
pub fn relay_server(bind: SocketAddr, password: Option<String>) -> io::Result<()> {
    let listener = TcpListener::bind(bind)
        .map_err(|e| io::Error::new(e.kind(), format!("中继端口 {} 无法监听（{e}）", bind)))?;
    let targets: Arc<Mutex<HashMap<String, TcpStream>>> = Arc::new(Mutex::new(HashMap::new()));
    let sessions: Arc<Mutex<HashMap<String, Session>>> = Arc::new(Mutex::new(HashMap::new()));

    {
        let sessions = sessions.clone();
        thread::spawn(move || reap_sessions(sessions));
    }

    for incoming in listener.incoming() {
        let sock = match incoming {
            Ok(sock) => sock,
            Err(e) => {
                eprintln!("中继接受连接失败: {e}");
                continue;
            }
        };
        let targets = targets.clone();
        let sessions = sessions.clone();
        let password = password.clone();
        thread::spawn(move || {
            if let Err(e) = handle_relay(sock, targets, sessions, password) {
                eprintln!("中继连接异常: {e}");
            }
        });
    }
    Ok(())
}

fn handle_relay(
    mut sock: TcpStream,
    targets: Arc<Mutex<HashMap<String, TcpStream>>>,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    password: Option<String>,
) -> io::Result<()> {
    sock.set_read_timeout(Some(Duration::from_secs(90)))?;
    let line = read_line(&mut sock).map_err(io::Error::other)?;
    let hello: Hello =
        serde_json::from_str(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let role = match hello.role {
        Role::Target => "target",
        Role::Client => "client",
        Role::Dial => "dial",
        Role::Ping => "ping",
    };
    if !auth_ok(
        password.as_deref(),
        role,
        &hello.session,
        &hello.id,
        &hello.auth,
    ) {
        // 同参考实现：只记角色，不记 auth 值和会话内容（py:1657）。公网中继上的密码爆破靠这行日志才能察觉。
        eprintln!("中继: 认证失败 ({role})");
        reject(&mut sock, "relay auth failed");
        return Ok(());
    }

    match hello.role {
        Role::Target => target_register(sock, hello, targets),
        Role::Client => client_register(sock, hello, targets, sessions),
        Role::Dial => dial_bridge(sock, hello, sessions),
        Role::Ping => {
            let online = lock(&targets).contains_key(&hello.id);
            let reply = Reply {
                ok: Some(true),
                online: Some(online),
                ..Reply::default()
            };
            let _ = write_line(&mut sock, &reply);
            let _ = sock.shutdown(Shutdown::Both);
            Ok(())
        }
    }
}

fn target_register(
    mut sock: TcpStream,
    hello: Hello,
    targets: Arc<Mutex<HashMap<String, TcpStream>>>,
) -> io::Result<()> {
    if hello.id.is_empty() {
        reject(&mut sock, "missing id");
        return Ok(());
    }
    let ident = hello.id.clone();
    {
        let mut targets = lock(&targets);
        if targets.contains_key(&ident) {
            drop(targets);
            reject(&mut sock, "id already online");
            return Ok(());
        }
        targets.insert(ident.clone(), sock.try_clone()?);
    }
    sock.set_read_timeout(None)?;
    let mut buf = [0u8; 1024];
    loop {
        match sock.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    let mut targets = lock(&targets);
    if targets.get(&ident).is_some() {
        targets.remove(&ident);
    }
    Ok(())
}

fn client_register(
    mut sock: TcpStream,
    hello: Hello,
    targets: Arc<Mutex<HashMap<String, TcpStream>>>,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
) -> io::Result<()> {
    let Some(mut target) = lock(&targets)
        .get(&hello.id)
        .and_then(|s| s.try_clone().ok())
    else {
        reject(&mut sock, "target offline");
        return Ok(());
    };
    let reply = Reply {
        ok: Some(true),
        ..Reply::default()
    };
    write_line(&mut sock, &reply).map_err(io::Error::other)?;
    sock.set_read_timeout(None)?;
    lock(&sessions).insert(
        hello.session.clone(),
        Session {
            client: sock,
            deadline: Instant::now() + Duration::from_secs(15),
        },
    );
    let dial = Reply {
        op: Some("dial".into()),
        session: Some(hello.session.clone()),
        ..Reply::default()
    };
    if write_line(&mut target, &dial).is_err() {
        lock(&sessions).remove(&hello.session);
    }
    Ok(())
}

fn dial_bridge(
    sock: TcpStream,
    hello: Hello,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
) -> io::Result<()> {
    let Some(session) = lock(&sessions).remove(&hello.session) else {
        let _ = sock.shutdown(Shutdown::Both);
        return Ok(());
    };
    bridge(sock, session.client);
    Ok(())
}

fn bridge(a: TcpStream, b: TcpStream) {
    let _ = a.set_read_timeout(None);
    let _ = b.set_read_timeout(None);
    let Ok(b_for_a) = b.try_clone() else {
        return;
    };
    let Ok(a_for_b) = a.try_clone() else {
        return;
    };
    let t1 = thread::spawn(move || pump(a, b_for_a));
    let t2 = thread::spawn(move || pump(b, a_for_b));
    let _ = t1.join();
    let _ = t2.join();
}

fn pump(mut from: TcpStream, mut to: TcpStream) {
    let mut buf = [0u8; 64 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

fn reap_sessions(sessions: Arc<Mutex<HashMap<String, Session>>>) {
    loop {
        thread::sleep(Duration::from_secs(5));
        let now = Instant::now();
        let mut sessions = lock(&sessions);
        let expired: Vec<String> = sessions
            .iter()
            .filter(|(_, session)| session.deadline < now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            if let Some(session) = sessions.remove(&key) {
                let _ = session.client.shutdown(Shutdown::Both);
            }
        }
    }
}

fn auth_ok(password: Option<&str>, role: &str, session: &str, id: &str, got: &str) -> bool {
    match password {
        None | Some("") => true,
        Some(password) => {
            let want = auth::relay_auth(Some(password), role, session, id);
            auth::proof_eq(&want, got)
        }
    }
}

fn reject(sock: &mut TcpStream, why: &str) {
    let reply = Reply {
        ok: Some(false),
        error: Some(why.to_owned()),
        ..Reply::default()
    };
    let _ = write_line(sock, &reply);
    let _ = sock.shutdown(Shutdown::Both);
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 被控端向中继注册并等 dial 通知；每个 dial 起一个线程，以 TLS 服务端身份握手后
/// 交给 `handle_connection`，peer 记作 `"relay"`。断线 10 s 后重连，永不返回。
pub fn target_loop(
    ctx: Arc<ServerCtx>,
    relay_addr: String,
    ident: String,
    tls: Arc<rustls::ServerConfig>,
) {
    let Some((host, port, password)) = parse_relay(&relay_addr) else {
        // 原始串里可能带着中继密码，不能打进日志。
        eprintln!("中继地址格式错误：应为 host[:port[:密码]]，密码里不能有冒号");
        return;
    };
    loop {
        if let Err(e) = register_once(&ctx, &host, port, password.as_deref(), &ident, &tls) {
            eprintln!("中继注册失败({e})，10 秒后重试");
        }
        thread::sleep(Duration::from_secs(10));
    }
}

fn register_once(
    ctx: &Arc<ServerCtx>,
    host: &str,
    port: u16,
    password: Option<&str>,
    ident: &str,
    tls: &Arc<rustls::ServerConfig>,
) -> io::Result<()> {
    let mut sock = connect_bounded(host, port, DIAL_TIMEOUT)?;
    tune(&sock)?;
    let hello = Hello {
        role: Role::Target,
        id: ident.to_owned(),
        session: String::new(),
        auth: auth::relay_auth(password, "target", "", ident),
    };
    // 注册连接要一直等 dial 通知，写完 hello 之后不再设读写上限（同参考实现）。
    write_line(&mut sock, &hello).map_err(io::Error::other)?;
    sock.set_read_timeout(None)?;
    sock.set_write_timeout(None)?;
    loop {
        let line = read_line(&mut sock).map_err(io::Error::other)?;
        let Ok(reply) = serde_json::from_str::<Reply>(&line) else {
            continue;
        };
        if reply.op.as_deref() == Some("dial") {
            let Some(session) = reply.session else {
                continue;
            };
            let ctx = ctx.clone();
            let host = host.to_owned();
            let password = password.map(str::to_owned);
            let tls = tls.clone();
            thread::spawn(move || {
                if let Err(e) = dial_back(&ctx, &host, port, password.as_deref(), &session, &tls) {
                    eprintln!("中继拨入失败: {e}");
                }
            });
        }
    }
}

fn dial_back(
    ctx: &Arc<ServerCtx>,
    host: &str,
    port: u16,
    password: Option<&str>,
    session: &str,
    tls: &Arc<rustls::ServerConfig>,
) -> io::Result<()> {
    let mut sock = connect_bounded(host, port, DIAL_TIMEOUT)?;
    tune(&sock)?;
    // 参考实现对回拨有 15 s 上限（py:1832）：中继或对端连上之后不回数据，线程和套接字不能一直占着。
    sock.set_read_timeout(Some(DIAL_TIMEOUT))?;
    sock.set_write_timeout(Some(DIAL_TIMEOUT))?;
    let hello = Hello {
        role: Role::Dial,
        id: String::new(),
        session: session.to_owned(),
        auth: auth::relay_auth(password, "dial", session, ""),
    };
    write_line(&mut sock, &hello).map_err(io::Error::other)?;
    let mut conn = accept_tls(sock, tls, DIAL_TIMEOUT)?;
    handle_connection(ctx, &mut conn, "relay");
    Ok(())
}
