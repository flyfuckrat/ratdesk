//! WP2 契约：用内存 Conn / Fs 跑认证、控制操作、数据连接、门控与 root 越界。
//!
//! 等待规则：内存连接上的每一次读都有截止时间（[`READ_DEADLINE`]），服务端不回包时测试会带着上下文失败；
//! join 服务端线程之前先有界地等它关闭连接（[`PeerEnd::wait_closed`]），不会挂在 join 上。
#![allow(clippy::unwrap_used)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use ratdesk_core::clock::Clock;
use ratdesk_core::data::DATA_TIMEOUT;
use ratdesk_core::desktop::DesktopRegistry;
use ratdesk_core::fs::{Fs, Meta, ReadSeek, WriteSeek};
use ratdesk_core::lockout::Lockout;
use ratdesk_core::platform::{ExecOutput, PResult, Platform, PlatformError, System};
use ratdesk_core::server::{Conn, ServerConfig, ServerCtx, handle_connection};
use ratdesk_core::tokens::Tokens;
use ratdesk_proto::{auth, hex, wire};
use serde_json::{Map, Value, json};

/// 单次读等待对端数据的上限。
const READ_DEADLINE: Duration = Duration::from_secs(10);
/// 等服务端线程退出、等测试钩子信号的上限。
const THREAD_DEADLINE: Duration = Duration::from_secs(10);
/// 「断定服务端不会回包」的观察窗口：实测服务端回一条回包远快于这个数。
const SILENCE_WINDOW: Duration = Duration::from_millis(500);
/// 解析链接的最大层数，超过按循环处理（真实文件系统同样报错而不是无限递归）。
const MAX_LINK_HOPS: usize = 32;

fn base() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\work")
    } else {
        PathBuf::from("/work")
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "不存在")
}

struct FakeClock(Mutex<Duration>);

impl Default for FakeClock {
    fn default() -> Self {
        Self(Mutex::new(Duration::ZERO))
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        *lock(&self.0)
    }
}

/// `TestSystem` 收到的 `exec` 调用：`(命令, 超时)`。按命令查找，并行跑的测试互不干扰。
static EXEC_CALLS: Mutex<Vec<(String, Duration)>> = Mutex::new(Vec::new());

struct TestSystem;

impl System for TestSystem {
    fn exec(&self, cmd: &str, _cwd: &Path, timeout: Duration) -> PResult<ExecOutput> {
        lock(&EXEC_CALLS).push((cmd.to_owned(), timeout));
        Ok(ExecOutput {
            code: 0,
            elapsed: Duration::ZERO,
            stdout: b"ok".to_vec(),
            stderr: Vec::new(),
        })
    }

    fn decode_output(&self, bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn screenshot_png(&self) -> PResult<Vec<u8>> {
        Err(PlatformError::Unsupported("无截图".into()))
    }

    fn msgbox(&self, _text: &str) -> PResult<()> {
        Ok(())
    }

    fn info(&self) -> Map<String, Value> {
        Map::new()
    }
}

/// 内存文件系统。路径中间和末尾的链接都逐段解析，行为对齐真实文件系统：
/// 写入跟随链接落到目标上，悬空链接读取时是「不存在」。
struct MemFs {
    state: Arc<Mutex<MemState>>,
    hook: Mutex<Option<OpenHook>>,
}

#[derive(Default)]
struct MemState {
    entries: HashMap<PathBuf, MemEntry>,
    links: HashMap<PathBuf, PathBuf>,
    unreadable: HashSet<PathBuf>,
}

#[derive(Clone)]
struct MemEntry {
    dir: bool,
    data: Vec<u8>,
    mtime: i64,
}

/// 测试钩子：对 `path` 的 `open_rw` 先发 `opened`，等到 `release` 上收到消息才继续。
#[derive(Clone)]
struct OpenHook {
    path: PathBuf,
    opened: Sender<()>,
    release: Arc<Mutex<Receiver<()>>>,
}

/// 不跟随链接时链接自身的元数据。
const LINK_META: Meta = Meta {
    is_dir: false,
    len: 0,
    mtime: 0,
    is_link: true,
};

impl MemFs {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MemState::default())),
            hook: Mutex::new(None),
        }
    }

    fn dir(&self, path: impl AsRef<Path>) {
        let path = path.as_ref().to_path_buf();
        for ancestor in path.ancestors() {
            lock(&self.state).entries.insert(
                ancestor.to_path_buf(),
                MemEntry {
                    dir: true,
                    data: Vec::new(),
                    mtime: 0,
                },
            );
        }
    }

    fn file(&self, path: impl AsRef<Path>, data: impl Into<Vec<u8>>) {
        lock(&self.state).entries.insert(
            path.as_ref().to_path_buf(),
            MemEntry {
                dir: false,
                data: data.into(),
                mtime: 0,
            },
        );
    }

    fn link(&self, path: impl AsRef<Path>, target: impl AsRef<Path>) {
        lock(&self.state)
            .links
            .insert(path.as_ref().to_path_buf(), target.as_ref().to_path_buf());
    }

    fn mark_unreadable(&self, path: impl AsRef<Path>) {
        lock(&self.state)
            .unreadable
            .insert(path.as_ref().to_path_buf());
    }

    /// 见 [`OpenHook`]。
    fn hold_open(&self, path: impl AsRef<Path>, opened: Sender<()>, release: Receiver<()>) {
        *lock(&self.hook) = Some(OpenHook {
            path: path.as_ref().to_path_buf(),
            opened,
            release: Arc::new(Mutex::new(release)),
        });
    }

    fn entry(&self, path: &Path) -> Option<MemEntry> {
        lock(&self.state).entries.get(path).cloned()
    }
}

/// 逐段解析 `path` 里的链接；`follow_last` 为假时最后一段不跟随。
/// 每遇到一个链接就换成目标重新解析，所以目标路径里的链接也会被解掉。
fn follow(state: &MemState, path: &Path, follow_last: bool, hops: usize) -> io::Result<PathBuf> {
    let mut current = PathBuf::new();
    let components: Vec<Component> = path.components().collect();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::Prefix(_) | Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                current.pop();
            }
            Component::Normal(name) => current.push(name),
        }
        if index + 1 == components.len() && !follow_last {
            break;
        }
        if let Some(target) = state.links.get(&current).cloned() {
            if hops >= MAX_LINK_HOPS {
                return Err(io::Error::other("符号链接层数过多"));
            }
            let parent = current.parent().map(Path::to_path_buf).unwrap_or_default();
            let target = if target.is_absolute() {
                target
            } else {
                parent.join(target)
            };
            current = follow(state, &target, true, hops + 1)?;
        }
    }
    Ok(current)
}

fn entry_meta(state: &MemState, path: &Path) -> io::Result<Meta> {
    let entry = state.entries.get(path).ok_or_else(not_found)?;
    Ok(Meta {
        is_dir: entry.dir,
        len: if entry.dir {
            0
        } else {
            entry.data.len() as u64
        },
        mtime: entry.mtime,
        is_link: false,
    })
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl Fs for MemFs {
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        let state = lock(&self.state);
        let real = follow(&state, p, true, 0)?;
        entry_meta(&state, &real)
    }

    fn symlink_metadata(&self, p: &Path) -> io::Result<Meta> {
        let state = lock(&self.state);
        let real = follow(&state, p, false, 0)?;
        if state.links.contains_key(&real) {
            return Ok(LINK_META);
        }
        entry_meta(&state, &real)
    }

    fn read_dir(&self, p: &Path) -> io::Result<Vec<(String, Meta)>> {
        let state = lock(&self.state);
        let dir = follow(&state, p, true, 0)?;
        if state.unreadable.contains(&dir) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "不可读"));
        }
        if !state.entries.get(&dir).is_some_and(|entry| entry.dir) {
            return Err(io::Error::other("不是目录"));
        }
        let mut out = Vec::new();
        for (path, _) in state
            .entries
            .iter()
            .filter(|(path, _)| path.parent() == Some(dir.as_path()))
        {
            out.push((name_of(path), entry_meta(&state, path)?));
        }
        for (path, target) in state
            .links
            .iter()
            .filter(|(path, _)| path.parent() == Some(dir.as_path()))
        {
            // 真实实现在 Windows 上把指向目录的链接（junction）也列成目录；类 Unix 上链接就是链接。
            let is_dir = if cfg!(windows) {
                matches!(
                    follow(&state, target, true, 0),
                    Ok(real) if state.entries.get(&real).is_some_and(|entry| entry.dir)
                )
            } else {
                false
            };
            out.push((
                name_of(path),
                Meta {
                    is_dir,
                    ..LINK_META
                },
            ));
        }
        Ok(out)
    }

    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        for ancestor in p.ancestors() {
            lock(&self.state).entries.insert(
                ancestor.to_path_buf(),
                MemEntry {
                    dir: true,
                    data: Vec::new(),
                    mtime: 0,
                },
            );
        }
        Ok(())
    }

    fn remove_all(&self, p: &Path) -> io::Result<()> {
        // 只解析到最后一段之前：删的是链接本身，不是它的目标。
        let mut state = lock(&self.state);
        let real = follow(&state, p, false, 0)?;
        let existed = state.entries.remove(&real).is_some() | state.links.remove(&real).is_some();
        state.entries.retain(|path, _| !path.starts_with(&real));
        state.links.retain(|path, _| !path.starts_with(&real));
        state.unreadable.remove(&real);
        existed.then_some(()).ok_or_else(not_found)
    }

    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf> {
        let state = lock(&self.state);
        let real = follow(&state, p, true, 0)?;
        if state.entries.contains_key(&real) || state.links.contains_key(&real) {
            Ok(real)
        } else {
            Err(not_found())
        }
    }

    fn read_link(&self, p: &Path) -> io::Result<PathBuf> {
        let state = lock(&self.state);
        let real = follow(&state, p, false, 0)?;
        state.links.get(&real).cloned().ok_or_else(not_found)
    }

    fn open_read(&self, p: &Path) -> io::Result<Box<dyn ReadSeek>> {
        let state = lock(&self.state);
        let real = follow(&state, p, true, 0)?;
        let entry = state.entries.get(&real).ok_or_else(not_found)?;
        Ok(Box::new(Cursor::new(entry.data.clone())))
    }

    fn open_rw(&self, p: &Path) -> io::Result<Box<dyn WriteSeek>> {
        let real = {
            let state = lock(&self.state);
            let real = follow(&state, p, true, 0)?;
            if !state.entries.contains_key(&real) {
                return Err(not_found());
            }
            real
        };
        let hook = lock(&self.hook).clone();
        if let Some(hook) = hook.filter(|hook| hook.path == p) {
            let _ = hook.opened.send(());
            lock(&hook.release)
                .recv_timeout(THREAD_DEADLINE)
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "测试没有放行 open_rw"))?;
        }
        Ok(Box::new(MemFile {
            state: self.state.clone(),
            path: real,
            pos: 0,
        }))
    }

    fn create_truncate(&self, p: &Path) -> io::Result<Box<dyn WriteSeek>> {
        let mut state = lock(&self.state);
        let real = follow(&state, p, true, 0)?;
        state.entries.insert(
            real.clone(),
            MemEntry {
                dir: false,
                data: Vec::new(),
                mtime: 0,
            },
        );
        Ok(Box::new(MemFile {
            state: self.state.clone(),
            path: real,
            pos: 0,
        }))
    }

    fn read_to_string(&self, p: &Path) -> io::Result<String> {
        let state = lock(&self.state);
        let real = follow(&state, p, true, 0)?;
        let entry = state.entries.get(&real).ok_or_else(not_found)?;
        String::from_utf8(entry.data.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "不是 UTF-8"))
    }

    fn write_string(&self, p: &Path, s: &str) -> io::Result<()> {
        let mut state = lock(&self.state);
        let real = follow(&state, p, true, 0)?;
        state.entries.insert(
            real,
            MemEntry {
                dir: false,
                data: s.as_bytes().to_vec(),
                mtime: 0,
            },
        );
        Ok(())
    }
}

struct MemFile {
    state: Arc<Mutex<MemState>>,
    path: PathBuf,
    pos: u64,
}

impl Read for MemFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let state = lock(&self.state);
        let entry = state.entries.get(&self.path).ok_or_else(not_found)?;
        let start = self.pos as usize;
        if start >= entry.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(entry.data.len() - start);
        buf[..n].copy_from_slice(&entry.data[start..start + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for MemFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut state = lock(&self.state);
        let entry = state.entries.get_mut(&self.path).ok_or_else(not_found)?;
        let start = self.pos as usize;
        let end = start + buf.len();
        if entry.data.len() < end {
            entry.data.resize(end, 0);
        }
        entry.data[start..end].copy_from_slice(buf);
        self.pos += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for MemFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let state = lock(&self.state);
        let entry = state.entries.get(&self.path).ok_or_else(not_found)?;
        let new = match pos {
            SeekFrom::Start(value) => value,
            SeekFrom::Current(delta) => self.pos.saturating_add_signed(delta),
            SeekFrom::End(delta) => (entry.data.len() as i64).saturating_add(delta).max(0) as u64,
        };
        self.pos = new;
        Ok(new)
    }
}

struct Pipe {
    buf: VecDeque<u8>,
    closed: bool,
}

/// 内存连接的一端。读有截止时间：对端不写也不关时返回 `TimedOut`，而不是无限等下去。
#[derive(Clone)]
struct Duplex {
    reader: Arc<(Mutex<Pipe>, Condvar)>,
    writer: Arc<(Mutex<Pipe>, Condvar)>,
    /// 两端调用过的 `set_timeout`，按调用顺序记录。
    timeouts: Arc<Mutex<Vec<Option<Duration>>>>,
}

fn duplex() -> (Duplex, Duplex) {
    let pipe = || {
        Arc::new((
            Mutex::new(Pipe {
                buf: VecDeque::new(),
                closed: false,
            }),
            Condvar::new(),
        ))
    };
    let a = pipe();
    let b = pipe();
    let timeouts = Arc::new(Mutex::new(Vec::new()));
    (
        Duplex {
            reader: a.clone(),
            writer: b.clone(),
            timeouts: timeouts.clone(),
        },
        Duplex {
            reader: b,
            writer: a,
            timeouts,
        },
    )
}

impl Duplex {
    /// 最多等 `wait` 这么久；超时返回 `TimedOut`，对端关闭返回 `Ok(0)`。
    /// 队列里有多少就拿多少（最多填满 `buf`），大文件段不至于逐字节加锁。
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = Instant::now() + wait;
        let (mutex, condvar) = &*self.reader;
        let mut pipe = lock(mutex);
        loop {
            let available = pipe.buf.len().min(buf.len());
            if available > 0 {
                buf[..available].copy_from_slice(&pipe.buf.make_contiguous()[..available]);
                pipe.buf.drain(..available);
                return Ok(available);
            }
            if pipe.closed {
                return Ok(0);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{wait:?} 内没有等到对端的数据"),
                ));
            }
            let (guard, _) = condvar
                .wait_timeout(pipe, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pipe = guard;
        }
    }

    /// 关闭自己这一端的写方向：对端读完缓冲后读到 EOF。
    fn close(&self) {
        let (mutex, condvar) = &*self.writer;
        lock(mutex).closed = true;
        condvar.notify_all();
    }

    /// 对端写方向的观察句柄：用来有界地确认对端的处理函数已经返回。
    fn peer_end(&self) -> PeerEnd {
        PeerEnd(self.reader.clone())
    }

    fn timeouts(&self) -> Vec<Option<Duration>> {
        lock(&self.timeouts).clone()
    }
}

impl Read for Duplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_within(buf, READ_DEADLINE)
    }
}

impl Write for Duplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (mutex, condvar) = &*self.writer;
        lock(mutex).buf.extend(buf.iter().copied());
        condvar.notify_all();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Duplex {
    fn drop(&mut self) {
        self.close();
    }
}

impl Conn for Duplex {
    fn set_timeout(&mut self, d: Option<Duration>) -> io::Result<()> {
        lock(&self.timeouts).push(d);
        Ok(())
    }
}

/// 服务端那一端的写方向。服务端的处理函数返回时会丢弃连接，这里就能观察到「已关闭」。
struct PeerEnd(Arc<(Mutex<Pipe>, Condvar)>);

impl PeerEnd {
    /// 等对端关闭；超时返回 `false`（说明对端线程卡住了）。
    fn wait_closed(&self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        let (mutex, condvar) = &*self.0;
        let mut pipe = lock(mutex);
        while !pipe.closed {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (guard, _) = condvar
                .wait_timeout(pipe, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pipe = guard;
        }
        true
    }
}

fn make_ctx(
    fs: Arc<dyn Fs>,
    password: &str,
    root: Option<PathBuf>,
    no_exec: bool,
    read_only: bool,
) -> Arc<ServerCtx> {
    Arc::new(ServerCtx {
        config: ServerConfig {
            password: password.into(),
            root,
            no_exec,
            read_only,
            app_version: "rust-test".into(),
        },
        fs,
        platform: Arc::new(Platform {
            name: "cli",
            capturer: None,
            injector: None,
            clipboard: None,
            system: Box::new(TestSystem),
        }),
        clock: Arc::new(FakeClock::default()),
        tokens: Tokens::default(),
        lockout: Lockout::default(),
        desktop: DesktopRegistry::default(),
        process_cwd: base(),
    })
}

/// 一条控制连接：客户端这一端加上服务端处理线程。
struct Connector {
    client: Duplex,
    server_end: PeerEnd,
    thread: Option<thread::JoinHandle<()>>,
}

impl Connector {
    fn new(ctx: Arc<ServerCtx>) -> Self {
        let (client, mut server) = duplex();
        let server_end = client.peer_end();
        let thread = thread::spawn(move || handle_connection(&ctx, &mut server, "1.2.3.4"));
        Self {
            client,
            server_end,
            thread: Some(thread),
        }
    }

    fn send(&mut self, value: &Value) {
        wire::write_json(&mut self.client, value).unwrap();
    }

    fn recv_json(&mut self) -> Map<String, Value> {
        wire::read_json(&mut self.client).expect("服务端应在截止时间内回一条 JSON")
    }

    fn auth(&mut self, password: &str) -> Map<String, Value> {
        let nc = [9u8; 16];
        self.send(&json!({
            "op": "auth1",
            "nc": hex::encode(&nc),
            "ver": 2,
            "app": "test",
        }));
        let hello = self.recv_json();
        let salt = hex::decode(hello["salt"].as_str().unwrap()).unwrap();
        let key = auth::derive_key(password, &salt);
        self.send(&json!({
            "op": "auth2",
            "proof": auth::proof_client(&key, &nc, &salt),
        }));
        self.recv_json()
    }

    fn call(&mut self, op: &str, args: Value) -> Map<String, Value> {
        let mut message = match args {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        message.insert("op".into(), op.into());
        self.send(&Value::Object(message));
        self.recv_json()
    }

    fn bye(mut self) {
        self.send(&json!({"op": "bye"}));
        self.recv_json();
        self.join_server();
    }

    /// 服务端不再回包时（认证失败、协议版本不符）用这个收尾。
    fn finish(mut self) {
        self.client.close();
        self.join_server();
    }

    /// 先有界地等服务端处理函数返回（它会关闭连接），再 join。
    fn join_server(&mut self) {
        if !self.server_end.wait_closed(THREAD_DEADLINE) {
            panic!("服务端线程 {THREAD_DEADLINE:?} 内没有结束");
        }
        self.thread.take().unwrap().join().unwrap();
    }
}

/// 一条数据连接。
struct DataConn {
    client: Duplex,
    server_end: PeerEnd,
    thread: Option<thread::JoinHandle<()>>,
}

impl DataConn {
    fn start(ctx: &Arc<ServerCtx>, hello: Value) -> Self {
        let (client, mut server) = duplex();
        let server_end = client.peer_end();
        let ctx = ctx.clone();
        let thread = thread::spawn(move || {
            let hello = serde_json::from_value(hello).unwrap();
            ratdesk_core::data::handle(&ctx, &mut server, "1.2.3.4", hello);
        });
        Self {
            client,
            server_end,
            thread: Some(thread),
        }
    }

    /// 读出服务端在连接末尾发来的 JSON 回复。
    fn recv_json(&mut self) -> Map<String, Value> {
        wire::read_json(&mut self.client).expect("数据连接应在截止时间内回一条 JSON")
    }

    /// 关闭客户端这一端，等数据连接的处理函数返回后再 join。
    fn finish(mut self) {
        self.client.close();
        if !self.server_end.wait_closed(THREAD_DEADLINE) {
            panic!("数据连接线程 {THREAD_DEADLINE:?} 内没有结束");
        }
        self.thread.take().unwrap().join().unwrap();
    }
}

fn file_content(fs: &MemFs, path: &Path) -> Vec<u8> {
    lock(&fs.state).entries.get(path).unwrap().data.clone()
}

fn names(entries: &[Value]) -> Vec<&str> {
    entries
        .iter()
        .map(|entry| entry["n"].as_str().unwrap())
        .collect()
}

#[test]
fn auth_and_control_ops() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    fs.dir(root.join("sub"));
    fs.file(root.join("a.txt"), b"hello".to_vec());
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);

    let mut c = Connector::new(ctx);
    let hello = c.auth("pw");
    assert_eq!(hello["ok"], true);
    assert_eq!(hello["app"], "rust-test");
    assert_eq!(hello["cwd"], root.to_string_lossy().as_ref());

    let ls = c.call("ls", json!({}));
    assert_eq!(ls["ok"], true);
    let listed = names(ls["entries"].as_array().unwrap());
    assert!(listed.contains(&"a.txt"));
    assert!(listed.contains(&"sub"));

    assert_eq!(c.call("cd", json!({"path": "sub"}))["ok"], true);
    let stat = c.call("stat", json!({"path": "../a.txt"}));
    assert_eq!(stat["size"], 5);
    assert_eq!(c.call("mkdir", json!({"path": "new"}))["ok"], true);
    assert_eq!(
        c.call("mkdirs", json!({"path": ".", "dirs": ["x/y"]}))["ok"],
        true
    );
    assert_eq!(c.call("del", json!({"path": "new"}))["ok"], true);
    c.bye();
}

#[test]
fn auth_failure_and_version_mismatch() {
    let fs = Arc::new(MemFs::new());
    let ctx = make_ctx(fs, "pw", None, false, false);

    let mut c = Connector::new(ctx.clone());
    assert_eq!(c.auth("wrong")["ok"], false);
    c.finish();

    let mut c = Connector::new(ctx);
    c.send(&json!({"op": "auth1", "nc": "00", "ver": 1, "app": "old"}));
    let response = c.recv_json();
    assert_eq!(response["ok"], false);
    assert!(response["error"].as_str().unwrap().contains("协议版本"));
    c.finish();
}

#[test]
fn put_get_and_resume() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx.clone());
    c.auth("pw");

    // 9 MiB：按 8 MiB 的粒度能分出 2 段，断点续传才有「只传了一半」可言。
    let path = "big.bin";
    let target = root.join(path);
    let size = 9 * 1024 * 1024u64;
    let content: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
    let put = c.call(
        "put_file",
        json!({"path": path, "size": size, "nstreams": 2}),
    );
    assert_eq!(put["ok"], true);
    let token = put["token"].as_str().unwrap();
    let ranges = put["ranges"].as_array().unwrap().clone();
    assert_eq!(ranges.len(), 2);
    let range_of = |range: &Value| (range[0].as_u64().unwrap(), range[1].as_u64().unwrap());

    // 第一段传完，第二段没传（连接断了）：被控端应记下已完成的分段。
    let (offset, len) = range_of(&ranges[0]);
    let mut conn = DataConn::start(
        &ctx,
        json!({"token": token, "offset": offset, "length": len}),
    );
    conn.client
        .write_all(&content[offset as usize..(offset + len) as usize])
        .unwrap();
    conn.finish();
    let sidecar = root.join("big.bin.lpart");
    let (second_offset, second_len) = range_of(&ranges[1]);

    // 重新发起：命中断点，只补第二段。
    let resumed = c.call(
        "put_file",
        json!({"path": path, "size": size, "nstreams": 2}),
    );
    assert_eq!(resumed["resume"], true);
    assert_eq!(resumed["done"], json!([[offset, len]]));
    assert_eq!(resumed["ranges"], Value::Array(ranges.clone()));
    let token = resumed["token"].as_str().unwrap();
    let mut conn = DataConn::start(
        &ctx,
        json!({"token": token, "offset": second_offset, "length": second_len}),
    );
    conn.client
        .write_all(&content[second_offset as usize..(second_offset + second_len) as usize])
        .unwrap();
    conn.finish();
    let end = c.call("put_end", json!({"path": path, "size": size}));
    assert_eq!(end["size"], size);
    assert_eq!(file_content(&fs, &target), content);
    // 传完之后断点信息要清掉。
    assert!(fs.entry(&sidecar).is_none());

    // 下载：分两段取回来，拼起来与原文件一致。
    let get = c.call("get_file", json!({"path": path, "nstreams": 2}));
    let token = get["token"].as_str().unwrap();
    assert_eq!(get["ranges"], Value::Array(ranges.clone()));
    let mut got = vec![0u8; size as usize];
    for range in &ranges {
        let (offset, len) = range_of(range);
        let mut conn = DataConn::start(
            &ctx,
            json!({"token": token, "offset": offset, "length": len}),
        );
        conn.client
            .read_exact(&mut got[offset as usize..(offset + len) as usize])
            .unwrap();
        conn.finish();
    }
    assert_eq!(got, content);
    c.bye();
}

#[test]
fn resume_keeps_the_stream_count_recorded_in_the_sidecar() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    let size = 9 * 1024 * 1024u64; // 能分成 2 段
    fs.file(root.join("big.bin"), vec![0u8; size as usize]);
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    // 写入给定的断点文件后重新发起上传（控制端要 `nstreams` 路），返回服务端给的分段数。
    let range_count = |c: &mut Connector, sidecar: &str, nstreams: u64| {
        fs.file(root.join("big.bin.lpart"), sidecar.as_bytes().to_vec());
        let put = c.call(
            "put_file",
            json!({"path": "big.bin", "size": size, "nstreams": nstreams}),
        );
        assert_eq!(put["resume"], true, "{put:?}");
        put["ranges"].as_array().unwrap().len()
    };
    // 已完成的分段是按上次的分段边界记的：续传沿用 sidecar 里的分段数，不用控制端这次要的 2 路。
    assert_eq!(
        range_count(&mut c, r#"{"size": 9437184, "nstreams": 1, "done": []}"#, 2),
        1
    );
    // sidecar 没记分段数时才用控制端这次给的值。
    assert_eq!(
        range_count(
            &mut c,
            r#"{"size": 9437184, "nstreams": null, "done": []}"#,
            2
        ),
        2
    );
    c.bye();
}

#[test]
fn put_end_waits_for_in_flight_segments() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    let (opened_tx, opened_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let target = root.join("big.bin");
    fs.hold_open(&target, opened_tx, release_rx);
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx.clone());
    c.auth("pw");

    let content = b"0123456789";
    let put = c.call(
        "put_file",
        json!({"path": "big.bin", "size": content.len(), "nstreams": 2}),
    );
    let token = put["token"].as_str().unwrap();
    let mut conns = Vec::new();
    for range in put["ranges"].as_array().unwrap() {
        let offset = range[0].as_u64().unwrap();
        let len = range[1].as_u64().unwrap();
        let chunk = &content[offset as usize..(offset + len) as usize];
        let mut conn = DataConn::start(
            &ctx,
            json!({"token": token, "offset": offset, "length": len}),
        );
        conn.client.write_all(chunk).unwrap();
        conns.push(conn);
    }
    // 两条数据连接都已进入写入流程（在途计数为 2），但都卡在打开文件这一步，一个字节都还没落盘。
    for _ in 0..conns.len() {
        match opened_rx.recv_timeout(THREAD_DEADLINE) {
            Ok(()) => {}
            Err(RecvTimeoutError::Timeout) => {
                panic!("数据连接 {THREAD_DEADLINE:?} 内没有打开目标文件")
            }
            Err(RecvTimeoutError::Disconnected) => panic!("数据连接在打开目标文件之前就结束了"),
        }
    }

    // 控制端此时就可以发 put_end（内核发送缓冲一空它就会发）：数据没落盘之前服务端不能回包。
    c.send(&json!({"op": "put_end", "path": "big.bin", "size": content.len()}));
    let mut byte = [0u8; 1];
    match c.client.read_within(&mut byte, SILENCE_WINDOW) {
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
        Err(error) => panic!("观察 put_end 回包时读失败: {error}"),
        Ok(_) => panic!("数据还在途，put_end 不该先回包"),
    }

    release_tx.send(()).unwrap();
    release_tx.send(()).unwrap();
    for conn in conns {
        conn.finish();
    }
    let end = c.recv_json();
    assert_eq!(end["ok"], true);
    assert_eq!(end["size"], content.len());
    assert_eq!(end["expect"], content.len());
    assert_eq!(file_content(&fs, &target), content);
    c.bye();
}

#[test]
fn batch_put_and_get() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx.clone());
    c.auth("pw");

    let put = c.call("put_batch", json!({"path": "in"}));
    let token = put["token"].as_str().unwrap().to_owned();
    let mut conn = DataConn::start(&ctx, json!({"token": token}));
    ratdesk_proto::batch::write_entry_header(&mut conn.client, "a/b.txt", 3).unwrap();
    conn.client.write_all(b"abc").unwrap();
    ratdesk_proto::batch::write_entry_header(&mut conn.client, "c.txt", 2).unwrap();
    conn.client.write_all(b"de").unwrap();
    ratdesk_proto::batch::write_eof(&mut conn.client).unwrap();
    let response = conn.recv_json();
    conn.finish();
    assert_eq!(response["files"], 2);
    assert_eq!(response["bytes"], 5);
    assert_eq!(
        c.call("put_batch_end", json!({"token": token}))["done"],
        json!(["a/b.txt", "c.txt"])
    );
    assert_eq!(file_content(&fs, &root.join("in/a/b.txt")), b"abc");

    let begin = c.call("get_begin", json!({"path": "in"}));
    assert_eq!(begin["kind"], "batch");
    assert!(
        begin["batch"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["rel"] == "a/b.txt")
    );
    let token = begin["token"].as_str().unwrap().to_owned();
    let mut conn = DataConn::start(&ctx, json!({"token": token, "idx": 0, "k": 1}));
    let mut entries = Vec::new();
    while let Some((rel, size)) = ratdesk_proto::batch::read_entry_header(&mut conn.client).unwrap()
    {
        let mut data = vec![0u8; size as usize];
        conn.client.read_exact(&mut data).unwrap();
        entries.push((rel, data));
    }
    let response = conn.recv_json();
    conn.finish();
    assert_eq!(response["ok"], true);
    assert!(entries.contains(&("c.txt".into(), b"de".to_vec())));
    c.bye();
}

#[test]
fn speed_and_gates() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), true, true);
    let mut c = Connector::new(ctx.clone());
    c.auth("pw");

    assert_eq!(c.call("exec", json!({"cmd": "echo hi"}))["ok"], false);
    assert_eq!(c.call("mkdir", json!({"path": "x"}))["ok"], false);

    let speed = c.call("speed_begin", json!({"mb": 1, "dir": "down"}));
    let token = speed["token"].as_str().unwrap().to_owned();
    let mut conn = DataConn::start(&ctx, json!({"token": token}));
    let mut got = vec![0u8; 1024 * 1024];
    conn.client.read_exact(&mut got).unwrap();
    let response = conn.recv_json();
    // 数据连接的读写超时是 600s：握手期的 30s 对慢链路上的大文件段来说太短。
    assert_eq!(conn.client.timeouts().last(), Some(&Some(DATA_TIMEOUT)));
    assert_eq!(DATA_TIMEOUT, Duration::from_secs(600));
    conn.finish();
    assert_eq!(response["ok"], true);
    assert_eq!(response["bytes"], 1024 * 1024);
    c.bye();
}

#[test]
fn root_escape_rejects_parent_and_symlink() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    fs.file(base().join("outside.txt"), b"secret".to_vec());
    fs.link(root.join("link"), base().join("outside.txt"));
    let ctx = make_ctx(fs, "pw", Some(root), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    let parent = c.call("ls", json!({"path": "../outside.txt"}));
    assert_eq!(parent["ok"], false);
    assert!(parent["error"].as_str().unwrap().contains("权限"));

    let link = c.call("stat", json!({"path": "link"}));
    assert_eq!(link["ok"], false);
    assert!(link["error"].as_str().unwrap().contains("权限"));
    c.bye();
}

#[test]
fn dangling_link_cannot_redirect_writes_outside_root() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    fs.dir(base().join("outside"));
    // 指向 root 外、目标还不存在的目录链接：往它下面写文件，真实文件系统会把文件创建在 root 外。
    fs.link(root.join("dangling"), base().join("outside/missing"));
    // 末段是指向 root 外、尚不存在的文件的链接：打开它写入时跟随链接，文件会落在 root 外。
    fs.link(root.join("evil"), base().join("outside/secret.txt"));
    // 指向 root 内的链接是正常用法，不能被误拦。
    fs.file(root.join("real.txt"), b"hi".to_vec());
    fs.link(root.join("alias"), root.join("real.txt"));
    // 互相指向的两个链接：解析必须报错，不能死循环。
    fs.link(root.join("loop_a"), root.join("loop_b"));
    fs.link(root.join("loop_b"), root.join("loop_a"));
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    for op in [
        json!({"op": "put_file", "path": "dangling/new.txt", "size": 1}),
        json!({"op": "mkdir", "path": "dangling/dir"}),
        json!({"op": "put_batch", "path": "dangling"}),
        json!({"op": "put_file", "path": "evil", "size": 1}),
    ] {
        c.send(&op);
        let response = c.recv_json();
        assert_eq!(response["ok"], false, "{op}");
        assert!(response["error"].as_str().unwrap().contains("权限"), "{op}");
    }
    assert!(fs.entry(&base().join("outside/missing/new.txt")).is_none());
    assert!(fs.entry(&base().join("outside/secret.txt")).is_none());

    let alias = c.call("stat", json!({"path": "alias"}));
    assert_eq!(alias["size"], 2);

    let looped = c.call("stat", json!({"path": "loop_a/x"}));
    assert_eq!(looped["ok"], false);
    assert!(
        looped["error"]
            .as_str()
            .unwrap()
            .contains("符号链接层数过多")
    );
    c.bye();
}

#[test]
fn cd_without_root_is_normalized() {
    let fs = Arc::new(MemFs::new());
    fs.dir(base());
    fs.dir(base().join("sub"));
    let ctx = make_ctx(fs, "pw", None, false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    let cwd = |response: &Map<String, Value>| response["cwd"].as_str().unwrap().to_owned();
    let base = base();
    let up = c.call("cd", json!({"path": ".."}));
    // 回给控制端的 cwd 是消解了 `..` 的真实路径（对齐 os.path.normpath）。
    assert_eq!(cwd(&up), base.parent().unwrap().to_string_lossy());
    let down = c.call("cd", json!({"path": "work"}));
    assert_eq!(cwd(&down), base.to_string_lossy());
    let same = c.call("cd", json!({"path": "./sub/.."}));
    assert_eq!(cwd(&same), base.to_string_lossy());
    assert_eq!(cwd(&c.call("pwd", json!({}))), base.to_string_lossy());
    c.bye();
}

#[test]
fn read_only_blocks_writes_and_control() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    fs.file(root.join("a.txt"), b"hello".to_vec());
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, true);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    // 只读是「可看不可控」：除了写文件，exec / clip_set / msg 这些能改动被控端的操作也要挡住。
    for op in [
        "put_file",
        "put_batch",
        "mkdir",
        "mkdirs",
        "del",
        "exec",
        "clip_set",
        "msg",
    ] {
        let response = c.call(op, json!({"cmd": "echo hi", "text": "x", "path": "a.txt"}));
        assert_eq!(response["ok"], false, "{op}");
        let error = response["error"].as_str().unwrap();
        assert!(
            error.contains("只读") && error.contains("写入/控制操作已禁用"),
            "{op}: {error}"
        );
    }
    assert_eq!(c.call("ls", json!({}))["ok"], true);
    assert_eq!(c.call("stat", json!({"path": "a.txt"}))["size"], 5);
    assert_eq!(file_content(&fs, &root.join("a.txt")), b"hello".to_vec());

    let caps = &c.call("info", json!({}))["caps"];
    assert_eq!(caps["read_only"], true);
    assert_eq!(caps["no_exec"], false);
    assert_eq!(caps["exec"], false);
    assert_eq!(caps["clip_write"], false);
    assert_eq!(caps["msg"], false);
    c.bye();
}

#[test]
fn caps_follow_the_no_exec_and_read_only_switches() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    for (no_exec, read_only) in [(false, false), (true, false)] {
        let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), no_exec, read_only);
        let mut c = Connector::new(ctx);
        c.auth("pw");
        let caps = &c.call("info", json!({}))["caps"];
        assert_eq!(caps["no_exec"], no_exec);
        assert_eq!(caps["read_only"], read_only);
        assert_eq!(caps["exec"], !no_exec && !read_only);
        // 纯文件模式下桌面、截图、剪贴板一律不可用。
        assert_eq!(caps["desktop"], false);
        assert_eq!(caps["screen"], false);
        assert_eq!(caps["clip"], false);
        let exec = c.call("exec", json!({"cmd": "echo hi"}));
        assert_eq!(exec["ok"], !no_exec);
        if no_exec {
            assert!(exec["error"].as_str().unwrap().contains("纯文件模式"));
        }
        c.bye();
    }
}

#[test]
fn stream_count_falls_back_to_auto_when_zero() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    let size: u64 = 9 * 1024 * 1024; // 8 MiB 以上：自动分 2 段
    fs.file(root.join("big.bin"), vec![0u8; size as usize]);
    let ctx = make_ctx(fs, "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    let check = |response: &Map<String, Value>| {
        let ranges = response["ranges"].as_array().unwrap();
        assert_eq!(ranges.len(), 2, "{response:?}");
        let mut offset = 0u64;
        for range in ranges {
            assert_eq!(range[0].as_u64().unwrap(), offset);
            offset += range[1].as_u64().unwrap();
        }
        assert_eq!(offset, size);
    };
    // 没给 nstreams（或给 0）时按文件大小自动分段，大文件不再只有一路连接。
    check(&c.call("get_file", json!({"path": "big.bin"})));
    check(&c.call("get_file", json!({"path": "big.bin", "nstreams": 0})));
    check(&c.call("put_file", json!({"path": "upload.bin", "size": size})));
    // 明确给了分段数就按给的来。
    assert_eq!(
        c.call("get_file", json!({"path": "big.bin", "nstreams": 1}))["ranges"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    c.bye();
}

#[test]
fn put_file_creates_missing_parent() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    let put = c.call("put_file", json!({"path": "a/b/c.txt", "size": 3}));
    assert_eq!(put["ok"], true);
    assert!(fs.entry(&root.join("a/b")).unwrap().dir);
    c.bye();
}

#[test]
fn del_removes_the_link_itself_and_treats_dangling_as_missing() {
    let fs = Arc::new(MemFs::new());
    let outside = base().join("outside.txt");
    fs.file(&outside, b"keep".to_vec());
    fs.link(base().join("link"), &outside);
    fs.link(base().join("broken"), base().join("nowhere.txt"));
    let ctx = make_ctx(fs.clone(), "pw", None, false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    // 存在性按跟随链接判断：悬空链接算不存在。
    let missing = c.call("del", json!({"path": "broken"}));
    assert_eq!(missing["ok"], false);
    assert!(missing["error"].as_str().unwrap().contains("不存在"));

    assert_eq!(c.call("del", json!({"path": "link"}))["ok"], true);
    // 删的是链接本身，目标内容还在。
    assert_eq!(file_content(&fs, &outside), b"keep".to_vec());
    assert!(fs.entry(&base().join("link")).is_none());
    c.bye();
}

#[test]
fn directory_listing_skips_unreadable_dirs_and_does_not_descend_into_links() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(root.join("sub/deeper"));
    fs.file(root.join("sub/deeper/f.txt"), b"123".to_vec());
    fs.dir(root.join("locked"));
    fs.file(root.join("locked/secret.txt"), b"x".to_vec());
    fs.mark_unreadable(root.join("locked"));
    fs.dir(root.join(".hidden"));
    fs.file(root.join(".hidden/h.txt"), b"h".to_vec());
    fs.dir(base().join("outside_dir"));
    fs.file(base().join("outside_dir/o.txt"), b"oo".to_vec());
    fs.link(root.join("join_link"), base().join("outside_dir"));
    fs.link(root.join("file_link"), base().join("outside_dir/o.txt"));
    fs.link(root.join("dead_link"), base().join("nowhere.txt"));
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    let begin = c.call("get_begin", json!({"path": "."}));
    assert_eq!(begin["ok"], true, "{begin:?}");
    let mut dirs: Vec<String> = begin["dirs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|dir| dir.as_str().unwrap().to_owned())
        .collect();
    dirs.sort();
    // 目录链接登记进 dirs 但不进去；读不了的子目录照样列出来（参考实现的 os.walk 也是先列再下），
    // 只是不进去；以 `.` 开头的子目录不进。
    assert_eq!(dirs, ["join_link", "locked", "sub", "sub/deeper"]);
    let mut batch: Vec<(String, u64)> = begin["batch"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["rel"].as_str().unwrap().to_owned(),
                entry["size"].as_u64().unwrap(),
            )
        })
        .collect();
    batch.sort();
    // 文件链接按目标的大小列出；悬空链接和读不了的目录里的文件跳过，整个列举不失败。
    assert_eq!(
        batch,
        [
            ("file_link".to_owned(), 2),
            ("sub/deeper/f.txt".to_owned(), 3)
        ]
    );
    assert_eq!(begin["total"], 5);

    // ls 里目录链接要列成目录，控制端才能把它当文件夹点进去。
    let ls = c.call("ls", json!({}));
    for entry in ls["entries"].as_array().unwrap() {
        match entry["n"].as_str().unwrap() {
            "join_link" => {
                if cfg!(windows) {
                    assert_eq!(entry["d"], true, "{entry}");
                }
                assert_eq!(entry["s"], 0);
            }
            "file_link" => assert_eq!(entry["d"], false),
            _ => {}
        }
    }
    c.bye();
}

#[test]
fn del_under_root_removes_the_link_itself() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    fs.dir(root.join("data"));
    fs.file(root.join("data/f.txt"), b"keep".to_vec());
    let outside = base().join("outside");
    fs.dir(&outside);
    fs.file(outside.join("secret.txt"), b"top secret".to_vec());
    fs.link(root.join("dirlink"), root.join("data"));
    fs.link(root.join("filelink"), root.join("data/f.txt"));
    fs.link(root.join("escape"), &outside);
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    // 设了 --root 时删的也是链接本身。完整解析得到的是目标目录的真实路径，拿它去删就会把目标删光。
    for link in ["dirlink", "filelink"] {
        let response = c.call("del", json!({"path": link}));
        assert_eq!(response["ok"], true, "{response:?}");
        assert!(
            fs.symlink_metadata(&root.join(link)).is_err(),
            "{link} 还在"
        );
    }
    assert!(
        fs.entry(&root.join("data/f.txt")).is_some(),
        "链接的目标被删了"
    );

    // 指向 root 外的链接照样拒绝，目标不动。
    let escaped = c.call("del", json!({"path": "escape"}));
    assert_eq!(escaped["ok"], false, "{escaped:?}");
    assert!(escaped["error"].as_str().unwrap().contains("超出"));
    assert!(fs.entry(&outside.join("secret.txt")).is_some());
    assert!(fs.symlink_metadata(&root.join("escape")).is_ok());

    // 经目录链接删里面的文件：删的是真实目录里的那个文件，链接本身留着。
    fs.dir(root.join("real"));
    fs.file(root.join("real/g.txt"), b"gone".to_vec());
    fs.link(root.join("realdir"), root.join("real"));
    assert_eq!(c.call("del", json!({"path": "realdir/g.txt"}))["ok"], true);
    assert!(fs.entry(&root.join("real/g.txt")).is_none());
    assert!(fs.symlink_metadata(&root.join("realdir")).is_ok());
    c.bye();
}

#[test]
fn operations_that_need_a_path_do_not_guess_one() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    fs.file(root.join("keep.txt"), b"keep".to_vec());
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    // 参考实现写的是 a["path"]：缺键回错误。猜成当前目录的话，del 会把整个会话目录删掉。
    let ops = [
        "del",
        "stat",
        "mkdir",
        "mkdirs",
        "put_file",
        "put_end",
        "get_begin",
        "put_batch",
        "get_file",
    ];
    for op in ops {
        for args in [json!({}), json!({"path": null}), json!({"path": 7})] {
            let response = c.call(op, args.clone());
            assert_eq!(response["ok"], false, "{op} {args:?}");
            assert_eq!(response["error"], "缺少参数: path", "{op} {args:?}");
        }
    }
    assert!(fs.entry(&root.join("keep.txt")).is_some());
    assert!(fs.entry(&root).is_some_and(|entry| entry.dir));
    c.bye();
}

#[test]
fn root_may_not_exist_yet() {
    let fs = Arc::new(MemFs::new());
    fs.dir(base());
    // 注意：没有建 root。全新部署时 --root 指向的目录可能还没建，参考实现允许之后按需创建。
    let root = base().join("fresh-root");
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    let made = c.call("mkdir", json!({"path": "x"}));
    assert_eq!(made["ok"], true, "{made:?}");
    assert!(fs.entry(&root.join("x")).is_some_and(|entry| entry.dir));
    // root 还不存在，root 外的路径也照样拦。
    let outside = c.call("mkdir", json!({"path": ".."}));
    assert_eq!(outside["ok"], false, "{outside:?}");
    c.bye();
}

#[test]
fn put_end_does_not_mistake_a_huge_size_for_a_missing_file() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    fs.file(
        root.join("a.bin.lpart"),
        br#"{"size":1,"nstreams":1,"done":[]}"#.to_vec(),
    );
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    // 文件不存在时 size 是 -1；2^64-1 转成 i64 也是 -1，不能因此当成「大小一致」去删断点文件。
    let end = c.call("put_end", json!({"path": "a.bin", "size": u64::MAX}));
    assert_eq!(end["ok"], true);
    assert_eq!(end["size"], -1);
    assert_eq!(end["expect"], u64::MAX);
    assert!(fs.entry(&root.join("a.bin.lpart")).is_some());
    c.bye();
}

#[test]
fn too_many_small_files_are_rejected_even_with_only() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    for index in 0..=20_000 {
        fs.file(root.join(format!("f{index}")), b"x".to_vec());
    }
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    // 先查上限、再按 only 过滤，顺序同参考实现。
    let response = c.call("get_begin", json!({"path": ".", "only": ["f0"]}));
    assert_eq!(response["ok"], false, "{response:?}");
    assert!(response["error"].as_str().unwrap().contains("小文件过多"));
    c.bye();
}

#[test]
fn missing_paths_are_reported_the_way_the_reference_does() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    // 参考实现在 stat、get_begin 里先判存在性，文案是「不存在: <路径>」。
    let expected = format!("不存在: {}", root.join("nope").display());
    assert_eq!(c.call("stat", json!({"path": "nope"}))["error"], expected);
    assert_eq!(
        c.call("get_begin", json!({"path": "nope"}))["error"],
        expected
    );
    c.bye();
}

#[test]
fn zero_means_the_default_for_timeout_and_speed_size() {
    let fs = Arc::new(MemFs::new());
    let root = base().join("root");
    fs.dir(&root);
    let ctx = make_ctx(fs.clone(), "pw", Some(root.clone()), false, false);
    let mut c = Connector::new(ctx);
    c.auth("pw");

    // 参考实现写的是 int(a.get(k) or 默认值)：显式的 0 也按默认值处理，不是「立刻超时」「测 0 字节」。
    assert_eq!(
        c.call("exec", json!({"cmd": "zero-timeout", "timeout": 0}))["ok"],
        true
    );
    assert_eq!(
        c.call("exec", json!({"cmd": "explicit-timeout", "timeout": 7}))["ok"],
        true
    );
    {
        let calls = lock(&EXEC_CALLS);
        let timeout_of = |cmd: &str| {
            calls
                .iter()
                .rev()
                .find(|(found, _)| found == cmd)
                .map(|(_, timeout)| *timeout)
        };
        assert_eq!(timeout_of("zero-timeout"), Some(Duration::from_secs(3600)));
        assert_eq!(timeout_of("explicit-timeout"), Some(Duration::from_secs(7)));
    }
    assert_eq!(
        c.call("speed_begin", json!({"mb": 0}))["size"],
        256 * 1024 * 1024
    );
    c.bye();
}
