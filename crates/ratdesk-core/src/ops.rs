//! 控制连接上的操作分派（spec §4.3、§4.4；py:667–978、py:1174–1210）。

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use ratdesk_proto::msg::Quality;
use ratdesk_proto::ranges::{auto_streams, split_ranges};
use serde_json::{Map, Value, json};

use crate::desktop::{DesktopShared, DesktopState, quality};
use crate::fs::{Fs, Meta};
use crate::platform::PlatformError;
use crate::resume::{Sidecar, sidecar_path};
use crate::server::ServerCtx;
use crate::session::{Session, safe_join};
use crate::settle::PutSettle;
use crate::tokens::{BatchStats, TokenRec};

/// `--no-exec` 时拒绝的操作（spec §4.4 门控 NX；py:1184）。
pub const NOEXEC_OPS: &[&str] = &[
    "exec",
    "screen",
    "msg",
    "clip_get",
    "clip_set",
    "desktop",
    "desktop_begin",
];
// Note: 新增能改动被控端的操作时要登记到这里，caps 的取值规则也在同一篇笔记里，
// 见 .agents/notes/implemented/bug-fix/2026-12-04-rust-read-only-gating-and-caps.md
/// `--read-only` 时拒绝的操作（门控 RO）。只读是「可看不可控」：除了文件写入，
/// 能改动被控端的 `exec`、`clip_set`、`msg` 一并拒绝，不能靠 `exec` 绕过。
pub const READONLY_OPS: &[&str] = &[
    "put_file",
    "put_batch",
    "mkdir",
    "mkdirs",
    "del",
    "exec",
    "clip_set",
    "msg",
];

const BATCH_SMALL_MAX: u64 = 8 * 1024 * 1024;
const BATCH_LIMIT: usize = 20_000;
const EXEC_CAP: usize = 8 * 1024 * 1024;

/// 处理一条已认证的请求，返回响应对象（总含 `ok`）。
/// - `op` 先转小写；未知 op、门控拒绝、执行出错都返回 `{"ok":false,"error":..}`，不断开连接。
/// - 错误文案按 Python 的分类：找不到 / 权限不足 / `类型: 消息`。
/// - `auth1`/`auth2`/`bye` 由 [`crate::server`] 处理，不会进到这里。
pub fn dispatch(
    ctx: &ServerCtx,
    sess: &mut Session,
    op: &str,
    args: &Map<String, Value>,
) -> Map<String, Value> {
    let op = op.to_ascii_lowercase();
    if ctx.config.no_exec && NOEXEC_OPS.contains(&op.as_str()) {
        return error("被控端为纯文件模式(--no-exec)，该操作已禁用");
    }
    if ctx.config.read_only && READONLY_OPS.contains(&op.as_str()) {
        return error("被控端为只读模式(--read-only)，该写入/控制操作已禁用");
    }

    let result = match op.as_str() {
        "ls" => op_ls(ctx, sess, args),
        "cd" => op_cd(ctx, sess, args),
        "pwd" => Ok(with_cwd(sess)),
        "stat" => op_stat(ctx, sess, args),
        "mkdir" => op_mkdir(ctx, sess, args),
        "mkdirs" => op_mkdirs(ctx, sess, args),
        "del" => op_del(ctx, sess, args),
        "put_file" => op_put_file(ctx, sess, args),
        "put_end" => op_put_end(ctx, sess, args),
        "get_begin" => op_get_begin(ctx, sess, args),
        "put_batch" => op_put_batch(ctx, sess, args),
        "put_batch_end" => op_put_batch_end(ctx, args),
        "get_file" => op_get_file(ctx, sess, args),
        "exec" => op_exec(ctx, sess, args),
        "screen" => op_screen(ctx),
        "msg" => op_msg(ctx, args),
        "clip_get" => op_clip_get(ctx),
        "clip_set" => op_clip_set(ctx, args),
        "desktop_begin" => op_desktop_begin(ctx, args),
        "info" => Ok(op_info(ctx, sess)),
        "speed_begin" => op_speed_begin(ctx, args),
        _ => return error(format!("未知操作: {op}")),
    };
    result.unwrap_or_else(OpError::into_map)
}

fn op_ls(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let path = resolve(ctx, sess, &arg_str(args, "path", "."))?;
    let meta = ctx.fs.metadata(&path)?;
    if !meta.is_dir {
        return Err(OpError::Msg(format!("不是目录: {}", path.display())));
    }
    let mut entries = ctx.fs.read_dir(&path)?;
    entries.sort_by_key(|a| (!a.1.is_dir, a.0.to_lowercase()));
    entries.truncate(5000);
    let entries: Vec<Value> = entries
        .into_iter()
        .map(|(name, meta)| {
            json!({
                "n": name,
                "d": meta.is_dir,
                "s": if meta.is_dir { 0 } else { meta.len },
                "m": meta.mtime,
            })
        })
        .collect();
    let mut out = ok();
    out.insert("entries".into(), Value::Array(entries));
    out.insert("cwd".into(), path_text(&sess.cwd).into());
    Ok(out)
}

fn op_cd(ctx: &ServerCtx, sess: &mut Session, args: &Map<String, Value>) -> OpResult {
    let path = resolve(ctx, sess, &arg_str(args, "path", "."))?;
    if !ctx.fs.metadata(&path)?.is_dir {
        return Err(OpError::Msg(format!("目录不存在: {}", path.display())));
    }
    sess.cwd = path;
    Ok(with_cwd(sess))
}

fn op_stat(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let path = resolve(ctx, sess, &arg_required(args, "path")?)?;
    let meta = ctx.fs.metadata(&path).map_err(|e| missing_as(&path, e))?;
    let mut out = ok();
    out.insert("isdir".into(), meta.is_dir.into());
    out.insert("size".into(), meta.len.into());
    out.insert("mtime".into(), meta.mtime.into());
    Ok(out)
}

fn op_mkdir(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let path = resolve(ctx, sess, &arg_required(args, "path")?)?;
    ctx.fs.create_dir_all(&path)?;
    Ok(ok())
}

fn op_mkdirs(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let base = resolve(ctx, sess, &arg_required(args, "path")?)?;
    if let Some(dirs) = args.get("dirs").and_then(Value::as_array) {
        for rel in dirs.iter().filter_map(Value::as_str) {
            let path = safe_join(ctx.fs.as_ref(), &base, rel, sess.root.as_deref())?;
            ctx.fs.create_dir_all(&path)?;
        }
    }
    Ok(ok())
}

fn op_del(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let raw = arg_required(args, "path")?;
    // 越界检查按完整解析做：最后一段是指向 root 外的链接（包括悬空链接）时照样拒绝。
    resolve(ctx, sess, &raw)?;
    // 删的是路径本身，不是它指向的目标：父目录解析到真实位置，最后一段原样保留。
    // 设了 --root 时完整解析会把目录链接换成目标目录，拿它去删，删掉的就是目标目录的内容。
    let path = resolve_without_following_last(ctx, sess, &raw)?;
    // 存在性按跟随链接判断：悬空链接算不存在（与参考实现的 os.path.exists 一致）。
    if ctx.fs.metadata(&path).is_err() {
        return Err(OpError::Msg(format!("不存在: {}", path.display())));
    }
    // 路径本身是链接时只删链接，不动目标内容。
    ctx.fs.remove_all(&path)?;
    Ok(ok())
}

/// 解析 `raw`，但最后一段不跟随链接：父目录走完整的 [`Session::resolve`]，再拼上文件名。
/// 最后一段不是普通名字（`.`、`..`、根目录）时等同于 [`Session::resolve`]。
fn resolve_without_following_last(
    ctx: &ServerCtx,
    sess: &Session,
    raw: &str,
) -> Result<PathBuf, OpError> {
    let raw_path = Path::new(raw);
    match (raw_path.parent(), raw_path.file_name()) {
        (Some(parent), Some(name)) => {
            let parent = if parent.as_os_str().is_empty() {
                "."
            } else {
                &parent.to_string_lossy()
            };
            Ok(resolve(ctx, sess, parent)?.join(name))
        }
        _ => resolve(ctx, sess, raw),
    }
}

fn op_put_file(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let path = resolve(ctx, sess, &arg_required(args, "path")?)?;
    let size = arg_u64(args, "size", 0);
    // 参考实现会先建父目录（py:760-762）：上传到还不存在的目录不应失败。
    if let Some(parent) = path.parent() {
        ctx.fs.create_dir_all(parent)?;
    }
    let sidecar = sidecar_path(&path);
    // `nstreams` 缺省或为 0 时自动分段；控制端指定了就用它的值。
    let requested = arg_u32(args, "nstreams", 0);
    let auto = || {
        if requested == 0 {
            auto_streams(size)
        } else {
            requested
        }
    };

    let (resume, k, done) = match read_sidecar(ctx, &sidecar, &path, size) {
        // 续传沿用 sidecar 记录的分段数，保证和已完成的分段对得上。
        Some(meta) => (true, meta.nstreams.unwrap_or_else(auto), meta.done),
        None => {
            // 全新传输：清空旧文件与旧进度。
            ctx.fs.create_truncate(&path)?;
            if ctx.fs.symlink_metadata(&sidecar).is_ok() {
                ctx.fs.remove_all(&sidecar)?;
            }
            (false, auto(), Vec::new())
        }
    };

    let ranges = split_ranges(size, k);
    let token = ctx.tokens.issue(
        TokenRec::Put {
            path: path.clone(),
            sidecar,
            size,
            nstreams: k,
            ranges: ranges.clone(),
            settle: PutSettle::with_done(done.clone()),
        },
        ctx.clock.now(),
    )?;
    let mut out = ok();
    out.insert("token".into(), token.into());
    out.insert("ranges".into(), to_value(&ranges));
    out.insert("done".into(), to_value(&done));
    out.insert("resume".into(), resume.into());
    out.insert("cwd".into(), path_text(&sess.cwd).into());
    Ok(out)
}

/// 读得出、大小一致且目标文件还在，才允许续传。
fn read_sidecar(ctx: &ServerCtx, sidecar: &Path, path: &Path, size: u64) -> Option<Sidecar> {
    let text = ctx.fs.read_to_string(sidecar).ok()?;
    let meta = serde_json::from_str::<Sidecar>(&text).ok()?;
    let usable = meta.size == size && ctx.fs.metadata(path).is_ok();
    usable.then_some(meta)
}

fn op_put_end(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let path = resolve(ctx, sess, &arg_required(args, "path")?)?;
    let expect = arg_u64(args, "size", 0);
    let token = arg_str(args, "token", "");
    let rec = if token.is_empty() {
        ctx.tokens.find_put_by_path(&path, ctx.clock.now())
    } else {
        ctx.tokens.get(&token, ctx.clock.now())
    };
    // 并发的 put 数据连接可能还没写完：等它们落地再比对大小，否则会把传完的文件误判为失败。
    if let Some(TokenRec::Put { ranges, settle, .. }) = rec.as_deref() {
        settle.wait_settled(ranges);
    }
    // 按无符号的原始值比对：转成 i64 会把 2^64-1 截成 -1，和「文件不存在」的 -1 相等。
    let actual = ctx.fs.metadata(&path).map(|meta| meta.len).ok();
    if actual == Some(expect) {
        let sidecar = sidecar_path(&path);
        if ctx.fs.symlink_metadata(&sidecar).is_ok()
            && let Err(error) = ctx.fs.remove_all(&sidecar)
        {
            eprintln!("清理 {} 失败: {error}", sidecar.display());
        }
    }
    let mut out = ok();
    // 文件不存在时回 -1，同参考实现。
    out.insert(
        "size".into(),
        actual.map_or_else(|| Value::from(-1), Value::from),
    );
    out.insert("expect".into(), expect.into());
    Ok(out)
}

fn op_get_begin(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let path = resolve(ctx, sess, &arg_required(args, "path")?)?;
    let meta = ctx.fs.metadata(&path).map_err(|e| missing_as(&path, e))?;
    if !meta.is_dir {
        let mut out = ok();
        out.insert("kind".into(), "file".into());
        out.insert("base".into(), path_text(&path).into());
        out.insert("size".into(), meta.len.into());
        return Ok(out);
    }

    let mut dirs = Vec::new();
    let mut batch = Vec::new();
    let mut big = Vec::new();
    let mut total = 0u64;
    walk(
        ctx.fs.as_ref(),
        &path,
        &path,
        &mut dirs,
        &mut batch,
        &mut big,
        &mut total,
    );

    // 先查上限、再按 `only` 过滤，顺序同参考实现：小文件过多的目录不会因为带了 `only` 就放过。
    if batch.len() > BATCH_LIMIT {
        return Err(OpError::Msg("小文件过多 (>20000)，请分批传输".into()));
    }
    if let Some(only) = args.get("only").and_then(Value::as_array) {
        let only: HashSet<&str> = only.iter().filter_map(Value::as_str).collect();
        batch.retain(|(rel, _)| only.contains(rel.as_str()));
        big.clear();
        total = batch.iter().map(|(_, size)| *size).sum();
    }

    let files = batch.clone();
    let token = ctx.tokens.issue(
        TokenRec::BatchGet {
            path: path.clone(),
            root: sess.root.clone(),
            files,
        },
        ctx.clock.now(),
    )?;
    let batch_json: Vec<Value> = batch
        .iter()
        .map(|(rel, size)| json!({"rel": rel, "size": size}))
        .collect();
    let big_json: Vec<Value> = big
        .iter()
        .map(|(rel, size)| json!({"rel": rel, "size": size}))
        .collect();
    let mut out = ok();
    out.insert("kind".into(), "batch".into());
    out.insert("base".into(), path_text(&path).into());
    out.insert("token".into(), token.into());
    out.insert("dirs".into(), to_value(&dirs));
    out.insert("batch".into(), Value::Array(batch_json));
    out.insert("big".into(), Value::Array(big_json));
    out.insert("total".into(), total.into());
    Ok(out)
}

fn op_put_batch(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let path = resolve(ctx, sess, &arg_required(args, "path")?)?;
    ctx.fs.create_dir_all(&path)?;
    let token = ctx.tokens.issue(
        TokenRec::BatchPut {
            path,
            root: sess.root.clone(),
            stats: Mutex::new(BatchStats::default()),
        },
        ctx.clock.now(),
    )?;
    let mut out = ok();
    out.insert("token".into(), token.into());
    Ok(out)
}

fn op_put_batch_end(ctx: &ServerCtx, args: &Map<String, Value>) -> OpResult {
    let token = arg_str(args, "token", "");
    let Some(rec) = ctx.tokens.get(&token, ctx.clock.now()) else {
        return Err(OpError::Msg("令牌无效或过期".into()));
    };
    let TokenRec::BatchPut { stats, .. } = rec.as_ref() else {
        return Err(OpError::Msg("令牌无效或过期".into()));
    };
    let stats = lock(stats);
    let mut done = stats.done.clone();
    done.sort();
    let mut out = ok();
    out.insert("files".into(), stats.files.into());
    out.insert("bytes".into(), stats.bytes.into());
    out.insert("done".into(), to_value(&done));
    Ok(out)
}

fn op_get_file(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let path = resolve(ctx, sess, &arg_required(args, "path")?)?;
    let meta = ctx.fs.metadata(&path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            OpError::Msg(format!("不是文件: {}", path.display()))
        } else {
            e.into()
        }
    })?;
    if meta.is_dir {
        return Err(OpError::Msg(format!("不是文件: {}", path.display())));
    }
    // `nstreams` 缺省或为 0 时自动分段（参考实现在这里固定用 1 段，大文件下载只有一路连接）。
    let requested = arg_u32(args, "nstreams", 0);
    let nstreams = if requested == 0 {
        auto_streams(meta.len)
    } else {
        requested
    };
    let ranges = split_ranges(meta.len, nstreams);
    let token = ctx.tokens.issue(TokenRec::Get { path }, ctx.clock.now())?;
    let mut out = ok();
    out.insert("size".into(), meta.len.into());
    out.insert("token".into(), token.into());
    out.insert("ranges".into(), to_value(&ranges));
    Ok(out)
}

fn op_exec(ctx: &ServerCtx, sess: &Session, args: &Map<String, Value>) -> OpResult {
    let cmd = arg_str(args, "cmd", "");
    let timeout = arg_u64_or_default(args, "timeout", 3600).min(86400);
    let output = ctx
        .platform
        .system
        .exec(&cmd, &sess.cwd, Duration::from_secs(timeout))?;
    let stdout = &output.stdout[..output.stdout.len().min(EXEC_CAP)];
    let stderr = &output.stderr[..output.stderr.len().min(EXEC_CAP)];
    let elapsed = (output.elapsed.as_secs_f64() * 100.0).round() / 100.0;
    let mut out = ok();
    out.insert("code".into(), output.code.into());
    out.insert("elapsed".into(), json!(elapsed));
    out.insert(
        "out".into(),
        ctx.platform.system.decode_output(stdout).into(),
    );
    out.insert(
        "err".into(),
        ctx.platform.system.decode_output(stderr).into(),
    );
    Ok(out)
}

fn op_screen(ctx: &ServerCtx) -> OpResult {
    let png = ctx.platform.system.screenshot_png()?;
    let mut out = ok();
    out.insert("png".into(), base64_encode(&png).into());
    Ok(out)
}

fn op_msg(ctx: &ServerCtx, args: &Map<String, Value>) -> OpResult {
    ctx.platform.system.msgbox(&arg_str(args, "text", ""))?;
    Ok(ok())
}

fn op_clip_get(ctx: &ServerCtx) -> OpResult {
    let clipboard = ctx
        .platform
        .clipboard
        .as_ref()
        .ok_or_else(|| OpError::Msg("剪贴板不可用".into()))?;
    let mut clipboard = lock(clipboard);
    match clipboard.get_text()? {
        Some(text) => {
            let mut out = ok();
            out.insert("text".into(), text.into());
            Ok(out)
        }
        None => Err(OpError::Msg("读取剪贴板失败".into())),
    }
}

fn op_clip_set(ctx: &ServerCtx, args: &Map<String, Value>) -> OpResult {
    let clipboard = ctx
        .platform
        .clipboard
        .as_ref()
        .ok_or_else(|| OpError::Msg("剪贴板不可用".into()))?;
    lock(clipboard).set_text(&arg_str(args, "text", ""))?;
    Ok(ok())
}

fn op_desktop_begin(ctx: &ServerCtx, args: &Map<String, Value>) -> OpResult {
    let factory = ctx.platform.capturer.as_ref().ok_or_else(|| {
        OpError::Msg("远程桌面需要图形会话（Windows 或 Linux/X11 被控端）".into())
    })?;
    let mut capturer = factory()?;
    let monitors = capturer.monitors()?;
    let quality = Quality::parse_lenient(args.get("quality").and_then(Value::as_str));
    let max_scale = quality::max_scale(arg_u32(args, "view_w", 0), &monitors);
    let cur_scale = match quality {
        Quality::Fluent | Quality::Eco => 2,
        _ => 1,
    };
    // 被控端以 --read-only 启动时会话强制只读：控制端的 view 消息不能解除（WP4 输入循环据此拦截注入）。
    let force_ro = ctx.config.read_only;
    let state = DesktopState {
        quality,
        monitors: monitors.clone(),
        mon: 0,
        max_scale,
        cur_scale,
        resync: false,
        clip_sync: false,
        ro: force_ro,
        force_ro,
        paused: false,
        clip_last: None,
    };
    let shared = Arc::new(DesktopShared {
        state: Mutex::new(state),
        wake: Condvar::new(),
    });
    let token = ctx
        .tokens
        .issue(TokenRec::Desktop(shared), ctx.clock.now())?;
    let mut out = ok();
    out.insert("token".into(), token.into());
    out.insert("quality".into(), to_value(&quality));
    out.insert("monitors".into(), to_value(&monitors));
    out.insert("max_scale".into(), max_scale.into());
    Ok(out)
}

fn op_info(ctx: &ServerCtx, sess: &Session) -> Map<String, Value> {
    let mut out = ok();
    out.extend(ctx.platform.system.info());
    out.insert("host".into(), ctx.platform.system.host_name().into());
    out.insert("user".into(), ctx.platform.system.user_name().into());
    out.insert("platform".into(), ctx.platform.name.into());
    // 现有 Python 控制端无条件读取 info.python；Rust 端填自己的版本串，避免它 KeyError。
    out.insert("python".into(), ctx.config.app_version.clone().into());
    out.insert(
        "cpu".into(),
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .into(),
    );
    out.insert("cwd".into(), path_text(&sess.cwd).into());
    // caps 同时反映平台能力和 --read-only / --no-exec 策略，控制端据此置灰不可用的入口。
    out.insert(
        "caps".into(),
        to_value(&ctx.platform.caps(ctx.config.read_only, ctx.config.no_exec)),
    );
    out
}

fn op_speed_begin(ctx: &ServerCtx, args: &Map<String, Value>) -> OpResult {
    let mb = arg_u64_or_default(args, "mb", 256).min(8192);
    let size = mb * 1024 * 1024;
    let down = arg_str(args, "dir", "down") != "up";
    let token = ctx
        .tokens
        .issue(TokenRec::Speed { size, down }, ctx.clock.now())?;
    let mut out = ok();
    out.insert("token".into(), token.into());
    out.insert("size".into(), size.into());
    Ok(out)
}

/// 列出 `root` 下的目录、小文件和大文件（`get_begin` 的目录模式）。
///
/// 与参考实现的 `os.walk` 对齐：读不了的子目录和取不到大小的文件直接跳过，不让整个列举失败；
/// 以 `.` 开头的子目录不进。目录链接（符号链接、junction）只登记进 `dirs`、不进去——
/// 参考实现在 Windows 上会跟着 junction 一路递归，遇到指向自己的 junction 要到路径超长才停。
fn walk(
    fs: &dyn Fs,
    root: &Path,
    dir: &Path,
    dirs: &mut Vec<String>,
    batch: &mut Vec<(String, u64)>,
    big: &mut Vec<(String, u64)>,
    total: &mut u64,
) {
    // 用显式的栈逐层推进，不用递归：目录树再深也不会把连接线程的栈压爆。
    // 遇到子目录先把它压进栈，下一轮先处理它，访问顺序和递归版、`os.walk` 一样是深度优先。
    // Note: 深目录为什么必须用显式栈，见 .agents/notes/implemented/bug-fix/2026-12-04-rust-connection-threads-never-die.md
    let Some(entries) = fs.read_dir(dir).ok() else {
        return;
    };
    let mut stack = vec![WalkFrame {
        dir: dir.to_path_buf(),
        entries: entries.into_iter(),
    }];
    while let Some(mut frame) = stack.pop() {
        let Some((name, meta)) = frame.entries.next() else {
            continue;
        };
        let path = frame.dir.join(&name);
        let rel = rel_string(root, &path);
        let mut child = None;
        if meta.is_link {
            // 链接按目标归类：目标取不到（悬空链接、无权限）就跳过，同 os.path.getsize 失败。
            match fs.metadata(&path) {
                Ok(target) if target.is_dir => {
                    if !name.starts_with('.') {
                        dirs.push(rel);
                    }
                }
                Ok(target) => add_file(&rel, target.len, batch, big, total),
                Err(_) => {}
            }
        } else if meta.is_dir {
            // 读不了的子目录照样列进 dirs，只是不进去（同 os.walk）。
            if !name.starts_with('.') {
                dirs.push(rel);
                child = fs.read_dir(&path).ok();
            }
        } else {
            add_file(&rel, meta.len, batch, big, total);
        }
        // 父目录先放回去，子目录压在它上面：下一轮先处理子目录。
        stack.push(frame);
        if let Some(entries) = child {
            stack.push(WalkFrame {
                dir: path,
                entries: entries.into_iter(),
            });
        }
    }
}

/// 目录遍历里正在列的一层：目录本身和它还没处理的条目。
struct WalkFrame {
    dir: PathBuf,
    entries: std::vec::IntoIter<(String, Meta)>,
}

fn add_file(
    rel: &str,
    size: u64,
    batch: &mut Vec<(String, u64)>,
    big: &mut Vec<(String, u64)>,
    total: &mut u64,
) {
    if size < BATCH_SMALL_MAX {
        batch.push((rel.to_owned(), size));
    } else {
        big.push((rel.to_owned(), size));
    }
    *total += size;
}

fn rel_string(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|rel| {
            rel.components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_else(|_| path.to_string_lossy().into_owned())
}

fn resolve(ctx: &ServerCtx, sess: &Session, p: &str) -> Result<PathBuf, OpError> {
    Ok(sess.resolve(ctx.fs.as_ref(), p)?)
}

fn with_cwd(sess: &Session) -> Map<String, Value> {
    let mut out = ok();
    out.insert("cwd".into(), path_text(&sess.cwd).into());
    out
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

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn to_value<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

fn arg_str(args: &Map<String, Value>, key: &str, default: &str) -> String {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default)
        .to_owned()
}

fn arg_u64(args: &Map<String, Value>, key: &str, default: u64) -> u64 {
    args.get(key).and_then(Value::as_u64).unwrap_or(default)
}

fn arg_u32(args: &Map<String, Value>, key: &str, default: u32) -> u32 {
    u32::try_from(arg_u64(args, key, u64::from(default))).unwrap_or(u32::MAX)
}

/// 必填的字符串参数：缺失或不是字符串时回错误，不猜默认值。
/// 参考实现在这些操作上写的是 `a["path"]`，缺键会抛 `KeyError`、回错误响应；
/// 猜成当前目录的话，`del` 这种操作会作用到整个会话目录上。
fn arg_required(args: &Map<String, Value>, key: &str) -> Result<String, OpError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| OpError::Msg(format!("缺少参数: {key}")))
}

/// 参考实现写的是 `int(a.get(k) or 默认值)`：缺省和显式的 0 都按默认值处理。
fn arg_u64_or_default(args: &Map<String, Value>, key: &str, default: u64) -> u64 {
    match arg_u64(args, key, default) {
        0 => default,
        value => value,
    }
}

/// 参考实现在 `stat`、`get_begin` 里先判存在性，路径不存在时回的是「不存在: <path>」。
fn missing_as(path: &Path, error: io::Error) -> OpError {
    if error.kind() == io::ErrorKind::NotFound {
        OpError::Msg(format!("不存在: {}", path.display()))
    } else {
        error.into()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[usize::from(b0 >> 2)]);
        out.push(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]);
        out.push(if chunk.len() > 1 {
            TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            TABLE[usize::from(b2 & 0x3f)]
        } else {
            b'='
        });
    }
    String::from_utf8(out).expect("base64 只含 ASCII")
}

enum OpError {
    NotFound(String),
    Permission(String),
    Msg(String),
}

impl OpError {
    fn into_map(self) -> Map<String, Value> {
        match self {
            Self::NotFound(message) => error(format!("找不到: {message}")),
            Self::Permission(message) => error(format!("权限不足: {message}")),
            Self::Msg(message) => error(message),
        }
    }
}

impl From<io::Error> for OpError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => Self::NotFound(error.to_string()),
            io::ErrorKind::PermissionDenied => Self::Permission(error.to_string()),
            _ => Self::Msg(error.to_string()),
        }
    }
}

impl From<PlatformError> for OpError {
    fn from(error: PlatformError) -> Self {
        Self::Msg(error.to_string())
    }
}

type OpResult = Result<Map<String, Value>, OpError>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{ReadSeek, WriteSeek};
    use std::sync::mpsc;
    use std::thread;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "测试用的深树只支持读取")
    }

    fn dir_meta() -> Meta {
        Meta {
            is_dir: true,
            len: 0,
            mtime: 0,
            is_link: false,
        }
    }

    /// 一棵按需生成的深树：每层只有一个子目录 `d`，到 `depth` 层为止。
    struct DeepTree {
        root: PathBuf,
        depth: usize,
    }

    impl Fs for DeepTree {
        fn metadata(&self, _p: &Path) -> io::Result<Meta> {
            Ok(dir_meta())
        }

        fn symlink_metadata(&self, p: &Path) -> io::Result<Meta> {
            self.metadata(p)
        }

        fn read_dir(&self, p: &Path) -> io::Result<Vec<(String, Meta)>> {
            // 每深一层，路径多出「分隔符 + d」两个字符。
            let level = (p.as_os_str().len() - self.root.as_os_str().len()) / 2;
            if level >= self.depth {
                return Ok(Vec::new());
            }
            Ok(vec![("d".to_owned(), dir_meta())])
        }

        fn create_dir_all(&self, _p: &Path) -> io::Result<()> {
            Err(unsupported())
        }

        fn remove_all(&self, _p: &Path) -> io::Result<()> {
            Err(unsupported())
        }

        fn canonicalize(&self, _p: &Path) -> io::Result<PathBuf> {
            Err(unsupported())
        }

        fn read_link(&self, _p: &Path) -> io::Result<PathBuf> {
            Err(unsupported())
        }

        fn open_read(&self, _p: &Path) -> io::Result<Box<dyn ReadSeek>> {
            Err(unsupported())
        }

        fn open_rw(&self, _p: &Path) -> io::Result<Box<dyn WriteSeek>> {
            Err(unsupported())
        }

        fn create_truncate(&self, _p: &Path) -> io::Result<Box<dyn WriteSeek>> {
            Err(unsupported())
        }

        fn read_to_string(&self, _p: &Path) -> io::Result<String> {
            Err(unsupported())
        }

        fn write_string(&self, _p: &Path, _s: &str) -> io::Result<()> {
            Err(unsupported())
        }
    }

    #[test]
    fn walk_does_not_recurse_into_the_thread_stack() {
        const DEPTH: usize = 3000;
        const STACK: usize = 128 * 1024;
        let tree = DeepTree {
            root: PathBuf::from("/tree"),
            depth: DEPTH,
        };
        let root = tree.root.clone();
        let (done_tx, done_rx) = mpsc::channel();
        // 放在小栈线程里跑：递归实现到不了这么深，而栈溢出会让整个测试进程被中止。
        let worker = thread::Builder::new()
            .stack_size(STACK)
            .spawn(move || {
                let mut dirs = Vec::new();
                walk(
                    &tree,
                    &root,
                    &root,
                    &mut dirs,
                    &mut Vec::new(),
                    &mut Vec::new(),
                    &mut 0,
                );
                let _ = done_tx.send(dirs.len());
            })
            .unwrap();
        match done_rx.recv_timeout(Duration::from_secs(30)) {
            Ok(count) => assert_eq!(count, DEPTH),
            Err(error) => panic!("遍历没有在截止时间内结束: {error}"),
        }
        worker.join().unwrap();
    }
}
