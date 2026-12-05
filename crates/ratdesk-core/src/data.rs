//! 数据连接处理：put / get / batch_put / batch_get / speed（spec §5；py:984–1125）。
//! 桌面两条连接转交 [`crate::desktop`]。

use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use ratdesk_proto::batch;
use ratdesk_proto::msg::DataHello;
use ratdesk_proto::wire;
use serde_json::{Map, Value};

use crate::fs::Fs;
use crate::resume::Sidecar;
use crate::server::{Conn, ServerCtx};
use crate::session::safe_join;
use crate::tokens::TokenRec;

/// 文件读写的分块大小（py:64 `CHUNK`）。
pub const CHUNK: usize = 4 * 1024 * 1024;
/// 数据连接的读写超时（spec §4.2；py:1015）。握手期的 30s 对慢链路上的文件段来说太短。
pub const DATA_TIMEOUT: Duration = Duration::from_secs(600);

/// 处理一条数据连接。`hello` 是已读出的首条消息。令牌无效时直接返回（调用方关闭连接，不回应）。
pub fn handle(ctx: &ServerCtx, conn: &mut dyn Conn, peer: &str, hello: DataHello) {
    if let Err(error) = conn.set_timeout(Some(DATA_TIMEOUT)) {
        eprintln!("数据连接 {peer} 设置超时失败: {error}");
        return;
    }
    let Some(rec) = ctx.tokens.get(&hello.token, ctx.clock.now()) else {
        return;
    };
    if let Err(error) = handle_inner(ctx, conn, &rec, &hello) {
        eprintln!("数据连接 {peer} 异常: {error}");
    }
}

fn handle_inner(
    ctx: &ServerCtx,
    conn: &mut dyn Conn,
    rec: &TokenRec,
    hello: &DataHello,
) -> io::Result<()> {
    match rec {
        TokenRec::Put {
            path,
            sidecar,
            size,
            nstreams,
            settle,
            ..
        } => {
            let offset = hello.offset.unwrap_or(0);
            let length = hello.length.unwrap_or(0);
            settle.enter();
            let result = write_segment(ctx.fs.as_ref(), conn, path, offset, length);
            // 完整收到的分段才登记；无论成败都要结束在途计数，否则 put_end 会白等到上限。
            let complete = result.is_ok() && length > 0;
            settle.leave(complete.then_some((offset, length)), |done| {
                if !complete {
                    return;
                }
                let meta = Sidecar {
                    size: *size,
                    nstreams: Some(*nstreams),
                    done: done.to_vec(),
                };
                let text = match serde_json::to_string(&meta) {
                    Ok(text) => text,
                    Err(error) => {
                        eprintln!("{}.lpart 序列化失败: {error}", path.display());
                        return;
                    }
                };
                // 写 sidecar 失败不影响已落盘的数据（参考实现同样只记日志）。
                if let Err(error) = ctx.fs.write_string(sidecar, &text) {
                    eprintln!("写 {} 失败: {error}", sidecar.display());
                }
            });
            result
        }
        TokenRec::Get { path } => {
            let offset = hello.offset.unwrap_or(0);
            let length = hello.length.unwrap_or(0);
            let mut file = ctx.fs.open_read(path)?;
            file.seek(SeekFrom::Start(offset))?;
            let copied = io::copy(&mut file.take(length), &mut *conn)?;
            if copied != length {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "文件段读取提前结束",
                ));
            }
            Ok(())
        }
        TokenRec::BatchPut { path, root, stats } => {
            let mut files = 0u64;
            let mut bytes = 0u64;
            let mut done = Vec::new();
            while let Some((rel, size)) = batch::read_entry_header(conn).map_err(proto_io)? {
                let target = safe_join(ctx.fs.as_ref(), path, &rel, root.as_deref())?;
                if let Some(parent) = target.parent() {
                    ctx.fs.create_dir_all(parent)?;
                }
                let mut file = ctx.fs.create_truncate(&target)?;
                let copied = io::copy(&mut (&mut *conn).take(size), &mut *file)?;
                if copied != size {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "批量文件传输中断",
                    ));
                }
                files += 1;
                bytes += size;
                done.push(rel);
            }
            {
                let mut stats = lock(stats);
                stats.files += files;
                stats.bytes += bytes;
                stats.done.extend(done);
            }
            send_ok(conn, files, bytes)
        }
        TokenRec::BatchGet { path, root, files } => {
            let idx = usize::try_from(hello.idx.unwrap_or(0)).unwrap_or(0);
            let k = usize::try_from(hello.k.unwrap_or(1)).unwrap_or(1).max(1);
            for (rel, size) in files.iter().skip(idx).step_by(k) {
                let source = safe_join(ctx.fs.as_ref(), path, rel, root.as_deref())?;
                batch::write_entry_header(conn, rel, *size).map_err(proto_io)?;
                let mut file = ctx.fs.open_read(&source)?;
                let copied = io::copy(&mut file, &mut *conn)?;
                if copied != *size {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "批量文件读取提前结束",
                    ));
                }
            }
            batch::write_eof(conn).map_err(proto_io)?;
            let mut out = Map::new();
            out.insert("ok".into(), Value::Bool(true));
            wire::write_json(conn, &out).map_err(proto_io)
        }
        TokenRec::Speed { size, down } => {
            let start = ctx.clock.now();
            if *down {
                let buf = vec![0u8; CHUNK];
                let mut sent = 0u64;
                while sent < *size {
                    let n = (*size - sent).min(CHUNK as u64) as usize;
                    conn.write_all(&buf[..n])?;
                    sent += n as u64;
                }
            } else {
                let mut buf = vec![0u8; CHUNK];
                let mut left = *size;
                while left > 0 {
                    let n = left.min(CHUNK as u64) as usize;
                    conn.read_exact(&mut buf[..n])?;
                    left -= n as u64;
                }
            }
            let elapsed = ctx.clock.now().saturating_sub(start).as_secs_f64();
            let mut out = Map::new();
            out.insert("ok".into(), Value::Bool(true));
            out.insert("bytes".into(), (*size).into());
            out.insert("elapsed".into(), elapsed.into());
            wire::write_json(conn, &out).map_err(proto_io)
        }
        TokenRec::Desktop(_) => {
            eprintln!("桌面数据连接尚未实现（WP4）");
            Ok(())
        }
    }
}

fn send_ok(conn: &mut dyn Conn, files: u64, bytes: u64) -> io::Result<()> {
    let mut out = Map::new();
    out.insert("ok".into(), Value::Bool(true));
    out.insert("files".into(), files.into());
    out.insert("bytes".into(), bytes.into());
    wire::write_json(conn, &out).map_err(proto_io)
}

/// 把连接上接下来的 `length` 个字节写到文件 `offset` 处。
fn write_segment(
    fs: &dyn Fs,
    conn: &mut dyn Conn,
    path: &Path,
    offset: u64,
    length: u64,
) -> io::Result<()> {
    let mut file = fs.open_rw(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let copied = io::copy(&mut (&mut *conn).take(length), &mut *file)?;
    if copied != length {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "文件段传输中断",
        ));
    }
    Ok(())
}

fn proto_io(error: ratdesk_proto::ProtoError) -> io::Error {
    io::Error::other(error)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
