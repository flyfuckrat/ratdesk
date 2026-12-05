//! 数据通道令牌表：32 字节随机 hex，TTL 120 s，每次使用续期（spec §5；py:518–541）。

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::desktop::DesktopShared;
use crate::settle::PutSettle;

pub const TOKEN_TTL: Duration = Duration::from_secs(120);

/// 批量上传的累计结果（`put_batch_end` 返回）。
#[derive(Debug, Default)]
pub struct BatchStats {
    pub files: u64,
    pub bytes: u64,
    pub done: Vec<String>,
}

/// 令牌指向的工作。可变部分各自加锁：同一个令牌会被多条数据连接并发使用。
#[derive(Debug)]
pub enum TokenRec {
    Put {
        path: PathBuf,
        sidecar: PathBuf,
        size: u64,
        nstreams: u32,
        /// 本次上传的分段；`put_end` 据此判断哪些段必须落地。
        ranges: Vec<(u64, u64)>,
        /// 已完成的分段和在途写入计数，数据连接与 `put_end` 共用。
        settle: PutSettle,
    },
    Get {
        path: PathBuf,
    },
    BatchPut {
        path: PathBuf,
        root: Option<PathBuf>,
        stats: Mutex<BatchStats>,
    },
    BatchGet {
        path: PathBuf,
        root: Option<PathBuf>,
        files: Vec<(String, u64)>,
    },
    /// `down`：被控端发；否则被控端收。
    Speed {
        size: u64,
        down: bool,
    },
    Desktop(Arc<DesktopShared>),
}

#[derive(Debug, Default)]
pub struct Tokens {
    map: Mutex<HashMap<String, (Arc<TokenRec>, Duration)>>,
}

impl Tokens {
    /// 登记一条工作，返回新令牌；顺带清掉已过期的令牌。
    /// 系统随机数拿不到时回错误，由调用方回给控制端，不让连接线程 panic。
    /// Note: 为什么连接线程里不允许 `expect`，见 .agents/notes/implemented/bug-fix/2026-12-04-rust-connection-threads-never-die.md
    pub fn issue(&self, rec: TokenRec, now: Duration) -> io::Result<String> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw)
            .map_err(|error| io::Error::other(format!("系统随机数不可用: {error}")))?;
        let token = ratdesk_proto::hex::encode(&raw);
        let mut map = self.lock();
        map.retain(|_, (_, expires)| *expires > now);
        map.insert(token.clone(), (Arc::new(rec), now + TOKEN_TTL));
        Ok(token)
    }

    /// 查令牌；有效则续期并返回，过期或不存在返回 `None`。
    pub fn get(&self, token: &str, now: Duration) -> Option<Arc<TokenRec>> {
        let mut map = self.lock();
        let (rec, expires) = map.get(token).cloned()?;
        if expires < now {
            map.remove(token);
            return None;
        }
        map.insert(token.to_owned(), (rec.clone(), now + TOKEN_TTL));
        Some(rec)
    }

    /// 按目标路径找最近续期、尚未过期的 `put` 令牌（`put_end` 没带 `token` 时用）。
    pub fn find_put_by_path(&self, path: &Path, now: Duration) -> Option<Arc<TokenRec>> {
        self.lock()
            .iter()
            .filter(|(_, (_, expires))| *expires > now)
            .filter(|(_, (rec, _))| match rec.as_ref() {
                TokenRec::Put { path: found, .. } => same_path(found, path),
                _ => false,
            })
            .map(|(_, (rec, expires))| (*expires, rec.clone()))
            .max_by_key(|(expires, _)| *expires)
            .map(|(_, rec)| rec)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, (Arc<TokenRec>, Duration)>> {
        self.map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// 没设 `--root` 时路径只做词法规范化，大小写还是控制端发来的写法；
/// 参考实现在 Windows 上用 `os.path.normcase` 比较，这里同样不区分大小写。
fn same_path(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}
