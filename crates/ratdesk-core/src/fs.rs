//! 文件系统抽象。真实实现 `RealFs` 在 `ratdesk-platform`；测试用内存实现（WP2 自建）。
//! 只收录被控端操作实际要用的原语（参 spec §4.4–§5），不预留。
//! Note: 哪里跟随链接、哪里不跟随，见 .agents/notes/implemented/bug-fix/2026-12-04-rust-controlled-end-fs-semantics.md

use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

/// 文件元数据（`ls`/`stat` 需要的部分）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    pub is_dir: bool,
    pub len: u64,
    /// 修改时间，Unix 秒。
    pub mtime: i64,
    /// 这条路径本身是不是符号链接或 junction。只有不跟随链接的元数据里才会是 `true`。
    pub is_link: bool,
}

pub trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}
pub trait WriteSeek: Write + Seek + Send {}
impl<T: Write + Seek + Send> WriteSeek for T {}

pub trait Fs: Send + Sync {
    /// 跟随符号链接后的元数据，对应参考实现的 `os.path.isdir/isfile/getsize`。
    /// 悬空链接返回 `NotFound`。
    fn metadata(&self, p: &Path) -> io::Result<Meta>;
    /// 不跟随符号链接的元数据：路径本身是链接时 `is_link` 为 `true`。
    /// Windows 上指向目录的链接（junction、目录符号链接）不跟随时 `is_dir` 也为 `true`，同参考实现的 `os.lstat`；
    /// 判断类型要先看 `is_link`，再看 `is_dir`。
    fn symlink_metadata(&self, p: &Path) -> io::Result<Meta>;
    /// 目录项（名字 + 不跟随链接的元数据）；读不到元数据的项跳过（与 Python `_entries` 一致）。
    fn read_dir(&self, p: &Path) -> io::Result<Vec<(String, Meta)>>;
    fn create_dir_all(&self, p: &Path) -> io::Result<()>;
    /// `del` 语义：文件直接删，目录递归删；路径本身是链接时只删链接，不动目标。
    fn remove_all(&self, p: &Path) -> io::Result<()>;
    /// 解析符号链接后的绝对路径（`--root` 守卫用）。目标不存在时返回 `NotFound`。
    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf>;
    /// `p` 本身是链接时返回它的目标（不跟随）；不是链接时返回错误。
    fn read_link(&self, p: &Path) -> io::Result<PathBuf>;
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn ReadSeek>>;
    /// 打开已有文件读写，不截断（分段并发写入用）。
    fn open_rw(&self, p: &Path) -> io::Result<Box<dyn WriteSeek>>;
    /// 新建或截断为空文件。
    fn create_truncate(&self, p: &Path) -> io::Result<Box<dyn WriteSeek>>;
    fn read_to_string(&self, p: &Path) -> io::Result<String>;
    fn write_string(&self, p: &Path, s: &str) -> io::Result<()>;
}
