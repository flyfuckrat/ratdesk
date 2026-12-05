//! `ratdesk_core::fs::Fs` 的真实实现（std::fs）。

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use ratdesk_core::fs::{Fs, Meta, ReadSeek, WriteSeek};

/// 真实文件系统。
#[derive(Debug, Default, Clone, Copy)]
pub struct RealFs;

impl Fs for RealFs {
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        std::fs::metadata(p).map(meta_of)
    }

    fn symlink_metadata(&self, p: &Path) -> io::Result<Meta> {
        std::fs::symlink_metadata(p).map(meta_of)
    }

    fn read_dir(&self, p: &Path) -> io::Result<Vec<(String, Meta)>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(p)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = match std::fs::symlink_metadata(entry.path()) {
                Ok(meta) => meta_of(meta),
                Err(_) => continue,
            };
            out.push((name, meta));
        }
        Ok(out)
    }

    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        std::fs::create_dir_all(p)
    }

    fn remove_all(&self, p: &Path) -> io::Result<()> {
        let meta = std::fs::symlink_metadata(p)?;
        if meta.is_dir() {
            std::fs::remove_dir_all(p)
        } else if meta.file_type().is_symlink() {
            // 链接本身：只删链接，不动目标。指向目录的链接（符号链接、junction）要用
            // RemoveDirectory 才能删掉，DeleteFile 会报拒绝访问。
            std::fs::remove_file(p).or_else(|error| match std::fs::remove_dir(p) {
                Ok(()) => Ok(()),
                Err(_) => Err(error),
            })
        } else {
            std::fs::remove_file(p)
        }
    }

    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf> {
        std::fs::canonicalize(p)
    }

    fn read_link(&self, p: &Path) -> io::Result<PathBuf> {
        std::fs::read_link(p)
    }

    fn open_read(&self, p: &Path) -> io::Result<Box<dyn ReadSeek>> {
        Ok(Box::new(File::open(p)?))
    }

    fn open_rw(&self, p: &Path) -> io::Result<Box<dyn WriteSeek>> {
        Ok(Box::new(OpenOptions::new().read(true).write(true).open(p)?))
    }

    fn create_truncate(&self, p: &Path) -> io::Result<Box<dyn WriteSeek>> {
        Ok(Box::new(File::create(p)?))
    }

    fn read_to_string(&self, p: &Path) -> io::Result<String> {
        std::fs::read_to_string(p)
    }

    fn write_string(&self, p: &Path, s: &str) -> io::Result<()> {
        std::fs::write(p, s)
    }
}

fn meta_of(meta: std::fs::Metadata) -> Meta {
    let file_type = meta.file_type();
    // Rust 在 Windows 上把 junction 也算作符号链接：不跟随时它既不是目录也不是普通文件。
    let is_link = file_type.is_symlink();
    #[cfg(windows)]
    let is_dir = {
        use std::os::windows::fs::FileTypeExt;
        // 参考实现的 `os.lstat` 把 junction 当目录（`S_ISDIR` 为真），`ls` 里它是 `d: 1`，
        // 控制端才能把它当文件夹点进去。目录位按同样的口径补回来；`is_link` 仍为真，
        // 目录遍历据此不进去。指向目录的符号链接也按目录列出。
        meta.is_dir() || file_type.is_symlink_dir()
    };
    #[cfg(not(windows))]
    let is_dir = meta.is_dir();
    Meta {
        is_dir,
        len: if is_dir { 0 } else { meta.len() },
        mtime: mtime_secs(&meta),
        is_link,
    }
}

fn mtime_secs(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
