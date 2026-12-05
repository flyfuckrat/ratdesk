//! 会话工作目录与 `--root` 路径守卫（spec §4.4 文首、§5；py:483–515）。

use std::io;
use std::path::{Component, Path, PathBuf};

use crate::fs::Fs;

/// 一条控制连接的会话状态。
#[derive(Debug, Clone)]
pub struct Session {
    pub root: Option<PathBuf>,
    pub cwd: PathBuf,
}

impl Session {
    /// 有 root 时 cwd 从 root 开始，否则从进程当前目录开始。
    pub fn new(root: Option<PathBuf>, process_cwd: PathBuf) -> Self {
        let root = root.map(|r| {
            if r.is_absolute() {
                r
            } else {
                process_cwd.join(r)
            }
        });
        let cwd = root.clone().unwrap_or(process_cwd);
        Self { root, cwd }
    }

    // Note: 词法规范化在前、链接（含悬空链接）跟到底的解析顺序，见
    // .agents/notes/implemented/bug-fix/2026-12-04-rust-controlled-end-fs-semantics.md
    /// 相对路径按 cwd 解析并规范化；设了 root 时，解析结果（跟随符号链接后）必须在 root 内，
    /// 否则返回 `PermissionDenied`（错误文案参照 Python）。Windows 上比较时不区分大小写。
    pub fn resolve(&self, fs: &dyn Fs, p: &str) -> io::Result<PathBuf> {
        let candidate = if Path::new(p).is_absolute() {
            PathBuf::from(p)
        } else {
            self.cwd.join(p)
        };
        // 先做词法规范化（消解 `.` 和 `..`），再按需解析链接，
        // 与参考实现的 normpath(abspath(p)) 加 realpath 一致。
        let candidate = lexical_absolute(candidate)?;
        match &self.root {
            Some(root) => check_root(fs, root, candidate),
            None => Ok(candidate),
        }
    }
}

/// 词法上的绝对路径：消解 `.` 和 `..`，不碰文件系统。
/// 对应参考实现的 `os.path.normpath(os.path.abspath(p))`，`cd ..` 之后回给控制端的 `cwd`
/// 不能带着 `..`。
fn lexical_absolute(path: PathBuf) -> io::Result<PathBuf> {
    std::path::absolute(path)
        .map(dots_resolved)
        .map(display_path)
}

/// 按路径组件消解 `..`：前一段是普通目录名就回退一级，紧跟在根目录后面的 `..` 直接去掉
/// （同 `os.path.normpath`）。`std::path::absolute` 只在 Windows 上做这件事，POSIX 上会保留 `..`。
fn dots_resolved(path: PathBuf) -> PathBuf {
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    resolved.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    resolved.pop();
                }
            }
            component => resolved.push(component.as_os_str()),
        }
    }
    resolved
}

/// 去掉 Windows 的 `\\?\` 前缀。`std::path::absolute` 和 `canonicalize` 都会加这个前缀，
/// 回给控制端的 `cwd` / `base` 应当和参考实现一样是普通路径。长路径不受影响：
/// std 在调用系统接口时会按需把前缀加回去。
fn display_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.as_os_str().to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path
}

/// 把批量传输的相对路径安全地拼到 `base` 下（规则见 `ratdesk_proto::batch::validate_rel`），
/// 设了 root 时再做一次越界检查。
pub fn safe_join(fs: &dyn Fs, base: &Path, rel: &str, root: Option<&Path>) -> io::Result<PathBuf> {
    let parts = ratdesk_proto::batch::validate_rel(rel).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("非法相对路径: {rel:?}"),
        )
    })?;
    let mut path = base.to_path_buf();
    for part in parts {
        path.push(part);
    }
    match root {
        Some(root) => check_root(fs, root, path),
        None => Ok(path),
    }
}

fn check_root(fs: &dyn Fs, root: &Path, candidate: PathBuf) -> io::Result<PathBuf> {
    // root 本身可能还不存在（全新部署时 `--root` 指向还没建的目录）：和候选项用同一种方式解析，
    // 否则一边带 Windows 的 `\\?\` 前缀、一边不带，前缀比较永远对不上，所有路径都会被误判越界。
    let canonical_root = canonicalize_lenient(fs, root)?;
    let canonical_candidate = canonicalize_lenient(fs, &candidate)?;
    if !is_within(&canonical_root, &canonical_candidate) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("路径超出被控端 --root 限制: {}", candidate.display()),
        ));
    }
    Ok(display_path(canonical_candidate))
}

/// 解析出 `path` 的真实位置。`canonicalize` 对不存在的路径和悬空链接会失败：这时先把父目录
/// 解析出来、拼上最后一段；最后一段如果是悬空链接，再顺着链接目标解析。
/// 参考实现的 `os.path.realpath` 就是这么做的——少了这一步，root 里的悬空链接能把写入引到 root 外。
fn canonicalize_lenient(fs: &dyn Fs, path: &Path) -> io::Result<PathBuf> {
    resolve_lenient(fs, path, 0)
}

/// 跟随链接的最大层数，防止悬空链接互相指向时无限递归。
const MAX_LINK_DEPTH: usize = 32;

fn resolve_lenient(fs: &dyn Fs, path: &Path, depth: usize) -> io::Result<PathBuf> {
    if let Ok(canonical) = fs.canonicalize(path) {
        return Ok(canonical);
    }
    let Some(parent) = path.parent() else {
        return fs.canonicalize(path);
    };
    if parent == path {
        return fs.canonicalize(path);
    }
    let canonical_parent = resolve_lenient(fs, parent, depth)?;
    let Some(name) = path.file_name() else {
        return Ok(canonical_parent);
    };
    let candidate = canonical_parent.join(name);
    let Ok(target) = fs.read_link(&candidate) else {
        // 最后一段只是还不存在：用父目录的真实位置拼出来就够了。
        return Ok(candidate);
    };
    if depth >= MAX_LINK_DEPTH {
        return Err(io::Error::other("符号链接层数过多"));
    }
    let target = if target.is_absolute() {
        target
    } else {
        canonical_parent.join(target)
    };
    resolve_lenient(fs, &target, depth + 1)
}

fn is_within(root: &Path, candidate: &Path) -> bool {
    if candidate == root {
        return true;
    }
    #[cfg(windows)]
    {
        let root = root.to_string_lossy().to_lowercase();
        let candidate = candidate.to_string_lossy().to_lowercase();
        let prefix = format!("{root}{}", std::path::MAIN_SEPARATOR);
        candidate.starts_with(&prefix)
    }
    #[cfg(not(windows))]
    {
        candidate.starts_with(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dots_are_resolved_on_every_platform() {
        // 用 `/` 分隔：Windows 上同样按组件切开，两种平台的期望值写法一致。
        assert_eq!(
            dots_resolved(PathBuf::from("/a/./b/../c")),
            PathBuf::from("/a/c")
        );
        assert_eq!(dots_resolved(PathBuf::from("/../a")), PathBuf::from("/a"));
        assert_eq!(
            dots_resolved(PathBuf::from("/a/b/../..")),
            PathBuf::from("/")
        );
        assert_eq!(dots_resolved(PathBuf::from("/a/..")), PathBuf::from("/"));
        assert_eq!(dots_resolved(PathBuf::from("/")), PathBuf::from("/"));
    }
}
