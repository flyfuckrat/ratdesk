//! 平台层集成测试的公用工具：真实临时目录、带 watchdog 的辅助命令。
//!
//! 这里的测试都需要真实依赖（真实文件系统、真实 shell），属于集成测试：
//! 各自在系统临时目录下建独立目录，离开作用域时删除，不碰用户的个人路径。
#![allow(dead_code)]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
// 辅助命令及其 watchdog 只在 Windows 上用（建 junction 的 mklink）；类 Unix 用标准库建符号链接。
#[cfg(windows)]
use std::io;
#[cfg(windows)]
use std::process::{Command, Output, Stdio};
#[cfg(windows)]
use std::sync::mpsc;
#[cfg(windows)]
use std::thread;
#[cfg(windows)]
use std::time::Duration;

/// 辅助命令（建 junction 的 mklink）的等待上限。
#[cfg(windows)]
pub const HELPER_DEADLINE: Duration = Duration::from_secs(20);

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// 系统临时目录下的独立目录，离开作用域时删除。
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ratdesk-platform-test-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("应能在系统临时目录下建目录");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Default for TempDir {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // 目录里的链接（junction / 符号链接）目标都在本目录内；remove_dir_all 遇到链接时删的是链接本身。
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub fn write_file(path: &Path, data: &[u8]) {
    std::fs::write(path, data).expect("应能写测试文件");
}

/// 跑一个辅助命令并收集输出，最多等 `deadline`。超时就把它的进程树整个结束并返回 `TimedOut`：
/// 测试不会挂在一个卡住的 mklink 上。
#[cfg(windows)]
pub fn run_helper(command: &mut Command, deadline: Duration) -> io::Result<Output> {
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    let waiter = thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let output = match rx.recv_timeout(deadline) {
        Ok(output) => output,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            terminate_tree(pid);
            // 进程树结束后等待线程会把结果交回来；这里同样有界，收回之后再报错。
            let _ = rx.recv_timeout(HELPER_DEADLINE);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("辅助命令 {deadline:?} 内没有退出"),
            ));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            waiter.join().unwrap();
            return Err(io::Error::other("辅助命令的等待线程异常结束"));
        }
    };
    waiter.join().unwrap();
    output
}

/// 结束 `pid` 及其子进程。清理路径自身也有界：taskkill 卡住时放弃等待，由调用方带着诊断信息失败。
#[cfg(windows)]
fn terminate_tree(pid: u32) {
    let Ok(mut child) = Command::new("taskkill")
        .args(["/F", "/T", "/PID"])
        .arg(pid.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(child.wait());
    });
    let _ = rx.recv_timeout(HELPER_DEADLINE);
}
