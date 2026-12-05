//! 无图形会话时的 `System` 实现：只有 exec 和 info；截图 / 消息框返回 `Unsupported`（照实上报，不假装成功）。
//! Note: 命令串为什么必须原样交给 shell、输出怎么解码，见
//! .agents/notes/implemented/bug-fix/2026-12-04-rust-exec-shell-and-identity.md

use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use ratdesk_core::platform::{ExecOutput, PResult, PlatformError, System};
use serde_json::{Map, Value};

/// 无桌面环境的系统能力。
#[derive(Debug, Default, Clone, Copy)]
pub struct CliSystem;

impl System for CliSystem {
    fn exec(&self, cmd: &str, cwd: &Path, timeout: Duration) -> PResult<ExecOutput> {
        let start = Instant::now();
        let mut command = shell_command(cmd);
        let mut child = command
            .current_dir(cwd)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| PlatformError::Os(e.to_string()))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (stdout_tx, stdout_rx) = mpsc::channel();
        let (stderr_tx, stderr_rx) = mpsc::channel();
        if let Some(mut pipe) = stdout {
            thread::spawn(move || {
                let mut data = Vec::new();
                let _ = pipe.read_to_end(&mut data);
                let _ = stdout_tx.send(data);
            });
        } else {
            let _ = stdout_tx.send(Vec::new());
        }
        if let Some(mut pipe) = stderr {
            thread::spawn(move || {
                let mut data = Vec::new();
                let _ = pipe.read_to_end(&mut data);
                let _ = stderr_tx.send(data);
            });
        } else {
            let _ = stderr_tx.send(Vec::new());
        }

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let out = stdout_rx.recv().unwrap_or_default();
                    let err = stderr_rx.recv().unwrap_or_default();
                    return Ok(ExecOutput {
                        code: exit_code(&status),
                        elapsed: start.elapsed(),
                        stdout: out,
                        stderr: err,
                    });
                }
                Ok(None) => {}
                Err(error) => return Err(PlatformError::Os(error.to_string())),
            }
            if start.elapsed() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                let out = stdout_rx.recv().unwrap_or_default();
                let mut err = stderr_rx.recv().unwrap_or_default();
                // 同参考实现：超时前已经产出的 stdout 照常带回，stderr 前面接一段超时说明。
                let mut prefixed = format!("TIMEOUT after {}s", timeout.as_secs()).into_bytes();
                prefixed.append(&mut err);
                return Ok(ExecOutput {
                    code: -1,
                    elapsed: start.elapsed(),
                    stdout: out,
                    stderr: prefixed,
                });
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn decode_output(&self, bytes: &[u8]) -> String {
        crate::locale::decode_command_output(bytes)
    }

    fn host_name(&self) -> String {
        crate::identity::host_name()
    }

    fn user_name(&self) -> String {
        crate::identity::user_name()
    }

    fn screenshot_png(&self) -> PResult<Vec<u8>> {
        Err(PlatformError::Unsupported("该会话没有截图能力".into()))
    }

    fn msgbox(&self, _text: &str) -> PResult<()> {
        Err(PlatformError::Unsupported("该会话没有消息框能力".into()))
    }

    fn info(&self) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("platform".into(), std::env::consts::OS.into());
        out.insert(
            "cpu".into(),
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .into(),
        );
        out
    }
}

/// 退出码：正常退出取 `code`；类 Unix 上被信号终止时是负的信号号，同参考实现的 `returncode`。
fn exit_code(status: &ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return -signal;
        }
    }
    -1
}

fn shell_command(cmd: &str) -> Command {
    // 整条命令必须原样交给 shell。Command::arg 会按 C 运行库的规则把参数里的双引号转义成
    // 反斜杠加引号，cmd.exe 不认这套规则，带引号的命令（dir "C:\Program Files"）会被改坏。
    // 参考实现用 subprocess 的 shell=True，命令串同样是不加转义地交给 cmd /c 的。
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let mut command = Command::new("cmd");
        command.arg("/C").raw_arg(cmd);
        command
    }
    #[cfg(not(windows))]
    {
        let mut command = Command::new("sh");
        command.arg("-c").arg(cmd);
        command
    }
}
