//! 系统能力 trait：core 定义，`ratdesk-platform` 实现（依赖反转，参 工作台 08 §1）。
//!
//! 能力缺失时对应字段为 `None`，`caps()` 据此如实上报；**不得**塞一个什么都不做的假实现。

use std::fmt;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use ratdesk_proto::msg::{Caps, Monitor};

#[derive(Debug)]
pub enum PlatformError {
    /// 本平台 / 本会话不支持该能力（附人类可读原因，会原样回给控制端）。
    Unsupported(String),
    /// 画面暂时抓不到（spec §6.2 `paused`）：`reason` 如 `locked`、`no-surface`。
    Blocked { reason: String, msg: String },
    /// 系统调用失败。
    Os(String),
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(m) | Self::Os(m) => f.write_str(m),
            Self::Blocked { msg, .. } => f.write_str(msg),
        }
    }
}

impl std::error::Error for PlatformError {}

pub type PResult<T> = Result<T, PlatformError>;

/// 一屏 BGRX 像素。
#[derive(Debug, Clone, Default)]
pub struct FrameBuf {
    pub w: u32,
    pub h: u32,
    pub stride: usize,
    pub data: Vec<u8>,
}

/// 抓屏。
pub trait Capturer: Send {
    /// 枚举显示器；永不返回空列表（失败时退回整块物理桌面，参 py:2593）。
    fn monitors(&mut self) -> PResult<Vec<Monitor>>;
    /// 抓 `mon` 区域并按 `scale` 缩小，写入 `out`（复用其缓冲）。
    fn grab(&mut self, mon: &Monitor, scale: u8, out: &mut FrameBuf) -> PResult<()>;
    /// 当前光标形状名（spec §6.2 `cursor`）。
    fn cursor_shape(&mut self) -> String;
}

/// 键鼠注入（坐标为虚拟屏绝对坐标）。
pub trait Injector: Send {
    fn move_abs(&mut self, x: i32, y: i32) -> PResult<()>;
    /// 1 左 2 右 3 中 4 X1 5 X2。
    fn button(&mut self, btn: u8, down: bool) -> PResult<()>;
    /// 垂直滚动格数，>0 向上。
    fn wheel(&mut self, d: i32) -> PResult<()>;
    /// 水平滚动格数，>0 向右。
    fn wheel_h(&mut self, d: i32) -> PResult<()>;
    /// Windows 虚拟键码；非 Windows 平台负责转换。
    fn key(&mut self, vk: u8, up: bool) -> PResult<()>;
}

/// 文本剪贴板。
pub trait Clipboard: Send {
    fn get_text(&mut self) -> PResult<Option<String>>;
    fn set_text(&mut self, text: &str) -> PResult<()>;
}

/// `exec` 的结果（spec §4.4）。
#[derive(Debug, Clone, Default)]
pub struct ExecOutput {
    /// 超时为 -1。
    pub code: i32,
    pub elapsed: Duration,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// 杂项系统操作。
pub trait System: Send + Sync {
    /// 用系统 shell 执行；超时杀进程，`code = -1`，stderr 前加 `TIMEOUT after Ns`。
    fn exec(&self, cmd: &str, cwd: &Path, timeout: Duration) -> PResult<ExecOutput>;
    /// 按系统惯例把命令输出字节解码成文本（Windows 控制台代码页等，参 py:146 `_decode_out`）。
    fn decode_output(&self, bytes: &[u8]) -> String;
    /// 整屏截图 PNG。
    fn screenshot_png(&self) -> PResult<Vec<u8>>;
    /// 在被控端弹一个消息框（不阻塞调用方）。
    fn msgbox(&self, text: &str) -> PResult<()>;
    /// `info` 里的平台字段：`platform` 描述串、`mem_total`、`mem_free` 等。
    fn info(&self) -> serde_json::Map<String, serde_json::Value>;
    /// 本机主机名（握手响应和 `info` 用）。默认读环境变量；服务进程里不一定有这些变量，
    /// 平台实现应当改用系统接口。
    fn host_name(&self) -> String {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "unknown".into())
    }
    /// 当前用户名，同上。
    fn user_name(&self) -> String {
        std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "unknown".into())
    }
}

/// 抓屏器工厂（每个桌面会话调用一次）。
pub type CapturerFactory = Box<dyn Fn() -> PResult<Box<dyn Capturer>> + Send + Sync>;

/// 一台被控端的全部能力。字段为 `None` 表示不具备。
/// 整体以 `Arc<Platform>` 在连接线程间共享，所以可变能力包在 `Mutex` 里。
pub struct Platform {
    /// 平台名：`win` / `x11` / `cli`（spec §4.4 `caps.platform`）。
    pub name: &'static str,
    /// 抓屏器工厂：桌面会话开始时才创建（惰性初始化，参 工作台 08 §4）。
    pub capturer: Option<CapturerFactory>,
    pub injector: Option<Mutex<Box<dyn Injector>>>,
    pub clipboard: Option<Mutex<Box<dyn Clipboard>>>,
    pub system: Box<dyn System>,
}

impl fmt::Debug for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Platform")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Platform {
    /// 按实际具备的能力和启动策略生成 `caps`（spec §4.4），不夸大。
    /// 平台能力和策略分开叠加：`--no-exec` 关掉对应的能力开关，`--read-only` 再把能改动被控端的入口关掉。
    pub fn caps(&self, read_only: bool, no_exec: bool) -> Caps {
        let desktop = self.capturer.is_some() && !no_exec;
        let clip = self.clipboard.is_some() && !no_exec;
        let writable = !read_only && !no_exec;
        Caps {
            platform: self.name.to_owned(),
            desktop,
            screen: desktop,
            exec: !no_exec && !read_only,
            clip,
            clip_write: clip && writable,
            msg: desktop && writable,
            read_only,
            no_exec,
        }
    }
}
