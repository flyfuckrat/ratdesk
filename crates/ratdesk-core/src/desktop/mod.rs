//! 远程桌面被控端逻辑（平台无关）：会话共享状态、画质策略、差分、画面流与输入循环（spec §6）。

pub mod diff;
pub mod input;
pub mod quality;
pub mod stream;

use std::sync::{Condvar, Mutex};

use ratdesk_proto::msg::{Monitor, Quality};

/// 同一被控端最多同时运行的画面流（spec §6；py:550）。
pub const MAX_STREAMS: usize = 3;

/// 一个桌面令牌对应的会话状态，由 stream、input 两条连接共享。
#[derive(Debug, Default)]
pub struct DesktopShared {
    pub state: Mutex<DesktopState>,
    /// 输入事件 / 切屏 / resync 时唤醒画面流。
    pub wake: Condvar,
}

/// 会话可变状态（对应 Python 里 desktop 令牌记录的各个键）。
#[derive(Debug, Default, Clone)]
pub struct DesktopState {
    pub quality: Quality,
    pub monitors: Vec<Monitor>,
    pub mon: usize,
    /// 控制端屏宽决定的缩放下限（spec §6.1）。
    pub max_scale: u8,
    /// 画面流当前实际使用的缩放（input 换算坐标用）。
    pub cur_scale: u8,
    pub resync: bool,
    pub clip_sync: bool,
    /// 只读查看（`view` 消息）。
    pub ro: bool,
    /// 被控端以 `--read-only` 启动时为真：会话强制只读，控制端的 `view` 不能解除。
    pub force_ro: bool,
    /// 画面暂停中（此时丢弃键鼠注入）。
    pub paused: bool,
    /// 最近一次由控制端写入的剪贴板文本（避免回声）。
    pub clip_last: Option<String>,
}

/// 运行中画面流的计数（上限 [`MAX_STREAMS`]）。
/// **〔未定〕** v1.15 「并发会话共享抓屏」后的语义待核对（spec §9），WP4 先照 py:550 实现。
#[derive(Debug, Default)]
pub struct DesktopRegistry {
    running: Mutex<usize>,
}

impl DesktopRegistry {
    /// 占一个名额；满了返回 `false`。
    pub fn acquire(&self) -> bool {
        let mut running = self
            .running
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *running >= MAX_STREAMS {
            return false;
        }
        *running += 1;
        true
    }

    pub fn release(&self) {
        let mut running = self
            .running
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *running = running.saturating_sub(1);
    }
}
