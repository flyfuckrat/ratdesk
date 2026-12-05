//! 画质档与缩放策略（spec §6.1）。这些是被控端内部策略，不是线路契约。

use ratdesk_proto::msg::{Monitor, Quality};

/// 帧率上限（py:1915）。
pub const FPS_MAX: u32 = 30;

/// 画质档参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preset {
    /// 固定缩放；`auto` 为 1，实际缩放由自适应决定。
    pub scale: u8,
    pub fps_max: u32,
    pub zlib_level: u32,
}

/// 各档参数（py:1920）。
pub fn preset(q: Quality) -> Preset {
    match q {
        Quality::Auto | Quality::Hd => Preset {
            scale: 1,
            fps_max: FPS_MAX,
            zlib_level: 1,
        },
        Quality::Fluent => Preset {
            scale: 2,
            fps_max: FPS_MAX,
            zlib_level: 1,
        },
        Quality::Eco => Preset {
            scale: 2,
            fps_max: 10,
            zlib_level: 6,
        },
    }
}

/// `desktop_begin` 的 `max_scale`：主屏宽 > `view_w × 1.4` 时取 `min(4, ceil(主屏宽 / view_w))`，否则 1；
/// `view_w == 0` 表示控制端没传，取 1（py:891–905）。「主屏宽」取所有显示器里最大的 w。
pub fn max_scale(view_w: u32, monitors: &[Monitor]) -> u8 {
    if view_w == 0 {
        return 1;
    }
    let main_w = monitors.iter().map(|m| m.w).max().unwrap_or(0);
    if u64::from(main_w) * 10 <= u64::from(view_w) * 14 {
        return 1;
    }
    let scale = main_w.div_ceil(view_w).clamp(1, 4);
    u8::try_from(scale).unwrap_or(4)
}
