//! 瓦片差分：64 px 瓦片比较前后两屏，合并成变化矩形（py:3278–3335）。

use ratdesk_proto::desktop::Rect;

/// 差分粒度（py:1914）。
pub const TILE: u32 = 64;

/// 比较两屏 BGRX 缓冲（同尺寸、同 stride），返回帧空间里的变化矩形；无变化返回空。
/// 合并策略照 Python 实现，结果矩形不得重叠、不得越界。
pub fn changed_rects(cur: &[u8], prev: &[u8], sw: u32, sh: u32, stride: usize) -> Vec<Rect> {
    unimplemented!("WP4：参 py:3278")
}
