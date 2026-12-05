//! 画面流循环（S→C）：抓屏 → 差分 → 编码 → 发送，变化驱动、输入唤醒、auto 自适应缩放、
//! 暂停 / 恢复、光标与剪贴板通知（spec §6.2；py:3459–3700）。

use std::sync::Arc;

use super::DesktopShared;
use crate::platform::Capturer;
use crate::server::{Conn, ServerCtx};

/// 运行画面流直到连接断开或出错；异常结束前尽量发 `stream_end` 说明原因。
/// 发送超时 20 s（spec §4.2）。调度细节（追帧、退避、4 s 驻留）照 Python，见 py:3459 的注释。
pub fn run(
    ctx: &ServerCtx,
    conn: &mut dyn Conn,
    shared: Arc<DesktopShared>,
    capturer: Box<dyn Capturer>,
) {
    unimplemented!("WP4：参 spec §6.2")
}
