//! 输入循环（C→S）：解析 InputEvent，注入键鼠，更新共享状态并唤醒画面流（spec §6.3；py:3709–3810）。

use std::sync::Arc;

use super::DesktopShared;
use crate::server::{Conn, ServerCtx};

/// 运行输入循环直到 `bye` 或连接断开。帧空间坐标按 `cur_scale` 和显示器偏移换算并夹在当前屏内；
/// `paused` 时丢弃键鼠；`ro` 时忽略所有注入；`release` 松开所有已按下的键和鼠标键。
pub fn run(ctx: &ServerCtx, conn: &mut dyn Conn, shared: Arc<DesktopShared>) {
    unimplemented!("WP4：参 spec §6.3")
}
