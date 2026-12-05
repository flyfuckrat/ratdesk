//! Windows 实现（WP5）：GDI BitBlt 抓屏（与 v1.15 等价，DXGI 另开卡）、SendInput、
//! 剪贴板、光标形状、锁屏 / 安全桌面检测、PowerShell 截图与消息框、DPAPI。
//! 行为参照 py:1931 起的 Windows 段；共享抓屏（v1.15，多会话只 BitBlt 一次）一并实现。
