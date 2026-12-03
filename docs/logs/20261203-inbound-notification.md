# 开发日志：Windows 入站连接系统通知

- **日期**：2026-12-03
- **范围**：原生 Windows 宿主；基于 d3d5ef9 的设备直达与真实会话实现，不修改跨端协议或 Vue 布局。

## 改动

- ShareBridge：从所属 ui-share 子进程的认证成功事件触发通知，要求会话数递增；不根据定时状态查询触发，也不暴露连接地址或密码。
- Program：在窗口 UI 线程使用 Windows NotifyIcon 显示「远端已连接到本机」，自动移除临时托盘图标，窗口关闭时释放资源；不增加应用内提示。
- 原生自测：端口探测及错误密码后确认通知数为零；正确认证增加一次，断开不增加；通过真实设备列表再次连接并自动打开远程桌面，最终通知数为二。仅使用独立的回环夹具，不捕获远端画面。

## 已执行验证

- frontend：`node scripts/build-native.mjs --staged`，构建成功，存在既有 WindowsBase MSB3277 警告。
- 正常发布入口：`node scripts/build-native.mjs` 通过；RatDesk.dll 与通过自测的 staged 构建 SHA-256 一致。
- 发布目录的 RatDesk.exe `--self-test`：退出码 0，inboundNotifications=2，nativeMotion=navigation-and-dock-verified。验证设备单击进入连接及认证后自动打开桌面，实际画面捕获受夹具限制。
- 仓库根：`python -B -X utf8 -m unittest discover -s pc/tests -p "test_ui_*.py" -v`，9 项全部通过。
- frontend：`npm test`，7 项全部通过；`node scripts/offline.mjs` 及 `npm run test:remote` 通过（隔离合成画面与远程操作夹具）。

- 决策笔记、文档链接、测试稳定性检查均通过。

## 验证边界

自测将实际系统通知出口替换为回调计数，未手工验证 Windows 通知中心呈现或勿扰模式下的行为；未接入真实远端、未中断已有会话、未运行 Android 或可选 Tauri 构建。未变更协议。
