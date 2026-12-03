# RatDesk Vue 原生桌面应用

**Windows 交付入口是 RatDesk.exe。** Vue 3 + TypeScript + Vite 嵌入 WinForms/WebView2 原生窗口，沿用 Dusk 深色主题、原生标题栏、圆角组件与动画。不会回退或弹出旧 Tkinter 界面，Python 只在隐藏的本地后端进程中复用既有 RatDesk 协议。

## 构建与使用

需要 Node.js 24（已验证）、.NET SDK / Desktop Runtime 9、WebView2 Runtime、Python 3.8+。在 frontend 目录：

```powershell
npm ci
npm run desktop:build
.\launch-desktop.cmd
```

发布文件位于 `native/publish/RatDesk.exe`，DLL、web、core 资源需整体保留。可设置 `RATDESK_PYTHON` 为可信解释器的绝对路径，否则使用 PATH。如果当前正式窗口存在共享或连接会话，使用 `node scripts/build-native.mjs --staged` 独立构建，停止会话后再替换正式目录。

- **设备**：添加或选择已保存设备；支持直连 IP 和中继地址 + ID。手动刷新探测在线状态，不自动探测或连接。单击设备或圆形连接按钮输入密码，首次连接核对并确认 TLS 指纹；认证成功自动打开远程桌面，已连接设备单击可重新进入画面。可选择用 Windows DPAPI 记住密码，指纹变化时拒绝连接。
- **远程桌面**：实时增量画面、画质、显示器、仅查看/键鼠控制、重同步、全屏、剪贴板与拖放上传。默认仅查看，用户主动启用控制后才转发输入。
- **远程工具**：文件浏览、创建目录、文件/目录上传下载、断点续传、进度及明确取消断开、删除确认；命令行、双向测速、剪贴板收发、截图预览及保存、系统信息与 WoL。
- **本机共享**：默认停止；用户主动启动才监听端口。随机临时密码或自定义至少 16 位密码；展示物理网卡优先的 IP、端口、ID、认证会话数、失败原因和中继注册状态。远端认证成功时弹出 Windows 系统通知「远端已连接到本机」；端口探测、认证失败、断开连接不弹出。中继必须显式启用并配置服务器；默认关闭，不自动设置 UPnP、路由或防火墙。停止或关闭窗口结束该实例拥有的服务和会话。

真实主机簿位于当前用户 `~/.ratdesk/hosts.json`。原有密码或中继密钥不被主机簿响应返回至 WebView；用户输入的密码只通过本地 IPC 传递，未选择记住时不持久化。替换目标清除旧凭据。不要对不受信任的设备开放共享。

## 架构

- `src/App.vue`、`src/components/DevicePage.vue`、`DeviceEditor.vue`、`SharePage.vue`、`SettingsPage.vue`：Dusk 页面、状态与表单。
- `src/components/ConnectDialog.vue`、`RemotePanel.vue`、`RemoteDesktop.vue`：认证与指纹确认、真实远程操作工作区、Canvas 增量画面与受控键鼠。
- `src/useDeviceBook.ts`、`src/desktopAdapter.ts`：会话、在线探测、状态与固定操作集合；`src/adapter.ts` 仅供隔离 mock 测试。
- `native/Program.cs`、`HostBridge.cs`、`ShareBridge.cs`、`SessionBridge.cs`：Windows 窗口与受限 WebView2 IPC。虚拟本地 origin，不启动 HTTP 服务；后台 stdio 进程由原生窗口持有。文件选择、保存、剪贴板和拖放路径由原生宿主处理，拒绝任意本机文件路径 IPC。
- `native/NetworkAddressCatalog.cs`：只读 Windows 网卡状态、硬件标志和 IPv4 网关，排序并保留全部监听候选。
- `pc/ui_session.py`：复用 `pc/ratdesk.py` 的 Cli、DesktopSession、主机簿、TLS 和中继能力；只连接选中的已保存设备。首次信任成功认证后才固定指纹；原网络协议不变。窗口关闭时释放所属会话。
- `pc/ratdesk.py`：原有核心及被控端，共享以 stdio 就绪、认证事件和中继状态为准。保留独立 PC CLI 兼容入口，新应用从不调用旧 GUI。

## 测试

```powershell
npm run build
npm test
npm run test:ui
npm run test:desktop
npm run test:remote
npm run test:motion
```

离线 HTML 仅用于内部自动化验证，不是发布入口。远程 UI 点测使用合成帧、虚构设备与临时 HOME；不会连接真实设备或改变剪贴板、文件、输入和路由。

原生应用自测：

```powershell
$process = Start-Process -FilePath native/publish/RatDesk.exe -ArgumentList '--self-test' -PassThru
$process.WaitForExit(60000)
$process.ExitCode
```

真实原生窗口在临时 HOME、仅 127.0.0.1 随机端口下验证共享认证、会话连接、系统信息、断开、主机簿、旧入口拒绝、原生标题栏和动画。通知自测通过同一认证事件回调计数：端口探测、错误密码及断开不触发，两次成功认证各触发一次；不弹出真实系统通知。自测日志与截图位于发布目录；实际远端画面不用于测试截图。

从仓库根执行：

```powershell
python -B -m unittest discover -s pc/tests -p "test_ui_*.py" -v
node .agents/skills/agent-notes/scripts/verify-agent-notes.mjs
node .agents/skills/project-docs/scripts/check-docs-links.mjs
node .agents/skills/stable-tests/scripts/verify-test-stability.mjs
```

## 界面来源

Dusk（LoMoCatAp/Dusk）本机 main 参考提交 `9fa856d92bbc3cd116702f9ce4b88a1ced214885`：src/App.vue（导航与切换）、src/style.css（配色、间距、交互控件）、src/i18n.ts（语言过渡）、src/components/SettingSwitch.vue、src/components/DockToggle.vue。源许可见 [DUSK-LICENSE.txt](DUSK-LICENSE.txt)，Dusk 原项目未修改。鼠形标志在 `assets/ratdesk.svg`，可执行 npm run icon:generate 更新 ICO。
