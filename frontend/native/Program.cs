using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace RatDesk.Native;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        var test = args.SequenceEqual(new[] { "--self-test" });
        using var form = new RatDeskWindow(test);
        Application.Run(form);
        return form.ExitCode;
    }
}

internal sealed class RatDeskWindow : Form
{
    private const string Origin = "https://ratdesk.local";
    private const string Entry = Origin + "/index.html";
    private const string Repository = "https://github.com/flyingsprialrat/ratdesk";
    private const string BridgeScript = """
        (() => {
          let serial = 0;
          const pending = new Map();
          window.chrome.webview.addEventListener('message', ({data}) => {
            if (!data || typeof data.id !== 'number') return;
            const item = pending.get(data.id);
            if (!item) return;
            pending.delete(data.id); clearTimeout(item.timer);
            if (data.ok) item.resolve(data.result); else item.reject(data.error);
          });
          const invoke = (method, payload, additional = null) => new Promise((resolve, reject) => {
            const id = ++serial;
            const timer = setTimeout(() => { pending.delete(id); reject('storage'); }, method === 'session' ? (['speed','upload','upload_folder','upload_drop','download'].includes(payload?.op) ? 610000 : 95000) : method === 'share' ? 26000 : 15000);
            pending.set(id, {resolve, reject, timer});
            try {
              if (additional) window.chrome.webview.postMessageWithAdditionalObjects({id,method,payload}, additional);
              else window.chrome.webview.postMessage({id, method, payload});
            } catch (err) { pending.delete(id); clearTimeout(timer); reject(err); }
          });
          Object.defineProperty(window, '__RATDESK_LOCAL_BRIDGE__', {
            value: Object.freeze({
              request: payload => invoke('hostbook', payload),
              share: payload => invoke('share', payload),
              session: payload => payload?.op === 'upload_drop'
                ? (typeof chrome.webview.postMessageWithAdditionalObjects === 'function' && payload.files?.length
                  ? invoke('session', {op:'upload_drop'}, payload.files)
                  : Promise.resolve({ok:false,error:'unsupported'}))
                : invoke('session', payload),
              openRepository: () => invoke('open_repository', null),
            }), configurable: false, writable: false
          });
        })();
        """;
    private const string TestScript = """
        (() => {
          function waitFor(check, deadline = 9000) {
            return new Promise((resolve,reject) => {
              const timeout = setTimeout(() => { observer.disconnect(); reject(Error('dom timeout')); }, deadline);
              const observer = new MutationObserver(checkNow);
              function checkNow() {
                if (!check()) return;
                clearTimeout(timeout); observer.disconnect(); resolve();
              }
              observer.observe(document.documentElement,{subtree:true,childList:true,attributes:true,characterData:true});
              checkNow();
            });
          }
          const rows = () => Array.from(document.querySelectorAll('.device-row'));
          const hasRow = name => rows().some(el => el.textContent.includes(name));
          let nativeMotion = 'not-run';
          const report = (ok, failure='') => chrome.webview.postMessage({method:'self-test',ok,nativeMotion,failure});
          window.addEventListener('DOMContentLoaded', async () => {
            try {
              await waitFor(() => hasRow('Desktop') && !document.querySelector('.add-button')?.disabled);
              if (document.body.innerText.includes('TEST_ONLY')) throw Error('credential leak');
              if (document.querySelector('.sidebar-footer') || Object.keys(window.__RATDESK_LOCAL_BRIDGE__).sort().join(',') !== 'openRepository,request,session,share') throw Error('legacy renderer entry');
              if (document.querySelector('.dock-toggle').disabled) throw Error('native session unavailable');
              await new Promise((resolve,reject) => {
                const timer = setTimeout(() => { chrome.webview.removeEventListener('message', handler); reject(Error('IPC test timeout')); }, 4000);
                function handler({data}) {
                  if (data?.id !== -128) return;
                  clearTimeout(timer); chrome.webview.removeEventListener('message', handler);
                  if (data.ok || data.error !== 'unsupported') reject(Error('legacy IPC still reachable')); else resolve();
                }
                chrome.webview.addEventListener('message', handler);
                chrome.webview.postMessage({id:-128,method:'native',payload:null});
              });
              document.querySelector('.nav-item[aria-label="本机共享"]').click();
              await waitFor(() => document.querySelector('#share-port'));
              await waitFor(() => !document.querySelector('.share-status .dock-toggle')?.disabled);
              if (document.body.innerText.includes('原生窗口')) throw Error('legacy share entry');
              const share = window.__RATDESK_LOCAL_BRIDGE__.share;
              const state = await share({op:'status'});
              if (!state.ok || state.state.running) throw Error('sharing unexpectedly active');
              const port = document.querySelector('#share-port');
              port.value = String(state.state.port);
              port.dispatchEvent(new Event('input', {bubbles:true}));
              document.querySelector('.share-status .dock-toggle').click();
              await waitFor(() => document.querySelector('.connection-status strong')?.textContent === '运行中', 24000);
              if (document.querySelector('.share-primary-ip')?.textContent?.trim() !== '127.0.0.1') throw Error('share readiness');
              await waitFor(() => document.querySelector('.share-activity')?.textContent?.includes('等待远端连接'));
              if (!document.querySelector('.share-id')?.textContent?.includes('未启用中继')) throw Error('relay status');
              const secret = document.querySelector('.share-secret input');
              if (!secret || secret.type !== 'password' || secret.value.length !== 24) throw Error('ephemeral password missing');
              if (getComputedStyle(document.querySelector('.share-status .dock-toggle')).borderRadius !== '50%') throw Error('sharing button shape');
              const expectedSecret = secret.value;
              let clipboardFixture = '';
              Object.defineProperty(navigator, 'clipboard', { configurable: true, value: {
                writeText: async value => { clipboardFixture = value; }
              }});
              document.querySelector('.share-primary-copy').click();
              await waitFor(() => document.querySelector('.share-primary-copy')?.dataset.copied === 'true');
              if (clipboardFixture !== '127.0.0.1' || !document.querySelector('.share-primary-copy .copy-feedback-label')) throw Error('IP copy feedback');
              document.querySelector('.secret-toggle').click();
              await waitFor(() => document.querySelector('.share-secret input')?.type === 'text');
              document.querySelector('.secret-toggle').click();
              await waitFor(() => document.querySelector('.share-secret input')?.type === 'password');
              document.querySelector('.share-secret .copy-button').click();
              await waitFor(() => document.querySelector('.share-secret .copy-button')?.dataset.copied === 'true');
              if (clipboardFixture !== expectedSecret || !document.querySelector('.share-secret .copy-feedback-label')) throw Error('password copy feedback');
              clipboardFixture = '';
              await new Promise((resolve,reject) => {
                const timer = setTimeout(() => { chrome.webview.removeEventListener('message', handler); reject(Error('share capture timeout')); }, 12000);
                function handler({data}) {
                  if (!data?.shareReferenceCaptured) return;
                  clearTimeout(timer); chrome.webview.removeEventListener('message', handler); resolve();
                }
                chrome.webview.addEventListener('message', handler);
                chrome.webview.postMessage({method:'self-test-share-reference'});
              });
              // Exercise the actual Vue dialog and the real controller subprocess against owned loopback.
              const hostbook=window.__RATDESK_LOCAL_BRIDGE__.request;
              const before=await hostbook({op:'list'});
              const added=await hostbook({op:'add',revision:before.snapshot.revision,draft:{name:'Native loopback',platform:'windows',mode:'direct',host:'127.0.0.1',port:state.state.port,relay:'',ident:''}});
              if(!added.ok) throw Error('loopback hostbook add');
              document.querySelector('.nav-item[aria-label="设备"]').click();
              window.dispatchEvent(new Event('focus'));
              await waitFor(()=>hasRow('Native loopback'));
              await waitFor(()=>!document.querySelector('.connection-status .dock-toggle')?.disabled);
              rows().find(x=>x.textContent.includes('Native loopback')).click();
              await waitFor(()=>document.querySelector('.connect-dialog[open]'));
              const connectPassword=document.querySelector('#connect-password');
              connectPassword.value=expectedSecret; connectPassword.dispatchEvent(new Event('input',{bubbles:true}));
              document.querySelector('.connect-dialog form').requestSubmit();
              await waitFor(()=>document.querySelector('.connection-status strong')?.textContent==='已连接' && !document.querySelector('.connect-dialog[open]'),12000);
              const connectedStatus=await window.__RATDESK_LOCAL_BRIDGE__.session({op:'status'});
              if(connectedStatus.state?.caps?.desktop !== false){
                // Viewer must open automatically; the test host blocks actual local screen capture.
                await waitFor(()=>document.querySelector('.remote-dialog[open] .remote-desktop-view'));
                await waitFor(()=>document.querySelector('.remote-dialog[open] .remote-error'));
                document.querySelector('.remote-dialog .remote-panel-header button').click();
                await waitFor(()=>!document.querySelector('.remote-dialog[open]'));
                rows().find(x=>x.textContent.includes('Native loopback')).click();
                await waitFor(()=>document.querySelector('.remote-dialog[open] .remote-desktop-view'));
                document.querySelector('.remote-dialog .remote-panel-header button').click();
                await waitFor(()=>!document.querySelector('.remote-dialog[open]'));
              }
              const infoButton=[...document.querySelectorAll('.mock-action')].find(x=>x.textContent.includes('系统信息'));
              if(!infoButton||infoButton.disabled)throw Error('connected actions disabled');
              infoButton.click();
              await waitFor(()=>document.querySelector('.remote-dialog[open] .remote-info dd'));
              document.querySelector('.remote-dialog .remote-panel-header button').click();
              document.querySelector('.connection-status .dock-toggle').click();
              await waitFor(()=>document.querySelector('.connection-status strong')?.textContent!=='已连接');
              const session=await window.__RATDESK_LOCAL_BRIDGE__.session({op:'status'});
              if(!session.ok||session.state.activeId)throw Error('session disconnect');
              const current=await hostbook({op:'list'});
              const removed=await hostbook({op:'remove',revision:current.snapshot.revision,id:'Native loopback'});
              if(!removed.ok)throw Error('loopback cleanup');
              // The deliberate direct fixture mutation invalidates the adapter's book revision.
              window.dispatchEvent(new Event('focus'));
              document.querySelector('.nav-item[aria-label="本机共享"]').click();
              await waitFor(()=>document.querySelector('.share-status .dock-toggle'));
              document.querySelector('.share-status .dock-toggle').click();
              await waitFor(() => document.querySelector('.connection-status strong')?.textContent === '未启动');
              const stopped = await share({op:'status'});
              if (!stopped.ok || stopped.state.running || stopped.state.password) throw Error('share not stopped');
              document.querySelector('.nav-item[aria-label="设备"]').click();
              window.dispatchEvent(new Event('focus'));
              await waitFor(() => hasRow('Desktop') && !hasRow('Native loopback') && !document.querySelector('.add-button')?.disabled);

              if (!matchMedia('(prefers-color-scheme: dark)').matches || getComputedStyle(document.documentElement).getPropertyValue('--background').trim() !== '#111113') throw Error('dark theme not applied');
              if (!document.querySelector('.dock-toggle') || !document.querySelector('.filter-control .setting-switch')) throw Error('preview layout mismatch');
              await waitFor(() => !document.querySelector('.page')?.classList.contains('page-enter-active') && !document.querySelector('.status-text-enter-active, .status-text-leave-active'));
              if (matchMedia('(prefers-reduced-motion: reduce)').matches) {
                nativeMotion = 'system-reduced-motion';
              } else {
                const nav = document.querySelector('.nav-highlight');
                await new Promise((resolve,reject) => {
                  const timer = setTimeout(() => { nav.removeEventListener('transitionrun', handler); reject(Error('navigation transition timeout')); }, 4000);
                  function handler(event) {
                    if (event.propertyName !== 'transform') return;
                    clearTimeout(timer); nav.removeEventListener('transitionrun', handler); resolve();
                  }
                  nav.addEventListener('transitionrun', handler);
                  document.querySelector('.nav-item[aria-label="设置"]').click();
                });
                await waitFor(() => document.querySelector('.language-control'));
                const repo = document.querySelector('a[href="https://github.com/flyingsprialrat/ratdesk"]');
                if (!repo) throw Error('repository link missing');
                if (!(await window.__RATDESK_LOCAL_BRIDGE__.openRepository())) throw Error('repository IPC failure');
                document.querySelector('.nav-item[aria-label="设备"]').click();
                await waitFor(() => hasRow('Desktop') && !document.querySelector('.page-enter-active'));
                const status = document.querySelector('.connection-status');
                const box = status.querySelector('.dock-toggle-slot').getBoundingClientRect();
                status.dispatchEvent(new PointerEvent('pointermove', {pointerType:'mouse',clientX:box.left+box.width/2,clientY:box.top+box.height/2,bubbles:true}));
                await waitFor(() => parseFloat(getComputedStyle(document.querySelector('.dock-toggle')).width) >= 50);
                status.dispatchEvent(new PointerEvent('pointerleave', {pointerType:'mouse'}));
                await waitFor(() => parseFloat(getComputedStyle(document.querySelector('.dock-toggle')).width) <= 37);
                nativeMotion = 'navigation-and-dock-verified';
              }
              await new Promise((resolve,reject) => {
                const timer = setTimeout(() => { chrome.webview.removeEventListener('message', handler); reject(Error('capture timeout')); }, 5000);
                function handler({data}) {
                  if (!data?.referenceCaptured) return;
                  clearTimeout(timer); chrome.webview.removeEventListener('message', handler); resolve();
                }
                chrome.webview.addEventListener('message', handler);
                chrome.webview.postMessage({method:'self-test-reference'});
              });
              await waitFor(() => !document.querySelector('.add-button')?.disabled);
              document.querySelector('.add-button').click();
              await waitFor(() => document.querySelector('dialog[open] #device-name'));
              function fill(id,val) {
                const el=document.getElementById(id); el.value=val;
                el.dispatchEvent(new Event('input',{bubbles:true}));
              }
              fill('device-name','Native saved host'); fill('device-host','203.0.113.42');
              await waitFor(() => !document.querySelector('dialog[open] button[type="submit"]')?.disabled);
              document.querySelector('dialog[open] form').requestSubmit();
              try { await waitFor(() => hasRow('Native saved host') && !document.querySelector('dialog[open]')); }
              catch { throw Error('hostbook save: '+(document.querySelector('dialog[open] .error-note')?.textContent || 'no response')); }
              await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
              report(true);
            } catch (err) { report(false, String(err?.message || err).slice(0,160)); }
          });
        })();
        """;
    private readonly WebView2 web = new() { Dock = DockStyle.Fill, DefaultBackgroundColor = WindowPalette.Background };
    private readonly bool testMode;
    private readonly HostBridge host;
    private readonly ShareBridge sharing;
    private readonly SessionBridge session;
    private readonly string? testHome;
    private readonly System.Windows.Forms.Timer? watchdog;
    private NotifyIcon? inboundNotificationIcon;
    private System.Windows.Forms.Timer? inboundNotificationTimer;
    private int inboundNotificationCount;
    internal int ExitCode { get; private set; } = 1;

    internal RatDeskWindow(bool test)
    {
        testMode = test;
        ExitCode = test ? 1 : 0;
        Text = "RatDesk";
        BackColor = WindowPalette.Background;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(940, 620);
        MinimumSize = new Size(390, 500);
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        if (test) {
            testHome = Path.Combine(Path.GetTempPath(), "ratdesk-native-test-" + Guid.NewGuid().ToString("N"));
            var dir = Path.Combine(testHome, ".ratdesk");
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "hosts.json"), """
                [
                  {"name":"Desktop","host":"192.0.2.16","port":47777,"mode":"direct","platform":"windows","relay":"","ident":"","password":"TEST_ONLY_FAKE"},
                  {"name":"Laptop","host":"192.0.2.24","port":47777,"mode":"direct","platform":"windows","relay":"","ident":"","password":""},
                  {"name":"Linux workstation","host":"198.51.100.12","port":47777,"mode":"direct","platform":"linux","relay":"","ident":"","password":""},
                  {"name":"Home PC","host":"","port":47777,"mode":"relay","platform":"windows","relay":"relay.example.invalid:47780","ident":"DEMO-04","password":""}
                ]
                """);
            watchdog = new() { Interval = 40000 };
            watchdog.Tick += (_, _) => { watchdog.Stop(); WriteTest(false, "watchdog"); Close(); };
        }
        host = new HostBridge(testHome);
        sharing = new ShareBridge(testHome);
        sharing.InboundConnected += OnInboundConnected;
        session = new SessionBridge(testHome);
        Controls.Add(web);
        Shown += async (_, _) => {
            FitWindow();
            if (testMode) watchdog!.Start();
            try { await InitializeAsync(); }
            catch {
                if (testMode) { WriteTest(false, "webview-init"); Close(); }
                else MessageBox.Show(this, "无法初始化 RatDesk。请检查 WebView2 运行时与应用文件。", "RatDesk", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        };
        FormClosed += (_, _) => {
            watchdog?.Dispose();
            sharing.InboundConnected -= OnInboundConnected;
            inboundNotificationTimer?.Dispose();
            inboundNotificationIcon?.Dispose();
            session.Dispose();
            sharing.Dispose();
            web.Dispose();
            if (testHome is not null) {
                // Only remove the GUID directory created by this test; WebView2 may still hold files.
                try { Directory.Delete(testHome, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        };
    }
    private void OnInboundConnected()
    {
        // Self-test observes the same notification trigger without disturbing the user's desktop.
        if (testMode) {
            Interlocked.Increment(ref inboundNotificationCount);
            return;
        }
        if (!IsHandleCreated || IsDisposed || Disposing) return;
        try { BeginInvoke((Action)ShowInboundNotification); }
        catch (InvalidOperationException) { /* Window closed while dispatching. */ }
    }

    private void ShowInboundNotification()
    {
        if (IsDisposed || Disposing) return;
        try {
            if (inboundNotificationIcon is null) {
                inboundNotificationIcon = new NotifyIcon { Icon = Icon ?? SystemIcons.Application, Text = "RatDesk" };
                inboundNotificationTimer = new() { Interval = 15000 };
                inboundNotificationTimer.Tick += (_, _) => {
                    inboundNotificationTimer.Stop();
                    inboundNotificationIcon.Visible = false;
                };
            }
            inboundNotificationIcon.Visible = true;
            inboundNotificationIcon.ShowBalloonTip(5000, "RatDesk", "远端已连接到本机", ToolTipIcon.Info);
            inboundNotificationTimer!.Stop();
            inboundNotificationTimer.Start();
        } catch (System.ComponentModel.Win32Exception) {
            // Shell presentation failure must not interrupt the authenticated connection.
            Debug.WriteLine("RatDesk: system notification unavailable");
        }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        WindowPalette.Apply(Handle);
    }

    protected override void OnActivated(EventArgs e)
    {
        base.OnActivated(e);
        WindowPalette.Apply(Handle);
    }
    private void FitWindow()
    {
        var scale = Math.Max(1d, DeviceDpi / 96d);
        var area = Screen.FromControl(this).WorkingArea;
        var width = Math.Min((int)Math.Round(940 * scale), Math.Max(390, area.Width - 48));
        var height = Math.Min((int)Math.Round(620 * scale), Math.Max(500, area.Height - 80));
        MinimumSize = new Size(Math.Min((int)(390 * scale), width), Math.Min((int)(500 * scale), height));
        ClientSize = new Size(width, height);
        CenterToScreen();
    }
    private async Task InitializeAsync()
    {
        var dataFolder = testHome is null
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RatDesk", "WebView2")
            : Path.Combine(testHome, "webview");
        var environment = await CoreWebView2Environment.CreateAsync(null, dataFolder,
            new CoreWebView2EnvironmentOptions("--disable-background-networking --no-first-run"));
        await web.EnsureCoreWebView2Async(environment);
        var core = web.CoreWebView2;
        core.Profile.PreferredColorScheme = CoreWebView2PreferredColorScheme.Dark;
        WindowPalette.Apply(Handle);
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.AreDefaultContextMenusEnabled = false;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.IsWebMessageEnabled = true;
        core.SetVirtualHostNameToFolderMapping("ratdesk.local", Path.Combine(AppContext.BaseDirectory, "web"), CoreWebView2HostResourceAccessKind.DenyCors);
        core.NavigationStarting += (_, e) => { if (!e.Uri.StartsWith(Origin + "/", StringComparison.Ordinal)) e.Cancel = true; };
        core.NewWindowRequested += (_, e) => e.Handled = true;
        core.DownloadStarting += (_, e) => e.Cancel = true;
        core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
        core.WebResourceRequested += (_, e) => {
            if (!e.Request.Uri.StartsWith(Origin + "/", StringComparison.Ordinal)
                && !e.Request.Uri.StartsWith("data:image/png;base64,", StringComparison.Ordinal))
                e.Response = environment.CreateWebResourceResponse(null, 403, "Blocked", "");
        };
        Rectangle? restoreBounds = null;
        FormWindowState restoreState = FormWindowState.Normal;
        core.ContainsFullScreenElementChanged += (_, _) => {
            if (core.ContainsFullScreenElement && restoreBounds is null) {
                restoreBounds = RestoreBounds;
                restoreState = WindowState;
                FormBorderStyle = FormBorderStyle.None;
                WindowState = FormWindowState.Maximized;
            } else if (!core.ContainsFullScreenElement && restoreBounds is Rectangle bounds) {
                WindowState = FormWindowState.Normal;
                FormBorderStyle = FormBorderStyle.Sizable;
                Bounds = bounds;
                WindowState = restoreState;
                restoreBounds = null;
                WindowPalette.Apply(Handle);
            }
        };
        core.WebMessageReceived += OnMessage;
        await core.AddScriptToExecuteOnDocumentCreatedAsync(BridgeScript);
        if (testMode) await core.AddScriptToExecuteOnDocumentCreatedAsync(TestScript);
        core.Navigate(Entry);
    }
    private async void OnMessage(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        if (!string.Equals(e.Source, Entry, StringComparison.Ordinal) || e.WebMessageAsJson.Length > 1100000) return;
        int id = 0;
        try {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            var method = root.GetProperty("method").GetString();
            if (testMode && method == "self-test-share-reference") {
                if (!await sharing.VerifyFixtureAuthenticationAsync(() => Volatile.Read(ref inboundNotificationCount))) {
                    WriteTest(false, "loopback-authentication-notification-pipeline"); Close(); return;
                }
                await using var picture = File.Create(Path.Combine(AppContext.BaseDirectory, "native-share.png"));
                await web.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, picture);
                Reply(new { shareReferenceCaptured = true });
                return;
            }
            if (testMode && method == "self-test-reference") {
                await using var picture = File.Create(Path.Combine(AppContext.BaseDirectory, "native-reference.png"));
                await web.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, picture);
                WindowPalette.CaptureOwnForeground(Handle, Path.Combine(AppContext.BaseDirectory, "native-window-dark.png"));
                Reply(new { referenceCaptured = true });
                return;
            }
            if (testMode && method == "self-test") {
                await FinishTestAsync(root.GetProperty("ok").GetBoolean(), root.GetProperty("nativeMotion").GetString() ?? "unknown",
                    root.TryGetProperty("failure",out var problem) ? problem.GetString() ?? "" : "");
                return;
            }
            id = root.GetProperty("id").GetInt32();
            var payload = root.GetProperty("payload");
            if (method == "hostbook") {
                var result = await host.RequestAsync(payload);
                Reply(new { id, ok = true, result });
            } else if (method == "share") {
                var result = await sharing.RequestAsync(payload);
                Reply(new { id, ok = true, result });
            } else if (method == "session") {
                IReadOnlyList<string>? droppedPaths = null;
                if (payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("op", out var action) && action.GetString()=="upload_drop") {
                    // Only actual DOM File objects from WebView2 may supply a native path.
                    droppedPaths = e.AdditionalObjects?.OfType<CoreWebView2File>().Select(f=>f.Path).ToArray();
                }
                var result = await session.RequestAsync(payload, this, droppedPaths);
                if (payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("op", out var op) &&
                    op.GetString() == "clip_get" && result["ok"]?.GetValue<bool>() == true) {
                    var content = result["text"]?.GetValue<string>() ?? "";
                    result.Remove("text");
                    if (testMode) { result = new JsonObject { ["ok"] = false, ["error"] = "unsupported" }; }
                    else {
                        try { if (content.Length == 0) Clipboard.Clear(); else Clipboard.SetText(content); }
                        catch (System.Runtime.InteropServices.ExternalException) { result = new JsonObject { ["ok"] = false, ["error"] = "local_error" }; }
                    }
                }
                Reply(new { id, ok = true, result });
            } else if (method == "open_repository" && payload.ValueKind == JsonValueKind.Null) {
                // A constant HTTPS destination; the renderer cannot supply a URL.
                if (!testMode) Process.Start(new ProcessStartInfo(Repository) { UseShellExecute = true });
                Reply(new { id, ok = true, result = true });
            } else Reply(new { id, ok = false, error = "unsupported" });
        } catch {
            if (id > 0) Reply(new { id, ok = false, error = "storage" });
        }
    }
    private void Reply(object message)
    {
        if (!IsDisposed && web.CoreWebView2 is not null) web.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(message));
    }
    private void WriteTest(bool ok, string stage, string nativeMotion = "not-run")
    {
        ExitCode = ok ? 0 : 1;
        if (testMode) File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "native-selftest.json"), JsonSerializer.Serialize(new { ok, stage, nativeMotion, inboundNotifications = Volatile.Read(ref inboundNotificationCount), dwm = WindowPalette.Diagnostics(Handle) }));
    }
    private async Task FinishTestAsync(bool uiOk, string nativeMotion, string failure)
    {
        if (!testMode) return;
        watchdog?.Stop();
        try {
            var file = Path.Combine(testHome!, ".ratdesk", "hosts.json");
            using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file));
            var saved = doc.RootElement.EnumerateArray().Any(x => x.GetProperty("name").GetString() == "Native saved host");
            if (uiOk && saved) {
                await using var picture = File.Create(Path.Combine(AppContext.BaseDirectory, "native-selftest.png"));
                await web.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, picture);
            }
            var notificationOk = Volatile.Read(ref inboundNotificationCount) == 2;
            WriteTest(uiOk && saved && notificationOk && WindowPalette.Verify(Handle) && NetworkAddressCatalog.VerifyRanking(),
                !uiOk ? "native-ui-test-failed: " + failure :
                !notificationOk ? "inbound-notification-count" : "native-window-hostbook-loopback-session-share-notifications-actions-repository-and-dwm", nativeMotion);
        } catch { WriteTest(false, "native-window-test"); }
        Close();
    }
}
