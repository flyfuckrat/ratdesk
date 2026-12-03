using System.Diagnostics;
using System.Security.Cryptography;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace RatDesk.Native;

// Owns exactly one child created by this window; EOF also stops it if the host crashes.
internal sealed class ShareBridge(string? fixtureHome) : IDisposable
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly CancellationTokenSource lifetime = new();
    private Process? child;
    private JsonObject? running;
    private bool unexpectedExit;
    private sealed record ActivitySnapshot(int Clients, string Event);
    private sealed class FixtureProgress
    {
        internal readonly TaskCompletionSource<bool> Rejected = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource<bool> Connected = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource<bool> Disconnected = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal void Observe(ActivitySnapshot snapshot)
        {
            if (snapshot is { Clients: 0, Event: "auth_failed" }) Rejected.TrySetResult(true);
            if (snapshot is { Clients: 1, Event: "connected" }) Connected.TrySetResult(true);
            if (snapshot is { Clients: 0, Event: "disconnected" }) Disconnected.TrySetResult(true);
        }
    }
    private sealed class SessionActivity(bool fixture)
    {
        internal volatile ActivitySnapshot Latest = new(0, "waiting");
        internal volatile string RelayState = "connecting";
        internal readonly FixtureProgress? Progress = fixture ? new FixtureProgress() : null;
    }
    private volatile SessionActivity? activity;
    internal event Action? InboundConnected;
    private async Task ReadEventsAsync(Process process, SessionActivity session)
    {
        try {
            while (await process.StandardOutput.ReadLineAsync().ConfigureAwait(false) is string line) {
                if (line.Length > 256) continue;
                try {
                    if (JsonNode.Parse(line) is not JsonObject message) continue;
                    if (message["relay"]?.GetValue<string>() is string relayState && relayState is "connecting" or "ready" or "offline") {
                        session.RelayState = relayState;
                        continue;
                    }
                    if (message["clients"]?.GetValue<int>() is not int clients || clients < 0
                        || message["event"]?.GetValue<string>() is not string kind
                        || kind is not ("connected" or "disconnected" or "auth_failed" or "version_mismatch" or "auth_locked")) continue;
                    var previous = session.Latest;
                    var snapshot = new ActivitySnapshot(clients, kind);
                    session.Latest = snapshot;
                    // The core emits connected only after successful authentication.
                    // Never notify on status polling, failed auth or repeated snapshots.
                    if (kind == "connected" && clients > previous.Clients
                        && ReferenceEquals(activity, session) && !lifetime.IsCancellationRequested)
                        InboundConnected?.Invoke();
                    session.Progress?.Observe(snapshot);
                } catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException) {
                    // Unknown or malformed diagnostics cannot become renderer data.
                }
            }
        } catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException) {
            // The host closes this exact child's pipe on stop/disposal.
        }
    }
    private int lastPort = fixtureHome is null ? 47777 : TestPort();
    private static int TestPort()
    {
        var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        try { return ((IPEndPoint)reservation.LocalEndpoint).Port; }
        finally { reservation.Stop(); }
    }
    private static JsonObject Fail(string code) => new() { ["ok"] = false, ["error"] = code };
    private JsonObject Status()
    {
        if (child?.HasExited == true) {
            unexpectedExit = running is not null;
            child.Dispose(); child = null; running = null; activity = null;
        }
        var state = running?.DeepClone() as JsonObject ?? new JsonObject { ["running"] = false, ["port"] = lastPort };
        if (activity is not null && running is not null) {
            var snapshot = activity.Latest;
            state["clients"] = snapshot.Clients;
            state["lastEvent"] = snapshot.Event;
            if (state["relayEnabled"]?.GetValue<bool>() == true) state["relayState"] = activity.RelayState;
        }
        if (unexpectedExit) state["unexpectedExit"] = true;
        return new() { ["ok"] = true, ["state"] = state };
    }
    private bool Stop()
    {
        var process = child;
        if (process is null) { running = null; activity = null; unexpectedExit = false; return true; }
        try {
            try { process.StandardInput.Close(); } catch (IOException) { }
            if (!process.WaitForExit(2000)) {
                process.Kill(); // This exact owned child only.
                if (!process.WaitForExit(1000)) return false;
            }
        } catch (InvalidOperationException) {
            if (!process.HasExited) return false;
        } catch (System.ComponentModel.Win32Exception) {
            if (!process.HasExited) return false;
        }
        process.Dispose(); child = null; running = null; activity = null; unexpectedExit = false;
        return true;
    }
    internal async Task<JsonObject> RequestAsync(JsonElement request)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(22));
        var entered = false;
        try {
            if (request.ValueKind != JsonValueKind.Object || !request.TryGetProperty("op", out var opNode))
                return Fail("invalid");
            var op = opNode.GetString();
            if (op is not ("status" or "start" or "stop")) return Fail("invalid");
            var names = request.EnumerateObject().Select(x => x.Name).ToArray();
            if (op == "start" ? names.Any(x => x is not ("op" or "port" or "relay" or "relayPassword" or "password"))
                              : names.Length != 1) return Fail("invalid");
            await gate.WaitAsync(timeout.Token).ConfigureAwait(false);
            entered = true;
            if (op == "status") return Status();
            if (op == "stop") {
                return await Task.Run(Stop).ConfigureAwait(false) ? Status() : Fail("share_stop");
            }
            if (Status()["state"]?["running"]?.GetValue<bool>() == true) return Fail("busy");
            if (!request.TryGetProperty("port", out var portNode) || !portNode.TryGetInt32(out var port)
                || port < 1 || port > 65535) return Fail("invalid");
            lastPort = port;
            unexpectedExit = false;
            var script = Path.Combine(AppContext.BaseDirectory, "core", "ratdesk.py");
            var python = Environment.GetEnvironmentVariable("RATDESK_PYTHON");
            if (!File.Exists(script)) return Fail("core_missing");
            if (string.IsNullOrWhiteSpace(python)) python = null;
            if (python is not null && (!Path.IsPathFullyQualified(python) || !File.Exists(python))) return Fail("python_start");
            var password = request.TryGetProperty("password", out var pass) ? pass.GetString() : null;
            if (string.IsNullOrEmpty(password)) password = Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
            if (password.Length is < 16 or > 128 || password.Any(char.IsControl)) return Fail("invalid");
            var relay = request.TryGetProperty("relay", out var relayNode) ? relayNode.GetString() ?? "" : "";
            var relayPassword = request.TryGetProperty("relayPassword", out var relaySecret) ? relaySecret.GetString() ?? "" : "";
            if (relay.Length > 200 || relayPassword.Length > 128) return Fail("invalid");
            var info = new ProcessStartInfo(python ?? "python.exe") {
                UseShellExecute = false, CreateNoWindow = true,
                WorkingDirectory = Path.GetDirectoryName(script)!,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8
            };
            info.ArgumentList.Add("-B"); info.ArgumentList.Add(script); info.ArgumentList.Add("ui-share");
            if (fixtureHome is not null) {
                // The actual end-to-end native test cannot bind any external interface.
                info.Environment["HOME"] = fixtureHome;
                info.Environment["USERPROFILE"] = fixtureHome;
                info.Environment["RATDESK_SERVE_LISTEN"] = "127.0.0.1";
                info.Environment["RATDESK_SHARE_TEST_LOOPBACK"] = "1";
            }
            Process process;
            try { process = Process.Start(info) ?? throw new InvalidOperationException(); }
            catch (System.ComponentModel.Win32Exception) { return Fail("python_start"); }
            child = process;
            process.ErrorDataReceived += (_, _) => {}; // Drain diagnostics without persisting or returning secrets.
            process.BeginErrorReadLine();
            // Password is sent only on the local pipe, never via command-line arguments.
            var line = JsonSerializer.Serialize(new { port, password, relay, relayPassword });
            await process.StandardInput.WriteLineAsync(line.AsMemory(), timeout.Token).ConfigureAwait(false);
            await process.StandardInput.FlushAsync(timeout.Token).ConfigureAwait(false);
            var response = await process.StandardOutput.ReadLineAsync(timeout.Token).ConfigureAwait(false);
            if (response is null || response.Length > 8192 || JsonNode.Parse(response) is not JsonObject result)
                throw new InvalidDataException();
            if (result["ok"]?.GetValue<bool>() != true) {
                var error = result["error"]?.GetValue<string>() switch {
                    "port_busy" => "port_busy", "share_cert" => "share_cert", _ => "share_start"
                };
                await Task.Run(Stop).ConfigureAwait(false);
                return Fail(error);
            }
            if (result["port"]?.GetValue<int>() != port || result["ident"] is null || result["ips"] is not JsonArray ips || ips.Count == 0 || process.HasExited)
                throw new InvalidDataException();
            var addresses = NetworkAddressCatalog.Describe(ips.Select(ip => ip?.GetValue<string>() ?? ""));
            running = new() {
                ["running"] = true, ["port"] = port, ["ips"] = ips.DeepClone(),
                ["addresses"] = NetworkAddressCatalog.ToJson(addresses),
                ["ident"] = result["ident"]!.DeepClone(), ["password"] = password, ["relayEnabled"] = result["relayEnabled"]?.GetValue<bool>() == true
            };
            var session = new SessionActivity(fixtureHome is not null);
            activity = session;
            _ = ReadEventsAsync(process, session);
            return Status();
        } catch (OperationCanceledException) {
            if (entered) await Task.Run(Stop).ConfigureAwait(false);
            return Fail("share_timeout");
        } catch {
            if (entered) await Task.Run(Stop).ConfigureAwait(false);
            return Fail("share_start");
        } finally { if (entered) gate.Release(); }
    }
    // Only the --self-test instance can run this immutable loopback client.
    // No remote operation is sent, except the protocol's BYE after successful auth.
    internal async Task<bool> VerifyFixtureAuthenticationAsync(Func<int> notificationCount)
    {
        var progress = activity?.Progress;
        if (fixtureHome is null || running is null || progress is null) return false;
        var initialNotifications = notificationCount();
        var port = running["port"]!.GetValue<int>();
        var password = running["password"]!.GetValue<string>();
        var script = """
            import sys
            import socket
            import ratdesk
            port = int(sys.argv[1])
            transport = ratdesk.DirectTransport("127.0.0.1", port)
            password = sys.stdin.readline().strip()
            with socket.create_connection(("127.0.0.1", port), timeout=3):
                pass
            try:
                ratdesk.Cli(transport, "TEST_ONLY_WRONG_PASSWORD", True)
            except ratdesk.RemoteError:
                pass
            else:
                raise AssertionError("bad password accepted")
            sys.stdin.readline()
            client = ratdesk.Cli(transport, password, True)
            try:
                sys.stdin.readline()
                ratdesk.send_msg(client.tls, {"op": "bye"})
                assert ratdesk.recv_msg(client.tls)["ok"]
            finally:
                client.tls.close()
            """;
        var python = Environment.GetEnvironmentVariable("RATDESK_PYTHON");
        var info = new ProcessStartInfo(string.IsNullOrWhiteSpace(python) ? "python.exe" : python) {
            UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = Path.Combine(AppContext.BaseDirectory, "core"),
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false)
        };
        info.ArgumentList.Add("-B"); info.ArgumentList.Add("-X"); info.ArgumentList.Add("utf8");
        info.ArgumentList.Add("-c"); info.ArgumentList.Add(script); info.ArgumentList.Add(port.ToString());
        info.Environment["HOME"] = fixtureHome; info.Environment["USERPROFILE"] = fixtureHome;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(9));
        using var process = new Process { StartInfo = info };
        var started = false;
        try {
            started = process.Start();
            if (!started) return false;
            process.OutputDataReceived += (_, _) => {};
            process.ErrorDataReceived += (_, _) => {};
            process.BeginOutputReadLine(); process.BeginErrorReadLine();
            await process.StandardInput.WriteLineAsync(password.AsMemory(), limit.Token).ConfigureAwait(false);
            await process.StandardInput.FlushAsync(limit.Token).ConfigureAwait(false);
            await progress.Rejected.Task.WaitAsync(limit.Token).ConfigureAwait(false);
            if (notificationCount() != initialNotifications) return false;
            await process.StandardInput.WriteLineAsync("authenticate".AsMemory(), limit.Token).ConfigureAwait(false);
            await process.StandardInput.FlushAsync(limit.Token).ConfigureAwait(false);
            await progress.Connected.Task.WaitAsync(limit.Token).ConfigureAwait(false);
            if (notificationCount() != initialNotifications + 1) return false;
            process.StandardInput.Close(); // Release the fixture connection after observing its actual auth state.
            await progress.Disconnected.Task.WaitAsync(limit.Token).ConfigureAwait(false);
            await process.WaitForExitAsync(limit.Token).ConfigureAwait(false);
            return process.ExitCode == 0 && notificationCount() == initialNotifications + 1;
        } catch (Exception ex) when (ex is OperationCanceledException or IOException or System.ComponentModel.Win32Exception or InvalidOperationException) {
            return false;
        } finally {
            if (started && !process.HasExited) {
                process.Kill();
                process.WaitForExit(1000);
            }
        }
    }
    public void Dispose()
    {
        lifetime.Cancel(); // Startup waiting on the pipe is cancellable.
        if (gate.Wait(TimeSpan.FromSeconds(5))) {
            try { Stop(); }
            finally { gate.Release(); }
        }
        // If cancellation raced a startup, that request closes the child itself.
    }
}
