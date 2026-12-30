using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using NetRecon.UI.ViewModels;
using NetRecon.UI.Services.Vendors;

namespace NetRecon.UI.Services;

/// <summary>Clipboard (the desktop code calls Clip.Set).</summary>
public static class Clip
{
    public static void Set(string? text) => AppState.Copy(text);
}

/// <summary>The desktop app runs the native Windows engine; the phone has no such engine (scans run in NetRecon.Core).</summary>
public static class EngineService
{
    public const bool IsWindows = false;
    public const bool NpcapInstalled = false;
}

public enum LogLevel { Info, Good, Warn, Error, Plain }

/// <summary>
/// The desktop's "port tools" are the Windows engine's local service (LLDP listen, link blink, socket labels).
/// A phone can't send or sniff raw frames on Wi-Fi, so only the MikroTik read works here (native RouterOS API client).
/// </summary>
public sealed class RackService : IAsyncDisposable
{
    public const string NotOnPhone = "Port tools (LLDP identify, blink, socket labels) need a wired laptop with the Windows app.";
    public bool IsRunning => false;
    public string BrowserUrl => "";
#pragma warning disable CS0067
    public event Action<LogLine>? Log;
    public event Action? Stopped;
#pragma warning restore CS0067
    public Task StartAsync(string site, string? scanFolder) => throw new InvalidOperationException(NotOnPhone);
    public Task StopAsync() => Task.CompletedTask;
    private static Task<JsonObject> No() => Task.FromResult(new JsonObject { ["ok"] = false, ["error"] = NotOnPhone });
    public Task<JsonObject> GetStateAsync() => No();
    public Task<JsonObject> IdentifyAsync(int listenSeconds) => No();
    public Task<JsonObject> LabelAsync(string label) => No();
    public Task<JsonObject> BlinkActivityAsync(int seconds) => No();
    public Task<JsonObject> BlinkFlapAsync(int cycles) => No();
    public Task<JsonObject> BlinkMikrotikAsync(string host, int apiPort, string user, string pass, string iface, int seconds) => No();

    /// <summary>Same JSON the engine's /api/mikrotik returns, read with the built-in RouterOS API client.</summary>
    public async Task<JsonObject> MikrotikQueryAsync(string host, int apiPort, string user, string pass)
    {
        try
        {
            var acc = new VendorAccount { Kind = "mikrotik", Host = host, Port = apiPort, User = user, Remember = false };
            acc.SetSecret(pass);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var pull = await RouterOsApi.PullAsync(acc, cts.Token);
            var j = JsonNode.Parse(pull.MikrotikJson) as JsonObject ?? new JsonObject();
            j["ok"] = true;
            return j;
        }
        catch (VendorException e) { return new JsonObject { ["ok"] = false, ["error"] = e.Message }; }
        catch (Exception e) { return new JsonObject { ["ok"] = false, ["error"] = e.Message }; }
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
