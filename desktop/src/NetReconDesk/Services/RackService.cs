using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace NetReconDesk.Services;

/// <summary>
/// Runs "netrecon.exe --ui --no-browser" for a site in the background and talks to its local JSON API
/// (127.0.0.1 + random token): identify socket (LLDP/CDP), save label, blink port LEDs, rack layout.
/// </summary>
public sealed class RackService : IAsyncDisposable
{
    private static readonly Regex UrlRx = new(@"(http://127\.0\.0\.1:\d+)/\?t=([0-9a-f]+)", RegexOptions.Compiled);
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(330) };
    private EngineProcess? _proc;
    private string _base = "", _token = "";

    public string Site { get; private set; } = "";
    public bool IsRunning => _proc is { HasExited: false } && _token.Length > 0;
    public string BrowserUrl => IsRunning ? $"{_base}/?t={_token}" : "";
    public event Action<LogLine>? Log;
    public event Action? Stopped;

    public async Task StartAsync(string site, string? scanFolder)
    {
        await StopAsync();
        Site = site;
        var args = new List<string> { "--ui", "--no-browser", "--site", site };
        if (!string.IsNullOrEmpty(scanFolder)) { args.Add("--scan"); args.Add(scanFolder); }
        if (!string.IsNullOrEmpty(AppState.Settings.Adapter)) { args.Add("-i"); args.Add(AppState.Settings.Adapter); }
        if (AppState.Settings.CsvSemicolon) args.Add("--csv-semicolon");
        var ready = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var p = AppState.Engine.Start(args, AppState.Sites.SiteFolder(site));
        _proc = p;
        p.LineReceived += l =>
        {
            var m = UrlRx.Match(l.Raw);
            if (m.Success) { _base = m.Groups[1].Value; _token = m.Groups[2].Value; ready.TrySetResult(true); }
            Log?.Invoke(l);
        };
        p.Exited += _ => { _token = ""; ready.TrySetResult(false); Stopped?.Invoke(); };
        var done = await Task.WhenAny(ready.Task, Task.Delay(15000));
        if (done != ready.Task || !ready.Task.Result)
        {
            p.Kill();
            throw new InvalidOperationException("The rack service did not start (see log).");
        }
    }

    public async Task StopAsync()
    {
        if (_proc is null) return;
        try { if (IsRunning) await PostAsync("/api/quit", new()); } catch { }
        var p = _proc;
        _proc = null;
        _token = "";
        try { await p.WaitAsync().WaitAsync(TimeSpan.FromSeconds(3)); } catch { p.Kill(); }
    }

    public async Task<JsonObject> PostAsync(string path, Dictionary<string, string> form)
    {
        if (!IsRunning) throw new InvalidOperationException("Rack service is not running.");
        using var resp = await _http.PostAsync($"{_base}{path}?t={_token}&site={Uri.EscapeDataString(Site)}", new FormUrlEncodedContent(form));
        var txt = await resp.Content.ReadAsStringAsync();
        return JsonNode.Parse(txt) as JsonObject ?? new JsonObject { ["ok"] = false, ["error"] = "bad response" };
    }

    public async Task<JsonObject> GetStateAsync()
    {
        if (!IsRunning) throw new InvalidOperationException("Rack service is not running.");
        var txt = await _http.GetStringAsync($"{_base}/api/state?t={_token}&site={Uri.EscapeDataString(Site)}");
        return JsonNode.Parse(txt) as JsonObject ?? new JsonObject();
    }

    public Task<JsonObject> IdentifyAsync(int listenSeconds) => PostAsync("/api/identify", new() { ["listen"] = listenSeconds.ToString() });
    public Task<JsonObject> LabelAsync(string label) => PostAsync("/api/label", new() { ["label"] = label });
    public Task<JsonObject> BlinkActivityAsync(int seconds) => PostAsync("/api/blink", new() { ["method"] = "activity", ["seconds"] = seconds.ToString() });
    public Task<JsonObject> BlinkFlapAsync(int cycles) => PostAsync("/api/blink", new() { ["method"] = "flap", ["cycles"] = cycles.ToString() });
    public Task<JsonObject> BlinkMikrotikAsync(string host, int apiPort, string user, string pass, string iface, int seconds) =>
        PostAsync("/api/blink", new()
        {
            ["method"] = "mikrotik", ["host"] = host, ["apiport"] = apiPort.ToString(), ["user"] = user, ["pass"] = pass,
            ["iface"] = iface, ["seconds"] = seconds.ToString(),
        });

    /// <summary>One login, one read (ports, bridge hosts, ARP, leases). The engine refuses repeats for 30 s after a failed login.</summary>
    public Task<JsonObject> MikrotikQueryAsync(string host, int apiPort, string user, string pass) =>
        PostAsync("/api/mikrotik", new() { ["host"] = host, ["apiport"] = apiPort.ToString(), ["user"] = user, ["pass"] = pass });

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _http.Dispose();
    }
}
