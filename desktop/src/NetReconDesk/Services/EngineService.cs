using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace NetReconDesk.Services;

/// <summary>Locates/extracts netrecon.exe and runs it as a child process.</summary>
public sealed class EngineService
{
    private readonly AppSettings _s;
    private readonly List<EngineProcess> _running = new();
    public EngineService(AppSettings s) => _s = s;

    public static string AppDataDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetRecon");
    public static bool IsWindows => OperatingSystem.IsWindows();

    public static bool NpcapInstalled =>
        IsWindows && File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Npcap", "wpcap.dll"));

    /// <summary>The built-in engine is a Windows program; a custom one may run elsewhere.</summary>
    public bool CanScan => IsWindows || (!string.IsNullOrWhiteSpace(_s.EnginePath) && File.Exists(_s.EnginePath));

    /// <summary>A scan of a whole network is running (not a single-device audit or the rack's background engine).</summary>
    public bool ScanRunning { get { lock (_running) return _running.Any(p => p.IsNetworkScan); } }

    public string EngineSource { get; private set; } = "";

    /// <summary>Custom path from Settings, else the engine embedded in this exe (extracted once), else netrecon.exe next to the app.</summary>
    public string? ResolveEnginePath()
    {
        if (!string.IsNullOrWhiteSpace(_s.EnginePath) && File.Exists(_s.EnginePath)) { EngineSource = "custom"; return _s.EnginePath; }
        try
        {
            using var res = Assembly.GetExecutingAssembly().GetManifestResourceStream("netrecon.exe");
            if (res is not null)
            {
                var dir = Path.Combine(AppDataDir, "engine");
                Directory.CreateDirectory(dir);
                var dest = Path.Combine(dir, "netrecon.exe");
                using var ms = new MemoryStream();
                res.CopyTo(ms);
                var bytes = ms.ToArray();
                if (!File.Exists(dest) || !SHA256.HashData(File.ReadAllBytes(dest)).AsSpan().SequenceEqual(SHA256.HashData(bytes)))
                {
                    if (_running.Count == 0) File.WriteAllBytes(dest, bytes);
                }
                EngineSource = "built-in";
                return dest;
            }
        }
        catch { /* fall through */ }
        var side = Path.Combine(AppContext.BaseDirectory, "netrecon.exe");
        if (File.Exists(side)) { EngineSource = "next to app"; return side; }
        EngineSource = "missing";
        return null;
    }

    /// <param name="env">Extra environment variables: the place for secrets, the command line is not.</param>
    public EngineProcess Start(IEnumerable<string> args, string workingDir, IReadOnlyDictionary<string, string>? env = null)
    {
        var exe = ResolveEnginePath() ?? throw new FileNotFoundException("netrecon.exe not found - set the engine path in Settings.");
        Directory.CreateDirectory(workingDir);
        var p = new EngineProcess(exe, args.ToList(), workingDir, env);
        lock (_running) _running.Add(p);
        p.Exited += _ => { lock (_running) _running.Remove(p); };
        p.Start();
        return p;
    }

    /// <summary>Runs the engine to completion and returns its (ANSI-stripped) output.</summary>
    public async Task<(int code, string output)> RunToEndAsync(IEnumerable<string> args, string? workingDir = null, CancellationToken ct = default)
    {
        var sb = new StringBuilder();
        var p = Start(args, workingDir ?? AppDataDir);
        p.LineReceived += l => { lock (sb) sb.AppendLine(l.Raw); };
        var code = await p.WaitAsync(ct);
        lock (sb) return (code, sb.ToString());
    }

    public async Task<List<AdapterInfo>> ListAdaptersAsync()
    {
        var (_, output) = await RunToEndAsync(new[] { "--list-ifaces" });
        return AdapterInfo.ParseList(output);
    }

    public void StopAll()
    {
        List<EngineProcess> copy;
        lock (_running) copy = _running.ToList();
        foreach (var p in copy) p.Kill();
    }
}

public enum LogLevel { Info, Good, Warn, Error, Plain }

public sealed record LogLine(LogLevel Level, string Time, string Text, string Raw)
{
    private static readonly Regex Rx = new(@"^\[(?<l>[+*!\-])\]\s+(?<t>[\d.]+s)\s+(?<m>.*)$", RegexOptions.Compiled);
    public static LogLine Parse(string raw)
    {
        var m = Rx.Match(raw);
        if (!m.Success) return new LogLine(raw.Contains("error", StringComparison.OrdinalIgnoreCase) ? LogLevel.Error : LogLevel.Plain, "", raw, raw);
        var lvl = m.Groups["l"].Value switch { "+" => LogLevel.Good, "!" => LogLevel.Warn, "-" => LogLevel.Error, _ => LogLevel.Info };
        return new LogLine(lvl, m.Groups["t"].Value, m.Groups["m"].Value, raw);
    }
    public string Marker => Level switch { LogLevel.Good => "[+]", LogLevel.Warn => "[!]", LogLevel.Error => "[-]", LogLevel.Info => "[*]", _ => "   " };
}

/// <summary>One running netrecon.exe.</summary>
public sealed class EngineProcess
{
    private static readonly Regex Ansi = new(@"\x1b\[[0-9;]*[A-Za-z]", RegexOptions.Compiled);
    private static readonly Regex ProgressOnly = new(@"^\s*\d+s\s*$", RegexOptions.Compiled);
    private static readonly Regex ProgressLine = new(@"^@progress (\d+)$", RegexOptions.Compiled);
    private readonly Process _p;
    private readonly TaskCompletionSource<int> _done = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public event Action<LogLine>? LineReceived;
    /// <summary>0..1 of the scan. Engines older than 1.0.17 never report it.</summary>
    public event Action<double>? Progressed;
    public event Action<int>? Exited;
    public string CommandLine { get; }
    public bool IsNetworkScan { get; }
    public bool HasExited => _done.Task.IsCompleted;
    /// <summary>The user stopped it: scan.json is written, but it is incomplete.</summary>
    public bool StopRequested { get; private set; }
    public int Id { get; private set; }

    public EngineProcess(string exe, List<string> args, string workingDir, IReadOnlyDictionary<string, string>? env = null)
    {
        var psi = new ProcessStartInfo(exe)
        {
            WorkingDirectory = workingDir,
            UseShellExecute = false,
            CreateNoWindow = true,          // gets a hidden console, so Ctrl+C can be delivered (graceful stop -> report still written)
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        psi.Environment["NETRECON_PROGRESS"] = "1";
        if (env is not null) foreach (var (k, v) in env) psi.Environment[k] = v;
        IsNetworkScan = args.Contains("-o") && !args.Contains("--host");
        CommandLine = "netrecon.exe " + string.Join(" ", args.Select(a => a.Contains(' ') ? $"\"{a}\"" : a));
        _p = new Process { StartInfo = psi, EnableRaisingEvents = true };
        _p.OutputDataReceived += (_, e) => OnData(e.Data);
        _p.ErrorDataReceived += (_, e) => OnData(e.Data);
        _p.Exited += (_, _) =>
        {
            int code;
            try { _p.WaitForExit(); code = _p.ExitCode; } catch { code = -1; }
            _done.TrySetResult(code);
            Exited?.Invoke(code);
        };
    }

    public void Start()
    {
        _p.Start();
        Id = _p.Id;
        _p.BeginOutputReadLine();
        _p.BeginErrorReadLine();
    }

    private void OnData(string? data)
    {
        if (data is null) return;
        var s = Ansi.Replace(data, "").TrimEnd();
        if (s.Length == 0 || ProgressOnly.IsMatch(s)) return;
        if (ProgressLine.Match(s) is { Success: true } m) { Progressed?.Invoke(int.Parse(m.Groups[1].Value) / 100.0); return; }
        LineReceived?.Invoke(LogLine.Parse(s));
    }

    public Task<int> WaitAsync(CancellationToken ct = default) => _done.Task.WaitAsync(ct);

    public void WriteLine(string text)
    {
        try { _p.StandardInput.WriteLine(text); _p.StandardInput.Flush(); } catch { }
    }

    /// <summary>Ctrl+C like in the console: the engine stops probing and still writes the report.</summary>
    public bool RequestStop()
    {
        if (HasExited) return true;
        StopRequested = true;
        if (!OperatingSystem.IsWindows()) { Kill(); return true; }
        return ConsoleCtrl.SendCtrlC(Id);
    }

    public void Kill()
    {
        try { if (!_p.HasExited) _p.Kill(true); } catch { }
    }
}

internal static class ConsoleCtrl
{
    private static readonly object Gate = new();

    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AttachConsole(uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GenerateConsoleCtrlEvent(uint ev, uint group);

    public static bool SendCtrlC(int pid)
    {
        lock (Gate)
        {
            FreeConsole();
            if (!AttachConsole((uint)pid)) return false;
            SetConsoleCtrlHandler(IntPtr.Zero, true);      // don't kill ourselves
            var ok = GenerateConsoleCtrlEvent(0 /*CTRL_C_EVENT*/, 0);
            FreeConsole();
            Thread.Sleep(300);
            SetConsoleCtrlHandler(IntPtr.Zero, false);
            return ok;
        }
    }
}

public sealed class AdapterInfo
{
    public string Index { get; init; } = "";
    public string Name { get; init; } = "";
    public bool Up { get; init; }
    public string Mac { get; init; } = "";
    public string Ip { get; init; } = "";
    public string Description { get; init; } = "";
    public bool Wifi { get; init; }
    public string Display => Index.Length == 0 ? Name : $"{Name}  ·  {(string.IsNullOrEmpty(Ip) ? "no IP" : Ip)}{(Wifi ? "  · Wi-Fi" : "")}{(Up ? "" : "  · down")}";
    public static AdapterInfo Auto { get; } = new() { Name = "Automatic (best adapter with a gateway)", Up = true };
    public string Arg => Index;

    // "%-4lu %-28.28s %-6s %-18s %-15s/%-2d %s%s"  (regex instead of columns: names may contain UTF-8)
    private static readonly Regex Row = new(@"^(?<i>\d+)\s+(?<n>.*?)\s+(?<s>up|down)\s+(?<mac>[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})?\s*(?<ip>[\d.\-]+)\s*/(?<pf>\d*)\s*(?<d>.*)$");
    public static List<AdapterInfo> ParseList(string output)
    {
        var list = new List<AdapterInfo>();
        foreach (var raw in output.Split('\n'))
        {
            var m = Row.Match(raw.TrimEnd('\r'));
            if (!m.Success) continue;
            var desc = m.Groups["d"].Value.Trim();
            var wifi = desc.EndsWith("[Wi-Fi]");
            if (wifi) desc = desc[..^7].Trim();
            var ip = m.Groups["ip"].Value == "-" ? "" : m.Groups["ip"].Value + "/" + m.Groups["pf"].Value;
            list.Add(new AdapterInfo { Index = m.Groups["i"].Value, Name = m.Groups["n"].Value.Trim(), Up = m.Groups["s"].Value == "up", Mac = m.Groups["mac"].Value, Ip = ip, Description = desc, Wifi = wifi });
        }
        return list;
    }
}
