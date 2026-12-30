using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetRecon.Core;
using NetRecon.UI.Models;
using NetRecon.UI.Services;

namespace NetRecon.UI.ViewModels;

public abstract class ViewModelBase : ObservableObject
{
    /// <summary>Called when the page becomes visible.</summary>
    public virtual void OnActivated() { }

    /// <summary>Opens a file (with the app Android picks) or a web address.</summary>
    public static void OpenPath(string path)
    {
        try
        {
            if (path.StartsWith("http://") || path.StartsWith("https://") || path.StartsWith("ssh://")) { NetRecon.UI.Services.AppState.Platform.OpenUrl(path); return; }
            if (System.IO.Directory.Exists(path)) return;
            var ext = System.IO.Path.GetExtension(path).ToLowerInvariant();
            var mime = ext switch { ".pdf" => "application/pdf", ".html" => "text/html", ".csv" => "text/csv", ".json" or ".netsite" or ".netplan" => "application/json", _ => "text/plain" };
            NetRecon.UI.Services.AppState.Platform.OpenFile(path, mime);
        }
        catch { /* nothing to open */ }
    }
}

public sealed record LogLine(string Text, IBrush Brush);
public sealed record KeyValue(string Key, string Value);

public partial class ScanViewModel : ViewModelBase, IScanLog
{
    public ObservableCollection<LogLine> Log { get; } = new();
    public ObservableCollection<KeyValue> NetInfo { get; } = new();
    public ObservableCollection<string> Sites { get; } = new();

    [ObservableProperty] private string _site = "";
    [ObservableProperty] private bool _quick;
    [ObservableProperty] private bool _standard = true;
    [ObservableProperty] private bool _deep;
    [ObservableProperty] private bool _audit = true;
    [ObservableProperty] private bool _internet = true;
    [ObservableProperty] private bool _includeVpn;
    [ObservableProperty] private string _ranges = "";
    [ObservableProperty] private string _ports = "";
    [ObservableProperty] private string _snmp = "";
    [ObservableProperty] private bool _csvSemicolon;

    [ObservableProperty] private bool _running;
    [ObservableProperty] private bool _stopping;
    [ObservableProperty] private double _progress;
    [ObservableProperty] private string _stage = "Ready";
    [ObservableProperty] private string _elapsed = "";
    [ObservableProperty] private string _netWarning = "";
    [ObservableProperty] private bool _hasNetWarning;
    [ObservableProperty] private bool _needsWifiName;
    [ObservableProperty] private string _profileHint = "";

    private CancellationTokenSource? _cts;
    private readonly Stopwatch _sw = new();
    private readonly DispatcherTimer _timer;

    public ScanViewModel()
    {
        var s = AppState.Settings;
        Site = s.LastSite;
        Quick = s.Profile == "quick"; Deep = s.Profile == "deep"; Standard = !Quick && !Deep;
        Audit = s.Audit; Internet = s.Internet; IncludeVpn = s.IncludeVpn; Ranges = s.Ranges; Ports = s.Ports; Snmp = s.Snmp; CsvSemicolon = s.CsvSemicolon;
        _timer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => Elapsed = Fmt(_sw.Elapsed));
        foreach (var site in ScanStore.All(AppState.Platform.DataDir).Select(e => e.Site).Distinct()) Sites.Add(site);
        UpdateHint();
        RefreshNetwork();
        AppState.NetworkChanged += () => Dispatcher.UIThread.Post(() => { if (!Running) RefreshNetwork(); });
    }

    partial void OnQuickChanged(bool value) => UpdateHint();
    partial void OnDeepChanged(bool value) => UpdateHint();
    partial void OnStandardChanged(bool value) => UpdateHint();

    private string ProfileName => Quick ? "quick" : Deep ? "deep" : "standard";

    private void UpdateHint() => ProfileHint = ProfileName switch
    {
        "quick" => "Fast sweep, 18 common ports, no banners. Security audit only if switched on below.",
        "deep" => "Standard + hunts for other internal subnets (x.x.x.1 probes) and sweeps up to 8 of them. Takes several minutes.",
        _ => "Sweep, 65 ports + audit ports, web titles, TLS certs, NetBIOS, SNMP, full security audit. About 1-3 minutes for a /24.",
    };

    private static string Fmt(TimeSpan t) => t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes}m {t.Seconds:00}s" : $"{t.Seconds}s";

    [RelayCommand]
    private void RefreshNetwork()
    {
        NetInfo.Clear();
        LocalNetwork n;
        try { n = AppState.Platform.GetNetwork(); }
        catch (Exception ex) { NetWarning = "Can't read the network: " + ex.Message; HasNetWarning = true; return; }
        if (n.Ip == 0)
        {
            NetWarning = "No Wi-Fi / LAN IPv4 address. Connect to the network you want to scan (mobile data can't be scanned).";
            HasNetWarning = true;
            return;
        }
        NetInfo.Add(new("Network", n.Ssid.Length > 0 ? $"Wi-Fi \"{n.Ssid}\"" : n.Description));
        NetInfo.Add(new("This phone", $"{Ip.Str(n.Ip)}/{n.Prefix}"));
        NetInfo.Add(new("Gateway", string.Join(", ", n.Gateways)));
        NetInfo.Add(new("DNS", string.Join(", ", n.Dns)));
        if (n.Domains.Count > 0) NetInfo.Add(new("Domain", string.Join(", ", n.Domains)));
        if (n.WifiSecurity is { } w) NetInfo.Add(new("Wi-Fi security", $"{w["auth"].S()} {w["cipher"].S()}".Trim()));
        var vpn = n.OtherInterfaces.Where(o => o.ip != 0).Select(o => $"{o.name} {Ip.Str(o.ip)}").ToList();
        if (vpn.Count > 0) NetInfo.Add(new("Other interfaces", string.Join(", ", vpn)));
        var sweep = new Net(n.Ip, n.Prefix);
        HasNetWarning = sweep.Count > 1024;
        NetWarning = HasNetWarning ? $"{sweep} is large. The phone sweeps the /22 around itself; add more as extra ranges." : "";
        NeedsWifiName = n.Wifi && n.Ssid.Length == 0 && !AppState.Platform.HasWifiNamePermission;
    }

    [RelayCommand]
    private void AllowWifiName()
    {
        AppState.Platform.RequestWifiNamePermission();
    }

    private void SaveSettings()
    {
        var s = AppState.Settings;
        s.LastSite = Site.Trim(); s.Profile = ProfileName; s.Audit = Audit; s.Internet = Internet; s.IncludeVpn = IncludeVpn;
        s.Ranges = Ranges; s.Ports = Ports; s.Snmp = Snmp; s.CsvSemicolon = CsvSemicolon;
        AppState.SaveSettings();
    }

    [RelayCommand]
    private async Task Start() => await RunScan(null);

    /// <summary>single-device audit (Devices page): same engine, --host mode</summary>
    public async Task<ScanData?> AuditDevice(string ip)
    {
        if (Running) return null;
        return await RunScan(ip);
    }

    /// <summary>Scheduled monitoring re-scan: same engine and options, but the site/profile of the monitor and no page change.</summary>
    public async Task<ScanData?> RunMonitorScan(string site, string profile)
    {
        if (Running) return null;
        return await RunScan(null, site, profile);
    }

    /// <summary>Rack "Scan &amp; Populate": no security audit, SNMP MAC/VLAN/LLDP tables on, no page change.</summary>
    public async Task<ScanData?> RunRackScan(string site, string snmp)
    {
        if (Running) return null;
        return await RunScan(null, site, Quick ? "standard" : ProfileName, rackSnmp: snmp);
    }

    private async Task<ScanData?> RunScan(string? deviceIp, string? monitorSite = null, string? monitorProfile = null, string? rackSnmp = null)
    {
        if (Running) return null;
        bool monitor = monitorSite is not null;
        if (!monitor)
        {
            if (string.IsNullOrWhiteSpace(Site)) Site = "site";
            SaveSettings();
        }
        LocalNetwork net;
        try { net = AppState.Platform.GetNetwork(); }
        catch (Exception ex) { Add(LogKind.Error, ex.Message); return null; }
        if (monitor && net.Ip == 0) return null;   // phone is off the Wi-Fi: skip this monitoring run
        var opt = new ScanOptions
        {
            Site = monitor ? monitorSite! : Site.Trim(), Profile = monitor ? monitorProfile! : ProfileName, NoAudit = !Audit, ForceAudit = Audit, NoInternet = !Internet, IncludeVpn = IncludeVpn,
            Ports = Ports.Trim(), Snmp = Snmp.Trim(), CsvSemicolon = CsvSemicolon,
            Ranges = Ranges.Split(new[] { ',', ' ', ';', '\n' }, StringSplitOptions.RemoveEmptyEntries).ToList(),
        };
        if (deviceIp is not null) { opt.Hosts.Add(deviceIp); opt.NoAudit = false; }
        if (rackSnmp is not null) { opt.NoAudit = true; opt.ForceAudit = false; opt.Snmp = rackSnmp; }
        var folder = ScanStore.NewScanFolder(AppState.Platform.DataDir, opt.Site, deviceIp is not null);
        Log.Clear();
        Running = true; Stopping = false; Progress = 0; Stage = "Starting"; Elapsed = "0s";
        _cts = new CancellationTokenSource();
        _sw.Restart(); _timer.Start();
        if (rackSnmp is not null) Add(LogKind.Info, $"rack Scan & Populate of {opt.Site} (no audit, SNMP tables)");
        else if (monitor) Add(LogKind.Info, $"scheduled monitoring re-scan of {opt.Site} ({opt.Profile})");
        Add(LogKind.Info, deviceIp is null ? $"NetRecon {Scanner.Version} - only scan networks you are authorised to assess." : $"device audit {deviceIp}");
        ScanData? result = null;
        using (AppState.Platform.KeepAwake())
        {
            try
            {
                var token = _cts.Token;
                await Task.Run(() => new Scanner(opt, net, this).Run(folder, token));
                result = ScanData.Load(folder);
                if (deviceIp is null)
                {
                    if (!monitor || AppState.CurrentScan is null || string.Equals(AppState.CurrentScan.Site, result.Site, StringComparison.OrdinalIgnoreCase))
                        AppState.CurrentScan = result;
                    if (!Sites.Contains(opt.Site)) Sites.Insert(0, opt.Site);
                }
            }
            catch (Exception ex) { Add(LogKind.Error, "scan failed: " + ex.Message); }
        }
        _sw.Stop(); _timer.Stop();
        Elapsed = Fmt(_sw.Elapsed);
        Running = false; Stopping = false;
        Stage = result is null ? "Failed" : "Done";
        Progress = result is null ? 0 : 1;
        if (result is not null && deviceIp is null && !monitor) AppState.Navigate("overview");
        return result;
    }

    [RelayCommand]
    private void Stop()
    {
        if (!Running) return;
        Stopping = true;
        Stage = "Stopping - writing the report";
        _cts?.Cancel();
    }

    private void Add(LogKind k, string text)
    {
        var col = k switch { LogKind.Good => "#98C379", LogKind.Warn => "#E5C07B", LogKind.Error => "#E06C75", LogKind.Info => "#61AFEF", _ => "#5C6370" };
        var prefix = k switch { LogKind.Good => "[+] ", LogKind.Warn => "[!] ", LogKind.Error => "[-] ", LogKind.Info => "[*] ", _ => "    " };
        Log.Add(new LogLine(prefix + text, new SolidColorBrush(Color.Parse(col))));
        while (Log.Count > 300) Log.RemoveAt(0);
    }

    void IScanLog.Log(LogKind kind, string text) => Dispatcher.UIThread.Post(() => Add(kind, text));
    void IScanLog.Stage(string stage, double progress) => Dispatcher.UIThread.Post(() => { Stage = stage; Progress = Math.Max(Progress, progress); });
}
