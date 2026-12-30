using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetRecon.UI.Controls;
using NetRecon.UI.Models;
using NetRecon.UI.Services;

namespace NetRecon.UI.ViewModels;

public sealed record CountBar(string Label, int Count, double Max, IBrush Brush);
public sealed record FindingRow(string Severity, string Title, string Detail)
{
    public IBrush Brush => Palette.SeverityBrush(Severity);
    public string SeverityUpper => Severity.ToUpperInvariant();
}

public sealed partial class FindingVm
{
    public FindingVm(Finding f) => F = f;
    public Finding F { get; }
    public IBrush Brush => Palette.SeverityBrush(F.Severity);
    [RelayCommand] private void CopyFix() => AppState.Copy(F.Fix);
}

/// <summary>shared "report" actions for a scan folder</summary>
public static class ScanActions
{
    public static void OpenReport(ScanData? s)
    {
        if (s is null || !File.Exists(s.ReportPath)) { AppState.ShowToast("No report for this scan"); return; }
        AppState.Platform.OpenFile(s.ReportPath, "text/html");
    }

    public static void Share(ScanData? s)
    {
        if (s is null) return;
        var files = new[] { "report.html", "scan.json", "security_findings.csv", "hosts.csv" }
            .Select(f => Path.Combine(s.Folder, f)).Where(File.Exists).ToList();
        AppState.Platform.Share(files, $"NetRecon {s.Site} {s.Started}");
    }

    public static void Export(ScanData? s)
    {
        if (s is null) return;
        try
        {
            var where = AppState.Platform.ExportToDownloads(s.Folder, $"NetRecon_{ScanStore.SafeName(s.Site)}_{Path.GetFileName(s.Folder)}");
            AppState.ShowToast("Saved to " + where);
        }
        catch (Exception ex) { AppState.ShowToast("Export failed: " + ex.Message); }
    }
}

// ------------------------------------------------------------------ Overview
public partial class OverviewViewModel : ViewModelBase
{
    [ObservableProperty] private bool _hasScan;
    [ObservableProperty] private ScanData? _scan;
    [ObservableProperty] private string _title = "";
    [ObservableProperty] private string _devices = "–";
    [ObservableProperty] private string _openPorts = "–";
    [ObservableProperty] private string _findingsCount = "–";
    [ObservableProperty] private string _duration = "–";
    [ObservableProperty] private double _score;
    [ObservableProperty] private string _grade = "–";
    [ObservableProperty] private bool _hasAudit;
    [ObservableProperty] private string _severityLine = "";
    [ObservableProperty] private List<CountBar> _types = new();
    [ObservableProperty] private List<CountBar> _subnets = new();
    [ObservableProperty] private List<KeyValue> _network = new();
    [ObservableProperty] private List<FindingRow> _findings = new();

    public OverviewViewModel()
    {
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => Load(s));
        Load(AppState.CurrentScan);
    }

    private void Load(ScanData? s)
    {
        Scan = s;
        HasScan = s is not null;
        if (s is null) return;
        Title = $"{s.Site}  ·  {(s.StartedAt?.ToString("dd.MM.yyyy HH:mm") ?? s.Started)}";
        Devices = s.Hosts.Count.ToString();
        OpenPorts = s.OpenPortCount.ToString();
        HasAudit = s.Security.Present;
        FindingsCount = (s.Security.Present ? s.Security.Critical + s.Security.High + s.Security.Medium + s.Security.Low : s.Findings.Count).ToString();
        Duration = s.DurationS >= 60 ? $"{(int)(s.DurationS / 60)}m {(int)(s.DurationS % 60)}s" : $"{s.DurationS:0}s";
        Score = s.Security.Score;
        Grade = s.Security.Grade;
        SeverityLine = s.Security.Present
            ? $"{s.Security.Critical} critical · {s.Security.High} high · {s.Security.Medium} medium · {s.Security.Low} low"
            : "security audit not run";
        var groups = s.Hosts.GroupBy(h => string.IsNullOrEmpty(h.TypeLabel) ? "Unknown" : h.TypeLabel)
            .Select(g => (label: g.Key, count: g.Count(), type: g.First().Type)).OrderByDescending(g => g.count).ToList();
        var max = groups.Count == 0 ? 1 : groups.Max(g => g.count);
        Types = groups.Select(g => new CountBar(g.label, g.count, max, Palette.TypeBrush(g.type))).ToList();
        var subs = s.Hosts.GroupBy(h => string.IsNullOrEmpty(h.Subnet) ? "other" : h.Subnet).Select(g => (g.Key, g.Count())).ToList();
        foreach (var sn in s.Subnets) if (subs.All(x => x.Key != sn)) subs.Add((sn, 0));
        var smax = subs.Count == 0 ? 1 : Math.Max(1, subs.Max(x => x.Item2));
        Subnets = subs.OrderBy(x => ScanData.IpKey(x.Key.Split('/')[0])).Select(x => new CountBar(x.Key, x.Item2, smax, new SolidColorBrush(Palette.Blue))).ToList();
        var net = new List<KeyValue>
        {
            new("Scanned from", $"{s.LocalHostname}  ·  {s.LocalIp}"),
            new("Gateway", string.Join(", ", s.Gateways)),
            new("DNS", string.Join(", ", s.Dns)),
        };
        if (!string.IsNullOrEmpty(s.WifiSsid)) net.Add(new("Wi-Fi", s.WifiSsid));
        if (!string.IsNullOrEmpty(s.AdDomain)) net.Add(new("AD domain", s.AdDomain));
        foreach (var v in s.VpnOverlays) net.Add(new("VPN overlay", v + "  ·  peers not scanned"));
        if (!string.IsNullOrEmpty(s.PublicIp)) net.Add(new("Public IP", $"{s.PublicIp}  ·  {s.PublicOrg}"));
        net.Add(new("Engine", s.EngineVersion + "  ·  " + s.Profile));
        Network = net.Where(kv => !string.IsNullOrWhiteSpace(kv.Value)).ToList();
        Findings = s.Findings.OrderBy(f => Finding.Rank(f.Severity)).Select(f => new FindingRow(f.Severity, f.Title, f.Evidence)).ToList();
    }

    [RelayCommand] private void OpenReport() => ScanActions.OpenReport(Scan);
    [RelayCommand] private void Share() => ScanActions.Share(Scan);
    [RelayCommand] private void Export() => ScanActions.Export(Scan);
    [RelayCommand] private void GoSecurity() => AppState.Navigate("security");
    [RelayCommand] private void GoDevices() => AppState.Navigate("devices");
    [RelayCommand] private void GoScan() => AppState.Navigate("scan");
}

// ------------------------------------------------------------------ Devices
public sealed class HostRow
{
    public HostRow(HostInfo h) => H = h;
    public HostInfo H { get; }
    public string Glyph => Models.Glyph.FromHostType(H.Type);
    public string Line2 => string.Join("  ·  ", new[] { H.Ip, H.TypeLabel }.Where(s => !string.IsNullOrEmpty(s)));
    public string Line3 => H.IsVpnPeer ? H.VpnOverlay + " peer (not scanned)" : H.Ports.Count == 0 ? H.VendorModel : "ports " + H.PortSummary;
    public bool HasLine3 => Line3.Length > 0;
    public string ScoreText => H.Score?.ToString() ?? "";
    public bool HasScore => H.Score is not null && !H.IsScanner;
    public IBrush ScoreBrush => H.Score is null ? new SolidColorBrush(Palette.Muted) : new SolidColorBrush(ScoreGauge.ColorFor(H.Score.Value));
}

/// <summary>A collapsible group of device rows (Group by Type / Connection / Subnet).</summary>
public sealed partial class DeviceGroup : ObservableObject
{
    private readonly HashSet<string> _collapsed;
    public DeviceGroup(string header, List<HostRow> rows, HashSet<string> collapsed)
    {
        Header = header; Rows = rows; _collapsed = collapsed;
        _expanded = header.Length == 0 || !collapsed.Contains(header);
    }
    public string Header { get; }
    public bool HasHeader => Header.Length > 0;
    public List<HostRow> Rows { get; }
    public string CountText => Rows.Count.ToString();
    [ObservableProperty] private bool _expanded;
    public string Arrow => Expanded ? "▾" : "▸";
    partial void OnExpandedChanged(bool value)
    {
        if (value) _collapsed.Remove(Header); else _collapsed.Add(Header);
        OnPropertyChanged(nameof(Arrow));
    }
    [RelayCommand] private void Toggle() => Expanded = !Expanded;
}

public sealed class PortRow
{
    public PortRow(PortInfo p, string ip) { P = p; Ip = ip; }
    public PortInfo P { get; }
    public string Ip { get; }
    public string Head => $"{P.Port}  {P.Service}";
    public bool HasDetail => P.Detail.Length > 0;
    public bool IsWeb => P.IsWeb || P.Title.Length > 0 || P.Server.Length > 0;
    public string Url => $"{(P.Port is 443 or 4443 or 5001 or 5986 or 6443 or 8006 or 8443 or 8729 or 9443 or 10443 || P.Cert.Length > 0 ? "https" : "http")}://{Ip}:{P.Port}/";
}

public sealed class PingHopVm
{
    public PingHopVm(PingHop h) { H = h; }
    public PingHop H { get; }
    public string Seq => "#" + H.Seq;
    public string Text => H.Ok ? $"{H.Ms} ms" : H.Status;
    public IBrush Brush => new SolidColorBrush(H.Ok ? (H.Ms > 150 ? Palette.Yellow : Palette.Green) : Palette.Red);
    // 0..1 bar: faster = fuller, capped at 200 ms
    public double Bar => H.Ok ? Math.Max(0.06, 1 - Math.Min(H.Ms, 200) / 200.0) : 0;
}

public partial class DevicesViewModel : ViewModelBase
{
    // per-device ping (ICMP, no root needed)
    public ObservableCollection<PingHopVm> PingHops { get; } = new();
    [ObservableProperty] private bool _pingRunning;
    [ObservableProperty] private bool _hasPing;
    [ObservableProperty] private string _pingSummary = "";
    [ObservableProperty] private IBrush _pingBrush = new SolidColorBrush(Palette.Muted);
    private System.Threading.CancellationTokenSource? _pingCts;
    private readonly List<PingHop> _pingLog = new();

    private List<HostRow> _all = new();
    public ObservableCollection<HostRow> Rows { get; } = new();
    public ObservableCollection<PortRow> Ports { get; } = new();
    public ObservableCollection<FindingVm> DetailFindings { get; } = new();
    public ObservableCollection<KeyValue> Facts { get; } = new();

    [ObservableProperty] private bool _hasScan;
    public ObservableCollection<DeviceGroup> Groups { get; } = new();
    public static IReadOnlyList<string> GroupByOptions { get; } = new[] { "No grouping", "Type", "Connection", "Subnet" };
    [ObservableProperty] private string _groupBy = AppState.Settings.DeviceGroupBy is { Length: > 0 } g && GroupByOptions.Contains(g) ? g : "No grouping";
    private readonly HashSet<string> _collapsedGroups = new();
    [ObservableProperty] private string _search = "";
    [ObservableProperty] private bool _onlyFindings;
    [ObservableProperty] private string _countText = "";
    [ObservableProperty] private HostRow? _selected;
    [ObservableProperty] private bool _showDetail;
    [ObservableProperty] private string _auditStatus = "";
    [ObservableProperty] private bool _auditing;
    [ObservableProperty] private string _detailScore = "";
    [ObservableProperty] private IBrush _detailScoreBrush = Brushes.Gray;

    public Func<string, Task<ScanData?>>? AuditRunner { get; set; }

    public DevicesViewModel()
    {
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => Load(s));
        AppState.ShowDeviceRequested += ip => Dispatcher.UIThread.Post(() =>
        {
            var r = _all.FirstOrDefault(x => x.H.Ip == ip);
            if (r is not null) Open(r);
        });
        Load(AppState.CurrentScan);
    }

    private void Load(ScanData? s)
    {
        HasScan = s is not null;
        _all = s?.Hosts.Select(h => new HostRow(h)).ToList() ?? new();
        ShowDetail = false;
        Apply();
    }

    partial void OnSearchChanged(string value) => Apply();
    partial void OnGroupByChanged(string value) { AppState.Settings.DeviceGroupBy = value; AppState.SaveSettings(); Apply(); }
    partial void OnOnlyFindingsChanged(bool value) => Apply();

    private void Apply()
    {
        Rows.Clear();
        var q = (Search ?? "").Trim().ToLowerInvariant();
        foreach (var r in _all.Where(r => (q.Length == 0 || r.H.SearchText.Contains(q)) && (!OnlyFindings || r.H.Audit.Any(f => f.Severity != "info"))))
            Rows.Add(r);
        CountText = Rows.Count == _all.Count ? $"{_all.Count} devices" : $"{Rows.Count} of {_all.Count} devices";
        BuildGroups();
    }

    private void BuildGroups()
    {
        Groups.Clear();
        if (GroupBy is not ("Type" or "Connection" or "Subnet")) { Groups.Add(new DeviceGroup("", Rows.ToList(), _collapsedGroups)); return; }
        string Key(HostRow r) => GroupBy switch
        {
            "Type" => r.H.TypeLabel.Length > 0 ? r.H.TypeLabel : "Unknown",
            "Connection" => r.H.IsVpnPeer ? r.H.VpnOverlay : "LAN",
            _ => r.H.Subnet.Length > 0 ? r.H.Subnet : SubnetOf(r.H.Ip),
        };
        foreach (var g in Rows.GroupBy(Key)) Groups.Add(new DeviceGroup(g.Key, g.ToList(), _collapsedGroups));
    }

    private static string SubnetOf(string ip)
    {
        var p = ip.Split('.');
        return p.Length == 4 ? $"{p[0]}.{p[1]}.{p[2]}.0/24" : "other";
    }

    [RelayCommand] private void OpenRow(HostRow? r) { if (r is not null) Selected = r; }

    /// <summary>Best-guess web UI: https on 443, else http on 80, else DSM / Proxmox, else the first web port, else http://ip.</summary>
    public string BrowserUrl
    {
        get
        {
            var h = Selected?.H;
            if (h is null) return "";
            var ports = h.Ports.Select(p => p.Port).ToHashSet();
            if (ports.Contains(443)) return $"https://{h.Ip}/";
            if (ports.Contains(80)) return $"http://{h.Ip}/";
            if (ports.Contains(5001)) return $"https://{h.Ip}:5001/";
            if (ports.Contains(8006)) return $"https://{h.Ip}:8006/";
            var web = h.Ports.Select(p => new PortRow(p, h.Ip)).FirstOrDefault(p => p.IsWeb);
            return web?.Url ?? $"http://{h.Ip}/";
        }
    }

    [RelayCommand] private void OpenBrowser() { if (BrowserUrl.Length > 0) AppState.Platform.OpenUrl(BrowserUrl); }

    /// <summary>ssh://user@host:port — opens the phone's SSH app (Termius, JuiceSSH, ConnectBot …).</summary>
    [RelayCommand]
    private void Ssh()
    {
        var h = Selected?.H;
        if (h is null) return;
        var user = System.Text.RegularExpressions.Regex.IsMatch(AppState.Settings.SshUser, @"^[A-Za-z0-9._\-]+$") ? AppState.Settings.SshUser + "@" : "";
        var port = AppState.Settings.SshPort is > 0 and not 22 ? ":" + AppState.Settings.SshPort : "";
        AppState.Platform.OpenUrl($"ssh://{user}{h.Ip}{port}");
    }

    public bool HasSsh => Selected?.H.Ports.Any(p => p.Port == 22) == true;

    partial void OnSelectedChanged(HostRow? value) { if (value is not null) Open(value); }

    private void Open(HostRow r)
    {
        StopPing(); HasPing = false; PingHops.Clear(); PingSummary = "";
        var h = r.H;
        Selected = r;
        Ports.Clear();
        foreach (var p in h.Ports) Ports.Add(new PortRow(p, h.Ip));
        Facts.Clear();
        void F(string k, string v) { if (!string.IsNullOrWhiteSpace(v)) Facts.Add(new KeyValue(k, v)); }
        F("IP", h.Ip);
        F("Names", string.Join(", ", h.Hostnames));
        F("Type", h.TypeLabel);
        F("Why this type", string.Join(", ", h.TypeReasons));
        F("OS hint", h.Os);
        F("MAC", h.Mac);
        F("Vendor / model", h.VendorModel);
        F("Virtual", h.Virtual);
        F("SNMP", h.SnmpDescr);
        F("Switch port", h.SwitchPort);
        F("Response time", h.RttMs is { } rtt ? $"{rtt:0} ms" : "");
        F("Found by", string.Join(", ", h.Sources));
        ShowFindings(h.Audit, h.Score, "");
        OnPropertyChanged(nameof(HasSsh));
        OnPropertyChanged(nameof(BrowserUrl));
        ShowDetail = true;
    }

    private void ShowFindings(IEnumerable<Finding> findings, int? score, string status)
    {
        DetailFindings.Clear();
        foreach (var f in findings) DetailFindings.Add(new FindingVm(f));
        DetailScore = score is null ? "" : $"{score}";
        DetailScoreBrush = score is null ? new SolidColorBrush(Palette.Muted) : new SolidColorBrush(ScoreGauge.ColorFor(score.Value));
        AuditStatus = status;
    }

    [RelayCommand] private void Back() { StopPing(); ShowDetail = false; Selected = null; }

    [RelayCommand]
    private async Task Ping()
    {
        if (Selected is null || PingRunning) return;
        var ip = Selected.H.Ip;
        _pingCts?.Cancel();
        _pingCts = new System.Threading.CancellationTokenSource();
        var ct = _pingCts.Token;
        PingHops.Clear();
        _pingLog.Clear();
        HasPing = true;
        PingRunning = true;
        PingSummary = $"Pinging {ip}…";
        PingBrush = new SolidColorBrush(Palette.Muted);
        try
        {
            await PingService.RunAsync(ip, 10, hop => Dispatcher.UIThread.Post(() =>
            {
                if (Selected?.H.Ip != ip || ct.IsCancellationRequested) return;
                _pingLog.Add(hop);
                PingHops.Add(new PingHopVm(hop));
                var (sent, recv, loss, min, max, avg) = PingService.Summarize(_pingLog);
                PingSummary = recv == 0
                    ? $"{sent} sent, no reply ({loss:0}% loss). The device is down or blocks ping."
                    : $"{recv}/{sent} replies · {loss:0}% loss · {min}/{avg:0}/{max} ms (min/avg/max)";
                PingBrush = new SolidColorBrush(recv == 0 ? Palette.Red : loss > 0 ? Palette.Yellow : Palette.Green);
            }), ct);
        }
        catch (Exception e) { PingSummary = e.Message; }
        finally
        {
            PingRunning = false;
            if (_pingLog.Count == 0 && ct.IsCancellationRequested) PingSummary = "Ping stopped.";
        }
    }

    [RelayCommand] private void StopPing() { _pingCts?.Cancel(); PingRunning = false; }
    [RelayCommand] private void CopyIp() => AppState.Copy(Selected?.H.Ip);
    [RelayCommand] private void OpenPort(PortRow? p) { if (p is not null) AppState.Platform.OpenUrl(p.Url); }

    [RelayCommand]
    private async Task AuditDevice()
    {
        if (Selected is null || AuditRunner is null || Auditing) return;
        var h = Selected.H;
        if (h.IsScanner) return;
        Auditing = true;
        AuditStatus = $"Auditing {h.Ip} ...";
        try
        {
            var res = await AuditRunner(h.Ip);
            var dev = res?.Hosts.FirstOrDefault(x => x.Ip == h.Ip);
            if (dev is null) AuditStatus = "Device audit failed (device not reachable?)";
            else
            {
                Ports.Clear();
                foreach (var p in dev.Ports) Ports.Add(new PortRow(p, dev.Ip));
                ShowFindings(dev.Audit, dev.Score, $"Device audit {DateTime.Now:HH:mm}: {dev.Audit.Count} finding(s), score {dev.Score}. Saved under device-audits.");
            }
        }
        finally { Auditing = false; }
    }
}

// ------------------------------------------------------------------ Security
public sealed class DeviceSecurityVm
{
    public DeviceSecurityVm(HostInfo h, IEnumerable<Finding> findings) { Host = h; Findings = findings.Select(f => new FindingVm(f)).ToList(); }
    public HostInfo Host { get; }
    public List<FindingVm> Findings { get; }
    public string Header => Host.DisplayName == Host.Ip ? Host.Ip : $"{Host.DisplayName}  {Host.Ip}";
    public string Sub => string.Join("  ·  ", new[] { Host.TypeLabel, Host.VendorModel }.Where(s => !string.IsNullOrEmpty(s)));
    public string ScoreText => Host.ScoreText;
    public IBrush ScoreBrush => Host.Score is null ? new SolidColorBrush(Palette.Muted) : new SolidColorBrush(ScoreGauge.ColorFor(Host.Score.Value));
    public string CountText => Findings.Count == 0 ? "clean" : $"{Findings.Count} finding{(Findings.Count == 1 ? "" : "s")}";
}

public partial class SecurityViewModel : ViewModelBase
{
    private ScanData? _scan;
    public ObservableCollection<FindingVm> Top { get; } = new();
    public ObservableCollection<FindingVm> Network { get; } = new();
    public ObservableCollection<DeviceSecurityVm> Devices { get; } = new();

    [ObservableProperty] private bool _hasScan;
    [ObservableProperty] private bool _hasAudit;
    [ObservableProperty] private double _score;
    [ObservableProperty] private string _grade = "–";
    [ObservableProperty] private int _critical;
    [ObservableProperty] private int _high;
    [ObservableProperty] private int _medium;
    [ObservableProperty] private int _low;
    [ObservableProperty] private int _info;
    [ObservableProperty] private string _egressText = "";
    [ObservableProperty] private bool _hasEgress;
    [ObservableProperty] private bool _hasNetwork;
    [ObservableProperty] private string _view = "top";        // top | network | devices
    [ObservableProperty] private bool _minLow = true;
    [ObservableProperty] private string _deviceCountText = "";

    public SecurityViewModel()
    {
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => Load(s));
        Load(AppState.CurrentScan);
    }

    public bool ShowTop => View == "top";
    public bool ShowNetwork => View == "network";
    public bool ShowDevices => View == "devices";
    partial void OnViewChanged(string value) { OnPropertyChanged(nameof(ShowTop)); OnPropertyChanged(nameof(ShowNetwork)); OnPropertyChanged(nameof(ShowDevices)); }
    partial void OnMinLowChanged(bool value) => Apply();

    [RelayCommand] private void SetView(string v) => View = v;

    private void Load(ScanData? s)
    {
        _scan = s;
        HasScan = s is not null;
        HasAudit = s?.Security.Present == true;
        Top.Clear(); Network.Clear(); Devices.Clear();
        if (s is null || !s.Security.Present) return;
        var sec = s.Security;
        Score = sec.Score; Grade = sec.Grade;
        Critical = sec.Critical; High = sec.High; Medium = sec.Medium; Low = sec.Low; Info = sec.Info;
        foreach (var f in sec.Top) Top.Add(new FindingVm(f));
        foreach (var f in sec.Network) Network.Add(new FindingVm(f));
        HasNetwork = Network.Count > 0;
        EgressText = sec.EgressOpen.Count == 0 ? "" : $"Outbound ports open to the internet: {string.Join(", ", sec.EgressOpen)}" + (sec.DnsBypass ? "  ·  external DNS (8.8.8.8) reachable" : "");
        HasEgress = EgressText.Length > 0;
        Apply();
    }

    private void Apply()
    {
        Devices.Clear();
        if (_scan is null) return;
        var min = MinLow ? 3 : 4;
        foreach (var d in _scan.Hosts.Where(h => !h.IsScanner)
                     .Select(h => new DeviceSecurityVm(h, h.Audit.Where(f => Finding.Rank(f.Severity) <= min)))
                     .Where(d => d.Findings.Count > 0)
                     .OrderBy(d => d.Host.Score ?? 101).ThenBy(d => ScanData.IpKey(d.Host.Ip)))
            Devices.Add(d);
        DeviceCountText = $"{Devices.Count} devices with findings";
    }

    [RelayCommand] private void OpenReport() => ScanActions.OpenReport(_scan);
    [RelayCommand] private void Share() => ScanActions.Share(_scan);
    [RelayCommand] private void ShowDevice(DeviceSecurityVm? d) { if (d is null) return; AppState.Navigate("devices"); AppState.ShowDevice(d.Host.Ip); }
}

// ------------------------------------------------------------------ Map
public partial class MapViewModel : ViewModelBase
{
    [ObservableProperty] private ScanData? _scan;
    [ObservableProperty] private bool _hasScan;
    [ObservableProperty] private string _selectedId = "";
    [ObservableProperty] private bool _showLabels = true;
    [ObservableProperty] private string _selTitle = "";
    [ObservableProperty] private string _selSub = "";
    [ObservableProperty] private bool _hasSel;
    [ObservableProperty] private bool _selIsHost;

    public MapViewModel()
    {
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => { Scan = s; HasScan = s is not null; SelectedId = ""; });
        Scan = AppState.CurrentScan;
        HasScan = Scan is not null;
    }

    partial void OnSelectedIdChanged(string value)
    {
        var s = Scan;
        var n = s?.TopoNodes.FirstOrDefault(x => x.Id == value);
        HasSel = n is not null;
        if (n is null || s is null) return;
        var h = s.Hosts.FirstOrDefault(x => x.Ip == n.Ip && n.Ip.Length > 0);
        SelIsHost = h is not null;
        if (h is not null)
        {
            SelTitle = $"{h.DisplayName}";
            SelSub = string.Join("  ·  ", new[] { h.Ip, h.TypeLabel, h.Ports.Count > 0 ? h.Ports.Count + " open ports" : "", h.Score is { } sc ? "score " + sc : "" }.Where(x => x.Length > 0));
        }
        else
        {
            SelTitle = n.Label.Replace('\n', ' ');
            SelSub = n.Kind;
        }
    }

    [RelayCommand] private void OpenDevice() { var ip = Scan?.TopoNodes.FirstOrDefault(x => x.Id == SelectedId)?.Ip; if (!string.IsNullOrEmpty(ip)) { AppState.Navigate("devices"); AppState.ShowDevice(ip); } }
}

// ------------------------------------------------------------------ History
public partial class HistoryViewModel : ViewModelBase
{
    public ObservableCollection<ScanEntry> Scans { get; } = new();
    [ObservableProperty] private string _dataDir = "";
    [ObservableProperty] private bool _empty;

    public HistoryViewModel() { Refresh(); }

    [RelayCommand]
    public void Refresh()
    {
        Scans.Clear();
        foreach (var e in ScanStore.All(AppState.Platform.DataDir)) Scans.Add(e);
        DataDir = AppState.Platform.DataDir;
        Empty = Scans.Count == 0;
    }

    private static ScanData? LoadOf(ScanEntry? e)
    {
        if (e is null) return null;
        try { return ScanData.Load(e.Folder); } catch { AppState.ShowToast("Can't read this scan"); return null; }
    }

    [RelayCommand] private void Open(ScanEntry? e) { var s = LoadOf(e); if (s is null) return; AppState.CurrentScan = s; AppState.Navigate("overview"); }
    [RelayCommand] private void Report(ScanEntry? e) => ScanActions.OpenReport(LoadOf(e));
    [RelayCommand] private void Share(ScanEntry? e) => ScanActions.Share(LoadOf(e));
    [RelayCommand] private void Export(ScanEntry? e) => ScanActions.Export(LoadOf(e));

    [RelayCommand]
    private void Delete(ScanEntry? e)
    {
        if (e is null) return;
        try { Directory.Delete(e.Folder, true); } catch { }
        if (AppState.CurrentScan?.Folder == e.Folder) AppState.CurrentScan = ScanStore.Newest(AppState.Platform.DataDir);
        Refresh();
    }
}
