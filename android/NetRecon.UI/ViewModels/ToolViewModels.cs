using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetRecon.UI.Models;
using NetRecon.UI.Services;

namespace NetRecon.UI.ViewModels;

// ------------------------------------------------------------------ More (tools menu)
public partial class MoreViewModel : ViewModelBase
{
    [ObservableProperty] private string _monitorBadge = "";
    [ObservableProperty] private bool _hasMonitorBadge;
    [ObservableProperty] private string _monitorState = "";

    public MoreViewModel()
    {
        AppState.Monitor.Changed += () => Dispatcher.UIThread.Post(Refresh);
        Refresh();
    }

    public void Refresh()
    {
        var m = AppState.Monitor;
        HasMonitorBadge = m.Unseen > 0;
        MonitorBadge = m.Unseen > 99 ? "99+" : m.Unseen.ToString();
        MonitorState = m.Running ? "re-scanning now" : m.Enabled ? $"on · {m.Site} every {m.IntervalMinutes} min" : "off";
    }

    [RelayCommand] private void Open(string page) => AppState.Navigate(page);
}

// ------------------------------------------------------------------ Wi-Fi analyzer
public sealed class WifiNetworkVm
{
    public WifiNetworkVm(WifiNetwork n, bool connected) { N = n; Connected = connected; }
    public WifiNetwork N { get; }
    public bool Connected { get; }
    public string Name => N.Hidden ? "(hidden network)" : N.Ssid;
    public string Security => N.Auth + (N.Encryption.Length > 0 && N.Encryption != "None" ? "  ·  " + N.Encryption : "") + (N.Wps ? "  ·  WPS" : "");
    public double Signal => N.BestSignal / 100.0;
    public string SignalText => $"{N.BestRssi} dBm";
    public string Meta => string.Join("  ·  ", new[] { N.Band, N.Channels.Length > 0 ? "ch " + N.Channels : "", N.Radio, N.Bss.Count > 1 ? N.Bss.Count + " APs" : N.Bss.FirstOrDefault()?.Bssid ?? "" }.Where(s => s.Length > 0));
    public IBrush SecBrush => new SolidColorBrush(Palette.Wifi(N.SecurityClass));
    public IBrush SignalBrush => new SolidColorBrush(N.BestRssi >= -60 ? Palette.Green : N.BestRssi >= -75 ? Palette.Yellow : Palette.Red);
    public string Tag => N.SecurityClass switch { "open" => "OPEN", "weak" => "WEAK", "strong" => "WPA3", _ => N.Auth.StartsWith("OWE") ? "OWE" : "WPA2" };
}

/// <summary>Channel load: how many APs sit on each channel (a quick "which channel is crowded" view).</summary>
public sealed record ChannelBar(string Label, int Count, double Max, IBrush Brush, bool Mine)
{
    public double BarHeight => Count <= 0 ? 2 : 6 + 52.0 * Count / Math.Max(1, Max);
    public string CountText => Count > 0 ? Count.ToString() : "";
}

public partial class WifiViewModel : ViewModelBase
{
    public ObservableCollection<WifiNetworkVm> Networks { get; } = new();
    public ObservableCollection<ChannelBar> Channels24 { get; } = new();
    public ObservableCollection<ChannelBar> Channels5 { get; } = new();
    [ObservableProperty] private bool _scanning;
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private bool _hasNote;
    [ObservableProperty] private bool _needsPermission;
    [ObservableProperty] private string _ifaceText = "";
    [ObservableProperty] private string _countText = "";
    [ObservableProperty] private bool _scannedOnce;
    [ObservableProperty] private bool _has5;

    public async void Activate()
    {
        if (!ScannedOnce && !Scanning) await ScanAsync();
    }

    [RelayCommand] private void AllowLocation() => AppState.Platform.RequestLocationPermission();

    [RelayCommand]
    public async Task ScanAsync()
    {
        if (Scanning) return;
        Scanning = true;
        try
        {
            var r = await AppState.Platform.ScanWifiAsync();
            NeedsPermission = r.NeedsPermission;
            Note = r.Note; HasNote = Note.Length > 0;
            IfaceText = r.ConnectedSsid.Length > 0
                ? $"Connected to {r.ConnectedSsid}  ·  {r.ConnectedRssi} dBm" + (r.ConnectedFrequency > 0 ? $"  ·  ch {new WifiBss { FrequencyMhz = r.ConnectedFrequency }.Channel}" : "") + (r.LinkSpeedMbps > 0 ? $"  ·  {r.LinkSpeedMbps} Mbit/s" : "")
                : r.Available ? "Not connected to Wi-Fi" : "";
            Networks.Clear();
            foreach (var n in r.Networks)
                Networks.Add(new WifiNetworkVm(n, n.Bss.Any(b => string.Equals(b.Bssid, r.ConnectedBssid, StringComparison.OrdinalIgnoreCase))));
            int aps = r.Networks.Sum(n => Math.Max(1, n.Bss.Count));
            CountText = r.Networks.Count == 0 ? "" : $"{r.Networks.Count} networks · {aps} APs";
            var myCh = r.Networks.SelectMany(n => n.Bss).FirstOrDefault(b => string.Equals(b.Bssid, r.ConnectedBssid, StringComparison.OrdinalIgnoreCase))?.Channel ?? -1;
            BuildChannels(r, myCh);
            ScannedOnce = true;
            if (r.Networks.Count == 0 && !HasNote) { Note = "No networks found. Try again in a moment."; HasNote = true; }
        }
        catch (Exception e) { Note = e.Message; HasNote = true; }
        finally { Scanning = false; }
    }

    private void BuildChannels(WifiScanResult r, int myCh)
    {
        Channels24.Clear(); Channels5.Clear();
        var all = r.Networks.SelectMany(n => n.Bss).ToList();
        var c24 = all.Where(b => b.Band == "2.4 GHz").GroupBy(b => b.Channel).ToDictionary(g => g.Key, g => g.Count());
        int max24 = Math.Max(1, c24.Values.DefaultIfEmpty(0).Max());
        foreach (var ch in Enumerable.Range(1, 13))
        {
            int n = c24.TryGetValue(ch, out var v) ? v : 0;
            Channels24.Add(new ChannelBar(ch.ToString(), n, max24, new SolidColorBrush(ch == myCh ? Palette.Accent : ch is 1 or 6 or 11 ? Palette.Blue : Palette.Muted), ch == myCh));
        }
        var c5 = all.Where(b => b.Band != "2.4 GHz" && b.Channel > 0).GroupBy(b => b.Channel).OrderBy(g => g.Key).ToList();
        int max5 = Math.Max(1, c5.Select(g => g.Count()).DefaultIfEmpty(0).Max());
        foreach (var g in c5)
            Channels5.Add(new ChannelBar(g.Key.ToString(), g.Count(), max5, new SolidColorBrush(g.Key == myCh ? Palette.Accent : Palette.Blue), g.Key == myCh));
        Has5 = Channels5.Count > 0;
    }
}

// ------------------------------------------------------------------ Wi-Fi security (passive, authorized use only)
public partial class WifiSecurityViewModel : ViewModelBase
{
    public ObservableCollection<FindingVm> Findings { get; } = new();

    [ObservableProperty] private bool _authorized;
    [ObservableProperty] private bool _scanning;
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private bool _hasNote;
    [ObservableProperty] private bool _needsPermission;
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private string _knownBssids = AppState.Settings.KnownBssids;

    partial void OnAuthorizedChanged(bool value) => AssessCommand.NotifyCanExecuteChanged();
    partial void OnScanningChanged(bool value) => AssessCommand.NotifyCanExecuteChanged();
    partial void OnKnownBssidsChanged(string value) { AppState.Settings.KnownBssids = value ?? ""; AppState.SaveSettings(); }

    private bool CanRun() => Authorized && !Scanning;

    [RelayCommand] private void AllowLocation() => AppState.Platform.RequestLocationPermission();

    [RelayCommand(CanExecute = nameof(CanRun))]
    private async Task Assess()
    {
        Scanning = true;
        Note = ""; HasNote = false;
        try
        {
            var r = await AppState.Platform.ScanWifiAsync();
            NeedsPermission = r.NeedsPermission;
            Note = r.Note; HasNote = Note.Length > 0;
            Findings.Clear();
            if (r.Networks.Count == 0) { Summary = ""; return; }
            foreach (var f in WifiAudit.Assess(r.Networks, KnownBssids ?? "")) Findings.Add(new FindingVm(f));
            int apn = r.Networks.Sum(n => Math.Max(1, n.Bss.Count));
            Summary = Findings.Count == 0
                ? $"Checked {r.Networks.Count} networks ({apn} APs). No Wi-Fi security issues flagged."
                : $"{Findings.Count} finding(s) across {r.Networks.Count} networks ({apn} APs).";
        }
        catch (Exception e) { Note = e.Message; HasNote = true; }
        finally { Scanning = false; }
    }
}

// ------------------------------------------------------------------ Monitoring
public sealed class ChangeItemVm
{
    public ChangeItemVm(ChangeItem c) { C = c; }
    public ChangeItem C { get; }
    public IBrush Brush => new SolidColorBrush(C.Positive ? Palette.Green : Palette.Severity(C.Severity));
    public bool HasDetail => C.Detail.Length > 0;
    public string Tag => C.Kind switch
    {
        "new-device" => "NEW", "gone-device" => "GONE", "new-port" => "PORT", "closed-port" => "CLOSED",
        "resolved-finding" => "FIXED", "score" => "SCORE", _ => C.Severity.ToUpperInvariant(),
    };
}

public sealed class MonitorRunVm
{
    public MonitorRunVm(MonitorRun r) { R = r; Items = r.Items.Select(i => new ChangeItemVm(i)).ToList(); }
    public MonitorRun R { get; }
    public System.Collections.Generic.List<ChangeItemVm> Items { get; }
    public string When => R.When.ToString("dd.MM.yyyy HH:mm");
    public string Summary => R.Summary;
    public bool Bad => R.Items.Any(i => !i.Positive);
    public IBrush Brush => new SolidColorBrush(Bad ? Palette.Accent : Palette.Green);
}

public partial class MonitoringViewModel : ViewModelBase
{
    private readonly MonitorService _m = AppState.Monitor;
    public ObservableCollection<MonitorRunVm> Runs { get; } = new();
    public ObservableCollection<string> Sites { get; } = new();

    [ObservableProperty] private string? _site = "";
    [ObservableProperty] private bool _quick = true;
    [ObservableProperty] private bool _standard;
    [ObservableProperty] private decimal? _intervalMinutes = 60;
    [ObservableProperty] private bool _enabled;
    [ObservableProperty] private bool _running;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _nextRunText = "";
    [ObservableProperty] private bool _hasHistory;

    public MonitoringViewModel()
    {
        _m.Changed += () => Dispatcher.UIThread.Post(Refresh);
        LoadSites();
        Site = _m.Site.Length > 0 ? _m.Site : (AppState.Settings.LastSite.Length > 0 ? AppState.Settings.LastSite : Sites.FirstOrDefault() ?? "");
        Quick = _m.Profile != "standard"; Standard = !Quick;
        IntervalMinutes = _m.IntervalMinutes;
        Refresh();
    }

    private string SiteName => (Site ?? "").Trim();
    private string ProfileName => Standard ? "standard" : "quick";
    private int Interval => (int)Math.Clamp(IntervalMinutes ?? 60, 5, 1440);

    private void LoadSites()
    {
        var cur = SiteName;
        Sites.Clear();
        foreach (var s in ScanStore.SiteNames(AppState.Platform.DataDir)) Sites.Add(s);
        if (cur.Length == 0) cur = _m.Site.Length > 0 ? _m.Site : AppState.Settings.LastSite;
        if (cur.Length > 0 && !Sites.Contains(cur)) Sites.Add(cur);
        if (cur.Length == 0) cur = Sites.FirstOrDefault() ?? "";
        Site = cur;
    }

    public void Activate()
    {
        LoadSites();
        _m.MarkSeen();
        Refresh();
    }

    private void Refresh()
    {
        Enabled = _m.Enabled;
        Running = _m.Running;
        Status = _m.Status;
        NextRunText = _m.Enabled && _m.NextRun is { } n ? "Next run " + n.ToString("HH:mm") + (_m.LastRun is { } l ? " · last " + l.ToString("dd.MM HH:mm") : "")
                    : _m.LastRun is { } l2 ? "Last run " + l2.ToString("dd.MM HH:mm") : "";
        Runs.Clear();
        foreach (var r in _m.History) Runs.Add(new MonitorRunVm(r));
        HasHistory = Runs.Count > 0;
    }

    [RelayCommand]
    private void StartMonitoring()
    {
        if (SiteName.Length == 0) { AppState.ShowToast("Enter a site name first"); return; }
        _m.Start(SiteName, ProfileName, Interval);
    }

    [RelayCommand] private void StopMonitoring() => _m.Stop();

    [RelayCommand]
    private async Task RunNow()
    {
        if (SiteName.Length == 0) { AppState.ShowToast("Enter a site name first"); return; }
        _m.Configure(SiteName, ProfileName, Interval);
        await _m.RunNowAsync();
    }

    [RelayCommand]
    private void CompareLatest()
    {
        _m.Configure(SiteName, ProfileName, Interval);
        _m.CompareLatest();
    }

    [RelayCommand] private void ClearHistory() => _m.ClearHistory();
    [RelayCommand] private void PickSite(string s) => Site = s;
}

/// <summary>Small value converters for the tool pages.</summary>
public static class Conv
{
    public static readonly Avalonia.Data.Converters.IValueConverter ConnectedBorder =
        new Avalonia.Data.Converters.FuncValueConverter<bool, Avalonia.Thickness>(b => b ? new Avalonia.Thickness(1.5) : new Avalonia.Thickness(0));
}
