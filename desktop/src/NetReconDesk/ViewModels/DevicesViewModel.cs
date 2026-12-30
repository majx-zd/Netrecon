using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.ObjectModel;
using System.Linq;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Tools;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>A clickable web URL on a device (one per detected web port), for the "Open in browser" submenu.</summary>
public sealed partial class WebLink
{
    public WebLink(string label, string url) { Label = label; Url = url; }
    public string Label { get; }
    public string Url { get; }
    public Func<bool>? Blocked { get; init; }
    [RelayCommand] private void Open() { if (Blocked?.Invoke() != true) ViewModelBase.OpenPath(Url); }
}

/// <summary>One entry of "This is a…". Type null = let NetRecon decide.</summary>
public sealed partial class TypeChoice
{
    private readonly HostRow _row;
    private readonly string? _type;
    public TypeChoice(HostRow row, string? type, string label, bool on) { _row = row; _type = type; Label = label; Mark = on ? "✓" : ""; }
    public string Label { get; }
    public string Mark { get; }
    [RelayCommand] private void Pick() => _row.Owner?.SetType(_row, _type, Label);
}

public sealed partial class HostRow : ObservableObject
{
    public List<TypeChoice> TypeChoices
    {
        get
        {
            var list = DeviceIdentity.Choices.Select(c => new TypeChoice(this, c.Type, c.Label, Host.TypeSet && c.Type == Host.Type && c.Label == Host.TypeLabel)).ToList();
            if (Host.TypeSet) list.Insert(0, new TypeChoice(this, null, "Let NetRecon decide again", false));
            return list;
        }
    }
    /// <summary>This PC is known; an address many devices share can't be told apart.</summary>
    public bool CanSetType => !Host.IsScanner && DeviceIdentity.KeyOf(Host).Length > 0;
    [RelayCommand] private void CopyIp() => Clip.Set(Host.Ip);
    [RelayCommand] private void CopyMac() => Clip.Set(Host.Mac);
    [RelayCommand] private void CopyName() => Clip.Set(Host.Name);
    [RelayCommand] private void CopyVendor() => Clip.Set(Host.VendorModel);
    [RelayCommand] private void CopyAll() => Clip.Set(Details);
    [RelayCommand] private void Ssh() { if (Owner?.RemoteBlocked(this, "SSH") != true) ShellService.OpenSsh(Host.Ip); }
    [RelayCommand] private void PingRow() => Owner?.PingFromRow(this);
    [RelayCommand] private void Trace() => AppState.Trace(Host.Ip);

    // ---- Wake-on-LAN -----------------------------------------------------
    [RelayCommand] private void Wake() => Owner?.WakeFromRow(this, WakeMode.Auto);
    [RelayCommand] private void WakeBroadcast() => Owner?.WakeFromRow(this, WakeMode.Broadcast);
    [RelayCommand] private void WakeDirected() => Owner?.WakeFromRow(this, WakeMode.Directed);
    /// <summary>Needs a MAC address; this PC is awake already.</summary>
    public bool CanWake => !Host.IsScanner && WakeOnLan.ParseMac(Host.Mac) is not null;
    public string WakeTip => CanWake ? $"Send a Wake-on-LAN packet to {Host.Mac}: broadcast in this PC's networks and directed to the device's network."
        : Host.IsScanner ? "This is the PC NetRecon runs on." : "The scan found no MAC address for this device, so it can't be woken.";
    public bool CanSsh => ShellService.ValidHost(Host.Ip);
    public string SshHeader => "SSH to " + Host.Ip;
    /// <summary>Set by DevicesViewModel so a row's inline buttons can act on the owning page.</summary>
    public DevicesViewModel? Owner { get; set; }

    // ---- open in browser -------------------------------------------------
    /// <summary>Hostname if it is safe to use, else the IP — what we put in a URL.</summary>
    public string WebHost => ShellService.ValidHost(Host.Name) ? Host.Name : Host.Ip;
    public bool CanOpenBrowser => ShellService.ValidHost(WebHost);
    public string OpenBrowserHeader => "Open " + WebHost + " in browser";

    [RelayCommand] private void OpenBrowser() { if (Owner?.RemoteBlocked(this, "The browser") == true) return; var u = BestWebUrl(); if (u.Length > 0) ViewModelBase.OpenPath(u); }

    private string BestWebUrl()
    {
        if (!CanOpenBrowser) return "";
        var ports = Host.Ports.Select(p => p.Port).ToHashSet();
        // prefer a real TLS admin port, then plain http, then the Synology/Proxmox UIs, else bare http
        if (ports.Contains(443)) return $"https://{WebHost}/";
        if (ports.Contains(80)) return $"http://{WebHost}/";
        if (ports.Contains(5001)) return $"https://{WebHost}:5001/";
        if (ports.Contains(8006)) return $"https://{WebHost}:8006/";
        foreach (var l in WebTargets) return l.Url;      // first detected web port
        return $"http://{WebHost}/";                      // fallback: many devices still answer on 80
    }

    /// <summary>Every detected web UI on the device, as pickable links (scheme chosen per port).</summary>
    public System.Collections.Generic.List<WebLink> WebTargets
    {
        get
        {
            var list = new System.Collections.Generic.List<WebLink>();
            if (!CanOpenBrowser) return list;
            var seen = new HashSet<int>();
            foreach (var p in Host.Ports.OrderBy(p => p.Port))
            {
                if (!seen.Add(p.Port)) continue;
                var (ok, scheme, note) = WebScheme(p);
                if (!ok) continue;
                var url = $"{scheme}://{WebHost}:{p.Port}/";
                list.Add(new WebLink($"{scheme}  ·  {p.Port}{(note.Length > 0 ? "  " + note : "")}", url) { Blocked = () => Owner?.RemoteBlocked(this, "The browser") == true });
            }
            return list;
        }
    }
    public bool HasWeb => WebTargets.Count > 0;

    private static (bool ok, string scheme, string note) WebScheme(PortInfo p)
    {
        bool tls = p.Port is 443 or 8443 or 9443 or 8006 or 5001 || p.Service.Contains("https") || p.Service.Contains("ssl");
        switch (p.Port)
        {
            case 80: case 8080: case 8000: case 8888: return (true, "http", "");
            case 443: case 8443: case 9443: return (true, "https", "");
            case 5000: return (true, "http", "(Synology DSM)");
            case 5001: return (true, "https", "(Synology DSM)");
            case 8006: return (true, "https", "(Proxmox)");
        }
        if (p.Service.StartsWith("http")) return (true, tls ? "https" : "http", "");
        return (false, "", "");
    }
    public string Details => string.Join("\n", new[]
    {
        ("Name", string.Join(", ", Host.Hostnames)), ("IP", Host.Ip), ("MAC", Host.Mac), ("Vendor", Host.VendorModel), ("Type", Host.TypeLabel + (Host.TypeSure.Length > 0 ? $" ({Host.TypeSure})" : "")),
        ("OS", Host.Os), ("Firmware", Firmware?.Details.Replace("\n", "\n" + new string(' ', 10)) ?? ""), ("Virtual", Host.VirtualKind), ("Uptime", Uptime?.Summary ?? ""), ("Port", Host.SwitchPort), ("Subnet", Host.Subnet), ("VPN", Host.VpnOverlay), ("Open", Host.PortSummary),
    }.Where(x => x.Item2.Length > 0).Select(x => x.Item1.PadRight(10) + x.Item2));

    // ---- favorite --------------------------------------------------------
    /// <summary>Set = starred.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFavorite), nameof(FavoriteTip), nameof(FavoriteHeader))]
    private Favorite? _favorite;
    public bool IsFavorite => Favorite is not null;
    public string FavoriteHeader => IsFavorite ? "Remove from favorites" : "Add to favorites";
    public string FavoriteTip => IsFavorite ? "Remove from favorites" : "Add to favorites: keeps the device at the top of this list and on the Dashboard";
    [RelayCommand] private void ToggleFavorite() => Owner?.ToggleFavorite(this);

    public HostRow(HostInfo h) { Host = h; }
    public HostInfo Host { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasFirmware), nameof(FirmwareText), nameof(FirmwareBrush), nameof(IsVulnerable), nameof(IsChecked), nameof(Details))]
    private FirmwareInfo? _firmware;
    public bool HasFirmware => Firmware is not null;
    public bool IsVulnerable => Firmware?.IsVulnerable == true;
    public bool IsChecked => Firmware?.CheckedText.Length > 0;
    public string FirmwareText => Firmware?.Text ?? "";
    public IBrush FirmwareBrush => Palette.Brush(Firmware is not { } f || f.Weak ? Palette.Muted : f.IsVulnerable ? Palette.Severity(f.Severity) : Palette.Ink);
    /// <summary>Search also finds versions, CVE numbers and the words "vulnerable firmware".</summary>
    public string SearchText => Firmware is not { } f ? Host.SearchText
        : $"{Host.SearchText} {f.Text} {(f.IsVulnerable ? "vulnerable firmware " + string.Join(' ', f.Vulns.Select(v => v.Cve)) : "")}".ToLowerInvariant();

    // ---- uptime ------------------------------------------------------------
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUptime), nameof(UptimeText), nameof(UptimeBrush), nameof(UptimeTip), nameof(UptimeMissing), nameof(Details))]
    private UptimeInfo? _uptime;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UptimeText), nameof(UptimeBrush))]
    private int _uptimeDays = 7;
    public bool HasUptime => Uptime is not null;
    public string UptimeText => Uptime?.Window(UptimeDays).Text ?? "–";
    public IBrush UptimeBrush => BrushFor(Uptime, UptimeDays);
    public string UptimeTip => Uptime is { } u ? u.Summary + "\n" + u.StatusText : UptimeMissing;
    /// <summary>Why there is no number.</summary>
    public string UptimeMissing => Host.IsScanner ? "This PC runs the scans, so it is online in all of them. No uptime is counted for it."
        : Host.IsVpnPeer ? "Uptime is not counted for VPN peers." : "No uptime yet. It starts with the next scan of this site.";

    /// <summary>Colour only for gear that should always run; a PC that is off at night is normal.</summary>
    public static IBrush BrushFor(UptimeInfo? u, int days) => Palette.Brush(
        u?.Window(days).Percent is not { } p ? Palette.Muted : !u.ShouldAlwaysRun || p >= 99 ? Palette.Ink : p >= 95 ? Palette.Yellow : Palette.Red);

    public IBrush TypeBrush => Palette.TypeBrush(Host.Type);
    public IBrush ScoreBrush => Host.Score is null ? Palette.Brush(Palette.Muted) : Palette.Brush(Controls.ScoreGauge.ColorFor(Host.Score.Value));
    public string PortCount => Host.Ports.Count == 0 ? "" : Host.Ports.Count.ToString();
}

/// <summary>A device of the site that the newest scan did not find.</summary>
public sealed class OfflineRow
{
    public OfflineRow(UptimeInfo u, int days) { U = u; UptimeText = u.Window(days).Text; UptimeBrush = HostRow.BrushFor(u, days); }
    public UptimeInfo U { get; }
    public bool Marked { get; init; }
    public string Name => U.Label == U.Ip ? "" : U.Label;
    public string UptimeText { get; }
    public IBrush UptimeBrush { get; }
    public IBrush TypeBrush => Palette.TypeBrush(U.Type);
    public string LastSeen => U.LastSeen.Date == DateTime.Today ? $"today {U.LastSeen:HH:mm}" : $"{U.LastSeen:dd.MM.yyyy HH:mm}";
    public string Tip => U.Summary + "\n" + U.StatusText;
}

public sealed class PingHopVm
{
    public PingHopVm(PingHop h) { H = h; }
    public PingHop H { get; }
    public string Seq => "#" + H.Seq;
    public string Text => H.Ok ? $"reply in {H.Ms} ms" : H.Status;
    public IBrush Brush => Palette.Brush(H.Ok ? Palette.Green : Palette.Red);
    // 0..1 bar: faster = fuller, capped at 200 ms
    public double Bar => H.Ok ? Math.Max(0.06, 1 - Math.Min(H.Ms, 200) / 200.0) : 0;
}

/// <summary>A collapsible group of device rows in the Devices list (header + rows + expand state).</summary>
public partial class DeviceGroup : ObservableObject
{
    private readonly HashSet<string> _collapsed;
    public DeviceGroup(string header, IEnumerable<HostRow> rows, bool hasHeader, HashSet<string> collapsed, bool favorites = false)
    {
        Header = header; HasHeader = hasHeader; IsFavorites = favorites; _collapsed = collapsed;
        Rows = new ObservableCollection<HostRow>(rows);
        _expanded = !hasHeader || !collapsed.Contains(header);
    }
    public string Header { get; }
    public bool HasHeader { get; }
    public bool IsFavorites { get; }
    public ObservableCollection<HostRow> Rows { get; }
    public string CountText => Rows.Count == 1 ? "1 device" : $"{Rows.Count} devices";

    [ObservableProperty] private bool _expanded;

    [RelayCommand]
    private void Toggle()
    {
        Expanded = !Expanded;
        if (Expanded) _collapsed.Remove(Header); else _collapsed.Add(Header);
    }
}

public partial class DevicesViewModel : ViewModelBase
{
    /// <summary>Filter entry and "Type" group covering every Windows machine (PCs, servers, domain controllers).</summary>
    private const string WindowsOs = "Windows OS";
    private const string Virtuals = "VMs & containers";
    private const string FavoritesName = "Favorites";
    private List<HostRow> _all = new();
    public ObservableCollection<HostRow> Rows { get; } = new();
    public ObservableCollection<DeviceGroup> Groups { get; } = new();
    public ObservableCollection<string> TypeFilters { get; } = new();
    public ObservableCollection<string> GroupByOptions { get; } = new() { "No grouping", "Type", "Connection", "Subnet" };
    private readonly HashSet<string> _collapsedGroups = new();

    [ObservableProperty] private string _search = "";
    [ObservableProperty] private string _typeFilter = "All types";
    [ObservableProperty] private string _groupBy = "No grouping";
    [ObservableProperty] private HostRow? _selected;
    [ObservableProperty] private bool _hasScan;
    [ObservableProperty] private string _countText = "";
    /// <summary>Favorites the shown scan doesn't have, or why they can't be saved.</summary>
    [ObservableProperty] private string _favoriteNote = "";

    // uptime (Services/UptimeService)
    public string[] UptimePeriods { get; } = UptimeInfo.Periods.Select(PeriodText).ToArray();
    [ObservableProperty] private string _uptimePeriod = PeriodText(UptimeInfo.Periods.Contains(AppState.Settings.UptimeDays) ? AppState.Settings.UptimeDays : 7);
    [ObservableProperty] private string _uptimeNote = "";
    public ObservableCollection<OfflineRow> OfflineRows { get; } = new();
    [ObservableProperty] private string _offlineText = "";
    [ObservableProperty] private bool _offlineOpen;
    private List<UptimeInfo> _offline = new();
    private static string PeriodText(int days) => $"Uptime {days} days";
    private int UptimeDays => UptimeInfo.Periods[Math.Max(0, Array.IndexOf(UptimePeriods, UptimePeriod))];

    // per-device security audit (netrecon.exe --host <ip>)
    public ObservableCollection<FindingVm> AuditFindings { get; } = new();
    public ObservableCollection<PortInfo> AuditPorts { get; } = new();
    [ObservableProperty] private bool _auditRunning;
    [ObservableProperty] private bool _hasAudit;
    [ObservableProperty] private bool _confirmVpn;
    [ObservableProperty] private string _auditStatus = "";
    [ObservableProperty] private string _auditTitle = "";
    [ObservableProperty] private double _auditScore;
    [ObservableProperty] private string _auditGrade = "";
    private EngineProcess? _auditProc;
    private string _auditFolder = "";

    // per-device ping (ICMP, no engine needed)
    public ObservableCollection<PingHopVm> PingHops { get; } = new();
    [ObservableProperty] private bool _pingRunning;
    [ObservableProperty] private bool _hasPing;
    [ObservableProperty] private string _pingSummary = "";
    [ObservableProperty] private IBrush _pingBrush = Palette.Brush(Palette.Muted);
    private CancellationTokenSource? _pingCts;
    private readonly List<PingHop> _pingLog = new();

    // Wake-on-LAN
    [ObservableProperty] private bool _hasWake;
    [ObservableProperty] private string _wakeSummary = "";
    [ObservableProperty] private string _wakeNote = "";
    [ObservableProperty] private IBrush _wakeBrush = Palette.Brush(Palette.Muted);
    private int _wakeRun;

    public DevicesViewModel()
    {
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => Load(s));
        Services.Vendors.VendorService.CacheSaved += site => Dispatcher.UIThread.Post(() => { if (AppState.SameSite(site, AppState.CurrentScan?.Site)) RefreshFirmware(); });
        AppState.Uptime.Changed += () => Dispatcher.UIThread.Post(RefreshUptime);
        AppState.Favorites.Changed += site => Dispatcher.UIThread.Post(() => { if (AppState.SameSite(site, FavoriteSite)) { RefreshFavorites(); Apply(); } });
        // posted, so it runs after the Load of a scan opened just before
        AppState.PageRequested += (page, what, value) => Dispatcher.UIThread.Post(() =>
        {
            if (page != "devices") return;
            Search = "";
            TypeFilter = what == "type" && TypeFilters.Contains(value) ? value : "All types";
            if (what == "offline") { _offlineMark = value; OfflineOpen = true; }
            ShowOffline();
        });
        Load(AppState.CurrentScan);
    }

    /// <summary>Discover may have heard more versions since the page was last open.</summary>
    public override void OnActivated() { RefreshFirmware(); RefreshUptime(); }
    public override void OnDeactivated() => _offlineMark = "";

    /// <summary>Uptime is always counted up to today, also when an older scan is open.</summary>
    private void RefreshUptime()
    {
        var view = AppState.CurrentScan is { } s ? AppState.Uptime.For(s.Site) : null;
        UptimeNote = view is null ? (HasScan ? "Reading the uptime from the saved scans…" : "") : view.Error;
        foreach (var r in _all) { r.UptimeDays = UptimeDays; r.Uptime = view?.Find(r.Host); }
        _offline = view?.Offline ?? new();
        ShowOffline();
    }

    /// <summary>Address of the offline device that was clicked on the Dashboard: first in the list and highlighted.</summary>
    private string _offlineMark = "";

    private void ShowOffline()
    {
        var q = (Search ?? "").Trim();
        OfflineRows.Clear();
        foreach (var u in _offline.Where(u => q.Length == 0 || $"{u.Label} {u.Ip} {u.TypeLabel}".Contains(q, StringComparison.OrdinalIgnoreCase)))
            OfflineRows.Insert(u.Ip.Length > 0 && u.Ip == _offlineMark ? 0 : OfflineRows.Count, new OfflineRow(u, UptimeDays) { Marked = u.Ip.Length > 0 && u.Ip == _offlineMark });
        OfflineText = OfflineRows.Count == 0 ? "" : $"Offline since an earlier scan: {OfflineRows.Count}";
    }

    partial void OnUptimePeriodChanged(string value)
    {
        AppState.Settings.UptimeDays = UptimeDays;
        AppState.Settings.Save();
        foreach (var r in _all) r.UptimeDays = UptimeDays;
        ShowOffline();
    }

    [RelayCommand] private void ToggleOffline() => OfflineOpen = !OfflineOpen;

    // ------------------------------------------------------------------ favorites

    private static string FavoriteSite => AppState.CurrentScan?.Site is { Length: > 0 } s ? s : AppState.CurrentSite;

    private void RefreshFavorites()
    {
        var list = _all.Count == 0 ? new() : AppState.Favorites.For(FavoriteSite);
        var found = FavoriteService.Match(list, _all, r => r.Host.Mac, r => r.Host.Ip);
        foreach (var r in _all) r.Favorite = null;
        foreach (var (f, r) in found) r.Favorite = f;
        var missing = list.Where(f => !found.ContainsKey(f)).Select(f => f.Label).ToList();
        FavoriteNote = AppState.Favorites.Error.Length > 0 ? AppState.Favorites.Error
            : missing.Count > 0 ? "Favorites not in this scan: " + string.Join(", ", missing) : "";
    }

    public void ToggleFavorite(HostRow r)
    {
        // success comes back through Favorites.Changed
        var ok = r.Favorite is { } f ? AppState.Favorites.Remove(FavoriteSite, f.Id) : AppState.Favorites.Add(FavoriteSite, r.Host);
        if (!ok) FavoriteNote = AppState.Favorites.Error;
    }

    /// <summary>The user says what a device is. Kept for the site, for all its scans.</summary>
    public void SetType(HostRow r, string? type, string label)
    {
        if (AppState.CurrentScan is not { } scan) return;
        var site = DeviceIdentity.SiteFolderOf(scan.Folder);
        if (site.Length == 0) { TypeNote = "This scan is not in a site folder, so the type can't be kept."; return; }
        var error = DeviceTypeStore.Set(site, DeviceIdentity.KeyOf(r.Host), r.Host.DisplayName, type, label);
        if (error.Length > 0) { TypeNote = error; return; }
        var (search, filter, ip, mac) = (Search, TypeFilter, r.Host.Ip, r.Host.Mac);
        _afterLoad = () =>
        {
            Search = search;
            TypeFilter = TypeFilters.Contains(filter) ? filter : "All types";
            Selected = Rows.FirstOrDefault(x => x.Host.Ip == ip && x.Host.Mac == mac) ?? Selected;
            TypeNote = type is null ? $"{r.Host.DisplayName}: NetRecon decides the type again." : $"{r.Host.DisplayName} is now \"{label}\", also in later scans of this site.";
        };
        try { AppState.CurrentScan = ScanData.Load(scan.Folder); }
        catch (Exception e) { _afterLoad = null; TypeNote = "Saved, but the scan could not be read again: " + e.Message; }
    }
    private Action? _afterLoad;
    [ObservableProperty] private string _typeNote = "";

    private void RefreshFirmware()
    {
        if (AppState.CurrentScan is not { } s) return;
        var map = FirmwareService.Build(s.Site, s);
        foreach (var r in _all) r.Firmware = map.Find(r.Host.Ip, r.Host.Mac);
    }

    /// <summary>The devices of the open scan, for the global search.</summary>
    public IReadOnlyList<HostRow> All => _all;

    /// <summary>Selects a device, also one hidden by the filter or in a collapsed group.</summary>
    public HostRow? Show(string ip, string mac = "")
    {
        var row = _all.FirstOrDefault(r => r.Host.Ip == ip && r.Host.Mac == mac) ?? _all.FirstOrDefault(r => r.Host.Ip == ip);
        if (row is null) return null;
        if (!Rows.Contains(row)) { Search = ""; TypeFilter = "All types"; }
        if (Groups.FirstOrDefault(g => g.Rows.Contains(row)) is { Expanded: false } g) g.ToggleCommand.Execute(null);
        return Selected = row;
    }

    /// <summary>Lists the devices that have this TCP port open.</summary>
    public void ShowPort(int port)
    {
        TypeFilter = "All types";
        Search = PortPrefix + port;
        Selected = Groups.FirstOrDefault()?.Rows.FirstOrDefault();
    }
    private const string PortPrefix = "port:";

    private void Load(ScanData? s)
    {
        HasScan = s is not null;
        _all = s?.Hosts.Select(h => new HostRow(h) { Owner = this }).ToList() ?? new();
        RefreshFirmware();
        RefreshUptime();
        RefreshFavorites();
        TypeFilters.Clear();
        TypeFilters.Add("All types");
        TypeFilters.Add(FavoritesName);
        TypeFilters.Add(WindowsOs);
        TypeFilters.Add(Virtuals);
        foreach (var t in _all.Select(r => r.Host.TypeLabel).Where(t => t.Length > 0).Distinct().OrderBy(t => t)) TypeFilters.Add(t);
        TypeFilter = "All types";
        Apply();
        Selected = Groups.FirstOrDefault()?.Rows.FirstOrDefault();
        TypeNote = "";
        LeftOutNote = s?.LeftOutText ?? "";
        var then = _afterLoad;
        _afterLoad = null;
        then?.Invoke();
    }
    /// <summary>Addresses of the scan that are not devices of the site.</summary>
    [ObservableProperty] private string _leftOutNote = "";

    partial void OnSelectedChanged(HostRow? value)
    {
        ConfirmVpn = false;
        HasWake = false;
        _wakeRun++;
        AuditCommand.NotifyCanExecuteChanged();
        PingCommand.NotifyCanExecuteChanged();
        OnPropertyChanged(nameof(CanSshSelected));
        _configLogin = value is null ? null : ConfigReader.LoginFor(AppState.CurrentSite, value.Host.Ip);
        OnPropertyChanged(nameof(CanBackupConfig));
        if (!PingRunning) { StopPing(); HasPing = false; PingHops.Clear(); PingSummary = ""; }
        if (!AuditRunning) LoadLastAudit();
    }

    partial void OnSearchChanged(string value) { Apply(); ShowOffline(); }
    partial void OnTypeFilterChanged(string value) => Apply();
    partial void OnGroupByChanged(string value) => BuildGroups();

    private void Apply()
    {
        var q = (Search ?? "").Trim().ToLowerInvariant();
        // "port:443" = exactly that port; plain "443" also finds 8443 or an address with 443 in it
        int port = q.StartsWith(PortPrefix, StringComparison.Ordinal) && int.TryParse(q[PortPrefix.Length..], out var n) ? n : 0;
        var rows = _all.Where(r => MatchesType(r) && (q.Length == 0 || (port > 0 ? r.Host.Ports.Any(p => p.Port == port) : r.SearchText.Contains(q))));
        var keep = Selected;
        Rows.Clear();
        foreach (var r in rows) Rows.Add(r);
        CountText = $"{Rows.Count} of {_all.Count}";
        BuildGroups();
        if (keep is not null && Rows.Contains(keep)) Selected = keep;   // a star moves the row to another group
    }

    private bool MatchesType(HostRow r) => TypeFilter switch
    {
        null or "All types" => true,
        FavoritesName => r.IsFavorite,
        WindowsOs => r.Host.IsWindows,
        Virtuals => r.Host.VirtualKind.Length > 0,
        _ => r.Host.TypeLabel == TypeFilter,
    };

    /// <summary>This PC keeps its own group; all other Windows machines share "Windows OS" (the TYPE column still says which kind).</summary>
    private static string TypeGroup(HostInfo h) =>
        h.IsWindows && !h.IsScanner ? WindowsOs : h.TypeLabel.Length > 0 ? h.TypeLabel : "Unknown";

    private void BuildGroups()
    {
        Groups.Clear();
        // favorites stay on top in every grouping
        var stars = Rows.Where(r => r.IsFavorite).ToList();
        var rest = Rows.Where(r => !r.IsFavorite).ToList();
        if (stars.Count > 0) Groups.Add(new DeviceGroup(FavoritesName, stars, hasHeader: true, _collapsedGroups, favorites: true));
        if (GroupBy is null or "No grouping")
        {
            if (rest.Count > 0) Groups.Add(new DeviceGroup(stars.Count > 0 ? "Other devices" : "", rest, hasHeader: stars.Count > 0, _collapsedGroups));
            return;
        }
        Func<HostRow, string> key = GroupBy switch
        {
            "Type" => r => TypeGroup(r.Host),
            "Connection" => r => r.Host.IsVpnPeer ? (r.Host.VpnOverlay.Length > 0 ? r.Host.VpnOverlay : "VPN") : "LAN",
            "Subnet" => r => SubnetKey(r.Host),
            _ => _ => "",
        };
        // order groups by their first row (rows are already in scan/IP order); keep the rows' order inside each group
        foreach (var g in rest.GroupBy(key).OrderBy(g => _all.FindIndex(r => ReferenceEquals(r, g.First()))))
            Groups.Add(new DeviceGroup(g.Key, g, hasHeader: true, _collapsedGroups));
    }

    private static string SubnetKey(HostInfo h)
    {
        if (h.Subnet.Length > 0) return h.Subnet;
        var ip = h.Ip;
        var dots = ip.Split('.');
        if (dots.Length == 4) return $"{dots[0]}.{dots[1]}.{dots[2]}.0/24";
        return ip.Length > 0 ? ip : "other";
    }

    /// <summary>Remote site: the device's address means something else on the network this PC is on. Says so on the device and returns true.</summary>
    public bool RemoteBlocked(HostRow? r, string what)
    {
        if (AppState.CurrentScan?.Site is not { Length: > 0 } site || Services.Vendors.VendorService.LocalToolBlock(site, what) is not { } text) return false;
        if (r is not null) Selected = r;
        PingHops.Clear();
        HasPing = true;
        PingSummary = text;
        PingBrush = Palette.Brush(Palette.Yellow);
        return true;
    }

    /// <summary>Start a ping on a specific row (from the inline list button): select it, then ping.</summary>
    public void PingFromRow(HostRow r)
    {
        Selected = r;
        if (PingRunning) StopPing();
        if (PingCommand.CanExecute(null)) PingCommand.Execute(null);
    }

    /// <summary>Send a Wake-on-LAN packet to a row's device and say in the details what went out.</summary>
    public async void WakeFromRow(HostRow r, WakeMode mode)
    {
        Selected = r;
        var run = ++_wakeRun;
        var h = r.Host;
        void Say(string text, string note, Color color)
        {
            if (run != _wakeRun) return;          // another device or a newer wake is on screen
            (WakeSummary, WakeNote, WakeBrush, HasWake) = (text, note, Palette.Brush(color), true);
        }
        var scan = AppState.CurrentScan;
        if (scan?.Site is { Length: > 0 } site && VendorService.LocalToolBlock(site, "Wake-on-LAN") is { } block) { Say(block, "", Palette.Yellow); return; }
        if (WakeOnLan.ParseMac(h.Mac) is not { } mac) { Say(r.WakeTip, "", Palette.Yellow); return; }
        Say($"Sending to {h.Mac}…", "", Palette.Muted);
        try
        {
            var subnets = new[] { h.Subnet }.Concat(scan?.Subnets ?? new()).ToList();
            var res = await Task.Run(() => WakeOnLan.SendAsync(mac, h.Ip, subnets, mode));
            if (res.Sent.Count == 0)
            {
                Say("Not sent. " + (res.Failed.Count > 0 ? string.Join("; ", res.Failed) : "This PC has no connected network adapter."), "", Palette.Red);
                return;
            }
            var notes = new List<string>();
            if (!res.OnLink)
                notes.Add(mode == WakeMode.Broadcast
                    ? "This PC is not in the device's network, and a broadcast does not cross a router. Use directed instead."
                    : "This PC is not in the device's network: the router there must allow directed broadcasts, and most block them.");
            if (res.Guessed) notes.Add("The size of its network is not known, /24 was assumed.");
            if (res.Failed.Count > 0) notes.Add("Failed: " + string.Join("; ", res.Failed) + ".");
            notes.Add("Devices don't answer a wake packet. Give it a minute, then use Ping. If it stays off, turn on Wake-on-LAN in its BIOS and network card settings.");
            Say($"Wake packet sent to {h.Mac} at {DateTime.Now:HH:mm:ss}: {string.Join(", ", res.Sent)}.", string.Join("\n", notes), res.OnLink ? Palette.Green : Palette.Yellow);
        }
        catch (Exception e) { Say("Not sent. " + e.Message, "", Palette.Red); }
    }

    private static string AuditRoot(string site) => Path.Combine(AppState.Sites.SiteFolder(site), "device-audits");
    private static string SafeIp(string ip) => ip.Replace(':', '-');

    private void LoadLastAudit()
    {
        AuditFindings.Clear();
        AuditPorts.Clear();
        HasAudit = false;
        AuditStatus = "";
        var h = Selected?.Host;
        var site = AppState.CurrentScan?.Site;
        if (h is null || string.IsNullOrEmpty(site)) return;
        try
        {
            var root = AuditRoot(site);
            if (!Directory.Exists(root)) return;
            var last = Directory.GetDirectories(root, SafeIp(h.Ip) + "_*").Where(d => File.Exists(Path.Combine(d, "scan.json")))
                                .OrderByDescending(d => d, StringComparer.Ordinal).FirstOrDefault();
            if (last is not null) ShowAudit(last, h.Ip);
        }
        catch { }
    }

    private void ShowAudit(string folder, string ip)
    {
        AuditFindings.Clear();
        AuditPorts.Clear();
        _auditFolder = folder;
        var scan = ScanData.Load(folder);
        var host = scan.Hosts.FirstOrDefault(x => x.Ip == ip);
        if (host is null)
        {
            HasAudit = false;
            AuditStatus = $"{ip} did not answer (no ARP/ping/open ports). Is it on and reachable from this PC?";
            return;
        }
        var list = host.Audit.ToList();
        foreach (var f in scan.Findings.Where(f => f.Hosts.Contains(ip) && list.All(a => a.Title != f.Title))) list.Add(f);
        foreach (var f in list.OrderBy(f => Finding.Rank(f.Severity))) AuditFindings.Add(new FindingVm(f));
        foreach (var p in host.Ports) AuditPorts.Add(p);
        AuditScore = host.Score ?? 100;
        AuditGrade = AuditScore >= 90 ? "A" : AuditScore >= 80 ? "B" : AuditScore >= 70 ? "C" : AuditScore >= 60 ? "D" : "F";
        var when = Directory.GetLastWriteTime(Path.Combine(folder, "scan.json"));
        AuditTitle = $"{AuditFindings.Count} finding{(AuditFindings.Count == 1 ? "" : "s")}, {AuditPorts.Count} open port{(AuditPorts.Count == 1 ? "" : "s")}";
        AuditStatus = $"Audited {when:dd.MM.yyyy HH:mm}" + (host.Os.Length > 0 ? $"  ·  {host.Os}" : "");
        HasAudit = true;
    }

    private bool CanAudit() => !AuditRunning && Selected is not null;

    [RelayCommand(CanExecute = nameof(CanAudit))]
    private async Task AuditAsync()
    {
        var h = Selected?.Host;
        var site = AppState.CurrentScan?.Site;
        if (h is null) return;
        if (RemoteBlocked(null, "The security audit")) return;
        if (string.IsNullOrEmpty(site)) site = AppState.Settings.LastSite.Length > 0 ? AppState.Settings.LastSite : "site";
        if (h.IsVpnPeer && !ConfirmVpn)
        {
            ConfirmVpn = true;   // the view shows a warning + "Audit over VPN" button that calls this again
            return;
        }
        ConfirmVpn = false;
        var outDir = Path.Combine(AuditRoot(site), $"{SafeIp(h.Ip)}_{DateTime.Now:yyyy-MM-dd_HHmmss}");
        var args = new List<string> { "--host", h.Ip, "--site", site };
        if (AppState.Settings.Adapter.Length > 0) { args.Add("-i"); args.Add(AppState.Settings.Adapter); }
        if (!string.IsNullOrWhiteSpace(AppState.Settings.Snmp)) { args.Add("--snmp"); args.Add(AppState.Settings.Snmp.Trim()); }
        if (h.IsVpnPeer) args.Add("--include-vpn");
        if (AppState.Settings.CsvSemicolon) args.Add("--csv-semicolon");
        args.Add("-o"); args.Add(outDir);

        AuditRunning = true;
        AuditCommand.NotifyCanExecuteChanged();
        AuditStatus = $"Auditing {h.Ip}…";
        try
        {
            Directory.CreateDirectory(outDir);
            var proc = AppState.Engine.Start(args, AppState.Sites.SiteFolder(site), Services.Vendors.VendorService.SnmpV3Env(site));
            _auditProc = proc;
            var step = AuditProgress.Begin();
            proc.Progressed += d => step(new(d));
            proc.LineReceived += l => { if (l.Text.Length > 0 && l.Level != LogLevel.Plain) Dispatcher.UIThread.Post(() => AuditStatus = l.Text.Length > 110 ? l.Text[..110] + "…" : l.Text); };
            var code = await proc.WaitAsync();
            if (File.Exists(Path.Combine(outDir, "scan.json")))
            {
                if (Selected?.Host.Ip == h.Ip) ShowAudit(outDir, h.Ip);
            }
            else AuditStatus = $"Audit failed (engine exit code {code}). See the log in {outDir}.";
        }
        catch (Exception e) { AuditStatus = "Could not start the audit: " + e.Message; }
        finally
        {
            _auditProc = null;
            AuditProgress.End();
            AuditRunning = false;
            AuditCommand.NotifyCanExecuteChanged();
        }
    }

    public ProgressState AuditProgress { get; } = new();

    [RelayCommand]
    private void CancelVpnAudit() => ConfirmVpn = false;

    [RelayCommand]
    private void StopAudit() => _auditProc?.RequestStop();

    [RelayCommand]
    private void OpenAuditReport()
    {
        var r = Path.Combine(_auditFolder, "report.html");
        if (_auditFolder.Length > 0) OpenPath(File.Exists(r) ? r : _auditFolder);
    }

    private bool CanPing() => !PingRunning && Selected is not null;

    [RelayCommand(CanExecute = nameof(CanPing))]
    private async Task PingAsync()
    {
        var h = Selected?.Host;
        if (h is null || h.Ip.Length == 0) return;
        if (RemoteBlocked(null, "Ping")) return;
        _pingCts?.Cancel();
        _pingCts = new CancellationTokenSource();
        var ct = _pingCts.Token;
        PingHops.Clear();
        _pingLog.Clear();
        HasPing = true;
        PingRunning = true;
        PingCommand.NotifyCanExecuteChanged();
        PingSummary = $"Pinging {h.Ip}…";
        PingBrush = Palette.Brush(Palette.Muted);
        var ip = h.Ip;
        try
        {
            await PingService.RunAsync(ip, 10, hop => Dispatcher.UIThread.Post(() =>
            {
                if (Selected?.Host.Ip != ip) return;
                _pingLog.Add(hop);
                PingHops.Add(new PingHopVm(hop));
                var (sent, recv, loss, min, max, avg) = PingService.Summarize(_pingLog);
                PingSummary = recv == 0
                    ? $"{sent} sent, no reply ({loss:0}% loss) — host is down or blocking ICMP"
                    : $"{recv}/{sent} replies · {loss:0}% loss · {min}/{avg:0}/{max} ms (min/avg/max)";
                PingBrush = Palette.Brush(recv == 0 ? Palette.Red : loss > 0 ? Palette.Yellow : Palette.Green);
            }), ct);
        }
        catch (Exception e) { PingSummary = e.Message; }
        finally
        {
            if (Selected?.Host.Ip == ip)
            {
                PingRunning = false;
                PingCommand.NotifyCanExecuteChanged();
                if (_pingLog.Count == 0) PingSummary = "Ping cancelled.";
            }
        }
    }

    [RelayCommand]
    private void StopPing() { _pingCts?.Cancel(); PingRunning = false; PingCommand.NotifyCanExecuteChanged(); }

    [RelayCommand] private void CopyIp() => Clip.Set(Selected?.Host.Ip);
    [RelayCommand] private void CopyMac() => Clip.Set(Selected?.Host.Mac);
    [RelayCommand] private void CopyName() => Clip.Set(Selected?.Host.Name);
    [RelayCommand] private void Ssh() { if (Selected is { } s && !RemoteBlocked(null, "SSH")) ShellService.OpenSsh(s.Host.Ip); }
    /// <summary>Saved login of the selected device, if it has a text config to back up.</summary>
    private VendorAccount? _configLogin;
    public bool CanBackupConfig => _configLogin is not null;
    [RelayCommand] private void BackupConfig() { if (_configLogin is { } a) AppState.BackupConfig(a); }
    public bool CanSshSelected => Selected is { } s && ShellService.ValidHost(s.Host.Ip);

    [RelayCommand]
    private void OpenWeb(PortInfo? p)
    {
        if (p is null || Selected is null || RemoteBlocked(null, "The browser")) return;
        var https = p.Port is 443 or 8443 or 9443 or 8006 || p.Service.Contains("https") || p.Service.Contains("ssl");
        OpenPath($"{(https ? "https" : "http")}://{Selected.Host.Ip}:{p.Port}/");
    }
}
