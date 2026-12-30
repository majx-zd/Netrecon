using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Controls;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>One site card on the Dashboard with its links.</summary>
public sealed partial class DashSiteVm
{
    public DashSiteVm(SiteStatus s) { S = s; }
    public SiteStatus S { get; }
    public string Name => S.Name;
    public bool IsCurrent => AppState.SameSite(S.Name, AppState.CurrentSite);
    public bool HasScan => S.Folder is not null;
    public bool NoScan => !HasScan;
    public string WhenText => S.Error.Length > 0 ? S.Error : S.When is { } w ? $"Last scan {w:dd.MM.yyyy HH:mm}" + (S.Remote ? "  ·  remote" : "") : "No scans yet";
    public string OnlineText => S.Online.ToString();
    public string OfflineText => S.Offline.ToString();
    public string PortsText => S.PortsTotal > 0 ? $"{S.PortsUp} / {S.PortsTotal}" : "–";
    public string IssuesText => S.Security.Present ? (S.Security.Critical + S.Security.High).ToString() : "–";
    public string GradeText => S.Security.Present ? $"{S.Security.Grade}  ·  {S.Security.Score}" : "no audit";
    public string? GradeTip => S.AuditWhen is { } w ? $"Security audit of {w:dd.MM.yyyy HH:mm}" : "No scan of this site has a security audit yet";
    public IBrush GradeBrush => Palette.Brush(S.Security.Present ? ScoreGauge.ColorFor(S.Security.Score) : Palette.Muted);

    [RelayCommand] private void Open() => Go(HasScan ? "overview" : "scan");
    [RelayCommand] private void Devices() => Go("devices");
    [RelayCommand] private void Security() => Go("security");
    [RelayCommand] private void Rack() => Go("rack");
    [RelayCommand] private void Scan() => Go("scan");
    [RelayCommand] private void Online() => Go("devices", "all");
    [RelayCommand] private void Offline() => Go("devices", "offline");
    [RelayCommand] private void Urgent() => Go("security", "levels", "critical,high");

    /// <summary>Makes this the app's site and opens a page with the scan the Dashboard numbers come from.</summary>
    /// <param name="what">What to show on the page, see <see cref="AppState.Show"/>.</param>
    public async void Go(string page, string what = "", string value = "")
    {
        if (!await AppState.SwitchSiteAsync(S.Name)) return;
        var folder = page == "security" && S.AuditFolder is not null ? S.AuditFolder : S.Folder;
        try
        {
            if (folder is not null && page != "scan" && !string.Equals(AppState.CurrentScan?.Folder, System.IO.Path.GetFullPath(folder), StringComparison.OrdinalIgnoreCase))
            {
                var scan = ScanData.Load(folder);
                // an imported scan can carry another site's name: opening it would switch the app to that site
                if (AppState.SameSite(scan.Site, S.Name)) AppState.CurrentScan = scan;
            }
        }
        catch { /* deleted meanwhile: the page shows what SelectSite loaded */ }
        if (what.Length > 0) AppState.Show(page, what, value); else AppState.Navigate(page);
    }
}

public sealed partial class DashAlertVm
{
    private readonly DashSiteVm _site;
    public DashAlertVm(DashAlert a, DashSiteVm site) { A = a; _site = site; }
    public DashAlert A { get; }
    public string Tag => A.Gone ? "OFFLINE" : "NEW";
    public IBrush Brush => Palette.Brush(A.Gone ? Palette.Accent : Palette.Yellow);
    public string Where => $"{A.Site}  ·  {A.When:dd.MM.yyyy HH:mm}";
    public bool HasDetail => A.Detail.Length > 0;
    public string Tip => A.Gone ? "Show it in the site's offline devices" : "Open the device";
    [RelayCommand]
    private void Open()
    {
        if (A.Gone) { _site.Go("devices", "offline", A.Ip); return; }
        _site.Go("devices");
        AppState.ShowDevice(A.Ip);
    }
}

/// <summary>One severity bar of the Security tile.</summary>
public sealed partial class DashSeverityVm
{
    private readonly System.Action _open;
    public DashSeverityVm(CountBar bar, string tip, System.Action open) { Bar = bar; Tip = tip; _open = open; }
    public CountBar Bar { get; }
    public string Tip { get; }
    [RelayCommand] private void Open() => _open();
}

/// <summary>A starred device on the Dashboard.</summary>
public sealed partial class DashFavoriteVm
{
    private readonly DashSiteVm _site;
    public DashFavoriteVm(DashFavorite f, DashSiteVm site) { F = f; _site = site; }
    public DashFavorite F { get; }
    public string Name => F.Device.Label;
    public string Address => F.Device.Label == F.Device.Ip ? F.Device.TypeLabel : F.Device.Ip;
    public string SiteName => F.Site;
    public string StatusText => F.Online switch
    {
        true => "Online",
        false => F.LastSeen is { } t ? $"Offline  ·  last seen {t:dd.MM. HH:mm}" : "Offline",
        null => _site.HasScan ? "Not in the last scans" : "No scan yet",
    };
    public IBrush StatusBrush => Palette.Brush(F.Online switch { true => Palette.Green, false => Palette.Red, null => Palette.Muted });
    public string Tip => string.Join("\n", new[] { F.Device.TypeLabel, F.Device.Ip, F.Device.Mac, "Status at the site's last scan. Click to open the device." }.Where(x => x.Length > 0));

    [RelayCommand]
    private void Open()
    {
        _site.Go("devices");
        AppState.ShowDevice(F.Device.Ip);
    }
    [RelayCommand] private void Remove() => AppState.Favorites.Remove(F.Site, F.Device.Id);
}

/// <summary>Start page: all sites on one screen, from the saved scans.</summary>
public partial class DashboardViewModel : ViewModelBase
{
    private const int MaxAlerts = 100;
    private bool _active, _reading, _again;

    [ObservableProperty] private bool _loaded;
    [ObservableProperty] private bool _hasSites;
    [ObservableProperty] private bool _noSites;
    [ObservableProperty] private string _error = "";

    [ObservableProperty] private int _devices;
    [ObservableProperty] private int _online;
    [ObservableProperty] private int _offline;

    [ObservableProperty] private bool _hasAudit;
    [ObservableProperty] private double _score;
    [ObservableProperty] private string _grade = "–";
    [ObservableProperty] private string _scoreText = "";
    [ObservableProperty] private List<DashSeverityVm> _severities = new();

    [ObservableProperty] private bool _hasPorts;
    [ObservableProperty] private int _portsUp;
    [ObservableProperty] private int _portsTotal;
    [ObservableProperty] private string _portsPercent = "";
    [ObservableProperty] private string _portsNote = "";

    [ObservableProperty] private int _newDevices;
    [ObservableProperty] private int _goneDevices;
    [ObservableProperty] private string _alertsNote = "";
    [ObservableProperty] private bool _hasAlerts;
    [ObservableProperty] private bool _noAlerts;
    [ObservableProperty] private string _noAlertsText = "";
    [ObservableProperty] private List<DashAlertVm> _alerts = new();

    [ObservableProperty] private bool _hasFavorites;
    [ObservableProperty] private string _favoritesNote = "";
    [ObservableProperty] private List<DashFavoriteVm> _favorites = new();

    [ObservableProperty] private List<DashSiteVm> _sites = new();
    /// <summary>Second line of the window header while this page is open.</summary>
    [ObservableProperty] private string _summary = "";

    public DashboardViewModel()
    {
        AppState.CurrentScanChanged += _ => Dispatcher.UIThread.Post(RefreshIfActive);
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(RefreshIfActive);
        AppState.Favorites.Changed += _ => Dispatcher.UIThread.Post(RefreshIfActive);
        VendorService.Changed += () => Dispatcher.UIThread.Post(RefreshIfActive);
        var wasRunning = false;
        AppState.Monitor.Changed += () => Dispatcher.UIThread.Post(() =>
        {
            var running = AppState.Monitor.Running;
            if (wasRunning && !running) RefreshIfActive();   // it also reports every progress line
            wasRunning = running;
        });
    }

    public override void OnActivated() { _active = true; _ = RefreshAsync(); }
    public override void OnDeactivated() => _active = false;
    private void RefreshIfActive() { if (_active) _ = RefreshAsync(); }

    [RelayCommand] private Task Refresh() => RefreshAsync();
    [RelayCommand] private void GoSites() => AppState.Navigate("sites");
    [RelayCommand] private void GoScan() => AppState.Navigate("scan");
    [RelayCommand] private void GoMonitoring() => AppState.Navigate("monitoring");

    // The tiles add up all sites, the pages show one: a click opens the active site if it has a part in the number,
    // else the site with the largest part. The tooltip names it.
    [RelayCommand] private void GoDevices() => Pick(s => s.S.Online)?.Go("devices", "all");
    [RelayCommand] private void GoOffline() => Pick(s => s.S.Offline)?.Go("devices", "offline");
    [RelayCommand] private void GoSecurity() => Pick(Audited)?.Go("security", "levels");
    [RelayCommand] private void GoWorst() => (_worst ?? Pick(Audited))?.Go("security", "levels");
    [RelayCommand] private void GoPorts() => Pick(s => s.S.PortsTotal)?.Go("rack");
    [RelayCommand] private void GoChanges() => Pick(s => s.S.Alerts.Count)?.Go("changes", "kind");
    [RelayCommand] private void GoNew() => Pick(New)?.Go("changes", "kind", "new-device");
    [RelayCommand] private void GoGone() => Pick(Gone)?.Go("changes", "kind", "offline");
    [RelayCommand] private void GoAlerts() => Pick(s => s.S.Alerts.Count)?.Go("alerts");

    private DashSiteVm? _worst;
    private static int Audited(DashSiteVm s) => s.S.Security.Present ? 1 : 0;
    private static int New(DashSiteVm s) => s.S.Alerts.Count(a => !a.Gone);
    private static int Gone(DashSiteVm s) => s.S.Alerts.Count(a => a.Gone);

    private DashSiteVm? Pick(Func<DashSiteVm, int> part) =>
        Sites.OrderByDescending(s => part(s) > 0).ThenByDescending(s => s.IsCurrent).ThenByDescending(part).FirstOrDefault();

    /// <summary>"Main-Office 57  ·  branch-office 20" and where a click goes.</summary>
    private string TipFor(string page, Func<DashSiteVm, int> part, Func<DashSiteVm, string>? text = null)
    {
        if (Pick(part) is not { } to) return "";
        var parts = Sites.Where(s => part(s) > 0).OrderByDescending(part).ToList();
        var lines = parts.Take(8).Select(s => $"{s.Name}: {(text is null ? part(s).ToString() : text(s))}").ToList();
        if (parts.Count > 8) lines.Add($"and {parts.Count - 8} more");
        lines.Add($"Click: {page} of {to.Name}");
        return string.Join("\n", lines);
    }

    [ObservableProperty] private string _onlineTip = "";
    [ObservableProperty] private string _offlineTip = "";
    [ObservableProperty] private string _securityTip = "";
    [ObservableProperty] private string _worstTip = "";
    [ObservableProperty] private string _portsTip = "";
    [ObservableProperty] private string _newTip = "";
    [ObservableProperty] private string _goneTip = "";

    private async Task RefreshAsync()
    {
        if (_reading) { _again = true; return; }
        _reading = true;
        try
        {
            do
            {
                _again = false;
                Show(await Task.Run(DashboardService.Read));
            } while (_again);
        }
        catch (Exception e) { Error = "Can't read the sites: " + e.Message; Loaded = true; }
        finally { _reading = false; }
    }

    private static string N(int n, string one, string? many = null) => $"{n} {(n == 1 ? one : many ?? one + "s")}";

    private void Show(List<SiteStatus> list)
    {
        Error = "";
        Loaded = true;
        HasSites = list.Count > 0;
        NoSites = list.Count == 0;
        Sites = list.OrderByDescending(s => s.Folder is not null).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).Select(s => new DashSiteVm(s)).ToList();

        Online = list.Sum(s => s.Online);
        Offline = list.Sum(s => s.Offline);
        Devices = Online + Offline;

        var audited = list.Where(s => s.Security.Present).ToList();
        HasAudit = audited.Count > 0;
        Score = HasAudit ? Math.Round(audited.Average(s => s.Security.Score)) : 0;
        Grade = !HasAudit ? "–" : Score >= 90 ? "A" : Score >= 75 ? "B" : Score >= 60 ? "C" : Score >= 40 ? "D" : "F";   // same limits as the engine
        var worst = audited.OrderBy(s => s.Security.Score).FirstOrDefault();
        ScoreText = worst is null ? "No security audit yet"
            : audited.Count == 1 ? $"{worst.Name}" : $"Average of {audited.Count} sites. Lowest: {worst.Name}, {worst.Security.Score}";
        var sev = new (string Key, string Label, int Count)[]
        {
            ("critical", "Critical", audited.Sum(s => s.Security.Critical)), ("high", "High", audited.Sum(s => s.Security.High)),
            ("medium", "Medium", audited.Sum(s => s.Security.Medium)), ("low", "Low", audited.Sum(s => s.Security.Low)),
        };
        var max = Math.Max(1, sev.Max(x => x.Count));
        _worst = worst is null ? null : Sites.First(s => ReferenceEquals(s.S, worst));
        Severities = sev.Select(x =>
        {
            int Part(DashSiteVm s) => !s.S.Security.Present ? 0 : x.Key switch { "critical" => s.S.Security.Critical, "high" => s.S.Security.High, "medium" => s.S.Security.Medium, _ => s.S.Security.Low };
            return new DashSeverityVm(new CountBar(x.Label, x.Count, max, Palette.SeverityBrush(x.Key)), TipFor(x.Label + " issues", Part), () => Pick(Part)?.Go("security", "levels", x.Key));
        }).ToList();
        OnlineTip = "In the newest scan of the site\n" + TipFor("Devices", s => s.S.Online);
        OfflineTip = "In one of the 5 scans before the newest, but not in the newest\n" + TipFor("offline devices", s => s.S.Offline);
        SecurityTip = TipFor("Security", Audited, s => $"{s.S.Security.Grade}, {s.S.Security.Score}");
        WorstTip = _worst is null ? "" : $"Click: Security of {_worst.Name}";
        PortsTip = TipFor("Rack / Ports", s => s.S.PortsTotal, s => s.PortsText);
        NewTip = TipFor("new devices", New);
        GoneTip = TipFor("devices that went offline", Gone);

        PortsUp = list.Sum(s => s.PortsUp);
        PortsTotal = list.Sum(s => s.PortsTotal);
        HasPorts = PortsTotal > 0;
        PortsPercent = HasPorts ? $"{Math.Round(100.0 * PortsUp / PortsTotal)}% in use" : "";
        var guessed = list.Sum(s => s.PortsGuessed);
        var without = list.Count(s => s.PortsTotal == 0);
        PortsNote = !HasPorts ? "No port data yet. Add a router or switch login, or scan with SNMP tables on."
            : string.Join(" ", new[]
            {
                guessed == 0 ? "" : guessed == PortsTotal ? "Up = a device was seen on the port (SNMP)." : $"{guessed} ports from SNMP: up = a device was seen on it.",
                without == 0 ? "" : $"No port data for {N(without, "site")}.",
            }.Where(x => x.Length > 0));

        var bySite = Sites.ToDictionary(s => s.Name);
        // trouble first, then by site and name
        Favorites = list.SelectMany(s => s.Favorites).OrderBy(f => f.Online switch { false => 0, null => 1, _ => 2 })
            .ThenBy(f => f.Site, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.Device.Label, StringComparer.OrdinalIgnoreCase)
            .Select(f => new DashFavoriteVm(f, bySite[f.Site])).ToList();
        HasFavorites = Favorites.Count > 0;
        FavoritesNote = $"{Favorites.Count(f => f.F.Online == true)} of {Favorites.Count} online at the last scan";
        var alerts = list.SelectMany(s => s.Alerts).OrderByDescending(a => a.When).ThenByDescending(a => a.Gone).ToList();
        NewDevices = alerts.Count(a => !a.Gone);
        GoneDevices = alerts.Count(a => a.Gone);
        Alerts = alerts.Take(MaxAlerts).Select(a => new DashAlertVm(a, bySite[a.Site])).ToList();
        HasAlerts = Alerts.Count > 0;
        NoAlerts = !HasAlerts;
        var compared = list.Count(s => s.Compared);
        NoAlertsText = compared == 0 ? "Changes show up once a site has two scans." : "No device appeared or went offline since the scan before.";
        AlertsNote = alerts.Count > MaxAlerts ? $"newest {MaxAlerts} of {alerts.Count}" : "last scan against the one before";

        var last = list.Where(s => s.When is not null).Max(s => s.When);
        Summary = list.Count == 0 ? "No sites yet" : N(list.Count, "site") + (last is { } l ? $"  ·  newest scan {l:dd.MM.yyyy HH:mm}" : "  ·  no scans yet");
    }
}
