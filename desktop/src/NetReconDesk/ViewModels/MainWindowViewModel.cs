using System.Collections.ObjectModel;
using System.Linq;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public partial class NavItem : ObservableObject
{
    public NavItem(string key, string title, string icon, ViewModelBase page) { Key = key; Title = title; IconKey = icon; Page = page; }
    public string Key { get; }
    public string Title { get; }
    public string IconKey { get; }
    public ViewModelBase Page { get; }
    public Geometry? Icon => Avalonia.Application.Current is { } app && app.TryFindResource(IconKey, out var r) ? r as Geometry : null;

    [ObservableProperty] private int _badge;
    public bool HasBadge => Badge > 0;
    public string BadgeText => Badge > 9 ? "9+" : Badge.ToString();
    partial void OnBadgeChanged(int value) { OnPropertyChanged(nameof(HasBadge)); OnPropertyChanged(nameof(BadgeText)); }
}

public partial class MainWindowViewModel : ViewModelBase
{
    public ObservableCollection<NavItem> Nav { get; }

    [ObservableProperty] private NavItem? _selectedNav;
    /// <summary>The site the app is working on, shown in the window title (the top bar has SiteSwitcher).</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(WindowTitle))] private string _siteName = "";
    public string WindowTitle => SiteName.Length > 0 ? $"{SiteName} - NetRecon" : "NetRecon";
    [ObservableProperty] private string _scanTitle = "No scan loaded";
    [ObservableProperty] private string _scanSubtitle = "Run a scan or open one from Sites";
    [ObservableProperty] private string _statusText = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasUnreadAlerts), nameof(UnreadAlertsText))] private int _unreadAlerts;
    [ObservableProperty] private string _alertTip = "";
    [ObservableProperty] private IBrush? _alertBrush;
    public bool HasUnreadAlerts => UnreadAlerts > 0;
    public string UnreadAlertsText => UnreadAlerts > 99 ? "99+" : UnreadAlerts.ToString();

    public ScanViewModel Scan { get; } = new();
    public RackViewModel Rack { get; } = new();
    private readonly DashboardViewModel _dashboard = new();

    public SearchViewModel Search { get; }

    public MainWindowViewModel()
    {
        var devices = new DevicesViewModel();
        var configs = new ConfigBackupViewModel();
        var alerts = new AlertsViewModel();
        var logins = new VendorLoginsViewModel(Rack);
        Nav = new ObservableCollection<NavItem>
        {
            new("dashboard", "Dashboard", "IconDashboard", _dashboard),
            new("scan", "Scan", "IconScan", Scan),
            new("discover", "Discover", "IconSearch", new DiscoverViewModel(Rack, logins)),
            new("overview", "Overview", "IconOverview", new OverviewViewModel()),
            new("devices", "Devices", "IconDevices", devices),
            new("wifi", "Wi-Fi", "IconWifi", new WifiViewModel()),
            new("wifisec", "Wi-Fi security", "IconShield", new WifiSecurityViewModel()),
            new("security", "Security", "IconSecurity", new SecurityViewModel(Scan)),
            new("topology", "Topology", "IconTopology", new TopologyViewModel()),
            new("ipam", "IP addresses", "IconIpam", new IpamViewModel()),
            new("rack", "Rack / Ports", "IconRack", Rack),
            new("vendors", "Vendor logins", "IconKey", logins),
            new("configs", "Config backup", "IconSave", configs),
            new("monitoring", "Monitoring", "IconClock", new MonitoringViewModel()),
            new("alerts", "Alerts", "IconBell", alerts),
            new("syslog", "Syslog", "IconLog", new SyslogViewModel()),
            new("changes", "Changes", "IconHistory", new ChangesViewModel()),
            new("schedule", "Schedule", "IconCalendar", new ScheduleViewModel()),
            new("tools", "Tools", "IconPing", new ToolsViewModel()),
            new("reports", "Reports", "IconReport", new ReportsViewModel()),
            new("sites", "Sites", "IconSites", new SitesViewModel()),
            new("settings", "Settings", "IconSettings", new SettingsViewModel()),
        };
        SelectedNav = Nav[0];
        Search = new SearchViewModel(Nav, devices, Rack, configs, alerts);
        AppState.NavigateRequested += key => Dispatcher.UIThread.Post(() => SelectedNav = Nav.FirstOrDefault(n => n.Key == key) ?? SelectedNav);
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => UpdateHeader(s));
        AppState.Monitor.Changed += () => Dispatcher.UIThread.Post(UpdateBadge);
        AppState.Alerts.Changed += () => Dispatcher.UIThread.Post(UpdateBell);
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(UpdateBell);
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(() => UpdateHeader(AppState.CurrentScan));
        AppState.Schedule.Changed += () => Dispatcher.UIThread.Post(UpdateBadge);
        UpdateBadge();
        UpdateBell();
        _dashboard.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(DashboardViewModel.Summary)) UpdateHeader(AppState.CurrentScan); };
        Scan.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(ScanViewModel.StatusLine)) StatusText = Scan.StatusLine; };
        UpdateHeader(AppState.CurrentScan);
        ThemeService.Changed += () => { OnPropertyChanged(nameof(IsLight)); OnPropertyChanged(nameof(ThemeTip)); };
    }

    /// <summary>Top bar button: shows a moon in the light theme and a sun in the dark one (what a click switches to).</summary>
    public bool IsLight => ThemeService.IsLight;
    public string ThemeTip => IsLight ? "Switch to the dark theme" : "Switch to the light theme";
    [RelayCommand] private void ToggleTheme() => ThemeService.Toggle();

    partial void OnSelectedNavChanged(NavItem? oldValue, NavItem? newValue) => oldValue?.Page.OnDeactivated();

    partial void OnSelectedNavChanged(NavItem? value) { value?.Page.OnActivated(); if (value?.Key is "monitoring" or "schedule") UpdateBadge(); UpdateHeader(AppState.CurrentScan); }

    private void UpdateBadge()
    {
        var item = Nav.FirstOrDefault(n => n.Key == "monitoring");
        if (item is not null) item.Badge = SelectedNav?.Key == "monitoring" ? 0 : AppState.Monitor.Unseen;
        if (Nav.FirstOrDefault(n => n.Key == "schedule") is { } sched) sched.Badge = SelectedNav?.Key == "schedule" ? 0 : AppState.Schedule.Unseen;
    }

    /// <summary>The bell counts every site, so an alert of a site that is not open is not missed.</summary>
    private void UpdateBell()
    {
        var unread = AppState.Alerts.Unread();
        UnreadAlerts = unread.Sum(x => x.count);
        AlertBrush = Palette.SeverityBrush(unread.Select(x => x.worst).OrderBy(Finding.Rank).FirstOrDefault() ?? "");
        AlertTip = unread.Count == 0 ? "No unread alerts" : "Unread alerts\n" + string.Join("\n", unread.Select(x => $"{x.site}: {x.count}"));
        if (Nav.FirstOrDefault(n => n.Key == "alerts") is { } item) item.Badge = UnreadAlerts;
    }

    [RelayCommand] private void OpenAlerts() => AppState.Navigate("alerts");

    private void UpdateHeader(ScanData? s)
    {
        SiteName = AppState.CurrentSite;
        if (SelectedNav?.Key == "dashboard")
        {
            ScanTitle = "All sites";
            ScanSubtitle = _dashboard.Summary;
            return;
        }
        if (s is null)
        {
            var site = AppState.CurrentSite;
            ScanTitle = site.Length > 0 ? "" : "No scan loaded";
            ScanSubtitle = site.Length > 0 ? "No scans for this site yet. Run a scan, or plan its rack in Rack / Ports." : "Run a scan or open one from Sites";
            return;
        }
        ScanTitle = string.IsNullOrEmpty(s.Site) ? "Scan" : AppState.SameSite(s.Site, SiteName) ? "" : s.Site;
        ScanSubtitle = $"{(s.StartedAt?.ToString("dd.MM.yyyy HH:mm") ?? s.Started)}  ·  {s.Hosts.Count} devices  ·  {s.Profile}" +
                       (s.Security.Present ? $"  ·  grade {s.Security.Grade}" : "");
    }
}
