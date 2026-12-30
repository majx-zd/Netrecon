using System;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetRecon.UI.Services;

namespace NetRecon.UI.ViewModels;

public partial class MainViewModel : ViewModelBase
{
    public ScanViewModel ScanVm { get; }
    public OverviewViewModel OverviewVm { get; } = new();
    public DevicesViewModel DevicesVm { get; } = new();
    public SecurityViewModel SecurityVm { get; } = new();
    public MapViewModel MapVm { get; } = new();
    public HistoryViewModel HistoryVm { get; } = new();
    public MoreViewModel MoreVm { get; } = new();
    public WifiViewModel WifiVm { get; } = new();
    public WifiSecurityViewModel WifiSecurityVm { get; } = new();
    public MonitoringViewModel MonitoringVm { get; } = new();

    // desktop 0.22.0 pages, created on first use (the rack builds its 541-model catalog)
    private RackViewModel? _rackVm;
    public RackViewModel RackVm => _rackVm ??= new RackViewModel();
    private SitesViewModel? _sitesVm;
    public SitesViewModel SitesVm => _sitesVm ??= new SitesViewModel();
    private VendorLoginsViewModel? _vendorsVm;
    public VendorLoginsViewModel VendorsVm => _vendorsVm ??= new VendorLoginsViewModel(RackVm);

    /// <summary>The rack page's own back handling (closes its sheets first); set by the rack view.</summary>
    public static Func<bool>? RackBack { get; set; }

    [ObservableProperty] private bool _hasBadge;
    [ObservableProperty] private string _badge = "";

    [ObservableProperty] private string _page = "scan";
    [ObservableProperty] private ViewModelBase _current;
    [ObservableProperty] private string _subtitle = "";
    [ObservableProperty] private string _toast = "";
    [ObservableProperty] private bool _hasToast;
    private DispatcherTimer? _toastTimer;

    public MainViewModel()
    {
        ScanVm = new ScanViewModel();
        DevicesVm.AuditRunner = ip => ScanVm.AuditDevice(ip);
        AppState.Monitor.Runner = (site, profile) => ScanVm.RunMonitorScan(site, profile);
        AppState.RackScanRunner = (site, snmp) => ScanVm.RunRackScan(site, snmp);
        AppState.Monitor.Changed += () => Dispatcher.UIThread.Post(UpdateBadge);
        AppState.Monitor.Init();
        _current = ScanVm;
        if (AppState.CurrentScan is not null) Go("overview");
        AppState.NavigateRequested += p => Dispatcher.UIThread.Post(() => Go(p));
        AppState.CurrentScanChanged += _ => Dispatcher.UIThread.Post(UpdateSubtitle);
        AppState.Toast += t => Dispatcher.UIThread.Post(() => ShowToast(t));
        UpdateSubtitle();
    }

    private void UpdateBadge()
    {
        var m = AppState.Monitor;
        if (Page == "monitor" && m.Unseen > 0) { m.MarkSeen(); return; }
        HasBadge = m.Unseen > 0;
        Badge = m.Unseen > 99 ? "99+" : m.Unseen.ToString();
    }

    private void UpdateSubtitle()
    {
        var s = AppState.CurrentScan;
        Subtitle = s is null ? "no scan yet" : $"{s.Site} · {(s.StartedAt?.ToString("dd.MM. HH:mm") ?? "")} · {s.Hosts.Count} devices";
    }

    private void ShowToast(string t)
    {
        Toast = t; HasToast = true;
        _toastTimer?.Stop();
        _toastTimer = new DispatcherTimer(TimeSpan.FromSeconds(2.5), DispatcherPriority.Background, (_, _) => { HasToast = false; _toastTimer?.Stop(); });
        _toastTimer.Start();
    }

    public bool IsScan => Page == "scan";
    public bool IsOverview => Page == "overview";
    public bool IsDevices => Page == "devices";
    public bool IsSecurity => Page == "security";
    public bool IsMap => Page == "map";
    public bool IsHistory => Page == "history";
    public bool IsMore => Page is "more" or "history" or "wifi" or "wifisec" or "monitor" or "rack" or "sites" or "vendors";

    partial void OnPageChanged(string value)
    {
        foreach (var n in new[] { nameof(IsScan), nameof(IsOverview), nameof(IsDevices), nameof(IsSecurity), nameof(IsMap), nameof(IsHistory), nameof(IsMore) }) OnPropertyChanged(n);
    }

    [RelayCommand]
    public void Go(string page)
    {
        Page = page;
        Current = page switch
        {
            "overview" => OverviewVm, "devices" => DevicesVm, "security" => SecurityVm, "map" => MapVm,
            "history" => HistoryVm, "more" => MoreVm, "wifi" => WifiVm, "wifisec" => WifiSecurityVm, "monitor" => MonitoringVm,
            "rack" => RackVm, "sites" => SitesVm, "vendors" => VendorsVm,
            _ => ScanVm,
        };
        if (page == "history") HistoryVm.Refresh();
        if (page == "more") MoreVm.Refresh();
        if (page == "wifi") WifiVm.Activate();
        if (page == "monitor") MonitoringVm.Activate();
        if (page is "rack" or "sites" or "vendors") Current.OnActivated();
        UpdateBadge();
    }

    /// <summary>Android back button: device detail -> list -> overview; returns false when the app should close.</summary>
    public bool Back()
    {
        if (Page == "devices" && DevicesVm.ShowDetail) { DevicesVm.BackCommand.Execute(null); return true; }
        if (Page == "rack" && RackBack?.Invoke() == true) return true;
        if (Page == "vendors" && VendorsVm.Editing) { VendorsVm.CancelCommand.Execute(null); return true; }
        if (Page is "history" or "wifi" or "wifisec" or "monitor" or "rack" or "sites" or "vendors") { Go("more"); return true; }
        if (Page == "more") { Go(AppState.CurrentScan is null ? "scan" : "overview"); return true; }
        if (Page != "overview" && Page != "scan" && AppState.CurrentScan is not null) { Go("overview"); return true; }
        return false;
    }
}
