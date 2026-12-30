using System;
using System.Collections.ObjectModel;
using System.Linq;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed class ChangeItemVm
{
    public ChangeItemVm(ChangeItem c) { C = c; }
    public ChangeItem C { get; }
    public IBrush Brush => Palette.Brush(C.Positive ? Palette.Green : Palette.Severity(C.Severity));
    public string Tag => C.Kind switch
    {
        "new-device" => "NEW", "gone-device" => "GONE", "new-port" => "PORT", "closed-port" => "CLOSED",
        "resolved-finding" => "FIXED", "score" => "SCORE", _ => C.Severity.ToUpperInvariant(),
    };
}

public sealed class MonitorRunVm
{
    public MonitorRunVm(MonitorRun r) { R = r; Items = new ObservableCollection<ChangeItemVm>(r.Items.Select(i => new ChangeItemVm(i))); }
    public MonitorRun R { get; }
    public ObservableCollection<ChangeItemVm> Items { get; }
    public string When => R.When.ToString("dd.MM.yyyy HH:mm");
    public string Summary => R.Summary;
    public bool Bad => R.Items.Any(i => !i.Positive);
    public IBrush Brush => Palette.Brush(Bad ? Palette.Accent : Palette.Green);
}

public partial class MonitoringViewModel : ViewModelBase
{
    private readonly MonitorService _m = AppState.Monitor;
    public ObservableCollection<MonitorRunVm> Runs { get; } = new();
    public ObservableCollection<string> Sites { get; } = new();
    public ObservableCollection<string> Profiles { get; } = new() { "quick", "standard" };

    [ObservableProperty] private string _site = "";
    [ObservableProperty] private string _profile = "quick";
    [ObservableProperty] private decimal _intervalMinutes = 60;
    [ObservableProperty] private bool _enabled;
    [ObservableProperty] private bool _running;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _nextRunText = "";
    [ObservableProperty] private string _lastRunText = "";
    [ObservableProperty] private bool _hasHistory;
    [ObservableProperty] private bool _windows = true;

    public MonitoringViewModel()
    {
        _m.Changed += () => Dispatcher.UIThread.Post(Refresh);
        Windows = EngineService.IsWindows;
        LoadSites();
        Site = _m.Site.Length > 0 ? _m.Site : (AppState.Settings.LastSite.Length > 0 ? AppState.Settings.LastSite : Sites.FirstOrDefault() ?? "");
        Profile = _m.Profile;
        IntervalMinutes = _m.IntervalMinutes;
        if (!_m.Enabled && !_m.Running && AppState.CurrentSite.Length > 0) FollowSite(AppState.CurrentSite);
        AppState.CurrentSiteChanged += site => Dispatcher.UIThread.Post(() => FollowSite(site));
        Refresh();
    }

    /// <summary>Show the selected site's change history. A scheduled monitor keeps its own site until it is stopped.</summary>
    private void FollowSite(string site)
    {
        if (_m.Enabled || _m.Running || site.Length == 0) return;
        LoadSites();
        if (!Sites.Contains(site)) Sites.Add(site);
        Site = site;
        _m.Configure(site, Profile, (int)IntervalMinutes);
        Refresh();
    }

    private void LoadSites()
    {
        var cur = SiteName;
        Sites.Clear();
        foreach (var s in AppState.Sites.SiteNames()) Sites.Add(s);
        if (cur.Length == 0) cur = _m.Site.Length > 0 ? _m.Site : AppState.Settings.LastSite;
        if (cur.Length > 0 && !Sites.Contains(cur)) Sites.Add(cur);
        if (cur.Length == 0) cur = Sites.FirstOrDefault() ?? "";
        Site = cur;
    }

    public override void OnActivated()
    {
        LoadSites();
        _m.MarkSeen();
        Refresh();
    }

    public ProgressState Progress => _m.Progress;

    private void Refresh()
    {
        Enabled = _m.Enabled;
        Running = _m.Running;
        Status = _m.Status;
        NextRunText = _m.Enabled && _m.NextRun is { } n ? "next run " + n.ToString("HH:mm") : "";
        LastRunText = _m.LastRun is { } l ? "last run " + l.ToString("dd.MM HH:mm") : "";
        Runs.Clear();
        foreach (var r in _m.History) Runs.Add(new MonitorRunVm(r));
        HasHistory = Runs.Count > 0;
        StartMonitoringCommand.NotifyCanExecuteChanged();
        RunNowCommand.NotifyCanExecuteChanged();
    }

    private string SiteName => (Site ?? "").Trim();

    private bool CanConfigure() => SiteName.Length > 0;

    [RelayCommand(CanExecute = nameof(CanConfigure))]
    private void StartMonitoring() => _m.Start(SiteName, Profile, (int)IntervalMinutes);

    [RelayCommand]
    private void StopMonitoring() => _m.Stop();

    private bool CanRunNow() => !_m.Running && SiteName.Length > 0;

    [RelayCommand(CanExecute = nameof(CanRunNow))]
    private async System.Threading.Tasks.Task RunNow()
    {
        _m.Configure(SiteName, Profile, (int)IntervalMinutes);
        await _m.RunNowAsync();
    }

    [RelayCommand]
    private void CompareLatest()
    {
        _m.Configure(SiteName, Profile, (int)IntervalMinutes);
        _m.CompareLatest();
    }

    partial void OnSiteChanged(string value)
    {
        StartMonitoringCommand.NotifyCanExecuteChanged();
        RunNowCommand.NotifyCanExecuteChanged();
    }
}
