using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed partial class AlertVm
{
    private readonly string _site;
    public AlertVm(Alert a, string site) { A = a; _site = site; }
    public Alert A { get; }
    public IBrush Brush => A.Positive ? Palette.Brush(Palette.Green) : Palette.SeverityBrush(A.Severity);
    public string SeverityTag => A.Positive ? "IMPROVED" : A.Severity.ToUpperInvariant();
    public string KindText => A.Kind switch { "offline" => "Offline", "new-device" => "New device", _ => "Security" };
    public string When => A.When.ToString("dd.MM.yyyy HH:mm");
    public bool HasDetail => A.Detail.Length > 0;
    public bool Unread => A.Unread;
    public bool Dismissed => A.DismissedAt is not null;
    public bool CanDismiss => !Dismissed;
    public double Fade => Unread ? 1 : 0.6;
    public FontWeight Weight => Unread ? FontWeight.SemiBold : FontWeight.Normal;

    public string BackText => A.Kind != "offline" ? "" :
        A.BackAt is { } b ? (A.Devices.Count == 1 ? "Back online " : "All back online ") + b.ToString("dd.MM.yyyy HH:mm") :
        A.Devices.Count > 1 && A.Missing.Count < A.Devices.Count ? $"{A.Devices.Count - A.Missing.Count} of {A.Devices.Count} back online" : "";
    public bool HasBack => BackText.Length > 0;
    public string StateText => A.DismissedAt is { } d ? "dismissed " + d.ToString("dd.MM HH:mm") : A.AcknowledgedAt is { } k ? "acknowledged " + k.ToString("dd.MM HH:mm") : "";

    [RelayCommand] private void Acknowledge() => AppState.Alerts.Acknowledge(_site, new[] { A });
    [RelayCommand] private void Dismiss() => AppState.Alerts.Dismiss(_site, new[] { A });
    [RelayCommand] private void Restore() => AppState.Alerts.Restore(_site, new[] { A });
}

/// <summary>Another site that has unread alerts, to switch to.</summary>
public sealed partial class SiteAlertsVm
{
    public SiteAlertsVm(string site, int count) { Site = site; Text = $"{site}: {count} unread"; }
    public string Site { get; }
    public string Text { get; }
    [RelayCommand] private System.Threading.Tasks.Task Open() => AppState.SwitchSiteAsync(Site);
}

public partial class AlertsViewModel : ViewModelBase
{
    private const int MaxShown = 200;
    private const string AllKinds = "All alerts", Everything = "Unread and acknowledged";

    public ObservableCollection<AlertVm> Items { get; } = new();
    public ObservableCollection<SiteAlertsVm> OtherSites { get; } = new();
    public string[] States { get; } = { Everything, "Unread", "Acknowledged", "Dismissed" };
    public string[] Kinds { get; } = { AllKinds, "Offline", "New device", "Security" };
    public string[] Levels { get; } = { "Any severity", "Critical", "High and up", "Medium and up", "Low and up" };

    [ObservableProperty] private string _state = Everything;
    [ObservableProperty] private string _kind = AllKinds;
    [ObservableProperty] private string _level = "Any severity";
    [ObservableProperty] private string _countText = "";
    [ObservableProperty] private string _emptyTitle = "";
    [ObservableProperty] private string _emptyText = "";
    [ObservableProperty] private bool _isEmpty;
    [ObservableProperty] private bool _hasOtherSites;
    [ObservableProperty] private bool _showMonitorHint;
    [ObservableProperty] private string _error = "";
    private List<Alert> _matching = new();
    private string _site = "";

    public AlertsViewModel()
    {
        AppState.Alerts.Changed += () => Dispatcher.UIThread.Post(Refresh);
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(Refresh);
        AppState.Monitor.Changed += () => Dispatcher.UIThread.Post(MonitorHint);
        Refresh();
    }

    public override void OnActivated() => Refresh();

    partial void OnStateChanged(string value) => Refresh();
    partial void OnKindChanged(string value) => Refresh();
    partial void OnLevelChanged(string value) => Refresh();

    /// <summary>Shows one alert of the open site, also a dismissed one or one older than the rows normally listed.</summary>
    public AlertVm? Show(Alert a)
    {
        _wanted = a;
        Kind = AllKinds;
        Level = Levels[0];
        State = a.DismissedAt is null ? Everything : "Dismissed";
        Refresh();
        _wanted = null;
        return Items.FirstOrDefault(x => x.A == a);
    }
    private Alert? _wanted;

    private void MonitorHint() => ShowMonitorHint = !AppState.Monitor.Enabled;

    private void Refresh()
    {
        _site = AppState.CurrentSite;
        var file = AppState.Alerts.For(_site);
        int rank = Array.IndexOf(Levels, Level) is var i and > 0 ? i - 1 : 99;
        _matching = file.Alerts.Where(a =>
            (State switch
            {
                "Unread" => a.Unread,
                "Acknowledged" => a.AcknowledgedAt is not null && a.DismissedAt is null,
                "Dismissed" => a.DismissedAt is not null,
                _ => a.DismissedAt is null,
            }) &&
            (Kind == AllKinds || new AlertVm(a, _site).KindText == Kind) && Finding.Rank(a.Severity) <= rank)
            .OrderByDescending(a => a.When).ToList();
        Items.Clear();
        foreach (var a in _matching.Take(MaxShown)) Items.Add(new AlertVm(a, _site));
        if (_wanted is { } w && _matching.IndexOf(w) >= MaxShown) Items.Add(new AlertVm(w, _site));

        var unread = AppState.Alerts.UnreadIn(_site);
        CountText = _matching.Count > MaxShown ? $"newest {MaxShown} of {_matching.Count}  ·  {unread} unread" : $"{unread} unread";
        IsEmpty = Items.Count == 0;
        if (file.Alerts.Any(a => a.DismissedAt is null) || State != Everything)
            (EmptyTitle, EmptyText) = ("Nothing here", "No alert matches this filter.");
        else if (file.LastScan is null)
            (EmptyTitle, EmptyText) = ("No alerts yet", "The next scan of this site is compared with the ones you already have. If there are none, it becomes the starting point.");
        else
            (EmptyTitle, EmptyText) = ("No alerts", $"Last scan checked: {file.LastScan:dd.MM.yyyy HH:mm}.");

        OtherSites.Clear();
        foreach (var (site, count, _) in AppState.Alerts.Unread().Where(x => !AppState.SameSite(x.site, _site))) OtherSites.Add(new SiteAlertsVm(site, count));
        HasOtherSites = OtherSites.Count > 0;
        Error = AppState.Alerts.Error;
        MonitorHint();
        AcknowledgeAllCommand.NotifyCanExecuteChanged();
        DismissAcknowledgedCommand.NotifyCanExecuteChanged();
    }

    /// <summary>Everything the filter lets through, also beyond the rows on screen.</summary>
    private bool CanAcknowledgeAll() => _matching.Any(a => a.Unread);
    [RelayCommand(CanExecute = nameof(CanAcknowledgeAll))]
    private void AcknowledgeAll() => AppState.Alerts.Acknowledge(_site, _matching.Where(a => a.Unread));

    private bool CanDismissAcknowledged() => _matching.Any(a => a.AcknowledgedAt is not null && a.DismissedAt is null);
    [RelayCommand(CanExecute = nameof(CanDismissAcknowledged))]
    private void DismissAcknowledged() => AppState.Alerts.Dismiss(_site, _matching.Where(a => a.AcknowledgedAt is not null && a.DismissedAt is null));

    [RelayCommand] private void OpenMonitoring() => AppState.Navigate("monitoring");
}
