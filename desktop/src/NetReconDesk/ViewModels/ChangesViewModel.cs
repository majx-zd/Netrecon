using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

/// <summary>One change on the timeline.</summary>
public sealed partial class ChangeVm
{
    public ChangeVm(ChangeEvent e) => E = e;
    public ChangeEvent E { get; }
    public IBrush Brush => E.Positive ? Palette.Brush(Palette.Green) : Palette.SeverityBrush(E.Severity);
    public string KindText => ChangesViewModel.KindName(E.Kind);
    public bool HasDetail => E.Detail.Length > 0;
    public string SinceText => E.Since is { } s ? "since " + s.ToString("dd.MM.yyyy HH:mm") : "";
    public string SinceTip => E.Since is { } s ? $"It happened between {s:dd.MM.yyyy HH:mm} and {E.When:dd.MM.yyyy HH:mm}, the two times that were compared." : "";
    public bool HasSince => E.Since is not null;
    public bool HasConfig => E.ConfigFile.Length > 0;
    [RelayCommand] private void OpenConfig() => AppState.ShowConfigChange(E.ConfigFile);
}

/// <summary>Everything one scan, device login or config backup showed.</summary>
public sealed class ChangeGroup
{
    public ChangeGroup(DateTime when, string source, List<ChangeVm> items, string day) { When = when.ToString("HH:mm"); Source = source; Items = items; Day = day; }
    /// <summary>Date heading, only on the first group of a day.</summary>
    public string Day { get; }
    public bool HasDay => Day.Length > 0;
    public string When { get; }
    public string Source { get; }
    public List<ChangeVm> Items { get; }
    public string CountText => Items.Count == 1 ? "1 change" : $"{Items.Count} changes";
}

/// <summary>Changes page: what changed at the site from scan to scan, newest first.</summary>
public partial class ChangesViewModel : ViewModelBase
{
    private const int Page = 200;
    private const string AllKinds = "All changes", AllTime = "All time", Custom = "Custom range";
    private static readonly ChangeSubject AllDevices = new("", "All devices", "");

    // filter entry → kinds of ChangeEvent
    private static readonly (string name, string[] kinds)[] KindList =
    {
        ("New device", new[] { "new-device" }), ("Went offline", new[] { "offline" }), ("Back online", new[] { "online" }), ("IP changed", new[] { "ip" }),
        ("Port up / down", new[] { "link-up", "link-down" }), ("Service ports", new[] { "services" }), ("Config changed", new[] { "config" }), ("Security", new[] { "security" }),
    };
    public static string KindName(string kind) => KindList.FirstOrDefault(k => k.kinds.Contains(kind)).name ?? kind;

    public ObservableCollection<ChangeGroup> Groups { get; } = new();
    public ObservableCollection<ChangeSubject> Devices { get; } = new() { AllDevices };
    public string[] Kinds { get; } = KindList.Select(k => k.name).Prepend(AllKinds).ToArray();
    public string[] Ranges { get; } = { AllTime, "Today", "Last 7 days", "Last 30 days", "Last 90 days", Custom };

    [ObservableProperty] private ChangeSubject? _device = AllDevices;
    [ObservableProperty] private string _kind = AllKinds;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsCustom))] private string _range = AllTime;
    [ObservableProperty] private DateTime? _from;
    [ObservableProperty] private DateTime? _to;
    [ObservableProperty] private string _search = "";
    [ObservableProperty] private string _countText = "";
    [ObservableProperty] private string _footer = "";
    [ObservableProperty] private string _emptyTitle = "";
    [ObservableProperty] private string _emptyText = "";
    [ObservableProperty] private bool _isEmpty;
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private bool _hasMore;
    [ObservableProperty] private bool _filtered;
    public bool IsCustom => Range == Custom;

    private ChangeTimeline _all = new();
    private string _site = "";
    private int _limit = Page, _run;
    private bool _active, _stale = true, _filling;

    public ChangesViewModel()
    {
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(Stale);
        AppState.Changes.Changed += site => Dispatcher.UIThread.Post(() => { if (AppState.SameSite(site, AppState.CurrentSite)) Stale(); });
        AppState.PageRequested += (page, what, value) => Dispatcher.UIThread.Post(() => { if (page == "changes" && what == "kind") ShowKind(value); });
    }

    /// <summary>Only this kind of change ("" = all), with every other filter off.</summary>
    private void ShowKind(string kind)
    {
        _filling = true;
        Device = AllDevices;
        Range = AllTime;
        Search = "";
        Kind = kind.Length > 0 ? KindName(kind) : AllKinds;
        _filling = false;
        Refilter();
    }

    public override void OnActivated() { _active = true; _ = LoadAsync(); }
    public override void OnDeactivated() => _active = false;
    private void Stale() { _stale = true; if (_active) _ = LoadAsync(); }

    private async Task LoadAsync()
    {
        int run = ++_run;
        var site = AppState.CurrentSite;
        var other = !AppState.SameSite(site, _site);
        if (other || _stale) Busy = true;                                       // coming back to the page looks for news without a word
        if (other) { _all = new(); Groups.Clear(); IsEmpty = false; CountText = Footer = Note = ""; HasMore = false; }
        ChangeTimeline t;
        try { t = await Task.Run(() => AppState.Changes.Read(site)); }
        catch (Exception e) { t = new() { Note = "The changes of this site can't be read: " + e.Message }; }
        if (run != _run) return;
        _site = site;
        _stale = false;
        _all = t;

        var keep = other ? "" : Device?.Id ?? "";
        _filling = true;
        Devices.Clear();
        Devices.Add(AllDevices);
        foreach (var s in t.Subjects) Devices.Add(s);
        Device = Devices.FirstOrDefault(d => d.Id == keep) ?? AllDevices;
        _filling = false;
        Busy = false;
        if (other) _limit = Page;
        Show();
    }

    partial void OnDeviceChanged(ChangeSubject? value) => Refilter();
    partial void OnKindChanged(string value) => Refilter();
    partial void OnSearchChanged(string value) => Refilter();
    partial void OnFromChanged(DateTime? value) => Refilter();
    partial void OnToChanged(DateTime? value) => Refilter();
    partial void OnRangeChanged(string value)
    {
        if (value == Custom && From is null && To is null)
        {
            _filling = true;
            From = DateTime.Today.AddDays(-7);
            To = DateTime.Today;
            _filling = false;
        }
        Refilter();
    }

    private void Refilter() { if (_filling) return; _limit = Page; Show(); }

    /// <summary>First moment of the range and first moment after it.</summary>
    private (DateTime from, DateTime until) Span()
    {
        var today = DateTime.Today;
        if (Range == Custom)
        {
            var (a, b) = (From?.Date ?? DateTime.MinValue, To?.Date ?? DateTime.MaxValue.Date);
            if (a > b) (a, b) = (b, a);
            return (a, b >= DateTime.MaxValue.Date ? DateTime.MaxValue : b.AddDays(1));
        }
        return (Range switch { "Today" => today, "Last 7 days" => today.AddDays(-6), "Last 30 days" => today.AddDays(-29), "Last 90 days" => today.AddDays(-89), _ => DateTime.MinValue }, DateTime.MaxValue);
    }

    private void Show()
    {
        var (from, until) = Span();
        var kinds = KindList.FirstOrDefault(k => k.name == Kind).kinds;
        var words = Search.ToLowerInvariant().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var names = _all.Subjects.ToDictionary(s => s.Id, s => s.Search);
        var id = Device?.Id ?? "";
        bool Matches(ChangeEvent e)
        {
            if (e.When < from || e.When >= until || (kinds is not null && !kinds.Contains(e.Kind)) || (id.Length > 0 && !e.Devices.Contains(id))) return false;
            if (words.Length == 0) return true;
            var text = (e.Title + " " + e.Detail).ToLowerInvariant() + " " + string.Join(" ", e.Devices.Select(d => names.GetValueOrDefault(d, "")));
            return words.All(text.Contains);
        }
        var hits = _all.Events.Where(Matches).ToList();

        Groups.Clear();
        DateTime? day = null;
        foreach (var g in hits.Take(_limit).GroupBy(e => (e.When, e.Source)))
        {
            var d = g.Key.When.Date;
            Groups.Add(new ChangeGroup(g.Key.When, g.Key.Source, g.Select(e => new ChangeVm(e)).ToList(), d == day ? "" : DayText(d)));
            day = d;
        }
        HasMore = hits.Count > _limit;
        Filtered = id.Length > 0 || kinds is not null || Range != AllTime || words.Length > 0;
        CountText = _all.Events.Count == 0 ? "" : (Filtered ? $"{hits.Count} of {_all.Events.Count} changes" : Count(hits.Count)) + (HasMore ? $", newest {_limit} shown" : "");
        Note = _all.Note;
        Footer = !HasMore && _all.FirstScan is { } f && _all.Events.Count > 0 ? $"The timeline starts with the scan of {f:dd.MM.yyyy HH:mm}." : "";
        IsEmpty = Groups.Count == 0 && !Busy;
        (EmptyTitle, EmptyText) =
            _all.Events.Count > 0 ? ("Nothing here", "No change matches this filter.") :
            _all.Scans == 0 ? ("No scans yet", "Changes show up here once the site has two scans to compare.") :
            _all.Scans == 1 ? ("Only one scan so far", $"The scan of {_all.FirstScan:dd.MM.yyyy HH:mm} is the starting point. Changes show up here after the next scan.") :
            ("No changes", $"{_all.Scans} scans compared, the last one of {_all.LastScan:dd.MM.yyyy HH:mm}.");
    }

    private static string Count(int n) => n == 1 ? "1 change" : $"{n} changes";
    private static string DayText(DateTime d)
    {
        var date = d.ToString("dddd, dd.MM.yyyy", CultureInfo.GetCultureInfo("en-GB"));
        return d == DateTime.Today ? "Today, " + d.ToString("dd.MM.yyyy") : d == DateTime.Today.AddDays(-1) ? "Yesterday, " + d.ToString("dd.MM.yyyy") : date;
    }

    [RelayCommand] private void ShowMore() { _limit += Page; Show(); }

    [RelayCommand]
    private void ClearFilters()
    {
        _filling = true;
        (Device, Kind, Range, Search, From, To) = (Devices[0], AllKinds, AllTime, "", null, null);
        _filling = false;
        Refilter();
    }
}
