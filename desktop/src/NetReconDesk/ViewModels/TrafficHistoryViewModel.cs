using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Controls;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Tools;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>A device with a history: being recorded, paused, or only its files are left (site folder from another PC).</summary>
public sealed partial class HistoryDevice : ObservableObject
{
    private readonly TrafficHistoryViewModel _owner;
    public HistoryDevice(string id, string title, TrafficWatch? watch, TrafficHistoryViewModel owner) { Id = id; Title = title; Watch = watch; _owner = owner; }
    public string Id { get; }
    public string Title { get; }
    public TrafficWatch? Watch { get; }
    private TrafficRecorder.Session? Session => Watch is null ? null : AppState.Traffic.SessionOf(Watch);
    public bool CanRecord => Watch is not null;
    public string Status => Watch is null ? "Not recorded on this PC." : !Watch.Enabled ? "Paused." : Session?.Status ?? (AppState.Traffic.Elsewhere ? "Recorded by another open NetRecon window." : "Starting…");
    public IBrush Dot => Palette.Brush(Session is not { } s ? Palette.Idle : s.Problem ? Palette.Yellow : Palette.Green);
    public bool WrongNetwork => Session?.WrongNetwork == true;
    public bool Enabled { get => Watch?.Enabled == true; set { if (Watch is { } w && value != w.Enabled) AppState.Traffic.SetEnabled(w, value); } }
    [ObservableProperty] private bool _confirmDelete;
    [RelayCommand] private void RecordAnyway() { if (Watch is { } w) AppState.Traffic.IgnoreNetwork(w); }
    [RelayCommand] private void Delete() { if (ConfirmDelete) _owner.Remove(this); else ConfirmDelete = true; }
    public void Refresh() => OnPropertyChanged("");
}

public sealed class HistoryRow
{
    public HistoryRow(PortSeries s, double? change) { S = s; Change = change; }
    public PortSeries S { get; }
    /// <summary>Change of the average rate against the period before, 0.2 = 20% more. Null = not enough recorded to tell.</summary>
    public double? Change { get; }
    public string Name => S.Info.Name;
    public string Note => S.Info.Note;
    public string Speed => TrafficText.Speed(S.Info.SpeedMbps);
    public string TotalIn => TrafficText.Bytes(S.Total.In);
    public string TotalOut => TrafficText.Bytes(S.Total.Out);
    public string PeakIn => TrafficText.Rate(S.Total.PeakIn);
    public string PeakOut => TrafficText.Rate(S.Total.PeakOut);
    public string ChangeText => Change is not { } c ? "–" : Math.Abs(c) < 0.005 ? "0%" : c >= 10 ? $"×{c + 1:0}" : $"{(c > 0 ? "+" : "−")}{Math.Abs(c):0%}";
}

/// <summary>Recorded bandwidth of the site's devices over a day, a week or a month.</summary>
public partial class TrafficHistoryViewModel : ViewModelBase
{
    private sealed record Period(string Name, TimeSpan Length, TimeSpan Slot);
    // each about 300 points; the charts are averages over one slot
    private static readonly Period[] All =
    {
        new("day", TimeSpan.FromDays(1), TimeSpan.FromMinutes(5)), new("week", TimeSpan.FromDays(7), TimeSpan.FromMinutes(30)), new("month", TimeSpan.FromDays(30), TimeSpan.FromHours(2)),
    };

    public ObservableCollection<HistoryDevice> Devices { get; } = new();
    public ObservableCollection<TrafficDevice> Choices { get; } = new();
    public ObservableCollection<HistoryRow> Rows { get; } = new();
    public string[] Lines { get; } = { "Average", "Peaks" };

    [ObservableProperty] private HistoryDevice? _device;
    [ObservableProperty] private TrafficDevice? _choice;
    [ObservableProperty] private string _host = "";
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private bool _hasDevices;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsDay), nameof(IsWeek), nameof(IsMonth))] private int _view;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanForward))] private int _back;
    [ObservableProperty] private bool _canBack;
    [ObservableProperty] private string _range = "";
    [ObservableProperty] private bool _showVirtual;
    [ObservableProperty] private bool _busiestFirst = true;
    [ObservableProperty] private string _line = "Average";
    [ObservableProperty] private HistoryRow? _selected;
    [ObservableProperty] private bool _hasRows;
    [ObservableProperty] private string _emptyText = "";
    [ObservableProperty] private ChartData? _data;
    [ObservableProperty] private string _title = "Bandwidth";
    [ObservableProperty] private string _detail = "";
    [ObservableProperty] private string _changeHint = "";

    private bool _visible, _filling;
    private int _loadNo;
    private List<HistoryRow> _loaded = new();
    private DateTime _from, _to;
    private string _selectedId = "";

    public bool IsDay { get => View == 0; set { if (value) View = 0; } }
    public bool IsWeek { get => View == 1; set { if (value) View = 1; } }
    public bool IsMonth { get => View == 2; set { if (value) View = 2; } }
    public bool CanForward => Back > 0;
    public bool AskHost => Choice?.Kind == "other";

    public TrafficHistoryViewModel()
    {
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(() => { Note = ""; Back = 0; Fill(); });
        AppState.CurrentScanChanged += _ => Dispatcher.UIThread.Post(FillChoices);
        VendorService.Changed += () => Dispatcher.UIThread.Post(FillChoices);
        AppState.Traffic.Changed += Fill;
        AppState.Traffic.Recorded += w => { if (_visible && Back == 0 && Device?.Watch == w) Load(); };
        Fill();
    }

    public void Show(bool visible)
    {
        if (visible == _visible) return;
        _visible = visible;
        if (visible) { Fill(); Load(); }
    }

    private void FillChoices()
    {
        var have = Devices.Where(d => d.Watch is not null).Select(d => d.Id).ToHashSet();
        var list = TrafficDevice.ListFor(AppState.CurrentSite).Where(d => d.Kind == "other" || !have.Contains(WatchFor(d, d.Host).FolderId)).ToList();
        if (list.Select(d => d.Key + d.Title).SequenceEqual(Choices.Select(d => d.Key + d.Title))) return;
        var keep = Choice?.Key;
        Choices.Clear();
        foreach (var d in list) Choices.Add(d);
        Choice = Choices.FirstOrDefault(d => d.Key == keep) ?? Choices.FirstOrDefault(d => d.Kind == "mikrotik") ?? Choices[0];
    }

    private void Fill()
    {
        var site = AppState.CurrentSite;
        var list = AppState.Traffic.Watches.Where(w => AppState.SameSite(w.Site, site)).Select(w => (Id: w.FolderId, w.Title, Watch: (TrafficWatch?)w)).ToList();
        try { list.AddRange(TrafficStore.Devices(site).Where(d => list.All(x => x.Id != d.Id)).Select(d => (d.Id, d.Title, (TrafficWatch?)null)).ToList()); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        if (list.Select(d => (d.Id, d.Watch)).SequenceEqual(Devices.Select(d => (d.Id, d.Watch)))) { foreach (var d in Devices) d.Refresh(); }
        else
        {
            var keep = Device?.Id;
            _filling = true;
            Devices.Clear();
            foreach (var (id, title, watch) in list) Devices.Add(new HistoryDevice(id, title, watch, this));
            _filling = false;
            Device = Devices.FirstOrDefault(d => d.Id == keep) ?? Devices.FirstOrDefault();
            if (Device is null) Load();
        }
        HasDevices = Devices.Count > 0;
        FillChoices();
    }

    // ------------------------------------------------------------------ recording

    private static TrafficWatch WatchFor(TrafficDevice d, string host) => new()
    {
        Site = AppState.CurrentSite, Kind = d.Kind == "other" ? "snmp" : d.Kind, Host = d.Kind == "pc" ? "" : host.Trim(), AccountId = d.Account?.Id ?? "",
        Title = d.Kind switch { "pc" => $"This PC ({Environment.MachineName})", "other" => host.Trim(), _ => d.Title.Split("  ·  ")[0] },
    };

    [RelayCommand] private void Add() { if (Choice is { } d) Record(d, d.Kind == "other" ? Host : d.Host); }

    public void Record(TrafficDevice d, string host)
    {
        Note = "";
        if (d.Kind != "other") host = d.Host;
        if (AppState.CurrentSite.Length == 0) { Note = "The history is saved per site. Add a site on the Sites page first."; return; }
        if (d.Kind == "other" && host.Trim().Length == 0) { Note = "Type the address of the device."; return; }
        var w = WatchFor(d, host);
        try { w = AppState.Traffic.Add(w); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Note = "The site folder can't be written: " + e.Message; return; }
        Host = "";
        Fill();
        Device = Devices.FirstOrDefault(x => x.Watch == w) ?? Device;
    }

    internal void Remove(HistoryDevice d)
    {
        try
        {
            if (d.Watch is { } w) AppState.Traffic.Remove(w); else TrafficStore.Delete(AppState.CurrentSite, d.Id);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Note = "Not everything could be deleted: " + e.Message; }
        Fill();
    }

    // ------------------------------------------------------------------ what is shown

    partial void OnChoiceChanged(TrafficDevice? value) => OnPropertyChanged(nameof(AskHost));
    partial void OnDeviceChanged(HistoryDevice? value) { if (_filling) return; _selectedId = ""; if (Back != 0) Back = 0; else Load(); }
    partial void OnViewChanged(int value) { if (Back != 0) Back = 0; else Load(); }
    partial void OnBackChanged(int value) => Load();
    partial void OnShowVirtualChanged(bool value) => ShowRows();
    partial void OnBusiestFirstChanged(bool value) => ShowRows();
    partial void OnLineChanged(string value) => ShowChart();
    partial void OnSelectedChanged(HistoryRow? value) { if (_filling) return; if (value is not null) _selectedId = value.S.Info.Id; ShowChart(); }

    [RelayCommand] private void Earlier() { if (CanBack) Back++; }
    [RelayCommand] private void Later() { if (Back > 0) Back--; }

    private async void Load()
    {
        int no = ++_loadNo;
        if (!_visible) return;
        var p = All[View];
        var now = DateTime.UtcNow;
        var to = new DateTime((now.Ticks / p.Slot.Ticks + 1) * p.Slot.Ticks, DateTimeKind.Utc) - p.Length * Back;
        var from = to - p.Length;
        Range = $"{Local(from, "d MMM yyyy HH:mm")}  to  {(Back == 0 ? "now" : Local(to, "d MMM yyyy HH:mm"))}";
        if (Device is not { } dev) { _loaded = new(); CanBack = false; ShowRows(); return; }
        var site = AppState.CurrentSite;
        var pending = AppState.Traffic.Pending(site, dev.Id);
        try
        {
            var (rows, first) = await Task.Run(() =>
            {
                var cur = TrafficStore.Load(site, dev.Id, from, to, p.Slot, pending);
                var before = TrafficStore.Load(site, dev.Id, from - p.Length, from, p.Length, pending).ToDictionary(x => x.Info.Id);
                return (cur.Select(x => new HistoryRow(x, Compare(x, before.GetValueOrDefault(x.Info.Id), p.Length))).ToList(), TrafficStore.First(site, dev.Id));
            });
            if (no != _loadNo) return;
            _loaded = rows;
            CanBack = first < from;
            EmptyText = Back > 0 ? "Nothing was recorded in this period." : first is not null ? $"Nothing was recorded in the last {p.Name}." : "The first values show up here a minute or two after the recording starts.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (no != _loadNo) return;
            _loaded = new();
            CanBack = false;
            EmptyText = "The history can't be read: " + e.Message;
        }
        (_from, _to) = (from, to);
        ChangeHint = $"Average rate compared with the {p.Name} before. Shown when at least half of both was recorded.";
        ShowRows();
    }

    /// <summary>Average rates are compared, not totals, so a stretch in which NetRecon was closed does not look like less traffic.</summary>
    internal static double? Compare(PortSeries now, PortSeries? before, TimeSpan length)
    {
        double half = length.TotalSeconds / 2;
        if (before is null || now.Total.Seconds < half || before.Total.Seconds < half) return null;
        double a = before.AverageIn + before.AverageOut, b = now.AverageIn + now.AverageOut;
        return a < 1 ? b < 1 ? 0 : null : b / a - 1;
    }

    private void ShowRows()
    {
        IEnumerable<HistoryRow> want = _loaded.Where(r => ShowVirtual || r.S.Info.Physical);
        want = BusiestFirst ? want.OrderByDescending(r => r.S.Total.In + r.S.Total.Out) : want.OrderBy(r => NaturalKey(r.Name), StringComparer.OrdinalIgnoreCase);
        _filling = true;
        Rows.Clear();
        foreach (var r in want) Rows.Add(r);
        HasRows = Rows.Count > 0;
        Selected = Rows.FirstOrDefault(r => r.S.Info.Id == _selectedId) ?? Rows.FirstOrDefault();
        _filling = false;
        if (Device is null) EmptyText = "Pick a device on the left and press Record. Its traffic is then kept in the background while NetRecon is open.";
        else if (!HasRows && _loaded.Count > 0) EmptyText = "Only virtual ports were recorded. Tick Virtual ports to see them.";
        ShowChart();
    }

    /// <summary>ether2 before ether10.</summary>
    private static string NaturalKey(string s) => System.Text.RegularExpressions.Regex.Replace(s, @"\d+", m => m.Value.PadLeft(8, '0'));

    private static string Local(DateTime utc, string format) => utc.ToLocalTime().ToString(format, CultureInfo.InvariantCulture);

    private void ShowChart()
    {
        if (Selected?.S is not { } s) { Data = null; Detail = ""; Title = "Bandwidth"; return; }
        var p = All[View];
        bool peaks = Line == "Peaks";
        var points = new List<(DateTime, double, double)>();
        for (int i = 0; i < s.Slots.Length; i++)
        {
            var t = _from + p.Slot * (i + 0.5);
            points.Add(s.Slots[i] is not { } x ? (t, double.NaN, double.NaN) : peaks ? (t, x.PeakIn, x.PeakOut) : (t, x.In * 8 / x.Seconds, x.Out * 8 / x.Seconds));
        }
        Data = new ChartData(points, peaks ? "Peak in" : "In", peaks ? "Peak out" : "Out", _to - _from, _to, TrafficText.Rate)
        {
            MinTop = 10_000, Ticks = Ticks(_from, _to, View),
            TimeText = t => $"{Local(t - p.Slot / 2, "ddd d MMM HH:mm")} – {Local(t + p.Slot / 2, "HH:mm")}",
        };
        Title = "Bandwidth: " + s.Info.Name + (s.Info.Note.Length > 0 ? $" ({s.Info.Note})" : "");
        string Side(string name, double avg, double p95, double peak) =>
            $"{name}: average {TrafficText.Rate(avg)}{(s.Info.SpeedMbps > 0 ? $" ({avg / s.Info.SpeedMbps / 1e4:0.#}% of {TrafficText.Speed(s.Info.SpeedMbps)})" : "")}, 95% of the time below {TrafficText.Rate(p95)}, peak {TrafficText.Rate(peak)}";
        Detail = Side("In", s.AverageIn, s.P95In, s.Total.PeakIn) + "\n" + Side("Out", s.AverageOut, s.P95Out, s.Total.PeakOut) + $"\nRecorded {Math.Min(1, s.Total.Seconds / (_to - _from).TotalSeconds):0%} of this {p.Name}. Peaks are averages over about one minute.";
    }

    /// <summary>Day: every 4 hours, week: every midnight, month: every 5th midnight, in local time.</summary>
    internal static List<(DateTime, string)> Ticks(DateTime from, DateTime to, int view)
    {
        var res = new List<(DateTime, string)>();
        for (var day = from.ToLocalTime().Date; ; day = day.AddDays(1))
        {
            if (day.ToUniversalTime() > to) return res;
            if (view == 2 && (day - DateTime.UnixEpoch).Days % 5 != 0) continue;
            for (int h = 0; h < (view == 0 ? 24 : 1); h += 4)
            {
                var t = day.AddHours(h);
                var utc = t.ToUniversalTime();
                if (utc >= from && utc <= to) res.Add((utc, t.ToString(view == 0 && h > 0 ? "HH:mm" : view == 2 ? "d MMM" : "ddd d MMM", CultureInfo.InvariantCulture)));
            }
        }
    }
}
