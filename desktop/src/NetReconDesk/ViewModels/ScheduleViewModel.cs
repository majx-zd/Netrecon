using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

/// <summary>A choice in a list: what is saved and what is shown.</summary>
public sealed record Choice(string Key, string Text)
{
    public override string ToString() => Text;
}

public sealed partial class DayChip : ObservableObject
{
    public DayChip(DayOfWeek day) => Day = day;
    public DayOfWeek Day { get; }
    public string Name => ScanSchedule.ShortDay(Day);
    [ObservableProperty] private bool _isOn;
}

public sealed partial class ScheduleRow : ObservableObject
{
    private readonly ScheduleViewModel _owner;
    public ScheduleRow(ScanSchedule s, ScheduleViewModel owner) { S = s; _owner = owner; }
    public ScanSchedule S { get; }
    public string Site => S.Site;
    public string What => $"{S.WhenText}  ·  {S.Profile} scan";
    public string Mail => S.EmailWhen switch
    {
        "always" => "Emails every report to " + To,
        "changes" => "Emails when something changed to " + To,
        _ => S.Formats.Count > 0 ? "Report saved, no email" : "No report",
    };
    private string To => S.Recipients.Trim().Length > 0 ? S.Recipients.Trim() : AppState.Settings.Mail.To is { Length: > 0 } t ? t : "(no recipient yet)";
    public string Next => !S.Enabled ? "off" : S.NextRun is { } n ? "next " + n.ToString(n.Date == DateTime.Today ? "HH:mm" : "dd.MM. HH:mm") : "";
    public bool Enabled
    {
        get => S.Enabled;
        set { if (value != S.Enabled) AppState.Schedule.SetEnabled(S, value); }
    }
    [ObservableProperty] private bool _confirmDelete;
    [RelayCommand] private void RunNow() => _owner.Run(S);
    [RelayCommand] private void Edit() => _owner.Edit(S);
    [RelayCommand] private void Delete() { if (ConfirmDelete) _owner.Remove(S); else ConfirmDelete = true; }
}

public sealed partial class ScheduleRunRow : ObservableObject
{
    public ScheduleRunRow(ScheduleRun r) => R = r;
    public ScheduleRun R { get; }
    public string When => R.Started.ToString("dd.MM.yyyy HH:mm") + (R.Repeats > 1 ? $"  ({R.Repeats}×)" : "");
    public string Plan => (R.Manual ? "Run now" : R.Plan) + (R.Finished is { } f && R.Status is "ok" or "warning" ? $"  ·  took {Took(f - R.Started)}" : "");
    private static string Took(TimeSpan t) => t.TotalMinutes < 1 ? $"{Math.Max(1, (int)t.TotalSeconds)} s" : t.TotalHours < 1 ? $"{(int)t.TotalMinutes} min" : $"{(int)t.TotalHours} h {t.Minutes} min";
    public string Tag => R.Status switch { "ok" => "DONE", "warning" => "CHECK", _ => R.Status.ToUpperInvariant() };
    public IBrush Brush => Palette.Brush(R.Status switch
    {
        "ok" => Palette.Green, "running" => Palette.Blue, "failed" => Palette.Red, "warning" or "interrupted" => Palette.Yellow, _ => Palette.Muted,
    });
    public bool HasReport => R.Reports.Any(File.Exists);
    public bool CanSend => R.EmailFailed && R.MailSubject.Length > 0;
    public bool HasScan => R.ScanFolder.Length > 0 && File.Exists(Path.Combine(R.ScanFolder, "scan.json"));

    [RelayCommand] private void OpenReport() { if (R.Reports.FirstOrDefault(File.Exists) is { } p) ViewModelBase.OpenPath(p); }
    [RelayCommand]
    private async System.Threading.Tasks.Task OpenScan()
    {
        try { if (await AppState.OpenScanAsync(ScanData.Load(R.ScanFolder))) AppState.Navigate("overview"); } catch { }
    }
    [RelayCommand] private System.Threading.Tasks.Task SendAgain() => AppState.Schedule.MailAsync(R, byHand: true);
}

/// <summary>Schedule page: which sites are scanned when, what happens with the report, and the log of past runs.</summary>
public partial class ScheduleViewModel : ViewModelBase
{
    private readonly ScheduleService _s = AppState.Schedule;

    public ObservableCollection<ScheduleRow> Schedules { get; } = new();
    public ObservableCollection<ScheduleRunRow> Runs { get; } = new();
    public ObservableCollection<string> Sites { get; } = new();
    public string[] Profiles { get; } = { "quick", "standard", "deep" };
    public Choice[] Repeats { get; } = { new("interval", "Every few hours"), new("daily", "Every day"), new("weekly", "On chosen weekdays") };
    public Choice[] ReportKinds { get; } = { new("summary", "Summary: score, top actions, what changed"), new("full", "Full: also every device and finding") };
    public Choice[] EmailModes { get; } = { new("never", "Don't email"), new("always", "After every scan"), new("changes", "Only when something changed") };
    public DayChip[] Days { get; } = Enumerable.Range(1, 7).Select(i => new DayChip((DayOfWeek)(i % 7))).ToArray();

    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private bool _running;
    [ObservableProperty] private bool _hasSchedules;
    [ObservableProperty] private bool _hasRuns;
    [ObservableProperty] private bool _confirmClear;

    // the form
    [ObservableProperty] private bool _editing;
    [ObservableProperty] private string _formTitle = "";
    [ObservableProperty] private string _formError = "";
    [ObservableProperty] private string? _site;
    [ObservableProperty] private string _profile = "standard";
    [ObservableProperty] private bool _audit = true;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsInterval), nameof(IsWeekly), nameof(HasTime))] private Choice? _repeat;
    [ObservableProperty] private decimal? _everyHours = 1;
    [ObservableProperty] private TimeSpan? _time = TimeSpan.FromHours(7);
    [ObservableProperty] private bool _catchUp = true;
    [ObservableProperty] private bool _checkNetwork = true;
    [ObservableProperty] private Choice? _reportKind;
    [ObservableProperty] private bool _pdf = true;
    [ObservableProperty] private bool _xlsx;
    [ObservableProperty] private bool _docx;
    [ObservableProperty] private bool _txt;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(WantsMail), nameof(MailMissing))] private Choice? _emailWhen;
    [ObservableProperty] private string _recipients = "";
    private ScanSchedule? _edited;

    public bool IsInterval => Repeat?.Key == "interval";
    public bool IsWeekly => Repeat?.Key == "weekly";
    public bool HasTime => !IsInterval;
    public bool WantsMail => EmailWhen is { Key: not "never" };
    public bool MailMissing => WantsMail && !AppState.Settings.Mail.IsSet;
    public string DefaultRecipients => AppState.Settings.Mail.To is { Length: > 0 } t ? $"{t} (default)" : "name@example.com";

    public ScheduleViewModel()
    {
        _s.Changed += () => Dispatcher.UIThread.Post(Refresh);
        Refresh();
    }

    public override void OnActivated()
    {
        _s.MarkSeen();
        ConfirmClear = false;
        Note = "";
        OnPropertyChanged(nameof(MailMissing));
        OnPropertyChanged(nameof(DefaultRecipients));
        Refresh();
    }

    private string _shown = "";
    public ProgressState Progress => _s.Progress;

    private void Refresh()
    {
        Status = _s.Status;
        Running = _s.Running;
        // the status line changes many times during a scan: rebuild the lists only when they did
        var key = string.Join("|", _s.Schedules.Select(s => $"{s.Id}{s.Site}{s.Enabled}{s.NextRun}{s.WhenText}{s.Profile}{s.EmailWhen}{s.Recipients}{s.Formats.Count}")) + AppState.Settings.Mail.To +
                  "#" + string.Join("|", _s.Runs.Select(r => $"{r.Started.Ticks}{r.Status}{r.Message}{r.Email}{r.Repeats}"));
        if (key == _shown) return;
        _shown = key;
        Schedules.Clear();
        foreach (var s in _s.Schedules.OrderBy(s => s.Site, StringComparer.OrdinalIgnoreCase)) Schedules.Add(new ScheduleRow(s, this));
        HasSchedules = Schedules.Count > 0;
        Runs.Clear();
        foreach (var r in _s.Runs.Take(100)) Runs.Add(new ScheduleRunRow(r));
        HasRuns = Runs.Count > 0;
    }

    // ------------------------------------------------------------------ list

    public void Run(ScanSchedule s) => Note = _s.RunNow(s) ?? "";

    public void Remove(ScanSchedule s) { if (_edited?.Id == s.Id) Editing = false; _s.Delete(s); }

    [RelayCommand] private void StopRun() => _s.Stop();

    [RelayCommand]
    private void ClearLog()
    {
        if (!ConfirmClear) { ConfirmClear = true; return; }
        ConfirmClear = false;
        _s.ClearRuns();
    }

    [RelayCommand] private void GoSettings() => AppState.Navigate("settings");

    // ------------------------------------------------------------------ form

    [RelayCommand]
    private void Add()
    {
        Open(new ScanSchedule { Site = AppState.CurrentSite, EmailWhen = AppState.Settings.Mail.IsSet ? "always" : "never" }, "New schedule");
        if (Sites.Count == 0) FormError = "Add a site first (Sites page).";
    }

    public void Edit(ScanSchedule s) => Open(s, $"Edit schedule: {s.Site}");

    private void Open(ScanSchedule s, string title)
    {
        _edited = s;
        FormTitle = title;
        FormError = "";
        Site = null;
        Sites.Clear();
        foreach (var n in AppState.Sites.SiteNames()) Sites.Add(n);
        Site = Sites.FirstOrDefault(n => AppState.SameSite(n, s.Site));
        Profile = s.Profile;
        Audit = s.Audit;
        Repeat = Repeats.First(c => c.Key == s.Repeat);
        EveryHours = s.EveryHours;
        Time = TimeSpan.FromMinutes(s.MinuteOfDay);
        foreach (var d in Days) d.IsOn = s.Days.Contains(d.Day);
        CatchUp = s.CatchUp;
        CheckNetwork = s.CheckNetwork;
        ReportKind = ReportKinds.First(c => c.Key == s.ReportKind);
        Pdf = s.Formats.Contains("pdf"); Xlsx = s.Formats.Contains("xlsx"); Docx = s.Formats.Contains("docx"); Txt = s.Formats.Contains("txt");
        EmailWhen = EmailModes.First(c => c.Key == s.EmailWhen);
        Recipients = s.Recipients;
        Editing = true;
    }

    [RelayCommand] private void Cancel() => Editing = false;

    [RelayCommand]
    private void Save()
    {
        FormError = "";
        if (string.IsNullOrEmpty(Site)) { FormError = "Pick a site."; return; }
        var days = Days.Where(d => d.IsOn).Select(d => d.Day).ToList();
        if (IsWeekly && days.Count == 0) { FormError = "Pick at least one weekday."; return; }
        if (HasTime && Time is null) { FormError = "Pick a time."; return; }
        var to = MailService.ParseRecipients(Recipients ?? "", out var bad);
        if (WantsMail && bad.Length > 0) { FormError = bad; return; }
        if (WantsMail && to.Count == 0 && AppState.Settings.Mail.To.Length == 0) { FormError = "Enter who gets the email."; return; }
        var formats = new List<string>();
        if (Pdf) formats.Add("pdf");
        if (Xlsx) formats.Add("xlsx");
        if (Docx) formats.Add("docx");
        if (Txt) formats.Add("txt");
        _s.Save(new ScanSchedule
        {
            Id = _edited!.Id, Enabled = _edited.Enabled, Site = Site, Profile = Profile, Audit = Audit, Repeat = Repeat!.Key,
            EveryHours = (int)(EveryHours ?? 1), MinuteOfDay = (int)(Time ?? TimeSpan.Zero).TotalMinutes, Days = days, CatchUp = CatchUp, CheckNetwork = CheckNetwork,
            ReportKind = ReportKind!.Key, Formats = formats, EmailWhen = EmailWhen!.Key, Recipients = bad.Length > 0 ? "" : string.Join(", ", to),
        });
        Editing = false;
    }
}
