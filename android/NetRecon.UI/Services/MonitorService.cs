using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Avalonia.Threading;
using NetRecon.UI.Models;

namespace NetRecon.UI.Services;

/// <summary>One recorded re-scan comparison (persisted to &lt;site&gt;/monitor_changes.json, same file as the desktop).</summary>
public sealed class MonitorRun
{
    public DateTime When { get; set; }
    public string Site { get; set; } = "";
    public string Summary { get; set; } = "";
    public int ScoreBefore { get; set; }
    public int ScoreAfter { get; set; }
    public List<ChangeItem> Items { get; set; } = new();

    public static MonitorRun From(ScanDiff d, string site) => new()
    {
        When = d.When, Site = site, Summary = d.Summary, ScoreBefore = d.ScoreBefore, ScoreAfter = d.ScoreAfter,
        Items = d.Items.ToList(),
    };
}

/// <summary>
/// Change-detection monitoring (port of the desktop 0.5.0 MonitorService): re-scans a site on a schedule, diffs it against
/// the previous scan and records new / gone devices, new ports and new findings. On Android the schedule keeps running
/// while the app is open or the "Monitoring" notification is showing (foreground service); a phone that is switched
/// off, off the Wi-Fi, or kills the app skips runs. Devices are matched by MAC where the phone knows it, otherwise by IP.
/// </summary>
public sealed class MonitorService
{
    private DispatcherTimer? _t;
    // created on first use: AppState.Init runs before Avalonia's dispatcher exists on Android
    private DispatcherTimer _timer
    {
        get
        {
            if (_t is null) { _t = new DispatcherTimer { Interval = TimeSpan.FromSeconds(20) }; _t.Tick += (_, _) => Tick(); }
            return _t;
        }
    }
    public List<MonitorRun> History { get; } = new();

    public bool Enabled { get; private set; }
    public string Site { get; private set; } = "";
    public string Profile { get; private set; } = "quick";
    public int IntervalMinutes { get; private set; } = 60;
    public bool Running { get; private set; }
    public DateTime? LastRun { get; private set; }
    public DateTime? NextRun { get; private set; }
    public int Unseen { get; private set; }
    public string Status { get; private set; } = "Monitoring is off.";

    /// <summary>Runs one scan of (site, profile) and returns it; set by the scan page so scans never overlap.</summary>
    public Func<string, string, Task<ScanData?>>? Runner { get; set; }

    public event Action? Changed;

    private static string DataDir => AppState.Platform.DataDir;

    public MonitorService()
    {
        var s = AppState.Settings;
        Enabled = s.MonitorEnabled;
        Site = s.MonitorSite;
        Profile = s.MonitorProfile.Length > 0 ? s.MonitorProfile : "quick";
        IntervalMinutes = s.MonitorIntervalMinutes > 0 ? s.MonitorIntervalMinutes : 60;
    }

    private string OnText => $"Monitoring {Site} every {IntervalMinutes} min.";

    public void Configure(string site, string profile, int intervalMinutes)
    {
        var changed = site.Trim() != Site;
        Site = site.Trim();
        Profile = profile;
        IntervalMinutes = Math.Max(5, intervalMinutes);
        if (changed) LoadHistory();
        Persist();
    }

    public void Start(string site, string profile, int intervalMinutes)
    {
        Configure(site, profile, intervalMinutes);
        Enabled = Site.Length > 0;
        Persist();
        if (!Enabled) { Stop(); return; }
        LoadHistory();
        NextRun = DateTime.Now.AddMinutes(IntervalMinutes);
        Status = OnText;
        _timer.Start();
        try { AppState.Platform.SetMonitoring(true, OnText); } catch { }
        Changed?.Invoke();
    }

    public void Stop()
    {
        Enabled = false;
        _t?.Stop();
        NextRun = null;
        Status = "Monitoring is off.";
        Persist();
        try { AppState.Platform.SetMonitoring(false, ""); } catch { }
        Changed?.Invoke();
    }

    /// <summary>App start: resume the schedule if it was on.</summary>
    public void Init()
    {
        if (Site.Length > 0) LoadHistory();
        if (Enabled && Site.Length > 0)
        {
            NextRun = DateTime.Now.AddMinutes(Math.Min(IntervalMinutes, 5));
            Status = OnText;
            _timer.Start();
            try { AppState.Platform.SetMonitoring(true, OnText); } catch { }
        }
    }

    public void MarkSeen() { if (Unseen == 0) return; Unseen = 0; Changed?.Invoke(); }

    private void Tick()
    {
        if (!Enabled || Running || NextRun is null) return;
        if (DateTime.Now >= NextRun.Value) _ = RunNowAsync();
    }

    public async Task RunNowAsync()
    {
        if (Running || Site.Length == 0 || Runner is null) return;
        Running = true;
        Status = $"Re-scanning {Site}…";
        Changed?.Invoke();
        try
        {
            var prevFolder = ScanStore.ScanFolders(DataDir, Site).FirstOrDefault();
            var cur = await Runner(Site, Profile);
            LastRun = DateTime.Now;
            NextRun = Enabled ? DateTime.Now.AddMinutes(IntervalMinutes) : null;
            if (cur is null) Status = "Re-scan didn't run (another scan is busy, or no Wi-Fi). Will retry at the next run.";
            else if (prevFolder is null || string.Equals(prevFolder, cur.Folder, StringComparison.Ordinal))
                Status = $"First scan recorded at {LastRun:HH:mm}. Changes show from the next run.";
            else
            {
                var diff = ScanDiff.Compare(ScanData.Load(prevFolder), cur);
                Record(diff);
                Status = diff.HasChanges ? $"{diff.Summary} at {LastRun:HH:mm}." : $"No changes at {LastRun:HH:mm}.";
                if (diff.Items.Any(i => !i.Positive))
                    try { AppState.Platform.Notify($"NetRecon: changes on {Site}", diff.Summary); } catch { }
            }
        }
        catch (Exception e) { Status = "Monitor error: " + e.Message; }
        finally
        {
            Running = false;
            if (Enabled) try { AppState.Platform.SetMonitoring(true, OnText + (LastRun is { } l ? $" Last run {l:HH:mm}." : "")); } catch { }
            Changed?.Invoke();
        }
    }

    /// <summary>Diff the two most recent scans of the site without scanning.</summary>
    public void CompareLatest()
    {
        if (Site.Length == 0) { Status = "Pick a site first."; Changed?.Invoke(); return; }
        var folders = ScanStore.ScanFolders(DataDir, Site).Take(2).ToList();
        if (folders.Count < 2) { Status = "Need at least two scans of this site to compare."; Changed?.Invoke(); return; }
        try
        {
            var diff = ScanDiff.Compare(ScanData.Load(folders[1]), ScanData.Load(folders[0]));
            Record(diff);
            Status = diff.HasChanges ? $"Compared the last two scans: {diff.Summary}." : "No changes between the last two scans.";
        }
        catch (Exception e) { Status = "Compare error: " + e.Message; }
        Changed?.Invoke();
    }

    public void ClearHistory()
    {
        History.Clear(); Unseen = 0; SaveHistory(); Changed?.Invoke();
    }

    private void Record(ScanDiff diff)
    {
        if (!diff.HasChanges) return;
        if (History.FirstOrDefault() is { } top && top.When == diff.When && top.Summary == diff.Summary) return;
        History.Insert(0, MonitorRun.From(diff, Site));
        Unseen += diff.Items.Count;
        if (History.Count > 300) History.RemoveRange(300, History.Count - 300);
        SaveHistory();
    }

    private string HistoryPath => Path.Combine(ScanStore.SiteFolder(DataDir, Site), "monitor_changes.json");

    public void LoadHistory()
    {
        History.Clear();
        try
        {
            if (Site.Length > 0 && File.Exists(HistoryPath))
            {
                var list = JsonSerializer.Deserialize<List<MonitorRun>>(File.ReadAllText(HistoryPath));
                if (list is not null) History.AddRange(list.OrderByDescending(r => r.When));
            }
        }
        catch { }
        Changed?.Invoke();
    }

    private void SaveHistory()
    {
        try
        {
            Directory.CreateDirectory(ScanStore.SiteFolder(DataDir, Site));
            File.WriteAllText(HistoryPath, JsonSerializer.Serialize(History));
        }
        catch { }
    }

    private void Persist()
    {
        var s = AppState.Settings;
        s.MonitorEnabled = Enabled;
        s.MonitorSite = Site;
        s.MonitorProfile = Profile;
        s.MonitorIntervalMinutes = IntervalMinutes;
        AppState.SaveSettings();
    }
}
