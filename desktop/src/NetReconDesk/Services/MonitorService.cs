using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Avalonia.Threading;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>One recorded re-scan comparison (persisted to &lt;site&gt;\monitor_changes.json).</summary>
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
/// Change-detection monitoring: on a schedule, re-scans a site with the engine, diffs the result against the previous
/// scan, and records new / vanished devices, newly open ports and new findings. Scans only run while the app is open and
/// only on Windows (the engine is the Windows exe); the change history is read from disk and survives restarts.
/// </summary>
public sealed class MonitorService
{
    private readonly DispatcherTimer _timer;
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

    public event Action? Changed;

    public MonitorService()
    {
        var s = AppState.Settings;
        Enabled = s.MonitorEnabled;
        Site = s.MonitorSite;
        Profile = s.MonitorProfile.Length > 0 ? s.MonitorProfile : "quick";
        IntervalMinutes = s.MonitorIntervalMinutes > 0 ? s.MonitorIntervalMinutes : 60;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(20) };
        _timer.Tick += (_, _) => Tick();
    }

    /// <summary>Set site/profile/interval without enabling the schedule (for Run now / Compare).</summary>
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
        Site = site.Trim();
        Profile = profile;
        IntervalMinutes = Math.Max(5, intervalMinutes);
        Enabled = Site.Length > 0;
        Persist();
        if (Enabled)
        {
            LoadHistory();
            NextRun = DateTime.Now.AddMinutes(IntervalMinutes);
            Status = EngineService.IsWindows ? $"Monitoring {Site} every {IntervalMinutes} min." : "Monitoring is Windows-only (needs the engine exe).";
            _timer.Start();
        }
        else Stop();
        Changed?.Invoke();
    }

    public void Stop()
    {
        Enabled = false;
        _timer.Stop();
        NextRun = null;
        Status = "Monitoring is off.";
        Persist();
        Changed?.Invoke();
    }

    public void Init()
    {
        if (Site.Length > 0) LoadHistory();
        if (Enabled && Site.Length > 0)
        {
            NextRun = DateTime.Now.AddMinutes(IntervalMinutes);
            Status = EngineService.IsWindows ? $"Monitoring {Site} every {IntervalMinutes} min." : "Monitoring is Windows-only (needs the engine exe).";
            _timer.Start();
        }
    }

    public void MarkSeen() { Unseen = 0; Changed?.Invoke(); }

    private void Tick()
    {
        if (!Enabled || Running || NextRun is null) return;
        if (AppState.Schedule.Running) return;   // tried again at the next tick
        if (DateTime.Now >= NextRun.Value) _ = RunNowAsync();
    }

    public ProgressState Progress { get; } = new();

    /// <summary>Run one re-scan now and diff it against the previous scan of the site.</summary>
    public async Task RunNowAsync()
    {
        if (Running || Site.Length == 0) return;
        if (AppState.Schedule.BusyText is { } busy) { Status = busy; Changed?.Invoke(); return; }
        bool remote = Vendors.VendorService.IsRemote(Site);
        if (!remote && !EngineService.IsWindows) { Status = "Scanning is Windows-only. Use \"Compare last two scans\" to diff existing scans."; Changed?.Invoke(); return; }
        Running = true;
        var step = Progress.Begin();
        Status = $"Re-scanning {Site}…";
        Changed?.Invoke();
        try
        {
            if (remote) { await RunRemoteAsync(step); return; }
            var site = Site;   // the page can switch sites while the scan runs
            var prevFolder = PreviousScan(remote: false);
            var outDir = AppState.Sites.NewScanFolder(site);
            Directory.CreateDirectory(outDir);
            var args = BuildArgs(outDir);
            var proc = AppState.Engine.Start(args, AppState.Sites.SiteFolder(Site), Vendors.VendorService.SnmpV3Env(Site));
            proc.LineReceived += l => { if (l.Text.Length > 0 && l.Level != LogLevel.Plain) Dispatcher.UIThread.Post(() => { Status = $"Re-scanning {Site}: " + (l.Text.Length > 80 ? l.Text[..80] + "…" : l.Text); Changed?.Invoke(); }); };
            proc.Progressed += d => step(new(d));
            await proc.WaitAsync();
            LastRun = DateTime.Now;
            NextRun = DateTime.Now.AddMinutes(IntervalMinutes);
            if (File.Exists(Path.Combine(outDir, "scan.json")))
            {
                var cur = ScanData.Load(outDir);
                AppState.Alerts.OnNewScan(site, cur);
                // show the fresh scan in the dashboard if we're looking at this site
                Dispatcher.UIThread.Post(() => { if (AppState.SameSite(AppState.CurrentSite, cur.Site)) AppState.CurrentScan = cur; });
                if (prevFolder is not null)
                {
                    var diff = ScanDiff.Compare(ScanData.Load(prevFolder), cur);
                    Record(diff);
                    Status = diff.HasChanges ? $"{diff.Summary} at {LastRun:HH:mm}." : $"No changes at {LastRun:HH:mm}.";
                }
                else Status = $"First scan recorded at {LastRun:HH:mm}. Changes show from the next run.";
            }
            else Status = "Re-scan failed (no scan.json written).";
        }
        catch (Exception e) { Status = "Monitor error: " + e.Message; }
        finally { Running = false; Progress.End(); Changed?.Invoke(); }
    }

    /// <summary>Newest scan made the same way: a scan from this PC and a read through the router see different things.</summary>
    private string? PreviousScan(bool remote) =>
        AppState.Sites.ScanFolders(Site).FirstOrDefault(f => { try { return ScanData.Load(f).Remote == remote; } catch { return false; } });

    /// <summary>The site is behind a router reached over the internet: the router is read, this PC's network is left alone.</summary>
    private async Task RunRemoteAsync(Action<ScanStep> step)
    {
        var site = Site;
        var prevFolder = PreviousScan(remote: true);
        var r = await Vendors.RemoteScan.RunAsync(site, t => Dispatcher.UIThread.Post(() => { Status = t; Changed?.Invoke(); }), step: step);
        LastRun = DateTime.Now;
        NextRun = DateTime.Now.AddMinutes(IntervalMinutes);
        if (r.LoginFailed && Enabled) Stop();   // a wrong password is not tried again every hour
        if (r.Scan is not { } cur) { Status = $"{site} could not be read: {r.FailedText.TrimEnd('.')}." + (r.LoginFailed ? " Monitoring was stopped." : ""); return; }
        AppState.Alerts.OnNewScan(site, cur, partial: r.Failed.Count > 0);
        Dispatcher.UIThread.Post(() => { if (AppState.SameSite(AppState.CurrentSite, cur.Site)) AppState.CurrentScan = cur; });
        if (r.Failed.Count > 0) { Status = $"Read at {LastRun:HH:mm}, not compared because a login failed: {r.FailedText}"; return; }
        if (prevFolder is null) { Status = $"First remote read recorded at {LastRun:HH:mm}. Changes show from the next run."; return; }
        var diff = ScanDiff.Compare(ScanData.Load(prevFolder), cur);
        Record(diff);
        Status = diff.HasChanges ? $"{diff.Summary} at {LastRun:HH:mm}." : $"No changes at {LastRun:HH:mm}.";
    }

    /// <summary>Diff the two most recent existing scans of the site without running a new scan (works on any OS).</summary>
    public void CompareLatest()
    {
        if (Site.Length == 0) { Status = "Pick a site first."; Changed?.Invoke(); return; }
        var folders = AppState.Sites.ScanFolders(Site).Take(2).ToList();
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

    private void Record(ScanDiff diff)
    {
        if (!diff.HasChanges) return;
        // de-dup: skip if the newest record already covers this To folder
        if (History.FirstOrDefault()?.When == diff.When && History.First().Summary == diff.Summary) return;
        var run = MonitorRun.From(diff, Site);
        History.Insert(0, run);
        Unseen += diff.Items.Count;
        if (History.Count > 300) History.RemoveRange(300, History.Count - 300);
        SaveHistory();
    }

    private List<string> BuildArgs(string outDir)
    {
        var s = AppState.Settings;
        var a = new List<string> { "--site", Site };
        if (Profile == "quick") { a.Add("--quick"); if (s.Audit) a.Add("--audit"); }
        else if (!s.Audit) a.Add("--no-audit");
        if (s.Adapter.Length > 0) { a.Add("-i"); a.Add(s.Adapter); }
        if (!string.IsNullOrWhiteSpace(s.Snmp)) { a.Add("--snmp"); a.Add(s.Snmp.Trim()); }
        if (s.NoNpcap) a.Add("--no-npcap");
        if (s.CsvSemicolon) a.Add("--csv-semicolon");
        a.Add("-o"); a.Add(outDir);
        return a;
    }

    private string HistoryPath => Path.Combine(AppState.Sites.SiteFolder(Site), "monitor_changes.json");
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = false };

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
            Directory.CreateDirectory(AppState.Sites.SiteFolder(Site));
            File.WriteAllText(HistoryPath, JsonSerializer.Serialize(History, Opts));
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
        s.Save();
    }
}
