using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>
/// Scheduled scans: while the app is open, scans sites at their set times, writes a report into the site's reports folder,
/// optionally mails it, and keeps a log of every run. One scan at a time; a run that is due waits for a scan already running.
/// Lives on the UI thread (settings are only written there); the heavy parts run on the thread pool.
/// </summary>
public sealed class ScheduleService
{
    private const int MaxRuns = 500;
    private static readonly TimeSpan MaxScanTime = TimeSpan.FromHours(4);

    private readonly DispatcherTimer _timer;
    private CancellationTokenSource? _cts;
    private bool _stopRequested;
    private FileStream? _lock;
    private DateTime _lastTick = DateTime.MinValue;
    /// <summary>Since when the app has been ticking without a gap (start, or wake-up of the PC).</summary>
    private DateTime _aliveSince;

    public List<ScanSchedule> Schedules => AppState.Settings.Schedules;
    public List<ScheduleRun> Runs { get; } = new();
    public ScheduleRun? Current { get; private set; }
    public bool Running => Current is not null;
    /// <summary>What is happening right now ("" = nothing).</summary>
    public string Status { get; private set; } = "";
    public ProgressState Progress { get; } = new();
    /// <summary>Runs with a problem since the page was last open.</summary>
    public int Unseen { get; private set; }

    public event Action? Changed;

    public ScheduleService()
    {
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(20) };
        _timer.Tick += (_, _) => Tick(DateTime.Now);
    }

    /// <summary>For the other scan buttons: why they have to wait (null = free).</summary>
    public string? BusyText => Current is { } r ? $"The scheduled scan of {r.Site} is running. Try again when it has finished, or stop it on the Schedule page." : null;

    public void Init()
    {
        LoadRuns();
        var now = DateTime.Now;
        foreach (var s in Schedules.Where(s => s.Enabled && s.NextRun is null)) s.NextRun = s.Next(now);
        _timer.Start();
    }

    public void Shutdown() { _timer.Stop(); _lock?.Dispose(); _lock = null; }

    public void MarkSeen() { if (Unseen == 0) return; Unseen = 0; Changed?.Invoke(); }

    // ------------------------------------------------------------------ editing

    public void Save(ScanSchedule s)
    {
        s.NextRun = s.Enabled ? s.Next(DateTime.Now) : null;
        var i = Schedules.FindIndex(x => x.Id == s.Id);
        if (i >= 0) Schedules[i] = s; else Schedules.Add(s);
        Persist();
    }

    public void Delete(ScanSchedule s) { Schedules.RemoveAll(x => x.Id == s.Id); Persist(); }

    public void SetEnabled(ScanSchedule s, bool on)
    {
        s.Enabled = on;
        s.NextRun = on ? s.Next(DateTime.Now) : null;
        Persist();
    }

    private void Persist() { AppState.Settings.Save(); Changed?.Invoke(); }

    // ------------------------------------------------------------------ clock

    /// <summary>Only one open NetRecon runs the schedules, otherwise two windows would scan and mail everything twice.</summary>
    private bool HaveLock()
    {
        if (_lock is not null) return true;
        try
        {
            Directory.CreateDirectory(AppSettings.Dir);
            _lock = new FileStream(Path.Combine(AppSettings.Dir, "scheduler.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            return true;
        }
        catch { return false; }
    }

    private void SetStatus(string text) { if (Status == text) return; Status = text; Changed?.Invoke(); }

    public void Tick(DateTime now)
    {
        if (now - _lastTick > TimeSpan.FromMinutes(2) || now < _lastTick) _aliveSince = now;
        _lastTick = now;
        if (Running) return;
        var due = Schedules.Where(s => s.Enabled && s.NextRun <= now).OrderBy(s => s.NextRun).ToList();
        if (due.Count == 0) { SetStatus(""); return; }
        if (!HaveLock()) { SetStatus("Another open NetRecon window runs the schedules."); return; }

        foreach (var s in due.Where(s => !s.CatchUp && s.NextRun < _aliveSince.AddMinutes(-1)).ToList())
        {
            AddRun(new ScheduleRun
            {
                ScheduleId = s.Id, Site = s.Site, Plan = s.WhenText, Started = s.NextRun!.Value, Finished = now, Status = "missed",
                Message = "NetRecon was closed or the PC was asleep.",
            });
            s.NextRun = s.Next(now);
            due.Remove(s);
            Persist();
        }
        if (due.Count == 0) return;
        // give the network a minute after a start or wake-up
        if (now - _aliveSince < TimeSpan.FromMinutes(1) && due[0].NextRun < _aliveSince) { SetStatus($"Starting the missed scan of {due[0].Site} in a minute…"); return; }
        if (OtherScan()) { SetStatus($"The scan of {due[0].Site} waits for the one that is running."); return; }
        _ = RunAsync(due[0], manual: false);
    }

    private static bool OtherScan() => AppState.Engine.ScanRunning || AppState.Monitor.Running;

    // ------------------------------------------------------------------ one run

    /// <summary>"Run now": returns why it can't start, or null.</summary>
    public string? RunNow(ScanSchedule s)
    {
        if (Running) return BusyText;
        if (OtherScan()) return "Another scan is running. Try again when it has finished.";
        _ = RunAsync(s, manual: true);
        return null;
    }

    public void Stop()
    {
        if (!Running || _cts is null) return;
        _stopRequested = true;
        _cts.Cancel();
        SetStatus($"Stopping the scan of {Current!.Site}…");
    }

    public async Task RunAsync(ScanSchedule s, bool manual)
    {
        if (Running) return;
        var now = DateTime.Now;
        var run = new ScheduleRun { ScheduleId = s.Id, Site = s.Site, Plan = s.WhenText, Manual = manual, Started = now };
        Current = run;
        _stopRequested = false;
        _cts = new CancellationTokenSource(MaxScanTime);
        // moved on before the scan starts, so that a crash can't make the same run start over and over
        if (!manual) { s.NextRun = s.Next(now); AppState.Settings.Save(); }
        AddRun(run);
        SetStatus($"Scanning {s.Site}…");
        try { await ExecuteAsync(s, run, _cts.Token); }
        catch (OperationCanceledException)
        {
            run.Status = _stopRequested ? "stopped" : "failed";
            run.Message = _stopRequested ? "Stopped by you. No report was made." : $"Stopped: the scan took longer than {MaxScanTime.TotalHours:0} hours.";
        }
        catch (Exception e) { run.Status = "failed"; run.Message = e.Message; }
        finally
        {
            run.Finished = DateTime.Now;
            Current = null;
            Progress.End();
            _cts.Dispose();
            _cts = null;
            if (run.Status is "failed" or "warning") Unseen++;
            if (run.Status == "skipped") Collapse(run);
            Status = "";
            SaveRuns();
            Changed?.Invoke();
        }
    }

    private async Task ExecuteAsync(ScanSchedule s, ScheduleRun run, CancellationToken ct)
    {
        var site = s.Site;
        if (!Directory.Exists(AppState.Sites.SiteFolder(site)))
        {
            SetEnabled(s, false);
            throw new InvalidOperationException($"The site {site} no longer exists. The schedule was turned off.");
        }

        ScanData cur;
        var note = "";
        bool partial;
        var step = Progress.Begin();
        if (Vendors.VendorService.IsRemote(site))
        {
            var r = await Vendors.RemoteScan.RunAsync(site, t => Dispatcher.UIThread.Post(() => { if (ReferenceEquals(Current, run)) SetStatus(t); }), ct, step);
            ct.ThrowIfCancellationRequested();
            if (r.LoginFailed) SetEnabled(s, false);   // a wrong password is not tried again every hour
            var off = r.LoginFailed ? " The schedule was turned off, so the wrong password is not tried again." : "";
            if (r.Scan is null) throw new InvalidOperationException(r.FailedText.TrimEnd('.') + "." + off);
            cur = r.Scan;
            partial = r.Failed.Count > 0;
            if (r.Failed.Count > 0) note = "Not everything could be read: " + r.FailedText.TrimEnd('.') + "." + off;
        }
        else
        {
            if (!AppState.Engine.CanScan) throw new InvalidOperationException("Scanning needs Windows.");
            if (s.CheckNetwork && await Task.Run(() => SiteCheck.WhyNotHere(site), ct) is { } why)
            {
                run.Status = "skipped";
                run.Message = why;
                return;
            }
            (cur, partial) = await ScanAsync(s, run, step, ct);
        }
        run.ScanFolder = cur.Folder;
        AppState.Alerts.OnNewScan(site, cur, partial);
        if (AppState.SameSite(AppState.CurrentSite, site)) AppState.CurrentScan = cur;

        SetStatus($"Writing the report of {site}…");
        // an incomplete remote read would look like vanished devices
        var prev = note.Length > 0 ? null : await Task.Run(() => Baseline(site, cur), ct);
        var diff = prev is null ? null : await Task.Run(() => ScanDiff.Compare(prev, cur), ct);
        run.Message = $"{cur.Hosts.Count} devices" + (cur.Security.Present ? $", score {cur.Security.Score} ({cur.Security.Grade})" : "") +
                      (diff is null ? "" : $", {(diff.HasChanges ? ChangeText(diff) : "no changes")}") + "." + (note.Length > 0 ? " " + note : "");
        run.Status = note.Length > 0 ? "warning" : "ok";
        try { run.Reports = await Task.Run(() => WriteReports(s, cur, prev, run.Started), ct); }
        catch (Exception e) when (e is not OperationCanceledException) { run.Status = "warning"; run.Message += " The report could not be written: " + e.Message; }

        if (s.EmailWhen == "never") return;
        if (s.EmailWhen == "changes" && diff is not { HasChanges: true })
        {
            run.Email = diff is null ? "Not sent: there is no comparable earlier scan" : "Not sent: nothing changed";
            return;
        }
        run.MailTo = s.Recipients.Trim().Length > 0 ? s.Recipients : AppState.Settings.Mail.To;
        run.MailSubject = $"NetRecon {site}: " + (cur.Security.Present ? $"score {cur.Security.Score} ({cur.Security.Grade}), " : $"{cur.Hosts.Count} devices, ") +
                          (diff is null ? $"scan of {run.Started:dd.MM.yyyy HH:mm}" : diff.HasChanges ? ChangeText(diff) : "no changes");
        run.MailBody = Body(run, cur, prev, diff);
        await MailAsync(run, ct);
    }

    /// <summary>ScanDiff's own summary leaves out closed ports, fixed findings and score changes.</summary>
    private static string ChangeText(ScanDiff d)
    {
        int other = d.Items.Count - d.NewDevices - d.GoneDevices - d.NewPorts - d.NewFindings;
        var t = d.Summary == "no changes" ? "" : d.Summary;
        return t + (other > 0 ? (t.Length > 0 ? " · " : "") + $"{other} other change{(other == 1 ? "" : "s")}" : "");
    }

    /// <summary>Sends the mail of a run (again). The outcome is put on the run.</summary>
    public async Task MailAsync(ScheduleRun run, CancellationToken ct = default, bool byHand = false)
    {
        var m = AppState.Settings.Mail;
        SetStatus($"Sending the report of {run.Site}…");
        try
        {
            var to = MailService.ParseRecipients(run.MailTo, out var bad);
            if (bad.Length > 0) throw new MailException(bad);
            if (m.LoginRefused && !byHand) throw new MailException("The mail server refused the login before. Check it in Settings, Email reports, and press Save.");
            await Task.Run(() => MailService.SendAsync(m, to, run.MailSubject, run.MailBody, run.Reports, ct), ct);
            run.Email = $"Sent to {string.Join(", ", to)}" + (byHand ? $" at {DateTime.Now:dd.MM. HH:mm}" : "");
            run.EmailFailed = false;
            // only the mail had failed
            if (byHand && run.Status == "warning" && run.Reports.Count > 0 && !run.Message.Contains("Not everything")) run.Status = "ok";
        }
        catch (Exception e) when (e is not OperationCanceledException || !_stopRequested)
        {
            if (e is MailException { LoginRefused: true }) { m.LoginRefused = true; AppState.Settings.Save(); }
            run.Email = (e is MailException { Partly: true } ? "Sent only in part: " : "Not sent: ") + e.Message;
            run.EmailFailed = true;
            if (run.Status == "ok") run.Status = "warning";
        }
        catch (OperationCanceledException) { run.Email = "Not sent: stopped"; run.EmailFailed = true; run.Status = "warning"; }
        finally { if (!Running) Status = ""; SaveRuns(); Changed?.Invoke(); }
    }

    private async Task<(ScanData scan, bool partial)> ScanAsync(ScanSchedule s, ScheduleRun run, Action<ScanStep> step, CancellationToken ct)
    {
        var outDir = AppState.Sites.NewScanFolder(s.Site);
        Directory.CreateDirectory(outDir);
        try
        {
            var proc = AppState.Engine.Start(BuildArgs(s, outDir), AppState.Sites.SiteFolder(s.Site), Vendors.VendorService.SnmpV3Env(s.Site));
            var last = "";
            proc.LineReceived += l =>
            {
                if (l.Level == LogLevel.Plain || l.Text.Length == 0) return;
                if (l.Level == LogLevel.Error) last = l.Text;
                Dispatcher.UIThread.Post(() => { if (ReferenceEquals(Current, run) && !_stopRequested) SetStatus($"Scanning {s.Site}: " + (l.Text.Length > 90 ? l.Text[..90] + "…" : l.Text)); });
            };
            proc.Progressed += d => step(new(d));
            int code;
            try { code = await proc.WaitAsync(ct); }
            catch (OperationCanceledException)
            {
                // like Stop on the Scan page: let the engine write what it has, then make sure it is gone
                await Task.Run(proc.RequestStop, CancellationToken.None);
                try { await proc.WaitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(60)); } catch (TimeoutException) { proc.Kill(); }
                throw;
            }
            if (!File.Exists(Path.Combine(outDir, "scan.json")))
                throw new InvalidOperationException($"The scan failed (code {code})." + (last.Length > 0 ? " " + last : ""));
            return (await Task.Run(() => ScanData.Load(outDir), ct), code != 0);
        }
        finally { try { if (!Directory.EnumerateFileSystemEntries(outDir).Any()) Directory.Delete(outDir); } catch { } }
    }

    /// <summary>Same options as the Scan page (saved there), with the depth of the schedule.</summary>
    public static List<string> BuildArgs(ScanSchedule sc, string outDir)
    {
        var s = AppState.Settings;
        var a = new List<string> { "--site", sc.Site };
        if (sc.Profile == "quick") { a.Add("--quick"); if (sc.Audit) a.Add("--audit"); }
        else { if (sc.Profile == "deep") a.Add("--deep"); if (!sc.Audit) a.Add("--no-audit"); }
        if (s.Adapter.Length > 0) { a.Add("-i"); a.Add(s.Adapter); }
        if (!string.IsNullOrWhiteSpace(s.Snmp)) { a.Add("--snmp"); a.Add(s.Snmp.Trim()); }
        if (s.SnmpTables) a.Add("--snmp-tables");
        foreach (var r in s.RangesFor(sc.Site).Split(new[] { ',', ';', ' ', '\n' }, StringSplitOptions.RemoveEmptyEntries)) { a.Add("--range"); a.Add(r.Trim()); }
        if (!string.IsNullOrWhiteSpace(s.Ports)) { a.Add("--ports"); a.Add(s.Ports.Trim()); }
        if (!string.IsNullOrWhiteSpace(s.VlanProbe)) { a.Add("--vlan-probe"); a.Add(s.VlanProbe.Trim()); }
        if (s.ListenSeconds > 0) { a.Add("--listen"); a.Add(s.ListenSeconds.ToString()); }
        if (s.NoInternet) a.Add("--no-internet");
        if (s.NoNpcap) a.Add("--no-npcap");
        if (s.CsvSemicolon) a.Add("--csv-semicolon");
        a.Add("-o"); a.Add(outDir);
        return a;
    }

    /// <summary>
    /// The scan to compare with: the newest earlier one made the same way. A quick scan looks at fewer ports than a deep one
    /// and one without the audit has no findings, so comparing those would report changes that never happened.
    /// </summary>
    private static ScanData? Baseline(string site, ScanData cur)
    {
        foreach (var f in AppState.Sites.ScanFolders(site).Where(f => string.CompareOrdinal(Path.GetFileName(f), Path.GetFileName(cur.Folder)) < 0).Take(30))
            try
            {
                var p = ScanData.Load(f);
                if (p.Remote == cur.Remote && p.Security.Present == cur.Security.Present && p.Profile == cur.Profile) return p;
            }
            catch { }
        return null;
    }

    private static List<string> WriteReports(ScanSchedule s, ScanData cur, ScanData? prev, DateTime when)
    {
        bool full = s.ReportKind == "full";
        // the technician's notes and this PC's Wi-Fi review stay out: these reports can leave by mail unread
        var report = ReportBuilder.Build(new ReportOptions
        {
            Scan = cur, Baseline = prev, Network = full || cur.Remote, Security = true, Vulnerabilities = full && cur.Security.Present, Changes = prev is not null,
            ReAudits = false, Wifi = false, Notes = false, SiteFolder = AppState.Sites.SiteFolder(s.Site),
            Title = $"Scheduled network & security report: {s.Site}",
        });
        var dir = Path.Combine(AppState.Sites.SiteFolder(s.Site), "reports");
        Directory.CreateDirectory(dir);
        var stem = $"{SiteStore.SafeName(s.Site)}_scheduled_{when:yyyy-MM-dd_HHmm}";
        var name = stem;
        for (int n = 2; ReportWriters.Formats.Any(f => File.Exists(Path.Combine(dir, $"{name}.{f}"))); n++) name = $"{stem}_{n}";
        var paths = new List<string>();
        foreach (var f in ReportWriters.Formats.Where(f => s.Formats.Contains(f)))
        {
            var p = Path.Combine(dir, $"{name}.{f}");
            ReportWriters.Write(report, p);
            paths.Add(p);
        }
        return paths;
    }

    private static string Body(ScheduleRun run, ScanData cur, ScanData? prev, ScanDiff? diff)
    {
        var b = new StringBuilder();
        b.AppendLine($"Scheduled scan of {run.Site}, {run.Started:dd.MM.yyyy HH:mm}").AppendLine();
        b.AppendLine($"Devices: {cur.Hosts.Count}");
        if (cur.Security.Present)
        {
            var x = cur.Security;
            b.AppendLine($"Security score: {x.Score} of 100, grade {x.Grade}" + (prev is not null && prev.Security.Score != x.Score ? $" (was {prev.Security.Score})" : ""));
            b.AppendLine($"Findings: {x.Critical} critical, {x.High} high, {x.Medium} medium, {x.Low} low");
        }
        if (cur.Remote) b.AppendLine("Read through the site's router, so without a port scan or security audit.");
        if (run.Status == "warning") b.AppendLine().AppendLine(run.Message);
        if (diff is not null)
        {
            b.AppendLine().AppendLine($"Compared with the scan of {ReportBuilder.When(prev!)}: " + (diff.HasChanges ? "" : "no changes"));
            foreach (var i in diff.Items.Take(30)) b.AppendLine($"- {i.Headline}" + (i.Detail.Length > 0 ? $": {i.Detail}" : ""));
            if (diff.Items.Count > 30) b.AppendLine($"… and {diff.Items.Count - 30} more" + (run.Reports.Count > 0 ? ", see the report." : "."));
        }
        if (cur.Security.Top.Count > 0)
        {
            b.AppendLine().AppendLine("Fix first:");
            foreach (var f in cur.Security.Top.Take(5)) b.AppendLine($"- [{f.Severity}] {f.Title}" + (f.HostsText.Length > 0 ? $" ({f.HostsText})" : ""));
        }
        if (run.Reports.Count > 0) b.AppendLine().AppendLine("Report: " + string.Join(", ", run.Reports.Select(Path.GetFileName)));
        return b.ToString();
    }

    // ------------------------------------------------------------------ log

    private static string RunsPath => Path.Combine(AppSettings.Dir, "schedule_runs.json");

    private void AddRun(ScheduleRun r)
    {
        Runs.Insert(0, r);
        if (Runs.Count > MaxRuns) Runs.RemoveRange(MaxRuns, Runs.Count - MaxRuns);
        SaveRuns();
        Changed?.Invoke();
    }

    /// <summary>A laptop away from the site skips every hour: keep one line and count.</summary>
    private void Collapse(ScheduleRun run)
    {
        var i = Runs.IndexOf(run);
        if (i < 0) return;
        var older = Runs.Skip(i + 1).FirstOrDefault(r => r.ScheduleId == run.ScheduleId);
        if (older is null || older.Status != "skipped" || older.Message != run.Message) return;
        run.Repeats = older.Repeats + 1;
        Runs.Remove(older);
    }

    public void ClearRuns() { Runs.RemoveAll(r => !ReferenceEquals(r, Current)); SaveRuns(); Changed?.Invoke(); }

    private void LoadRuns()
    {
        try { if (File.Exists(RunsPath)) Runs.AddRange(JsonSerializer.Deserialize<List<ScheduleRun>>(File.ReadAllText(RunsPath)) ?? new()); } catch { }
        // still "running" from a session that ended (unless another window is at it right now)
        if (Runs.Any(r => r.Status == "running") && HaveLock())
        {
            foreach (var r in Runs.Where(r => r.Status == "running")) { r.Status = "interrupted"; r.Message = "NetRecon was closed during the scan."; }
            SaveRuns();
        }
    }

    private void SaveRuns()
    {
        try
        {
            Directory.CreateDirectory(AppSettings.Dir);
            var tmp = RunsPath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(Runs));
            File.Move(tmp, RunsPath, true);
        }
        catch { }
    }
}
