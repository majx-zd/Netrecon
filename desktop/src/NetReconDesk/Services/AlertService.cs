using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>
/// Alerts of every site, kept in &lt;site&gt;\alerts.json. Every place that finishes a new scan hands it to OnNewScan
/// (Scan page, Security rescan, Scan &amp; Populate, Monitoring, remote reads); opening an old scan does not. UI thread only.
/// </summary>
public sealed class AlertService
{
    private const string FileName = "alerts.json";
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };
    private readonly Dictionary<string, AlertFile> _files = new(StringComparer.OrdinalIgnoreCase);

    public event Action? Changed;
    /// <summary>Every new scan (site, scan, partial), also for what else keeps a history (UptimeService).</summary>
    public event Action<string, ScanData, bool>? ScanArrived;
    /// <summary>Why alerts could not be read or saved ("" = fine).</summary>
    public string Error { get; private set; } = "";

    private static string PathOf(string site) => Path.Combine(AppState.Sites.SiteFolder(site), FileName);

    public AlertFile For(string site)
    {
        if (string.IsNullOrWhiteSpace(site)) return new AlertFile();
        var path = PathOf(site);
        if (_files.TryGetValue(path, out var f)) return f;
        f = new AlertFile();
        try { if (File.Exists(path)) f = JsonSerializer.Deserialize<AlertFile>(File.ReadAllText(path)) ?? f; }
        catch (JsonException)
        {
            // keep the damaged file for a look, start again from the saved scans
            try { File.Move(path, Path.ChangeExtension(path, $".damaged-{DateTime.Now:yyyyMMdd-HHmmss}.json")); } catch { }
            Error = $"alerts.json of {site} was damaged and has been set aside. Alerts start again with the next scan.";
        }
        catch (Exception e) { Error = $"The alerts of {site} could not be read: {e.Message}"; return f; }   // not cached: try again next time
        return _files[path] = f;
    }

    /// <summary>alerts.json of the site was replaced on disk (site import).</summary>
    public void Reload(string site) { _files.Remove(PathOf(site)); Changed?.Invoke(); }

    public int UnreadIn(string site) => For(site).Alerts.Count(a => a.Unread);

    /// <summary>Unread alerts per site, for the bell.</summary>
    public List<(string site, int count, string worst)> Unread()
    {
        try
        {
            return AppState.Sites.SiteNames().Select(s => (s, For(s).Alerts.Where(a => a.Unread).ToList()))
                .Where(x => x.Item2.Count > 0).Select(x => (x.s, x.Item2.Count, x.Item2.Select(a => a.Severity).OrderBy(Finding.Rank).First())).ToList();
        }
        catch (Exception e) { Error = "The site folders could not be read: " + e.Message; return new(); }
    }

    /// <param name="partial">The scan was stopped or not every login could be read.</param>
    public void OnNewScan(string site, ScanData scan, bool partial = false)
    {
        if (string.IsNullOrWhiteSpace(site)) return;
        AppState.Changes.OnNewScan(site, scan, partial);
        ScanArrived?.Invoke(site, scan, partial);
        try
        {
            var f = For(site);
            if (f.LastScan is { } t && scan.StartedAt is { } s && s <= t) return;   // handled already, or older than what is known
            if (f.Devices.Count == 0) Learn(f, site, scan);
            AlertDetector.Process(f, scan, partial, silent: f.Devices.Count == 0);
            Save(site, f);
        }
        catch (Exception e) { Error = "The scan could not be checked for alerts: " + e.Message; }
        Changed?.Invoke();
    }

    /// <summary>First use at a site: the scans already on disk (newest 10) tell which devices and findings are not new.</summary>
    private static void Learn(AlertFile f, string site, ScanData current)
    {
        var old = new List<ScanData>();
        foreach (var folder in AppState.Sites.ScanFolders(site).Take(11))
        {
            if (string.Equals(Path.GetFullPath(folder), Path.GetFullPath(current.Folder), StringComparison.OrdinalIgnoreCase)) continue;
            try { var s = ScanData.Load(folder); if (s.StartedAt < current.StartedAt) old.Add(s); } catch { }
        }
        foreach (var s in old.OrderBy(s => s.StartedAt).TakeLast(10)) AlertDetector.Process(f, s, partial: false, silent: true);
    }

    // ------------------------------------------------------------------ what the user does

    public void Acknowledge(string site, IEnumerable<Alert> alerts) => Edit(site, alerts, a => a.AcknowledgedAt ??= DateTime.Now);
    public void Dismiss(string site, IEnumerable<Alert> alerts) => Edit(site, alerts, a => a.DismissedAt = DateTime.Now);
    public void Restore(string site, IEnumerable<Alert> alerts) => Edit(site, alerts, a => a.DismissedAt = null);

    private void Edit(string site, IEnumerable<Alert> alerts, Action<Alert> change)
    {
        foreach (var a in alerts.ToList()) change(a);
        Save(site, For(site));
        Changed?.Invoke();
    }

    private void Save(string site, AlertFile f)
    {
        var path = PathOf(site);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(f, Opts));
            File.Move(path + ".tmp", path, true);                               // never a half-written file
            Error = "";
        }
        catch (Exception e) { Error = $"The alerts of {site} could not be saved: {e.Message}"; }
    }
}
