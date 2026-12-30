using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>
/// Availability of every device per site, kept in &lt;site&gt;\uptime.json. Fed by the same call as the alerts
/// (AlertService.OnNewScan). A site without the file starts from the scans of the last 90 days on disk, so the work runs
/// in the background, one job after the other. Changed is raised on a background thread.
/// </summary>
public sealed class UptimeService
{
    private const string FileName = "uptime.json";

    private sealed class Entry
    {
        public UptimeFile File = new();
        public bool Ready, Saved, Reading;
        public string Error = "";
    }

    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _sites = new(StringComparer.OrdinalIgnoreCase);
    private Task _work = Task.CompletedTask;

    public event Action? Changed;

    public UptimeService(AlertService alerts) => alerts.ScanArrived += (site, scan, partial) => Enqueue(site, scan, partial);

    private static string PathOf(string site) => Path.Combine(AppState.Sites.SiteFolder(site), FileName);

    /// <summary>
    /// The devices of a site as shown now, or null while the saved scans are still being read (Changed follows).
    /// </summary>
    public UptimeView? For(string site)
    {
        if (string.IsNullOrWhiteSpace(site)) return null;
        lock (_gate)
        {
            var e = Get(site);
            if (e.Ready) return new UptimeView(e.File, e.Error);
            if (e.Reading) return null;
            e.Reading = true;
        }
        Enqueue(site, null, false);
        return null;
    }

    /// <summary>Wait for the jobs queued so far.</summary>
    public Task Idle() { lock (_gate) return _work; }

    /// <summary>uptime.json of the site was replaced on disk (site import): read it again.</summary>
    public void Reload(string site)
    {
        lock (_gate) _work = _work.ContinueWith(_ => { lock (_gate) _sites.Remove(PathOf(site)); Changed?.Invoke(); }, TaskScheduler.Default);
    }

    private Entry Get(string site)
    {
        var path = PathOf(site);
        // the site or its uptime.json was deleted: start again
        if (_sites.TryGetValue(path, out var e) && e.Saved && !File.Exists(path)) { _sites.Remove(path); e = null; }
        return e ?? (_sites[path] = new Entry());
    }

    private void Enqueue(string site, ScanData? scan, bool partial)
    {
        lock (_gate) _work = _work.ContinueWith(_ => Run(site, scan, partial), TaskScheduler.Default);
    }

    private void Run(string site, ScanData? scan, bool partial)
    {
        Entry e;
        lock (_gate) e = Get(site);
        try
        {
            if (!e.Ready) Read(site, e, scan);
            if (scan is not null && Usable(scan)) lock (_gate) UptimeTracker.Process(e.File, scan, partial, fromDisk: false);
            Save(site, e);
        }
        catch (Exception x) { lock (_gate) e.Error = $"The uptime of {site} could not be updated: {x.Message}"; }
        lock (_gate) { e.Ready = true; e.Reading = false; }
        Changed?.Invoke();
    }

    /// <summary>The saved file, then every scan on disk that is newer than it (all of the last 90 days without a file).</summary>
    private void Read(string site, Entry e, ScanData? current)
    {
        var path = PathOf(site);
        var f = new UptimeFile();
        if (File.Exists(path))
        {
            try { f = JsonSerializer.Deserialize<UptimeFile>(File.ReadAllText(path)) ?? f; }
            catch (JsonException) { File.Move(path, Path.ChangeExtension(path, $".damaged-{DateTime.Now:yyyyMMdd-HHmmss}.json")); }
        }
        var oldest = DateTime.Now.Date.AddDays(-UptimeTracker.KeepDays);
        if (f.LastScan is { } last && last.AddMinutes(-10) > oldest) oldest = last.AddMinutes(-10);
        foreach (var folder in AppState.Sites.ScanFolders(site).Reverse())
        {
            if (DateTime.TryParseExact(Path.GetFileName(folder), "yyyy-MM-dd_HHmmss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t) && t < oldest) continue;
            try
            {
                var s = ScanData.Load(folder);
                if (s.StartedAt < oldest || (current is not null && !(s.StartedAt < current.StartedAt))) continue;
                if (Usable(s)) UptimeTracker.Process(f, s, partial: false, fromDisk: true);
            }
            catch { /* an unreadable scan is skipped */ }
        }
        lock (_gate) e.File = f;
    }

    /// <summary>A scan dated in the future (wrong clock) would block every later one.</summary>
    private static bool Usable(ScanData s) => s.StartedAt <= DateTime.Now.AddMinutes(10);

    private void Save(string site, Entry e)
    {
        string json;
        lock (_gate)
        {
            if (e.File.Devices.Count == 0) return;
            json = JsonSerializer.Serialize(e.File);
        }
        var path = PathOf(site);
        if (!Directory.Exists(Path.GetDirectoryName(path))) return;             // the site was deleted meanwhile
        File.WriteAllText(path + ".tmp", json);
        File.Move(path + ".tmp", path, true);                                   // never a half-written file
        lock (_gate) { e.Saved = true; e.Error = ""; }
    }
}

/// <summary>Copy of a site's uptime for the pages.</summary>
public sealed class UptimeView
{
    private readonly UptimeFile _index = new();
    private readonly Dictionary<UptimeDevice, UptimeInfo> _info = new();

    public UptimeView(UptimeFile f, string error)
    {
        Error = error;
        var now = DateTime.Now;
        var off = new List<UptimeInfo>();
        foreach (var d in f.Devices)
        {
            var key = new UptimeDevice { Mac = d.Mac, Ips = d.Ips.ToList(), LastSeen = d.LastSeen };
            _index.Devices.Add(key);
            _info[key] = UptimeTracker.Info(d, now);
            if (!d.Online && d.Remote == f.LastRemote) off.Add(_info[key]);
        }
        Offline = off.OrderBy(i => Finding.Rank(AlertDetector.OfflineSeverity(i.Type))).ThenByDescending(i => i.LastSeen).ToList();
    }

    public string Error { get; }
    /// <summary>Devices the newest scans did not find, the important ones first.</summary>
    public List<UptimeInfo> Offline { get; }

    public UptimeInfo? Find(HostInfo h) =>
        h.IsVpnPeer || h.IsScanner || UptimeTracker.Find(_index, h) is not { } d ? null : _info[d];
}
