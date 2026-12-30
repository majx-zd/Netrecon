using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using NetReconDesk.Models;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Services;

/// <summary>A device to filter by.</summary>
public sealed record ChangeSubject(string Id, string Label, string Search)
{
    public override string ToString() => Label;
}

/// <summary>Everything the Changes page shows of one site.</summary>
public sealed class ChangeTimeline
{
    public List<ChangeEvent> Events { get; init; } = new();
    public List<ChangeSubject> Subjects { get; init; } = new();
    public DateTime? FirstScan { get; init; }
    public DateTime? LastScan { get; init; }
    public int Scans { get; init; }
    /// <summary>What could not be read, or what is missing in the timeline ("" = nothing).</summary>
    public string Note { get; init; } = "";
}

/// <summary>
/// The change history of a site. Three sources: consecutive saved scans (kept in &lt;site&gt;\change_log.json, so each scan is
/// compared once and the history stays when scans are deleted), port link states from device logins (&lt;site&gt;\port_links.json)
/// and the config backups.
/// </summary>
public sealed class ChangeLogService
{
    private const string LogName = "change_log.json", LinksName = "port_links.json";
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = false };
    private readonly object _logGate = new(), _linkGate = new();
    private readonly ConcurrentDictionary<string, bool> _partial = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _sections = new();

    /// <summary>A site has something new to compare. May be raised on any thread.</summary>
    public event Action<string>? Changed;

    /// <summary>Called for every finished scan (through AlertService.OnNewScan).</summary>
    public void OnNewScan(string site, ScanData scan, bool partial)
    {
        if (partial && scan.Folder.Length > 0) _partial[Path.GetFullPath(scan.Folder)] = true;
        // compared right away: "partial" is only known now, not when the page is opened next week
        Task.Run(() =>
        {
            try { lock (_logGate) Update(site, out _); } catch { /* shown when the page is opened */ }
            Changed?.Invoke(site);
        });
    }

    // ------------------------------------------------------------------ link states

    /// <summary>A device login was read. <paramref name="before"/> is the read it replaces: the starting point on first use.</summary>
    public void OnDeviceRead(string site, VendorPull? before, VendorPull now) =>
        Learn(site, () => before is null ? null : LinkFile.Read(before), () => LinkFile.Read(now));

    public void OnMikrotikRead(string site, JsonObject? before, DateTime beforeTime, JsonObject now) =>
        Learn(site, () => before is null ? null : new() { LinkFile.Read(before, beforeTime) }, () => new() { LinkFile.Read(now, DateTime.Now) });

    private void Learn(string site, Func<List<(string key, LinkDevice dev)>?> before, Func<List<(string key, LinkDevice dev)>> now)
    {
        try
        {
            lock (_linkGate)
            {
                var path = FileOf(site, LinksName);
                var f = LoadLinks(path);
                try { if (before() is { } old) f.Learn(old.Where(x => !f.Devices.ContainsKey(x.key))); } catch (Exception e) when (e is JsonException or InvalidOperationException) { }
                if (!f.Learn(now())) return;
                Write(path, f);
            }
            Changed?.Invoke(site);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException) { /* the read itself went fine */ }
    }

    private static LinkFile LoadLinks(string path)
    {
        if (!File.Exists(path)) return new();
        try { return JsonSerializer.Deserialize<LinkFile>(File.ReadAllText(path)) ?? new(); }
        catch (JsonException) { SetAside(path); return new(); }
    }

    // ------------------------------------------------------------------ files

    private static string FileOf(string site, string name) => Path.Combine(AppState.Sites.SiteFolder(site), name);

    private static void Write<T>(string path, T value)
    {
        File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(value, Opts));
        File.Move(path + ".tmp", path, true);                                    // never a half-written file
    }

    private static void SetAside(string path)
    {
        try { File.Move(path, Path.ChangeExtension(path, $".damaged-{DateTime.Now:yyyyMMdd-HHmmss}.json")); } catch { }
    }

    // ------------------------------------------------------------------ scans

    /// <summary>Compares the scans that are not in the log yet. Hold _logGate.</summary>
    private ChangeLogFile Update(string site, out string note)
    {
        note = "";
        var path = FileOf(site, LogName);
        ChangeLogFile? f = null;
        if (File.Exists(path))
            try { f = JsonSerializer.Deserialize<ChangeLogFile>(File.ReadAllText(path)); if (f?.Version != ChangeLogFile.CurrentVersion) f = null; }
            catch (JsonException) { SetAside(path); }
        f ??= new ChangeLogFile();

        var folders = AppState.Sites.ScanFolders(site).ToDictionary(p => Path.GetFileName(p), p => p);
        var todo = new List<(string name, DateTime when)>();
        int unreadable = 0;
        ScanData? single = null;                                                 // the usual case: one new scan, loaded once
        foreach (var (name, folder) in folders.Where(x => !f.Scans.ContainsKey(x.Key)))
            try { single = ScanData.Load(folder); todo.Add((name, TimeOf(single))); }
            catch { unreadable++; }                                              // tried again next time
        var changed = todo.Count > 0;
        foreach (var name in folders.Where(x => _partial.ContainsKey(Path.GetFullPath(x.Value)) && !f.Partial.Contains(x.Key)).Select(x => x.Key)) f.Partial.Add(name);

        if (f.LastScan is { } last && todo.Any(x => x.when < last))
        {
            // an older scan was imported: start over with all of them in order. Not when scans were deleted, that would lose their history.
            if (f.Scans.Keys.All(folders.ContainsKey))
            {
                todo.AddRange(f.Scans.Select(x => (x.Key, x.Value)));
                f = new ChangeLogFile { Partial = f.Partial };
            }
            else
            {
                foreach (var x in todo.Where(x => x.when < last)) { f.Scans[x.name] = x.when; f.LeftOut++; }
                todo.RemoveAll(x => x.when < last);
            }
        }
        foreach (var (name, when) in todo.OrderBy(x => x.when).ThenBy(x => x.name, StringComparer.Ordinal))
        {
            var scan = todo.Count == 1 && single is not null && Path.GetFileName(single.Folder) == name ? single : ScanData.Load(folders[name]);
            ChangeDetector.Process(f, scan, when, f.Partial.Contains(name));
            f.Scans[name] = when;
        }
        if (changed) Write(path, f);

        var notes = new List<string>();
        if (unreadable > 0) notes.Add($"{unreadable} scan{(unreadable == 1 ? "" : "s")} of this site can't be read and {(unreadable == 1 ? "is" : "are")} left out.");
        if (f.LeftOut > 0) notes.Add($"{f.LeftOut} older scan{(f.LeftOut == 1 ? " was" : "s were")} added later and left out, because scans of the timeline were deleted and their changes would be lost.");
        note = string.Join(" ", notes);
        return f;
    }

    private static DateTime TimeOf(ScanData s) => s.StartedAt ?? File.GetLastWriteTime(s.JsonPath);

    // ------------------------------------------------------------------ the timeline

    /// <summary>Brings the log up to date and puts the three sources together, newest first. Slow on first use: call it off the UI thread.</summary>
    public ChangeTimeline Read(string site)
    {
        if (string.IsNullOrWhiteSpace(site) || !Directory.Exists(AppState.Sites.SiteFolder(site))) return new();
        ChangeLogFile log;
        string note;
        lock (_logGate) log = Update(site, out note);
        LinkFile links;
        lock (_linkGate) links = LoadLinks(FileOf(site, LinksName));

        var events = log.Events.ToList();
        // devices the scans never had (or don't name the same way) get an entry of their own
        var extra = new Dictionary<string, ChangeSubject>();
        LogDevice? Known(IEnumerable<string> macs, IEnumerable<string> ips, string name) =>
            log.Devices.FirstOrDefault(d => d.Mac.Length > 0 && macs.Contains(d.Mac))
            ?? log.Devices.Where(d => d.Ips.Any(ips.Contains)).OrderByDescending(d => d.LastSeen).FirstOrDefault()
            ?? (name.Length > 0 && log.Devices.Where(d => d.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList() is { Count: 1 } one ? one[0] : null);
        (string id, string label) Subject(IReadOnlyList<string> macs, IReadOnlyList<string> ips, string name)
        {
            if (Known(macs, ips, name) is { } d) return (d.Id, d.Label);
            var label = name.Length > 0 ? name : ips.FirstOrDefault() ?? "device";
            var id = "x:" + label.ToLowerInvariant();
            extra[id] = new ChangeSubject(id, label, string.Join(" ", ips.Concat(macs).Prepend(label)).ToLowerInvariant());
            return (id, label);
        }

        var subjects = links.Devices.ToDictionary(x => x.Key, x => Subject(x.Value.Macs, x.Value.Ips, x.Value.Name));
        foreach (var e in links.Events)
        {
            if (!subjects.TryGetValue(e.Device, out var s)) continue;
            events.Add(new ChangeEvent
            {
                When = e.When, Since = e.Since, Kind = e.Up ? "link-up" : "link-down", Severity = e.Up || e.Disabled ? "info" : "medium", Positive = e.Up,
                Title = $"Port {e.Port} {(e.Up ? "came up" : "went down")} on {s.label}", Source = "Device login",
                Detail = string.Join("  ·  ", new[] { e.Disabled ? "switched off in the device's config" : "", e.Behind.Length > 0 ? (e.Up ? "" : "was: ") + e.Behind : "" }.Where(x => x.Length > 0)),
                Devices = { s.id },
            });
        }

        try
        {
            var configs = ConfigStore.Load(site);
            var byFile = configs.GroupBy(c => c.File).ToDictionary(g => g.Key, g => g.First());
            foreach (var c in configs.Where(c => c.PreviousFile.Length > 0 && c.Changes is not ("" or "no changes")))
            {
                var s = Subject(Array.Empty<string>(), new[] { c.Host }, c.Device);
                byFile.TryGetValue(c.PreviousFile, out var prev);
                events.Add(new ChangeEvent
                {
                    When = c.Time, Since = prev?.Time, Kind = "config", Severity = "medium", Title = $"Config changed on {s.label}: {c.Changes}",
                    Detail = prev is null ? "" : prev.Secrets != c.Secrets ? "Passwords were included in only one of the two backups, so they count as changes." : Sections(prev, c),
                    Source = "Config backup", Devices = { s.id }, ConfigFile = prev is null ? "" : c.File,
                });
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { note = (note + " The config backups can't be read: " + e.Message).Trim(); }

        var used = events.SelectMany(e => e.Devices).ToHashSet();
        var list = log.Devices.Where(d => used.Contains(d.Id)).Select(d => new ChangeSubject(d.Id, d.Label, string.Join(" ", d.Ips.Append(d.Mac).Append(d.Name).Append(d.Vendor)).ToLowerInvariant()))
            .Concat(extra.Values.Where(x => used.Contains(x.Id))).OrderBy(x => x.Label, StringComparer.OrdinalIgnoreCase).ToList();
        if (used.Contains(ChangeDetector.Network)) list.Insert(0, new ChangeSubject(ChangeDetector.Network, "The network itself", "network"));
        return new ChangeTimeline
        {
            // within one scan the worst first, good news last
            Events = events.OrderByDescending(e => e.When).ThenBy(e => e.Positive).ThenBy(e => Finding.Rank(e.Severity)).ToList(),
            Subjects = list, FirstScan = log.FirstScan, LastScan = log.LastScan, Scans = log.Scans.Count, Note = note,
        };
    }

    /// <summary>Which parts of the config the change is in. Only the block names: the lines may hold passwords.</summary>
    private string Sections(ConfigSnapshot prev, ConfigSnapshot c)
    {
        var key = prev.Path + "\n" + c.Path;
        if (_sections.TryGetValue(key, out var text)) return text;
        try
        {
            var names = ConfigDiff.Compare(File.ReadAllText(prev.Path), File.ReadAllText(c.Path)).Pairs
                .Where(p => p.Kind != DiffKind.Same && p.Section.Length > 0).Select(p => string.Join(' ', p.Section.Split(' ').Take(3))).Distinct().ToList();
            text = names.Count == 0 ? "" : "in " + string.Join(", ", names.Take(6)) + (names.Count > 6 ? $" and {names.Count - 6} more" : "");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return ""; }
        return _sections[key] = text;
    }
}
