using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;

namespace NetReconDesk.Services;

/// <summary>
/// Data layout (per customer/site):
///   &lt;DataFolder&gt;\&lt;Site&gt;\scans\yyyy-MM-dd_HHmmss\{scan.json, report.html, hosts.csv, security_findings.csv}
///   &lt;DataFolder&gt;\&lt;Site&gt;\netrecon_ports.csv          (socket walk results)
///   &lt;DataFolder&gt;\&lt;Site&gt;\netrecon_rack_&lt;site&gt;.json    (rack layout, written by the engine's rack API)
///   &lt;DataFolder&gt;\&lt;Site&gt;\traffic\&lt;device&gt;\yyyy-MM.nrt  (bandwidth history, see TrafficStore)
///   &lt;DataFolder&gt;\&lt;Site&gt;\alerts.json                 (alerts + known devices, see AlertService)
///   &lt;DataFolder&gt;\&lt;Site&gt;\syslog\yyyy-MM-dd.log       (received syslog messages, see SyslogService)
///   &lt;DataFolder&gt;\&lt;Site&gt;\change_log.json, port_links.json (timeline of the Changes page, see ChangeLogService)
///   &lt;DataFolder&gt;\&lt;Site&gt;\uptime.json                 (online time per device and day, see UptimeService)
///   &lt;DataFolder&gt;\&lt;Site&gt;\favorites.json              (starred devices, see FavoriteService)
///   &lt;DataFolder&gt;\&lt;Site&gt;\ip_notes.json               (notes per address, typed DHCP ranges, see IpNotes)
/// Folders from the stand-alone exe (netrecon_&lt;site&gt;_&lt;date&gt;) can be imported.
/// </summary>
public sealed class SiteStore
{
    private readonly AppSettings _s;
    public SiteStore(AppSettings s) => _s = s;

    public string Root => _s.DataFolder;

    public static string SafeName(string site)
    {
        var bad = Path.GetInvalidFileNameChars();
        var n = new string(site.Trim().Select(c => bad.Contains(c) ? '_' : c).ToArray());
        return string.IsNullOrWhiteSpace(n) ? "site" : n;
    }

    public string SiteFolder(string site) => Path.Combine(Root, SafeName(site));

    public string NewScanFolder(string site) =>
        Path.Combine(SiteFolder(site), "scans", DateTime.Now.ToString("yyyy-MM-dd_HHmmss", CultureInfo.InvariantCulture));

    public IEnumerable<string> SiteNames()
    {
        if (!Directory.Exists(Root)) return Enumerable.Empty<string>();
        return Directory.GetDirectories(Root).Select(Path.GetFileName).Where(n => !string.IsNullOrEmpty(n)).Select(n => n!).OrderBy(n => n, StringComparer.OrdinalIgnoreCase);
    }

    public IEnumerable<string> ScanFolders(string site)
    {
        var d = Path.Combine(SiteFolder(site), "scans");
        if (!Directory.Exists(d)) return Enumerable.Empty<string>();
        return Directory.GetDirectories(d).Where(f => File.Exists(Path.Combine(f, "scan.json"))).OrderByDescending(f => f, StringComparer.Ordinal);
    }

    public string? NewestScan(string? site)
    {
        var sites = string.IsNullOrEmpty(site) ? SiteNames() : new[] { SafeName(site) };
        return sites.SelectMany(ScanFolders).OrderByDescending(f => Directory.GetLastWriteTimeUtc(f)).FirstOrDefault();
    }

    /// <summary>Quick summary without loading the whole model.</summary>
    public static ScanSummary Summarize(string folder)
    {
        var sum = new ScanSummary { Folder = folder, Name = Path.GetFileName(folder) };
        try
        {
            var root = JsonNode.Parse(File.ReadAllText(Path.Combine(folder, "scan.json"))) as JsonObject;
            var meta = root?["meta"] as JsonObject;
            var sec = root?["security"] as JsonObject;
            sum.Started = meta?["started"]?.ToString() ?? "";
            sum.Profile = meta?["profile"]?.ToString() ?? "";
            sum.Hosts = (root?["hosts"] as JsonArray)?.Count ?? 0;
            if (sec?["score"] is JsonValue sv && sv.TryGetValue<double>(out var score)) sum.Score = (int)score;
            sum.Grade = sec?["grade"]?.ToString() ?? "";
            sum.Findings = (root?["findings"] as JsonArray)?.Count ?? 0;
        }
        catch (Exception e) { sum.Error = e.Message; }
        return sum;
    }

    /// <summary>Copy a scan folder made by the stand-alone exe (or Python version) into the site store.</summary>
    public string Import(string sourceFolder, string? siteOverride = null)
    {
        var sd = Models.ScanData.Load(sourceFolder);
        var site = string.IsNullOrWhiteSpace(siteOverride) ? (string.IsNullOrWhiteSpace(sd.Site) ? "imported" : sd.Site) : siteOverride!;
        var stamp = sd.StartedAt?.ToString("yyyy-MM-dd_HHmmss", CultureInfo.InvariantCulture) ?? DateTime.Now.ToString("yyyy-MM-dd_HHmmss", CultureInfo.InvariantCulture);
        var dest = Path.Combine(SiteFolder(site), "scans", stamp);
        Directory.CreateDirectory(dest);
        foreach (var f in Directory.GetFiles(sourceFolder)) File.Copy(f, Path.Combine(dest, Path.GetFileName(f)), true);
        return dest;
    }
}

public sealed class ScanSummary
{
    public string Folder { get; set; } = "";
    public string Name { get; set; } = "";
    public string Started { get; set; } = "";
    public string Profile { get; set; } = "";
    public int Hosts { get; set; }
    public int? Score { get; set; }
    public string Grade { get; set; } = "";
    public int Findings { get; set; }
    public string Error { get; set; } = "";
    public string When => DateTime.TryParse(Started, out var d) ? d.ToString("dd.MM.yyyy HH:mm") : Name;
    public string ScoreText => Score is null ? "–" : $"{Grade} · {Score}";
}
