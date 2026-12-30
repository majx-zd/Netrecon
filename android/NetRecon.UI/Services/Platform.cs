using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using NetRecon.Core;
using NetRecon.UI.Models;

namespace NetRecon.UI.Services;

/// <summary>What the Android (or desktop test) head provides.</summary>
public interface IPlatform
{
    string Name { get; }
    string DataDir { get; }
    LocalNetwork GetNetwork();
    /// <summary>Ask for the location permission Android needs to read the Wi-Fi name (SSID). Optional.</summary>
    void RequestWifiNamePermission();
    bool HasWifiNamePermission { get; }
    void Share(IList<string> paths, string title);
    void OpenFile(string path, string mime);
    void OpenUrl(string url);
    /// <summary>Copies the scan folder into the public Downloads folder; returns a human-readable location.</summary>
    string ExportToDownloads(string folder, string name);
    /// <summary>Keeps the screen on and holds a multicast lock while a scan runs.</summary>
    IDisposable KeepAwake();

    /// <summary>Nearby Wi-Fi networks (Android WifiManager scan results). Needs the location permission and Location switched on.</summary>
    System.Threading.Tasks.Task<WifiScanResult> ScanWifiAsync();
    /// <summary>Location permission that Android requires for Wi-Fi names and scan results.</summary>
    void RequestLocationPermission();

    /// <summary>Monitoring switched on/off: Android keeps the app alive with a foreground-service notification.</summary>
    void SetMonitoring(bool on, string text);
    /// <summary>Shows a system notification (monitoring found changes).</summary>
    void Notify(string title, string text);
}

public sealed class Settings
{
    public string LastSite { get; set; } = "";
    public string Profile { get; set; } = "standard";
    public bool Audit { get; set; } = true;
    public bool Internet { get; set; } = true;
    public bool IncludeVpn { get; set; }
    public bool CsvSemicolon { get; set; }
    public string Ranges { get; set; } = "";
    public string Ports { get; set; } = "";
    public string Snmp { get; set; } = "";

    // change-detection monitoring
    public bool MonitorEnabled { get; set; }
    public string MonitorSite { get; set; } = "";
    public string MonitorProfile { get; set; } = "quick";
    public int MonitorIntervalMinutes { get; set; } = 60;

    // Wi-Fi security: the admin's own APs (one BSSID per line)
    public string KnownBssids { get; set; } = "";

    // rack / vendor logins (same names as the desktop settings)
    public string MikrotikUser { get; set; } = "admin";
    public int MikrotikApiPort { get; set; } = 8728;
    public int IdentifyListenSeconds { get; set; } = 60;
    /// <summary>Device list: grouping (No grouping / Type / Connection / Subnet).</summary>
    public string DeviceGroupBy { get; set; } = "No grouping";
    /// <summary>SSH: user name passed to the SSH app (blank = ask in the app).</summary>
    public string SshUser { get; set; } = "";
    public int SshPort { get; set; } = 22;

    // desktop-only knobs the shared rack code reads
    [System.Text.Json.Serialization.JsonIgnore] public string Adapter => "";
    [System.Text.Json.Serialization.JsonIgnore] public string ExtraRanges => Ranges;
    [System.Text.Json.Serialization.JsonIgnore] public int ListenSeconds => 0;
    [System.Text.Json.Serialization.JsonIgnore] public bool NoNpcap => true;
    /// <summary>Where sites live (the app's private data folder).</summary>
    [System.Text.Json.Serialization.JsonIgnore] public string DataFolder { get; set; } = "";
    [System.Text.Json.Serialization.JsonIgnore] public string Dir { get; set; } = "";
    public void Save() => Save(Dir);

    private static string PathOf(string dir) => Path.Combine(dir, "settings.json");

    public static Settings Load(string dir)
    {
        Settings st;
        try { st = JsonSerializer.Deserialize<Settings>(File.ReadAllText(PathOf(dir))) ?? new Settings(); }
        catch { st = new Settings(); }
        st.Dir = dir; st.DataFolder = dir;
        return st;
    }

    public void Save(string dir)
    {
        try { Directory.CreateDirectory(dir); File.WriteAllText(PathOf(dir), JsonSerializer.Serialize(this)); } catch { }
    }
}

public sealed record ScanEntry(string Site, string Folder, DateTime When, int Devices, int Score, string Grade, bool Audited, bool DeviceAudit)
{
    public string WhenText => When.ToString("dd.MM.yyyy HH:mm");
    public string Summary => DeviceAudit ? "device audit" : $"{Devices} devices";
    public string ScoreText => Audited ? $"{Score} {Grade}" : "–";
}

/// <summary>Sites and scans on the phone: DataDir/&lt;Site&gt;/scans/yyyy-MM-dd_HHmmss/ (same layout as the desktop app).</summary>
public static class ScanStore
{
    public static string SafeName(string s)
    {
        var bad = Path.GetInvalidFileNameChars();
        var r = new string(s.Trim().Select(c => bad.Contains(c) || c == '/' || c == '\\' ? '_' : c).ToArray());
        return r.Length == 0 ? "site" : r;
    }

    public static string NewScanFolder(string dataDir, string site, bool deviceAudit = false) =>
        Path.Combine(dataDir, SafeName(site), deviceAudit ? "device-audits" : "scans", DateTime.Now.ToString("yyyy-MM-dd_HHmmss"));

    public static List<ScanEntry> All(string dataDir)
    {
        var list = new List<ScanEntry>();
        if (!Directory.Exists(dataDir)) return list;
        foreach (var site in Directory.GetDirectories(dataDir))
            foreach (var kind in new[] { "scans", "device-audits" })
            {
                var sd = Path.Combine(site, kind);
                if (!Directory.Exists(sd)) continue;
                foreach (var f in Directory.GetDirectories(sd))
                {
                    var js = Path.Combine(f, "scan.json");
                    if (!File.Exists(js)) continue;
                    try
                    {
                        using var doc = JsonDocument.Parse(File.ReadAllBytes(js));
                        var root = doc.RootElement;
                        int devices = root.TryGetProperty("hosts", out var h) ? h.GetArrayLength() : 0;
                        int score = 0; string grade = ""; bool audited = false;
                        if (root.TryGetProperty("security", out var sec) && sec.TryGetProperty("score", out var sc))
                        {
                            audited = true; score = sc.GetInt32();
                            grade = sec.TryGetProperty("grade", out var g) ? g.GetString() ?? "" : "";
                        }
                        var siteName = root.TryGetProperty("meta", out var meta) && meta.TryGetProperty("site", out var sn) ? sn.GetString() ?? Path.GetFileName(site) : Path.GetFileName(site);
                        list.Add(new ScanEntry(siteName, f, Directory.GetCreationTime(f) is var ct && TryParseFolder(Path.GetFileName(f), out var w) ? w : ct,
                            devices, score, grade, audited, kind == "device-audits"));
                    }
                    catch { }
                }
            }
        return list.OrderByDescending(e => e.When).ToList();
    }

    private static bool TryParseFolder(string name, out DateTime when) =>
        DateTime.TryParseExact(name, "yyyy-MM-dd_HHmmss", null, System.Globalization.DateTimeStyles.None, out when);

    public static List<string> SiteNames(string dataDir) =>
        All(dataDir).Where(e => !e.DeviceAudit).Select(e => e.Site).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>Full scans (not device audits) of one site, newest first.</summary>
    public static List<string> ScanFolders(string dataDir, string site) =>
        All(dataDir).Where(e => !e.DeviceAudit && (string.Equals(e.Site, site, StringComparison.OrdinalIgnoreCase)
                                                   || string.Equals(Path.GetFileName(Path.GetDirectoryName(Path.GetDirectoryName(e.Folder))), SafeName(site), StringComparison.OrdinalIgnoreCase)))
                    .Select(e => e.Folder).ToList();

    public static string SiteFolder(string dataDir, string site) => Path.Combine(dataDir, SafeName(site));

    public static ScanData? Newest(string dataDir)
    {
        var e = All(dataDir).FirstOrDefault(x => !x.DeviceAudit);
        if (e is null) return null;
        try { return ScanData.Load(e.Folder); } catch { return null; }
    }
}
