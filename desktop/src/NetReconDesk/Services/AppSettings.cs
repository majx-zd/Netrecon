using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace NetReconDesk.Services;

/// <summary>Persisted in %APPDATA%\NetReconDesk\settings.json.</summary>
public sealed class AppSettings
{
    public string DataFolder { get; set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "NetRecon");
    public string EnginePath { get; set; } = "";          // empty = built-in engine
    public string LastSite { get; set; } = "";
    public string Theme { get; set; } = "dark";           // dark | light | system (same as Windows)
    public string Profile { get; set; } = "standard";
    public string Adapter { get; set; } = "";
    public string Snmp { get; set; } = "public";
    public string ExtraRanges { get; set; } = "";         // before 0.29: one list for all sites (moved to SiteRanges on load)
    /// <summary>Extra routed ranges per site (site folder name → CIDR list), so one customer's ranges never end up in another's scan.</summary>
    public Dictionary<string, string> SiteRanges { get; set; } = new();
    public string RangesFor(string site) =>
        SiteRanges.FirstOrDefault(x => AppState.SameSite(x.Key, site)).Value ?? "";
    public void SetRanges(string site, string ranges)
    {
        if (string.IsNullOrWhiteSpace(site)) return;
        foreach (var k in SiteRanges.Keys.Where(k => AppState.SameSite(k, site)).ToList()) SiteRanges.Remove(k);
        if (!string.IsNullOrWhiteSpace(ranges)) SiteRanges[SiteStore.SafeName(site)] = ranges.Trim();
    }
    public string Ports { get; set; } = "";
    public string VlanProbe { get; set; } = "";
    public int ListenSeconds { get; set; }
    public bool Audit { get; set; } = true;
    public bool NoInternet { get; set; }
    public bool SnmpTables { get; set; }
    public bool SavePcap { get; set; }
    public bool NoNpcap { get; set; }
    public bool CsvSemicolon { get; set; } = true;
    public bool OpenReportWhenDone { get; set; }
    public int IdentifyListenSeconds { get; set; } = 60;
    public string MikrotikUser { get; set; } = "admin";
    public int MikrotikApiPort { get; set; } = 8728;
    public string SshUser { get; set; } = "";             // remembered SSH username (empty = current Windows user)
    public int SshPort { get; set; } = 22;
    public string WinboxPath { get; set; } = "";           // winbox.exe, picked once on the Discover page
    public bool RackFitView { get; set; }                 // racks resized to fit the visible area
    public bool RackAutoSnap { get; set; }                // close gaps after every add / remove
    public int UptimeDays { get; set; } = 7;               // period of the Uptime column: 7, 30 or 90
    public bool MonitorEnabled { get; set; }
    public string MonitorSite { get; set; } = "";
    public string MonitorProfile { get; set; } = "quick";
    public int MonitorIntervalMinutes { get; set; } = 60;

    public bool SyslogEnabled { get; set; }               // listen again when the app starts
    public int SyslogPort { get; set; } = 514;
    public string SyslogSite { get; set; } = "";
    public int SyslogKeepDays { get; set; } = 90;         // 0 = keep everything

    public List<Models.ScanSchedule> Schedules { get; set; } = new();
    public List<Models.TrafficWatch> TrafficWatches { get; set; } = new();
    public Models.MailSettings Mail { get; set; } = new();
    public Models.BrandSettings Brand { get; set; } = new();

    public static string Dir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "NetRecon");
    private static string OldFile => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "NetReconDesk", "settings.json");
    private static string FilePath => Path.Combine(Dir, "settings.json");
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };

    public static AppSettings Load()
    {
        try
        {
            if (!File.Exists(FilePath) && File.Exists(OldFile)) { Directory.CreateDirectory(Dir); File.Copy(OldFile, FilePath); }  // from "NetRecon Desk" 0.1.x
            if (File.Exists(FilePath)) return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new AppSettings();
        }
        catch { /* corrupt settings -> defaults */ }
        return new AppSettings();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Dir);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Opts));
        }
        catch { }
    }
}
