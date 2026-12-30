using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>Shared app-wide state: settings, engine, the scan currently shown in the dashboard pages.</summary>
public static class AppState
{
    public static AppSettings Settings { get; private set; } = new();
    public static EngineService Engine { get; private set; } = null!;
    public static SiteStore Sites { get; private set; } = null!;
    public static MonitorService Monitor { get; private set; } = null!;
    public static AlertService Alerts { get; private set; } = null!;
    public static ChangeLogService Changes { get; } = new();
    public static UptimeService Uptime { get; private set; } = null!;
    public static FavoriteService Favorites { get; } = new();
    public static ScheduleService Schedule { get; private set; } = null!;
    public static SyslogService Syslog { get; } = new();
    public static TrafficRecorder Traffic { get; private set; } = null!;
    public static Discovery.DiscoveryService Discovery { get; } = new();

    /// <summary>Last Wi-Fi security review of this session (live netsh data), for reports.</summary>
    public static WifiReview? LastWifiReview { get; set; }

    private static ScanData? _current;
    public static ScanData? CurrentScan
    {
        get => _current;
        set
        {
            SaveOpenEdits();
            _current = value;
            // Opening a scan of another site switches the app to that site.
            var siteChanged = value is { Site.Length: > 0 } && !SameSite(value.Site, Settings.LastSite);
            if (siteChanged) { Settings.LastSite = value!.Site.Trim(); TrySaveSettings(); }
            CurrentScanChanged?.Invoke(value);
            if (siteChanged) CurrentSiteChanged?.Invoke(Settings.LastSite);
        }
    }
    public static event Action<ScanData?>? CurrentScanChanged;

    /// <summary>The site (customer) the whole app is working on. Devices, Rack, Topology, Security, Monitoring
    /// and new scans all follow it. Persisted as Settings.LastSite.</summary>
    public static string CurrentSite => Settings.LastSite;
    public static event Action<string>? CurrentSiteChanged;

    public static bool SameSite(string? a, string? b) =>
        !string.IsNullOrWhiteSpace(a) && !string.IsNullOrWhiteSpace(b) &&
        string.Equals(SiteStore.SafeName(a), SiteStore.SafeName(b), StringComparison.OrdinalIgnoreCase);

    /// <summary>The files of a site were replaced (import), raised before its data is loaded again.</summary>
    public static event Action<string>? SiteReloaded;

    /// <summary>Without asking (see <see cref="SwitchSiteAsync"/> for clicks). Switch the app to a site: creates its folder if needed and loads its newest scan (or none).</summary>
    /// <param name="reload">Load it again even when it is the current site (its files changed on disk).</param>
    public static void SelectSite(string site, bool reload = false)
    {
        site = (site ?? "").Trim();
        if (site.Length == 0) return;
        try { System.IO.Directory.CreateDirectory(System.IO.Path.Combine(Sites.SiteFolder(site), "scans")); } catch { }
        var same = SameSite(site, Settings.LastSite) && (_current is null || SameSite(_current.Site, site));
        if (!same) SaveOpenEdits();
        Settings.LastSite = site;
        TrySaveSettings();
        if (same && !reload) return;
        if (reload) SiteReloaded?.Invoke(site);
        ScanData? scan = null;
        try { if (Sites.NewestScan(site) is { } f) scan = ScanData.Load(f); } catch { }
        _current = scan;
        CurrentScanChanged?.Invoke(scan);
        CurrentSiteChanged?.Invoke(site);
    }

    // ------------------------------------------------------------------ switching by the user

    /// <summary>Shows the "save changes and switch?" window. Set by the main window; without it (tests) the switch goes ahead.</summary>
    public static Func<SiteSwitch, Task<bool>>? SiteSwitchPrompt { get; set; }
    private static bool _asking;

    /// <summary>Raised before the app leaves a site: write what is still being typed. Add a line to the list for what could not be saved.</summary>
    public static event Action<List<string>>? SavingEdits;

    public static List<string> SaveOpenEdits()
    {
        var errors = new List<string>();
        foreach (var h in SavingEdits?.GetInvocationList() ?? Array.Empty<Delegate>())
            try { ((Action<List<string>>)h)(errors); } catch (Exception e) { errors.Add(e.Message); }
        return errors;
    }

    /// <summary>Every click that switches the site goes through here: asks first, then switches.</summary>
    /// <returns>False when the user stayed at the site that was open.</returns>
    public static async Task<bool> SwitchSiteAsync(string site)
    {
        site = (site ?? "").Trim();
        if (site.Length == 0 || !await ConfirmSwitchAsync(site)) return false;
        SelectSite(site);
        return true;
    }

    /// <summary>Opens a scan, and asks first when it belongs to another site.</summary>
    public static async Task<bool> OpenScanAsync(ScanData scan)
    {
        if (scan.Site.Length > 0 && !await ConfirmSwitchAsync(scan.Site)) return false;
        CurrentScan = scan;
        return true;
    }

    private static async Task<bool> ConfirmSwitchAsync(string site)
    {
        if (SiteSwitchPrompt is null || CurrentSite.Length == 0 || SameSite(site, CurrentSite)) return true;
        if (_asking) return false;
        _asking = true;
        try
        {
            var isNew = !Sites.SiteNames().Any(n => SameSite(n, site));
            return await SiteSwitchPrompt(new SiteSwitch(CurrentSite, site, isNew, Engine.ScanRunning));
        }
        finally { _asking = false; }
    }

    private static void TrySaveSettings() { try { Settings.Save(); } catch { } }

    /// <summary>Raised by pages that want the shell to switch page (e.g. "open in Overview").</summary>
    public static event Action<string>? NavigateRequested;
    public static void Navigate(string page) => NavigateRequested?.Invoke(page);

    /// <summary>Opens the Tools page and traces the route to an address (right-click on a device).</summary>
    public static event Action<string>? TraceRequested;
    public static void Trace(string host) { Navigate("tools"); TraceRequested?.Invoke(host); }

    /// <summary>Opens the Devices page and selects a device of the current scan (Dashboard favorites).</summary>
    public static event Action<string>? DeviceRequested;
    public static void ShowDevice(string ip) { Navigate("devices"); DeviceRequested?.Invoke(ip); }

    /// <summary>Opens a page and shows one thing on it (a click on a number or line of the Dashboard and Overview).
    /// devices: "offline" (value = IP to mark, or ""), "type"; security: "levels" (comma list); changes: "kind"; ipam: "subnet"; topology: "vlan".</summary>
    public static event Action<string, string, string>? PageRequested;
    public static void Show(string page, string what, string value = "") { Navigate(page); PageRequested?.Invoke(page, what, value); }

    /// <summary>Opens the Config backup page and backs up the device of this login.</summary>
    public static event Action<Vendors.VendorAccount>? ConfigBackupRequested;
    public static void BackupConfig(Vendors.VendorAccount login) { Navigate("configs"); ConfigBackupRequested?.Invoke(login); }

    /// <summary>Opens the Config backup page and compares this backup with the one before it (Changes page).</summary>
    public static event Action<string>? ConfigFileRequested;
    public static void ShowConfigChange(string file) { Navigate("configs"); ConfigFileRequested?.Invoke(file); }

    public static void Init()
    {
        Settings = AppSettings.Load();
        if (Settings.ExtraRanges.Length > 0 && Settings.LastSite.Length > 0)
        {
            if (Settings.RangesFor(Settings.LastSite).Length == 0) Settings.SetRanges(Settings.LastSite, Settings.ExtraRanges);
            Settings.ExtraRanges = "";
            Settings.Save();
        }
        Engine = new EngineService(Settings);
        Sites = new SiteStore(Settings);
        Alerts = new AlertService();
        Uptime = new UptimeService(Alerts);
        Monitor = new MonitorService();
        Schedule = new ScheduleService();
        Traffic = new TrafficRecorder();
        try
        {
            // A site that exists but has no scans yet stays selected (empty), it doesn't fall back to another site.
            var siteExists = Settings.LastSite.Length > 0 && System.IO.Directory.Exists(Sites.SiteFolder(Settings.LastSite));
            var last = siteExists ? Sites.NewestScan(Settings.LastSite) : Sites.NewestScan(null);
            if (last is not null) _current = ScanData.Load(last);
            if (!siteExists && _current is { Site.Length: > 0 } c) Settings.LastSite = c.Site;
        }
        catch { }
        try { Monitor.Init(); } catch { }
        try { Schedule.Init(); } catch { }
        try { Syslog.Init(); } catch { }
        try { Traffic.Init(); } catch { }
    }

    /// <summary>The app is closing: save what is still being typed.</summary>
    public static event Action? Closing;

    public static void Shutdown()
    {
        try { Closing?.Invoke(); } catch { }
        Settings.Save();
        Monitor.Stop();
        Schedule.Shutdown();
        Syslog.Stop(keepOn: true);
        Traffic.Shutdown();
        Discovery.Stop();
        Engine.StopAll();
    }
}

/// <summary>The question "save changes and switch?".</summary>
public sealed record SiteSwitch(string From, string To, bool IsNew, bool ScanRunning);
