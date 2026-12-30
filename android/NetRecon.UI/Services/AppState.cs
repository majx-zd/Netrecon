using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using NetRecon.UI.Models;

namespace NetRecon.UI.Services;

/// <summary>Shared app-wide state: platform services, settings, the scan currently shown in the pages.</summary>
public static class AppState
{
    public static IPlatform Platform { get; private set; } = null!;
    public static Settings Settings { get; private set; } = new();
    public static MonitorService Monitor { get; private set; } = null!;

    public static SiteStore Sites { get; private set; } = null!;

    /// <summary>Runs a scan for the rack's Scan &amp; Populate (site, SNMP communities); set by the main view model.</summary>
    public static Func<string, string, System.Threading.Tasks.Task<ScanData?>>? RackScanRunner { get; set; }

    private static ScanData? _current;
    public static ScanData? CurrentScan
    {
        get => _current;
        set
        {
            _current = value;
            // Opening a scan of another site switches the app to that site.
            var siteChanged = value is { Site.Length: > 0 } && !SameSite(value.Site, Settings.LastSite);
            if (siteChanged) { Settings.LastSite = value!.Site.Trim(); SaveSettings(); }
            CurrentScanChanged?.Invoke(value);
            if (siteChanged) CurrentSiteChanged?.Invoke(Settings.LastSite);
        }
    }
    public static event Action<ScanData?>? CurrentScanChanged;

    /// <summary>The site (customer) the app is working on. Devices, Rack, Security, Monitoring and new scans follow it.</summary>
    public static string CurrentSite => Settings.LastSite;
    public static event Action<string>? CurrentSiteChanged;

    public static bool SameSite(string? a, string? b) =>
        !string.IsNullOrWhiteSpace(a) && !string.IsNullOrWhiteSpace(b) &&
        string.Equals(SiteStore.SafeName(a), SiteStore.SafeName(b), StringComparison.OrdinalIgnoreCase);

    /// <summary>Switch the app to a site: creates its folder if needed and loads its newest scan (or none).</summary>
    public static void SelectSite(string site)
    {
        site = (site ?? "").Trim();
        if (site.Length == 0) return;
        try { System.IO.Directory.CreateDirectory(System.IO.Path.Combine(Sites.SiteFolder(site), "scans")); } catch { }
        var same = SameSite(site, Settings.LastSite) && (_current is null || SameSite(_current.Site, site));
        Settings.LastSite = site;
        SaveSettings();
        if (same) return;
        ScanData? scan = null;
        try { if (Sites.NewestScan(site) is { } f) scan = ScanData.Load(f); } catch { }
        _current = scan;
        CurrentScanChanged?.Invoke(scan);
        CurrentSiteChanged?.Invoke(site);
    }

    public static event Action<string>? NavigateRequested;
    public static void Navigate(string page) => NavigateRequested?.Invoke(page);

    /// <summary>"show this device" from the map or security page</summary>
    public static event Action<string>? ShowDeviceRequested;
    public static void ShowDevice(string ip) => ShowDeviceRequested?.Invoke(ip);

    public static void Init(IPlatform platform)
    {
        Platform = platform;
        Settings = Settings.Load(platform.DataDir);
        Sites = new SiteStore(Settings);
        try
        {
            // A site that exists but has no scans yet stays selected (empty), it doesn't fall back to another site.
            var siteExists = Settings.LastSite.Length > 0 && System.IO.Directory.Exists(Sites.SiteFolder(Settings.LastSite));
            var last = siteExists ? Sites.NewestScan(Settings.LastSite) : null;
            _current = last is not null ? ScanData.Load(last) : siteExists ? null : ScanStore.Newest(platform.DataDir);
            if (!siteExists && _current is { Site.Length: > 0 } c) Settings.LastSite = c.Site;
        }
        catch { }
        Monitor = new MonitorService();
    }

    public static void SaveSettings() => Settings.Save(Platform.DataDir);

    public static TopLevel? Top => Application.Current?.ApplicationLifetime switch
    {
        ISingleViewApplicationLifetime s => TopLevel.GetTopLevel(s.MainView),
        IClassicDesktopStyleApplicationLifetime d => d.MainWindow,
        _ => null,
    };

    public static void Copy(string? text)
    {
        if (string.IsNullOrEmpty(text)) return;
        try { _ = Top?.Clipboard?.SetTextAsync(text); } catch { }
        Toast?.Invoke("Copied");
    }

    /// <summary>Wi-Fi changed, app resumed or a permission was granted: re-read the network info.</summary>
    public static event Action? NetworkChanged;
    public static void RaiseNetworkChanged() => NetworkChanged?.Invoke();

    public static event Action<string>? Toast;
    public static void ShowToast(string text) => Toast?.Invoke(text);
}
