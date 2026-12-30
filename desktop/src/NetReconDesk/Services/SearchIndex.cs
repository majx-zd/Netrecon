using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>The parts of the global search that are read from disk: devices of the other sites and the saved configs of the open one.</summary>
public static class SearchIndex
{
    private sealed record Dev(string Title, string Detail, string Type, string Ip, string Mac, string[] Names, string Text);

    // a scan and a saved config never change once written, so each is read once
    private static readonly ConcurrentDictionary<string, List<Dev>> Scans = new();
    private static readonly ConcurrentDictionary<(string path, DateTime time), IReadOnlyList<ConfigLine>> Files = new();

    public static IEnumerable<string> NamesOf(HostInfo h) => h.Hostnames.Append(h.Ip).Append(h.Mac).Append(SearchText.BareMac(h.Mac));
    public static string DetailOf(HostInfo h) => string.Join("  ·  ", new[] { h.Name.Length > 0 ? h.Ip : "", h.TypeLabel, h.VendorModel }.Where(x => x.Length > 0));

    /// <summary>Devices in the newest scan of every site except the open one.</summary>
    public static List<SearchItem> OtherSites(string openSite, Func<string, string, Task<object?>> select)
    {
        var list = new List<SearchItem>();
        foreach (var site in AppState.Sites.SiteNames().Where(s => !AppState.SameSite(s, openSite)))
        {
            var folder = AppState.Sites.NewestScan(site);
            if (folder is null) continue;
            if (!Scans.TryGetValue(folder, out var devices))
            {
                try { devices = ScanData.Load(folder).Hosts.Select(h => new Dev(h.DisplayName, DetailOf(h), h.Type, h.Ip, h.Mac, NamesOf(h).ToArray(), h.SearchText)).ToList(); }
                catch { continue; }   // unreadable or being written: the Dashboard says so
                Scans[folder] = devices;
            }
            foreach (var d in devices)
                list.Add(new SearchItem
                {
                    Category = SearchCategory.Devices, Title = d.Title, Detail = d.Detail, IconKey = "IconDevices", Brush = () => Palette.TypeBrush(d.Type),
                    OtherSite = site, Page = "devices", Names = d.Names, Text = d.Text, Select = () => select(d.Ip, d.Mac),
                });
        }
        return list;
    }

    /// <summary>Saved configs of a site: every backup by device, date and file name, the newest of each device also by its text.</summary>
    public static List<SearchItem> Configs(string site, Func<string, int, Task<object?>> select)
    {
        var list = new List<SearchItem>();
        List<ConfigSnapshot> all;
        try { all = ConfigStore.Load(site); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return list; }
        foreach (var g in all.GroupBy(s => s.AccountId.Length > 0 ? s.AccountId : "|" + s.Device))
        {
            bool newest = true;
            foreach (var s in g)   // newest first
            {
                IReadOnlyList<ConfigLine> lines = Array.Empty<ConfigLine>();
                if (newest)
                    try { lines = Files.GetOrAdd((s.Path, File.GetLastWriteTimeUtc(s.Path)), _ => ConfigDiff.Lines(File.ReadAllText(s.Path)).Select(SearchText.Mask).ToList()); }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                list.Add(new SearchItem
                {
                    Category = SearchCategory.Configs, Title = s.Device, Detail = $"{s.Time:dd.MM.yyyy HH:mm}  ·  {(newest ? "newest backup" : "older backup")}", IconKey = "IconSave", Page = "configs",
                    Names = new[] { s.Host, s.File }, Text = "config backup " + s.Kind, Lines = lines,
                    Select = () => select(s.File, 0), SelectLine = l => select(s.File, l.No),
                });
                newest = false;
            }
        }
        return list;
    }

    // ------------------------------------------------------------------ settings

    private static SearchItem Setting(string page, string where, string title, string control, string words = "") => new()
    {
        Category = SearchCategory.Settings, Title = title, Detail = where, IconKey = "IconSettings", Page = page, Text = "settings options " + words, Select = () => Task.FromResult<object?>(control),
    };
    private static SearchItem App(string title, string control, string words = "") => Setting("settings", "Settings", title, control, words);
    private static SearchItem Scan(string title, string control, string words = "") => Setting("scan", "Scan options", title, control, words);

    /// <summary>The third value is the x:Name of the control in SettingsView, MailSettingsView or ScanView. A new option goes here too.</summary>
    public static readonly IReadOnlyList<SearchItem> Settings = new[]
    {
        App("Theme", "SetTheme", "dark light mode appearance colours colors windows"),
        App("Npcap driver", "SetNpcap", "packet capture winpcap install download no-npcap"),
        App("Vendor database (OUI)", "SetOui", "mac manufacturer ieee update"),
        App("Data folder", "SetDataFolder", "storage location scans sites path"),
        App("CSV separator", "SetCsv", "semicolon excel export"),
        App("Socket identify time", "SetIdentify", "listen seconds lldp cdp"),
        App("SSH user and port", "SetSsh", "login terminal username"),
        App("Email reports (SMTP)", "SetMail", "mail server gmail recipients sender password encryption tls test"),
        App("Company details for client reports", "SetBrand", "brand logo company client report pdf colour contact"),
        App("Scanner engine", "SetEngine", "custom netrecon.exe built-in adapters help version"),
        App("Run as administrator", "SetPermissions", "admin permissions restart elevated"),
        Scan("Scan profile", "SetProfile", "quick standard deep passive"),
        Scan("Network adapter", "SetAdapter", "interface nic card"),
        Scan("SNMP communities", "SetSnmp", "v2c public"),
        Scan("Minimum listen time", "SetListen", "seconds passive"),
        Scan("Extra ranges", "SetRanges", "routed subnets cidr"),
        Scan("Ports to scan", "SetPorts", "tcp list"),
        Scan("VLAN probe", "SetVlanProbe", "trunk tagged"),
        Scan("Security audit", "SetAudit", "findings score"),
        Scan("Read MAC tables from all SNMP hosts", "SetSnmpTables", "switch bridge fdb"),
        Scan("No internet tests", "SetNoInternet", "offline egress public ip"),
        Scan("Save .pcap", "SetPcap", "packet capture wireshark"),
        Scan("Scan VPN peers", "SetVpn", "radmin tailscale zerotier"),
        Scan("Open HTML report when done", "SetOpenReport", "browser"),
    };
}
