using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using NetReconDesk.Models;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Services;

/// <summary>A device that appeared or disappeared between a site's last two scans.</summary>
public sealed record DashAlert(string Site, bool Gone, string Label, string Detail, DateTime When, string Ip);

/// <summary>A starred device and what the site's newest scan says about it.</summary>
/// <param name="Online">null = can't tell: no scan yet, or the last scans never had it.</param>
/// <param name="LastSeen">Not in the newest scan: when one of the scans before still had it.</param>
public sealed record DashFavorite(string Site, Favorite Device, bool? Online, DateTime? LastSeen);

/// <summary>What the Dashboard shows for one site.</summary>
public sealed class SiteStatus
{
    public string Name { get; init; } = "";
    /// <summary>Newest scan folder, null = never scanned.</summary>
    public string? Folder { get; set; }
    public DateTime? When { get; set; }
    public bool Remote { get; set; }
    public int Online { get; set; }
    public int Offline { get; set; }
    public int Devices => Online + Offline;

    /// <summary>Newest scan that has a security audit (Scan &amp; Populate and remote reads have none).</summary>
    public string? AuditFolder { get; set; }
    public DateTime? AuditWhen { get; set; }
    public SecuritySummary Security { get; set; } = new();

    public int PortsUp { get; set; }
    public int PortsTotal { get; set; }
    /// <summary>Ports of switches read only through SNMP MAC tables: up = a device was seen on the port.</summary>
    public int PortsGuessed { get; set; }

    /// <summary>There is an earlier scan of the same kind to compare with.</summary>
    public bool Compared { get; set; }
    public List<DashAlert> Alerts { get; } = new();
    public List<DashFavorite> Favorites { get; } = new();
    public string Error { get; set; } = "";
}

/// <summary>
/// Reads the saved scans of every site and sums them up. Nothing is scanned or contacted: "online" means the device was in
/// the site's newest scan, "offline" that it was in one of the scans before but not in the newest.
/// </summary>
public static class DashboardService
{
    /// <summary>How many earlier scans are searched for devices that are missing now.</summary>
    public const int History = 5;

    private sealed record Seen(string Key, string Label, string Detail, bool VpnPeer, bool PeerOffline, string Ip, string Mac, string Name, string Type, string TypeLabel);
    private sealed record Snapshot(DateTime Stamp, DateTime When, bool Remote, List<Seen> Hosts, SecuritySummary Security);

    // scans never change once written, so each is parsed once
    private static readonly ConcurrentDictionary<string, Snapshot> Cache = new();

    public static List<SiteStatus> Read() => AppState.Sites.SiteNames().Select(ReadSite).ToList();

    private static SiteStatus ReadSite(string site)
    {
        var r = new SiteStatus { Name = site };
        try
        {
            var folders = AppState.Sites.ScanFolders(site).ToList();
            int first = 0;
            Snapshot? cur = null;
            for (; first < folders.Count && cur is null; first++) cur = Load(folders[first]);   // an unreadable scan is skipped
            if (cur is null)
            {
                if (folders.Count > 0) r.Error = "The scans of this site can't be read.";
                r.PortsUp = r.PortsTotal = 0;
                CountPorts(r, null);
                r.Favorites.AddRange(AppState.Favorites.For(site).Select(f => new DashFavorite(site, f, null, null)));
                return r;
            }
            r.Folder = folders[first - 1];
            r.When = cur.When;
            r.Remote = cur.Remote;

            // a scan from this PC and a read through the router see different devices: compare like with like
            var before = folders.Skip(first).Select(Load).OfType<Snapshot>().Where(s => s.Remote == cur.Remote).Take(History).ToList();
            var now = cur.Hosts.Select(h => h.Key).ToHashSet();
            var missing = before.SelectMany(s => s.Hosts).Where(h => !h.VpnPeer && !now.Contains(h.Key)).Select(h => h.Key).Distinct().Count();
            var peersOff = cur.Hosts.Where(h => h.PeerOffline).Select(h => h.Key).Distinct().Count();
            r.Online = now.Count - peersOff;
            r.Offline = missing + peersOff;

            ReadFavorites(r, cur, before);

            if (before.Count > 0)
            {
                r.Compared = true;
                var prev = before[0].Hosts.Select(h => h.Key).ToHashSet();
                foreach (var h in before[0].Hosts.Where(h => !h.VpnPeer && !now.Contains(h.Key)).DistinctBy(h => h.Key))
                    r.Alerts.Add(new DashAlert(site, true, h.Label, h.Detail, cur.When, h.Ip));
                foreach (var h in cur.Hosts.Where(h => !prev.Contains(h.Key)).DistinctBy(h => h.Key))
                    r.Alerts.Add(new DashAlert(site, false, h.Label, h.Detail, cur.When, h.Ip));
            }

            foreach (var f in folders.Skip(first - 1))
                if (Load(f) is { Security.Present: true } a) { r.AuditFolder = f; r.AuditWhen = a.When; r.Security = a.Security; break; }

            CountPorts(r, ScanData.Load(r.Folder));
        }
        catch (Exception e) { r.Error = e.Message; }
        return r;
    }

    private static void ReadFavorites(SiteStatus r, Snapshot cur, List<Snapshot> before)
    {
        var list = AppState.Favorites.For(r.Name);
        if (list.Count == 0) return;
        var found = FavoriteService.Match(list, cur.Hosts, h => h.Mac, h => h.Ip);
        foreach (var (f, h) in found)
        {
            if (h.Mac.Length > 0) f.Mac = h.Mac.ToLowerInvariant();
            if (h.Ip.Length > 0) f.Ip = h.Ip;
            if (h.Name.Length > 0) f.Name = h.Name;
            if (h.TypeLabel.Length > 0) (f.Type, f.TypeLabel) = (h.Type, h.TypeLabel);
        }
        AppState.Favorites.Learn(r.Name, found.Keys);
        foreach (var f in list)
        {
            if (found.TryGetValue(f, out var h)) { r.Favorites.Add(new DashFavorite(r.Name, f, !h.PeerOffline, null)); continue; }
            var last = before.FirstOrDefault(s => FavoriteService.Match(new[] { f }, s.Hosts, x => x.Mac, x => x.Ip).Count > 0);
            r.Favorites.Add(new DashFavorite(r.Name, f, last is null ? null : false, last?.When));
        }
    }

    private static Snapshot? Load(string folder)
    {
        try
        {
            var stamp = File.GetLastWriteTimeUtc(Path.Combine(folder, "scan.json"));
            if (Cache.TryGetValue(folder, out var hit) && hit.Stamp == stamp) return hit;
            var s = ScanData.Load(folder);
            var hosts = s.Hosts.Select(h => new Seen(ScanDiff.Key(h), ScanDiff.Label(h),
                string.Join("  ·  ", new[] { h.TypeLabel, h.VendorModel }.Where(x => x.Length > 0)),
                h.IsVpnPeer, h.IsVpnPeer && h.VpnDetail.Contains(": offline", StringComparison.OrdinalIgnoreCase),
                h.Ip, h.Mac, h.Name, h.Type, h.TypeLabel)).ToList();
            return Cache[folder] = new Snapshot(stamp, s.StartedAt ?? stamp.ToLocalTime(), s.Remote, hosts, s.Security);
        }
        catch { return null; }
    }

    // ------------------------------------------------------------------ switch / router ports

    /// <summary>Interfaces that are not a socket on the device.</summary>
    private static readonly Regex NotAPort =
        new(@"^(lan|wlan|wifi|wi-fi|vlan|vl\d|bridge|br\d|br-|lo\d*$|loopback|bond|lag|trk|po\d|port-channel|ae\d|pppoe|wg|wireguard|l2tp|gre|eoip|vxlan|tun|cpu|null|mgmt-vlan)(?!\d*-port)", RegexOptions.IgnoreCase);

    private static bool IsLanSocket(string name) => Regex.IsMatch(name, @"^lan\s?\d+$", RegexOptions.IgnoreCase);

    /// <summary>Same sources as the Rack page: SNMP MAC tables of the scan, the last MikroTik read and the vendor logins.</summary>
    private static void CountPorts(SiteStatus r, ScanData? scan)
    {
        try
        {
            var list = RackDevice.FromScan(scan, Array.Empty<SocketRow>());
            var mtPath = Path.Combine(AppState.Sites.SiteFolder(r.Name), "netrecon_mikrotik.json");
            if (File.Exists(mtPath) && JsonNode.Parse(File.ReadAllText(mtPath)) is JsonObject mt)
            {
                var host = mt["_host"]?.ToString() ?? "";
                if (!OtherSitesLogin(host, r.Name, scan)) RackDevice.ApplyMikrotik(list, mt, host, scan);
            }
            VendorService.ApplyAll(list, VendorService.LoadCache(r.Name), scan);

            foreach (var d in list)
            {
                var ports = d.Ports.Where(p => !p.IsAir && (IsLanSocket(p.Name) || !NotAPort.IsMatch(p.Name))).ToList();
                if (ports.Any(p => p.Running is not null))
                {
                    ports = ports.Where(p => p.Running is not null).ToList();
                    r.PortsTotal += ports.Count;
                    r.PortsUp += ports.Count(p => p.Running == true);
                }
                else if (scan is not null && scan.Switches.ContainsKey(d.Ip))
                {
                    r.PortsTotal += ports.Count;
                    r.PortsGuessed += ports.Count;
                    r.PortsUp += ports.Count(p => p.Devices.Count > 0);
                }
            }
        }
        catch (Exception e) { r.Error = "Ports: " + e.Message; }
    }

    /// <summary>The saved MikroTik read belongs to another site (same rule as the Rack page).</summary>
    private static bool OtherSitesLogin(string host, string site, ScanData? scan)
    {
        if (host.Length == 0) return false;
        var owners = VendorService.Store.Accounts.ToList().Where(a => !a.IsSnmp && a.NetSite.Length > 0 && a.Host.Equals(host, StringComparison.OrdinalIgnoreCase)).ToList();
        if (owners.Count == 0 || owners.Any(a => VendorService.ForSite(a, site))) return false;
        return !(scan is not null && Ip4.TryParse(host, out var ip) &&
                 scan.Subnets.Any(n => Ip4.TryCidr(n, out var net, out var bits) && Ip4.In(ip, net, bits)));
    }
}
