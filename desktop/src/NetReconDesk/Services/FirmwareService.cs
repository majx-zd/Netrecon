using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using NetReconDesk.Models;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Services;

/// <summary>Firmware versions of one site, by address and MAC: from the scan, the saved vendor logins and the Discover page.</summary>
public sealed class FirmwareMap
{
    private readonly Dictionary<string, List<FirmwareInfo>> _byIp = new(), _byMac = new();

    public void Add(string ip, string mac, FirmwareInfo f)
    {
        if (ip.Length > 0) (_byIp.TryGetValue(ip, out var l) ? l : _byIp[ip] = new()).Add(f);
        else if (VendorHttp.NormMac(mac) is { Length: > 0 } m) (_byMac.TryGetValue(m, out var l2) ? l2 : _byMac[m] = new()).Add(f);
    }

    public FirmwareInfo? Find(string ip, string mac = "")
    {
        IEnumerable<FirmwareInfo> all = ip.Length > 0 && _byIp.TryGetValue(ip, out var a) ? a : Array.Empty<FirmwareInfo>();
        if (mac.Length > 0 && _byMac.TryGetValue(VendorHttp.NormMac(mac), out var b)) all = all.Concat(b);
        return FirmwareText.Best(all);
    }
}

public static class FirmwareService
{
    public static FirmwareMap Build(string site, ScanData? scan)
    {
        var map = new FirmwareMap();
        try { if (scan is not null) FromScan(map, scan); } catch { }
        if (site.Length == 0) return map;

        foreach (var p in VendorService.LoadCache(site))      // only this site's logins
        {
            try { if (p.MikrotikJson.Length > 0 && JsonNode.Parse(p.MikrotikJson) is JsonObject mt) FromRouter(map, mt, p.Time); } catch { }
            foreach (var d in p.Devices.Where(d => d.Firmware.Length > 0))
            {
                var f = new FirmwareInfo { Version = d.Firmware, Source = p.Source, Time = p.Time };
                map.Add(d.Ip, d.Mac, f);
            }
        }
        try
        {
            // "Populate list" read: the file could be left from another customer's router with the same address, so the MAC must fit
            var file = Path.Combine(AppState.Sites.SiteFolder(site), "netrecon_mikrotik.json");
            if (File.Exists(file) && JsonNode.Parse(File.ReadAllText(file)) is JsonObject mt && SameRouter(mt, scan)) FromRouter(map, mt, File.GetLastWriteTime(file));
        }
        catch { }
        try
        {
            // heard live on the network this PC is on: matched by MAC only, the address may exist at other sites too
            foreach (var d in AppState.Discovery.Snapshot().Where(d => d.Version.Length > 0))
            {
                var (os, v) = d.Vendor == "MikroTik" ? FromMikrotikVersion(d.Version) : ("", d.Version);
                foreach (var mac in d.Macs) map.Add("", mac, new FirmwareInfo { Os = os, Version = v, Source = "Discover (" + string.Join(", ", d.Protos.Take(2)) + ")", Time = d.Last.ToLocalTime(), Rank = 1 });
            }
        }
        catch { }
        return map;
    }

    /// <summary>"7.23.5 (long-term) Oct/01/2026 …" and "SwOS 2.18" from neighbour discovery.</summary>
    private static (string os, string version) FromMikrotikVersion(string s) =>
        FirmwareText.FromDescription(s) is { version.Length: > 0 } sw ? sw : ("RouterOS", s.Trim().Split(' ')[0]);

    private static void FromScan(FirmwareMap map, ScanData scan)
    {
        var time = scan.StartedAt?.AddSeconds(scan.DurationS);
        foreach (var h in J.Arr(scan.Raw["hosts"]).OfType<JsonObject>())
            foreach (var f in FirmwareText.FromHost(h, time)) map.Add(J.S(h["ip"]), J.S(h["mac"]), f);
        var l2 = scan.Raw["l2"] as JsonObject;
        foreach (var (key, field, name) in new[] { ("lldp", "sys_desc", "LLDP"), ("cdp", "software", "CDP") })
            foreach (var n in J.Arr(l2?[key]).OfType<JsonObject>())
            {
                var text = J.S(n[field]);
                var (os, v) = FirmwareText.FromDescription(text);
                // MikroTik's CDP software field is "MikroTik RouterOS 7.x …" or the bare version
                if (string.IsNullOrEmpty(v) && J.S(n["platform"]).Contains("MikroTik", StringComparison.OrdinalIgnoreCase) && RosVersion.TryParse(text.Split(' ')[0], out _)) (os, v) = ("RouterOS", text.Split(' ')[0]);
                if (string.IsNullOrEmpty(v)) continue;
                var f = new FirmwareInfo { Os = os, Version = v, Source = name, Time = time, Rank = 1 };
                foreach (var ip in J.Strs(n["mgmt_ip"])) map.Add(ip, "", f);
                map.Add("", J.S(n["src_mac"]), f);
            }
    }

    private static IEnumerable<JsonObject> Rows(JsonObject mt, string k) => (mt[k] as JsonArray ?? new()).OfType<JsonObject>();

    private static void FromRouter(FirmwareMap map, JsonObject mt, DateTime time)
    {
        var host = J.S(mt["_host"]);
        if (J.S(mt["version"]).Split(' ')[0] is { Length: > 0 } v)
        {
            var f = new FirmwareInfo { Os = "RouterOS", Version = v, Source = "router login", Time = time };
            foreach (var ip in Rows(mt, "addresses").Where(a => J.S(a["disabled"]) != "true").Select(a => J.S(a["address"]).Split('/')[0]).Append(host).Where(x => x.Length > 0).Distinct()) map.Add(ip, "", f);
        }
        // the router also hears the versions of the MikroTik devices next to it
        foreach (var n in Rows(mt, "neighbors"))
        {
            var text = J.S(n["version"]);
            if (text.Length == 0) continue;
            var (os, nv) = J.S(n["platform"]).Contains("MikroTik", StringComparison.OrdinalIgnoreCase) ? FromMikrotikVersion(text) : FirmwareText.FromDescription(text);
            if (string.IsNullOrEmpty(nv)) continue;
            var f = new FirmwareInfo { Os = os, Version = nv, Source = "neighbour list of " + (J.S(mt["identity"]) is { Length: > 0 } id ? id : host), Time = time, Rank = 1 };
            var ip = J.S(n["address"]).Split(',')[0].Trim();
            if (ip.Length == 0) ip = J.S(n["address4"]);
            if (ip.Contains('.')) map.Add(ip, "", f);
            map.Add("", J.S(n["mac-address"]), f);
        }
    }

    internal static bool SameRouter(JsonObject mt, ScanData? scan)
    {
        if (scan is null) return false;
        var macs = Rows(mt, "interfaces").Concat(Rows(mt, "ethernet")).Select(x => VendorHttp.NormMac(J.S(x["mac-address"]))).Where(m => m.Length > 0).ToHashSet();
        var ips = Rows(mt, "addresses").Select(a => J.S(a["address"]).Split('/')[0]).Append(J.S(mt["_host"])).ToHashSet();
        var host = scan.Hosts.FirstOrDefault(h => ips.Contains(h.Ip) && h.Mac.Length > 0);
        return host is not null && macs.Contains(VendorHttp.NormMac(host.Mac));
    }
}
