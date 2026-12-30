using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using NetReconDesk.Models;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Services;

/// <summary>Collects what the IP addresses page needs for a site. Nothing is asked over the network.</summary>
public static class IpamService
{
    public static Ipam Build(string site, ScanData? scan, IpNotes notes) =>
        Ipam.Build(scan, AppState.Alerts.For(site).Devices, Routers(site, scan), notes.Ranges);

    /// <summary>Last read of every vendor login, and of the Rack page's "Populate list". One entry per router, the newest read.</summary>
    private static List<IpRouter> Routers(string site, ScanData? scan)
    {
        var list = new List<(string key, IpRouter r)>();
        void Mikrotik(JsonObject mt, string label, DateTime time) =>
            list.Add((J.S(mt["serial"]) is { Length: > 0 } sn ? sn : J.S(mt["_host"]), IpRouter.FromMikrotik(mt, label, time)));
        try
        {
            foreach (var p in VendorService.LoadCache(site))
                try
                {
                    if (p.MikrotikJson.Length == 0) list.Add((p.AccountId, IpRouter.FromVlans(p)));
                    else if (JsonNode.Parse(p.MikrotikJson) is JsonObject mt) Mikrotik(mt, p.Source, p.Time);
                }
                catch { }
        }
        catch { }
        var newest = list.GroupBy(x => x.key).Select(g => g.OrderByDescending(x => x.r.Time).First().r).ToList();
        try
        {
            // has leases and ARP only, so it is used when no login read of the same router is there
            var file = Path.Combine(AppState.Sites.SiteFolder(site), "netrecon_mikrotik.json");
            if (File.Exists(file) && JsonNode.Parse(File.ReadAllText(file)) is JsonObject mt && FirmwareService.SameRouter(mt, scan))
            {
                var host = J.S(mt["_host"]);
                if (!newest.Any(r => r.HasLeases && r.Lans.Any(l => l.Gateway == host))) newest.Add(IpRouter.FromMikrotik(mt, "MikroTik " + host, File.GetLastWriteTime(file)));
            }
        }
        catch { }
        return newest;
    }
}
