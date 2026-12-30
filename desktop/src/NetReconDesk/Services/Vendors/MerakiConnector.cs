using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using static NetReconDesk.Services.Vendors.VendorHttp;

namespace NetReconDesk.Services.Vendors;

/// <summary>Cisco Meraki Dashboard API v1 (read-only, API key).</summary>
public static class MerakiConnector
{
    public static async Task<VendorPull> PullAsync(VendorAccount a, CancellationToken ct)
    {
        var key = a.GetSecret();
        if (key.Length == 0) throw new VendorException("Paste the Meraki Dashboard API key.");
        var host = a.Host.Trim().Length > 0 && !a.Host.Contains("meraki.com") ? a.Host : "api.meraki.com";
        using var http = new VendorHttp(BaseUrl(host, 443, 443) + "/api/v1", acceptSelfSigned: false);
        http.Headers["Authorization"] = "Bearer " + key;

        async Task<JsonNode?> Get(string path)
        {
            for (int i = 0; i < 3; i++)
            {
                var (c, j, _) = await http.GetAsync(path, ct);
                if (c == 429) { await Task.Delay(1200, ct); continue; }   // rate limit: wait and ask again (not a login retry)
                if (c is 401 or 403) throw new VendorException("Meraki refused the API key (check it is enabled for this organization).");
                // the dashboard redirects to the shard that hosts the org
                if (c is 301 or 302 or 307 or 308 && http.Last?.Headers.Location is { } loc) { var (c2, j2, _) = await http.GetAsync(loc.ToString(), ct); return c2 == 200 ? j2 : null; }
                return c == 200 ? j : null;
            }
            return null;
        }

        var orgs = Arr(await Get("organizations")).ToList();
        if (a.Site.Trim().Length > 0) orgs = orgs.Where(o => S(o, "id") == a.Site.Trim() || S(o, "name").Equals(a.Site.Trim(), StringComparison.OrdinalIgnoreCase)).ToList();
        var pull = new VendorPull { Source = "Meraki dashboard" };
        foreach (var org in orgs.Take(5))
        {
            var oid = S(org, "id");
            var statuses = Arr(await Get($"organizations/{oid}/devices/statuses")).ToDictionary(s => S(s, "serial"), s => s);
            foreach (var d in Arr(await Get($"organizations/{oid}/devices")))
            {
                var serial = S(d, "serial");
                var type = S(d, "productType");
                if (type is "camera" or "sensor") continue;
                var st = statuses.GetValueOrDefault(serial);
                var vd = new VDevice
                {
                    Name = S(d, "name") is { Length: > 0 } n ? n : serial, Ip = S(d, "lanIp") is { Length: > 0 } ip ? ip : S(st, "lanIp"),
                    Mac = NormMac(S(d, "mac")), Vendor = "Cisco Meraki", Model = "Meraki " + S(d, "model"), Firmware = S(d, "firmware"), Serial = serial,
                    Kind = type switch { "appliance" or "cellularGateway" => "router", "wireless" => "ap", _ => "switch" },
                    Status = S(st, "status"),
                };
                if (type == "switch")
                {
                    var cfg = Arr(await Get($"devices/{serial}/switch/ports")).ToDictionary(p => S(p, "portId"), p => p);
                    foreach (var p in Arr(await Get($"devices/{serial}/switch/ports/statuses")))
                    {
                        var pid = S(p, "portId");
                        var c = cfg.GetValueOrDefault(pid);
                        var vp = new VPort
                        {
                            Index = int.TryParse(pid, out var ix) ? ix : 0, Name = pid, Label = S(c, "name"),
                            Up = S(p, "status") == "Connected", Disabled = B(p, "enabled") == false,
                            Speed = S(p, "speed") switch { "10 Mbps" => "10M", "100 Mbps" => "100M", "1 Gbps" => "1G", "2.5 Gbps" => "2.5G", "5 Gbps" => "5G", "10 Gbps" => "10G", "25 Gbps" => "25G", "40 Gbps" => "40G", _ => "" },
                            Poe = B(c, "poeEnabled") == true ? "out" : "", IsUplink = B(p, "isUplink") == true,
                            Pvid = (int)D(c, "vlan") is > 0 and var v ? v : 1, Trunk = S(c, "type") == "trunk",
                            Neighbor = S(p["lldp"], "systemName") is { Length: > 0 } ln ? $"{ln} {S(p["lldp"], "portId")}" : S(p["cdp"], "deviceId"),
                            NeighborPort = S(p["lldp"], "portId") is { Length: > 0 } lp ? lp : S(p["cdp"], "portId"),
                        };
                        if (vp.Trunk && S(c, "allowedVlans") is { Length: > 0 } av && av != "all")
                            vp.Tagged = ExpandList(av).Where(x => x != vp.Pvid).ToList();
                        vd.Ports.Add(vp);
                    }
                    foreach (var cl in Arr(await Get($"devices/{serial}/clients?timespan=3600")))
                    {
                        var vp = vd.Ports.FirstOrDefault(p => p.Name == S(cl, "switchport"));
                        vp?.Clients.Add(new VClient { Mac = NormMac(S(cl, "mac")), Ip = S(cl, "ip"), Name = S(cl, "description") is { Length: > 0 } dn ? dn : S(cl, "dhcpHostname"), Vlan = S(cl, "vlan") });
                    }
                    vd.Ports.Sort((x, y) => x.Index.CompareTo(y.Index));
                }
                pull.Devices.Add(vd);
            }
        }
        pull.Note = $"{pull.Devices.Count} Meraki devices from {orgs.Count} organization(s).";
        return pull;
    }

    public static List<int> ExpandList(string s)
    {
        var list = new List<int>();
        foreach (var part in s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var r = part.Split('-');
            if (r.Length == 2 && int.TryParse(r[0], out var x) && int.TryParse(r[1], out var y) && y >= x && y - x < 4096) list.AddRange(Enumerable.Range(x, y - x + 1));
            else if (int.TryParse(part, out var z)) list.Add(z);
        }
        return list.Distinct().OrderBy(v => v).ToList();
    }
}
