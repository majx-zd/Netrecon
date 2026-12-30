using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using static NetReconDesk.Services.Vendors.VendorHttp;

namespace NetReconDesk.Services.Vendors;

/// <summary>TP-Link Omada controller (software, OC200/OC300, v5+ web API): /api/info → omadacId, /{id}/api/v2/login → Csrf-Token.</summary>
public static class OmadaConnector
{
    public static async Task<VendorPull> PullAsync(VendorAccount a, CancellationToken ct)
    {
        var pass = a.GetSecret();
        if (a.User.Length == 0 || pass.Length == 0) throw new VendorException("Enter the Omada controller username and password.");
        using var http = new VendorHttp(BaseUrl(a.Host, a.Port, 8043), a.AcceptSelfSigned);
        var (code, info, _) = await http.GetAsync("api/info", ct);
        var cid = S(info?["result"], "omadacId");
        if (code != 200 || cid.Length == 0)
            throw new VendorException($"No Omada controller answered at {http.Base} (HTTP {code}). The software controller uses port 8043, OC200/OC300 use 443.");
        var (lc, login, _) = await http.PostAsync($"{cid}/api/v2/login", new JsonObject { ["username"] = a.User, ["password"] = pass }, ct);
        var token = S(login?["result"], "token");
        if (lc != 200 || D(login, "errorCode") != 0 || token.Length == 0)
            throw new VendorException($"Omada login failed ({(S(login, "msg") is { Length: > 0 } m ? m : "wrong username or password")}). Nothing is retried automatically.");
        http.Headers["Csrf-Token"] = token;

        async Task<List<JsonObject>> List(string path)
        {
            var sep = path.Contains('?') ? '&' : '?';
            var (c, j, _) = await http.GetAsync($"{cid}/api/v2/{path}{sep}currentPage=1&currentPageSize=1000", ct);
            if (c != 200 || j is null) return new();
            var r = j["result"];
            return (r is JsonArray ? Arr(r) : Arr(r?["data"])).ToList();
        }

        var pull = new VendorPull { Source = "Omada " + http.Base.Host };
        try
        {
            var sites = await List("sites");
            var wanted = a.Site.Trim();
            foreach (var site in sites.Where(s => wanted.Length == 0 || S(s, "name").Equals(wanted, StringComparison.OrdinalIgnoreCase)).Take(10))
            {
                var sid = S(site, "id");
                var nets = await List($"sites/{sid}/setting/lan/networks");
                foreach (var n in nets)
                {
                    int vid = (int)D(n, "vlan"); if (vid <= 0) vid = 1;
                    var gs = S(n, "gatewaySubnet");
                    if (!pull.Vlans.Any(v => v.Id == vid))
                        pull.Vlans.Add(new VVlan { Id = vid, Name = S(n, "name"), Subnet = Cidr(gs), Gateway = gs.Split('/')[0], Dhcp = B(n["dhcpSettings"], "enable") == true, PoolStart = S(n["dhcpSettings"], "ipaddrStart"), PoolEnd = S(n["dhcpSettings"], "ipaddrEnd") });
                }
                var byMac = new Dictionary<string, VDevice>(StringComparer.OrdinalIgnoreCase);
                foreach (var d in await List($"sites/{sid}/devices"))
                {
                    var type = S(d, "type");
                    var vd = new VDevice
                    {
                        Name = S(d, "name"), Ip = S(d, "ip"), Mac = NormMac(S(d, "mac")), Vendor = "TP-Link",
                        Model = "TP-Link " + (S(d, "showModel") is { Length: > 0 } sm ? sm : S(d, "model")),
                        Firmware = S(d, "firmwareVersion") is { Length: > 0 } fw ? fw : S(d, "version"),
                        Kind = type switch { "gateway" => "router", "ap" => "ap", _ => "switch" },
                        Status = D(d, "status") is 14 or 1 ? "online" : S(d, "statusCategory") == "1" ? "online" : "", Uptime = S(d, "uptime"),
                    };
                    if (type == "switch")
                        foreach (var p in await List($"sites/{sid}/switches/{S(d, "mac")}/ports"))
                        {
                            int idx = (int)D(p, "port");
                            var st = p["portStatus"] as JsonObject ?? p;
                            vd.Ports.Add(new VPort
                            {
                                Index = idx, Name = $"Port {idx}", Label = S(p, "name") is { } pn && pn != $"Port{idx}" && pn != $"Port {idx}" ? pn : "",
                                Up = D(st, "linkStatus") == 1, Disabled = B(p, "disable") == true,
                                Speed = (int)D(st, "linkSpeed") switch { 1 => "10M", 2 => "100M", 3 => "1G", 4 => "10G", 5 => "2.5G", 6 => "5G", _ => "" },
                                Media = B(p, "type") is not null && D(p, "type") == 2 ? "sfp" : "", Poe = B(st, "poe") == true || D(p, "poe") == 1 ? "out" : "",
                                Pvid = (int)D(p, "nativeNetworkVlan") is > 0 and var nv ? nv : (int)D(p, "pvid") is > 0 and var pv ? pv : 1,
                            });
                        }
                    vd.Ports.Sort((x, y) => x.Index.CompareTo(y.Index));
                    pull.Devices.Add(vd);
                    if (vd.Mac.Length > 0) byMac[vd.Mac] = vd;
                }
                foreach (var c in await List($"sites/{sid}/clients"))
                {
                    var vc = new VClient
                    {
                        Mac = NormMac(S(c, "mac")), Ip = S(c, "ip"), Name = S(c, "name") is { Length: > 0 } n ? n : S(c, "hostName"),
                        Vlan = D(c, "vid") > 0 ? ((int)D(c, "vid")).ToString() : "",
                    };
                    if (B(c, "wireless") == true)
                    {
                        if (!byMac.TryGetValue(NormMac(S(c, "apMac")), out var ap)) continue;
                        var wl = ap.Ports.FirstOrDefault(p => p.Name == "WLAN") ?? Add(ap, new VPort { Name = "WLAN", Media = "air", Up = true });
                        wl.Clients.Add(vc);
                    }
                    else if (byMac.TryGetValue(NormMac(S(c, "switchMac")), out var sw))
                    {
                        int port = (int)D(c, "port");
                        var vp = sw.Ports.FirstOrDefault(p => p.Index == port) ?? Add(sw, new VPort { Index = port, Name = $"Port {port}" });
                        vp.Clients.Add(vc);
                    }
                    else if (byMac.TryGetValue(NormMac(S(c, "gatewayMac")), out var gw))
                    {
                        var vp = gw.Ports.FirstOrDefault(p => p.Name == "LAN") ?? Add(gw, new VPort { Name = "LAN" });
                        vp.Clients.Add(vc);
                    }
                }
            }
        }
        finally
        {
            try { await http.PostAsync($"{cid}/api/v2/logout", new JsonObject(), ct); } catch { }
        }
        pull.Note = $"{pull.Devices.Count} Omada devices, {pull.Devices.Sum(d => d.Ports.Sum(p => p.Clients.Count))} clients on ports.";
        return pull;
    }

    private static VPort Add(VDevice d, VPort p) { d.Ports.Add(p); return p; }

    private static string Cidr(string gwSlash)
    {
        var parts = gwSlash.Split('/');
        if (parts.Length != 2 || !System.Net.IPAddress.TryParse(parts[0], out var ip) || !int.TryParse(parts[1], out var bits)) return "";
        var b = ip.GetAddressBytes();
        uint v = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        v &= bits == 0 ? 0 : 0xFFFFFFFFu << (32 - bits);
        return $"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}/{bits}";
    }
}
