using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using static NetReconDesk.Services.Vendors.VendorHttp;

namespace NetReconDesk.Services.Vendors;

/// <summary>
/// UniFi Network application (UniFi OS consoles: /api/auth/login + /proxy/network, classic controller: /api/login).
/// Read-only: stat/device, stat/sta, rest/networkconf, rest/portconf.
/// </summary>
public static class UniFiConnector
{
    /// <summary>UniFi model codes as the controller reports them → the name printed on the box.</summary>
    public static readonly Dictionary<string, string> Models = new(StringComparer.OrdinalIgnoreCase)
    {
        ["US48PRO"] = "USW-Pro-48-PoE", ["US48PRO2"] = "USW-Pro-48", ["US24PRO"] = "USW-Pro-24-PoE", ["US24PRO2"] = "USW-Pro-24",
        ["USL24P"] = "USW-24-PoE", ["USL48P"] = "USW-48-PoE", ["USL24"] = "USW-24", ["USL48"] = "USW-48", ["USL16P"] = "USW-16-PoE",
        ["USL16LP"] = "USW-Lite-16-PoE", ["USL8LP"] = "USW-Lite-8-PoE", ["USMINI"] = "USW-Flex-Mini", ["USF5P"] = "USW-Flex",
        ["USAGGPRO"] = "USW-Pro-Aggregation", ["USL8A"] = "USW-Aggregation", ["USWED35"] = "USW-Enterprise-24-PoE", ["USWED37"] = "USW-Enterprise-48-PoE",
        ["US16P150"] = "US-16-150W", ["US24P250"] = "US-24-250W", ["US24P500"] = "US-24-500W", ["US48P500"] = "US-48-500W", ["US48P750"] = "US-48-750W",
        ["US8P60"] = "US-8-60W", ["US8P150"] = "US-8-150W", ["US24"] = "US-24", ["US48"] = "US-48", ["USXG"] = "US-16-XG",
        ["UDMPRO"] = "UDM-Pro", ["UDMPROSE"] = "UDM-SE", ["UDMPROMAX"] = "UDM-Pro-Max", ["UDM"] = "UDM", ["UDR"] = "UDR", ["UDR7"] = "UDR7",
        ["UCGMAX"] = "UCG-Max", ["UCGULTRA"] = "UCG-Ultra", ["UXGPRO"] = "UXG-Pro", ["UXG"] = "UXG-Lite", ["UGW3"] = "USG", ["UGW4"] = "USG-Pro-4",
        ["U7PG2"] = "UAP-AC-Pro", ["U7LT"] = "UAP-AC-Lite", ["U7LR"] = "UAP-AC-LR", ["U7HD"] = "UAP-AC-HD", ["U6PRO"] = "U6-Pro", ["U6LR"] = "U6-LR",
        ["U6LITE"] = "U6-Lite", ["U6M"] = "U6-Mesh", ["U6ENT"] = "U6-Enterprise", ["U7PRO"] = "U7-Pro", ["UAL6"] = "U6-Lite", ["UALR6v2"] = "U6-LR",
    };

    public static async Task<VendorPull> PullAsync(VendorAccount a, CancellationToken ct)
    {
        using var http = new VendorHttp(BaseUrl(a.Host, a.Port, 443), a.AcceptSelfSigned);
        var pass = a.GetSecret();
        if (a.User.Length == 0 || pass.Length == 0) throw new VendorException("Enter the UniFi username and password.");
        var login = new JsonObject { ["username"] = a.User, ["password"] = pass, ["remember"] = false };

        // UniFi OS console first, then the classic controller (port 8443). One login attempt each, never retried.
        string prefix;
        var (code, json, text) = await http.PostAsync("api/auth/login", login, ct);
        if (code is 200)
        {
            prefix = "proxy/network/";
            if (http.Header("x-csrf-token") is { Length: > 0 } csrf) http.Headers["x-csrf-token"] = csrf;
        }
        else if (code is 401 or 403)
            throw new VendorException(LoginError(json, text, "UniFi OS"));
        else
        {
            (code, json, text) = await http.PostAsync("api/login", new JsonObject { ["username"] = a.User, ["password"] = pass }, ct);
            if (code != 200) throw new VendorException(code is 400 or 401 or 403 ? LoginError(json, text, "UniFi controller") : $"No UniFi controller answered at {http.Base} (HTTP {code}). Check the address and port (UniFi OS consoles use 443, a self-hosted controller 8443).");
            prefix = "";
        }

        try
        {
            var sites = Arr((await http.GetAsync(prefix + "api/self/sites", ct)).json?["data"]).ToList();
            var wanted = a.Site.Trim();
            var siteNames = sites.Select(s => (name: S(s, "name"), desc: S(s, "desc")))
                                 .Where(s => wanted.Length == 0 || s.name.Equals(wanted, StringComparison.OrdinalIgnoreCase) || s.desc.Equals(wanted, StringComparison.OrdinalIgnoreCase))
                                 .ToList();
            if (siteNames.Count == 0) siteNames.Add(("default", "Default"));
            var pull = new VendorPull { Source = "UniFi " + http.Base.Host };
            foreach (var site in siteNames.Take(10))
                await PullSite(http, prefix, site.name, pull, ct);
            pull.Note = $"{pull.Devices.Count} UniFi devices from {siteNames.Count} site(s), {pull.Devices.Sum(d => d.Ports.Sum(p => p.Clients.Count))} clients on ports.";
            return pull;
        }
        finally
        {
            try { await http.PostAsync(prefix.Length > 0 ? "api/auth/logout" : "api/logout", new JsonObject(), ct); } catch { }
        }
    }

    private static string LoginError(JsonNode? json, string text, string what)
    {
        var msg = S(json, "message") is { Length: > 0 } m ? m : S(json?["meta"], "msg");
        if (msg.Contains("2fa", StringComparison.OrdinalIgnoreCase) || msg.Contains("mfa", StringComparison.OrdinalIgnoreCase))
            return $"{what} wants a 2FA code for this account. Create a local admin account on the console (Settings → Admins → Restrict to local access) and use that.";
        return $"{what} login failed ({(msg.Length > 0 ? msg : "wrong username or password")}). Nothing is retried automatically.";
    }

    private static async Task PullSite(VendorHttp http, string prefix, string site, VendorPull pull, CancellationToken ct)
    {
        string P(string rest) => $"{prefix}api/s/{Uri.EscapeDataString(site)}/{rest}";
        var devices = Arr((await http.GetAsync(P("stat/device"), ct)).json?["data"]).ToList();
        var clients = Arr((await http.GetAsync(P("stat/sta"), ct)).json?["data"]).ToList();
        var nets = Arr((await http.GetAsync(P("rest/networkconf"), ct)).json?["data"]).ToList();
        var portconfs = Arr((await http.GetAsync(P("rest/portconf"), ct)).json?["data"]).ToList();

        // networks → VLAN ids (the default LAN is untagged = VLAN 1)
        var vlanOf = new Dictionary<string, int>();
        foreach (var n in nets)
        {
            var purpose = S(n, "purpose");
            if (purpose is "wan" or "remote-user-vpn" or "site-vpn" or "vpn-client") continue;
            int vid = B(n, "vlan_enabled") == true ? (int)D(n, "vlan") : 1;
            if (vid <= 0) vid = 1;
            vlanOf[S(n, "_id")] = vid;
            var subnet = S(n, "ip_subnet");   // "192.168.10.1/24" = gateway/prefix
            string gw = "", cidr = "";
            if (subnet.Contains('/') && System.Net.IPAddress.TryParse(subnet.Split('/')[0], out var gip) && int.TryParse(subnet.Split('/')[1], out var bits))
            {
                gw = gip.ToString();
                var b = gip.GetAddressBytes();
                uint v = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
                uint mask = bits == 0 ? 0 : 0xFFFFFFFFu << (32 - bits);
                v &= mask;
                cidr = $"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}/{bits}";
            }
            if (!pull.Vlans.Any(x => x.Id == vid))
                pull.Vlans.Add(new VVlan { Id = vid, Name = S(n, "name"), Subnet = cidr, Gateway = gw, Dhcp = B(n, "dhcpd_enabled") == true, PoolStart = S(n, "dhcpd_start"), PoolEnd = S(n, "dhcpd_stop") });
        }
        var allVlans = vlanOf.Values.Where(v => v != 1).Distinct().OrderBy(v => v).ToList();
        var pc = portconfs.ToDictionary(p => S(p, "_id"), p => p);

        var byMac = new Dictionary<string, VDevice>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in devices)
        {
            var type = S(d, "type");
            var code = S(d, "model");
            var name = Models.TryGetValue(code, out var nice) ? nice : S(d, "model_name") is { Length: > 0 } mn ? mn : code;
            var vd = new VDevice
            {
                Name = S(d, "name") is { Length: > 0 } nm ? nm : name, Ip = S(d, "ip"), Mac = NormMac(S(d, "mac")), Vendor = "Ubiquiti",
                Model = "UniFi " + name, Firmware = S(d, "version"), Serial = S(d, "serial"),
                Kind = type switch { "usw" => "switch", "uap" => "ap", "ugw" or "udm" or "uxg" or "ucg" => "router", _ => code.StartsWith("UDM") || code.StartsWith("UCG") ? "router" : "switch" },
                Status = D(d, "state") == 1 ? "online" : "offline", Uptime = Uptime(D(d, "uptime")),
            };
            if (d["uplink"] is JsonObject up && S(up, "uplink_mac").Length > 0)
            {
                vd.Uplink = $"{NormMac(S(up, "uplink_mac"))} port {S(up, "uplink_remote_port")}";
                vd.UplinkMac = NormMac(S(up, "uplink_mac"));
            }
            var lldp = Arr(d["lldp_table"]).ToList();
            foreach (var p in Arr(d["port_table"]))
            {
                int idx = (int)D(p, "port_idx");
                var media = S(p, "media").ToUpperInvariant();
                var vp = new VPort
                {
                    Index = idx, Name = $"Port {idx}", Label = S(p, "name") is { } pn && !pn.Equals($"Port {idx}", StringComparison.OrdinalIgnoreCase) ? pn : "",
                    Up = B(p, "up"), Disabled = S(p, "op_mode") == "disabled" || B(p, "enable") == false, Speed = SpeedText(D(p, "speed")),
                    Media = media switch { "SFP+" => "sfp+", "SFP" => "sfp", "SFP28" => "sfp28", "QSFP28" => "qsfp28", _ => media.Length > 0 ? "rj45" : "" },
                    Poe = B(p, "port_poe") == true ? "out" : "", IsUplink = B(p, "is_uplink") == true,
                };
                // VLANs: port profile (portconf) or the per-port settings of newer controllers
                var native = S(p, "native_networkconf_id");
                var conf = pc.GetValueOrDefault(S(p, "portconf_id"));
                if (native.Length == 0 && conf is not null) native = S(conf, "native_networkconf_id");
                vp.Pvid = vlanOf.TryGetValue(native, out var nv) ? nv : 1;
                var tagMgmt = S(p, "tagged_vlan_mgmt");
                var forward = conf is null ? "" : S(conf, "forward");
                if (tagMgmt == "auto" || forward == "all")
                {
                    var excluded = (p["excluded_networkconf_ids"] as JsonArray)?.Select(x => x?.ToString() ?? "").ToHashSet() ?? new HashSet<string>();
                    vp.Tagged = vlanOf.Where(kv => kv.Value != vp.Pvid && kv.Value != 1 && !excluded.Contains(kv.Key)).Select(kv => kv.Value).Distinct().OrderBy(v => v).ToList();
                }
                else if (tagMgmt == "custom" || forward == "customize")
                {
                    var ids = (p["tagged_networkconf_ids"] ?? conf?["tagged_networkconf_ids"]) as JsonArray;
                    vp.Tagged = (ids ?? new JsonArray()).Select(x => vlanOf.GetValueOrDefault(x?.ToString() ?? "")).Where(v => v > 0 && v != vp.Pvid).Distinct().OrderBy(v => v).ToList();
                }
                vp.Trunk = vp.Tagged.Count > 0;
                if (lldp.FirstOrDefault(l => (int)D(l, "local_port_idx") == idx) is { } nb)
                { vp.Neighbor = $"{S(nb, "system_name")} {S(nb, "port_id")}".Trim(); vp.NeighborPort = S(nb, "port_id"); }
                vd.Ports.Add(vp);
            }
            vd.Ports.Sort((x, y) => x.Index.CompareTo(y.Index));
            pull.Devices.Add(vd);
            if (vd.Mac.Length > 0) byMac[vd.Mac] = vd;
        }

        // clients: wired → the switch port they are learned on, wireless → the AP's radio
        foreach (var c in clients)
        {
            var vc = new VClient
            {
                Mac = NormMac(S(c, "mac")), Ip = S(c, "ip"), Name = S(c, "name") is { Length: > 0 } n ? n : S(c, "hostname"),
                Vlan = D(c, "vlan") > 0 ? ((int)D(c, "vlan")).ToString() : "",
            };
            if (B(c, "is_wired") != false)
            {
                if (!byMac.TryGetValue(NormMac(S(c, "sw_mac")), out var sw)) continue;
                int port = (int)D(c, "sw_port");
                var vp = sw.Ports.FirstOrDefault(p => p.Index == port);
                if (vp is null) { vp = new VPort { Index = port, Name = $"Port {port}" }; sw.Ports.Add(vp); }
                vp.Clients.Add(vc);
            }
            else if (byMac.TryGetValue(NormMac(S(c, "ap_mac")), out var ap))
            {
                var wl = ap.Ports.FirstOrDefault(p => p.Name == "WLAN");
                if (wl is null) { wl = new VPort { Name = "WLAN", Media = "air", Up = true }; ap.Ports.Add(wl); }
                vc.Name = vc.Name.Length > 0 ? vc.Name : vc.Mac;
                wl.Clients.Add(vc);
            }
        }
    }

    // ------------------------------------------------------------------ ui.com Site Manager API (API key)
    public static async Task<VendorPull> PullCloudAsync(VendorAccount a, CancellationToken ct)
    {
        var key = a.GetSecret();
        if (key.Length == 0) throw new VendorException("Paste the Site Manager API key (unifi.ui.com → Settings → API).");
        using var http = new VendorHttp("https://api.ui.com", acceptSelfSigned: false);
        http.Headers["X-API-KEY"] = key;
        var pull = new VendorPull { Source = "UI account (api.ui.com)" };
        string next = "";
        for (int page = 0; page < 20; page++)
        {
            var (code, json, _) = await http.GetAsync("v1/devices?pageSize=200" + (next.Length > 0 ? "&nextToken=" + Uri.EscapeDataString(next) : ""), ct);
            if (code is 401 or 403) throw new VendorException("api.ui.com refused the API key. Create a new one at unifi.ui.com → Settings → API.");
            if (code != 200) throw new VendorException($"api.ui.com answered HTTP {code}.");
            foreach (var host in Arr(json?["data"]))
                foreach (var d in Arr(host["devices"]))
                {
                    var line = S(d, "productLine");
                    if (line is "protect" or "access" or "talk") continue;   // cameras, door access, phones: not rack gear
                    var shortname = S(d, "shortname");
                    var model = S(d, "model") is { Length: > 0 } m ? m : Models.GetValueOrDefault(shortname, shortname);
                    pull.Devices.Add(new VDevice
                    {
                        Name = S(d, "name") is { Length: > 0 } n ? n : model, Ip = S(d, "ip"), Mac = NormMac(S(d, "mac")), Vendor = "Ubiquiti",
                        Model = "UniFi " + model, Firmware = S(d, "version"), Status = S(d, "status"),
                        Kind = Kind(model, shortname, S(d, "isConsole") == "true"),
                    });
                }
            next = S(json, "nextToken");
            if (next.Length == 0) break;
        }
        pull.Note = $"{pull.Devices.Count} devices from your UI account. Port detail needs the local controller login.";
        return pull;
    }

    private static string Kind(string model, string shortname, bool console)
    {
        var s = (model + " " + shortname).ToUpperInvariant();
        if (console || s.StartsWith("UDM") || s.StartsWith("UCG") || s.StartsWith("UXG") || s.StartsWith("UDR") || s.Contains("GATEWAY")) return "router";
        if (s.StartsWith("U6") || s.StartsWith("U7") || s.StartsWith("UAP") || s.Contains(" AP") || s.StartsWith("UAL")) return "ap";
        if (s.Contains("NVR") || s.StartsWith("UNVR")) return "nvr";
        return "switch";
    }
}
