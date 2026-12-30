using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using static NetReconDesk.Services.Vendors.VendorHttp;

namespace NetReconDesk.Services.Vendors;

/// <summary>Aruba AOS-CX REST (/rest/v10.xx) and ArubaOS-Switch / ProCurve REST (/rest/v7, /rest/v3).</summary>
public static class ArubaConnector
{
    public static async Task<VendorPull> PullAsync(VendorAccount a, CancellationToken ct)
    {
        var pass = a.GetSecret();
        if (a.User.Length == 0) throw new VendorException("Enter the switch username (and password).");
        using var http = new VendorHttp(BaseUrl(a.Host, a.Port, 443), a.AcceptSelfSigned);

        // AOS-CX: find the REST version the switch speaks, then log in once
        var (code, json, _) = await http.GetAsync("rest", ct);
        if (code == 200 && json is JsonObject vers && vers.Count > 0)
        {
            var ver = vers.Select(kv => kv.Key).Where(k => k.StartsWith("v10")).OrderByDescending(k => k, StringComparer.Ordinal).FirstOrDefault() ?? "v10.08";
            return await PullCx(http, ver, a.User, pass, ct);
        }
        foreach (var v in new[] { "v10.13", "v10.08", "v10.04" })
        {
            var (c, _, _) = await http.GetAsync($"rest/{v}", ct);
            if (c is 200 or 401) return await PullCx(http, v, a.User, pass, ct);
        }
        // ArubaOS-Switch / ProCurve
        foreach (var v in new[] { "v7", "v3" })
        {
            var (c, j, _) = await http.PostAsync($"rest/{v}/login-sessions", new JsonObject { ["userName"] = a.User, ["password"] = pass }, ct);
            if (c is 200 or 201)
            {
                var cookie = S(j, "cookie");
                if (cookie.Length > 0) http.Headers["Cookie"] = cookie;
                return await PullAos(http, v, ct);
            }
            if (c is 401 or 403) throw new VendorException("Aruba switch login failed (wrong username or password). Nothing is retried automatically.");
        }
        throw new VendorException($"No Aruba REST API answered at {http.Base}. Enable it on the switch (AOS-CX: \"https-server rest access-mode read-only\", AOS-S: \"rest-interface\" + \"web-management ssl\") or use the HP/Aruba SSH login instead.");
    }

    private static async Task<VendorPull> PullCx(VendorHttp http, string v, string user, string pass, CancellationToken ct)
    {
        var form = $"username={Uri.EscapeDataString(user)}&password={Uri.EscapeDataString(pass)}";
        var (lc, _, _) = await http.SendAsync(HttpMethod.Post, $"rest/{v}/login", form: form, ct: ct);
        if (lc != 200) throw new VendorException(lc is 401 or 403 ? "AOS-CX login failed (wrong username or password). Nothing is retried automatically." : $"AOS-CX login answered HTTP {lc} (too many sessions open? log out of the web UI).");
        try
        {
            var sys = (await http.GetAsync($"rest/{v}/system?attributes=hostname,platform_name,software_version,mgmt_intf_status,system_mac,other_config", ct)).json;
            var dev = new VDevice
            {
                Name = S(sys, "hostname"), Ip = http.Base.Host, Vendor = "Aruba", Kind = "switch",
                Model = "Aruba " + S(sys, "platform_name"), Firmware = S(sys, "software_version"), Mac = NormMac(S(sys, "system_mac")),
            };
            var pull = new VendorPull { Source = "Aruba AOS-CX " + http.Base.Host };
            var vlans = (await http.GetAsync($"rest/{v}/system/vlans?depth=1&attributes=id,name", ct)).json as JsonObject;
            foreach (var kv in vlans ?? new JsonObject())
                if (int.TryParse(kv.Key, out var vid)) pull.Vlans.Add(new VVlan { Id = vid, Name = S(kv.Value, "name") });

            var ifs = (await http.GetAsync($"rest/{v}/system/interfaces?depth=2&attributes=name,description,admin_state,link_state,link_speed,type,vlan_mode,vlan_tag,vlan_trunks,pm_info", ct)).json as JsonObject;
            foreach (var kv in ifs ?? new JsonObject())
            {
                var o = kv.Value as JsonObject;
                var name = S(o, "name") is { Length: > 0 } n ? n : Uri.UnescapeDataString(kv.Key);
                if (S(o, "type") is { Length: > 0 } t && t != "system") continue;   // lag, vlan, loopback …
                if (!name.Contains('/')) continue;
                var mode = S(o, "vlan_mode");
                var vp = new VPort
                {
                    Index = int.TryParse(name.Split('/').Last(), out var ix) ? ix : 0, Name = name, Label = S(o, "description"),
                    Up = S(o, "link_state") == "up", Disabled = S(o, "admin_state") == "down", Speed = SpeedText(D(o, "link_speed") / 1_000_000),
                    Media = S(o["pm_info"], "connector") is { } con && con.Contains("SFP", StringComparison.OrdinalIgnoreCase) ? "sfp+" : "",
                    Pvid = RefId(o?["vlan_tag"]), Trunk = mode.StartsWith("native") || mode == "trunk",
                };
                if (vp.Pvid == 0) vp.Pvid = 1;
                if (o?["vlan_trunks"] is JsonObject tr) vp.Tagged = tr.Select(t => int.TryParse(t.Key, out var x) ? x : 0).Where(x => x > 0 && x != vp.Pvid).OrderBy(x => x).ToList();
                dev.Ports.Add(vp);
            }
            dev.Ports.Sort((x, y) => string.CompareOrdinal(Nat(x.Name), Nat(y.Name)));

            // MAC table per VLAN
            foreach (var vl in pull.Vlans.Take(64))
            {
                var macs = (await http.GetAsync($"rest/{v}/system/vlans/{vl.Id}/macs?depth=1&attributes=mac_addr,port,from", ct)).json as JsonObject;
                foreach (var kv in macs ?? new JsonObject())
                {
                    var port = RefName(kv.Value?["port"]);
                    var vp = dev.Ports.FirstOrDefault(p => p.Name == port);
                    if (vp is null) continue;
                    vp.Clients.Add(new VClient { Mac = NormMac(S(kv.Value, "mac_addr")), Vlan = vl.Id.ToString() });
                }
            }
            pull.Devices.Add(dev);
            pull.Note = $"{dev.Name}: {dev.Ports.Count} ports, {dev.Ports.Sum(p => p.Clients.Count)} MACs learned.";
            return pull;
        }
        finally { try { await http.PostAsync($"rest/{v}/logout", null, ct); } catch { } }
    }

    private static async Task<VendorPull> PullAos(VendorHttp http, string v, CancellationToken ct)
    {
        try
        {
            var st = (await http.GetAsync($"rest/{v}/system/status", ct)).json;
            var sys = (await http.GetAsync($"rest/{v}/system", ct)).json;
            var dev = new VDevice
            {
                Name = S(sys, "name") is { Length: > 0 } n ? n : S(st, "name"), Ip = http.Base.Host, Vendor = "Aruba", Kind = "switch",
                Model = "Aruba " + (S(st, "product_model") is { Length: > 0 } pm ? pm : S(st, "name")), Firmware = S(st, "firmware_version"), Serial = S(st, "serial_number"),
                Mac = NormMac(S(st, "base_ethernet_address") is { Length: > 0 } be ? S(st["base_ethernet_address"], "octets") is { Length: > 0 } oc ? oc : be : ""),
            };
            var pull = new VendorPull { Source = "ArubaOS-Switch " + http.Base.Host };
            foreach (var p in Arr((await http.GetAsync($"rest/{v}/ports", ct)).json?["port_element"]))
            {
                var id = S(p, "id");
                dev.Ports.Add(new VPort
                {
                    Index = int.TryParse(id, out var ix) ? ix : 0, Name = id, Label = S(p, "name") != id ? S(p, "name") : "",
                    Up = B(p, "is_port_up"), Disabled = B(p, "is_port_enabled") == false, Pvid = 1,
                });
            }
            foreach (var vl in Arr((await http.GetAsync($"rest/{v}/vlans", ct)).json?["vlan_element"]))
                pull.Vlans.Add(new VVlan { Id = (int)D(vl, "vlan_id"), Name = S(vl, "name") });
            foreach (var vp in Arr((await http.GetAsync($"rest/{v}/vlans-ports", ct)).json?["vlan_port_element"]))
            {
                var port = dev.Ports.FirstOrDefault(p => p.Name == S(vp, "port_id"));
                if (port is null) continue;
                int vid = (int)D(vp, "vlan_id");
                if (S(vp, "port_mode") == "POM_UNTAGGED") port.Pvid = vid;
                else if (S(vp, "port_mode").StartsWith("POM_TAGGED")) { port.Tagged.Add(vid); port.Trunk = true; }
            }
            foreach (var m in Arr((await http.GetAsync($"rest/{v}/mac-table", ct)).json?["mac_table_entry_element"]))
            {
                var port = dev.Ports.FirstOrDefault(p => p.Name == S(m, "port_id"));
                port?.Clients.Add(new VClient { Mac = NormMac(S(m, "mac_address")), Vlan = S(m, "vlan_id") });
            }
            dev.Ports.Sort((x, y) => string.CompareOrdinal(Nat(x.Name), Nat(y.Name)));
            pull.Devices.Add(dev);
            pull.Note = $"{dev.Name}: {dev.Ports.Count} ports, {dev.Ports.Sum(p => p.Clients.Count)} MACs learned.";
            return pull;
        }
        finally { try { await http.SendAsync(HttpMethod.Delete, $"rest/{v}/login-sessions", ct: ct); } catch { } }
    }

    private static string Nat(string s) => System.Text.RegularExpressions.Regex.Replace(s, @"\d+", m => m.Value.PadLeft(6, '0'));

    /// <summary>AOS-CX references look like {"10": "/rest/v10.08/system/vlans/10"} or "/rest/v10.08/system/interfaces/1%2F1%2F5".</summary>
    private static string RefName(JsonNode? n)
    {
        string s = n switch
        {
            JsonObject o => o.Select(kv => kv.Value?.ToString() ?? kv.Key).FirstOrDefault() ?? "",
            JsonArray arr => arr.FirstOrDefault()?.ToString() ?? "",
            _ => n?.ToString() ?? "",
        };
        return Uri.UnescapeDataString(s.Split('/').Last());
    }
    private static int RefId(JsonNode? n) => int.TryParse(RefName(n), out var x) ? x : n is JsonObject o && int.TryParse(o.Select(kv => kv.Key).FirstOrDefault(), out x) ? x : 0;
}
