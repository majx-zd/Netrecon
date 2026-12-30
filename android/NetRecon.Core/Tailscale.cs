using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;

namespace NetRecon.Core;

/// <summary>Port of the engine 1.0.7 tailscale_apply(): `tailscale status --json` -> peers in the inventory.
/// Android has no Tailscale CLI (TryStatus returns null there); the Linux/Windows test harness uses it.</summary>
public static class Tailscale
{
    public static string OsName(string o) => o.ToLowerInvariant() switch
    {
        "windows" => "Windows", "linux" => "Linux", "macos" or "darwin" => "macOS", "ios" => "iOS", "android" => "Android",
        "freebsd" => "FreeBSD", "openbsd" => "OpenBSD", "tvos" => "tvOS", _ => o,
    };

    private static string ShortDns(string d) { d = d.TrimEnd('.'); int k = d.IndexOf('.'); return k < 0 ? d : d[..k]; }

    public static JsonObject? TryStatus()
    {
        if (OperatingSystem.IsAndroid()) return null;
        foreach (var exe in new[] { "tailscale", "/usr/bin/tailscale", "/usr/local/bin/tailscale" })
        {
            try
            {
                using var p = Process.Start(new ProcessStartInfo(exe, "status --json") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false });
                if (p is null) continue;
                var outp = p.StandardOutput.ReadToEnd();
                p.WaitForExit(8000);
                int b = outp.IndexOf('{');
                if (b >= 0 && JsonNode.Parse(outp[b..]) is JsonObject o) return o;
            }
            catch { }
        }
        return null;
    }

    /// <summary>Returns the number of peers; summary = tailnet/online/direct/relayed; routes = subnet routes peers advertise.</summary>
    public static int Apply(Inventory inv, JsonObject st, out JsonObject summary, List<Net> routes)
    {
        summary = new JsonObject { ["backend_state"] = st["BackendState"].S() };
        if (st["CurrentTailnet"] is JsonObject tn) summary["tailnet"] = tn["Name"].S();
        if (st["MagicDNSSuffix"] is not null) summary["magicdns_suffix"] = st["MagicDNSSuffix"].S();
        if (st["Self"] is JsonObject self) summary["self"] = self["HostName"].S();
        int n = 0, online = 0, direct = 0, relayed = 0;
        var rset = new SortedSet<Net>();
        if (st["Peer"] is JsonObject peers)
            foreach (var (_, pn) in peers)
            {
                if (pn is not JsonObject p) continue;
                uint ip = 0;
                if (p["TailscaleIPs"] is JsonArray ips) foreach (var a in ips) if (Ip.TryParse(a.S(), out var x)) { ip = x; break; }
                if (ip == 0) continue;
                var name = ShortDns(p["DNSName"].S());
                if (name.Length == 0) name = p["HostName"].S();
                var h = inv.Add(ip, "", "tailscale", name);
                if (h is null) continue;
                n++;
                bool on = p["Online"].T();
                string cur = p["CurAddr"].S(), relay = p["Relay"].S();
                var t = new JsonObject { ["hostname"] = p["HostName"].S() };
                if (p["DNSName"] is not null) t["dns_name"] = p["DNSName"].S();
                t["os"] = OsName(p["OS"].S());
                t["online"] = on;
                if (cur.Length > 0) { t["connection"] = "direct"; t["endpoint"] = cur; }
                else if (on && relay.Length > 0) t["connection"] = $"relay (DERP {relay})";
                else t["connection"] = on ? "idle" : "offline";
                if (relay.Length > 0) t["derp_region"] = relay;
                if (p["LastSeen"] is not null) t["last_seen"] = p["LastSeen"].S();
                if (p["ExitNode"].T()) t["exit_node"] = true;
                if (p["ExitNodeOption"].T()) t["exit_node_option"] = true;
                var pr = new JsonArray();
                if (p["PrimaryRoutes"] is JsonArray rts)
                    foreach (var r in rts)
                        if (Net.TryParse(r.S(), out var nn) && nn.Prefix > 0) { pr.Add(nn.ToString()); rset.Add(nn); }
                if (pr.Count > 0) t["subnet_routes"] = pr;
                if (p["Tags"] is JsonArray tags) t["tags"] = tags.DeepClone();
                if (on) online++;
                if (on && cur.Length > 0) direct++; else if (on && relay.Length > 0) relayed++;
                lock (inv.Mu) { h.Info["tailscale"] = t; h.Info["vpn_online"] = on; }
            }
        summary["peers"] = n; summary["online"] = online; summary["direct"] = direct; summary["relayed"] = relayed;
        var ra = new JsonArray();
        foreach (var r in rset) { ra.Add(r.ToString()); routes.Add(r); }
        summary["subnet_routes"] = ra;
        return n;
    }
}
