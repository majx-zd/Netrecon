using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NetReconDesk.Models;

/// <summary>What the site's router knows about one device: its DHCP lease, its ARP entry and what it says in neighbour discovery.</summary>
public sealed class DeviceFact
{
    public string Mac { get; set; } = "";
    public string Ip { get; set; } = "";
    /// <summary>Host name in the DHCP request.</summary>
    public string Host { get; set; } = "";
    /// <summary>DHCP class ("android-dhcp-14", "MSFT 5.0", "HP LaserJet").</summary>
    public string Class { get; set; } = "";
    /// <summary>What the user wrote next to the lease.</summary>
    public string Comment { get; set; } = "";
    public string Identity { get; set; } = "";
    public string Platform { get; set; } = "";
    public string Board { get; set; } = "";
    public string Descr { get; set; } = "";
    public string Caps { get; set; } = "";
    /// <summary>The device's own port the router is plugged into ("bridge1/ether1").</summary>
    public string Port { get; set; } = "";
    public bool Lease { get; set; }
    public bool Arp { get; set; }

    public string Model => $"{Platform.TrimEnd(',', ' ')} {Board}".Trim();
}

public static class RouterFacts
{
    private static string S(JsonObject o, string k) => o[k]?.ToString() ?? "";
    private static IEnumerable<JsonObject> Rows(JsonObject mt, string k) => (mt[k] as JsonArray ?? new()).OfType<JsonObject>();

    /// <summary>Without control characters (Cambium sends one as its platform) and a trailing comma (UniFi).</summary>
    public static string Clean(string v) => new string(v.Where(c => !char.IsControl(c)).ToArray()).Trim(' ', ',');

    /// <summary>ARP entries the router got an answer for (a failed one still has the last address).</summary>
    public static bool ArpAnswered(JsonObject a) =>
        S(a, "mac-address").Length > 0 && S(a, "complete") != "false" && S(a, "disabled") != "true" && S(a, "status") is not ("failed" or "incomplete");

    public static List<DeviceFact> From(JsonObject mt)
    {
        var byMac = new Dictionary<string, DeviceFact>(StringComparer.OrdinalIgnoreCase);
        DeviceFact Of(string mac)
        {
            mac = mac.ToLowerInvariant();
            if (!byMac.TryGetValue(mac, out var f)) byMac[mac] = f = new DeviceFact { Mac = mac };
            return f;
        }
        foreach (var l in Rows(mt, "leases").Where(l => S(l, "disabled") != "true"))
        {
            var mac = S(l, "active-mac-address") is { Length: > 0 } am ? am : S(l, "mac-address");
            if (mac.Length == 0) continue;
            var f = Of(mac);
            f.Lease |= S(l, "status") == "bound";
            if (f.Ip.Length == 0) f.Ip = S(l, "active-address") is { Length: > 0 } aa ? aa : S(l, "address");
            if (S(l, "host-name") is { Length: > 0 } hn) f.Host = hn;
            if (S(l, "class-id") is { Length: > 0 } ci) f.Class = ci.Trim();
            if (S(l, "comment") is { Length: > 0 } co) f.Comment = co.Trim();
        }
        foreach (var n in Rows(mt, "neighbors"))
        {
            var mac = S(n, "mac-address");
            var identity = S(n, "identity");
            var linkLocal = S(n, "address").StartsWith("169.254.");
            // antennas and MikroTiks announce themselves from another of their ports: same name and the address next to it
            var f = byMac.TryGetValue(mac, out var same) ? same
                : byMac.Values.FirstOrDefault(x => identity.Length > 0 && x.Host.Equals(identity, StringComparison.OrdinalIgnoreCase) && mac.Length == 17 && x.Mac.StartsWith(mac[..8], StringComparison.OrdinalIgnoreCase));
            if (f is null) { if (mac.Length == 0) continue; f = Of(mac); }
            void Set(string v, Func<DeviceFact, string> get, Action<DeviceFact, string> set) { v = Clean(v); if (v.Length > 0 && get(f).Length == 0) set(f, v); }
            Set(identity, x => x.Identity, (x, v) => x.Identity = v);
            Set(S(n, "platform"), x => x.Platform, (x, v) => x.Platform = v);
            Set(S(n, "board"), x => x.Board, (x, v) => x.Board = v);
            Set(S(n, "system-description"), x => x.Descr, (x, v) => x.Descr = v);
            Set(RouterConfigImport.CapsOf(n), x => x.Caps, (x, v) => x.Caps = v);
            Set(S(n, "interface-name"), x => x.Port, (x, v) => x.Port = v);
            var ip = S(n, "address").Split(',')[0].Trim();
            if (!linkLocal) Set(ip.Length > 0 ? ip : S(n, "address4"), x => x.Ip, (x, v) => x.Ip = v);
        }
        foreach (var a in Rows(mt, "arp").Where(ArpAnswered))
        {
            var f = Of(S(a, "mac-address"));
            f.Arp = true;
            if (f.Ip.Length == 0) f.Ip = S(a, "address");
        }
        return byMac.Values.ToList();
    }

    public static JsonArray ToJson(IEnumerable<DeviceFact> facts) => JsonSerializer.SerializeToNode(facts.ToList()) as JsonArray ?? new();
    public static List<DeviceFact> FromJson(JsonNode? n)
    {
        try { return n is JsonArray a ? a.Deserialize<List<DeviceFact>>() ?? new() : new(); } catch (JsonException) { return new(); }
    }

    // ------------------------------------------------------------------ the last read of the site's routers (<site>\vendor\*.json)

    public sealed record Pull(DateTime Time, List<DeviceFact> Facts);
    private static readonly ConcurrentDictionary<string, (DateTime Stamp, Pull? Pull)> Cache = new(StringComparer.OrdinalIgnoreCase);

    public static List<Pull> OfSite(string siteFolder)
    {
        var list = new List<Pull>();
        if (siteFolder.Length == 0) return list;
        var dir = Path.Combine(siteFolder, "vendor");
        if (!Directory.Exists(dir)) return list;
        foreach (var f in Directory.GetFiles(dir, "*.json"))
            try
            {
                var stamp = File.GetLastWriteTimeUtc(f);
                if (!Cache.TryGetValue(f, out var c) || c.Stamp != stamp)
                {
                    Pull? p = null;
                    if (JsonNode.Parse(File.ReadAllText(f)) is JsonObject o && S(o, "MikrotikJson") is { Length: > 0 } json && JsonNode.Parse(json) is JsonObject mt)
                    {
                        RouterConfigImport.DropProviderSide(mt);
                        p = new Pull(DateTime.TryParse(S(o, "Time"), out var t) ? t : File.GetLastWriteTime(f), From(mt));
                    }
                    Cache[f] = c = (stamp, p);
                }
                if (c.Pull is not null) list.Add(c.Pull);
            }
            catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException or InvalidOperationException) { }
        return list.OrderByDescending(p => p.Time).ToList();
    }
}
