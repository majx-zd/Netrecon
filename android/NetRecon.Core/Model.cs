using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;

namespace NetRecon.Core;

public sealed class Host
{
    public string Ip = "";
    public uint IpN;
    public string Mac = "", Vendor = "", Model = "", Os = "", Type = "unknown", Virt = "", SwitchPort = "";
    public List<string> Hostnames = new();
    public SortedSet<string> Sources = new(StringComparer.Ordinal), MdnsServices = new(StringComparer.Ordinal), MacConflicts = new();
    public SortedDictionary<int, Dictionary<string, string>> Ports = new();
    public int Ttl;
    public double RttMs = -1, FirstSeen;
    public List<string> TypeReasons = new();
    public SortedSet<int> Vlans = new();
    public JsonObject Netbios = new(), Info = new(), Ssdp = new(), Snmp = new(), Dhcp = new();
    public JsonArray Audit = new();
    public JsonObject Probes = new();
    public int Score = -1;

    public string PortGet(int port, string key) => Ports.TryGetValue(port, out var m) && m.TryGetValue(key, out var v) ? v : "";
}

/// <summary>What the phone knows about the network it is on (filled by the platform layer).</summary>
public sealed class LocalNetwork
{
    public string Iface = "wlan0", Description = "Wi-Fi", Mac = "", Hostname = "android";
    public uint Ip;
    public int Prefix = 24;
    public List<string> Gateways = new(), Dns = new(), Domains = new();
    public string DhcpServer = "";
    public bool Wifi = true;
    public string Ssid = "", Bssid = "";
    public JsonObject? WifiSecurity;          // {auth, cipher, security_enabled, source}
    public List<(string name, string desc, uint ip, int prefix)> OtherInterfaces = new();   // VPN overlays etc.
    public List<Net> VpnRoutes = new();   // IPv4 routes of the VPN network (Tailscale subnet routers, WireGuard AllowedIPs)
    public string DeviceModel = "";
}

public sealed class ScanOptions
{
    public string Site = "site", Profile = "standard";      // quick | standard | deep
    public string Ports = "", Snmp = "";
    public List<string> Ranges = new(), Hosts = new();     // Hosts = audit only these devices
    public int MaxHosts = 1024, MaxSweep = 8, TimeoutMs = 700, Workers = 128;
    public bool NoAudit, ForceAudit, NoInternet, IncludeVpn, CsvSemicolon, Force;
}

public enum LogKind { Info, Good, Warn, Error, Dim }

public interface IScanLog
{
    void Log(LogKind kind, string text);
    void Stage(string stage, double progress);   // 0..1
}

public sealed class Inventory
{
    public readonly object Mu = new();
    public readonly SortedDictionary<uint, Host> Hosts = new();
    public readonly SortedSet<string> MdnsTypes = new(StringComparer.Ordinal);
    public readonly Dictionary<string, int> Bproto = new();
    public readonly SortedSet<Net> ExtraSubnets = new();
    public readonly List<(Net net, string kind)> Overlays = new();
    public readonly Dictionary<string, JsonObject> Switches = new();
    public readonly Dictionary<string, List<(int ttl, string ip)>> Traceroutes = new();
    public JsonObject Ad = new(), Pub = new(), Local = new(), Security = new();
    public List<JsonObject> Findings = new();
    public string Started = "";
    public double T0 = Environment.TickCount64 / 1000.0;

    public double Elapsed => Environment.TickCount64 / 1000.0 - T0;

    public string OverlayOf(uint ip)
    {
        foreach (var (n, k) in Overlays) if (n.Contains(ip)) return k;
        return Ip.VpnRangeKind(ip);
    }

    public Host? Add(string ip, string mac = "", string source = "", string name = "")
        => global::NetRecon.Core.Ip.TryParse(ip, out var a) ? Add(a, mac, source, name) : null;

    public Host? Add(uint a, string mac = "", string source = "", string name = "")
    {
        if (!global::NetRecon.Core.Ip.ValidHost(a)) return null;
        lock (Mu)
        {
            if (!Hosts.TryGetValue(a, out var h))
            {
                h = new Host { Ip = global::NetRecon.Core.Ip.Str(a), IpN = a, FirstSeen = Math.Round(Elapsed, 1) };
                Hosts[a] = h;
            }
            if (mac.Length > 0)
            {
                mac = mac.ToLowerInvariant();
                if (h.Mac.Length == 0) h.Mac = mac;
                else if (h.Mac != mac) h.MacConflicts.Add(mac);
            }
            if (source.Length > 0) h.Sources.Add(source);
            if (name.Length > 0) AddName(h, name);
            return h;
        }
    }

    public Host? Find(string ip) { lock (Mu) return global::NetRecon.Core.Ip.TryParse(ip, out var a) && Hosts.TryGetValue(a, out var h) ? h : null; }

    public static void AddName(Host h, string name)
    {
        name = name.Trim().TrimEnd('.');
        if (name.Length == 0 || name.Length > 120) return;
        if (h.Hostnames.Any(x => string.Equals(x, name, StringComparison.OrdinalIgnoreCase))) return;
        h.Hostnames.Add(name);
    }

    public void TagOverlay(Host h)
    {
        if (h.Info.Has("this_scanner")) return;
        var ov = OverlayOf(h.IpN);
        if (ov.Length == 0) return;
        h.Info["vpn_overlay"] = ov;
        if (h.Virt.Length == 0) h.Virt = ov + " peer";
        h.TypeReasons.Insert(0, "on " + ov + " overlay, not the customer LAN");
        if (h.Info["tailscale"] is JsonObject t)
        {
            var c = $"Tailscale peer {t["hostname"].S()}: {t["connection"].S()}";
            if (t["endpoint"] is not null) c += " " + t["endpoint"].S();
            h.TypeReasons.Insert(1, c);
        }
    }
}

/// <summary>Cancellation + helpers shared by the probes.</summary>
public static class Par
{
    public static void For(int n, int workers, CancellationToken ct, Action<int> fn)
    {
        if (n <= 0) return;
        int next = -1;
        var threads = new List<Thread>();
        int w = Math.Max(1, Math.Min(workers, n));
        for (int t = 0; t < w; t++)
        {
            var th = new Thread(() =>
            {
                for (;;)
                {
                    if (ct.IsCancellationRequested) return;
                    int i = Interlocked.Increment(ref next);
                    if (i >= n) return;
                    try { fn(i); } catch { /* a single probe must never kill the scan */ }
                }
            }, 256 * 1024) { IsBackground = true };
            threads.Add(th);
            th.Start();
        }
        foreach (var th in threads) th.Join();
    }
}
