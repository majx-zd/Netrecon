using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Models;

public enum IpState
{
    /// <summary>Nothing answered and nothing is known about the address.</summary>
    Free,
    /// <summary>Not in this scan, but a device had it in the last 30 days or the router's ARP table lists it.</summary>
    Seen,
    /// <summary>The router's DHCP server has given it out, the device did not answer.</summary>
    Leased,
    /// <summary>Static lease on the router, the device did not answer.</summary>
    Reserved,
    /// <summary>A device answered in this scan (or it is the router's own address).</summary>
    Used,
    /// <summary>Network or broadcast address.</summary>
    Network,
}

/// <summary>What is known about one address. Addresses nobody knows anything about have no entry.</summary>
public sealed class IpEntry
{
    public uint Ip { get; init; }
    public string Text => Ip4.Str(Ip);
    public IpState State { get; set; }
    public bool Gateway { get; set; }
    public string Name { get; set; } = "";
    public string Mac { get; set; } = "";
    public string Vendor { get; set; } = "";
    public string Type { get; set; } = "";
    /// <summary>Where the information comes from ("DHCP lease on RB3011, read 26.12. 10:12").</summary>
    public List<string> Facts { get; } = new();
    /// <summary>conflict, warn or "".</summary>
    public string Level { get; set; } = "";
}

public sealed record IpProblem(string Level, string Subnet, uint? Ip, string Title, string Detail, string Fix);

public sealed record IpPool(uint Start, uint End, string Source)
{
    public long Size => (long)End - Start + 1;
    public bool Has(uint ip) => ip >= Start && ip <= End;
    public string Text => Start == End ? Ip4.Str(Start) : $"{Ip4.Str(Start)} - {Ip4.Str(End)}";
}

public sealed class IpSubnet
{
    public string Cidr { get; init; } = "";
    public uint Net { get; init; }
    public int Bits { get; init; }
    public uint Last => Net | ~Ip4.Mask(Bits);
    /// <summary>Addresses that devices can use (without network and broadcast address).</summary>
    public long Usable => (long)Last - Net - 1;
    public string Name { get; set; } = "";
    public string Vlan { get; set; } = "";
    public HashSet<uint> Gateways { get; } = new();
    public List<IpPool> Pools { get; set; } = new();
    public bool PoolByHand { get; set; }
    /// <summary>DHCP servers that answered in the scan, or that a router login reports.</summary>
    public List<string> DhcpServers { get; } = new();
    public bool Vpn { get; set; }
    /// <summary>Why "free" says little here ("" = the whole subnet was swept).</summary>
    public string SweepNote { get; set; } = "";
    public bool Swept => SweepNote.Length == 0;

    public SortedDictionary<uint, IpEntry> Entries { get; } = new();
    public int Used { get; set; }
    public int Held { get; set; }
    public long Free => Math.Max(0, Usable - Used - Held);
    public int Conflicts { get; set; }
    public int Warnings { get; set; }

    public bool Has(uint ip) => ip >= Net && ip <= Last;
    public bool InPool(uint ip) => Pools.Any(p => p.Has(ip));
    public IpState StateOf(uint ip) => Entries.TryGetValue(ip, out var e) ? e.State : ip == Net || ip == Last ? IpState.Network : IpState.Free;

    /// <summary>First address that is free, outside the DHCP range and without a note. Null when there is none or the subnet was not swept.</summary>
    public uint? NextFree(Func<uint, bool> hasNote)
    {
        if (!Swept || Vpn) return null;
        for (uint ip = Net + 1; ip < Last; ip++)
            if (!Entries.ContainsKey(ip) && !InPool(ip) && !hasNote(ip)) return ip;
        return null;
    }
}

/// <summary>What one router login or controller knows about addresses.</summary>
public sealed class IpRouter
{
    public string Label { get; init; } = "";
    public DateTime Time { get; init; }
    public sealed record Lan(string Cidr, string Gateway, string Name, string Vlan, bool Dhcp, List<IpPool> Pools);
    public sealed record Lease(uint Ip, string Mac, string Name, bool Bound, bool Static);
    public List<Lan> Lans { get; } = new();
    public List<Lease> Leases { get; } = new();
    public List<(uint ip, string mac)> Arp { get; } = new();
    /// <summary>The router's lease table was read, so a missing lease means something.</summary>
    public bool HasLeases { get; init; }

    public static IpRouter FromMikrotik(JsonObject mt, string label, DateTime time)
    {
        static string S(JsonObject o, string k) => J.S(o[k]).Trim();
        IEnumerable<JsonObject> Rows(string k) => J.Arr(mt[k]).OfType<JsonObject>().Where(x => S(x, "disabled") is not ("true" or "yes"));
        var name = J.S(mt["identity"]);
        var r = new IpRouter { Label = name.Length > 0 ? name : label, Time = time, HasLeases = J.Arr(mt["leases"]).Any() };
        var vlans = Rows("vlans").GroupBy(v => S(v, "name"), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => S(g.First(), "vlan-id"), StringComparer.OrdinalIgnoreCase);
        var pools = Rows("pools").GroupBy(p => S(p, "name"), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (var (iface, cidr) in RouterConfigImport.LanNetworks(mt))
        {
            if (!Ip4.TryHostCidr(cidr, out var ip, out var bits)) continue;
            var found = new List<IpPool>();
            var servers = Rows("dhcp_servers").Where(s => S(s, "interface").Equals(iface, StringComparison.OrdinalIgnoreCase)).ToList();
            foreach (var srv in servers)
            {
                var done = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var pool = S(srv, "address-pool");
                while (pool.Length > 0 && done.Add(pool) && pools.TryGetValue(pool, out var p))   // a full pool continues in its next-pool
                {
                    foreach (var part in S(p, "ranges").Split(',', StringSplitOptions.RemoveEmptyEntries))
                        if (TryRange(part, out var a, out var b) && a <= (ip | ~Ip4.Mask(bits)) && b >= (ip & Ip4.Mask(bits))) found.Add(new IpPool(a, b, r.Label));
                    pool = S(p, "next-pool");
                }
            }
            r.Lans.Add(new Lan($"{Ip4.Str(ip & Ip4.Mask(bits))}/{bits}", Ip4.Str(ip), iface, vlans.GetValueOrDefault(iface, ""), servers.Count > 0, found));
        }
        foreach (var l in Rows("leases"))
        {
            var bound = S(l, "status") == "bound";
            var addr = S(l, "active-address") is { Length: > 0 } aa && bound ? aa : S(l, "address");
            if (!Ip4.TryParse(addr, out var ip)) continue;
            var mac = S(l, "active-mac-address") is { Length: > 0 } am && bound ? am : S(l, "mac-address");
            var isStatic = S(l, "dynamic") is "false" or "no";        // the engine's read does not say it
            if (bound || isStatic) r.Leases.Add(new Lease(ip, Mac(mac), S(l, "host-name") is { Length: > 0 } hn ? hn : S(l, "comment"), bound, isStatic));
        }
        foreach (var a in Rows("arp"))
            if (Ip4.TryParse(S(a, "address"), out var ip) && S(a, "mac-address").Length > 0 && S(a, "complete") is not ("false" or "no") && S(a, "status") is not ("failed" or "incomplete"))
                r.Arp.Add((ip, Mac(S(a, "mac-address"))));
        return r;
    }

    public static IpRouter FromVlans(VendorPull p)
    {
        var r = new IpRouter { Label = p.Source, Time = p.Time };
        foreach (var v in p.Vlans.Where(v => v.Subnet.Length > 0))
        {
            var pools = new List<IpPool>();
            if (v.Dhcp && Ip4.TryParse(v.PoolStart, out var a) && Ip4.TryParse(v.PoolEnd, out var b) && a <= b) pools.Add(new IpPool(a, b, p.Source));
            r.Lans.Add(new Lan(v.Subnet, v.Gateway, v.Name, v.Id > 1 ? v.Id.ToString() : "", v.Dhcp, pools));
        }
        return r;
    }

    /// <summary>"a-b", "10.0.0.0/25" or one address.</summary>
    public static bool TryRange(string s, out uint start, out uint end)
    {
        start = end = 0;
        s = s.Trim();
        if (Ip4.TryHostCidr(s, out var ip, out var bits)) { start = ip & Ip4.Mask(bits); end = start | ~Ip4.Mask(bits); return true; }
        var p = s.Split(new[] { '-', '–' }, StringSplitOptions.TrimEntries);
        if (p.Length == 1) { if (!Ip4.TryParse(p[0], out start)) return false; end = start; return true; }
        if (p.Length != 2 || !Ip4.TryParse(p[0], out start)) return false;
        if (!p[1].Contains('.') && byte.TryParse(p[1], out var last)) end = (start & 0xFFFFFF00) | last;      // "192.168.1.100-199"
        else if (!Ip4.TryParse(p[1], out end)) return false;
        return start <= end;
    }

    /// <summary>Lower case with colons, "" for nothing or an all-zero address.</summary>
    public static string Mac(string m)
    {
        if (string.IsNullOrWhiteSpace(m)) return "";
        m = VendorHttp.NormMac(m).ToLowerInvariant();
        return m is "00:00:00:00:00:00" or "ff:ff:ff:ff:ff:ff" ? "" : m;
    }
}

/// <summary>
/// All subnets of a site with every known address: from the scan on screen, the devices remembered from earlier scans and the
/// last read of the router logins. Pure logic, no files.
/// </summary>
public sealed class Ipam
{
    public List<IpSubnet> Subnets { get; } = new();
    public List<IpProblem> Problems { get; } = new();

    private static readonly TimeSpan Remember = TimeSpan.FromDays(30);
    /// <summary>A lease table says something about a scan only when both were read close to each other (RouterOS leases last 30 min by default).</summary>
    private static readonly TimeSpan SameTime = TimeSpan.FromMinutes(30);
    /// <summary>The engine sweeps at most this many addresses of a subnet (its --max-hosts default).</summary>
    private const long MaxSweep = 4096;

    /// <param name="ranges">DHCP ranges typed by the user: subnet → "a-b, c-d". They replace what the logins say.</param>
    public static Ipam Build(ScanData? scan, IReadOnlyList<KnownDevice> known, IReadOnlyList<IpRouter> routers, IReadOnlyDictionary<string, string> ranges)
    {
        var m = new Ipam();
        m.FindSubnets(scan, routers);
        foreach (var s in m.Subnets)
        {
            if (ranges.TryGetValue(s.Cidr, out var typed) && ParseRanges(typed, s, out var pools, out _) && pools.Count > 0) { s.Pools = pools; s.PoolByHand = true; }
            else s.Pools = s.Pools.GroupBy(p => (p.Start, p.End)).Select(g => g.First()).OrderBy(p => p.Start).ToList();
        }

        var all = new Dictionary<uint, IpEntry>();
        IpEntry At(uint ip) => all.TryGetValue(ip, out var e) ? e : all[ip] = new IpEntry { Ip = ip };
        static void Fill(IpEntry e, string name, string mac, string vendor = "", string type = "")
        {
            if (e.Name.Length == 0) e.Name = name;
            if (e.Mac.Length == 0) e.Mac = mac;
            if (e.Vendor.Length == 0) e.Vendor = vendor;
            if (e.Type.Length == 0) e.Type = type;
        }
        static void Raise(IpEntry e, IpState s) { if (s > e.State) e.State = s; }

        // ---- who answered
        var hosts = new List<(uint ip, HostInfo h, string mac)>();
        foreach (var h in scan?.Hosts ?? new())
            if (Ip4.TryParse(h.Ip, out var ip)) hosts.Add((ip, h, IpRouter.Mac(h.Mac)));
        foreach (var (ip, h, mac) in hosts)
        {
            var e = At(ip);
            var heard = AlertDetector.Heard(h);
            Raise(e, heard ? IpState.Used : IpState.Seen);
            Fill(e, h.Name, mac, h.VendorModel, h.TypeLabel);
            if (!heard) e.Facts.Add($"Only named by {string.Join(", ", h.Sources)}, did not answer itself");
        }
        if (scan is not null && Ip4.TryParse(scan.LocalIp, out var me)) { var e = At(me); Raise(e, IpState.Used); Fill(e, scan.LocalHostname, IpRouter.Mac(scan.LocalMac), "", "This PC"); }
        var whereNow = hosts.Where(x => x.mac.Length > 0 && all[x.ip].State == IpState.Used).GroupBy(x => x.mac).ToDictionary(g => g.Key, g => g.Select(x => x.ip).ToList());

        // ---- what the routers know
        foreach (var r in routers)
        {
            var when = $"{r.Label}, read {r.Time:dd.MM.yyyy HH:mm}";
            foreach (var l in r.Lans)
                if (Ip4.TryParse(l.Gateway, out var gw))
                {
                    var e = At(gw);
                    Raise(e, IpState.Used); Fill(e, r.Label, "", "", "Router");
                    e.Facts.Add($"Address of {r.Label} on {(l.Name.Length > 0 ? l.Name : l.Cidr)}");
                }
            foreach (var l in r.Leases)
            {
                var moved = l.Mac.Length > 0 && whereNow.TryGetValue(l.Mac, out var at) && !at.Contains(l.Ip);
                if (moved && !l.Static) continue;                                     // the device has another address by now
                var e = At(l.Ip);
                Raise(e, l.Static ? IpState.Reserved : IpState.Leased);
                if (e.State != IpState.Used || e.Mac == l.Mac) Fill(e, l.Name, l.Mac);
                e.Facts.Add($"{(l.Static ? "Reserved (static lease)" : "DHCP lease")} for {(l.Name.Length > 0 ? l.Name + " " : "")}{l.Mac} on {when}");
            }
            foreach (var (ip, mac) in r.Arp)
            {
                var e = At(ip);
                var fresh = e.State == IpState.Free;
                Raise(e, IpState.Seen);
                if (e.State != IpState.Used || e.Mac.Length == 0) Fill(e, "", mac);
                if (fresh) e.Facts.Add($"In the ARP table of {when}");
            }
        }

        // ---- who had it before
        var now = scan?.StartedAt ?? DateTime.Now;
        foreach (var d in known.Where(d => d.LastSeen < now && now - d.LastSeen <= Remember).OrderByDescending(d => d.LastSeen))
        {
            var mac = IpRouter.Mac(d.Mac);
            foreach (var t in d.Ips)
            {
                if (!Ip4.TryParse(t, out var ip) || (all.TryGetValue(ip, out var x) && x.State == IpState.Used)) continue;
                if (mac.Length > 0 && whereNow.ContainsKey(mac)) continue;           // it has another address now
                var e = At(ip);
                Raise(e, IpState.Seen); Fill(e, d.Name, mac, d.Vendor, d.TypeLabel);
                e.Facts.Add($"{(d.Name.Length > 0 ? d.Name : mac.Length > 0 ? mac : "A device")} last answered here {d.LastSeen:dd.MM.yyyy HH:mm}");
            }
        }

        foreach (var e in all.Values)
        {
            if (e.Vendor.Length == 0 && e.Mac.Length > 0) e.Vendor = OuiNames.Lookup(e.Mac);
            foreach (var s in m.Subnets.Where(s => s.Has(e.Ip)))
            {
                if (s.Gateways.Contains(e.Ip)) e.Gateway = true;
                s.Entries[e.Ip] = e;
            }
        }

        m.FindProblems(scan, hosts, whereNow, routers, all, known);
        foreach (var s in m.Subnets)
        {
            var inside = s.Entries.Values.Where(e => e.Ip != s.Net && e.Ip != s.Last).ToList();
            s.Used = inside.Count(e => e.State == IpState.Used);
            s.Held = inside.Count(e => e.State is IpState.Seen or IpState.Leased or IpState.Reserved);
            s.Conflicts = m.Problems.Count(p => p.Level == "conflict" && p.Subnet == s.Cidr);
            s.Warnings = m.Problems.Count(p => p.Level == "warn" && p.Subnet == s.Cidr);
        }
        return m;
    }

    private void FindSubnets(ScanData? scan, IReadOnlyList<IpRouter> routers)
    {
        var swept = J.Strs((scan?.Raw["local"] as JsonObject)?["networks"]).ToHashSet();
        var sure = new HashSet<string>(swept);                                         // the others can be a /24 the engine assumed around a device
        var byCidr = new Dictionary<string, IpSubnet>();
        IpSubnet? Add(string cidr, bool known)
        {
            if (!Ip4.TryCidr(cidr, out var net, out var bits)) return null;
            var first = net >> 24;
            if (first is 0 or 127 or >= 224 || net >> 16 == 0xA9FE) return null;       // 169.254: a device without an address, not a subnet
            if (!known && NetMap.IsPublic(Ip4.Str(net))) return null;                 // a server on the internet
            var key = $"{Ip4.Str(net)}/{bits}";
            if (known) sure.Add(key);
            if (!byCidr.TryGetValue(key, out var s)) byCidr[key] = s = new IpSubnet { Cidr = key, Net = net, Bits = bits };
            return s;
        }
        void Server(IpSubnet s, string text) { if (text.Length > 0 && !s.DhcpServers.Contains(text)) s.DhcpServers.Add(text); }

        foreach (var c in swept) Add(c, true);
        foreach (var r in routers)
            foreach (var l in r.Lans)
                if (Add(l.Cidr, true) is { } s)
                {
                    if (s.Name.Length == 0) s.Name = l.Name;
                    if (s.Vlan.Length == 0) s.Vlan = l.Vlan;
                    if (Ip4.TryParse(l.Gateway, out var gw) && s.Has(gw)) s.Gateways.Add(gw);
                    if (l.Dhcp) Server(s, l.Gateway.Length > 0 ? l.Gateway : r.Label);
                    foreach (var p in l.Pools) s.Pools.Add(p with { Start = Math.Max(p.Start, s.Net), End = Math.Min(p.End, s.Last) });
                }
        if (scan is not null)
        {
            foreach (var d in scan.DhcpServers)
                if (Add(d.Subnet, true) is { } s)
                {
                    Server(s, d.Server);
                    if (s.Vlan.Length == 0) s.Vlan = d.Vlan;
                    foreach (var g in d.Router.Split(',', StringSplitOptions.TrimEntries)) if (Ip4.TryParse(g, out var gw) && s.Has(gw)) s.Gateways.Add(gw);
                }
            foreach (var c in scan.Subnets.Concat(scan.Hosts.Select(h => h.Subnet)).Distinct()) Add(c, false);
        }
        // an assumed /24 inside a subnet that is known for sure is that subnet
        foreach (var s in byCidr.Values.Where(s => !sure.Contains(s.Cidr) && byCidr.Values.Any(b => b.Bits < s.Bits && b.Has(s.Net) && sure.Contains(b.Cidr))).ToList()) byCidr.Remove(s.Cidr);

        var overlays = J.Arr((scan?.Raw["local"] as JsonObject)?["vpn_overlays"]).OfType<JsonObject>().Select(o => J.S(o["net"])).ToHashSet();
        foreach (var s in byCidr.Values)
        {
            foreach (var g in scan?.Gateways ?? new()) if (Ip4.TryParse(g, out var gw) && s.Has(gw)) s.Gateways.Add(gw);
            var here = scan?.Hosts.Where(h => Ip4.TryParse(h.Ip, out var ip) && s.Has(ip)).ToList() ?? new();
            s.Vpn = overlays.Contains(s.Cidr) || (here.Count > 0 && here.All(h => h.IsVpnPeer));
            var asked = scan is not null && scan.Subnets.Contains(s.Cidr) &&
                        (swept.Contains(s.Cidr) || here.Any(h => h.Sources.Any(x => x is "arp" or "icmp" or "vpn-sweep" or "scanned by the router")));
            s.SweepNote = s.Vpn ? "VPN addresses: devices of other places are here too, so free addresses are not counted."
                : scan is null ? "This site has no scan yet. The addresses come from the router login only."
                : scan.Profile == "passive-only" ? "This scan only listened, so a silent device is not noticed. Run a standard scan to see which addresses are free."
                : !asked ? "This scan did not ask every address of this subnet. Add it under Extra ranges on the Scan page to see which addresses are free."
                : s.Usable + 2 > MaxSweep ? "The subnet is larger than what one scan asks (4,096 addresses), so not every address was checked."
                : "";
        }
        Subnets.AddRange(byCidr.Values.OrderBy(s => s.Vpn).ThenBy(s => s.Net).ThenBy(s => s.Bits));
    }

    private void FindProblems(ScanData? scan, List<(uint ip, HostInfo h, string mac)> hosts, Dictionary<string, List<uint>> whereNow, IReadOnlyList<IpRouter> routers,
                              Dictionary<uint, IpEntry> all, IReadOnlyList<KnownDevice> known)
    {
        void Report(string level, uint ip, string title, string detail, string fix)
        {
            var e = all[ip];
            if (e.Level != "conflict") e.Level = level;
            // in overlapping subnets the smallest one owns the address
            var s = Subnets.Where(s => s.Has(ip)).OrderByDescending(s => s.Bits).FirstOrDefault();
            if (s is not null) Problems.Add(new IpProblem(level, s.Cidr, ip, title, detail, fix));
        }
        var names = new Dictionary<string, string>();
        foreach (var (mac, name) in hosts.Select(x => (x.mac, x.h.Name)).Concat(routers.SelectMany(r => r.Leases).Select(l => (l.Mac, l.Name))).Concat(known.Select(d => (IpRouter.Mac(d.Mac), d.Name))))
            if (mac.Length > 0 && name.Length > 0) names.TryAdd(mac, name);
        string Who(string mac)
        {
            var extra = string.Join(", ", new[] { names.GetValueOrDefault(mac, ""), OuiNames.Lookup(mac) }.Where(x => x.Length > 0));
            return extra.Length > 0 ? $"{mac} ({extra})" : mac;
        }

        // ---- two devices on one address
        var routerIps = Subnets.SelectMany(s => s.Gateways).ToHashSet();
        var routerMacs = hosts.Where(x => routerIps.Contains(x.ip) && x.mac.Length > 0).Select(x => x.mac).ToHashSet();
        foreach (var (ip, h, mac) in hosts)
        {
            var others = h.MacConflicts.Select(IpRouter.Mac).Where(x => x.Length > 0 && x != mac && !SharedMac(x)).Distinct().ToList();
            if (others.Count == 0 || SharedMac(mac) || mac.Length == 0) continue;
            var macs = others.Prepend(mac).ToList();
            var detail = "Answered from " + string.Join(" and from ", macs.Select(Who)) + ".";
            if (!routerIps.Contains(ip) && macs.Any(x => routerMacs.Contains(x) || whereNow.GetValueOrDefault(x)?.Count(y => y != ip) >= 3))
                Report("warn", ip, $"{Ip4.Str(ip)} is also answered by a router", detail, "One of the two answers for many addresses. That is usually proxy-ARP on a router: turn it off on the LAN interface unless you need it. If not, two devices have this address.");
            else if (macs.Select(x => x[..Math.Min(14, x.Length)]).Distinct().Count() == 1)
                Report("warn", ip, $"{Ip4.Str(ip)} answers from {macs.Count} network ports", detail, "The addresses are nearly the same, so this is probably one device with several ports. Check that its ports are bonded, or that only one of them has this address.");
            else
                Report("conflict", ip, $"Two devices use {Ip4.Str(ip)}", detail, "Unplug one of them and ping the address: the one that still answers is the other. Give one a different address, best as a static lease on the DHCP server. If the device was replaced just before the scan, scan again.");
        }

        // ---- leases that do not fit the device
        foreach (var r in routers.Where(r => r.HasLeases))
        {
            var near = scan?.StartedAt is { } t && r.Time >= t - SameTime && r.Time <= t.AddSeconds(scan.DurationS) + SameTime;
            var stamp = $"{r.Label} read {r.Time:dd.MM.yyyy HH:mm}";
            var leased = r.Leases.GroupBy(l => l.Ip).ToDictionary(g => g.Key, g => g.OrderByDescending(l => l.Static).First());
            var own = r.Lans.Select(l => l.Gateway).ToHashSet();
            foreach (var (ip, h, mac) in hosts)
            {
                if (mac.Length == 0 || SharedMac(mac) || all[ip].State != IpState.Used || own.Contains(Ip4.Str(ip)) || routerMacs.Contains(mac)) continue;
                if (leased.TryGetValue(ip, out var l))
                {
                    if (l.Mac.Length == 0 || l.Mac == mac || h.MacConflicts.Any(x => IpRouter.Mac(x) == l.Mac) || !(near || l.Static)) continue;
                    Report("warn", ip, $"{Ip4.Str(ip)} belongs to another device", $"{(l.Static ? "Reserved" : "Leased")} for {Who(l.Mac)}, but {Who(mac)} uses it ({stamp}).",
                        "The device has probably a fixed address set by hand. When the rightful one comes online, both lose their connection. Set the device to DHCP or move it to a free address outside the DHCP range.");
                }
                else if (near && r.Lans.Any(x => x.Pools.Any(p => p.Has(ip)) && Ip4.TryCidr(x.Cidr, out var n, out var b) && Ip4.In(ip, n, b)))
                    Report("warn", ip, $"{Ip4.Str(ip)} is set by hand inside the DHCP range", $"{Who(mac)} uses it without a lease ({stamp}).",
                        "The DHCP server can give the same address to another device. Make a static lease for it on the router, or move it outside the DHCP range.");
            }
        }

        // ---- two DHCP servers
        foreach (var g in (scan?.DhcpServers ?? new()).Where(d => d.Server.Length > 0 && d.Subnet.Length > 0).GroupBy(d => (d.Subnet, d.Vlan)))
        {
            var servers = g.Select(d => d.Server).Distinct().ToList();
            if (servers.Count < 2 || Subnets.FirstOrDefault(s => s.Cidr == g.Key.Subnet) is not { } s) continue;
            Problems.Add(new IpProblem("warn", s.Cidr, null, $"{servers.Count} DHCP servers answer in {s.Cidr}", string.Join(", ", g.Select(d => $"{d.Server} ({Who(IpRouter.Mac(d.Mac))})").Distinct()) + ".",
                "Both can give out the same address. Turn one off, unless they are set up as a pair with separate ranges."));
        }
        Problems.Sort((a, b) => (a.Level == b.Level ? 0 : a.Level == "conflict" ? -1 : 1) is var x && x != 0 ? x : (a.Ip ?? 0).CompareTo(b.Ip ?? 0));
    }

    /// <summary>VRRP, HSRP, GLBP and CARP addresses: shared by a router pair on purpose.</summary>
    private static bool SharedMac(string mac) => mac.StartsWith("00:00:5e:00:0") || mac.StartsWith("00:00:0c:07:ac") || mac.StartsWith("00:00:0c:9f:f") || mac.StartsWith("00:07:b4:00");

    /// <summary>DHCP ranges typed by the user, "" is fine and means none.</summary>
    public static bool ParseRanges(string text, IpSubnet s, out List<IpPool> pools, out string error)
    {
        pools = new(); error = "";
        foreach (var part in (text ?? "").Split(new[] { ',', ';', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!IpRouter.TryRange(part, out var a, out var b)) { error = $"\"{part}\" is not a range. Example: {Ip4.Str(s.Net + 1)}-{Ip4.Str(s.Last - 1)}"; return false; }
            if (!s.Has(a) || !s.Has(b)) { error = $"{part} is not inside {s.Cidr}"; return false; }
            pools.Add(new IpPool(a, b, "typed here"));
        }
        pools = pools.OrderBy(p => p.Start).ToList();
        return true;
    }
}
