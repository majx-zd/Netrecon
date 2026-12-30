using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NetReconDesk.Models;

/// <summary>
/// Turns a MikroTik's running configuration (the RouterOS API JSON that RouterOsApi.PullAsync saves) into the rack's
/// network plan: VLANs with their real subnets, gateways and DHCP pools, every port's bridge / VLAN membership,
/// the WAN interface (DHCP client, PPPoE or static, NAT) and the router's own management address.
/// The real configuration wins over what was planned for this router before.
/// </summary>
public static class RouterConfigImport
{
    public sealed class Result
    {
        public int Vlans, Ports, Wans, Routed, Pools;
        public string LanIp = "";
        public List<string> Lines { get; } = new();
        /// <summary>Real port name of every WAN (to find the ISP box behind it).</summary>
        public List<(string port, IfacePlan wan, string realIp, string gateway)> WanPorts { get; } = new();
        public string Summary =>
            $"{Vlans} VLAN{(Vlans == 1 ? "" : "s")} with subnets, {Ports} port{(Ports == 1 ? "" : "s")} set from the bridge, " +
            $"{Wans} WAN{(Wans == 1 ? "" : "s")}" + (Pools > 0 ? $", {Pools} DHCP pool{(Pools == 1 ? "" : "s")}" : "") +
            (Routed > 0 ? $", {Routed} routed port{(Routed == 1 ? "" : "s")}" : "");
    }

    private static string S(JsonNode? o, string k) => (o as JsonObject)?[k]?.ToString() ?? "";
    private static bool True(JsonNode? o, string k) => S(o, k) is "true" or "yes";

    /// <summary>The interfaces that face the internet, the NAT on them and the default gateway.</summary>
    private static (HashSet<string> wanIfs, bool masq, HashSet<string> masqIfs, string defGw) Wan(JsonObject mt, IEnumerable<string> bridgeNames)
    {
        IEnumerable<JsonObject> Rows(string k) => (mt[k] as JsonArray ?? new JsonArray()).OfType<JsonObject>().Where(x => !True(x, "disabled"));
        var bridges = bridgeNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
        // ---- WAN interfaces: DHCP client, PPPoE client, masquerade out-interface (or its interface list), default route
        var wanIfs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var listMembers = Rows("list_members").GroupBy(m => S(m, "list"), StringComparer.OrdinalIgnoreCase)
                                              .ToDictionary(g => g.Key, g => g.Select(m => S(m, "interface")).ToList(), StringComparer.OrdinalIgnoreCase);
        bool masq = false;
        var masqIfs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var n in Rows("nat").Where(n => S(n, "action") is "masquerade" or "src-nat" && S(n, "chain") == "srcnat"))
        {
            masq = true;
            if (S(n, "out-interface") is { Length: > 0 } oi && !oi.StartsWith("!")) masqIfs.Add(oi);
            if (S(n, "out-interface-list") is { Length: > 0 } ol && !ol.StartsWith("!") && listMembers.TryGetValue(ol, out var mem)) foreach (var m in mem) masqIfs.Add(m);
        }
        foreach (var c in Rows("dhcp_clients")) if (S(c, "interface").Length > 0) wanIfs.Add(S(c, "interface"));
        foreach (var p in Rows("pppoe_clients").Where(p => S(p, "name").Length > 0)) wanIfs.Add(S(p, "name"));
        foreach (var m in masqIfs) if (!bridges.Contains(m)) wanIfs.Add(m);
        string defGw = "", defGwIf = "";
        foreach (var rt in Rows("routes").Where(x => S(x, "dst-address") == "0.0.0.0/0").OrderByDescending(x => True(x, "active")))
        {
            var gw = S(rt, "gateway");
            var imm = S(rt, "immediate-gw");                                         // "192.168.1.1%ether1"
            if (imm.Contains('%')) { defGwIf = imm[(imm.IndexOf('%') + 1)..]; if (gw.Length == 0) gw = imm[..imm.IndexOf('%')]; }
            if (gw.Contains('%')) { defGwIf = gw[(gw.IndexOf('%') + 1)..]; gw = gw[..gw.IndexOf('%')]; }
            if (defGw.Length == 0 && System.Net.IPAddress.TryParse(gw, out _)) defGw = gw;
            if (defGw.Length > 0) break;
        }
        if (defGwIf.Length == 0 && Ip4.TryParse(defGw, out var gwIp))   // no interface given: the one whose network the gateway is in
            defGwIf = Rows("addresses").Where(a => Ip4.TryHostCidr(S(a, "address"), out var ip, out var bits) && bits < 32 && Ip4.In(gwIp, ip & Ip4.Mask(bits), bits)).Select(AddrIface).FirstOrDefault() ?? "";
        if (defGwIf.Length > 0 && !bridges.Contains(defGwIf)) wanIfs.Add(defGwIf);
        return (wanIfs, masq, masqIfs, defGw);
    }

    private static IEnumerable<string> BridgeNames(JsonObject mt) =>
        (mt["bridges"] as JsonArray ?? new()).Select(b => S(b, "name")).Concat((mt["bridge_ports"] as JsonArray ?? new()).Select(b => S(b, "bridge"))).Where(n => n.Length > 0).Distinct();

    private static string AddrIface(JsonNode a) => S(a, "actual-interface") is { Length: > 0 } ai ? ai : S(a, "interface");

    /// <summary>
    /// The site's own networks on this router (interface, router address with prefix): no WAN, no VPN tunnels to other places.
    /// A device whose only address is on a DHCP client (a switch or AP behind another router) counts with that private network.
    /// </summary>
    public static List<(string iface, string cidr)> LanNetworks(JsonObject mt)
    {
        var wan = Wan(mt, BridgeNames(mt)).wanIfs;
        var types = (mt["interfaces"] as JsonArray ?? new()).OfType<JsonObject>().GroupBy(i => S(i, "name")).ToDictionary(g => g.Key, g => S(g.First(), "type"), StringComparer.OrdinalIgnoreCase);
        var all = (mt["addresses"] as JsonArray ?? new()).OfType<JsonObject>().Where(a => !True(a, "disabled") && !True(a, "invalid"))
            .Select(a => (iface: AddrIface(a), cidr: S(a, "address")))
            .Where(a => Ip4.TryHostCidr(a.cidr, out var ip, out var bits) && bits is >= 8 and <= 30 && ip >> 24 != 127 &&
                        !Regex.IsMatch(types.GetValueOrDefault(a.iface, ""), @"^(wg|wireguard|l2tp|pptp|sstp|ovpn|ppp|gre|ipip|eoip|6to4|zerotier|loopback|lte)", RegexOptions.IgnoreCase)).ToList();
        var lan = all.Where(a => !wan.Contains(a.iface)).ToList();
        return lan.Count > 0 ? lan : all.Where(a => !NetMap.IsPublic(a.cidr.Split('/')[0])).ToList();
    }

    /// <summary>
    /// Drops what the router sees on the provider's side (other customers' routers, provider gear). A WAN with a private address
    /// is kept: that is a home gateway of the same site in front of the router.
    /// </summary>
    public static void DropProviderSide(JsonObject mt)
    {
        var bridges = BridgeNames(mt).ToList();
        var pppoe = (mt["pppoe_clients"] as JsonArray ?? new()).OfType<JsonObject>().ToList();
        var priv = (mt["addresses"] as JsonArray ?? new()).OfType<JsonObject>().Where(a => S(a, "address").Contains('.') && !NetMap.IsPublic(S(a, "address").Split('/')[0])).Select(AddrIface).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var drop = Wan(mt, bridges).wanIfs.Where(w => !priv.Contains(w)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var p in pppoe) if (S(p, "interface") is { Length: > 0 } i && !priv.Contains(i) && !bridges.Contains(i, StringComparer.OrdinalIgnoreCase)) drop.Add(i);
        foreach (var key in new[] { "neighbors", "arp" })
            if (mt[key] is JsonArray rows)
                foreach (var r in rows.Where(r => S(r, "interface").Split(new[] { ',', '/' }, StringSplitOptions.TrimEntries).Any(drop.Contains)).ToList()) rows.Remove(r);
    }

    /// <summary>Applies the router's configuration to the plan. <paramref name="router"/> must be the rack device built from the same JSON.</summary>
    public static Result Apply(NetworkPlan plan, RackDevice router, JsonObject mt)
    {
        var r = new Result();
        IEnumerable<JsonObject> Rows(string k) => (mt[k] as JsonArray ?? new JsonArray()).OfType<JsonObject>().Where(x => !True(x, "disabled"));
        var key = router.Key;

        // ---- what each interface name is
        var ether = new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in (mt["ethernet"] as JsonArray ?? new JsonArray()).OfType<JsonObject>()) if (S(e, "name").Length > 0) ether[S(e, "name")] = e;
        string? RackPortName(string iface)
        {
            if (iface.Length == 0) return null;
            var p = router.FindPort(iface);
            if (p is null && ether.TryGetValue(iface, out var e) && S(e, "default-name") is { Length: > 0 } dn) p = router.FindPort(dn);
            return p?.Name;
        }
        var bridges = Rows("bridges").Where(b => S(b, "name").Length > 0).ToDictionary(b => S(b, "name"), StringComparer.OrdinalIgnoreCase);
        var bridgePorts = Rows("bridge_ports").Where(b => S(b, "interface").Length > 0).ToList();
        foreach (var bp in bridgePorts)   // engine JSON has no /interface/bridge/print: bridges known from their ports
            if (!bridges.ContainsKey(S(bp, "bridge")) && S(bp, "bridge").Length > 0) bridges[S(bp, "bridge")] = new JsonObject { ["name"] = S(bp, "bridge") };
        var vlanIfs = Rows("vlans").Where(v => S(v, "name").Length > 0).ToDictionary(v => S(v, "name"), StringComparer.OrdinalIgnoreCase);
        var pppoe = Rows("pppoe_clients").Where(p => S(p, "name").Length > 0).ToDictionary(p => S(p, "name"), StringComparer.OrdinalIgnoreCase);
        bool Filtering(string bridge) => bridges.TryGetValue(bridge, out var b) && True(b, "vlan-filtering");
        int BridgePvid(string bridge) => bridges.TryGetValue(bridge, out var b) && int.TryParse(S(b, "pvid"), out var v) && v > 0 ? v : 1;

        // Bridges without VLAN filtering are separate LANs. The sim treats VLAN ids as global, so if every such bridge were
        // "VLAN 1" a second bridge (home-bridge 192.168.10.1/24 on ether10) would melt into the office LAN. The main bridge
        // (the one we log in through, else the one with most ports) stays VLAN 1, every other one gets an id of its own,
        // taken from its subnet when free (192.168.10.0/24 → 10).
        var usedIds = new HashSet<int>(vlanIfs.Values.Select(v => int.TryParse(S(v, "vlan-id"), out var t) ? t : 0));
        foreach (var bv in Rows("bridge_vlans")) foreach (var part in S(bv, "vlan-ids").Split(',', StringSplitOptions.TrimEntries))
            if (int.TryParse(part.Split('-')[0], out var t)) usedIds.Add(t);
        foreach (var b in bridges.Keys.Where(Filtering)) usedIds.Add(BridgePvid(b));
        foreach (var sv in Rows("switch_vlans")) if (int.TryParse(S(sv, "vlan-id"), out var t)) usedIds.Add(t);
        var bridgeAddr = Rows("addresses").Where(a => S(a, "address").Contains('/'))
            .GroupBy(a => S(a, "actual-interface") is { Length: > 0 } ai ? ai : S(a, "interface"), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => S(g.First(), "address"), StringComparer.OrdinalIgnoreCase);
        var host = S(mt, "_host");
        var plain = bridges.Keys.Where(b => !Filtering(b)).ToList();
        var mainBridge = plain.OrderByDescending(b => bridgeAddr.TryGetValue(b, out var a) && host.Length > 0 && a.Split('/')[0] == host)
                              .ThenByDescending(b => bridgePorts.Count(bp => S(bp, "bridge").Equals(b, StringComparison.OrdinalIgnoreCase)))
                              .ThenBy(b => b, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
        var bridgeVid = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        if (mainBridge is not null) { bridgeVid[mainBridge] = 1; usedIds.Add(1); }
        foreach (var b in plain.Where(b => b != mainBridge).OrderBy(b => b, StringComparer.OrdinalIgnoreCase))
        {
            int id = 0;
            if (bridgeAddr.TryGetValue(b, out var a) && a.Split('/')[0].Split('.') is { Length: 4 } oct && int.TryParse(oct[2], out var o3) && o3 >= 2 && !usedIds.Contains(o3)) id = o3;
            for (int c = 10; id == 0; c++) if (!usedIds.Contains(c)) id = c;
            bridgeVid[b] = id; usedIds.Add(id);
            r.Lines.Add($"{b}: separate bridge (no VLAN tag on the wire), shown in the plan as VLAN {id}");
        }
        int PlainVid(string bridge) => bridgeVid.TryGetValue(bridge, out var v) ? v : 1;

        // old-style switch-chip VLANs (/interface ethernet switch port default-vlan-id + switch vlan): port → (pvid, tagged)
        var swPorts = Rows("switch_ports").Where(sp => S(sp, "name").Length > 0).ToDictionary(sp => S(sp, "name"), StringComparer.OrdinalIgnoreCase);
        var swVlans = Rows("switch_vlans").ToList();
        (int pvid, List<int> tagged)? SwitchChip(string iface)
        {
            if (!swPorts.TryGetValue(iface, out var sp) || S(sp, "vlan-mode") is "" or "disabled") return null;
            int dv = int.TryParse(S(sp, "default-vlan-id"), out var x) ? x : 0;
            if (S(sp, "default-vlan-id") == "auto") dv = 0;
            var member = swVlans.Where(v => S(v, "ports").Split(',', StringSplitOptions.TrimEntries).Any(p => p.Equals(iface, StringComparison.OrdinalIgnoreCase)))
                                .Select(v => int.TryParse(S(v, "vlan-id"), out var t) ? t : 0).Where(t => t > 0).Distinct().OrderBy(t => t).ToList();
            if (dv <= 1 && member.Count == 0) return null;
            bool strip = S(sp, "vlan-header") == "always-strip";
            int pvid = dv > 0 ? dv : 1;
            var tagged = strip ? new List<int>() : member.Where(t => t != pvid).ToList();
            return (pvid, tagged);
        }

        var (wanIfs, masq, masqIfs, defGw) = Wan(mt, bridges.Keys);

        // physical port (+ VLAN tag) under an interface
        (string? port, int vlan) Under(string iface)
        {
            if (RackPortName(iface) is { } p) return (p, 0);
            if (vlanIfs.TryGetValue(iface, out var v) && int.TryParse(S(v, "vlan-id"), out var vid)) { var (pp, _) = Under(S(v, "interface")); return (pp, vid); }
            if (pppoe.TryGetValue(iface, out var pc)) return Under(S(pc, "interface"));
            return (null, 0);
        }

        // ---- the router's plan starts over from the real configuration
        plan.Ports.RemoveAll(p => p.Device == key);
        var dp = plan.Dev(key);
        dp.Interfaces.Clear();

        // ---- DHCP servers, pools, networks
        var pools = Rows("pools").Where(p => S(p, "name").Length > 0).ToDictionary(p => S(p, "name"), StringComparer.OrdinalIgnoreCase);
        var servers = Rows("dhcp_servers").Where(s => S(s, "interface").Length > 0).ToList();
        var dhcpNets = Rows("dhcp_networks").ToList();

        // ---- addresses → VLAN subnets, WAN, routed ports
        var touchedVlans = new HashSet<int>();
        var mgmt = (vlan: 0, ip: "");
        foreach (var a in Rows("addresses").Where(a => S(a, "address").Contains('/')))
        {
            var iface = S(a, "actual-interface") is { Length: > 0 } ai ? ai : S(a, "interface");
            var cidr = S(a, "address");
            var ip = cidr.Split('/')[0];
            if (!int.TryParse(cidr.Split('/')[1], out var bits) || !Ip4.TryParse(ip, out var ipn)) continue;
            var net = $"{Ip4.Str(ipn & Ip4.Mask(bits))}/{bits}";
            if (ip.StartsWith("127.")) continue;

            if (wanIfs.Contains(iface) || pppoe.ContainsKey(iface)) continue;          // handled below
            int vid = 0;
            string parent = iface;
            if (vlanIfs.TryGetValue(iface, out var vi) && int.TryParse(S(vi, "vlan-id"), out var x)) { vid = x; parent = S(vi, "interface"); }
            bool onBridge = bridges.ContainsKey(parent);
            if (vid == 0 && onBridge) vid = Filtering(parent) ? BridgePvid(parent) : PlainVid(parent);
            if (vid == 0)
            {
                // an address straight on an ethernet port that isn't in a bridge: a routed port
                if (RackPortName(iface) is { } rp)
                {
                    dp.Interfaces.Add(new IfacePlan { Role = "other", Port = rp, Mode = "static", Ip = cidr, Nat = false, Note = $"routed port on the router ({iface})" });
                    r.Routed++;
                    r.Lines.Add($"{rp}: routed, {cidr}");
                }
                continue;
            }
            if (touchedVlans.Contains(vid)) { r.Lines.Add($"VLAN {vid}: second address {cidr} kept out of the plan (one subnet per VLAN)"); continue; }
            touchedVlans.Add(vid);
            var pv = plan.Vlan(vid);
            if (pv is null) { pv = new PlanVlan { Id = vid, Color = plan.NextColor() }; plan.Vlans.Add(pv); }
            var nm = iface == parent ? (bridges.Count > 1 || vid != 1 ? iface : "LAN") : iface;
            if (pv.Name.Length == 0 || pv.Name == "default" || pv.Name == "LAN") pv.Name = nm;
            pv.Subnet = net; pv.Gateway = ip; pv.Router = key;
            // its DHCP server
            var srv = servers.FirstOrDefault(s => S(s, "interface").Equals(iface, StringComparison.OrdinalIgnoreCase));
            pv.Dhcp = srv is not null;
            if (srv is not null)
            {
                if (S(srv, "lease-time") is { Length: > 0 } lt) pv.LeaseTime = LeaseText(lt);
                pv.PoolStart = pv.PoolEnd = "";
                if (pools.TryGetValue(S(srv, "address-pool"), out var pool) && S(pool, "ranges").Split(',')[0].Trim() is { Length: > 0 } rg)
                {
                    var parts = rg.Split('-');
                    if (parts.Length == 2 && Ip4.TryParse(parts[0].Trim(), out _) && Ip4.TryParse(parts[1].Trim(), out _)) { pv.PoolStart = parts[0].Trim(); pv.PoolEnd = parts[1].Trim(); r.Pools++; }
                    else if (parts.Length == 1 && rg.Contains('/') && Ip4.TryCidr(rg, out var pn, out var pb)) { pv.PoolStart = Ip4.Str(pn + 1); pv.PoolEnd = Ip4.Str((pn | ~Ip4.Mask(pb)) - 1); r.Pools++; }
                }
                var dn = dhcpNets.FirstOrDefault(d => S(d, "address") == net);
                var dns = S(dn, "dns-server");
                pv.Dns = dns.Length > 0 && dns != ip ? dns.Replace(",", ", ") : "";
            }
            r.Vlans++;
            r.Lines.Add($"VLAN {vid} {pv.Name}: {net}, gateway {ip}" + (pv.Dhcp ? $", DHCP {pv.PoolText}" : ", no DHCP server"));
            if (mgmt.ip.Length == 0 || (vid == 1 && mgmt.vlan != 1)) mgmt = (vid, ip);
        }

        // ---- WANs
        foreach (var w in wanIfs)
        {
            var (port, vlan) = Under(w);
            if (port is null) { r.Lines.Add($"WAN {w}: not on an ethernet port of this router, left out"); continue; }
            if (dp.Interfaces.Any(i => i.Role == "wan" && i.Port == port && i.Vlan == vlan)) continue;
            var f = new IfacePlan { Role = "wan", Port = port, Vlan = vlan, Nat = masq && (masqIfs.Count == 0 || masqIfs.Contains(w)) };
            var addr = Rows("addresses").FirstOrDefault(a => S(a, "interface").Equals(w, StringComparison.OrdinalIgnoreCase) || S(a, "actual-interface").Equals(w, StringComparison.OrdinalIgnoreCase));
            var cl = Rows("dhcp_clients").FirstOrDefault(c => S(c, "interface").Equals(w, StringComparison.OrdinalIgnoreCase));
            string realIp = S(addr, "address");
            if (pppoe.TryGetValue(w, out var pc)) { f.Mode = "pppoe"; f.PppoeUser = S(pc, "user"); }
            else if (cl is not null)
            {
                f.Mode = "dhcp";
                if (realIp.Length == 0) realIp = S(cl, "address");
                if (S(cl, "gateway") is { Length: > 0 } cg) defGw = defGw.Length > 0 ? defGw : cg;
            }
            else if (realIp.Length > 0) { f.Mode = "static"; f.Ip = realIp; f.Gateway = defGw; }
            else f.Mode = "none";
            f.Note = "read from the router" + (realIp.Length > 0 && f.Mode != "static" ? $": now {realIp}" : "") + (defGw.Length > 0 && f.Mode != "static" ? $" via {defGw}" : "");
            dp.Interfaces.Add(f);
            r.Wans++;
            r.WanPorts.Add((port, f, realIp, defGw));
            r.Lines.Add($"WAN {port}{(vlan > 0 ? " VLAN " + vlan : "")}: {f.Mode switch { "dhcp" => "DHCP client", "pppoe" => "PPPoE " + f.PppoeUser, "static" => "static " + f.Ip, _ => "no address" }}" +
                        (realIp.Length > 0 && f.Mode != "static" ? $" ({realIp})" : "") + (f.Nat ? ", NAT" : ""));
        }

        // ---- bridge membership → port plans
        var bvl = Rows("bridge_vlans").ToList();
        List<int> Ids(string s)
        {
            var list = new List<int>();
            foreach (var part in s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var ab = part.Split('-');
                if (ab.Length == 2 && int.TryParse(ab[0], out var a) && int.TryParse(ab[1], out var b) && b >= a && b - a < 4094) for (int i = a; i <= b; i++) list.Add(i);
                else if (int.TryParse(part, out var v)) list.Add(v);
            }
            return list;
        }
        bool InList(JsonObject row, string field, string iface) =>
            (S(row, field) + "," + S(row, "current-" + field)).Split(',', StringSplitOptions.TrimEntries).Any(x => x.Equals(iface, StringComparison.OrdinalIgnoreCase));
        var inBridge = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var bp in bridgePorts)
        {
            var iface = S(bp, "interface");
            var br = S(bp, "bridge");
            if (RackPortName(iface) is not { } rp) continue;   // wlan, bond, eoip …: not a faceplate port
            if (dp.Interfaces.Any(i => i.Port == rp && i.Vlan == 0 && i.Role == "wan")) continue;
            inBridge.Add(rp);
            var pp = plan.Set(key, rp);
            if (Filtering(br))
            {
                int pvid = int.TryParse(S(bp, "pvid"), out var pv) && pv > 0 ? pv : 1;
                var tagged = bvl.Where(v => S(v, "bridge").Equals(br, StringComparison.OrdinalIgnoreCase) && InList(v, "tagged", iface))
                                .SelectMany(v => Ids(S(v, "vlan-ids"))).Distinct().OrderBy(v => v).ToList();
                var ft = S(bp, "frame-types");
                bool onlyTagged = ft.Contains("only-vlan-tagged");
                tagged.Remove(pvid);
                if (tagged.Count > 0 || onlyTagged) { pp.Mode = "trunk"; pp.Pvid = onlyTagged ? 0 : pvid; pp.Tagged = tagged; }
                else { pp.Mode = "access"; pp.Pvid = pvid; pp.Tagged = new(); }
            }
            else
            {
                // no VLAN filtering: untagged traffic is the bridge's LAN (VLAN 1, or its own id for a second bridge), VLAN interfaces on the bridge pass tagged on every port
                var tagged = vlanIfs.Values.Where(v => S(v, "interface").Equals(br, StringComparison.OrdinalIgnoreCase))
                                           .Select(v => int.TryParse(S(v, "vlan-id"), out var t) ? t : 0).Where(t => t > 1).Distinct().OrderBy(t => t).ToList();
                int pvid = PlainVid(br);
                if (SwitchChip(iface) is { } sc)
                {
                    pvid = sc.pvid;
                    tagged = sc.tagged;
                    r.Lines.Add($"{rp}: switch-chip VLAN, untagged {pvid}" + (tagged.Count > 0 ? ", tagged " + string.Join(",", tagged) : ""));
                }
                tagged.Remove(pvid);
                pp.Mode = tagged.Count > 0 ? "trunk" : "access"; pp.Pvid = pvid; pp.Tagged = tagged;
            }
            foreach (var t in pp.Tagged.Append(pp.Pvid).Where(t => t > 0 && plan.Vlan(t) is null)) plan.Vlans.Add(new PlanVlan { Id = t, Color = plan.NextColor() });
            r.Ports++;
        }

        // VLAN interfaces straight on an ethernet port (not via a bridge): tagged on that port
        foreach (var v in vlanIfs.Values)
        {
            if (RackPortName(S(v, "interface")) is not { } rp || !int.TryParse(S(v, "vlan-id"), out var vid)) continue;
            if (dp.Interfaces.Any(i => i.Port == rp && i.Vlan == vid)) continue;   // WAN VLAN
            var pp = plan.Get(key, rp) ?? plan.Set(key, rp);
            if (!inBridge.Contains(rp) && plan.Get(key, rp)!.Tagged.Count == 0) { pp.Mode = "trunk"; pp.Pvid = 0; }
            if (!pp.Tagged.Contains(vid)) pp.Tagged.Add(vid);
            if (pp.Mode == "access") pp.Mode = "trunk";
            if (plan.Vlan(vid) is null) plan.Vlans.Add(new PlanVlan { Id = vid, Name = S(v, "name"), Color = plan.NextColor() });
        }

        // the rest of the ports: disabled → off, not bridged and no address → out of the switch
        foreach (var p in router.Ports)
        {
            if (ether.Values.FirstOrDefault(e => router.FindPort(S(e, "name"))?.Name == p.Name) is not { } e) continue;
            if (True(e, "disabled")) { var pp = plan.Set(key, p.Name); pp.Mode = "off"; pp.Tagged = new(); continue; }
            if (inBridge.Contains(p.Name) || plan.Get(key, p.Name) is not null || dp.Interfaces.Any(i => i.Port == p.Name && i.Vlan == 0)) continue;
            var tags = dp.Interfaces.Where(i => i.Port == p.Name && i.Vlan > 0).Select(i => i.Vlan).ToList();
            dp.Interfaces.Add(new IfacePlan { Role = "other", Port = p.Name, Mode = "none", Nat = false,
                Note = tags.Count > 0 ? $"carries only VLAN {string.Join(", ", tags)} (not in a bridge)" : "not in a bridge and no address on the router" });
        }

        // the router's own management address: its LAN gateway
        if (mgmt.ip.Length > 0) { dp.IpMode = "static"; dp.Ip = mgmt.ip; dp.MgmtVlan = mgmt.vlan; r.LanIp = mgmt.ip; }
        if (r.Vlans > 0) plan.AutoLan = false;

        int swv = (mt["switch_vlans"] as JsonArray)?.Count ?? 0;
        if (swv > 0 && bvl.Count == 0 && swPorts.Count == 0) r.Lines.Add($"{swv} switch-chip VLAN rule(s) under /interface ethernet switch vlan: check those ports by hand (the plan shows bridge VLANs only)");
        return r;
    }

    /// <summary>RouterOS lease time "1d00:00:00" / "00:30:00" / "30m" → "1d" / "30m".</summary>
    public static string LeaseText(string lt)
    {
        var m = Regex.Match(lt, @"^(?:(\d+)w)?(?:(\d+)d)?(?:(\d+):(\d+):(\d+))?$");
        if (!m.Success || lt.Length == 0) return lt;
        long sec = (m.Groups[1].Success ? long.Parse(m.Groups[1].Value) * 7 * 86400 : 0) + (m.Groups[2].Success ? long.Parse(m.Groups[2].Value) * 86400 : 0) +
                   (m.Groups[3].Success ? long.Parse(m.Groups[3].Value) * 3600 + long.Parse(m.Groups[4].Value) * 60 + long.Parse(m.Groups[5].Value) : 0);
        if (sec == 0) return lt;
        if (sec % 604800 == 0) return $"{sec / 604800}w";
        if (sec % 86400 == 0) return $"{sec / 86400}d";
        if (sec % 3600 == 0) return $"{sec / 3600}h";
        if (sec % 60 == 0) return $"{sec / 60}m";
        return $"{sec}s";
    }

    // ------------------------------------------------------------------ neighbours (MNDP / CDP / LLDP)

    public sealed record Neighbor(string LocalPort, string Identity, string Address, string Mac, string Platform, string Board, string RemotePort, string Caps = "", string Descr = "", bool Bridged = false);

    /// <summary>Neighbours seen on the router's own faceplate ports.</summary>
    public static List<Neighbor> Neighbors(RackDevice router, JsonObject mt)
    {
        var list = new List<Neighbor>();
        foreach (var n in (mt["neighbors"] as JsonArray ?? new JsonArray()).OfType<JsonObject>())
        {
            // "ether2" | "ether2,bridge" | "bridge/ether2"
            string? local = null;
            foreach (var part in S(n, "interface").Split(new[] { ',', '/' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                if (router.FindPort(part) is { } p && !p.Name.Equals("LAN", StringComparison.OrdinalIgnoreCase)) { local = p.Name; break; }
            if (local is null) continue;
            var addr = S(n, "address").Split(',')[0].Trim();
            if (addr.Length == 0) addr = S(n, "address4");
            list.Add(new Neighbor(local, S(n, "identity"), addr, S(n, "mac-address"), S(n, "platform"), S(n, "board"), RackDevice.NormPort(S(n, "interface-name")), CapsOf(n), S(n, "system-description"), S(n, "interface-name").Contains("bridge", StringComparison.OrdinalIgnoreCase)));
        }
        return list;
    }

    /// <summary>LLDP / CDP capabilities of a row of /ip/neighbor: the enabled ones when the device tells them.</summary>
    public static string CapsOf(JsonObject n) => S(n, "system-caps-enabled") is { Length: > 0 } e ? e : S(n, "system-caps");

    /// <summary>Rack kind of a neighbour, null when it doesn't say (it is not taken for a switch then).</summary>
    public static string? KindOf(Neighbor n)
    {
        var t = $"{n.Platform} {n.Board} {n.Identity}";
        if (DeviceIdentity.FromModel(n.Platform, n.Board.Length > 0 ? n.Board : n.Platform.Length > 0 ? n.Platform : n.Descr, false, n.Bridged) is { } model) return RackDevice.RackKindFromType(model.Type);
        var mikrotik = t.Contains("MikroTik", StringComparison.OrdinalIgnoreCase);   // RouterOS: the model says more than the capabilities
        if (!mikrotik)
        {
            var capsOk = DeviceIdentity.CapsMakeSense(n.Caps);
            var caps = capsOk ? DeviceTyping.FromCaps(n.Caps) : null;
            var type = caps is "voip" or "access-point" ? caps : DeviceTyping.FromText($"{t} {n.Descr}")?.type ?? caps;
            if (type is "voip" or "camera/nvr" or "access-point" or "switch") return RackDevice.RackKindFromType(type);
            if (capsOk && n.Caps.Length > 0 && type is null) return null;   // it lists what it can do, and neither switching nor routing is on it
        }
        if (Regex.IsMatch(t, @"\b(CRS|CSS|netPower|FiberBox)", RegexOptions.IgnoreCase)) return "switch";
        if (Regex.IsMatch(t, @"\b(cAP|wAP|hAP ac|Audience|U6|U7|UAP|EAP\d|AP\d|Aironet|access ?point)", RegexOptions.IgnoreCase)) return "ap";
        if (Regex.IsMatch(t, @"\b(RB\d|CCR|hEX|hAP|L009|Chateau|LtAP|RB5009|router|ISR|EdgeRouter|USG|UDM|UXG)", RegexOptions.IgnoreCase)) return "router";
        if (mikrotik) return "router";       // RouterOS without a model
        if (Regex.IsMatch(t, @"Cisco|Ubiquiti|UniFi|USW|Aruba|ProCurve|HPE|TP-?Link|D-?Link|Netgear|Zyxel|Juniper|switch|DGS|GS\d|SG\d|C\d{4}", RegexOptions.IgnoreCase)) return "switch";
        return null;
    }
}
