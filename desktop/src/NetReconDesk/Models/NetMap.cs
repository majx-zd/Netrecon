using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Models;

/// <summary>Icon family used on the network map.</summary>
public static class Glyph
{
    public const string Internet = "internet", Router = "router", Firewall = "firewall", Switch = "switch", Ap = "ap", Server = "server", Hypervisor = "hypervisor",
        Pc = "pc", Mac = "mac", Laptop = "laptop", Phone = "phone", Voip = "voip", Printer = "printer", Camera = "camera", Nvr = "nvr", Nas = "nas", Tv = "tv", Iot = "iot",
        Ups = "ups", Hub = "hub", Vpn = "vpn", Subnet = "subnet", Unknown = "unknown";

    public static string FromHostType(string t) => t switch
    {
        "router" or "l3switch" or "gateway" => Router,
        "firewall" => Firewall,
        "switch" or "bridge" => Switch,
        "access-point" or "ap" or "wlan-ap" => Ap,
        "hypervisor" => Hypervisor,
        "domain-controller" or "windows-server" or "server" or "bmc/oob" or "linux" => Server,
        "nas" => Nas,
        "printer" => Printer,
        "camera/nvr" => Camera,
        "voip" or "pbx" => Voip,
        "mobile" => Phone,
        "this-scanner" => Laptop,
        "windows" or "workstation" => Pc,
        "apple-mac" or "mac" => Mac,
        "media/iot" or "tv/media" => Tv,
        "iot" => Iot,
        "ups" or "pdu" or "ups/pdu" => Ups,
        _ => Unknown,
    };

    /// <summary>The icon for a scanned host: its type, a recorder told apart from a camera by its model, and a vendor guess for unknown types.</summary>
    public static string FromHost(HostInfo h)
    {
        if (h.IsScanner) return Laptop;
        var g = FromHostType(h.Type);
        if (g == Camera && Regex.IsMatch($"{h.Model} {h.Name} {h.SnmpDescr}", @"[nxd]vr|recorder", RegexOptions.IgnoreCase)) return Nvr;
        return g != Unknown ? g : FromRackKind(RackDevice.RackKindOrNull(h.Type, h.Vendor) ?? "");
    }

    public static string FromRackKind(string kind) => kind switch
    {
        "router" => Router, "firewall" => Firewall, "switch" or "poe" or "olt" => Switch, "ap" or "ptp" => Ap, "nas" => Nas, "server" or "bmc" => Server,
        "nvr" => Nvr, "camera" or "cam" => Camera, "pdu" => Ups, "voip" or "pbx" => Voip, "printer" => Printer, _ => Unknown,
    };

    public static string Name(string g) => g switch
    {
        Internet => "Internet", Router => "Router", Firewall => "Firewall", Switch => "Switch", Ap => "Access point", Server => "Server", Hypervisor => "Hypervisor",
        Pc => "PC", Mac => "Mac", Laptop => "This PC", Phone => "Phone / tablet", Voip => "IP phone", Printer => "Printer", Camera => "Camera", Nvr => "Recorder (NVR)",
        Nas => "NAS", Tv => "TV / media", Iot => "Smart device", Ups => "UPS / PDU", Hub => "Unmanaged switch", Vpn => "VPN", Subnet => "Subnet", _ => "Unknown",
    };

    /// <summary>Order in legends: network gear first.</summary>
    public static readonly string[] All = { Internet, Router, Firewall, Switch, Hub, Ap, Subnet, Vpn, Server, Hypervisor, Nas, Pc, Mac, Laptop, Phone, Voip, Printer, Camera, Nvr, Tv, Iot, Ups, Unknown };

    public static bool IsRouter(string g) => g is Router or Firewall;
    public static bool IsInfra(string g) => g is Router or Firewall or Switch or Ap or Hub or Subnet;
}

public sealed class MapNode
{
    public string Id { get; init; } = "";
    public string Label { get; set; } = "";
    public string Sub { get; set; } = "";
    public string Glyph { get; set; } = Models.Glyph.Unknown;
    public string HostType { get; set; } = "";
    public HostInfo? Host { get; set; }
    public RackDevice? Rack { get; set; }
    public string Mac { get; set; } = "";
    public bool Scanner { get; set; }
    public double X { get; set; }
    public double Y { get; set; }
    public int Depth { get; set; }
    public MapNode? Parent { get; set; }
    public MapLink? ParentLink { get; set; }
    public List<MapLink> Links { get; } = new();
    public HashSet<string> Vlans { get; } = new();
    public string Subnet => Host?.Subnet ?? "";
    public bool IsInfra => Models.Glyph.IsInfra(Glyph);
    public string Ip => Host?.Ip ?? Rack?.Ip ?? "";

    public string Details
    {
        get
        {
            var l = new List<string>();
            void A(string k, string? v) { if (!string.IsNullOrEmpty(v)) l.Add(k.PadRight(8) + v); }
            A("Name", Host is { } h ? string.Join(", ", h.Hostnames) : Label);
            A("IP", Ip); A("MAC", Mac.Length > 0 ? Mac : Host?.Mac);
            A("Type", Host?.TypeLabel ?? Glyph); A("Vendor", Host?.VendorModel); A("OS", Host?.Os);
            A("Model", Rack?.Model); A("Subnet", Subnet); A("VLAN", Vlans.Count > 0 ? string.Join(", ", Vlans.OrderBy(v => v.PadLeft(5))) : "");
            if (ParentLink is { } pl)
            {
                var far = pl.Other(this);
                A("Speed", pl.SpeedText);
                A("Cable", $"{(pl.PortOf(this).Length > 0 ? pl.PortOf(this) + " → " : "")}{far.Label} {pl.PortOf(far)}".Trim() + (pl.State == "inferred" ? "  (inferred)" : ""));
            }
            return string.Join("\n", l);
        }
    }
}

public sealed class MapLink
{
    public MapNode A { get; init; } = null!;
    public MapNode B { get; init; } = null!;
    public string PortA { get; set; } = "";
    public string PortB { get; set; } = "";
    /// <summary>up = learned on that port; inferred = we only know they're connected somewhere; down = port has no link.</summary>
    public string State { get; set; } = "up";
    /// <summary>cable, wifi, wan, vpn, routed</summary>
    public string Kind { get; set; } = "cable";
    /// <summary>Mbit/s, 0 = not known. SpeedLive: read from the device as the link's speed right now; otherwise the most the ports can do.</summary>
    public int SpeedMbps { get; set; }
    public bool SpeedLive { get; set; }
    public string SpeedText => SpeedMbps <= 0 ? "" : (SpeedLive ? "" : "max ") + RackPort.FmtRate(SpeedMbps);
    /// <summary>Short form for the label on the cable: "1G", or "≤1G" when only the port's maximum is known.</summary>
    public string SpeedLabel => SpeedText.Replace("max ", "≤");
    public HashSet<string> Vlans { get; } = new();
    public string Note { get; set; } = "";

    public MapNode Other(MapNode n) => n == A ? B : A;
    public string PortOf(MapNode n) => n == A ? PortA : PortB;
}

/// <summary>
/// Physical / L2 map built from what NetRecon knows: switch MAC tables (SNMP), MikroTik bridge hosts, LLDP/CDP and the
/// socket walk. Every endpoint is attached to the most specific switch port it was learned on; ports that see many MACs
/// and no known switch get an "unmanaged switch / hub" node. Laid out as a tree from the internet down.
/// </summary>
public sealed class NetMap
{
    public List<MapNode> Nodes { get; } = new();
    public List<MapLink> Links { get; } = new();
    public MapNode? Root { get; private set; }
    public List<string> VlanIds { get; } = new();
    public List<string> Subnets { get; } = new();
    private readonly Dictionary<string, MapNode> _byId = new();

    public MapNode? Find(string id) => _byId.TryGetValue(id, out var n) ? n : null;

    private MapNode Add(MapNode n) { Nodes.Add(n); _byId[n.Id] = n; return n; }

    private MapLink Link(MapNode a, MapNode b, string pa, string pb, string state = "up", string kind = "cable")
    {
        var ex = Links.FirstOrDefault(l => (l.A == a && l.B == b) || (l.A == b && l.B == a));
        if (ex is not null)
        {
            // second sighting of the same cable from the other side fills in the missing port name
            if (ex.PortOf(a).Length == 0 && pa.Length > 0) { if (ex.A == a) ex.PortA = pa; else ex.PortB = pa; }
            if (ex.PortOf(b).Length == 0 && pb.Length > 0) { if (ex.A == b) ex.PortA = pb; else ex.PortB = pb; }
            if (state == "up") ex.State = "up";
            return ex;
        }
        var l = new MapLink { A = a, B = b, PortA = pa, PortB = pb, State = state, Kind = kind };
        Links.Add(l); a.Links.Add(l); b.Links.Add(l);
        return l;
    }

    /// <summary>The rack devices (switch faceplates) for a scan, incl. socket walk + the last MikroTik "Populate" result.</summary>
    public static List<RackDevice> RackFor(ScanData scan, string siteFolder)
    {
        var rows = siteFolder.Length > 0 ? SocketRow.Load(Path.Combine(siteFolder, "netrecon_ports.csv")) : new List<SocketRow>();
        var list = RackDevice.FromScan(scan, rows);
        try
        {
            var p = Path.Combine(siteFolder, "netrecon_mikrotik.json");
            if (siteFolder.Length > 0 && File.Exists(p) && JsonNode.Parse(File.ReadAllText(p)) is JsonObject mt)
                RackDevice.ApplyMikrotik(list, mt, mt["_host"]?.ToString() ?? "", scan);
        }
        catch { }
        // what the site's vendor logins read last (UniFi, Omada, Aruba, Cisco …): ports, clients and link speeds
        try { if (siteFolder.Length > 0) VendorService.ApplyAll(list, VendorService.LoadCache(scan.Site), scan); } catch { }
        return list;
    }

    internal static bool IsPublic(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a) || a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        var b = a.GetAddressBytes();
        return !(b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] < 32) || (b[0] == 192 && b[1] == 168) || b[0] == 127 || (b[0] == 169 && b[1] == 254) ||
                 (b[0] == 100 && b[1] >= 64 && b[1] < 128) || b[0] == 26 || b[0] == 25);
    }

    public static NetMap Build(ScanData scan, List<RackDevice> racks, RackLayout? drawn = null)
    {
        var m = new NetMap();
        var byMac = new Dictionary<string, MapNode>(StringComparer.OrdinalIgnoreCase);
        var byIp = new Dictionary<string, MapNode>();

        foreach (var h in scan.Hosts)
        {
            var n = m.Add(new MapNode
            {
                Id = h.Ip, Host = h, Label = h.DisplayName, HostType = h.Type, Glyph = Glyph.FromHost(h), Mac = h.Mac.ToUpperInvariant(),
                Scanner = h.IsScanner || h.Type == "this-scanner",
                Sub = h.Name.Length > 0 ? h.Ip : (h.VendorModel.Length > 0 ? h.VendorModel : ""),
            });
            if (n.Scanner) n.Glyph = Glyph.Laptop;
            byIp[h.Ip] = n;
            if (h.Mac.Length > 0) byMac.TryAdd(h.Mac, n);
        }

        // switches/routers from the rack view
        var rackNode = new Dictionary<RackDevice, MapNode>();
        foreach (var r in racks)
        {
            MapNode? n = r.Ip.Length > 0 && byIp.TryGetValue(r.Ip, out var hn) ? hn
                : m.Nodes.FirstOrDefault(x => x.Host is { } hh && hh.Name.Length > 0 && r.Matches(hh.Name));
            n ??= m.Add(new MapNode { Id = "dev:" + r.Name, Label = r.Name, Sub = r.Ip });
            n.Rack = r;
            n.Label = r.Name;
            n.Glyph = n.Host?.Type == "access-point" ? Glyph.Ap
                : r.Kind == "unknown" ? Glyph.Unknown
                : r.Kind is "switch" or "router" && Glyph.IsRouter(n.Glyph) ? n.Glyph          // the scan knows it as a router / firewall
                : Glyph.FromRackKind(r.Kind) is var rg && rg != Glyph.Unknown ? rg : Glyph.Switch;
            n.Sub = r.Ip.Length > 0 ? r.Ip : n.Sub;
            rackNode[r] = n;
        }

        MapNode? Resolve(PortDevice pd)
        {
            if (pd.Mac.Length > 0 && byMac.TryGetValue(pd.Mac, out var a)) return a;
            if (pd.Ip.Length > 0 && byIp.TryGetValue(pd.Ip, out var b)) return b;
            // LLDP / CDP neighbour that is only known by name
            if (pd.Mac.Length == 0 && pd.Ip.Length == 0 && pd.Name.Length > 0 && racks.FirstOrDefault(x => x.Matches(pd.Name)) is { } nr) return rackNode[nr];
            return null;
        }

        // every place a node was learned: (switch, port, how many MACs on that port)
        var seen = new Dictionary<MapNode, List<(RackDevice r, RackPort p, int count, PortDevice pd)>>();
        foreach (var r in racks)
            foreach (var p in r.Ports)
                foreach (var pd in p.Devices)
                {
                    var n = Resolve(pd);
                    if (n is null)
                    {
                        if (p.Devices.Count > 3 || pd.Mac.Length == 0 || IsPublic(pd.Ip)) continue;  // unknown MAC behind an uplink / ISP side: skip
                        n = m.Add(new MapNode
                        {
                            Id = "mac:" + pd.Mac, Label = pd.Name.Length > 0 ? pd.Name : pd.Mac, Sub = pd.Ip.Length > 0 ? pd.Ip : pd.Vendor, Mac = pd.Mac,
                            Glyph = Glyph.Unknown,
                        });
                        byMac[pd.Mac] = n;
                        if (pd.Ip.Length > 0) byIp.TryAdd(pd.Ip, n);
                    }
                    if (n == rackNode.GetValueOrDefault(r)) continue;
                    if (!seen.TryGetValue(n, out var list)) seen[n] = list = new();
                    list.Add((r, p, p.Devices.Count, pd));
                }

        // scanner: LLDP/CDP told us exactly where we're plugged in
        var me = m.Nodes.FirstOrDefault(n => n.Scanner);
        foreach (var nb in scan.Neighbors)
        {
            var r = racks.FirstOrDefault(x => x.Matches(nb.Switch) || (x.Ip.Length > 0 && x.Ip == nb.Mgmt.Split(',')[0].Trim()));
            if (me is null || r is null) continue;
            var port = r.FindPort(nb.Port) ?? new RackPort { Name = RackDevice.NormPort(nb.Port) };
            if (!seen.TryGetValue(me, out var list)) seen[me] = list = new();
            list.Insert(0, (r, port, 0, new PortDevice { Vlan = nb.Vlan }));
        }

        // attach each node to its most specific sighting; hubs for crowded ports with no known switch on them
        var hubs = new Dictionary<(RackDevice, string), MapNode>();
        var rackOf = rackNode.ToDictionary(kv => kv.Value, kv => kv.Key);
        foreach (var (n, list0) in seen.OrderBy(kv => kv.Key.IsInfra ? 0 : 1))
        {
            // a sighting on a port that leads to another managed switch which also sees this node is only the uplink view
            var list = list0.Where(s => !s.p.Devices.Select(Resolve).Any(x => x is not null && x != n && rackOf.TryGetValue(x, out var xr) && xr != s.r &&
                                                                            list0.Any(o => o.r == xr))).ToList();
            if (list.Count == 0) list = list0;
            var best = list.OrderBy(s => s.count).First();
            var up = rackNode[best.r];
            string vlan = best.pd.Vlan;
            bool air = best.p.IsAir || best.p.Name.StartsWith("WLAN", StringComparison.OrdinalIgnoreCase);
            if (best.count <= 3 || n.IsInfra || air)
            {
                var far = n.Rack is { } nr ? FarPort(nr, up) : "";
                if (far.Length == 0 && best.pd.RemotePort.Length > 0) far = RackDevice.NormPort(best.pd.RemotePort);
                var l = m.Link(up, n, best.p.Name, far, "up", air ? "wifi" : "cable");
                if (vlan.Length > 0 && !n.IsInfra) { l.Vlans.Add(vlan); n.Vlans.Add(vlan); }
                continue;
            }
            // crowded port: is a known switch/AP on it? then the device hangs off that one
            var infra = best.p.Devices.Select(Resolve).Where(x => x is not null && x != up && x.IsInfra).Select(x => x!).FirstOrDefault();
            MapNode parent;
            if (infra is not null) parent = infra;
            else
            {
                if (!hubs.TryGetValue((best.r, best.p.Name), out var hub))
                {
                    hub = m.Add(new MapNode { Id = $"hub:{best.r.Name}/{best.p.Name}", Label = "Unmanaged switch", Sub = $"behind {best.r.Name} {best.p.Name}", Glyph = Glyph.Hub });
                    hubs[(best.r, best.p.Name)] = hub;
                    var hl = m.Link(up, hub, best.p.Name, "", "up");
                    hl.Note = $"{best.count} MACs on this port, no managed switch seen";
                }
                parent = hub;
            }
            var el = m.Link(parent, n, "", "", "inferred");
            if (vlan.Length > 0) { el.Vlans.Add(vlan); n.Vlans.Add(vlan); }
        }

        // internet + gateway(s)
        var inet = m.Add(new MapNode { Id = "internet", Label = "Internet", Glyph = Glyph.Internet, Sub = scan.Hosts.Count > 0 ? "" : "" });
        m.Root = inet;
        var gws = scan.TopoEdges.Where(e => e.Kind == "wan" && e.Source == "internet").Select(e => m.Find(e.Target)).Where(x => x is not null).Select(x => x!).ToList();
        if (gws.Count == 0) gws = m.Nodes.Where(n => Glyph.IsRouter(n.Glyph) && n.Host is not null).Take(1).ToList();
        foreach (var g in gws)
        {
            string wanPort = "";
            if (g.Rack is { } gr)
                wanPort = gr.Ports.FirstOrDefault(p => p.Devices.Any(d => IsPublic(d.Ip)) || p.Name.Contains("wan", StringComparison.OrdinalIgnoreCase) ||
                                                       p.Comment.Contains("wan", StringComparison.OrdinalIgnoreCase))?.Name ?? "";
            m.Link(inet, g, "", wanPort.Length > 0 ? wanPort : "WAN", "up", "wan");
        }
        // other routers the scan saw (routed hops between subnets)
        foreach (var e in scan.TopoEdges.Where(e => e.Kind.StartsWith("routed")))
        {
            var a = m.Find(e.Source); var b = m.Find(e.Target);
            if (a is null || b is null || a == b || b.Links.Count > 0) continue;
            m.Link(a, b, "", "", "inferred", "routed");
        }

        // core switch per subnet: the infra node with the most cables
        MapNode? Core(string subnet) =>
            m.Nodes.Where(n => n.IsInfra && n.Glyph != Glyph.Hub && (subnet.Length == 0 || n.Subnet == subnet || n.Host is null))
                   .OrderByDescending(n => n.Links.Count(l => l.Kind == "cable")).FirstOrDefault();

        // gateway not cabled to its LAN: link it to the LAN's core switch
        foreach (var g in gws.Where(g => g.Links.All(l => l.Kind != "cable" || Glyph.IsRouter(l.Other(g).Glyph))))
        {
            var c = Core(g.Subnet);
            if (c is not null && c != g) m.Link(g, c, "", "", "inferred");
        }

        // routers/switches nobody saw on a port: connect them to the gateway/core (inferred)
        var gw0 = gws.FirstOrDefault();
        foreach (var n in m.Nodes.Where(n => n.IsInfra && n.Links.Count == 0 && n.Glyph != Glyph.Hub).ToList())
        {
            var c = gw0 is not null && gw0 != n ? gw0 : Core(n.Subnet);
            if (c is not null && c != n) m.Link(c, n, "", "", "inferred");
        }
        // VPN overlays: one cloud per overlay, reached through this PC
        foreach (var grp in m.Nodes.Where(n => n.Host?.IsVpnPeer == true && n.Links.Count == 0).GroupBy(n => n.Host!.VpnOverlay).ToList())
        {
            var cloud = m.Add(new MapNode { Id = "vpn:" + grp.Key, Label = grp.Key, Sub = grp.First().Subnet, Glyph = Glyph.Vpn });
            m.Link(me ?? inet, cloud, me is null ? "" : "VPN", "", "up", "vpn");
            foreach (var n in grp) m.Link(cloud, n, "", "", "up", "vpn");
        }

        // everything else: we know the subnet but not the port
        foreach (var n in m.Nodes.Where(n => n.Links.Count == 0 && n != inet).ToList())
        {
            var gwFor = m.Nodes.FirstOrDefault(g => Glyph.IsRouter(g.Glyph) && g.Host is not null && g.Subnet == n.Subnet && g != n && g.Links.Count > 0);
            var c = Core(n.Subnet) ?? gwFor ?? gw0;
            if (c is null || c == n) c = inet;
            m.Link(c, n, "", "", "inferred", n.Subnet == (c.Subnet) || c.IsInfra ? "cable" : "routed");
        }

        if (drawn is not null) m.UseDrawnCables(drawn);
        m.BuildTree();
        m.PropagateVlans();
        m.SetSpeeds(drawn);
        m.VlanIds.AddRange(m.Nodes.SelectMany(n => n.Vlans).Distinct().OrderBy(v => int.TryParse(v, out var i) ? i : 9999));
        m.Subnets.AddRange(m.Nodes.Select(n => n.Subnet).Where(s => s.Length > 0).Distinct().OrderBy(s => s));
        m.Layout();
        return m;
    }

    /// <summary>Logical map from the scan: internet → gateways → subnets → devices, no switch ports.</summary>
    public static NetMap BuildLogical(ScanData scan)
    {
        var m = new NetMap();
        var hosts = scan.Hosts.GroupBy(h => h.Ip).ToDictionary(g => g.Key, g => g.First());
        foreach (var t in scan.TopoNodes)
        {
            if (m.Find(t.Id) is not null) continue;
            var text = t.Label.Split('\n');
            var h = t.Ip.Length > 0 ? hosts.GetValueOrDefault(t.Ip) : null;
            m.Add(new MapNode
            {
                Id = t.Id, Host = h, Mac = h?.Mac.ToUpperInvariant() ?? "", HostType = h?.Type ?? "", Scanner = h?.IsScanner == true || h?.Type == "this-scanner",
                Label = h is not null ? h.DisplayName : text[0],
                Sub = h is not null ? (h.Name.Length > 0 ? h.Ip : h.VendorModel) : string.Join("  ·  ", text.Skip(1)),
                Glyph = t.Kind switch { "internet" => Glyph.Internet, "subnet" => Glyph.Subnet, "l2device" => Glyph.Switch, _ => h is not null ? Glyph.FromHost(h) : Glyph.FromHostType(t.Type) },
            });
        }
        foreach (var e in scan.TopoEdges)
        {
            if (m.Find(e.Source) is not { } a || m.Find(e.Target) is not { } b || a == b) continue;
            var l = m.Link(a, b, e.Kind is "switchport" or "lldp" or "direct" ? RackDevice.NormPort(e.Label) : "", "", e.Kind == "routed?" ? "inferred" : "up",
                e.Kind == "wan" ? "wan" : e.Kind.StartsWith("routed") ? "routed" : "cable");
            if (e.Kind is "member" or "gateway") l.Note = e.Kind;
        }
        if (m.Nodes.Count == 0) return m;
        m.Root = m.Find("internet") ?? m.Nodes.OrderBy(n => Glyph.IsRouter(n.Glyph) ? 0 : 1).ThenByDescending(n => n.Links.Count).First();
        m.BuildTree();
        m.Subnets.AddRange(m.Nodes.Select(n => n.Subnet).Where(s => s.Length > 0).Distinct().OrderBy(s => s));
        m.Layout();
        return m;
    }

    /// <summary>Cables drawn on the Rack page name the ports of connections the scan could only guess.</summary>
    private void UseDrawnCables(RackLayout drawn)
    {
        MapNode? Of(string key) => Nodes.FirstOrDefault(n => n.Rack is { } r && r.Key.Equals(key, StringComparison.OrdinalIgnoreCase)) ?? Nodes.FirstOrDefault(n => n.Ip.Length > 0 && n.Ip == key);
        foreach (var c in drawn.Cables)
        {
            if (Of(c.FromDevice) is not { } a || Of(c.ToDevice) is not { } b || a == b) continue;
            if (Links.FirstOrDefault(l => (l.A == a && l.B == b) || (l.A == b && l.B == a)) is not { Kind: "cable" } l) continue;
            if (l.State == "inferred") { l.State = "up"; l.Note = "drawn on the Rack page"; }
            if (l.PortA.Length == 0) l.PortA = l.A == a ? c.FromPort : c.ToPort;
            if (l.PortB.Length == 0) l.PortB = l.B == a ? c.FromPort : c.ToPort;
        }
    }

    /// <summary>
    /// Speed of every cable: what a device reported for the link itself, else the slower of the two ports as far as they are known
    /// (port data, the catalog model of the device, or the port's name).
    /// </summary>
    private void SetSpeeds(RackLayout? drawn)
    {
        foreach (var l in Links.Where(l => l.Kind is "cable" or "wan" && l.State == "up"))
        {
            var ends = new[] { (l.A.Rack, l.PortA), (l.B.Rack, l.PortB) }.Where(e => e.Rack is not null && e.Item2.Length > 0)
                .Select(e => (dev: e.Rack!, name: e.Item2, port: e.Rack!.FindPort(e.Item2))).ToList();
            var live = ends.Select(e => Mbps(e.port is { Running: not false } p ? p.LinkSpeed : "")).Where(v => v > 0).ToList();
            if (live.Count > 0) { l.SpeedMbps = live.Min(); l.SpeedLive = true; continue; }
            var max = ends.Select(e => PortMax(e.dev, e.port, e.name, drawn)).Where(v => v > 0).ToList();
            if (max.Count > 0) l.SpeedMbps = max.Min();
        }
    }

    private static int PortMax(RackDevice d, RackPort? p, string name, RackLayout? drawn)
    {
        if (p is not null && Mbps(p.EffectiveSpeed) is > 0 and var own) return own;
        var id = drawn?.Items.FirstOrDefault(i => i.Key.Equals(d.Key, StringComparison.OrdinalIgnoreCase))?.CatalogId ?? "";
        if (id != "-" && (DeviceCatalog.Get(id) ?? DeviceCatalog.Get(d.CatalogId) ?? DeviceCatalog.Match(d.Model)) is { } model)
        {
            var names = new[] { p?.DefaultName ?? "", name }.Where(x => x.Length > 0).ToList();
            var ports = model.BuildPorts();
            var t = ports.FirstOrDefault(x => names.Contains(x.Name, StringComparer.OrdinalIgnoreCase))
                    ?? (name.All(char.IsDigit) ? ports.FirstOrDefault(x => !x.IsAir && Regex.Match(x.Name, @"(\d+)$") is { Success: true } mm && mm.Value == name.TrimStart('0')) : null);
            if (t is not null && Mbps(t.EffectiveSpeed) is > 0 and var cat) return cat;
        }
        var c = Regex.Match(name, @"^(Fa|Gi|Te|Twe|Fo|Hu)[A-Za-z]*\d", RegexOptions.IgnoreCase);     // Cisco-style names say it
        return !c.Success ? 0 : c.Groups[1].Value.ToLowerInvariant() switch { "fa" => 100, "gi" => 1000, "te" => 10000, "twe" => 25000, "fo" => 40000, _ => 100000 };
    }

    private static int Mbps(string speed) =>
        Regex.Match(speed, @"^([\d.]+)([MG])$") is { Success: true } m && double.TryParse(m.Groups[1].Value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var v)
            ? (int)Math.Round(m.Groups[2].Value == "G" ? v * 1000 : v) : 0;

    private static string FarPort(RackDevice child, MapNode parentNode)
    {
        // which port of the child sees the parent's MAC (uplink side)
        var mac = parentNode.Mac.Length > 0 ? parentNode.Mac : parentNode.Host?.Mac ?? "";
        if (mac.Length == 0) return "";
        return child.Ports.FirstOrDefault(p => p.Devices.Any(d => d.Mac.Equals(mac, StringComparison.OrdinalIgnoreCase)))?.Name ?? "";
    }

    private void BuildTree()
    {
        if (Root is null) return;
        _children = null;
        foreach (var n in Nodes) { n.Parent = null; n.ParentLink = null; n.Depth = -1; }
        var q = new Queue<MapNode>();
        Root.Depth = 0; q.Enqueue(Root);
        while (q.Count > 0)
        {
            var n = q.Dequeue();
            // infra first so switches claim their endpoints before inferred shortcuts do
            foreach (var l in n.Links.OrderBy(l => l.State == "up" ? 0 : 1).ThenBy(l => l.Other(n).IsInfra ? 0 : 1))
            {
                var o = l.Other(n);
                if (o.Depth >= 0) continue;
                o.Depth = n.Depth + 1; o.Parent = n; o.ParentLink = l;
                q.Enqueue(o);
            }
        }
        // islands (no path to the internet): connect each island's busiest switch/router, then walk it
        while (Nodes.FirstOrDefault(n => n.Depth < 0) is not null)
        {
            var top = Nodes.Where(n => n.Depth < 0).OrderByDescending(n => n.IsInfra ? 1 : 0).ThenByDescending(n => n.Links.Count).First();
            var gw = Nodes.Where(n => n.Depth >= 0 && Glyph.IsRouter(n.Glyph) && n.Host is not null).OrderBy(n => n.Depth).FirstOrDefault() ?? Root;
            var l = Link(gw, top, "", "", "inferred", top.Subnet.Length > 0 && top.Subnet == gw.Subnet ? "cable" : "routed");
            top.Depth = gw.Depth + 1; top.Parent = gw; top.ParentLink = l;
            q.Enqueue(top);
            while (q.Count > 0)
            {
                var n = q.Dequeue();
                foreach (var lk in n.Links.OrderBy(x => x.State == "up" ? 0 : 1).ThenBy(x => x.Other(n).IsInfra ? 0 : 1))
                {
                    var o = lk.Other(n);
                    if (o.Depth >= 0) continue;
                    o.Depth = n.Depth + 1; o.Parent = n; o.ParentLink = lk;
                    q.Enqueue(o);
                }
            }
        }
    }

    private void PropagateVlans()
    {
        // a trunk carries every VLAN used below it
        foreach (var n in Nodes.OrderByDescending(n => n.Depth))
        {
            if (n.ParentLink is null || n.ParentLink.Kind is "wan" or "vpn") continue;
            foreach (var v in n.Vlans) { n.ParentLink.Vlans.Add(v); n.Parent!.Vlans.Add(v); }
        }
    }

    private ILookup<MapNode?, MapNode>? _children;
    public IEnumerable<MapNode> Children(MapNode n) => (_children ??= Nodes.ToLookup(c => c.Parent))[n];

    /// <summary>Takes devices and their cables off the map (client report). Arrange the map again afterwards.</summary>
    public void Remove(Func<MapNode, bool> which)
    {
        var gone = Nodes.Where(n => n != Root && which(n)).ToHashSet();
        if (gone.Count == 0) return;
        Nodes.RemoveAll(gone.Contains);
        Links.RemoveAll(l => gone.Contains(l.A) || gone.Contains(l.B));
        foreach (var n in Nodes)
        {
            n.Links.RemoveAll(l => gone.Contains(l.A) || gone.Contains(l.B));
            if (n.Parent is { } p && gone.Contains(p)) { n.Parent = null; n.ParentLink = null; }
        }
        foreach (var n in gone) _byId.Remove(n.Id);
        VlanIds.RemoveAll(v => !Nodes.Any(n => n.Vlans.Contains(v)));
        Subnets.RemoveAll(s => Nodes.All(n => n.Subnet != s));
        _children = null;
    }

    /// <summary>Links from the given nodes up to the internet (the "route" traffic of a VLAN/subnet takes).</summary>
    public HashSet<MapLink> RouteOf(IEnumerable<MapNode> nodes)
    {
        var set = new HashSet<MapLink>();
        foreach (var n in nodes)
            for (var c = n; c?.ParentLink is not null; c = c.Parent)
                if (!set.Add(c.ParentLink)) break;
        return set;
    }

    // ---- layout: Packet-Tracer-ish tree, endpoints in a grid under their switch ----
    public const double CellW = 132, CellH = 104, LevelH = 150;

    public void Layout()
    {
        if (Root is null) return;
        var width = new Dictionary<MapNode, double>();
        double W(MapNode n)
        {
            if (width.TryGetValue(n, out var w)) return w;
            var kids = Children(n).ToList();
            var infra = kids.Where(k => Children(k).Any()).ToList();
            var leaves = kids.Except(infra).ToList();
            double sum = infra.Sum(W);
            int cols = LeafCols(leaves.Count);
            double leafW = cols * CellW;
            w = Math.Max(CellW, sum + leafW);
            width[n] = w;
            return w;
        }
        void Place(MapNode n, double left, double y)
        {
            var w = W(n);
            n.X = left + w / 2; n.Y = y;
            var kids = Children(n).ToList();
            var infra = kids.Where(k => Children(k).Any()).OrderBy(k => k.Glyph == Glyph.Vpn ? 1 : 0).ThenBy(k => RackDevice.NaturalKey(k.ParentLink?.PortOf(n) ?? "")).ToList();
            var leaves = kids.Except(infra).OrderBy(k => RackDevice.NaturalKey(k.ParentLink?.PortOf(n) ?? "~")).ThenBy(k => RackDevice.NaturalKey(k.Ip)).ToList();
            int cols = LeafCols(leaves.Count);
            double total = infra.Sum(W) + cols * CellW;
            double x = n.X - total / 2;
            // leaves left of the sub-switches when the node has both, so cables don't cross much
            if (leaves.Count > 0)
            {
                for (int i = 0; i < leaves.Count; i++)
                {
                    int r = i / cols, c = i % cols;
                    leaves[i].X = x + c * CellW + CellW / 2;
                    leaves[i].Y = y + LevelH + r * CellH;
                }
                x += cols * CellW;
            }
            int leafRows = leaves.Count == 0 ? 0 : (leaves.Count + cols - 1) / cols;
            double childY = y + LevelH + (infra.Count > 0 && leafRows > 1 ? 0 : 0);
            foreach (var k in infra) { Place(k, x, childY); x += W(k); }
        }
        Place(Root, 0, 0);
    }

    private static int LeafCols(int n) => n == 0 ? 0 : n <= 4 ? n : n <= 12 ? 4 : n <= 30 ? 6 : 8;
}
