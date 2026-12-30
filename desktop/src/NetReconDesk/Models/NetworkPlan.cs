using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;

namespace NetReconDesk.Models;

/// <summary>A planned VLAN with its IP subnet and the router/firewall that is its gateway.</summary>
public sealed class PlanVlan
{
    public int Id { get; set; } = 1;
    public string Name { get; set; } = "";
    /// <summary>CIDR, e.g. 192.168.10.0/24 ("" = no IP plan for this VLAN).</summary>
    public string Subnet { get; set; } = "";
    public string Gateway { get; set; } = "";
    /// <summary>RackDevice.Key of the router/firewall that routes this VLAN ("" = not routed).</summary>
    public string Router { get; set; } = "";
    public int Color { get; set; }
    public bool Dhcp { get; set; } = true;
    /// <summary>DHCP pool ("" = automatic: .100-.199 in a /24, else the upper half of the subnet).</summary>
    public string PoolStart { get; set; } = "";
    public string PoolEnd { get; set; } = "";
    /// <summary>DHCP lease time, RouterOS style (30m, 1d, 1w).</summary>
    public string LeaseTime { get; set; } = "1d";
    /// <summary>DNS servers handed out ("" = the gateway itself).</summary>
    public string Dns { get; set; } = "";

    /// <summary>The DHCP pool as numbers; false when the subnet is not valid.</summary>
    public bool Pool(out uint start, out uint end)
    {
        start = end = 0;
        if (!Ip4.TryCidr(Subnet, out var net, out var bits)) return false;
        uint bc = net | ~Ip4.Mask(bits);
        if (Ip4.TryParse(PoolStart, out var a) && Ip4.TryParse(PoolEnd, out var b) && Ip4.In(a, net, bits) && Ip4.In(b, net, bits) && a <= b)
        { start = a; end = b; return true; }
        uint size = bc - net;
        if (size < 4) return false;
        if (bits == 24) { start = net + 100; end = net + 199; }
        else if (size >= 64) { start = net + size / 2; end = bc - 1; }
        else { start = net + 2; end = bc - 1; }
        return true;
    }
    public string PoolText => Pool(out var a, out var b) ? $"{Ip4.Str(a)} - {Ip4.Str(b)}" : "";

    public static readonly string[] Colors =
        { "#4FC3F7", "#81C784", "#FFB74D", "#BA68C8", "#F06292", "#4DB6AC", "#FFD54F", "#E57373", "#9575CD", "#AED581", "#90A4AE", "#FF8A65" };
    public string ColorHex => Colors[((Color % Colors.Length) + Colors.Length) % Colors.Length];
    public string Label => Name.Length > 0 ? $"{Id} {Name}" : $"VLAN {Id}";
}

/// <summary>How one switch port treats VLANs.</summary>
public sealed class PortPlan
{
    public string Device { get; set; } = "";
    public string Port { get; set; } = "";
    /// <summary>access = one untagged VLAN; trunk = tagged VLANs (+ optional untagged native); off = shut down.</summary>
    public string Mode { get; set; } = "access";
    /// <summary>Untagged VLAN (access VLAN, or trunk native VLAN; 0 = trunk without native VLAN).</summary>
    public int Pvid { get; set; } = 1;
    public List<int> Tagged { get; set; } = new();
    /// <summary>Trunk carries every planned VLAN (also ones added later).</summary>
    public bool AllTagged { get; set; }
}

/// <summary>
/// A simulated host plugged into a port (PC, phone, camera, printer behind a wall socket / patch-panel jack or a switch port).
/// It gets its address from the simulated DHCP server of its VLAN, or uses a static IP.
/// </summary>
public sealed class PortHost
{
    public string Device { get; set; } = "";
    public string Port { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>dhcp | static</summary>
    public string IpMode { get; set; } = "dhcp";
    public string Ip { get; set; } = "";
    /// <summary>VLAN this host must end up in (0 = any). Plugging it into a port of another VLAN is flagged as a mistake.</summary>
    public int ExpectVlan { get; set; }
    /// <summary>Last simulated lease, so addresses stay put like a real DHCP server's (sticky by client).</summary>
    public string LastLease { get; set; } = "";
}

/// <summary>An IP interface of a device besides its VLAN gateways: WAN uplink, extra LAN, management port, ...</summary>
public sealed class IfacePlan
{
    /// <summary>wan | lan | mgmt | other</summary>
    public string Role { get; set; } = "wan";
    /// <summary>Physical port it sits on.</summary>
    public string Port { get; set; } = "";
    /// <summary>VLAN tag on that port (0 = untagged).</summary>
    public int Vlan { get; set; }
    /// <summary>static | dhcp | pppoe | none</summary>
    public string Mode { get; set; } = "dhcp";
    /// <summary>Static address with prefix, e.g. 203.0.113.10/29.</summary>
    public string Ip { get; set; } = "";
    public string Gateway { get; set; } = "";
    public string Dns { get; set; } = "";
    public string PppoeUser { get; set; } = "";
    /// <summary>WAN: masquerade (NAT) the LAN behind this interface.</summary>
    public bool Nat { get; set; } = true;
    public string Note { get; set; } = "";
}

/// <summary>A PoE-out port with its power turned off.</summary>
public sealed class PoePort
{
    public string Device { get; set; } = "";
    public string Port { get; set; } = "";
}

/// <summary>An internet connection (fiber ONT, DSL / cable modem, 5G router, ...) as the ISP hands it over.</summary>
public sealed class IspPlan
{
    /// <summary>dhcp = the ISP box gives an address (router mode / CGNAT); static = public IP block; pppoe = the router must dial in; </summary>
    public string Mode { get; set; } = "dhcp";
    /// <summary>dhcp: subnet the ISP box hands out from (e.g. 192.168.1.0/24); static: the public block (e.g. 203.0.113.8/29).</summary>
    public string Subnet { get; set; } = "192.168.1.0/24";
    public string Gateway { get; set; } = "192.168.1.1";
    public string Dns { get; set; } = "1.1.1.1, 8.8.8.8";
    /// <summary>pppoe: the account the ISP expects.</summary>
    public string PppoeUser { get; set; } = "";
    /// <summary>Public address the internet sees (dhcp / pppoe: the ISP's; "" = unknown, CGNAT maybe).</summary>
    public string PublicIp { get; set; } = "";
    public string Speed { get; set; } = "";
    /// <summary>dhcp mode: the box's DHCP server pool ("" = .100 - .199) and lease time.</summary>
    public string PoolStart { get; set; } = "";
    public string PoolEnd { get; set; } = "";
    public string LeaseTime { get; set; } = "1d";
    public bool Dhcp { get; set; } = true;
    /// <summary>Simulate an outage.</summary>
    public bool Up { get; set; } = true;

    /// <summary>Typical hand-over of each connection type (edit to match the contract).</summary>
    public static IspPlan DefaultFor(string model)
    {
        var m = model.ToLowerInvariant();
        if (m.Contains("leased") || m.Contains("ethernet")) return new IspPlan { Mode = "static", Subnet = "203.0.113.8/29", Gateway = "203.0.113.9", Dns = "1.1.1.1, 9.9.9.9", Speed = "1000/1000" };
        if (m.Contains("5g") || m.Contains("lte")) return new IspPlan { Mode = "dhcp", Subnet = "192.168.8.0/24", Gateway = "192.168.8.1", PublicIp = "CGNAT (shared)", Speed = "300/50" };
        if (m.Contains("starlink")) return new IspPlan { Mode = "dhcp", Subnet = "100.64.0.0/10", Gateway = "100.64.0.1", PublicIp = "CGNAT (shared)", Speed = "200/20" };
        if (m.Contains("dsl")) return new IspPlan { Mode = "pppoe", Subnet = "", Gateway = "", PppoeUser = "user@isp", PublicIp = "dynamic", Speed = "100/20" };
        if (m.Contains("cable")) return new IspPlan { Mode = "dhcp", Subnet = "192.168.0.0/24", Gateway = "192.168.0.1", Speed = "500/50" };
        if (m.Contains("wireless")) return new IspPlan { Mode = "dhcp", Subnet = "10.20.30.0/24", Gateway = "10.20.30.1", Speed = "100/100" };
        return new IspPlan { Mode = "dhcp", Subnet = "192.168.1.0/24", Gateway = "192.168.1.1", Speed = "1000/500" };   // fiber ONT in router mode
    }
}

/// <summary>Management IP and extra interfaces of a device.</summary>
public sealed class DevicePlan
{
    public string Device { get; set; } = "";
    public string Ip { get; set; } = "";
    public int MgmtVlan { get; set; } = 1;
    /// <summary>static | dhcp (management address from the VLAN's DHCP server).</summary>
    public string IpMode { get; set; } = "static";
    public string LastLease { get; set; } = "";
    public List<IfacePlan> Interfaces { get; set; } = new();
    /// <summary>Only for internet-connection devices (kind "isp").</summary>
    public IspPlan? Isp { get; set; }
}

public sealed class NetworkPlan
{
    /// <summary>When true (default) an empty plan gets a simulated default LAN (VLAN 1 on the first router). Off after the user deletes it.</summary>
    public bool AutoLan { get; set; } = true;

    public List<PlanVlan> Vlans { get; set; } = new() { new PlanVlan { Id = 1, Name = "default", Color = 10 } };
    public List<PortPlan> Ports { get; set; } = new();
    public List<DevicePlan> Devices { get; set; } = new();
    public List<PortHost> Hosts { get; set; } = new();
    /// <summary>PoE-out ports whose power is switched off ("poe-out=off" / "power inline never").</summary>
    public List<PoePort> PoeOff { get; set; } = new();

    public bool IsPoeOff(string dev, string port) =>
        PoeOff.Any(x => x.Device == dev && x.Port.Equals(port, StringComparison.OrdinalIgnoreCase));
    public void SetPoe(string dev, string port, bool on)
    {
        PoeOff.RemoveAll(x => x.Device == dev && x.Port.Equals(port, StringComparison.OrdinalIgnoreCase));
        if (!on) PoeOff.Add(new PoePort { Device = dev, Port = port });
    }

    public PortHost? Host(string dev, string port) =>
        Hosts.FirstOrDefault(h => h.Device == dev && h.Port.Equals(port, StringComparison.OrdinalIgnoreCase));
    public PortHost SetHost(string dev, string port, string name = "")
    {
        var h = Host(dev, port);
        if (h is null) { h = new PortHost { Device = dev, Port = port, Name = name }; Hosts.Add(h); }
        return h;
    }
    public void ClearHost(string dev, string port) => Hosts.RemoveAll(h => h.Device == dev && h.Port.Equals(port, StringComparison.OrdinalIgnoreCase));

    public PlanVlan? Vlan(int id) => Vlans.FirstOrDefault(v => v.Id == id);

    public PortPlan? Get(string dev, string port) =>
        Ports.FirstOrDefault(p => p.Device == dev && p.Port.Equals(port, StringComparison.OrdinalIgnoreCase));

    /// <summary>Configured plan of a port; a port with an untagged WAN/routed interface is "routed" (not in the bridge); else the factory default: access port in VLAN 1.</summary>
    public PortPlan Effective(string dev, string port) =>
        Get(dev, port) ?? (RoutedIface(dev, port) is not null ? new PortPlan { Device = dev, Port = port, Mode = "routed", Pvid = 0 } : new PortPlan { Device = dev, Port = port });

    /// <summary>The untagged IP interface that takes a port out of the bridge (WAN, or another routed interface).</summary>
    public IfacePlan? RoutedIface(string dev, string port) =>
        DevOrNull(dev)?.Interfaces.FirstOrDefault(i => i.Vlan == 0 && i.Port.Equals(port, StringComparison.OrdinalIgnoreCase) && i.Role is "wan" or "mgmt" or "other");

    public PortPlan Set(string dev, string port)
    {
        var p = Get(dev, port);
        if (p is null) { p = new PortPlan { Device = dev, Port = port }; Ports.Add(p); }
        return p;
    }

    public void Clear(string dev, string port) => Ports.RemoveAll(p => p.Device == dev && p.Port.Equals(port, StringComparison.OrdinalIgnoreCase));

    public DevicePlan Dev(string key)
    {
        var d = Devices.FirstOrDefault(x => x.Device == key);
        if (d is null) { d = new DevicePlan { Device = key, MgmtVlan = DefaultMgmtVlan }; Devices.Add(d); }
        return d;
    }

    public DevicePlan? DevOrNull(string key) => Devices.FirstOrDefault(x => x.Device == key);

    public int DefaultMgmtVlan =>
        (Vlans.FirstOrDefault(v => v.Name.Contains("mgmt", StringComparison.OrdinalIgnoreCase) || v.Name.Contains("manag", StringComparison.OrdinalIgnoreCase))
         ?? Vlans.FirstOrDefault(v => v.Id == 1 && v.Subnet.Length > 0) ?? Vlans.FirstOrDefault(v => v.Subnet.Length > 0) ?? Vlans.FirstOrDefault())?.Id ?? 1;

    public bool SendsUntagged(PortPlan p, int v) => p.Mode is not "off" and not "routed" && p.Pvid == v && v > 0;
    public bool Tags(PortPlan p, int v) => p.Mode == "trunk" && v != p.Pvid && (p.AllTagged ? Vlans.Any(x => x.Id == v) : p.Tagged.Contains(v));
    public bool Carries(PortPlan p, int v) => SendsUntagged(p, v) || Tags(p, v);
    public IEnumerable<int> CarriedVlans(PortPlan p) =>
        p.Mode is "off" or "routed" ? Enumerable.Empty<int>() :
        (p.Pvid > 0 ? new[] { p.Pvid } : Array.Empty<int>()).Concat(p.Mode == "trunk" ? (p.AllTagged ? Vlans.Select(v => v.Id) : p.Tagged) : Enumerable.Empty<int>()).Distinct();

    public string Describe(PortPlan p) => p.Mode switch
    {
        "off" => "off",
        "routed" => "routed (IP interface, not switched)",
        "trunk" => "trunk " + (p.AllTagged ? "all VLANs" : p.Tagged.Count == 0 ? "(no tagged VLANs)" : string.Join(",", p.Tagged.OrderBy(x => x))) + (p.Pvid > 0 ? $", native {p.Pvid}" : ""),
        _ => $"access VLAN {p.Pvid}",
    };

    public int NextVlanId() { int id = 10; while (Vlans.Any(v => v.Id == id)) id += 10; return id; }
    public int NextColor() { for (int i = 0; i < PlanVlan.Colors.Length; i++) if (Vlans.All(v => v.Color != i)) return i; return Vlans.Count; }
}

/// <summary>IPv4 helpers for the plan.</summary>
public static class Ip4
{
    public static bool TryParse(string s, out uint v)
    {
        v = 0;
        var p = (s ?? "").Trim().Split('.');
        if (p.Length != 4) return false;
        foreach (var x in p) { if (!byte.TryParse(x, out var b)) return false; v = (v << 8) | b; }
        return true;
    }

    public static bool TryCidr(string s, out uint net, out int bits)
    {
        net = 0; bits = 0;
        var parts = (s ?? "").Trim().Split('/');
        if (parts.Length != 2 || !TryParse(parts[0], out var ip) || !int.TryParse(parts[1], out bits) || bits < 8 || bits > 30) return false;
        net = ip & Mask(bits);
        return true;
    }

    /// <summary>"203.0.113.10/29" → host address and prefix length.</summary>
    public static bool TryHostCidr(string s, out uint ip, out int bits)
    {
        ip = 0; bits = 0;
        var parts = (s ?? "").Trim().Split('/');
        return parts.Length == 2 && TryParse(parts[0], out ip) && int.TryParse(parts[1], out bits) && bits is >= 1 and <= 32;
    }

    public static uint Mask(int bits) => bits == 0 ? 0 : 0xFFFFFFFFu << (32 - bits);
    public static string Str(uint v) => $"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}";
    public static bool In(uint ip, uint net, int bits) => (ip & Mask(bits)) == net;
    public static string MaskStr(int bits) => Str(Mask(bits));
}

public sealed record PlanIssue(string Severity, string Text, string Fix = "")
{
    /// <summary>Ports this problem is about ("deviceKey|port"), marked in the rack.</summary>
    public List<string> Refs { get; init; } = new();
    /// <summary>Click on the issue: trace the path from this device/port to TraceTo (shows how far traffic gets).</summary>
    public string TraceFrom { get; set; } = "";
    public string TraceFromPort { get; set; } = "";
    public string TraceTo { get; set; } = "";
    public bool HasPort => Refs.Count > 0;
    /// <summary>What Fix Issues can work with ("" = it is left to the user), see PlanFixer.</summary>
    public string Code { get; set; } = "";
    public RackCable? Cable { get; set; }
    /// <summary>VLAN the problem is about (codes "vlan-unknown" and "no-nat").</summary>
    public int Vlan { get; set; }
    public NetSim.WanState? Wan { get; set; }
    /// <summary>The device a management-address problem is about.</summary>
    public RackDevice? Device { get; set; }
    public string Icon => Severity switch { "error" => "✖", "warn" => "▲", _ => "ℹ" };
    public Avalonia.Media.IBrush Brush => Palette.Brush(Severity switch
    {
        "error" => Palette.Red, "warn" => Palette.Yellow, _ => Palette.Blue,
    });
}

/// <summary>
/// Simulates the planned layer-2/3 network: which ports and devices a VLAN reaches over the user's cables,
/// whether hosts reach their gateway, and the path between two endpoints (switched or routed).
/// </summary>
public sealed class NetSim
{
    private readonly List<RackDevice> _devs;
    private readonly List<RackCable> _cables;
    private readonly NetworkPlan _plan;
    public const string Cpu = "#cpu";

    public NetSim(IEnumerable<RackDevice> devices, IEnumerable<RackCable> cables, NetworkPlan plan)
    {
        _devs = devices.Where(d => d.U >= 0).ToList();
        _cables = cables.ToList();
        _plan = plan;
    }

    public static bool Bridges(RackDevice d) => d.Kind is "switch" or "router" or "firewall" or "ap" or "ptp";
    public static bool Routes(RackDevice d) => d.Kind is "router" or "firewall";

    public RackDevice? Device(string key) => _devs.FirstOrDefault(d => d.Is(key));

    /// <summary>Port plan; a wireless bridge (PtP antenna) without its own plan is transparent: untagged VLAN 1 plus every VLAN tagged.</summary>
    private PortPlan Pp(RackDevice d, string port) =>
        _plan.Get(d.Key, port) ?? (_plan.RoutedIface(d.Key, port) is not null ? _plan.Effective(d.Key, port) :
        d.Kind == "ptp" ? new PortPlan { Device = d.Key, Port = port, Mode = "trunk", Pvid = 1, AllTagged = true } : new PortPlan { Device = d.Key, Port = port });

    /// <summary>
    /// A port of a patch panel / server / NAS without its own VLAN plan just passes untagged traffic: it takes the
    /// VLAN of the switch port at the other end of its cable (a PC behind a wall socket ends up in the switch port's VLAN).
    /// </summary>
    public bool Follows(RackDevice d, string port) => !Bridges(d) && _plan.Get(d.Key, port) is null;

    /// <summary>Port names of a device that carry VLAN v.</summary>
    private IEnumerable<string> PortsCarrying(RackDevice d, int v) => d.Ports.Where(p => _plan.Carries(Pp(d, p.Name), v)).Select(p => p.Name);

    /// <summary>The device's own IP interfaces: management VLAN, plus every VLAN it is the gateway for.</summary>
    public HashSet<int> CpuVlans(RackDevice d)
    {
        var set = new HashSet<int>();
        if (_plan.DevOrNull(d.Key) is { } dp && (dp.Ip.Length > 0 || dp.IpMode == "dhcp" || Bridges(d))) set.Add(dp.MgmtVlan);
        foreach (var v in _plan.Vlans.Where(v => v.Router.Length > 0 && d.Is(v.Router))) set.Add(v.Id);
        return set;
    }

    public RackCable? CableAt(RackDevice d, string port) => _cables.FirstOrDefault(c => c.Touches(d, port));

    public (RackDevice d, string port)? FarEnd(RackDevice d, string port) => CableAt(d, port) is { } c ? OtherEnd(c, d, port) : null;

    /// <summary>Hover text of a port: what VLAN / subnet / IP is on it (lines separated by \n), following patch panels to the switch.</summary>
    public string PortNetText(RackDevice d, string port, IReadOnlyList<WanState> wans)
    {
        string VlanInfo(int id)
        {
            var v = _plan.Vlan(id);
            if (v is null) return $"VLAN {id}" + (id == 1 ? " (default)" : " (not in the VLAN list)");
            var s = $"VLAN {v.Id}" + (v.Name.Length > 0 ? " " + v.Name : "");
            if (v.Subnet.Length > 0) s += $"   {v.Subnet}";
            if (v.Gateway.Length > 0) s += $"   gw {v.Gateway}";
            if (v.Dhcp && v.Router.Length > 0) s += "   DHCP " + v.PoolText;
            return s;
        }
        string PortText(RackDevice sd, string sp, string prefix)
        {
            var pp = _plan.Effective(sd.Key, sp);
            bool planned = _plan.Get(sd.Key, sp) is not null;
            switch (pp.Mode)
            {
                case "off": return prefix + "port switched off";
                case "trunk":
                {
                    var t = prefix + "TRUNK  " + (pp.Pvid > 0 ? "untagged " + VlanInfo(pp.Pvid) : "no untagged VLAN");
                    var tags = _plan.CarriedVlans(pp).Where(x => x != pp.Pvid).OrderBy(x => x).ToList();
                    if (pp.AllTagged || tags.Count == 0 || tags.Count > 6)
                        t += "\n   tagged: " + (pp.AllTagged ? "all VLANs" : tags.Count == 0 ? "none" : string.Join(", ", tags.Select(x => _plan.Vlan(x) is { } tv ? $"{x} {tv.Name}".Trim() : x.ToString())));
                    else foreach (var x in tags) t += "\n   tagged " + VlanInfo(x);
                    return t;
                }
                default:
                    return prefix + "ACCESS  " + VlanInfo(pp.Pvid) + (planned ? "" : "   (port default)");
            }
        }
        var lines = new List<string>();
        var rif = _plan.RoutedIface(d.Key, port);
        if (rif is not null)
        {
            var w = wans.FirstOrDefault(x => x.Router == d && x.Iface == rif);
            var addr = rif.Mode switch { "static" => rif.Ip, "pppoe" => "PPPoE " + rif.PppoeUser, "none" => "no address", _ => "DHCP client" };
            lines.Add($"{rif.Role.ToUpperInvariant()} interface (routed)   {addr}" + (rif.Vlan > 0 ? $"   VLAN {rif.Vlan}" : "") + (rif.Nat ? "   NAT" : ""));
            if (w is not null) lines.Add(w.Ok ? $"✔ online: {w.Ip}" + (w.Isp is not null ? $" via {w.Isp.Name}" : "") : $"✖ {w.Problem}");
        }
        else if (Bridges(d)) lines.Add(PortText(d, port, ""));
        else if (d.Kind == "isp")
        {
            var cfg = _plan.DevOrNull(d.Key)?.Isp;
            if (cfg is not null && d.Ports.FirstOrDefault()?.Name != port)
                lines.Add(cfg.Mode switch { "pppoe" => "Provider LAN, bridge mode: router dials PPPoE", "static" => $"Public block {cfg.Subnet}   gw {cfg.Gateway}", _ => $"Hands out {cfg.Subnet} by DHCP   gw {cfg.Gateway}" });
            else lines.Add("Provider line side (" + IspTypeOf(d) + ")");
        }
        else if (FarEnd(d, port) is { } fe)
        {
            if (Bridges(fe.d)) lines.Add(PortText(fe.d, fe.port, $"via {fe.d.Name} {fe.port}:  "));
            else lines.Add($"patched to {fe.d.Name} {fe.port}");
        }
        else if (d.Kind == "patch") lines.Add("not patched to a switch");
        return string.Join("\n", lines);
    }

    private (RackDevice d, string port)? OtherEnd(RackCable c, RackDevice d, string port)
    {
        bool from = d.Is(c.FromDevice) && c.FromPort.Equals(port, StringComparison.OrdinalIgnoreCase);
        var od = Device(from ? c.ToDevice : c.FromDevice);
        var op = from ? c.ToPort : c.FromPort;
        return od is null || op.Length == 0 ? null : (od, op);
    }

    /// <summary>A node of the simulation: a port (or the device's own CPU) in a VLAN.</summary>
    public sealed record Node(RackDevice D, string Port, int Vlan)
    {
        public string Text => Port == Cpu ? $"{D.Name} (itself)" : $"{D.Name} {Port}";
    }

    public sealed class Step
    {
        public Node From = null!;
        public Node To = null!;
        public RackCable? Cable;
        public string Note = "";
    }

    /// <summary>Frames of VLAN v leaving port (d,p) over its cable: where they land (or why they are dropped).</summary>
    public (Node? to, string drop, bool leak) Cross(RackDevice d, string port, int v)
    {
        var c = CableAt(d, port);
        if (c is null) return (null, "", false);
        var oe = OtherEnd(c, d, port);
        if (oe is null) return (null, "", false);
        var (od, op) = oe.Value;
        var a = Pp(d, port);
        var b = Pp(od, op);
        if (b.Mode == "off") return (null, $"{od.Name} {op} is switched off", false);
        if (a.Mode == "routed" || b.Mode == "routed") return (null, "", false);
        bool aF = Follows(d, port), bF = Follows(od, op);
        if (aF || bF)
        {
            // untagged pass-through: lands in the far end's untagged VLAN (or keeps v when the far end follows)
            if (!aF && !_plan.SendsUntagged(a, v)) return (null, _plan.Tags(a, v) ? $"VLAN {v} leaves {d.Name} {port} tagged; {od.Name} {op} only passes untagged traffic" : "", false);
            if (bF) return (new Node(od, op, v), "", false);
            if (b.Pvid <= 0) return (null, $"{od.Name} {op} is a trunk without native VLAN and drops untagged traffic from {d.Name} {port}", false);
            return (new Node(od, op, b.Pvid), "", false);
        }
        if (_plan.SendsUntagged(a, v))
        {
            if (b.Pvid <= 0) return (null, $"{od.Name} {op} is a trunk without native VLAN and drops untagged VLAN {v} from {d.Name} {port}", false);
            return (new Node(od, op, b.Pvid), "", b.Pvid != v);
        }
        if (_plan.Tags(a, v))
        {
            if (_plan.Tags(b, v)) return (new Node(od, op, v), "", false);
            return (null, $"VLAN {v} is tagged on {d.Name} {port} but {od.Name} {op} ({_plan.Describe(b)}) does not accept it", false);
        }
        return (null, "", false);
    }

    private IEnumerable<(Node n, RackCable? cable, string note)> Next(Node n, bool isSource, List<string> drops)
    {
        var d = n.D;
        if (n.Port == Cpu)
        {
            if (!isSource && !Bridges(d) && !Routes(d)) yield break;
            foreach (var p in PortsCarrying(d, n.Vlan)) yield return (new Node(d, p, n.Vlan), null, "");
            yield break;
        }
        // into the device: its own interface in this VLAN, and (bridging devices) every other port carrying the VLAN
        if (CpuVlans(d).Contains(n.Vlan) || !Bridges(d)) yield return (new Node(d, Cpu, n.Vlan), null, "");
        if (Bridges(d))
            foreach (var p in PortsCarrying(d, n.Vlan))
                if (!p.Equals(n.Port, StringComparison.OrdinalIgnoreCase)) yield return (new Node(d, p, n.Vlan), null, "");
        // over the cable
        var (to, drop, leak) = Cross(d, n.Port, n.Vlan);
        if (drop.Length > 0) drops.Add(drop);
        if (to is not null) yield return (to, CableAt(d, n.Port), leak ? $"untagged VLAN {n.Vlan} lands in VLAN {to.Vlan} (native VLAN mismatch)" : "");
    }

    /// <summary>Layer-2 search inside one VLAN (leaks through native-VLAN mismatches are followed and reported).</summary>
    public List<Step>? FindL2(Node src, Func<Node, bool> isTarget, List<string> drops)
    {
        var prev = new Dictionary<Node, Step?> { [src] = null };
        var q = new Queue<Node>();
        q.Enqueue(src);
        while (q.Count > 0)
        {
            var n = q.Dequeue();
            if (isTarget(n) && n != src)
            {
                var path = new List<Step>();
                for (var s = prev[n]; s is not null; s = prev[s.From]) path.Insert(0, s);
                return path;
            }
            foreach (var (m, cable, note) in Next(n, n == src, drops))
            {
                if (prev.ContainsKey(m)) continue;
                prev[m] = new Step { From = n, To = m, Cable = cable, Note = note };
                q.Enqueue(m);
            }
        }
        return null;
    }

    /// <summary>All nodes VLAN v reaches from a start node.</summary>
    public HashSet<Node> Domain(Node start)
    {
        var seen = new HashSet<Node> { start };
        var q = new Queue<Node>();
        q.Enqueue(start);
        var drops = new List<string>();
        while (q.Count > 0)
        {
            var n = q.Dequeue();
            foreach (var (m, _, _) in Next(n, n == start, drops))
                if (m.Vlan == start.Vlan && seen.Add(m)) q.Enqueue(m);
        }
        return seen;
    }

    // ------------------------------------------------------------------ endpoints

    /// <summary>Endpoint = a host plugged into a port (port != Cpu) or the device itself (port == Cpu).</summary>
    public Node? Endpoint(RackDevice d, string port, out string why)
    {
        why = "";
        if (port == Cpu)
        {
            var dp = _plan.DevOrNull(d.Key);
            if (dp is null || dp.Ip.Length == 0 && !Routes(d)) { why = $"{d.Name} has no IP address in the plan"; }
            int v = dp?.MgmtVlan ?? _plan.DefaultMgmtVlan;
            return new Node(d, Cpu, v);
        }
        if (Follows(d, port) && CableAt(d, port) is { } fc && OtherEnd(fc, d, port) is { } fe)
        {
            // host behind a patch-panel port / server NIC: in the VLAN of the switch port it is patched to
            var far = Pp(fe.d, fe.port);
            if (far.Mode == "off") { why = $"{fe.d.Name} {fe.port} (patched to {d.Name} {port}) is switched off"; return null; }
            if (far.Pvid <= 0 && !Follows(fe.d, fe.port)) { why = $"{fe.d.Name} {fe.port} (patched to {d.Name} {port}) is a trunk without untagged VLAN"; return null; }
            return new Node(d, port, Follows(fe.d, fe.port) ? 1 : far.Pvid);
        }
        var p = Pp(d, port);
        if (p.Mode == "off") { why = $"{d.Name} {port} is switched off"; return null; }
        if (p.Pvid <= 0) { why = $"{d.Name} {port} is a trunk without an untagged VLAN; an ordinary host gets no network there"; return null; }
        return new Node(d, port, p.Pvid);
    }

    public string IpOf(Node n)
    {
        var v = _plan.Vlan(n.Vlan);
        if (n.Port == Cpu)
        {
            var dpl = _plan.DevOrNull(n.D.Key);
            var ip = dpl is { IpMode: "dhcp" } ? (LeaseAt(n.D, Cpu)?.Ip ?? "") : dpl?.Ip ?? "";
            if (ip.Length == 0 && v is not null && v.Router.Length > 0 && n.D.Is(v.Router)) ip = v.Gateway;
            return ip.Length > 0 ? ip : "no IP";
        }
        if (LeaseAt(n.D, n.Port) is { Ip.Length: > 0 } ls) return ls.Ip + (ls.Host.IpMode == "static" ? " (static)" : " (DHCP)");
        return v is null || v.Subnet.Length == 0 ? "no subnet" : (v.Dhcp ? "DHCP from " : "static in ") + v.Subnet;
    }

    // ------------------------------------------------------------------ simulated DHCP

    /// <summary>What a simulated host ends up with: VLAN, address, who gave it, and any mistake.</summary>
    public sealed record Lease(PortHost Host, RackDevice D, string Port, int Vlan, string Ip, string Via, string Status, string Severity, string Fix = "")
    {
        /// <summary>Internet access of this host ("" = not checked).</summary>
        public string Internet { get; init; } = "";
        /// <summary>Management leases: the cabled port the device's NIC uses.</summary>
        public string Uplink { get; init; } = "";
        public bool InternetOk { get; init; }
        public Avalonia.Media.IBrush InternetBrush => Palette.Brush(InternetOk ? Palette.Green : Internet.Length > 0 ? Palette.Red : Palette.Muted);
        public string Who => Port == Cpu ? $"{D.Name} (management IP)" : (Host.Name.Length > 0 ? Host.Name + " on " : "Host on ") + $"{D.Name} {Port}";
        public string PortText => Port == Cpu ? "management" : Port;
        public string VlanText => Vlan > 0 ? Vlan.ToString() : "-";
        public string IpText => Ip.Length > 0 ? Ip : "no address";
        public string ModeText => Host.IpMode == "static" ? "static" : "DHCP";
        public string Icon => Severity switch { "error" => "✖", "warn" => "▲", _ => "✔" };
        public Avalonia.Media.IBrush Brush => Palette.Brush(Severity switch
        {
            "error" => Palette.Red, "warn" => Palette.Yellow, _ => Palette.Green,
        });
    }

    private readonly Dictionary<int, HashSet<Node>?> _gwDomain = new();

    /// <summary>Everything VLAN v reaches from its gateway router (null when the VLAN has no router in the rack).</summary>
    private HashSet<Node>? GatewayDomain(int vlan)
    {
        if (_gwDomain.TryGetValue(vlan, out var dom)) return dom;
        var v = _plan.Vlan(vlan);
        var r = v is null || v.Router.Length == 0 ? null : Device(v.Router);
        dom = r is null ? null : Domain(new Node(r, Cpu, vlan));
        _gwDomain[vlan] = dom;
        return dom;
    }

    private List<Lease>? _leases;

    /// <summary>
    /// Runs the simulated DHCP servers: every host gets the VLAN of the port it ends up on, then an address from the
    /// pool of that VLAN's gateway router (sticky, like a real lease), or keeps its static IP, which is checked.
    /// </summary>
    public List<Lease> Leases()
    {
        if (_leases is not null) return _leases;
        var res = new List<Lease>();
        var used = new Dictionary<uint, string>();
        foreach (var v in _plan.Vlans) if (Ip4.TryParse(v.Gateway, out var g)) used.TryAdd(g, $"gateway of VLAN {v.Id}");
        foreach (var dp in _plan.Devices.Where(x => x.IpMode != "dhcp")) if (Ip4.TryParse(dp.Ip, out var x) && Device(dp.Device) is { } dd) used.TryAdd(x, dd.Name);

        foreach (var dp in _plan.Devices.Where(x => x.IpMode == "dhcp"))
        {
            var d = Device(dp.Device);
            if (d is null || Routes(d) && RouterOwnIp(d).Length > 0) continue;     // a gateway is not a DHCP client of its own LAN
            var fake = new PortHost { Device = d.Key, Port = Cpu, Name = d.Name, IpMode = "dhcp" };
            string uplink = "";
            Lease DL(int vl, string ip, string via, string status, string sev, string fix = "") => new(fake, d, Cpu, vl, ip, via, status, sev, fix) { Uplink = uplink };
            Node? node;
            string why = "";
            if (PoweredOff(d) is { } off)
            {
                res.Add(DL(0, "", "", $"{d.Name} has no power: PoE is turned off on {off.d.Name} {off.port}", "error",
                    $"{d.Name} runs on PoE. Right-click {off.d.Name} {off.port} in the rack and choose PoE on (or tick PoE out in the Selected port panel)."));
                continue;
            }
            bool viaPort = false;
            if (Bridges(d) && Unconfigured(d) && UntaggedFromRouter(d, new HashSet<RackDevice>()) is { } uv)
            {
                // a switch / AP nobody planned VLANs for: it lives in the untagged VLAN of the port it is cabled to
                node = new Node(d, Cpu, uv.vlan); uplink = uv.port; viaPort = true;
            }
            else if (Bridges(d)) node = new Node(d, Cpu, dp.MgmtVlan);
            else
            {
                // a camera / NVR / server: its NIC sits in the VLAN of the switch port it is cabled to
                // prefer the port that actually reaches a gateway (the LAN / uplink), not a PoE port that feeds a camera
                node = null; uplink = "";
                var cands = d.Ports.Where(p => CableAt(d, p.Name) is not null)
                    .OrderBy(p => p.Poe.StartsWith("out") ? 1 : 0)
                    .ThenBy(p => System.Text.RegularExpressions.Regex.IsMatch(p.Name, "lan|eth|uplink|mgmt|net", System.Text.RegularExpressions.RegexOptions.IgnoreCase) ? 0 : 1).ToList();
                Node? fallback = null; string fbPort = "";
                foreach (var p in cands)
                {
                    if (Endpoint(d, p.Name, out var w2) is not { } ep) { if (why.Length == 0) why = w2; continue; }
                    if (fallback is null) { fallback = ep; fbPort = p.Name; }
                    if (GatewayDomain(ep.Vlan) is { } gd0 && gd0.Contains(ep)) { node = ep; uplink = p.Name; break; }
                }
                if (node is null && fallback is not null) { node = fallback; uplink = fbPort; }
                if (node is null)
                {
                    res.Add(DL(0, "", "", why.Length > 0 ? why : $"{d.Name} has no cable to a switch", "error",
                        $"The device needs a cable from its LAN port to a switch or router port. Drag a cable from {d.Name}'s LAN port to a free switch port."));
                    continue;
                }
            }
            var v = _plan.Vlan(node.Vlan);
            var router = v is null || v.Router.Length == 0 ? null : Device(v.Router);
            if (v is null || !v.Pool(out var ps, out var pe)) { res.Add(DL(node.Vlan, "", "", $"VLAN {node.Vlan} has no subnet / DHCP pool", "error", $"DHCP runs on the VLAN's gateway router, so the VLAN needs a subnet and a router. Go to Network plan → VLANs & subnets and fill SUBNET, GATEWAY and ROUTED BY for VLAN {node.Vlan}.")); continue; }
            if (!v.Dhcp || router is null) { res.Add(DL(node.Vlan, "", "", $"no DHCP server in VLAN {v.Label}", "error", $"Nobody hands out addresses in VLAN {v.Id}. In Network plan → VLANs & subnets tick DHCP and pick a router under ROUTED BY, or double-click {d.Name} and set MANAGEMENT IP to Static.")); continue; }
            if (!viaPort && (GatewayDomain(node.Vlan) is not { } gd || !gd.Contains(node)))
            {
                if (!Bridges(d) && uplink.Length > 0 && FarEnd(d, uplink) is { } nfe && !Bridges(nfe.d) && nfe.d.Kind != "patch")
                {
                    res.Add(DL(node.Vlan, "", router.Name, $"no DHCP answer: its {uplink} port is plugged into {nfe.d.Name} {nfe.port}, which is not a switch", "error",
                        $"{nfe.d.Name}'s {nfe.port} port is {(nfe.d.FindPort(nfe.port)?.Poe.StartsWith("out") == true ? "a PoE camera port with its own internal camera network" : "not a switch port")}, so nothing from there reaches {router.Name}. Drag the plug at {d.Name} {uplink} onto a free port of a switch (or router port) in VLAN {v.Id}."));
                    continue;
                }
                res.Add(DL(node.Vlan, "", router.Name, $"no DHCP answer: VLAN {v.Label} does not reach {router.Name}" + (uplink.Length > 0 && !Bridges(d) ? $" from its {uplink} port" : ""), "error",
                    $"The DHCP request from {d.Name} never gets to {router.Name}. Click this message to see the path in the rack: it stops where VLAN {v.Id} is missing. Add {v.Id} to tagged (or set it as untagged) on that port in the Selected port panel, or cable {d.Name}'s LAN port to a switch that carries VLAN {v.Id}."));
                continue;
            }
            uint got = 0;
            if (Ip4.TryParse(dp.LastLease, out var last) && last >= ps && last <= pe && !used.ContainsKey(last)) got = last;
            else for (uint ip = ps; ip <= pe && ip != 0; ip++) if (!used.ContainsKey(ip)) { got = ip; break; }
            if (got == 0) { res.Add(DL(node.Vlan, "", router.Name, $"DHCP pool of VLAN {v.Label} is full", "error", $"Every address in the pool is already leased. Widen DHCP POOL for VLAN {v.Id} in Network plan → VLANs & subnets, or give some hosts static IPs.")); continue; }
            used[got] = d.Name;
            dp.LastLease = Ip4.Str(got);
            res.Add(DL(node.Vlan, dp.LastLease, router.Name, $"DHCP from {router.Name}, gateway {v.Gateway}", "ok"));
        }

        var hosts = _plan.Hosts
            .Select(h => (h, d: Device(h.Device)))
            .Where(t => t.d is not null && t.d.FindPort(t.h.Port) is not null)
            .OrderBy(t => t.h.IpMode == "static" ? 0 : 1).ThenBy(t => t.d!.U).ThenBy(t => t.d!.Ports.FindIndex(p => p.Name.Equals(t.h.Port, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        foreach (var (h, d0) in hosts)
        {
            var d = d0!;
            Lease L(int vl, string ip, string via, string status, string sev, string fix = "") => new(h, d, h.Port, vl, ip, via, status, sev, fix);

            // where does it land?
            if (!Bridges(d) && CableAt(d, h.Port) is null)
            { res.Add(L(0, "", "", $"{d.Name} {h.Port} is not patched to a switch, so the host has no network", "error", $"A patch-panel socket only works when its back is cabled to a switch. Drag a cable from {d.Name} {h.Port} to a free switch port, or click {d.Name} {h.Port} and set Host on port to No host in the Selected port panel if nothing is plugged in there.")); continue; }
            if (Bridges(d) && CableAt(d, h.Port) is { } cc && OtherEnd(cc, d, h.Port) is { } oe)
            {
                var wanIf = _plan.RoutedIface(d.Key, h.Port);
                res.Add(wanIf is not null
                    ? L(0, "", "", $"{d.Name} {h.Port} is your {wanIf.Role.ToUpperInvariant()} uplink (cabled to {oe.d.Name} {oe.port}); a PC can't be plugged in there too", "error",
                        $"This port is your {wanIf.Role.ToUpperInvariant()} uplink, so click {d.Name} {h.Port} in the rack and set Host on port to No host in the Selected port panel at the bottom. If the PC is real, give it a free LAN port instead.")
                    : L(0, "", "", $"{d.Name} {h.Port} already has a cable to {oe.d.Name} {oe.port}; a host can't be plugged in there too", "error",
                        $"One port holds one cable. Click {d.Name} {h.Port} in the rack and set Host on port to No host in the Selected port panel at the bottom, then set the host on a free port (or on the patch-panel socket that leads here)."));
                continue;
            }
            var ep = Endpoint(d, h.Port, out var why);
            if (ep is null)
            {
                var rIf = _plan.RoutedIface(d.Key, h.Port);
                res.Add(rIf is not null
                    ? L(0, "", "", $"{d.Name} {h.Port} is a routed {rIf.Role.ToUpperInvariant()} interface, not a switch port, so a PC there gets no address", "error",
                        $"This port is your {rIf.Role.ToUpperInvariant()} interface, so click {d.Name} {h.Port} in the rack and set Host on port to No host in the Selected port panel at the bottom. Use a LAN port for the PC.")
                    : L(0, "", "", why, "error",
                        $"A PC needs an untagged VLAN on its port. Click the switch port in the rack, then in the Selected port panel at the bottom set VLAN plan to Access and pick the VLAN (or give the trunk an untagged / native VLAN)."));
                continue;
            }
            int vlan = ep.Vlan;
            bool hostViaPort = false;
            if (ep.D == d && Bridges(d) && Unconfigured(d) && UntaggedFromRouter(d, new HashSet<RackDevice>()) is { } huv)
            { vlan = huv.vlan; hostViaPort = true; }        // factory-default switch: the host is in the VLAN that arrives untagged
            var v = _plan.Vlan(vlan);
            if (v is null) { res.Add(L(vlan, "", "", $"lands in VLAN {vlan}, which is not in the VLAN list", "error", $"The switch port uses VLAN {vlan}, but there is no VLAN {vlan} in the plan, so nobody hands out addresses there. Go to Network plan → VLANs & subnets → + Add VLAN and create VLAN {vlan} with a subnet, or change the port's VLAN in the Selected port panel.")); continue; }
            if (h.ExpectVlan > 0 && h.ExpectVlan != vlan)
            {
                var want = _plan.Vlan(h.ExpectVlan);
                res.Add(L(vlan, "", "", $"should be in VLAN {want?.Label ?? h.ExpectVlan.ToString()} but this port puts it in VLAN {v.Label} (wrong port or wrong VLAN on the switch port)", "error",
                    $"You said this host belongs in VLAN {h.ExpectVlan}, but the port gives VLAN {vlan}. Either move the host (set Host on port to No host here and set it on a VLAN {h.ExpectVlan} port), or click the switch port and set VLAN plan to Access, VLAN {h.ExpectVlan} in the Selected port panel at the bottom."));
                continue;
            }
            var dom = GatewayDomain(vlan);
            var router = v.Router.Length > 0 ? Device(v.Router) : null;
            bool reaches = hostViaPort || dom is not null && dom.Contains(ep);
            bool hasNet = Ip4.TryCidr(v.Subnet, out var net, out var bits);
            uint bc = net | ~Ip4.Mask(bits);

            if (h.IpMode == "static")
            {
                if (!Ip4.TryParse(h.Ip, out var ip)) { res.Add(L(vlan, h.Ip, "static", h.Ip.Length == 0 ? "static IP mode, but no IP entered" : $"\"{h.Ip}\" is not an IP address", "error", "A static host needs an address. Click the port in the rack and, in the Selected port panel at the bottom, type the IP next to Static IP, or set Host on port to DHCP.")); continue; }
                if (!hasNet) { res.Add(L(vlan, h.Ip, "static", $"VLAN {v.Label} has no subnet to check the IP against", "warn", $"Without a subnet the IP can't be checked. Go to Network plan → VLANs & subnets and enter a SUBNET for VLAN {v.Id}, e.g. 192.168.{v.Id % 256}.0/24.")); continue; }
                if (!Ip4.In(ip, net, bits)) { res.Add(L(vlan, h.Ip, "static", $"static IP {h.Ip} is outside VLAN {v.Label} ({v.Subnet}): it can't talk to the gateway", "error", $"A host only reaches its gateway when its IP is in the VLAN's subnet. Click the port and change the IP in the Selected port panel to an address in {v.Subnet}, or move the host to a port of the VLAN that owns {h.Ip}.")); continue; }
                if (ip == net || ip == bc) { res.Add(L(vlan, h.Ip, "static", $"{h.Ip} is the network or broadcast address of {v.Subnet}", "error", $"The first and last address of a subnet are reserved. Click the port and pick another IP in {v.Subnet} in the Selected port panel.")); continue; }
                if (used.TryGetValue(ip, out var who)) { res.Add(L(vlan, h.Ip, "static", $"IP conflict: {h.Ip} is already used by {who}", "error", $"Two devices with the same IP knock each other off the network. Click the port and change the IP in the Selected port panel (or switch this host to DHCP).")); continue; }
                used[ip] = h.Name.Length > 0 ? h.Name : $"{d.Name} {h.Port}";
                if (v.Dhcp && v.Pool(out var ps, out var pe) && ip >= ps && ip <= pe)
                { res.Add(L(vlan, h.Ip, "static", $"static IP {h.Ip} is inside the DHCP pool ({v.PoolText}): the server may hand it out again", "warn", $"The DHCP server doesn't know about static hosts and may give the same address to another device. Use an IP outside {v.PoolText} (change it in the Selected port panel), or shrink the pool in Network plan → VLANs & subnets → DHCP POOL.")); continue; }
                if (router is not null && !reaches)
                { res.Add(L(vlan, h.Ip, "static", $"VLAN {v.Label} does not reach the gateway {router.Name} from here", "warn", $"The VLAN has to be tagged on every switch-to-switch cable between here and {router.Name}. Click each uplink port and add {vlan} to tagged in the Selected port panel (or right-click the switch → VLANs on ports → Ports with a cable → Trunk).")); continue; }
                res.Add(L(vlan, h.Ip, "static", router is null ? $"static, VLAN {v.Label} (no gateway)" : $"static, gateway {v.Gateway}", "ok"));
                continue;
            }

            // DHCP
            if (!hasNet) { res.Add(L(vlan, "", "", $"VLAN {v.Label} has no subnet, so there is no DHCP server", "error", $"DHCP runs on the VLAN's gateway router, so the VLAN needs a subnet and a router. Go to Network plan → VLANs & subnets and fill SUBNET, GATEWAY and ROUTED BY for VLAN {v.Id}.")); continue; }
            if (!v.Dhcp) { res.Add(L(vlan, "", "", $"DHCP is off for VLAN {v.Label}: the host gets a 169.254.x.x address", "error", $"With DHCP off nobody hands out addresses. Tick DHCP for VLAN {v.Id} in Network plan → VLANs & subnets, or click the port and set Host on port to Static IP.")); continue; }
            if (router is null) { res.Add(L(vlan, "", "", $"VLAN {v.Label} has no gateway router to run DHCP", "error", $"The DHCP server lives on the gateway router. In Network plan → VLANs & subnets choose a router under ROUTED BY for VLAN {v.Id}.")); continue; }
            if (!reaches) { res.Add(L(vlan, "", router.Name, $"no DHCP answer: VLAN {v.Label} does not reach {router.Name} from this port", "error", $"The DHCP request never reaches {router.Name} because VLAN {vlan} is missing on a cable on the way. Open the plan check, press Show on the \"dropped on this cable\" or \"can't reach gateway\" item, and add {vlan} to tagged on that port in the Selected port panel.")); continue; }
            if (!v.Pool(out var start, out var end)) { res.Add(L(vlan, "", router.Name, $"VLAN {v.Label}: no valid DHCP pool", "error", $"The pool must be a range inside {v.Subnet}. Go to Network plan → VLANs & subnets and set DHCP POOL for VLAN {v.Id} like 192.168.{v.Id % 256}.100 - 192.168.{v.Id % 256}.199, or clear it for the automatic pool.")); continue; }
            uint got = 0;
            if (Ip4.TryParse(h.LastLease, out var last) && last >= start && last <= end && !used.ContainsKey(last)) got = last;
            else for (uint ip = start; ip <= end && ip != 0; ip++) if (!used.ContainsKey(ip)) { got = ip; break; }
            if (got == 0) { res.Add(L(vlan, "", router.Name, $"DHCP pool of VLAN {v.Label} is full ({v.PoolText})", "error", $"Every address in the pool is already leased. Widen DHCP POOL for VLAN {v.Id} in Network plan → VLANs & subnets, or give some hosts static IPs.")); continue; }
            used[got] = h.Name.Length > 0 ? h.Name : $"{d.Name} {h.Port}";
            h.LastLease = Ip4.Str(got);
            res.Add(L(vlan, h.LastLease, router.Name, $"DHCP from {router.Name}, gateway {v.Gateway}", "ok"));
        }
        // internet: every host that got an address
        for (int i = 0; i < res.Count; i++)
        {
            var l = res[i];
            if (l.Severity == "error" || l.Ip.Length == 0) continue;
            var nt = Internet(l.Vlan);
            res[i] = l with { Internet = nt.ok ? "✔ " + nt.text : "✖ " + nt.text, InternetOk = nt.ok };
        }
        _leases = res;
        return res;
    }

    /// <summary>The simulated lease for one port, if a host is plugged in there.</summary>
    public Lease? LeaseAt(RackDevice d, string port) =>
        Leases().FirstOrDefault(l => l.D == d && l.Port.Equals(port, StringComparison.OrdinalIgnoreCase));

    // ------------------------------------------------------------------ internet

    /// <summary>One WAN of a router as the simulation sees it.</summary>
    public sealed record WanState(RackDevice Router, IfacePlan Iface, RackDevice? Isp, string IspPort, bool Ok, string Ip, string Problem, string Fix, string OutIf)
    {
        /// <summary>Nothing is plugged into the WAN port.</summary>
        public bool NoCable => !Ok && Isp is null && Iface.Mode != "none" && Iface.Port.Length > 0;
        public string Name => $"{Router.Name} WAN {Iface.Port}{(Iface.Vlan > 0 ? "." + Iface.Vlan : "")}";
    }

    private readonly Dictionary<RackDevice, List<WanState>> _wans = new();

    public static string IspTypeOf(RackDevice d)
    {
        var m = (DeviceCatalog.Get(d.CatalogId)?.Model ?? d.Model).ToLowerInvariant();
        return m.Contains("fiber") ? "fiber" : m.Contains("dsl") ? "DSL" : m.Contains("cable") || m.Contains("docsis") ? "cable" : m.Contains("5g") || m.Contains("lte") ? "5G/LTE"
             : m.Contains("starlink") ? "satellite" : m.Contains("wireless") ? "fixed wireless" : "leased line";
    }

    /// <summary>The WANs of a router and whether each one gets online through the internet connection it is cabled to.</summary>
    public List<WanState> Wans(RackDevice r)
    {
        if (_wans.TryGetValue(r, out var list)) return list;
        list = new List<WanState>();
        _wanBusy.Add(r);
        var dp = _plan.DevOrNull(r.Key);
        foreach (var f in dp?.Interfaces.Where(i => i.Role == "wan") ?? Enumerable.Empty<IfacePlan>())
        {
            WanState W(bool ok, string ip, string problem, string fix, RackDevice? isp = null, string ispPort = "") =>
                new(r, f, isp, ispPort, ok, ip, problem, fix, f.Mode == "pppoe" ? "pppoe-out" : f.Port);
            if (f.Mode == "none") { list.Add(W(false, "", "the WAN interface has addressing set to None", $"A WAN with no addressing can't get online. Double-click {r.Name} in the rack and set ADDRESSING of the WAN row to the type your provider uses (DHCP client, Static or PPPoE).")); continue; }
            var c = f.Port.Length > 0 ? CableAt(r, f.Port) : null;
            var oe = c is null ? null : OtherEnd(c, r, f.Port);
            if (oe is null) { list.Add(W(false, "", $"{f.Port} has no cable", $"The WAN port needs a cable to the provider's box. Add the box from + Add model → Internet if it isn't in the rack yet, then drag a cable from {r.Name} {f.Port} to one of its LAN ports.")); continue; }
            var (isp, ip0) = oe.Value;
            IspPlan cfg;
            if (isp.Kind != "isp" && Routes(isp))
            {
                // a router in front of this one (the provider's home gateway, double NAT): its LAN is our "internet box"
                if (_plan.RoutedIface(isp.Key, ip0) is { Role: "wan" })
                { list.Add(W(false, "", $"{f.Port} is cabled to the WAN port {ip0} of {isp.Name}", $"{isp.Name} {ip0} is its own uplink to the internet, it gives out no addresses. Drag the plug at {isp.Name} {ip0} onto a LAN port of {isp.Name}.", isp, ip0)); continue; }
                if (_wanBusy.Contains(isp))
                { list.Add(W(false, "", $"routing loop: {isp.Name} gets its internet through {r.Name} and {r.Name} through {isp.Name}", $"One of the two must be cabled to the internet box. Drag the WAN cable of {isp.Name} (or {r.Name}) onto a LAN port of the internet connection.", isp, ip0)); continue; }
                var upw = Wans(isp);
                var upOk = upw.FirstOrDefault(w => w.Ok);
                if (upw.Count == 0) { list.Add(W(false, "", $"{isp.Name} in front of {r.Name} has no WAN, so it has no internet to pass on", $"{isp.Name} needs its own uplink. Cable a port of {isp.Name} to the internet box (it gets a WAN automatically), or double-click {isp.Name} and press + WAN.", isp, ip0)); continue; }
                if (upOk is null) { list.Add(W(false, "", $"{isp.Name} in front of {r.Name} is offline: {upw[0].Problem}", upw[0].Fix, isp, ip0)); continue; }
                cfg = UpstreamLan(isp, ip0, upOk, r, f);
            }
            else if (isp.Kind != "isp") { list.Add(W(false, "", $"{f.Port} is cabled to {isp.Name} {ip0}, not to an internet connection", $"Traffic from a WAN port must go to the internet box or to a router in front of this one, not to a switch or another device. Add it from + Add model → Internet, then drag the plug at {r.Name} {f.Port} onto a LAN port of the internet box.", isp, ip0)); continue; }
            else
            {
                cfg = _plan.DevOrNull(isp.Key)?.Isp ?? new IspPlan();
                if (!cfg.Up) { list.Add(W(false, "", $"the {IspTypeOf(isp)} line of {isp.Name} is down (simulated outage)", $"This is the outage simulation. Double-click {isp.Name} in the rack and tick Line is up, or add a second internet connection and a second WAN on {r.Name} to test failover.", isp, ip0)); continue; }
                if (isp.FindPort(ip0) is { } ipp && ipp == isp.Ports.FirstOrDefault() && ipp.Media is "pon" or "jack" or "air" or "sfp" && isp.Ports.Count > 1)
                { list.Add(W(false, "", $"{f.Port} is cabled to the {ip0} line port of {isp.Name}", $"The {ip0} port is the provider's line side (fiber/DSL/coax), not for your router. Drag the plug at {isp.Name} {ip0} onto a LAN port of {isp.Name}.", isp, ip0)); continue; }
            }
            string gw = cfg.Gateway;
            switch (cfg.Mode, f.Mode)
            {
                case ("dhcp", "dhcp"):
                {
                    if (!Ip4.TryCidr(cfg.Subnet, out var net, out var bits)) { list.Add(W(false, "", $"{isp.Name}: its LAN subnet \"{cfg.Subnet}\" is not valid", $"Double-click {isp.Name} in the rack and enter the range it gives out under Subnet for the router, like 192.168.1.0/24.", isp, ip0)); continue; }
                    uint first = Math.Max(net + 100, net + 2), bc = net | ~Ip4.Mask(bits);
                    if (first >= bc) first = net + 2;
                    if (!cfg.Dhcp) { list.Add(W(false, "", $"the DHCP server of {isp.Name} is off, so the WAN (DHCP client) gets no address", $"Double-click {isp.Name} and tick DHCP server on, or set the WAN of {r.Name} to Static with an address in {cfg.Subnet}.", isp, ip0)); continue; }
                    if (cfg.PoolStart.Length > 0)
                    {
                        if (!Ip4.TryParse(cfg.PoolStart, out var ps) || !Ip4.In(ps, net, bits) || (cfg.PoolEnd.Length > 0 && (!Ip4.TryParse(cfg.PoolEnd, out var pe) || pe < ps || !Ip4.In(pe, net, bits))))
                        { list.Add(W(false, "", $"the DHCP pool of {isp.Name} ({cfg.PoolStart} - {cfg.PoolEnd}) is not inside {cfg.Subnet}", $"Double-click {isp.Name} and set DHCP pool to a range inside {cfg.Subnet}, or clear it for the automatic .100 - .199.", isp, ip0)); continue; }
                        first = ps;
                    }
                    _ispNext.TryGetValue(isp, out var nth);
                    _ispNext[isp] = nth + 1;
                    var ip = Ip4.Str(first + (uint)nth);
                    // LAN subnets that collide with the ISP box's subnet break routing
                    var clash = _plan.Vlans.FirstOrDefault(v => v.Router.Length > 0 && r.Is(v.Router) && Ip4.TryCidr(v.Subnet, out var vn, out var vb) && (vn & Ip4.Mask(Math.Min(vb, bits))) == (net & Ip4.Mask(Math.Min(vb, bits))));
                    if (clash is not null) { list.Add(W(false, ip, $"the internet box hands out {cfg.Subnet}, the same range as your VLAN {clash.Label} ({clash.Subnet})", $"Your router can't have the same network on both sides. Change the SUBNET of VLAN {clash.Id} in Network plan → VLANs & subnets, or double-click {isp.Name} and set Provider gives to PPPoE (bridge mode) or Static public IP block.", isp, ip0)); continue; }
                    list.Add(W(true, ip, "", "", isp, ip0));
                    break;
                }
                case ("static", "static"):
                {
                    if (!Ip4.TryCidr(cfg.Subnet, out var net, out var bits)) { list.Add(W(false, "", $"{isp.Name}: public block \"{cfg.Subnet}\" is not valid", $"Double-click {isp.Name} in the rack and type the public block from your ISP contract under Subnet for the router, like 203.0.113.8/29.", isp, ip0)); continue; }
                    if (!Ip4.TryHostCidr(f.Ip, out var ip, out var b2)) { list.Add(W(false, "", $"WAN address \"{f.Ip}\" is not valid", $"Double-click {r.Name} in the rack and in the WAN row type the address with its prefix under IP / PREFIX, like 203.0.113.10/29.", isp, ip0)); continue; }
                    if (!Ip4.In(ip, net, bits)) { list.Add(W(false, f.Ip, $"WAN address {f.Ip} is not in the ISP's block {cfg.Subnet}", $"The ISP only routes its own block to you. Double-click {r.Name} and change the WAN IP / PREFIX to a free address in {cfg.Subnet}.", isp, ip0)); continue; }
                    if (b2 != bits) { list.Add(W(false, f.Ip, $"WAN prefix /{b2} does not match the ISP's /{bits}", $"The prefix must match the block the ISP gave you. Double-click {r.Name} and change the WAN IP / PREFIX to end in /{bits}.", isp, ip0)); continue; }
                    if (Ip4.TryParse(gw, out var g) && ip == g) { list.Add(W(false, f.Ip, $"WAN address {f.Ip} is the ISP gateway itself", $"The gateway address belongs to the ISP router. Double-click {r.Name} and pick another free address of {cfg.Subnet} for the WAN.", isp, ip0)); continue; }
                    if (f.Gateway.Length == 0 || f.Gateway != gw) { list.Add(W(false, f.Ip, f.Gateway.Length == 0 ? "no default gateway on the WAN" : $"WAN gateway {f.Gateway} is not the ISP gateway {gw}", $"Without the right gateway there is no default route to the internet. Double-click {r.Name} and type {gw} under GATEWAY in the WAN row.", isp, ip0)); continue; }
                    list.Add(W(true, Ip4.Str(ip), "", "", isp, ip0));
                    break;
                }
                case ("pppoe", "pppoe"):
                    if (cfg.PppoeUser.Length > 0 && !cfg.PppoeUser.Equals(f.PppoeUser, StringComparison.OrdinalIgnoreCase))
                    { list.Add(W(false, "", $"PPPoE login \"{f.PppoeUser}\" is not the account the ISP expects (\"{cfg.PppoeUser}\"): authentication fails", $"The ISP only accepts its own account. Double-click {r.Name} and type the PPPoE user from the contract in the WAN row (it must match the one set on {isp.Name}).", isp, ip0)); continue; }
                    list.Add(W(true, cfg.PublicIp.Length > 0 ? cfg.PublicIp : "public IP from the ISP", "", "", isp, ip0));
                    break;
                default:
                    var want = cfg.Mode switch { "static" => $"a static public IP ({cfg.Subnet}, gateway {gw})", "pppoe" => "PPPoE login", _ => "an address by DHCP" };
                    var fixMode = cfg.Mode switch { "static" => "Static", "pppoe" => "PPPoE", _ => "DHCP" };
                    list.Add(W(false, "", $"{isp.Name} expects {want}, but the WAN is set to {(f.Mode == "pppoe" ? "PPPoE" : f.Mode == "static" ? "static" : "DHCP")}", $"Both ends must use the same method. Double-click {r.Name} in the rack and set ADDRESSING of the {f.Port} WAN row to {fixMode} (or double-click {isp.Name} and change Provider gives).", isp, ip0));
                    break;
            }
        }
        _wanBusy.Remove(r);
        _wans[r] = list;
        return list;
    }

    private readonly HashSet<RackDevice> _wanBusy = new();
    /// <summary>Addresses an internet box / router in front has handed out so far (each WAN behind it gets the next one).</summary>
    private readonly Dictionary<RackDevice, int> _ispNext = new();

    /// <summary>
    /// The LAN address of a router that serves addresses itself: the gateway of its management VLAN (or of the first VLAN
    /// it routes), or, for a router in front of another one, the gateway of the LAN it hands out. "" when it serves none.
    /// </summary>
    public string RouterOwnIp(RackDevice d)
    {
        if (!Routes(d)) return "";
        var mg = _plan.DevOrNull(d.Key)?.MgmtVlan ?? 1;
        var mine = _plan.Vlans.Where(v => v.Router.Length > 0 && d.Is(v.Router) && v.Gateway.Length > 0).OrderBy(v => v.Id == mg ? 0 : 1).ThenBy(v => v.Id).FirstOrDefault();
        if (mine is not null) return mine.Gateway;
        foreach (var r in _devs.Where(x => x != d && Routes(x)))
            if (!_wanBusy.Contains(r) && Wans(r).FirstOrDefault(w => w.Isp == d && w.Ok) is { } w && UpstreamGateway(w) is { Length: > 0 } g) return g;
        // a home router online with no LAN planned: it serves its own default LAN
        if (!_wanBusy.Contains(d) && Wans(d).FirstOrDefault(w => w.Ok) is { } own)
            return UpstreamLan(d, "", own, d, new IfacePlan { Mode = "dhcp" }).Gateway;
        return "";
    }

    private string UpstreamGateway(WanState w)
    {
        var up = w.Isp!;
        var upw = Wans(up).FirstOrDefault(x => x.Ok);
        return upw is null ? "" : UpstreamLan(up, w.IspPort, upw, w.Router, w.Iface).Gateway;
    }

    /// <summary>
    /// What a router in front of ours hands out on its LAN port: the VLAN it routes there, else what it was told
    /// (its IspPlan, filled by Read config), else the static WAN of the router behind it, else a typical home-gateway LAN
    /// that doesn't clash with its own WAN or our VLANs.
    /// </summary>
    private IspPlan UpstreamLan(RackDevice up, string upPort, WanState upWan, RackDevice down, IfacePlan downWan)
    {
        var routed = _plan.Vlans.Where(v => v.Router.Length > 0 && up.Is(v.Router) && Ip4.TryCidr(v.Subnet, out _, out _)).ToList();
        var pv = _plan.Effective(up.Key, upPort).Pvid;
        var v = routed.FirstOrDefault(x => x.Id == pv) ?? routed.OrderBy(x => x.Id).FirstOrDefault();
        if (v is not null)
            return new IspPlan { Mode = "dhcp", Subnet = v.Subnet, Gateway = v.Gateway, Dhcp = v.Dhcp, PoolStart = v.PoolStart, PoolEnd = v.PoolEnd, LeaseTime = v.LeaseTime, Dns = v.Dns.Length > 0 ? v.Dns : v.Gateway };
        if (_plan.DevOrNull(up.Key)?.Isp is { } told) { var c = Clone(told); c.Up = true; return c; }
        if (downWan.Mode == "static" && Ip4.TryHostCidr(downWan.Ip, out var sip, out var sb) && sb is >= 8 and <= 30)
        {
            var net = sip & Ip4.Mask(sb);
            return new IspPlan { Mode = "dhcp", Subnet = $"{Ip4.Str(net)}/{sb}", Gateway = downWan.Gateway.Length > 0 ? downWan.Gateway : Ip4.Str(net + 1), Dhcp = true };
        }
        var taken = new List<string>();
        if (Ip4.TryParse(upWan.Ip, out var uwi)) taken.Add(Ip4.Str(uwi & Ip4.Mask(24)));
        foreach (var x in _plan.Vlans) if (Ip4.TryCidr(x.Subnet, out var xn, out _)) taken.Add(Ip4.Str(xn & Ip4.Mask(24)));
        var pre = new[] { "192.168.1", "192.168.0", "192.168.2", "192.168.100", "10.0.0" }.First(p => !taken.Contains(p + ".0"));
        return new IspPlan { Mode = "dhcp", Subnet = pre + ".0/24", Gateway = pre + ".1", Dhcp = true, Dns = pre + ".1" };
    }

    private static IspPlan Clone(IspPlan x) => new()
    {
        Mode = x.Mode, Subnet = x.Subnet, Gateway = x.Gateway, Dns = x.Dns, PppoeUser = x.PppoeUser, PublicIp = x.PublicIp, Speed = x.Speed,
        PoolStart = x.PoolStart, PoolEnd = x.PoolEnd, LeaseTime = x.LeaseTime, Dhcp = x.Dhcp, Up = x.Up,
    };

    /// <summary>"RB3011 WAN ether1 → ZTE H298A (double NAT) → Fiber (fiber), public …": the whole way out.</summary>
    public string Chain(WanState w, int depth = 0)
    {
        if (w.Isp is null) return w.Name;
        if (w.Isp.Kind == "isp" || depth > 4) return $"{w.Isp.Name} ({IspTypeOf(w.Isp)}), public {w.Ip}";
        var next = Wans(w.Isp).FirstOrDefault(x => x.Ok);
        return $"{w.Isp.Name} {w.IspPort} (double NAT, WAN {w.Ip})" + (next is null ? "" : " → " + Chain(next, depth + 1));
    }

    /// <summary>A switch / AP / radio with no VLAN plan on any of its ports (factory default, or unmanaged).</summary>
    public bool Unconfigured(RackDevice d) => !Routes(d) && !_plan.Ports.Any(x => x.Device == d.Key);

    /// <summary>
    /// The untagged VLAN that reaches an unconfigured device over its cables, the way a factory-default switch really behaves:
    /// it passes whatever arrives untagged. Follows chains of unconfigured switches. Only VLANs that have a gateway router and
    /// are present on the far-end port count.
    /// </summary>
    public (int vlan, string port)? UntaggedFromRouter(RackDevice d, HashSet<RackDevice> seen)
    {
        if (!seen.Add(d)) return null;
        foreach (var p in d.Ports.OrderBy(p => p.Poe.StartsWith("out") ? 1 : 0))
        {
            if (FarEnd(d, p.Name) is not { } fe) continue;
            var o = fe.d;
            if (o.Kind == "patch" && CableAt(o, fe.port) is { } pc)
            {
                // through a patch panel: the jack on the other side of the same panel port
                var back = _cables.FirstOrDefault(c => c != pc && (o.Is(c.FromDevice) && c.FromPort.Equals(fe.port, StringComparison.OrdinalIgnoreCase) || o.Is(c.ToDevice) && c.ToPort.Equals(fe.port, StringComparison.OrdinalIgnoreCase)));
                if (back is null || OtherEnd(back, o, fe.port) is not { } be) continue;
                fe = be; o = be.d;
            }
            if (o == d) continue;
            if (Unconfigured(o) && Bridges(o))
            {
                if (UntaggedFromRouter(o, seen) is { } up) return (up.vlan, p.Name);
                continue;
            }
            if (!Bridges(o) || _plan.RoutedIface(o.Key, fe.port) is not null) continue;
            var pp = _plan.Effective(o.Key, fe.port);
            if (pp.Mode == "off" || pp.Pvid <= 0) continue;
            var v = _plan.Vlan(pp.Pvid);
            if (v is null || v.Router.Length == 0 || Device(v.Router) is not { } gw) continue;
            if (gw == o || GatewayDomain(pp.Pvid) is { } dom && dom.Contains(new Node(o, fe.port, pp.Pvid))) return (pp.Pvid, p.Name);
        }
        return null;
    }

    /// <summary>A PoE-only device whose every PoE feed is switched off: the port that should power it, else null.</summary>
    public (RackDevice d, string port)? PoweredOff(RackDevice d)
    {
        if (!PoeOnly(d)) return null;
        (RackDevice d, string port)? off = null;
        foreach (var p in d.Ports.Where(p => p.Poe == "in"))
        {
            if (FarEnd(d, p.Name) is not { } fe) continue;
            if (fe.d.FindPort(fe.port) is not { } fp || !fp.Poe.StartsWith("out")) continue;
            if (!_plan.IsPoeOff(fe.d.Key, fe.port)) return null;
            off ??= fe;
        }
        return off;
    }

    /// <summary>Devices that normally have no power supply of their own and only run on PoE (APs, radios, cameras, phones).</summary>
    public static bool PoeOnly(RackDevice d) => d.Kind is "ap" or "ptp" or "cam" or "camera" or "phone" or "voip";

    /// <summary>PoE between a powered port (pin) and the far end (pout): no PoE there, or PoE switched off.</summary>
    private void PoeCheck(RackDevice din, RackPort pin, string ein, RackDevice dout, RackPort pout, string eout, Action rc, Action<string, string> warn, Action<string> info)
    {
        if (pin.Poe == "in" && PoeOnly(din))
        {
            if (!pout.Poe.StartsWith("out")) { rc(); warn($"{ein} is powered by PoE but {eout} gives no PoE", "The device needs power from the switch. Drag the cable to a PoE port of the switch (the faceplate marks them), or plan a PoE injector."); }
            else if (_plan.IsPoeOff(dout.Key, pout.Name) && _plan.DevOrNull(din.Key)?.IpMode != "dhcp") { rc(); warn($"{din.Name} has no power: PoE is turned off on {eout}", $"{din.Name} runs on PoE from {eout}. Right-click {eout} in the rack and choose PoE on (or tick PoE out in the Selected port panel), or plan a PoE injector."); }
        }
        else if (pout.Poe.StartsWith("out") && pin.Poe == "in" && _plan.IsPoeOff(dout.Key, pout.Name))
            { rc(); info($"PoE is off on {eout}: {din.Name} must use its own power supply"); }
    }

    /// <summary>Internet access for VLAN v: gateway router reachable → NAT → a working WAN.</summary>
    public (bool ok, string text) Internet(int vlan)
    {
        var v = _plan.Vlan(vlan);
        var r = v is null || v.Router.Length == 0 ? null : Device(v.Router);
        if (r is null) return (false, $"no internet: VLAN {vlan} has no gateway router");
        var wans = Wans(r);
        if (wans.Count == 0) return (false, $"no internet: {r.Name} has no WAN interface");
        var up = wans.FirstOrDefault(w => w.Ok);
        if (up is null) return (false, $"no internet: {wans[0].Problem}");
        if (!up.Iface.Nat && Ip4.TryCidr(v!.Subnet, out var net, out _) && IsPrivate(net))
            return (false, $"no internet: NAT (masquerade) is off on {up.Name}, private {v.Subnet} can't go out");
        bool dns = up.Iface.Mode is "dhcp" or "pppoe" || up.Iface.Dns.Length > 0 || v!.Dns.Length > 0;
        return (true, $"via {up.Name} → {Chain(up)}" + (dns ? "" : ", but no DNS server: names won't resolve"));
    }

    private static bool IsPrivate(uint ip) => (ip >> 24) == 10 || (ip >> 20) == (172 << 4 | 1) || (ip >> 16) == (192 << 8 | 168) || (ip >> 22) == (100 << 2 | 1);

    /// <summary>Trace from an endpoint to the internet: L2 to its gateway, NAT, WAN cable, internet connection.</summary>
    public TestResult InternetTest(RackDevice sd, string sp)
    {
        var r = new TestResult();
        var src = Endpoint(sd, sp, out var why);
        if (src is null) { r.Summary = "✖ " + why; return r; }
        var v = _plan.Vlan(src.Vlan);
        r.Lines.Add($"From {src.Text}: VLAN {src.Vlan}{(v?.Name is { Length: > 0 } n ? " " + n : "")}, {IpOf(src)}");
        var router = v is null || v.Router.Length == 0 ? null : Device(v.Router);
        if (router is null) { r.Summary = $"✖ VLAN {src.Vlan} has no gateway router, so no internet"; r.Lines.Add("   Pick the router in Network plan → VLANs & subnets → ROUTED BY"); return r; }
        var drops = new List<string>();
        var g = src.D == router && src.Port == Cpu ? new List<Step>() : FindL2(src, x => x.D == router && x.Port == Cpu && x.Vlan == src.Vlan, drops);
        if (g is null) { r.Summary = $"✖ VLAN {src.Vlan} does not reach its gateway {router.Name}"; Explain(r, drops, src.Vlan); return r; }
        Fill(r, g);
        r.Lines.Add($"   → gateway {router.Name} {v!.Gateway}");
        var wans = Wans(router);
        if (wans.Count == 0) { r.Summary = $"✖ {router.Name} has no WAN interface"; r.Lines.Add($"   Right-click {router.Name} → Configure IPs, DHCP, WAN → + WAN, then cable it to the internet connection"); return r; }
        var up = wans.FirstOrDefault(w => w.Ok) ?? wans[0];
        if (up.Iface.Port.Length > 0) r.Ports.Add(router.Key + "|" + up.Iface.Port);
        if (up.Isp is not null && up.IspPort.Length > 0) r.Ports.Add(up.Isp.Key + "|" + up.IspPort);
        if (CableAt(router, up.Iface.Port) is { } wc) r.Cables.Add(wc);
        if (!up.Ok) { r.Summary = $"✖ No internet: {up.Problem}"; r.Lines.Add("   Fix: " + up.Fix); return r; }
        var nt = Internet(src.Vlan);
        r.Lines.Add($"   → NAT on {up.Name} ({up.Iface.Mode}, {up.Ip})");
        r.Lines.Add($"   → {Chain(up)} → internet");
        r.Ok = nt.ok;
        r.Summary = (nt.ok ? "✔ Internet OK " : "✖ ") + nt.text;
        return r;
    }

    public sealed class TestResult
    {
        public bool Ok;
        public string Summary = "";
        public List<string> Lines = new();
        public List<RackCable> Cables = new();
        public HashSet<string> Ports = new(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>"Ping" from one endpoint to another: switched in one VLAN, or routed through the shared gateway.</summary>
    public TestResult Test(RackDevice sd, string sp, RackDevice dd, string dp)
    {
        var r = new TestResult();
        var src = Endpoint(sd, sp, out var whyS);
        var dst = Endpoint(dd, dp, out var whyD);
        if (src is null || dst is null) { r.Summary = "✖ " + (src is null ? whyS : whyD); return r; }
        if (whyS.Length > 0) r.Lines.Add("Note: " + whyS);
        if (whyD.Length > 0) r.Lines.Add("Note: " + whyD);
        var sv = _plan.Vlan(src.Vlan); var dv = _plan.Vlan(dst.Vlan);
        r.Lines.Add($"From {src.Text}: VLAN {src.Vlan}{(sv?.Name is { Length: > 0 } sn ? " " + sn : "")}, {IpOf(src)}");
        r.Lines.Add($"To   {dst.Text}: VLAN {dst.Vlan}{(dv?.Name is { Length: > 0 } dn ? " " + dn : "")}, {IpOf(dst)}");
        if (sv is null) r.Lines.Add($"▲ VLAN {src.Vlan} is not in the VLAN list");
        if (dv is null) r.Lines.Add($"▲ VLAN {dst.Vlan} is not in the VLAN list");

        var drops = new List<string>();
        bool Same(Node n) => n == dst || (dst.Port != Cpu && n.D == dst.D && n.Port.Equals(dst.Port, StringComparison.OrdinalIgnoreCase));
        if (src.Vlan == dst.Vlan)
        {
            var path = FindL2(src, Same, drops);
            if (path is not null) { Fill(r, path); r.Ok = true; r.Summary = $"✔ Reachable, switched in VLAN {src.Vlan} ({r.Cables.Count} cable{(r.Cables.Count == 1 ? "" : "s")})"; return r; }
            r.Summary = $"✖ Not reachable inside VLAN {src.Vlan}";
            Explain(r, drops, src.Vlan);
            return r;
        }

        // different VLANs: needs the gateway (router/firewall) of both VLANs
        if (sv is null || dv is null || sv.Router.Length == 0 || dv.Router.Length == 0)
        {
            r.Summary = $"✖ Different VLANs ({src.Vlan} → {dst.Vlan}) and {(sv?.Router.Length > 0 ? $"VLAN {dst.Vlan}" : $"VLAN {src.Vlan}")} has no gateway router in the plan";
            return r;
        }
        var r1 = Device(sv.Router); var r2 = Device(dv.Router);
        if (r1 is null || r2 is null) { r.Summary = "✖ The gateway router of one VLAN is not in the rack"; return r; }
        if (r1 != r2)
        {
            r.Summary = $"✖ VLAN {src.Vlan} is routed by {r1.Name} and VLAN {dst.Vlan} by {r2.Name}: routing between two routers is not simulated";
            return r;
        }
        var g1 = FindL2(src, n => n.D == r1 && n.Port == Cpu && n.Vlan == src.Vlan, drops);
        if (g1 is null && !(src.D == r1 && src.Port == Cpu)) { r.Summary = $"✖ VLAN {src.Vlan} does not reach its gateway {r1.Name}"; Explain(r, drops, src.Vlan); return r; }
        var gwNode = new Node(r1, Cpu, dst.Vlan);
        var g2 = dst == gwNode ? new List<Step>() : FindL2(gwNode, Same, drops);
        if (g2 is null) { r.Summary = $"✖ {r1.Name} routes to VLAN {dst.Vlan}, but VLAN {dst.Vlan} does not reach {dst.Text}"; Explain(r, drops, dst.Vlan); return r; }
        Fill(r, g1 ?? new List<Step>());
        r.Lines.Add($"   ⇄ routed by {r1.Name}: {(sv.Gateway.Length > 0 ? sv.Gateway : "VLAN " + sv.Id)} → {(dv.Gateway.Length > 0 ? dv.Gateway : "VLAN " + dv.Id)}");
        Fill(r, g2);
        r.Ok = true;
        r.Summary = $"✔ Reachable, routed by {r1.Name} (VLAN {src.Vlan} → {dst.Vlan}, {r.Cables.Count} cable{(r.Cables.Count == 1 ? "" : "s")})";
        if (Routes(r1) && r1.Kind == "firewall") r.Lines.Add("   (a firewall must also allow this traffic in its policy)");
        return r;
    }

    private static void Fill(TestResult r, List<Step> path)
    {
        foreach (var s in path)
        {
            if (s.Cable is not null)
            {
                r.Cables.Add(s.Cable);
                r.Lines.Add($"   {s.From.Text} ──cable── {s.To.Text}   VLAN {s.To.Vlan}" + (s.Note.Length > 0 ? "   ▲ " + s.Note : ""));
            }
            if (s.From.Port != Cpu) r.Ports.Add(s.From.D.Key + "|" + s.From.Port);
            if (s.To.Port != Cpu) r.Ports.Add(s.To.D.Key + "|" + s.To.Port);
        }
    }

    private static void Explain(TestResult r, List<string> drops, int v)
    {
        foreach (var d in drops.Distinct().Take(4)) r.Lines.Add("   ▲ " + d);
        if (drops.Count == 0) r.Lines.Add($"   No cable carries VLAN {v} towards the destination. Draw a cable (drag port → port) or make the uplink a trunk with VLAN {v}.");
    }

    // ------------------------------------------------------------------ plan checks

    public List<PlanIssue> Check()
    {
        var list = new List<PlanIssue>();
        List<string> refs = new();
        void Add(string sev, string t, string f) { list.Add(new PlanIssue(sev, t, f) { Refs = refs }); refs = new(); }
        void E(string t, string f = "") => Add("error", t, f);
        void W(string t, string f = "") => Add("warn", t, f);
        void I(string t, string f = "") => Add("info", t, f);
        void R(RackDevice d, string port) => refs.Add(d.Key + "|" + port);
        void Tag(string code, RackCable? c = null, int vlan = 0, WanState? wan = null) { var i = list[^1]; i.Code = code; i.Cable = c; i.Vlan = vlan; i.Wan = wan; }

        // VLANs and subnets
        foreach (var g in _plan.Vlans.GroupBy(v => v.Id).Where(g => g.Count() > 1)) E($"VLAN {g.Key} is defined {g.Count()} times", "Two rows with the same VLAN ID make the plan ambiguous. Go to Network plan → VLANs & subnets and change or delete (✕) one of them.");
        foreach (var v in _plan.Vlans)
        {
            if (v.Id < 1 || v.Id > 4094) E($"VLAN {v.Id}: VLAN IDs must be 1-4094", "Switches only accept VLAN IDs 1-4094. Change VLAN ID in Network plan → VLANs & subnets.");
            if (v.Subnet.Length == 0) { if (v.Router.Length > 0) W($"VLAN {v.Label} has a gateway router but no subnet", $"A router needs a subnet to route the VLAN. Go to Network plan → VLANs & subnets and fill SUBNET for VLAN {v.Id} (e.g. 192.168.{v.Id % 256}.0/24), or set ROUTED BY to (none)."); continue; }
            if (!Ip4.TryCidr(v.Subnet, out var net, out var bits)) { E($"VLAN {v.Label}: subnet \"{v.Subnet}\" is not valid", $"Write the subnet as network/prefix. Change SUBNET of VLAN {v.Id} in Network plan → VLANs & subnets to something like 192.168.{v.Id % 256}.0/24."); continue; }
            if (Ip4.TryParse(v.Subnet.Split('/')[0], out var given) && given != net) W($"VLAN {v.Label}: {v.Subnet} is not the network address (should be {Ip4.Str(net)}/{bits})", $"A subnet is written with its first address. Change SUBNET of VLAN {v.Id} in Network plan → VLANs & subnets to {Ip4.Str(net)}/{bits}.");
            foreach (var o in _plan.Vlans.Where(o => o != v && o.Id > v.Id && Ip4.TryCidr(o.Subnet, out _, out _)))
            {
                Ip4.TryCidr(o.Subnet, out var n2, out var b2);
                int b = Math.Min(bits, b2);
                if ((net & Ip4.Mask(b)) == (n2 & Ip4.Mask(b))) E($"Subnets overlap: VLAN {v.Id} {v.Subnet} and VLAN {o.Id} {o.Subnet}", $"Overlapping subnets make the router send traffic to the wrong VLAN. Change SUBNET of VLAN {v.Id} or VLAN {o.Id} in Network plan → VLANs & subnets so they don't overlap.");
            }
            if (v.Gateway.Length > 0)
            {
                if (!Ip4.TryParse(v.Gateway, out var gw)) E($"VLAN {v.Label}: gateway \"{v.Gateway}\" is not an IP address", $"Change GATEWAY of VLAN {v.Id} in Network plan → VLANs & subnets to an IP, usually the .1 of the subnet.");
                else if (!Ip4.In(gw, net, bits)) E($"VLAN {v.Label}: gateway {v.Gateway} is outside {v.Subnet}", $"Hosts can only reach a gateway in their own subnet. Change GATEWAY of VLAN {v.Id} in Network plan → VLANs & subnets to {Ip4.Str(net + 1)}.");
                else if (gw == net || gw == (net | ~Ip4.Mask(bits))) E($"VLAN {v.Label}: gateway {v.Gateway} is the network or broadcast address", $"The first and last address are reserved. Change GATEWAY of VLAN {v.Id} in Network plan → VLANs & subnets to {Ip4.Str(net + 1)}.");
            }
            else if (v.Router.Length > 0) W($"VLAN {v.Label}: gateway router set but no gateway IP", $"The router needs an address in the VLAN to act as gateway. Fill GATEWAY of VLAN {v.Id} in Network plan → VLANs & subnets, usually {Ip4.Str(net + 1)}.");
            if (v.Router.Length > 0)
            {
                var r = Device(v.Router);
                if (r is null) W($"VLAN {v.Label}: its gateway device is not in the rack", $"The router for VLAN {v.Id} was removed from the rack. Add it again (+ Add model), or choose another router under ROUTED BY in Network plan → VLANs & subnets.");
                else if (!Routes(r)) W($"VLAN {v.Label}: gateway {r.Name} is a {r.Kind}, not a router or firewall", $"Only routers and firewalls route between VLANs here. Choose a router under ROUTED BY for VLAN {v.Id} in Network plan → VLANs & subnets.");
            }
            else if (_plan.Vlans.Count > 1) I($"VLAN {v.Label} has no gateway router: hosts in it can only talk to each other");
        }

        var vlanIds = _plan.Vlans.Select(v => v.Id).ToHashSet();
        foreach (var p in _plan.Ports)
        {
            var d = Device(p.Device);
            if (d is null || d.FindPort(p.Port) is null) continue;
            foreach (var v in _plan.CarriedVlans(p).Where(v => !vlanIds.Contains(v)))
            {
                R(d, p.Port);
                E($"{d.Name} {p.Port} uses VLAN {v}, which is not in the VLAN list", $"The port uses a VLAN that isn't in the plan. Add VLAN {v} in Network plan → VLANs & subnets → + Add VLAN, or click {d.Name} {p.Port} and change its VLAN in the Selected port panel at the bottom.");
                Tag("vlan-unknown", vlan: v);
            }
            if (p.Mode == "trunk" && !p.AllTagged && p.Tagged.Count == 0 && p.Pvid > 0) { R(d, p.Port); W($"{d.Name} {p.Port} is a trunk with no tagged VLANs (acts like an access port)", $"A trunk with nothing tagged carries only its native VLAN. Click {d.Name} {p.Port} in the rack and in the Selected port panel type the VLANs under tagged (e.g. 10,20 or all), or set VLAN plan to Access."); }
        }

        // cables: VLAN agreement, media, PoE
        foreach (var c in _cables)
        {
            var a = Device(c.FromDevice); var b = Device(c.ToDevice);
            if (a is null || b is null || c.ToPort.Length == 0) continue;
            var pa = Pp(a, c.FromPort); var pb = Pp(b, c.ToPort);
            string ea = $"{a.Name} {c.FromPort}", eb = $"{b.Name} {c.ToPort}";
            bool aEnd = !Bridges(a), bEnd = !Bridges(b);
            void RC() { R(a, c.FromPort); R(b, c.ToPort); }
            if (pa.Mode == "routed" || pb.Mode == "routed") { }
            else if (pa.Mode == "off" || pb.Mode == "off") { RC(); W($"Cable {ea} ↔ {eb}: {(pa.Mode == "off" ? ea : eb)} is switched off", "A switched-off port drops everything on the cable. Click that port in the rack and set VLAN plan to Access or Trunk in the Selected port panel at the bottom, or right-click the cable → remove it."); }
            else
            {
                bool aRaw = Unconfigured(a) && Bridges(a), bRaw = Unconfigured(b) && Bridges(b);
                if (aRaw != bRaw && pa.Pvid != pb.Pvid && !aEnd && !bEnd)
                {
                    // a switch nobody planned VLANs for just carries what arrives untagged
                    var (raw, cfgd, cp) = aRaw ? (a, eb, pb) : (b, ea, pa);
                    if (cp.Pvid > 0) { RC(); I($"{raw.Name} has no VLAN plan, so it runs in VLAN {cp.Pvid}, the untagged VLAN of {cfgd}"); }
                }
                else if (pa.Pvid != pb.Pvid && !aEnd && !bEnd)
                {
                    if (pa.Pvid > 0 && pb.Pvid > 0) { RC(); E($"Native/untagged VLAN mismatch on {ea} ↔ {eb}: VLAN {pa.Pvid} vs VLAN {pb.Pvid}", $"Untagged frames from VLAN {pa.Pvid} would come out in VLAN {pb.Pvid} on the other side (VLAN leak). Click one end and set untagged / native to the same VLAN as the other end in the Selected port panel."); Tag("native", c); }
                    else { RC(); W($"Untagged traffic is dropped on {ea} ↔ {eb}: {(pa.Pvid > 0 ? ea : eb)} sends untagged VLAN {Math.Max(pa.Pvid, pb.Pvid)}, the other end has no native VLAN", "One end sends untagged frames that the other end doesn't accept. Click the port without a native VLAN and set untagged / native in the Selected port panel to match, or set it to 0 (none) on both ends."); Tag("native", c); }
                }
                var ta = _plan.CarriedVlans(pa).Where(v => _plan.Tags(pa, v)).ToHashSet();
                var tb = _plan.CarriedVlans(pb).Where(v => _plan.Tags(pb, v)).ToHashSet();
                var onlyA = ta.Except(tb).OrderBy(x => x).ToList();
                var onlyB = tb.Except(ta).OrderBy(x => x).ToList();
                if (aRaw != bRaw && (onlyA.Count > 0 || onlyB.Count > 0))
                {
                    var raw = aRaw ? a : b; var tagged = aRaw ? onlyB : onlyA;
                    if (tagged.Count > 0) { RC(); I($"VLAN {string.Join(",", tagged)} arrive tagged at {raw.Name}, which has no VLAN plan: an unmanaged switch passes them, a managed one drops them until you plan its ports"); }
                }
                else if (onlyA.Count > 0 && !bEnd) { RC(); W($"VLAN {string.Join(",", onlyA)} tagged on {ea} but not on {eb}: dropped on this cable", "A VLAN only passes a cable when both ends tag it. Press Show, then add the missing VLAN number(s) to tagged in the Selected port panel at the bottom (or type all)."); Tag("tagged", c); }
                if (aRaw == bRaw && onlyB.Count > 0 && !aEnd) { RC(); W($"VLAN {string.Join(",", onlyB)} tagged on {eb} but not on {ea}: dropped on this cable", "A VLAN only passes a cable when both ends tag it. Press Show, then add the missing VLAN number(s) to tagged in the Selected port panel at the bottom (or type all)."); Tag("tagged", c); }
            }
            var poA = a.FindPort(c.FromPort); var poB = b.FindPort(c.ToPort);
            if (poA is null || poB is null) continue;
            if (poA.IsAir != poB.IsAir) { RC(); E($"{ea} ↔ {eb}: {(poA.IsAir ? ea : eb)} is a radio link, it can only connect to the radio of the other antenna", "The radio port is the wireless side. Drag this cable's plug from the radio port to the Data/LAN port of the antenna, and link the radio ports of the two antennas together."); continue; }
            if (poA.IsAir) continue;
            if ((poA.EffectiveMedia == "pon") != (poB.EffectiveMedia == "pon")) { RC(); E($"{ea} ↔ {eb}: a GPON fiber port only connects to a GPON port (OLT ↔ ONT, through splitters)", "GPON is a fiber system, not Ethernet. Drag the plug off the PON port onto a normal LAN port, or connect PON to PON (OLT ↔ ONT)."); continue; }
            if (poA.EffectiveMedia == "pon") continue;
            if (poA.IsCage != poB.IsCage && poA.EffectiveMedia != "combo" && poB.EffectiveMedia != "combo" && poA.EffectiveMedia != "jack" && poB.EffectiveMedia != "jack")
                { RC(); I($"{ea} ↔ {eb}: {(poA.IsCage ? ea : eb)} is an SFP cage, so this needs an RJ45 SFP module ({(poA.IsCage ? poA : poB).MediaLabel} → copper)"); }
            var sa = Rate(poA); var sb = Rate(poB);
            if (sa > 0 && sb > 0 && sa != sb && !(poA.IsCage && poB.IsCage && Math.Min(sa, sb) >= 10000))
            {
                var slowDev = sa < sb ? a : b; var slowPort = sa < sb ? poA : poB;
                var up = FasterPorts(slowDev, Math.Max(sa, sb), x => !x.Name.Equals(slowPort.Name, StringComparison.OrdinalIgnoreCase));
                RC(); I($"{ea} ↔ {eb} links at {Fmt(Math.Min(sa, sb))} ({Fmt(sa)} vs {Fmt(sb)})",
                    $"{slowDev.Name} {slowPort.Name} is a {Fmt(Math.Min(sa, sb))} port, so the whole link runs at {Fmt(Math.Min(sa, sb))} even though the other end can do {Fmt(Math.Max(sa, sb))}." +
                    (up.Length > 0 ? $" To get {Fmt(Math.Max(sa, sb))}, move this cable to a faster port of {slowDev.Name} ({up}): drag the plug in the rack, then plug the real cable the same way." : ""));
            }
            PoeCheck(a, poA, ea, b, poB, eb, RC, (t, f) => W(t, f), t => I(t));
            PoeCheck(b, poB, eb, a, poA, ea, RC, (t, f) => W(t, f), t => I(t));
        }

        // VLANs that don't reach their gateway; loops
        foreach (var v in _plan.Vlans.Where(v => v.Router.Length > 0))
        {
            var r = Device(v.Router);
            if (r is null) continue;
            var dom = Domain(new Node(r, Cpu, v.Id));
            var cut = new List<string>();
            foreach (var d in _devs)
                foreach (var p in d.Ports)
                {
                    var pp = Pp(d, p.Name);
                    if (pp.Mode != "access" || pp.Pvid != v.Id || _plan.Get(d.Key, p.Name) is null) continue;
                    if (!dom.Contains(new Node(d, p.Name, v.Id))) { cut.Add($"{d.Name} {p.Name}"); R(d, p.Name); }
                }
            if (cut.Count > 0)
                E($"VLAN {v.Label}: {cut.Count} access port{(cut.Count == 1 ? "" : "s")} can't reach gateway {r.Name}: {string.Join(", ", cut.Take(6))}{(cut.Count > 6 ? " …" : "")}",
                  $"These ports are in VLAN {v.Id}, but no cable path to {r.Name} carries VLAN {v.Id}, so they get no address. Press Show on the \"dropped on this cable\" warning (or click each uplink port between this switch and {r.Name}) and add {v.Id} to tagged in the Selected port panel at the bottom. If the switch has no uplink yet, drag a cable from it to {r.Name}.");
        }
        foreach (var v in _plan.Vlans)
        {
            // union-find over bridging devices joined by cables that carry v at both ends
            var parent = new Dictionary<RackDevice, RackDevice>();
            RackDevice Find(RackDevice x) { while (parent.TryGetValue(x, out var p) && p != x) x = p; return x; }
            foreach (var c in _cables)
            {
                var a = Device(c.FromDevice); var b = Device(c.ToDevice);
                if (a is null || b is null || a == b || c.ToPort.Length == 0 || !Bridges(a) || !Bridges(b)) continue;
                if (!_plan.Carries(Pp(a, c.FromPort), v.Id) || !_plan.Carries(Pp(b, c.ToPort), v.Id)) continue;
                parent.TryAdd(a, a); parent.TryAdd(b, b);
                var ra = Find(a); var rb = Find(b);
                if (ra == rb) { R(a, c.FromPort); R(b, c.ToPort); W($"Loop in VLAN {v.Label}: {a.Name} and {b.Name} are already connected another way", "Two paths between the same switches make a broadcast storm without STP. Right-click one of the extra cables and remove it, or plan RSTP / a LAG (bond) on the real switches."); break; }
                parent[ra] = rb;
            }
        }

        // IP addresses
        var ips = new Dictionary<uint, string>();
        foreach (var v in _plan.Vlans)
            if (v.Gateway.Length > 0 && Ip4.TryParse(v.Gateway, out var g)) ips.TryAdd(g, $"gateway of VLAN {v.Id}");
        foreach (var dp in _plan.Devices.Where(x => x.Ip.Length > 0 && x.IpMode != "dhcp"))
        {
            var d = Device(dp.Device);
            if (d is null) continue;
            if (!Ip4.TryParse(dp.Ip, out var ip)) { E($"{d.Name}: \"{dp.Ip}\" is not an IP address", $"Double-click {d.Name} in the rack and type a valid MANAGEMENT IP (or use Network plan → Device IPs → Auto-assign IPs)."); continue; }
            var v = _plan.Vlan(dp.MgmtVlan);
            bool isOwnGw = v is not null && v.Router.Length > 0 && d.Is(v.Router) && v.Gateway == dp.Ip;
            if (ips.TryGetValue(ip, out var other) && !isOwnGw) E($"Duplicate IP {dp.Ip}: {d.Name} and {other}", "Two devices with one IP knock each other off. Change one in Network plan → Device IPs, or press Auto-assign IPs there to fill free ones.");
            else ips[ip] = d.Name;
            if (v is null) { E($"{d.Name}: management VLAN {dp.MgmtVlan} is not in the VLAN list", $"Double-click {d.Name} and pick a management VLAN that exists, or add VLAN {dp.MgmtVlan} in Network plan → VLANs & subnets."); continue; }
            if (Ip4.TryCidr(v.Subnet, out var net, out var bits))
            {
                if (!Ip4.In(ip, net, bits)) E($"{d.Name}: IP {dp.Ip} is outside VLAN {v.Label} ({v.Subnet})", $"A device is managed through its management VLAN, so its IP must be in {v.Subnet}. Double-click {d.Name} and change the MANAGEMENT IP, or change its VLAN.");
                else if (ip == net || ip == (net | ~Ip4.Mask(bits))) E($"{d.Name}: {dp.Ip} is the network or broadcast address of {v.Subnet}", $"The first and last address are reserved. Double-click {d.Name} and change the MANAGEMENT IP.");
            }
            if (Bridges(d) && !Routes(d) && v.Router.Length > 0 && Device(v.Router) is { } gr && gr != d &&
                !Domain(new Node(gr, Cpu, v.Id)).Contains(new Node(d, Cpu, v.Id)))
                W($"{d.Name} ({dp.Ip}) can't be managed: its VLAN {v.Id} doesn't reach the gateway {gr.Name}", $"Management traffic can't reach {gr.Name}. Tag VLAN {v.Id} on the uplink cables between {d.Name} and {gr.Name} (click the uplink ports → tagged in the Selected port panel), or double-click {d.Name} and pick a VLAN that reaches the router.");
        }

        // device interfaces (WAN, extra LAN / management), DHCP server settings
        var wanGws = new List<string>();
        foreach (var dp in _plan.Devices)
        {
            var d = Device(dp.Device);
            if (d is null) continue;
            foreach (var f in dp.Interfaces)
            {
                string nm = $"{d.Name} {(f.Role == "wan" ? "WAN" : f.Role.ToUpperInvariant())}{(f.Port.Length > 0 ? " on " + f.Port : "")}{(f.Vlan > 0 ? " VLAN " + f.Vlan : "")}";
                var port = d.FindPort(f.Port);
                if (port is null) { E($"{nm}: no port chosen", $"Double-click {d.Name} in the rack and choose a PORT in the interface row."); continue; }
                if (f.Vlan == 0 && _plan.Get(d.Key, port.Name) is not null) { R(d, port.Name); W($"{nm}: the port also has a VLAN plan (switch port), so it can't be a routed interface", $"A port is either a switch port or a routed interface. Click {d.Name} {port.Name} in the rack and set VLAN plan to Not set in the Selected port panel, or double-click {d.Name} and give the interface a VLAN number."); }
                if (f.Mode == "static")
                {
                    if (!Ip4.TryHostCidr(f.Ip, out var ip, out var bits)) { R(d, port.Name); E($"{nm}: \"{f.Ip}\" is not an address with prefix", $"Double-click {d.Name} and type the IP / PREFIX of the interface like 203.0.113.10/29."); continue; }
                    uint net = ip & Ip4.Mask(bits);
                    if (bits < 31 && (ip == net || ip == (net | ~Ip4.Mask(bits)))) { R(d, port.Name); E($"{nm}: {f.Ip} is the network or broadcast address", $"The first and last address are reserved. Double-click {d.Name} and change the interface IP / PREFIX."); }
                    if (ips.TryGetValue(ip, out var other)) { R(d, port.Name); E($"Duplicate IP {Ip4.Str(ip)}: {nm} and {other}", $"Two interfaces with one IP break routing. Double-click {d.Name} and change one of the interface addresses."); }
                    else ips[ip] = nm;
                    foreach (var v in _plan.Vlans.Where(v => Ip4.TryCidr(v.Subnet, out _, out _)))
                    {
                        Ip4.TryCidr(v.Subnet, out var vn, out var vb);
                        int b = Math.Min(bits, vb);
                        if ((net & Ip4.Mask(b)) == (vn & Ip4.Mask(b))) { R(d, port.Name); E($"{nm}: {f.Ip} overlaps VLAN {v.Label} ({v.Subnet})", $"The router can't tell WAN from LAN when the networks overlap. Change VLAN {v.Id}'s SUBNET in Network plan → VLANs & subnets, or double-click {d.Name} and change the interface address."); }
                    }
                    if (f.Gateway.Length > 0)
                    {
                        if (!Ip4.TryParse(f.Gateway, out var gw) || !Ip4.In(gw, net, bits)) { R(d, port.Name); E($"{nm}: gateway {f.Gateway} is not inside {Ip4.Str(net)}/{bits}", $"The router can only reach a gateway in the interface's own subnet. Double-click {d.Name} and fix GATEWAY in the interface row (it must be inside {Ip4.Str(net)}/{bits})."); }
                    }
                    else if (f.Role == "wan") { R(d, port.Name); W($"{nm}: no gateway, so there is no default route to the internet", $"Without a gateway the router has no default route. Double-click {d.Name} and type the ISP gateway under GATEWAY in the WAN row."); }
                }
                if (f.Mode == "pppoe" && f.PppoeUser.Length == 0) { R(d, port.Name); W($"{nm}: PPPoE without a user name", $"Double-click {d.Name} and type the PPPoE user from your ISP contract in the WAN row (the password is not stored)."); }
                foreach (var dns in (f.Dns ?? "").Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries))
                    if (!Ip4.TryParse(dns, out _)) { R(d, port.Name); E($"{nm}: DNS \"{dns}\" is not an IP address", $"Double-click {d.Name} and fix DNS in the interface row, like 1.1.1.1, 8.8.8.8."); }
                if (f.Role == "wan")
                {
                    if (f.Mode != "none") wanGws.Add(nm);
                    if (CableAt(d, port.Name) is { } wc && OtherEnd(wc, d, port.Name) is { } we)
                    {
                        var far = Pp(we.d, we.port);
                        var lan = _plan.CarriedVlans(far).Select(_plan.Vlan).FirstOrDefault(v => v is not null && v.Router.Length > 0 && d.Is(v.Router));
                        // an unplanned LAN port of a router in front of this one is that router's own LAN (double NAT), not ours
                        if (Bridges(we.d) && lan is not null && !(Routes(we.d) && _plan.Get(we.d.Key, we.port) is null))
                        { R(d, port.Name); R(we.d, we.port); E($"{nm} is cabled into your own LAN ({we.d.Name} {we.port}, VLAN {lan.Label})", $"Your WAN would hand out your own LAN to the internet. Drag the plug at {d.Name} {port.Name} off {we.d.Name} and onto a LAN port of the internet box (+ Add model → Internet)."); }
                    }
                }
            }
            if (Routes(d) && _plan.Vlans.Any(v => v.Router.Length > 0 && d.Is(v.Router)) && !dp.Interfaces.Any(i => i.Role == "wan"))
                I($"{d.Name} routes your VLANs but has no WAN interface in the plan", "Hosts in your VLANs can't reach the internet until the router has a WAN. Double-click the router in the rack, press + WAN, choose the port, then cable that port to an internet connection (+ Add model → Internet).");
        }
        foreach (var r in _devs.Where(Routes))
            if (_plan.Vlans.Any(v => v.Router.Length > 0 && r.Is(v.Router)) && _plan.DevOrNull(r.Key) is null)
                I($"{r.Name} routes your VLANs but has no WAN interface in the plan", "Hosts in your VLANs can't reach the internet until the router has a WAN. Double-click the router in the rack, press + WAN, choose the port, then cable that port to an internet connection (+ Add model → Internet).");
        foreach (var rt in _devs.Where(Routes))
            foreach (var w in Wans(rt).Where(w => !w.Ok))
            {
                if (w.Iface.Port.Length > 0 && rt.FindPort(w.Iface.Port) is not null) R(rt, w.Iface.Port);
                if (w.Isp is not null && w.IspPort.Length > 0) R(w.Isp, w.IspPort);
                E($"{w.Name}: {w.Problem}", w.Fix);
                if (w.NoCable) Tag("wan-cable", wan: w);
            }
        foreach (var v in _plan.Vlans.Where(v => v.Router.Length > 0 && Device(v.Router) is { } rr && Wans(rr).Count > 0))
        {
            var nt = Internet(v.Id);
            if (!nt.ok) { if (Device(v.Router) is { } rr2 && Wans(rr2).FirstOrDefault()?.Iface.Port is { Length: > 0 } wp) R(rr2, wp); E($"VLAN {v.Label}: {nt.text}", nt.text.Contains("NAT (masquerade) is off")
                ? $"Right-click {Device(v.Router)?.Name ?? "the router"} → Configure IPs, DHCP, WAN, and tick NAT on the WAN interface"
                : nt.text.Contains("no gateway") || nt.text.Contains("no router") ? $"Set a gateway router for VLAN {v.Id} (VLANs & subnets tab)"
                : "Fix the WAN / internet connection error above (it has the exact fix)");
                if (nt.text.Contains("NAT (masquerade) is off")) Tag("no-nat", vlan: v.Id); }
            else if (nt.text.Contains("no DNS")) W($"VLAN {v.Label}: {nt.text}", $"Hosts get online by IP but can't resolve names. Double-click {Device(v.Router)?.Name ?? "the router"} and fill DNS in the WAN row or in DNS FOR CLIENTS for VLAN {v.Id}.");
        }
        foreach (var isp in _devs.Where(x => x.Kind == "isp"))
            if (!_cables.Any(c => isp.Is(c.FromDevice) || isp.Is(c.ToDevice)))
                I($"{isp.Name} is not connected to anything", $"Drag a cable from a LAN port of {isp.Name} to your router's WAN port, then double-click the router and press + WAN.");
        // internet box LAN port cabled into your switched LAN (not into a router WAN): a second DHCP server / gateway in that VLAN
        foreach (var isp in _devs.Where(x => x.Kind == "isp"))
        {
            var cfg = _plan.DevOrNull(isp.Key)?.Isp ?? new IspPlan();
            foreach (var ip in isp.Ports.Skip(1))
            {
                if (FarEnd(isp, ip.Name) is not { } fe) continue;
                var (x, xp) = fe;
                // through a patch panel: follow to the switch
                if (!Bridges(x) && x.Kind == "patch") continue;
                if (!Bridges(x) || _plan.RoutedIface(x.Key, xp) is not null) continue;
                if (Routes(x) && _plan.DevOrNull(x.Key)?.Interfaces.Any(i => i.Role == "wan") != true) continue;   // router without WAN: own info item
                var pp = _plan.Effective(x.Key, xp);
                var vl = pp.Mode == "off" ? null : _plan.Vlan(pp.Pvid);
                R(isp, ip.Name); R(x, xp);
                if (cfg.Mode == "dhcp" && cfg.Dhcp)
                    E($"Conflict: {isp.Name} {ip.Name} is plugged into your LAN at {x.Name} {xp}" + (vl is not null ? $" (VLAN {vl.Label})" : "") +
                      $": a second DHCP server and gateway ({cfg.Subnet}) in that VLAN, so hosts randomly get addresses from the internet box instead of " +
                      (vl?.Router.Length > 0 ? Device(vl.Router)?.Name ?? "your router" : "your router"),
                      $"Only the router's WAN port should go to the internet box. Drag the plug at {x.Name} {xp} onto the router's WAN port (double-click the router → + WAN), or double-click {isp.Name} and untick DHCP server on.");
                else
                    W($"{isp.Name} {ip.Name} is plugged into your LAN at {x.Name} {xp}, not into a router WAN",
                      $"Your public / PPPoE side would leak into the LAN. Drag the plug at {x.Name} {xp} onto the router's WAN port (double-click the router → + WAN).");
            }
        }
        if (wanGws.Count > 1) I($"{wanGws.Count} WAN interfaces: {string.Join(", ", wanGws)}", "With two WANs, decide which one is primary: in the real router give the backup default route a higher distance (failover), or configure load balancing.");
        foreach (var v in _plan.Vlans.Where(v => v.Dhcp && v.Subnet.Length > 0))
        {
            if (v.LeaseTime.Length > 0 && !System.Text.RegularExpressions.Regex.IsMatch(v.LeaseTime, @"^\d+[smhdw]$")) W($"VLAN {v.Label}: lease time \"{v.LeaseTime}\" is not like 30m, 12h, 1d", $"Change LEASE for VLAN {v.Id} (double-click the router) to a number plus a unit, like 30m, 12h or 1d.");
            foreach (var dns in v.Dns.Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries))
                if (!Ip4.TryParse(dns, out _)) E($"VLAN {v.Label}: DNS \"{dns}\" is not an IP address", $"Fix DNS FOR CLIENTS of VLAN {v.Id} (double-click the router), like 1.1.1.1, 8.8.8.8, or leave it empty to use the gateway.");
            if (v.Pool(out var a, out var b) && Ip4.TryParse(v.Gateway, out var g) && g >= a && g <= b) E($"VLAN {v.Label}: the gateway {v.Gateway} is inside the DHCP pool {v.PoolText}", $"DHCP could hand the gateway's address to a PC. Change DHCP POOL of VLAN {v.Id} in Network plan → VLANs & subnets so it starts after {v.Gateway} (e.g. .100 - .199).");
        }

        // simulated hosts / DHCP
        foreach (var l in Leases().Where(l => l.Severity != "ok"))
        {
            if (l.Port != Cpu) refs.Add(l.D.Key + "|" + l.Port);
            else if (l.Uplink.Length > 0)
            {
                refs.Add(l.D.Key + "|" + l.Uplink);
                if (FarEnd(l.D, l.Uplink) is { } lfe) refs.Add(lfe.d.Key + "|" + lfe.port);
            }
            Add(l.Severity, $"{l.Who}: {l.Status}", l.Fix);
            if (l.Port == Cpu) { list[^1].Device = l.D; if (l.Severity == "error" && !l.D.Ports.Any(p => CableAt(l.D, p.Name) is not null)) list[^1].Code = "no-cable"; }
            if (list.Count > 0 && _plan.Vlan(l.Vlan) is { Router.Length: > 0 } lv)
            {
                var last = list[^1];
                last.TraceFrom = l.D.Key; last.TraceFromPort = l.Port == Cpu ? (Bridges(l.D) ? Cpu : l.Uplink) : l.Port; last.TraceTo = lv.Router;
            }
        }

        if (list.Count == 0) list.Add(new PlanIssue("info", "No problems found in the plan."));
        return list.OrderBy(i => i.Severity switch { "error" => 0, "warn" => 1, _ => 2 }).ToList();
    }

    private static int Rate(RackPort p) => p.RateMbps;

    private static string Fmt(int mbps) => RackPort.FmtRate(mbps);

    /// <summary>"Port 17, Port 18" = ports of d that run at least <paramref name="mbps"/> (the uplinks to move a slow cable to).</summary>
    public static string FasterPorts(RackDevice d, int mbps, Func<RackPort, bool>? free = null) =>
        string.Join(", ", d.Ports.Where(p => !p.IsAir && p.EffectiveMedia != "pon" && p.RateMbps >= mbps && (free?.Invoke(p) ?? true)).Select(p => p.Name).Take(6));

    // ------------------------------------------------------------------ export

    public string Summary()
    {
        var sb = new StringBuilder();
        sb.AppendLine("VLANs");
        foreach (var v in _plan.Vlans.OrderBy(v => v.Id))
            sb.AppendLine($"  {v.Id,-5} {v.Name,-16} {v.Subnet,-19} gw {(v.Gateway.Length > 0 ? v.Gateway : "-"),-16} {(Device(v.Router)?.Name ?? "")}{(v.Dhcp && v.Subnet.Length > 0 ? "  DHCP" : "")}");
        sb.AppendLine();
        sb.AppendLine("Devices");
        foreach (var d in _devs.OrderBy(d => d.U))
        {
            var dp = _plan.DevOrNull(d.Key);
            sb.AppendLine($"  U{d.U + 1,-3} {d.Name,-26} {(dp?.Ip.Length > 0 ? dp.Ip : "-"),-16} mgmt VLAN {dp?.MgmtVlan ?? _plan.DefaultMgmtVlan}");
            foreach (var g in d.Ports.Select(p => (p.Name, desc: _plan.Get(d.Key, p.Name) is { } pp ? _plan.Describe(pp) : "")).Where(x => x.desc.Length > 0).GroupBy(x => x.desc))
                sb.AppendLine($"        {string.Join(", ", g.Select(x => x.Name))}: {g.Key}");
        }
        sb.AppendLine();
        sb.AppendLine("Cables");
        foreach (var c in _cables)
            sb.AppendLine($"  {Device(c.FromDevice)?.Name} {c.FromPort}  <->  {Device(c.ToDevice)?.Name} {c.ToPort}");
        return sb.ToString();
    }

    /// <summary>Configuration for one device: RouterOS for MikroTik, IOS style for Cisco, a port table for the rest.</summary>
    public string Config(RackDevice d)
    {
        var vendor = DeviceCatalog.Get(d.CatalogId)?.Vendor ?? (RackDevice.IsMikrotik(d.Model + " " + d.Name) ? "MikroTik" :
                     System.Text.RegularExpressions.Regex.IsMatch(d.Model, "cisco|catalyst", System.Text.RegularExpressions.RegexOptions.IgnoreCase) ? "Cisco" : "");
        return vendor switch { "MikroTik" => RouterOs(d), "Cisco" => Ios(d), _ => Generic(d) };
    }

    private IEnumerable<(RackPort p, PortPlan pp)> Configured(RackDevice d) =>
        d.Ports.Select(p => (p, pp: _plan.Get(d.Key, p.Name))).Where(x => x.pp is not null).Select(x => (x.p, x.pp!));

    private string RouterOs(RackDevice d)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# {d.Name} ({d.Model}) - VLAN plan from NetRecon. Review before use; vlan-filtering is enabled last.");
        sb.AppendLine("/interface bridge add name=bridge1 vlan-filtering=no");
        var used = new SortedSet<int>();
        foreach (var p in d.Ports)
        {
            var pp = _plan.Effective(d.Key, p.Name);
            if (pp.Mode == "off") { sb.AppendLine($"/interface ethernet set [find default-name={p.Name}] disabled=yes"); continue; }
            if (pp.Mode == "routed") continue;   // WAN / routed interface: stays out of the bridge
            var ft = pp.Mode == "access" ? " frame-types=admit-only-untagged-and-priority-tagged" : pp.Pvid <= 0 ? " frame-types=admit-only-vlan-tagged" : "";
            sb.AppendLine($"/interface bridge port add bridge=bridge1 interface={p.Name}{(pp.Pvid > 1 ? $" pvid={pp.Pvid}" : "")}{ft}");
            foreach (var v in _plan.CarriedVlans(pp)) used.Add(v);
        }
        var cpu = CpuVlans(d);
        foreach (var v in cpu) used.Add(v);
        foreach (var v in used)
        {
            var tagged = d.Ports.Where(p => _plan.Tags(_plan.Effective(d.Key, p.Name), v)).Select(p => p.Name).ToList();
            var untagged = d.Ports.Where(p => _plan.SendsUntagged(_plan.Effective(d.Key, p.Name), v)).Select(p => p.Name).ToList();
            if (cpu.Contains(v)) tagged.Insert(0, "bridge1");
            if (v == 1 && !cpu.Contains(1) && tagged.Count == 0) continue;   // default VLAN 1 untagged is automatic
            sb.AppendLine($"/interface bridge vlan add bridge=bridge1 vlan-ids={v}" + (tagged.Count > 0 ? " tagged=" + string.Join(",", tagged) : "") + (untagged.Count > 0 && v != 1 ? " untagged=" + string.Join(",", untagged) : ""));
        }
        var dp = _plan.DevOrNull(d.Key);
        foreach (var v in cpu.OrderBy(x => x))
        {
            var pv = _plan.Vlan(v);
            var name = $"vlan{v}" + (pv?.Name is { Length: > 0 } n ? "-" + new string(n.Where(char.IsLetterOrDigit).ToArray()) : "");
            sb.AppendLine($"/interface vlan add interface=bridge1 name={name} vlan-id={v}");
            Ip4.TryCidr(pv?.Subnet ?? "", out _, out var bits);
            if (pv is not null && pv.Router.Length > 0 && d.Is(pv.Router) && pv.Gateway.Length > 0)
            {
                sb.AppendLine($"/ip address add address={pv.Gateway}/{bits} interface={name}");
                if (pv.Dhcp && Ip4.TryCidr(pv.Subnet, out var net, out _) && pv.Pool(out var first, out var last))
                {
                    sb.AppendLine($"/ip pool add name=pool{v} ranges={Ip4.Str(first)}-{Ip4.Str(last)}");
                    sb.AppendLine($"/ip dhcp-server add name=dhcp{v} interface={name} address-pool=pool{v} lease-time={(pv.LeaseTime.Length > 0 ? pv.LeaseTime : "1d")}");
                    var dns = DnsList(pv.Dns);
                    sb.AppendLine($"/ip dhcp-server network add address={Ip4.Str(net)}/{bits} gateway={pv.Gateway} dns-server={(dns.Length > 0 ? dns : pv.Gateway)}");
                    foreach (var h in _plan.Hosts.Where(h => h.IpMode == "static" && Ip4.TryParse(h.Ip, out var hi) && Ip4.In(hi, net, bits)))
                        sb.AppendLine($"# static host {h.Name}: {h.Ip} (set by hand on the host, outside the pool)");
                }
            }
            else if (dp is not null && dp.MgmtVlan == v && dp.IpMode == "dhcp")
                sb.AppendLine($"/ip dhcp-client add interface={name} disabled=no");
            else if (dp is not null && dp.MgmtVlan == v && dp.Ip.Length > 0 && bits > 0)
            {
                sb.AppendLine($"/ip address add address={dp.Ip}/{bits} interface={name}");
                if (pv?.Gateway.Length > 0) sb.AppendLine($"/ip route add gateway={pv.Gateway}");
            }
        }
        RouterOsInterfaces(d, sb);
        PoeLines(d, sb, n => $"/interface ethernet poe set {n} poe-out=off");
        sb.AppendLine("/interface bridge set bridge1 vlan-filtering=yes");
        return sb.ToString();
    }

    private static string DnsList(string s) =>
        string.Join(",", (s ?? "").Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries).Where(x => Ip4.TryParse(x, out _)));

    /// <summary>WAN / extra interfaces: addresses, DHCP client, PPPoE, default route, NAT, DNS.</summary>
    private void RouterOsInterfaces(RackDevice d, StringBuilder sb)
    {
        var dp = _plan.DevOrNull(d.Key);
        if (dp is null || dp.Interfaces.Count == 0) return;
        sb.AppendLine("# interfaces");
        bool anyWan = dp.Interfaces.Any(i => i.Role == "wan");
        if (anyWan) { sb.AppendLine("/interface list add name=WAN"); sb.AppendLine("/interface list add name=LAN"); sb.AppendLine("/interface list member add list=LAN interface=bridge1"); }
        var dnsAll = new List<string>();
        int pppoe = 0;
        foreach (var f in dp.Interfaces.Where(i => i.Port.Length > 0))
        {
            var ifn = f.Port;
            if (f.Vlan > 0)
            {
                ifn = $"{f.Port}-vlan{f.Vlan}";
                sb.AppendLine($"/interface vlan add interface={f.Port} name={ifn} vlan-id={f.Vlan}");
            }
            if (f.Note.Length > 0) sb.AppendLine($"/interface set [find name={ifn}] comment=\"{f.Note.Replace("\"", "'")}\"");
            var outIf = ifn;
            switch (f.Mode)
            {
                case "static":
                    if (Ip4.TryHostCidr(f.Ip, out _, out _)) sb.AppendLine($"/ip address add address={f.Ip.Trim()} interface={ifn}");
                    if (f.Gateway.Length > 0) sb.AppendLine($"/ip route add dst-address=0.0.0.0/0 gateway={f.Gateway}{(f.Role == "wan" ? "" : " distance=10")}");
                    break;
                case "dhcp":
                    sb.AppendLine($"/ip dhcp-client add interface={ifn} add-default-route={(f.Role == "wan" ? "yes" : "no")} use-peer-dns={(f.Dns.Length == 0 ? "yes" : "no")} disabled=no");
                    break;
                case "pppoe":
                    outIf = "pppoe-out" + (++pppoe);
                    sb.AppendLine($"/interface pppoe-client add name={outIf} interface={ifn} user={(f.PppoeUser.Length > 0 ? f.PppoeUser : "USER")} password=CHANGE_ME add-default-route=yes use-peer-dns={(f.Dns.Length == 0 ? "yes" : "no")} disabled=no");
                    break;
            }
            if (f.Role == "wan")
            {
                sb.AppendLine($"/interface list member add list=WAN interface={outIf}");
                if (f.Nat) sb.AppendLine($"/ip firewall nat add chain=srcnat out-interface={outIf} action=masquerade comment=\"NAT {outIf}\"");
            }
            dnsAll.AddRange(DnsList(f.Dns).Split(',', StringSplitOptions.RemoveEmptyEntries));
        }
        if (dnsAll.Count > 0) sb.AppendLine($"/ip dns set servers={string.Join(",", dnsAll.Distinct())} allow-remote-requests=yes");
        else if (anyWan) sb.AppendLine("/ip dns set allow-remote-requests=yes");
        if (anyWan) sb.AppendLine("# then add a firewall: drop input from WAN except established/related");
    }

    private void PoeLines(RackDevice d, StringBuilder sb, Func<string, string> line)
    {
        var off = d.Ports.Where(p => p.Poe.StartsWith("out") && _plan.IsPoeOff(d.Key, p.Name)).ToList();
        if (off.Count == 0) return;
        sb.AppendLine(line("x").StartsWith("/") ? "# PoE turned off" : "! PoE turned off");
        foreach (var p in off) sb.AppendLine(line(p.Name));
    }

    private string Ios(RackDevice d)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"! {d.Name} ({d.Model}) - VLAN plan from NetRecon. Review before use.");
        foreach (var v in _plan.Vlans.Where(v => v.Id != 1).OrderBy(v => v.Id))
        {
            sb.AppendLine($"vlan {v.Id}");
            if (v.Name.Length > 0) sb.AppendLine($" name {new string(v.Name.Where(c => char.IsLetterOrDigit(c) || c == '-' || c == '_').ToArray())}");
        }
        var dpI = _plan.DevOrNull(d.Key);
        bool nat = dpI?.Interfaces.Any(i => i.Role == "wan" && i.Nat) == true;
        foreach (var f in dpI?.Interfaces.Where(i => i.Port.Length > 0) ?? Enumerable.Empty<IfacePlan>())
        {
            sb.AppendLine(f.Vlan > 0 ? $"interface {f.Port}.{f.Vlan}" : $"interface {f.Port}");
            if (f.Vlan > 0) sb.AppendLine($" encapsulation dot1Q {f.Vlan}"); else sb.AppendLine(" no switchport");
            if (f.Note.Length > 0) sb.AppendLine($" description {f.Note}");
            if (f.Mode == "static" && Ip4.TryHostCidr(f.Ip, out var ip, out var bits)) sb.AppendLine($" ip address {Ip4.Str(ip)} {Ip4.MaskStr(bits)}");
            else if (f.Mode == "dhcp") sb.AppendLine(" ip address dhcp");
            else if (f.Mode == "pppoe") sb.AppendLine($" pppoe enable\n pppoe-client dial-pool-number 1\n! + interface Dialer1 with ppp chap hostname {f.PppoeUser}");
            if (f.Role == "wan" && f.Nat) sb.AppendLine(" ip nat outside");
            sb.AppendLine(" no shutdown");
            if (f.Mode == "static" && f.Gateway.Length > 0) sb.AppendLine($"ip route 0.0.0.0 0.0.0.0 {f.Gateway}");
            var dns = DnsList(f.Dns);
            if (dns.Length > 0) sb.AppendLine($"ip name-server {dns.Replace(",", " ")}");
        }
        foreach (var (p, pp) in Configured(d))
        {
            sb.AppendLine($"interface {p.Name}");
            switch (pp.Mode)
            {
                case "off": sb.AppendLine(" shutdown"); break;
                case "trunk":
                    sb.AppendLine(" switchport mode trunk");
                    if (pp.Pvid > 0) sb.AppendLine($" switchport trunk native vlan {pp.Pvid}");
                    sb.AppendLine(" switchport trunk allowed vlan " + (pp.AllTagged ? "all" : string.Join(",", _plan.CarriedVlans(pp).OrderBy(x => x))));
                    break;
                default:
                    sb.AppendLine(" switchport mode access");
                    sb.AppendLine($" switchport access vlan {pp.Pvid}");
                    break;
            }
        }
        foreach (var v in CpuVlans(d).OrderBy(x => x))
        {
            var pv = _plan.Vlan(v);
            Ip4.TryCidr(pv?.Subnet ?? "", out _, out var bits);
            var ip = pv is not null && pv.Router.Length > 0 && d.Is(pv.Router) ? pv.Gateway : _plan.DevOrNull(d.Key)?.Ip ?? "";
            if (ip.Length == 0 || bits == 0) continue;
            sb.AppendLine($"interface Vlan{v}");
            sb.AppendLine($" ip address {ip} {Ip4.MaskStr(bits)}");
            sb.AppendLine(" no shutdown");
            bool gwHere = pv!.Router.Length > 0 && d.Is(pv.Router);
            if (gwHere && nat) sb.AppendLine(" ip nat inside");
            if (!gwHere && pv.Gateway.Length > 0) sb.AppendLine($"ip default-gateway {pv.Gateway}");
            if (gwHere && pv.Dhcp && Ip4.TryCidr(pv.Subnet, out var net, out _) && pv.Pool(out var a, out var b))
            {
                if (a > net + 1) sb.AppendLine($"ip dhcp excluded-address {Ip4.Str(net + 1)} {Ip4.Str(a - 1)}");
                uint bc = net | ~Ip4.Mask(bits);
                if (b < bc - 1) sb.AppendLine($"ip dhcp excluded-address {Ip4.Str(b + 1)} {Ip4.Str(bc - 1)}");
                sb.AppendLine($"ip dhcp pool VLAN{v}");
                sb.AppendLine($" network {Ip4.Str(net)} {Ip4.MaskStr(bits)}");
                sb.AppendLine($" default-router {pv.Gateway}");
                var dns = DnsList(pv.Dns);
                sb.AppendLine($" dns-server {(dns.Length > 0 ? dns.Replace(",", " ") : pv.Gateway)}");
                if (System.Text.RegularExpressions.Regex.Match(pv.LeaseTime, @"^(\d+)([dhm])$") is { Success: true } lm)
                    sb.AppendLine(" lease " + (lm.Groups[2].Value == "d" ? lm.Groups[1].Value : lm.Groups[2].Value == "h" ? $"0 {lm.Groups[1].Value}" : $"0 0 {lm.Groups[1].Value}"));
            }
        }
        if (nat) sb.AppendLine("ip nat inside source list 1 interface <WAN> overload\naccess-list 1 permit any");
        PoeLines(d, sb, n => $"interface {n}\n power inline never");
        sb.AppendLine("end");
        return sb.ToString();
    }

    private string Generic(RackDevice d)
    {
        var sb = new StringBuilder();
        var dp = _plan.DevOrNull(d.Key);
        sb.AppendLine($"{d.Name} ({d.Model})");
        if (dp?.Ip.Length > 0)
        {
            var v = _plan.Vlan(dp.MgmtVlan);
            sb.AppendLine($"Management IP {dp.Ip}{(Ip4.TryCidr(v?.Subnet ?? "", out _, out var b) ? " / " + Ip4.MaskStr(b) : "")} in VLAN {dp.MgmtVlan}{(v?.Gateway.Length > 0 ? ", gateway " + v.Gateway : "")}");
        }
        if (dp?.IpMode == "dhcp") sb.AppendLine($"Management IP by DHCP in VLAN {dp.MgmtVlan}" + (LeaseAt(d, Cpu) is { Ip.Length: > 0 } ml ? $" (simulated lease {ml.Ip})" : ""));
        foreach (var f in dp?.Interfaces ?? new List<IfacePlan>())
            sb.AppendLine($"{f.Role.ToUpperInvariant()} on {f.Port}{(f.Vlan > 0 ? " VLAN " + f.Vlan : "")}: " + f.Mode switch
            {
                "static" => $"{f.Ip}{(f.Gateway.Length > 0 ? ", gateway " + f.Gateway : "")}",
                "pppoe" => $"PPPoE user {f.PppoeUser}",
                "dhcp" => "DHCP client",
                _ => "no IP",
            } + (f.Dns.Length > 0 ? ", DNS " + f.Dns : "") + (f.Role == "wan" && f.Nat ? ", NAT" : ""));
        sb.AppendLine();
        sb.AppendLine("VLAN      " + string.Join("", d.Ports.Select(p => p.ShortLabel.PadRight(4))));
        foreach (var v in _plan.Vlans.OrderBy(v => v.Id))
        {
            var row = d.Ports.Select(p => { var pp = _plan.Effective(d.Key, p.Name); return _plan.SendsUntagged(pp, v.Id) ? "U" : _plan.Tags(pp, v.Id) ? "T" : "-"; }).ToList();
            if (row.All(x => x == "-")) continue;
            sb.AppendLine($"{v.Id,-9} " + string.Join("", row.Select(x => x.PadRight(4))));
        }
        sb.AppendLine("U = untagged (access / native), T = tagged, - = not a member");
        var poeOff = d.Ports.Where(p => p.Poe.StartsWith("out") && _plan.IsPoeOff(d.Key, p.Name)).Select(p => p.Name).ToList();
        if (poeOff.Count > 0) sb.AppendLine("PoE turned off on: " + string.Join(", ", poeOff));
        return sb.ToString();
    }

    /// <summary>Fills empty management IPs: routers get their VLAN's gateway, other gear the next free address.</summary>
    public int AutoAssign()
    {
        int n = 0;
        var used = new HashSet<uint>();
        foreach (var v in _plan.Vlans) if (Ip4.TryParse(v.Gateway, out var g)) used.Add(g);
        foreach (var dp in _plan.Devices) if (Ip4.TryParse(dp.Ip, out var x)) used.Add(x);
        foreach (var d in _devs.OrderBy(d => Routes(d) ? 0 : 1).ThenBy(d => d.U))
        {
            if (d.Kind == "patch") continue;
            var dp = _plan.Dev(d.Key);
            if (dp.Ip.Length > 0) continue;
            dp.IpMode = "static";
            var v = _plan.Vlan(dp.MgmtVlan);
            if (v is null || !Ip4.TryCidr(v.Subnet, out var net, out var bits)) continue;
            if (v.Router.Length > 0 && d.Is(v.Router) && v.Gateway.Length > 0) { dp.Ip = v.Gateway; n++; continue; }
            uint bc = net | ~Ip4.Mask(bits);
            for (uint ip = net + 2; ip < bc; ip++)
                if (used.Add(ip)) { dp.Ip = Ip4.Str(ip); n++; break; }
        }
        return n;
    }
}
