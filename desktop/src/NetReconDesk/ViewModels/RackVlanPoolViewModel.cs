using System;
using System.Collections.Generic;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;

namespace NetReconDesk.ViewModels;

/// <summary>
/// Device config of a router: "Add a VLAN with its own subnet and DHCP pool" and the PORTS column of each gateway VLAN.
/// Ports given a VLAN here hand out that VLAN untagged (or tagged), and unconfigured switches behind them follow,
/// so whatever is plugged in gets an address from the VLAN's pool.
/// </summary>
public partial class RackViewModel
{
    [ObservableProperty] private string _newVlanId = "";
    [ObservableProperty] private string _newVlanName = "";
    [ObservableProperty] private string _newVlanSubnet = "";
    [ObservableProperty] private string _newVlanPool = "";
    [ObservableProperty] private string _newVlanPorts = "";
    [ObservableProperty] private bool _newVlanTagged;
    [ObservableProperty] private bool _newVlanFollow = true;
    [ObservableProperty] private string _newVlanHint = "";

    public string NewVlanSubnetHint => int.TryParse(NewVlanId, out var id) && id is > 0 and < 4095 ? "auto: " + SuggestSubnet(id) : "auto";
    public string NewVlanPoolHint => Models.Ip4.TryCidr(NewVlanSubnet.Length > 0 ? NewVlanSubnet : (int.TryParse(NewVlanId, out var id) && id is > 0 and < 4095 ? SuggestSubnet(id) : ""), out var n, out var b)
        ? "auto: " + new PlanVlan { Subnet = $"{Models.Ip4.Str(n)}/{b}" }.PoolText : "auto (.100 - .199)";
    partial void OnNewVlanIdChanged(string value) { OnPropertyChanged(nameof(NewVlanSubnetHint)); OnPropertyChanged(nameof(NewVlanPoolHint)); }
    partial void OnNewVlanSubnetChanged(string value) => OnPropertyChanged(nameof(NewVlanPoolHint));

    /// <summary>A free /24 for a new VLAN: 192.168.&lt;id&gt;.0/24 when it doesn't collide with another VLAN or an internet box's range.</summary>
    public string SuggestSubnet(int id)
    {
        var taken = Plan.Vlans.Where(v => v.Id != id).Select(v => v.Subnet)
            .Concat(Plan.Devices.Where(dp => dp.Isp is not null).Select(dp => dp.Isp!.Subnet))
            .Concat(Plan.Devices.SelectMany(dp => dp.Interfaces).Where(f => f.Mode == "static").Select(f => f.Ip))
            .Select(s => Models.Ip4.TryCidr(s, out var n, out var b) ? (n, b) : Models.Ip4.TryHostCidr(s, out var h, out var hb) && hb is >= 8 and <= 30 ? (h & Models.Ip4.Mask(hb), hb) : (0u, -1))
            .Where(t => t.Item2 > 0).ToList();
        bool Free(uint net) => taken.All(t => (net & Models.Ip4.Mask(Math.Min(24, t.Item2))) != (t.Item1 & Models.Ip4.Mask(Math.Min(24, t.Item2))));
        var cands = new List<uint>();
        if (id is > 1 and <= 254) cands.Add(IpOf(192, 168, id));
        for (int x = 2; x <= 254; x++) cands.Add(IpOf(192, 168, x));
        for (int x = 1; x <= 254; x++) cands.Add(IpOf(10, 10, x));
        var net0 = cands.FirstOrDefault(Free);
        return net0 == 0 ? "" : $"{Models.Ip4.Str(net0)}/24";
        static uint IpOf(int a, int b, int c) => (uint)(a << 24 | b << 16 | c << 8);
    }

    /// <summary>A LAN interface row got a VLAN number that no router serves yet: fill the Add VLAN form with it.</summary>
    public void SuggestVlanFromIface(IfacePlan f)
    {
        if (SelectedDevice is not { } d || f.Role != "lan" || f.Vlan <= 0) return;
        var v = Plan.Vlan(f.Vlan);
        if (v is not null && v.Router.Length > 0 && d.Is(v.Router) && v.Subnet.Length > 0) return;
        NewVlanId = f.Vlan.ToString();
        if (f.Port.Length > 0) NewVlanPorts = f.Port;
        NewVlanHint = $"VLAN {f.Vlan} has no subnet / DHCP pool on {d.Name} yet. Check the form below and press Add VLAN, so devices on {(f.Port.Length > 0 ? f.Port : "its ports")} get addresses from it.";
    }

    [RelayCommand]
    private void AddVlanHere()
    {
        if (SelectedDevice is not { } d || !NetSim.Routes(d)) return;
        if (!int.TryParse(NewVlanId.Trim(), out var id) || id is < 1 or > 4094) { NewVlanHint = "Type a VLAN number from 1 to 4094 under VLAN."; return; }
        string subnet = NewVlanSubnet.Trim();
        var existing = Plan.Vlan(id);
        if (subnet.Length == 0) subnet = existing?.Subnet is { Length: > 0 } es ? es : SuggestSubnet(id);
        if (Models.Ip4.TryHostCidr(subnet, out var hip, out var hb) && hb is >= 8 and <= 30) subnet = $"{Models.Ip4.Str(hip & Models.Ip4.Mask(hb))}/{hb}";   // 192.168.5.1/24 → 192.168.5.0/24
        if (!Models.Ip4.TryCidr(subnet, out var net, out var bits)) { NewVlanHint = $"\"{NewVlanSubnet}\" is not a subnet. Type it like 192.168.{Math.Min(id, 254)}.0/24 (prefix /8 to /30)."; return; }
        uint bc = net | ~Models.Ip4.Mask(bits);
        string ps = "", pe = "";
        if (NewVlanPool.Trim().Length > 0)
        {
            var parts = NewVlanPool.Split(new[] { '-', '–', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            uint A(string s) => Models.Ip4.TryParse(s, out var ip) ? ip : uint.TryParse(s.TrimStart('.'), out var n) && n is > 0 and < 255 ? (net & 0xFFFFFF00u) | n : 0;
            uint a = parts.Length == 2 ? A(parts[0]) : 0, b = parts.Length == 2 ? A(parts[1]) : 0;
            if (a == 0 || b == 0 || a > b || !Models.Ip4.In(a, net, bits) || !Models.Ip4.In(b, net, bits) || a == net || b == bc)
            { NewVlanHint = $"The pool must be two addresses inside {subnet}, like {Models.Ip4.Str(net + 100)} - {Models.Ip4.Str(Math.Min(net + 199, bc - 1))} (or just 100-199)."; return; }
            ps = Models.Ip4.Str(a); pe = Models.Ip4.Str(b);
        }
        List<string> ports;
        try { ports = ParsePorts(d, NewVlanPorts); }
        catch (FormatException e) { NewVlanHint = e.Message; return; }

        var v = existing;
        if (v is null) { v = new PlanVlan { Id = id, Color = Plan.NextColor() }; Plan.Vlans.Add(v); }
        if (NewVlanName.Trim().Length > 0) v.Name = NewVlanName.Trim();
        v.Subnet = subnet;
        v.Router = d.Key;
        if (!Models.Ip4.TryParse(v.Gateway, out var gw) || !Models.Ip4.In(gw, net, bits)) v.Gateway = Models.Ip4.Str(net + 1);
        v.Dhcp = true;
        if (ps.Length > 0) { v.PoolStart = ps; v.PoolEnd = pe; }
        else if (v.PoolStart.Length > 0 && !(Models.Ip4.TryParse(v.PoolStart, out var s0) && Models.Ip4.In(s0, net, bits))) v.PoolStart = v.PoolEnd = "";
        Plan.AutoLan = false;

        var notes = new List<string>();
        int behind = AssignVlanPorts(d, v.Id, ports, NewVlanTagged, NewVlanFollow, notes);
        OnPlanEdited();
        LoadDeviceConfig(true);
        var where = ports.Count == 0 ? "No ports were given: put it on ports in the PORTS column below, or right-click ports in the rack → VLAN."
            : $"{(NewVlanTagged ? "Tagged" : "Untagged")} on {d.Name} {Services.PlanPrinter.Compact(ports)}" +
              (behind > 0 ? $", and on {behind} port{(behind == 1 ? "" : "s")} of the switch{(behind == 1 ? "" : "es")} behind them" : "") +
              (NewVlanTagged ? ". Devices need a switch port set to access VLAN " + v.Id + " to get an address." : ", so devices plugged in there get an address from the pool.");
        Status = $"VLAN {v.Label}: {v.Subnet}, gateway {v.Gateway} on {d.Name}, DHCP pool {v.PoolText}. {where}" + (notes.Count > 0 ? " " + string.Join(" ", notes) : "");
        NewVlanHint = Status;
        NewVlanId = NewVlanName = NewVlanSubnet = NewVlanPool = NewVlanPorts = "";
    }

    /// <summary>
    /// Puts VLAN id on the router's ports. Untagged: access port (trunk: native VLAN). Tagged: trunk member.
    /// With follow, switches behind those ports (through patch panels) that have no VLAN plan yet join the VLAN too.
    /// Returns how many ports of other devices were changed.
    /// </summary>
    private int AssignVlanPorts(RackDevice d, int id, List<string> ports, bool tagged, bool follow, List<string> notes)
    {
        int changed = 0;
        var visited = new HashSet<RackDevice> { d };
        foreach (var pn in ports)
        {
            if (Plan.RoutedIface(d.Key, pn) is not null) { notes.Add($"{pn} is a routed interface (WAN / management) and was left alone."); continue; }
            SetPortVlan(d.Key, pn, id, tagged);
            if (!follow) continue;
            foreach (var (sw, sp) in SwitchesBehind(d, pn))
            {
                if (Plan.Get(sw.Key, sp) is null || tagged) { SetPortVlan(sw.Key, sp, id, tagged); changed++; }
                else if (!Plan.Carries(Plan.Effective(sw.Key, sp), id)) notes.Add($"{sw.Name} {sp} already has a VLAN plan ({Plan.Describe(Plan.Effective(sw.Key, sp))}): change it in the Selected port panel if it should be in VLAN {id}.");
                // an unconfigured switch behind an untagged port is entirely in that VLAN
                if (!tagged && visited.Add(sw) && !NetSim.Routes(sw) && Plan.Ports.All(p => p.Device != sw.Key || (p.Port == sp && p.Pvid == id)))
                    changed += FillSwitch(sw, id, visited);
            }
        }
        return changed;
    }

    private int FillSwitch(RackDevice sw, int id, HashSet<RackDevice> visited)
    {
        int n = 0;
        // its own management address now lives in that VLAN too
        var dp = Plan.Dev(sw.Key);
        dp.MgmtVlan = id;
        if (dp.IpMode == "static" && dp.Ip.Length > 0 && Plan.Vlan(id) is { } v && Models.Ip4.TryCidr(v.Subnet, out var net, out var bits)
            && !(Models.Ip4.TryParse(dp.Ip.Split('/')[0], out var ip) && Models.Ip4.In(ip, net, bits)))
        { dp.IpMode = "dhcp"; dp.Ip = ""; }
        foreach (var p in sw.Ports.Where(p => !p.IsAir))
        {
            if (Plan.Get(sw.Key, p.Name) is null) { SetPortVlan(sw.Key, p.Name, id, false); n++; }
            foreach (var (s2, sp2) in SwitchesBehind(sw, p.Name))
                if (!NetSim.Routes(s2) && visited.Add(s2) && Plan.Ports.All(x => x.Device != s2.Key)) { SetPortVlan(s2.Key, sp2, id, false); n += 1 + FillSwitch(s2, id, visited); }
        }
        return n;
    }

    private void SetPortVlan(string dev, string port, int id, bool tagged)
    {
        var existing = Plan.Get(dev, port);
        var p = Plan.Set(dev, port);
        if (tagged)
        {
            if (p.Mode != "trunk") { p.Mode = "trunk"; if (existing is null) p.Pvid = 1; }
            if (!p.AllTagged && !p.Tagged.Contains(id) && p.Pvid != id) p.Tagged.Add(id);
        }
        else if (p.Mode == "trunk") { p.Tagged.Remove(id); p.Pvid = id; }
        else { p.Mode = "access"; p.Pvid = id; }
    }

    /// <summary>Bridging devices (switches, APs) at the far end of a port's cable, walking through patch panels and other pass-through ports.</summary>
    private IEnumerable<(RackDevice d, string port)> SwitchesBehind(RackDevice d, string port)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { d.Key + "|" + port };
        var queue = new Queue<(RackDevice, string, RackCable?)>();
        queue.Enqueue((d, port, null));
        while (queue.Count > 0)
        {
            var (cd, cp, from) = queue.Dequeue();
            foreach (var c in Cables.Where(c => c != from && c.Touches(cd, cp)))
            {
                bool fwd = cd.Is(c.FromDevice) && c.FromPort.Equals(cp, StringComparison.OrdinalIgnoreCase);
                var od = Placed.FirstOrDefault(x => x.Is(fwd ? c.ToDevice : c.FromDevice));
                var op = fwd ? c.ToPort : c.FromPort;
                if (od is null || op.Length == 0 || !seen.Add(od.Key + "|" + op)) continue;
                if (NetSim.Bridges(od)) { if (!NetSim.Routes(od)) yield return (od, op); }
                else if (Plan.Get(od.Key, op) is null) queue.Enqueue((od, op, c));   // patch panel jack: follow its other cable
            }
        }
    }

    /// <summary>"ether2-5, ether8, sfp1" / "2-5" → port names of the device. Throws FormatException with a readable message.</summary>
    public static List<string> ParsePorts(RackDevice d, string text)
    {
        var res = new List<string>();
        var toks = new List<string>();
        foreach (var raw in text.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            // "ether2 ether3" (spaces) but keep names with a space like "Port 1" / "Port 1-8"
            if (d.FindPort(raw) is null && raw.Contains(' ') && raw.Split(' ', StringSplitOptions.RemoveEmptyEntries) is var parts && parts.All(x => d.FindPort(x) is not null || x.Contains('-')))
                toks.AddRange(parts);
            else toks.Add(raw);
        }
        foreach (var raw in toks)
        {
            var tok = raw.Trim();
            var exact = d.FindPort(tok);
            if (exact is not null) { if (!res.Contains(exact.Name)) res.Add(exact.Name); continue; }
            var dash = tok.IndexOf('-', 1);
            if (dash > 0)
            {
                var (pa, na) = Services.PlanPrinter.SplitNum(tok[..dash]);
                var (pb, nb) = Services.PlanPrinter.SplitNum(tok[(dash + 1)..]);
                if (pb.Length == 0) pb = pa;
                if (na >= 0 && nb >= na && pa.Equals(pb, StringComparison.OrdinalIgnoreCase))
                {
                    var hit = d.Ports.Where(p => Services.PlanPrinter.SplitNum(p.Name) is var (pp, pnum) && pnum >= na && pnum <= nb &&
                                                 (pa.Length == 0 ? pp == Services.PlanPrinter.SplitNum(d.Ports.First(x => Services.PlanPrinter.SplitNum(x.Name).num >= 0).Name).pre : pp.Equals(pa, StringComparison.OrdinalIgnoreCase)))
                                     .Select(p => p.Name).ToList();
                    if (hit.Count > 0) { foreach (var h in hit) if (!res.Contains(h)) res.Add(h); continue; }
                }
            }
            else if (int.TryParse(tok, out var num))
            {
                var hit = d.Ports.FirstOrDefault(p => Services.PlanPrinter.SplitNum(p.Name).num == num);
                if (hit is not null) { if (!res.Contains(hit.Name)) res.Add(hit.Name); continue; }
            }
            throw new FormatException($"{d.Name} has no port \"{tok}\". Use its port names, like {string.Join(", ", d.Ports.Take(3).Select(p => p.Name))} or a range like {d.Ports.FirstOrDefault()?.Name}-{Services.PlanPrinter.SplitNum(d.Ports.Skip(3).FirstOrDefault()?.Name ?? "4").num}.");
        }
        return res;
    }

    /// <summary>PORTS column of a gateway VLAN row in Device config: the router ports that hand the VLAN out untagged.</summary>
    public string UntaggedPortsText(RackDevice d, int id) =>
        Services.PlanPrinter.Compact(d.Ports.Where(p => Plan.Get(d.Key, p.Name) is { } pp && pp.Mode != "off" && pp.Pvid == id).Select(p => p.Name).ToList());

    public void SetUntaggedPorts(RackDevice d, PlanVlan v, string text)
    {
        List<string> want;
        try { want = ParsePorts(d, text); }
        catch (FormatException e) { Status = e.Message; return; }
        foreach (var p in d.Ports)
        {
            var pp = Plan.Get(d.Key, p.Name);
            if (pp is null || pp.Pvid != v.Id || want.Contains(p.Name)) continue;
            if (pp.Mode == "access") Plan.Clear(d.Key, p.Name); else pp.Pvid = 1;   // back to the factory default
        }
        var notes = new List<string>();
        int behind = AssignVlanPorts(d, v.Id, want, false, true, notes);
        OnPlanEdited();
        Status = $"VLAN {v.Label} is untagged on {d.Name} {(want.Count > 0 ? Services.PlanPrinter.Compact(want) : "no ports")}" +
                 (behind > 0 ? $" and {behind} port{(behind == 1 ? "" : "s")} of the switch{(behind == 1 ? "" : "es")} behind" : "") + "." + (notes.Count > 0 ? " " + string.Join(" ", notes) : "");
    }
}
