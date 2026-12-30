using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;

namespace NetReconDesk.ViewModels;

/// <summary>Network plan → Device config: management IP, interfaces (WAN / LAN / mgmt), DHCP servers, internet connection.</summary>
public partial class RackViewModel
{
    public const int DeviceConfigTab = 2;
    public const int NetworkPlanBottomTab = 2;

    [ObservableProperty] private bool _hasDevConfig;
    [ObservableProperty] private string _devConfigTitle = "Click a device in the rack (or right-click it → Configure IPs, DHCP, WAN).";
    [ObservableProperty] private bool _devIsIsp;
    [ObservableProperty] private bool _devIsRouter;
    public string[] DevIpModes { get; } = { "Static", "DHCP" };
    [ObservableProperty] private string _devIpMode = "Static";
    [ObservableProperty] private string _devIp = "";
    [ObservableProperty] private int _devMgmtVlan = 1;
    [ObservableProperty] private string _devIpResult = "";
    public bool DevIpIsStatic => DevIpMode == "Static";
    public ObservableCollection<IfaceRow> IfaceRows { get; } = new();
    public ObservableCollection<VlanRow> GatewayRows { get; } = new();
    public ObservableCollection<string> DevicePortNames { get; } = new();
    [ObservableProperty] private string _wanStatus = "";
    [ObservableProperty] private Avalonia.Media.IBrush _wanStatusBrush = Avalonia.Media.Brushes.Gray;

    // internet connection (ISP device)
    public string[] IspModes { get; } = { "DHCP (router mode / CGNAT)", "Static public IP block", "PPPoE (bridge mode)" };
    [ObservableProperty] private string _ispMode = "DHCP (router mode / CGNAT)";
    [ObservableProperty] private string _ispSubnet = "";
    [ObservableProperty] private string _ispGateway = "";
    [ObservableProperty] private string _ispDns = "";
    [ObservableProperty] private string _ispPppoeUser = "";
    [ObservableProperty] private string _ispPublicIp = "";
    [ObservableProperty] private string _ispSpeed = "";
    [ObservableProperty] private bool _ispUp = true;
    [ObservableProperty] private string _ispType = "";
    public bool IspIsPppoe => IspMode.StartsWith("PPPoE");
    public bool IspHasSubnet => !IspIsPppoe;

    public ObservableCollection<DevInfoItem> DevInfo { get; } = new();

    /// <summary>Read-only facts for the pop-out window header.</summary>
    private void RefreshDevInfo(RackDevice d)
    {
        DevInfo.Clear();
        void Add(string k, string v, Avalonia.Media.Color? c = null) { if (v.Length > 0) DevInfo.Add(new DevInfoItem(k, v, c)); }
        var cm = DeviceCatalog.Get(d.CatalogId);
        Add("Model", cm is not null ? $"{cm.Vendor} {cm.Model}" : d.Model.Length > 0 ? d.Model : "(not set)");
        Add("Type", RackDevice.KindLabelOf(d.Kind));
        Add("Position", (RackNames.Count > 1 ? RackNames[Math.Clamp(d.Rack, 0, RackNames.Count - 1)] + ", " : "") + $"U{d.U + 1}, {d.EffectiveHeight}U");
        if (d.Ip.Length > 0) Add("Scanned IP", d.Ip);
        Add("Live data", d.VendorInfo);
        if (!d.Planned && d.Ip.Length > 0 && _firmware.Find(d.Ip, _scan?.Hosts.FirstOrDefault(h => h.Ip == d.Ip)?.Mac ?? "") is { } fw)
        {
            Add("Firmware", $"{fw.Text}  ({fw.SourceText})");
            if (fw.IsVulnerable)
                Add("Vulnerable", $"{fw.VulnTitle}. {fw.UpdateText}\n" + string.Join("\n", fw.Vulns.Select(v => $"{v.Cve} ({v.Severity}): {v.Title}")), Palette.Severity(fw.Severity));
            else Add("", fw.CheckedText);
        }
        var sim = Sim();
        var dp = Plan.DevOrNull(d.Key);
        if (d.Kind != "isp")
        {
            string mg = dp is null ? "" : dp.IpMode == "dhcp"
                ? "DHCP" + (sim.LeaseAt(d, NetSim.Cpu) is { } l && l.Ip.Length > 0 ? " → " + l.Ip : "")
                : dp.Ip;
            Add("Management", mg.Length > 0 ? mg + (dp is not null ? $"  (VLAN {dp.MgmtVlan})" : "") : "not planned");
        }
        var media = d.Ports.GroupBy(p => p.MediaLabel).Select(g => $"{g.Count()}× {g.Key}");
        Add("Ports", $"{d.Ports.Count}: " + string.Join(", ", media));
        var cabs = Cables.Where(c => d.Is(c.FromDevice) || d.Is(c.ToDevice)).ToList();
        var peers = cabs.Select(c => d.Is(c.FromDevice) ? c.ToDevice : c.FromDevice).Distinct()
            .Select(k => Placed.FirstOrDefault(x => x.Is(k))?.Name ?? k).ToList();
        Add("Cables", cabs.Count == 0 ? "none" : $"{cabs.Count} → " + string.Join(", ", peers));
        var vl = d.Ports.SelectMany(p => Plan.CarriedVlans(Plan.Effective(d.Key, p.Name))).Distinct().OrderBy(x => x).ToList();
        if (vl.Count > 0) Add("VLANs on ports", string.Join(", ", vl.Select(v => Plan.Vlan(v) is { } pv && pv.Name.Length > 0 ? $"{v} {pv.Name}" : v.ToString())));
        var routed = Plan.Vlans.Where(v => v.Router.Length > 0 && d.Is(v.Router)).ToList();
        if (routed.Count > 0) Add("Gateway for", string.Join(", ", routed.Select(v => $"{v.Id} ({v.Subnet}{(v.Dhcp ? ", DHCP" : "")})")));
        if (dp?.Interfaces.Count > 0) Add("Interfaces", string.Join(", ", dp.Interfaces.Select(f => $"{f.Role.ToUpperInvariant()} {f.Port} {f.Mode}")));
        if (d.Kind == "isp" && dp?.Isp is { } isp) Add("Line", (isp.Up ? "up" : "DOWN") + $", {isp.Mode}" + (isp.PublicIp.Length > 0 ? ", public " + isp.PublicIp : "") + (isp.Speed.Length > 0 ? ", " + isp.Speed : ""), isp.Up ? null : Palette.Red);
        var mine = PlanIssues.Where(i => i.Refs.Any(r => r.StartsWith(d.Key + "|"))).ToList();
        int err = mine.Count(i => i.Severity == "error"), warn = mine.Count(i => i.Severity == "warn");
        Add("Problems", err + warn == 0 ? "none" : $"{err} error(s), {warn} warning(s): " + string.Join("  ·  ", mine.Take(3).Select(i => i.Text)),
            err > 0 ? Palette.Red : warn > 0 ? Palette.Yellow : Palette.Green);
    }

    /// <summary>Device key → management IP text for the faceplates ("192.168.99.3", "DHCP 192.168.99.101", "static").</summary>
    [ObservableProperty] private Dictionary<string, string>? _deviceIps;

    private Dictionary<string, string> BuildDeviceIps(IEnumerable<NetSim.Lease> leases)
    {
        var res = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in Placed)
        {
            if (d.Kind is "patch" or "pdu") continue;
            var dp = Plan.DevOrNull(d.Key);
            if (dp is null) continue;
            if (d.Kind == "isp") { if (dp.Isp is { } isp) res[d.Key] = isp.Mode == "pppoe" ? "PPPoE" : isp.Gateway; continue; }
            var wan = Routes(d) ? Sim().Wans(d).FirstOrDefault(w => w.Ok) : null;
            var own = Routes(d) && dp.IpMode == "dhcp" ? Sim().RouterOwnIp(d) : "";
            string t = own.Length > 0 ? own : dp.IpMode == "dhcp"
                ? leases.FirstOrDefault(l => l.D == d && l.Port == NetSim.Cpu) is { } l && l.Ip.Length > 0 ? "DHCP " + l.Ip : "static"
                : dp.Ip;
            if (wan is not null) t = (t.Length > 0 ? t + "  ·  " : "") + "WAN " + wan.Ip;
            if (t.Length > 0) res[d.Key] = t;
        }
        return res;
    }

    private static bool Routes(RackDevice d) => NetSim.Routes(d);

    /// <summary>"deviceKey|port" → VLAN / subnet / IP text for the port and cable hover cards.</summary>
    [ObservableProperty] private Dictionary<string, string>? _portNet;

    private Dictionary<string, string> BuildPortNet(IReadOnlyList<NetSim.Lease> leases)
    {
        var sim = Sim();
        var wans = Placed.Where(NetSim.Routes).SelectMany(r => sim.Wans(r)).ToList();
        var res = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in Placed.Where(x => x.U >= 0))
            foreach (var p in d.Ports)
            {
                var t = sim.PortNetText(d, p.Name, wans);
                var a = AddressText(sim, d, p.Name, wans, leases);
                if (a.Length > 0) t = t.Length > 0 ? t + "\n" + a : a;
                if (t.Length > 0) res[d.Key + "|" + p.Name] = t;
            }
        return res;
    }

    /// <summary>
    /// The IP on a port: the device at the far end of its cable (and the device itself when this port is its uplink),
    /// with the VLAN it lands in and how it gets the address (DHCP lease, static, WAN client). When the scan saw a
    /// different real IP that doesn't fit the planned VLAN, says so (✖ = red line) and names the VLAN it does fit.
    /// </summary>
    private string AddressText(NetSim sim, RackDevice d, string port, List<NetSim.WanState> wans, IReadOnlyList<NetSim.Lease> leases)
    {
        var lines = new List<string>();
        string VName(int id) => Plan.Vlan(id) is { } v ? $"VLAN {v.Id}" + (v.Name.Length > 0 ? " " + v.Name : "") : $"VLAN {id}";
        PlanVlan? VlanOf(string ip) => Models.Ip4.TryParse(ip, out var n) ? Plan.Vlans.FirstOrDefault(v => Models.Ip4.TryCidr(v.Subnet, out var net, out var bits) && Models.Ip4.In(n, net, bits)) : null;

        void Of(RackDevice x, string xp, string who)
        {
            if (x.Kind is "patch" or "pdu" or "isp") return;
            var dp = Plan.DevOrNull(x.Key);
            string simIp = "";
            int vlan = 0;
            if (wans.FirstOrDefault(w => w.Router == x && w.Iface.Port.Equals(xp, StringComparison.OrdinalIgnoreCase)) is { } w)
            {
                var how = w.Iface.Mode switch { "static" => "static", "pppoe" => "PPPoE", "none" => "no address", _ => "DHCP client" };
                if (w.Ok) { simIp = w.Ip.Split('/')[0]; lines.Add($"{who}: WAN {how} → {simIp}" + (VlanOf(simIp) is { } wv ? $"   ({VName(wv.Id)})" : "")); }
                else lines.Add($"✖ {who}: WAN {how}, no address: {w.Problem}");
            }
            else if (Plan.RoutedIface(x.Key, xp) is { } rif)
            {
                if (rif.Mode == "static" && rif.Ip.Length > 0) { simIp = rif.Ip.Split('/')[0]; lines.Add($"{who}: routed port, static {rif.Ip}"); }
            }
            else if (leases.FirstOrDefault(l => l.D == x && l.Port == NetSim.Cpu) is { } ml && (ml.Uplink.Length == 0 || ml.Uplink.Equals(xp, StringComparison.OrdinalIgnoreCase)))
            {
                simIp = ml.Ip; vlan = ml.Vlan;
                lines.Add(ml.Ip.Length > 0 ? $"{who}: DHCP {ml.Ip}   ({VName(ml.Vlan)})" : $"✖ {who}: DHCP, no lease: {ml.Status}");
            }
            else if (dp is not null && dp.IpMode == "static" && dp.Ip.Length > 0 && !NetSim.Routes(x))   // a router's gateway address is already in the port line
            {
                simIp = dp.Ip.Split('/')[0]; vlan = dp.MgmtVlan;
                lines.Add($"{who}: static {dp.Ip}   ({VName(dp.MgmtVlan > 0 ? dp.MgmtVlan : 1)})");
            }
            else return;
            // the address the scan really saw
            var real = x.Ip;
            if (!Models.Ip4.TryParse(real, out _) || real == simIp) return;
            var planned = simIp.Length > 0 ? VlanOf(simIp) : vlan > 0 ? Plan.Vlan(vlan) : null;
            var fits = VlanOf(real);
            if (planned is not null && fits != planned && planned.Subnet.Length > 0)
                lines.Add($"✖ {who} really has {real} (from the scan)" + (fits is not null ? $", that is {VName(fits.Id)} {fits.Subnet}" : "") +
                          $", not {planned.Subnet}: the VLAN of this port in the plan doesn't match the network. Read config again, or set the right VLAN in VLAN plan.");
            else lines.Add($"{who} seen in the scan as {real}" + (fits is not null ? $"   ({VName(fits.Id)})" : ""));
        }

        if (sim.FarEnd(d, port) is { } fe)
        {
            var (x, xp) = fe;
            // through a patch panel jack to whatever is plugged into the other side
            if (x.Kind == "patch" && sim.FarEnd(x, xp) is { } fe2 && !(fe2.d == d)) (x, xp) = fe2;
            Of(x, xp, $"{x.Name} {xp}");
        }
        // this device's own address, when this port is how it reaches the network
        if (!NetSim.Routes(d) && leases.FirstOrDefault(l => l.D == d && l.Port == NetSim.Cpu) is { Uplink.Length: > 0 } own && own.Uplink.Equals(port, StringComparison.OrdinalIgnoreCase))
            Of(d, port, $"{d.Name} itself");
        else if (Plan.RoutedIface(d.Key, port) is { Role: "wan" } && wans.Any(w => w.Router == d && w.Iface.Port.Equals(port, StringComparison.OrdinalIgnoreCase)) && Models.Ip4.TryParse(d.Ip, out _))
        {
            var w = wans.First(w => w.Router == d && w.Iface.Port.Equals(port, StringComparison.OrdinalIgnoreCase));
            if (w.Ok && w.Ip.Split('/')[0] != d.Ip) Of(d, port, $"{d.Name} {port}");
        }
        return string.Join("\n", lines);
    }

    /// <summary>Devices nobody has given a management address yet get one: routers the gateway of the management VLAN, the rest DHCP.</summary>
    /// <summary>
    /// Nothing planned yet: simulate the factory network, VLAN 1 untagged everywhere, the first router is gateway and
    /// DHCP server (MikroTik default 192.168.88.0/24, others 192.168.10.0/24; never the internet box's range).
    /// </summary>
    public bool EnsureDefaultLan()
    {
        if (!Plan.AutoLan || Plan.Vlans.Any(v => v.Subnet.Length > 0 || v.Router.Length > 0)) return false;
        var router = Placed.Where(d => d.U >= 0 && NetSim.Routes(d)).OrderBy(d => d.Rack).ThenBy(d => d.U).FirstOrDefault();
        if (router is null) return false;
        var taken = Placed.Where(d => d.Kind == "isp").Select(d => Plan.DevOrNull(d.Key)?.Isp?.Subnet ?? "").ToList();
        var cands = (router.Model + router.Name).Contains("MikroTik", StringComparison.OrdinalIgnoreCase) || DeviceCatalog.Get(router.CatalogId)?.Vendor == "MikroTik"
            ? new[] { "192.168.88", "192.168.10", "10.10.10" } : new[] { "192.168.10", "192.168.88", "10.10.10" };
        var pre = cands.First(c => !taken.Any(t => t.StartsWith(c + ".")));
        var v1 = Plan.Vlan(1);
        if (v1 is null) { v1 = new PlanVlan { Id = 1, Color = Plan.NextColor() }; Plan.Vlans.Add(v1); }
        if (v1.Name.Length == 0 || v1.Name == "default") v1.Name = "LAN";
        v1.Subnet = pre + ".0/24"; v1.Gateway = pre + ".1"; v1.Router = router.Key; v1.Dhcp = true;
        Status = $"Simulating a default LAN: VLAN 1, {pre}.0/24, gateway and DHCP server {router.Name}. Change it in Network plan → VLANs & subnets.";
        return true;
    }

    /// <summary>A router cabled to an internet box gets a WAN (DHCP client + NAT) on that port automatically, so it picks up its IP from the ISP router.</summary>
    public int EnsureAutoWan()
    {
        int n = 0;
        var sim = Sim();
        foreach (var r in Placed.Where(d => d.U >= 0 && NetSim.Routes(d)))
        {
            var dp = Plan.DevOrNull(r.Key);
            // an automatic WAN whose cable to the internet box is gone is removed again
            if (dp is not null)
                n += dp.Interfaces.RemoveAll(i => i.Note.StartsWith("added automatically") &&
                                                  !(sim.FarEnd(r, i.Port) is { } ae && ae.d.Kind == "isp"));
            foreach (var p in r.Ports)
            {
                if (sim.FarEnd(r, p.Name) is not { } fe || fe.d.Kind != "isp") continue;
                if (fe.d.Ports.FirstOrDefault()?.Name == fe.port) continue;           // cabled to the line side: the check explains it
                if (Plan.RoutedIface(r.Key, p.Name) is not null || Plan.Get(r.Key, p.Name) is not null) continue;
                if (dp?.Interfaces.Any(i => i.Port.Equals(p.Name, StringComparison.OrdinalIgnoreCase)) == true) continue;
                var isp = Plan.DevOrNull(fe.d.Key)?.Isp ?? new IspPlan();
                dp ??= Plan.Dev(r.Key);
                dp.Interfaces.Add(new IfacePlan
                {
                    Role = "wan", Port = p.Name, Nat = true,
                    Mode = isp.Mode == "pppoe" ? "pppoe" : isp.Mode == "static" ? "static" : "dhcp",
                    PppoeUser = isp.Mode == "pppoe" ? isp.PppoeUser : "",
                    Note = "added automatically (cable to " + fe.d.Name + ")",
                });
                n++;
            }
        }
        return n;
    }

    public int EnsureMgmtAddresses()
    {
        bool created = EnsureDefaultLan();
        int autoWan = EnsureAutoWan();
        var vlans = Plan.Vlans.Where(v => Models.Ip4.TryCidr(v.Subnet, out _, out _)).ToList();
        if (vlans.Count == 0) return 0;
        var mg = vlans.FirstOrDefault(v => System.Text.RegularExpressions.Regex.IsMatch(v.Name, "mgmt|manag|admin", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                 ?? vlans.Where(v => v.Router.Length > 0).OrderBy(v => v.Id).FirstOrDefault() ?? vlans.OrderBy(v => v.Id).First();
        int n = 0;
        foreach (var d in Placed.Where(d => d.U >= 0 && d.Kind is not ("patch" or "pdu" or "isp")))
        {
            var dp = Plan.DevOrNull(d.Key);
            bool untouched = dp is null || (dp.Ip.Length == 0 && dp.IpMode != "dhcp");
            if (!untouched) continue;
            dp ??= Plan.Dev(d.Key);
            if (Plan.Vlan(dp.MgmtVlan) is null || dp.MgmtVlan == 1 && Plan.Vlan(1) is null) dp.MgmtVlan = mg.Id;
            var v = Plan.Vlan(dp.MgmtVlan) ?? mg;
            if (v.Router.Length > 0 && d.Is(v.Router) && v.Gateway.Length > 0) { dp.IpMode = "static"; dp.Ip = v.Gateway; }
            else dp.IpMode = "dhcp";
            n++;
        }
        return n + autoWan;
    }

    // internet box DHCP server
    [ObservableProperty] private bool _ispDhcp = true;
    [ObservableProperty] private string _ispPool = "";
    [ObservableProperty] private string _ispLease = "1d";
    partial void OnIspDhcpChanged(bool value) => IspEdited();
    partial void OnIspPoolChanged(string value) => IspEdited();
    partial void OnIspLeaseChanged(string value) => IspEdited();
    public bool IspIsDhcp => IspMode.StartsWith("DHCP");
    [ObservableProperty] private string _dhcpNote = "";

    // ---- port window (double-click a port)
    public ObservableCollection<DevInfoItem> PortInfo { get; } = new();
    [ObservableProperty] private string _portInfoTitle = "Port";

    public void RefreshPortInfo()
    {
        PortInfo.Clear();
        var d = SelectedDevice; var p = SelectedPort;
        if (d is null || p is null) { PortInfoTitle = "Port"; return; }
        PortInfoTitle = $"{d.Name}  {p.Name}";
        void Add(string k, string v, Avalonia.Media.Color? c = null) { if (v.Length > 0) PortInfo.Add(new DevInfoItem(k, v, c)); }
        string key(RackDevice x, string port) => x.Key + "|" + port;
        string dip = DeviceIps is not null && DeviceIps.TryGetValue(d.Key, out var di) ? di : d.Ip;
        Add("Device", $"{d.Name}   {RackDevice.KindLabelOf(d.Kind)}" + (dip.Length > 0 ? "   " + dip : ""));
        Add("Port", p.Name + (p.TypeText.Length > 0 ? "   " + p.TypeText : "") + (p.Disabled ? "   disabled" : p.Running == false ? "   link down" : ""));
        var cab = Cables.FirstOrDefault(c => c.Touches(d, p.Name));
        AddSpeed(d, p, cab, Add);
        if (p.Poe.StartsWith("out") && Plan.IsPoeOff(d.Key, p.Name)) Add("PoE", "turned OFF on this port", Palette.Red);
        if (PortNet is not null && PortNet.TryGetValue(key(d, p.Name), out var pn))
            Add("Network", pn.Replace("\n", "\n"), pn.Contains('✖') ? Palette.Red : Palette.Teal);
        if (cab is not null)
        {
            bool fromHere = d.Is(cab.FromDevice) && cab.FromPort.Equals(p.Name, StringComparison.OrdinalIgnoreCase);
            var od = fromHere ? cab.ToDevice : cab.FromDevice; var op = fromHere ? cab.ToPort : cab.FromPort;
            var other = Placed.FirstOrDefault(x => x.Is(od));
            string oip = other is not null && DeviceIps is not null && DeviceIps.TryGetValue(other.Key, out var oi) ? oi : other?.Ip ?? "";
            Add("Cable to", $"{other?.Name ?? od}  {op}" + (oip.Length > 0 ? "   " + oip : ""));
            Add("Cable", string.Join("\n", new[] { CableSchedule.Line(cab, Placed).Summary, cab.Info.Notes }.Where(x => x.Length > 0)));
            if (other is not null && other.Kind != "patch" && PortNet is not null && PortNet.TryGetValue(key(other, op), out var opn)) Add("Far end", opn, Palette.Teal);
            if (other is not null && PortLeases is not null && PortLeases.TryGetValue(key(other, op), out var fl))
                Add("Host behind", $"{(fl.Host.Name.Length > 0 ? fl.Host.Name : "Host")} (on {other.Name} {op})   {fl.IpText}   {(fl.Vlan > 0 ? "VLAN " + fl.Vlan : "")}   ({fl.ModeText})\n{fl.Status}" + (fl.Internet.Length > 0 ? "\n" + fl.Internet : ""),
                    fl.Severity == "ok" ? Palette.Green : fl.Severity == "warn" ? Palette.Yellow : Palette.Red);
        }
        else Add("Cable", "none");
        if (PortLeases is not null && PortLeases.TryGetValue(key(d, p.Name), out var l))
            Add("Host", $"{(l.Host.Name.Length > 0 ? l.Host.Name : "Host")}   {l.IpText}   {(l.Vlan > 0 ? "VLAN " + l.Vlan : "")}   ({l.ModeText})\n{l.Status}" + (l.Internet.Length > 0 ? "\n" + l.Internet : ""),
                l.Severity == "ok" ? Palette.Green : l.Severity == "warn" ? Palette.Yellow : Palette.Red);
        if (p.Devices.Count > 0)
            Add("Learned", string.Join("\n", p.Devices.Take(8).Select(x => $"{x.DisplayName}   {(x.Ip.Length > 0 ? x.Ip : "no IP")}   {x.Mac}{(x.Vlan.Length > 0 ? "   vlan " + x.Vlan : "")}")) + (p.Devices.Count > 8 ? $"\n+ {p.Devices.Count - 8} more" : ""));
        var mine = PlanIssues.Where(i => i.Refs.Any(r => r.Equals(key(d, p.Name), StringComparison.OrdinalIgnoreCase))).ToList();
        Add("Problems", mine.Count == 0 ? "none" : string.Join("\n", mine.Select(i => (i.Severity == "error" ? "✖ " : "▲ ") + i.Text + (i.Fix.Length > 0 ? "\n   How to fix: " + i.Fix : ""))),
            mine.Any(i => i.Severity == "error") ? Palette.Red : mine.Count > 0 ? Palette.Yellow : Palette.Green);
        var rif = Plan.RoutedIface(d.Key, p.Name);
        if (rif is not null) Add("Note", $"This port is the {rif.Role.ToUpperInvariant()} interface of {d.Name}: change its addressing with Device config (button below), not with the VLAN plan.", Palette.Yellow);
    }

    /// <summary>"Speed  100M (Fast Ethernet) · link with RB3011 ether2 runs at 100M (that port can do 1G)".</summary>
    private void AddSpeed(RackDevice d, RackPort p, RackCable? cab, Action<string, string, Avalonia.Media.Color?> add)
    {
        if (p.IsAir || p.EffectiveMedia is "pon" or "jack" or "coax") return;
        int me = p.RateMbps;
        if (me <= 0) return;
        bool guessed = p.Speed.Length == 0 && p.EffectiveMedia == "rj45";
        string text = $"{RackPort.FmtRate(me)}  ({RackPort.RateName(me)}{(guessed ? ", assumed: model not known" : " max")})";
        Avalonia.Media.Color? col = me >= 1000 ? Palette.Green : Palette.Yellow;
        if (cab is not null)
        {
            bool fromHere = d.Is(cab.FromDevice) && cab.FromPort.Equals(p.Name, StringComparison.OrdinalIgnoreCase);
            var od = fromHere ? cab.ToDevice : cab.FromDevice; var op = fromHere ? cab.ToPort : cab.FromPort;
            var other = Placed.FirstOrDefault(x => x.Is(od));
            var fp = other?.FindPort(op);
            int far = fp is null || fp.IsAir ? 0 : fp.RateMbps;
            if (other?.Kind == "patch") far = 0; // a patch jack is passive, it does not set the speed
            if (far > 0)
            {
                int link = Math.Min(me, far);
                text += $"\nlink to {other!.Name} {op} runs at {RackPort.FmtRate(link)}";
                if (far != me)
                {
                    text += $" ({op} can do {RackPort.FmtRate(far)}, this port {RackPort.FmtRate(me)})";
                    if (me < far)
                    {
                        var up = NetSim.FasterPorts(d, far, x => !x.Name.Equals(p.Name, StringComparison.OrdinalIgnoreCase));
                        text += up.Length > 0 ? $"\nfor {RackPort.FmtRate(far)} use a faster port of {d.Name}: {up}" : $"\n{d.Name} has no faster port";
                    }
                    col = Palette.Yellow;
                }
                else col = link >= 1000 ? Palette.Green : Palette.Yellow;
            }
        }
        if (p.Running == false) text += "\nlink is down";
        add("Speed", text, col);
    }

    private bool _devLoading;
    private RackDevice? _devLoaded;

    /// <summary>Right-click → Configure IPs, DHCP, WAN.</summary>
    public void ConfigureDevice(RackDevice d)
    {
        SelectedDevice = d;
        BottomTab = NetworkPlanBottomTab;
        PlanTab = DeviceConfigTab;
        LoadDeviceConfig(true);
    }

    private void LoadDeviceConfig(bool force)
    {
        var d = SelectedDevice;
        if (d is null || !Placed.Contains(d)) { HasDevConfig = false; _devLoaded = null; return; }
        if (!force && d == _devLoaded) { RefreshDevStatus(); return; }
        _devLoaded = d;
        _devLoading = true;
        try
        {
            HasDevConfig = true;
            DevIsIsp = d.Kind == "isp";
            DevIsRouter = NetSim.Routes(d);
            DevConfigTitle = $"{d.Name}   ·   {RackDevice.KindLabelOf(d.Kind)}   ·   {d.Model}";
            var dp = Plan.Dev(d.Key);
            DevIpMode = dp.IpMode == "dhcp" ? "DHCP" : "Static";
            DevIp = dp.Ip;
            DevMgmtVlan = dp.MgmtVlan;
            DevicePortNames.Clear();
            foreach (var p in d.Ports) DevicePortNames.Add(p.Name);
            IfaceRows.Clear();
            foreach (var f in dp.Interfaces) IfaceRows.Add(new IfaceRow(f, this));
            GatewayRows.Clear();
            foreach (var v in Plan.Vlans.Where(v => v.Router.Length > 0 && d.Is(v.Router)).OrderBy(v => v.Id)) GatewayRows.Add(new VlanRow(v, this, d));
            if (DevIsIsp)
            {
                var isp = dp.Isp ??= IspPlan.DefaultFor(d.Model);
                IspType = NetSim.IspTypeOf(d);
                IspMode = isp.Mode switch { "static" => IspModes[1], "pppoe" => IspModes[2], _ => IspModes[0] };
                IspSubnet = isp.Subnet; IspGateway = isp.Gateway; IspDns = isp.Dns; IspPppoeUser = isp.PppoeUser;
                IspPublicIp = isp.PublicIp; IspSpeed = isp.Speed; IspUp = isp.Up;
                IspDhcp = isp.Dhcp; IspLease = isp.LeaseTime; IspPool = isp.PoolStart.Length > 0 ? $"{isp.PoolStart} - {isp.PoolEnd}" : "";
            }
        }
        finally { _devLoading = false; }
        OnPropertyChanged(nameof(DevIpIsStatic)); OnPropertyChanged(nameof(IspIsPppoe)); OnPropertyChanged(nameof(IspHasSubnet)); OnPropertyChanged(nameof(IspIsDhcp));
        if (!DevIsRouter && !DevIsIsp)
        {
            var dpp = Plan.DevOrNull(d.Key);
            var servers = Plan.Vlans.Where(v => v.Dhcp && v.Router.Length > 0).Select(v => $"VLAN {v.Id} by {Placed.FirstOrDefault(x => x.Is(v.Router))?.Name ?? "?"}").ToList();
            DhcpNote = $"A {RackDevice.KindLabelOf(d.Kind).ToLowerInvariant()} does not hand out addresses here: DHCP comes from the gateway router of each VLAN" +
                       (servers.Count > 0 ? " (" + string.Join(", ", servers) + ")." : ". Pick a router under ROUTED BY in Network plan → VLANs & subnets.") +
                       " To run DHCP on this device instead, change its model to a router.";
        }
        else DhcpNote = "";
        RefreshDevStatus();
    }

    private void RefreshDevStatus()
    {
        var d = SelectedDevice;
        if (d is null || !Placed.Contains(d)) { DevInfo.Clear(); return; }
        RefreshDevInfo(d);
        RefreshPortInfo();
        var sim = Sim();
        var dp = Plan.DevOrNull(d.Key);
        DevIpResult = dp?.IpMode == "dhcp"
            ? sim.LeaseAt(d, NetSim.Cpu) is { } l ? $"{l.Icon} {(l.Ip.Length > 0 ? l.Ip + "  ·  " : "")}{l.Status}" : ""
            : "";
        if (NetSim.Routes(d))
        {
            var w = sim.Wans(d);
            WanStatus = w.Count == 0 ? "No WAN yet: + WAN, then cable that port to an internet connection (catalog → Internet)."
                : string.Join("\n", w.Select(x => x.Ok ? $"✔ {x.Name} online via {x.Isp?.Name}: {x.Ip}" : $"✖ {x.Name}: {x.Problem}.  Fix: {x.Fix}"));
            WanStatusBrush = Palette.Brush(w.Count > 0 && w.All(x => x.Ok) ? Palette.Green : w.Any(x => x.Ok) ? Palette.Yellow : w.Count == 0 ? Palette.Muted : Palette.Red);
        }
        else if (d.Kind == "isp")
        {
            var users = Placed.Where(NetSim.Routes).SelectMany(r => sim.Wans(r)).Where(x => x.Isp == d).ToList();
            WanStatus = users.Count == 0 ? $"Nothing is plugged in yet: cable a router's WAN port to a LAN port of {d.Name}."
                : string.Join("\n", users.Select(x => x.Ok ? $"✔ {x.Name} online: {x.Ip}" : $"✖ {x.Name}: {x.Problem}.  Fix: {x.Fix}"));
            WanStatusBrush = Palette.Brush(users.Count > 0 && users.All(x => x.Ok) ? Palette.Green : users.Count == 0 ? Palette.Muted : Palette.Red);
        }
        else WanStatus = "";
    }

    partial void OnDevIpModeChanged(string value) { OnPropertyChanged(nameof(DevIpIsStatic)); DevEdited(); }
    partial void OnDevIpChanged(string value) => DevEdited();
    partial void OnDevMgmtVlanChanged(int value) => DevEdited();

    private void DevEdited()
    {
        if (_devLoading || SelectedDevice is null) return;
        var dp = Plan.Dev(SelectedDevice.Key);
        dp.IpMode = DevIpMode == "DHCP" ? "dhcp" : "static";
        dp.Ip = DevIp.Trim();
        if (DevMgmtVlan > 0) dp.MgmtVlan = DevMgmtVlan;
        PlanEditedLight();
    }

    partial void OnIspModeChanged(string value) { OnPropertyChanged(nameof(IspIsPppoe)); OnPropertyChanged(nameof(IspHasSubnet)); OnPropertyChanged(nameof(IspIsDhcp)); IspEdited(); }
    partial void OnIspSubnetChanged(string value) => IspEdited();
    partial void OnIspGatewayChanged(string value) => IspEdited();
    partial void OnIspDnsChanged(string value) => IspEdited();
    partial void OnIspPppoeUserChanged(string value) => IspEdited();
    partial void OnIspPublicIpChanged(string value) => IspEdited();
    partial void OnIspSpeedChanged(string value) => IspEdited();
    partial void OnIspUpChanged(bool value) => IspEdited();

    private void IspEdited()
    {
        if (_devLoading || SelectedDevice is not { Kind: "isp" } d) return;
        var isp = Plan.Dev(d.Key).Isp ??= new IspPlan();
        isp.Mode = IspMode == IspModes[1] ? "static" : IspMode == IspModes[2] ? "pppoe" : "dhcp";
        isp.Subnet = IspSubnet.Trim(); isp.Gateway = IspGateway.Trim(); isp.Dns = IspDns.Trim(); isp.PppoeUser = IspPppoeUser.Trim();
        isp.PublicIp = IspPublicIp.Trim(); isp.Speed = IspSpeed.Trim(); isp.Up = IspUp;
        isp.Dhcp = IspDhcp; isp.LeaseTime = IspLease.Trim();
        var pr = IspPool.Split(new[] { '-', '–' }, 2, StringSplitOptions.TrimEntries);
        isp.PoolStart = pr.Length > 0 ? pr[0] : ""; isp.PoolEnd = pr.Length > 1 ? pr[1] : "";
        PlanEditedLight();
    }

    /// <summary>Saves, re-checks and redraws without rebuilding the editors (keeps focus in text boxes).</summary>
    public void PlanEditedLight()
    {
        Save(typing: true);
        RefreshPlanLight();
        ConfigText = SelectedDevice is { } d && Placed.Contains(d) ? Sim().Config(d) : ConfigText;
        RefreshDevStatus();
    }

    [RelayCommand]
    private void AddWan()
    {
        if (SelectedDevice is not { } d) return;
        var dp = Plan.Dev(d.Key);
        // first port that has no cable to the LAN and no VLAN plan; MikroTik convention: ether1
        var port = d.Ports.FirstOrDefault(p => dp.Interfaces.All(i => i.Port != p.Name) && Plan.Get(d.Key, p.Name) is null && !p.IsAir)?.Name ?? "";
        var f = new IfacePlan { Role = "wan", Port = port, Mode = "dhcp", Nat = true };
        dp.Interfaces.Add(f);
        IfaceRows.Add(new IfaceRow(f, this));
        PlanEditedLight();
    }

    [RelayCommand]
    private void AddIface()
    {
        if (SelectedDevice is not { } d) return;
        var f = new IfacePlan { Role = "lan", Port = d.Ports.FirstOrDefault()?.Name ?? "", Mode = "static", Nat = false };
        Plan.Dev(d.Key).Interfaces.Add(f);
        IfaceRows.Add(new IfaceRow(f, this));
        PlanEditedLight();
    }

    public void RemoveIface(IfaceRow row)
    {
        if (SelectedDevice is not { } d) return;
        Plan.Dev(d.Key).Interfaces.Remove(row.Model);
        IfaceRows.Remove(row);
        PlanEditedLight();
    }

    [RelayCommand]
    private void MakeGatewayFor(int vlanId)
    {
        if (SelectedDevice is not { } d || Plan.Vlan(vlanId) is not { } v) return;
        v.Router = d.Key;
        if (v.Gateway.Length == 0 && Models.Ip4.TryCidr(v.Subnet, out var net, out _)) v.Gateway = Models.Ip4.Str(net + 1);
        OnPlanEdited();
        LoadDeviceConfig(true);
    }

    public ObservableCollection<int> UnroutedVlans { get; } = new();
    [ObservableProperty] private int _routeVlanPick;

    [RelayCommand]
    private void RouteVlanHere()
    {
        if (RouteVlanPick > 0) MakeGatewayFor(RouteVlanPick);
    }

    [RelayCommand]
    private void InternetTest()
    {
        if (TestFrom is null) return;
        var port = TestFromPort == ItselfLabel || TestFromPort is null ? NetSim.Cpu : TestFromPort;
        var r = Sim().InternetTest(TestFrom, port);
        TestOk = r.Ok;
        TestSummary = r.Summary;
        TestDetails = string.Join("\n", r.Lines);
        PathCables = r.Cables;
        PathPorts = r.Ports;
    }
}

/// <summary>One IP interface row in Device config.</summary>
public sealed partial class IfaceRow : ObservableObject
{
    private readonly RackViewModel _vm;
    private readonly bool _loading;
    public IfacePlan Model { get; }
    public static string[] Roles { get; } = { "WAN", "LAN", "Mgmt", "Other" };
    public static string[] Modes { get; } = { "DHCP client", "Static", "PPPoE", "None" };
    public List<string> Ports { get; }

    public IfaceRow(IfacePlan f, RackViewModel vm)
    {
        Model = f; _vm = vm;
        Ports = vm.DevicePortNames.ToList();
        _loading = true;
        Role = f.Role switch { "wan" => "WAN", "mgmt" => "Mgmt", "other" => "Other", _ => "LAN" };
        Port = f.Port; VlanText = f.Vlan > 0 ? f.Vlan.ToString() : "";
        Mode = f.Mode switch { "static" => "Static", "pppoe" => "PPPoE", "none" => "None", _ => "DHCP client" };
        Ip = f.Ip; Gateway = f.Gateway; Dns = f.Dns; PppoeUser = f.PppoeUser; Nat = f.Nat; Note = f.Note;
        _loading = false;
    }

    [ObservableProperty] private string _role = "WAN";
    [ObservableProperty] private string? _port;
    [ObservableProperty] private string _vlanText = "";
    [ObservableProperty] private string _mode = "DHCP client";
    [ObservableProperty] private string _ip = "";
    [ObservableProperty] private string _gateway = "";
    [ObservableProperty] private string _dns = "";
    [ObservableProperty] private string _pppoeUser = "";
    [ObservableProperty] private bool _nat;
    [ObservableProperty] private string _note = "";
    public bool IsStatic => Mode == "Static";
    public bool IsPppoe => Mode == "PPPoE";
    public bool IsWan => Role == "WAN";

    partial void OnRoleChanged(string value) { OnPropertyChanged(nameof(IsWan)); Push(); }
    partial void OnPortChanged(string? value)
    {
        // a ComboBox whose list is being replaced reports null: keep the planned port
        if (value is null && !_loading && Model.Port.Length > 0) return;
        Push();
    }
    partial void OnVlanTextChanged(string value) => Push();
    partial void OnModeChanged(string value) { OnPropertyChanged(nameof(IsStatic)); OnPropertyChanged(nameof(IsPppoe)); Push(); }
    partial void OnIpChanged(string value) => Push();
    partial void OnGatewayChanged(string value) => Push();
    partial void OnDnsChanged(string value) => Push();
    partial void OnPppoeUserChanged(string value) => Push();
    partial void OnNatChanged(bool value) => Push();
    partial void OnNoteChanged(string value) => Push();

    private void Push()
    {
        if (_loading) return;
        Model.Role = Role.ToLowerInvariant();
        Model.Port = Port ?? "";
        Model.Vlan = int.TryParse(VlanText, out var v) && v is > 0 and < 4095 ? v : 0;
        Model.Mode = Mode switch { "Static" => "static", "PPPoE" => "pppoe", "None" => "none", _ => "dhcp" };
        Model.Ip = Ip.Trim(); Model.Gateway = Gateway.Trim(); Model.Dns = Dns.Trim(); Model.PppoeUser = PppoeUser.Trim();
        Model.Nat = Nat; Model.Note = Note.Trim();
        _vm.PlanEditedLight();
        _vm.SuggestVlanFromIface(Model);
    }

    [RelayCommand] private void Remove() => _vm.RemoveIface(this);
}

public sealed record DevInfoItem(string Label, string Value, Avalonia.Media.Color? Color)
{
    public Avalonia.Media.IBrush Brush => Palette.Brush(Color ?? Palette.Ink);
}
