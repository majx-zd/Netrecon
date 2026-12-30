using System;
using System.Collections.Generic;
using System.Linq;

namespace NetReconDesk.Models;

/// <summary>
/// Fix Issues: carries out the "How to fix" of the plan problems that have one clear answer. It changes the rack and the
/// plan only, never a real device. Every fix is tried and checked: it stays when its problem is gone and no other error
/// came instead, else it is taken back. What needs knowledge the rack doesn't have (which port a device is really
/// plugged into, an ISP account, ...) is left and listed.
/// </summary>
public sealed class PlanFixer
{
    private readonly List<RackDevice> _devs;
    private readonly List<RackCable> _cables;
    private readonly IReadOnlyCollection<RackCable> _hiddenCables;
    private readonly HashSet<string> _dismissed;
    private readonly NetworkPlan _plan;
    private readonly Func<string, IspPlan, RackDevice?> _addBox;
    private readonly Action<RackDevice> _removeBox;

    /// <summary>What was done, one line each.</summary>
    public List<string> Fixed { get; } = new();
    /// <summary>What is still wrong, similar problems on one line.</summary>
    public List<string> Left { get; } = new();
    public int ErrorsBefore { get; private set; }
    public int WarningsBefore { get; private set; }
    public int Errors { get; private set; }
    public int Warnings { get; private set; }

    /// <param name="devices">Devices in the rack.</param>
    /// <param name="cables">The user's cables; fixes add to this list.</param>
    /// <param name="hiddenCables">Cables of devices that are not shown (VMs): their ports are taken.</param>
    /// <param name="dismissed">RackCable.Id of the suggestions the user hid.</param>
    /// <param name="addBox">Puts an internet box of a catalog model with this hand-over in the rack; null = not possible.</param>
    /// <param name="removeBox">Takes that box out again.</param>
    public PlanFixer(List<RackDevice> devices, List<RackCable> cables, NetworkPlan plan, IReadOnlyCollection<RackCable> hiddenCables,
                     IEnumerable<string> dismissed, Func<string, IspPlan, RackDevice?> addBox, Action<RackDevice> removeBox)
    {
        _devs = devices; _cables = cables; _plan = plan; _hiddenCables = hiddenCables;
        _dismissed = new HashSet<string>(dismissed, StringComparer.OrdinalIgnoreCase);
        _addBox = addBox; _removeBox = removeBox;
    }

    private List<PlanIssue> _issues = new();
    /// <summary>Problems that were tried and why they stay (by text).</summary>
    private readonly Dictionary<string, string> _why = new();
    private readonly HashSet<string> _tried = new();

    private NetSim Sim() => new(_devs, _cables, _plan);
    private static (int e, int w) Count(List<PlanIssue> l) => (l.Count(i => i.Severity == "error"), l.Count(i => i.Severity == "warn"));

    public void Run()
    {
        _issues = Sim().Check();
        (ErrorsBefore, WarningsBefore) = Count(_issues);
        KnownCables();
        // a fix can bring the next problem of a chain to light (the switch behind the switch), so go round until nothing moves
        bool moved = true;
        for (int round = 0; moved && round < 200; round++)
        {
            moved = false;
            foreach (var i in _issues.Where(i => i.Code.Length > 0 && !_tried.Contains(i.Text)).ToList())
            {
                _tried.Add(i.Text);
                if (!Fix(i)) continue;
                moved = true;
                break;      // the list is a new one now
            }
        }
        (Errors, Warnings) = Count(_issues);
        ListLeft();
    }

    private bool Fix(PlanIssue i) => i.Code switch
    {
        "native" => FixNative(i),
        "tagged" => FixTagged(i),
        "wan-cable" => FixWan(i),
        "no-nat" => FixNat(i),
        "vlan-unknown" => FixUnknownVlan(i),
        _ => false,
    };

    // ------------------------------------------------------------------ trying and taking back

    private readonly List<Action> _undo = new();
    private void TakeBack() { for (int i = _undo.Count - 1; i >= 0; i--) _undo[i](); _undo.Clear(); }

    /// <summary>Checks the rack as it is now against the problem. Good = the problem is gone and there are not more errors than before.</summary>
    private (bool good, List<PlanIssue> issues) Judge(PlanIssue target)
    {
        var now = Sim().Check();
        var (e0, w0) = Count(_issues); var (e, w) = Count(now);
        return (now.All(i => i.Text != target.Text) && (e < e0 || e == e0 && (target.Severity == "error" || w < w0)), now);
    }

    /// <summary>Keeps the change when it is good, else takes it back.</summary>
    private bool Keep(PlanIssue target, string done)
    {
        var (good, now) = Judge(target);
        if (!good) { TakeBack(); return false; }
        _undo.Clear();
        _issues = now;
        Fixed.Add(done);
        return true;
    }

    private void Port(RackDevice d, string port, Action<PortPlan> change)
    {
        var old = _plan.Get(d.Key, port);
        var next = old is null ? new PortPlan { Device = d.Key, Port = port }
            : new PortPlan { Device = old.Device, Port = old.Port, Mode = old.Mode, Pvid = old.Pvid, Tagged = old.Tagged.ToList(), AllTagged = old.AllTagged };
        if (old is null && d.Kind == "ptp") { next.Mode = "trunk"; next.AllTagged = true; }   // an antenna passes everything until told otherwise
        change(next);
        int at = old is null ? -1 : _plan.Ports.IndexOf(old);
        if (at >= 0) _plan.Ports[at] = next; else _plan.Ports.Add(next);
        _undo.Add(() => { int k = _plan.Ports.IndexOf(next); if (k < 0) return; if (old is null) _plan.Ports.RemoveAt(k); else _plan.Ports[k] = old; });
    }

    private void Plug(RackDevice a, string pa, RackDevice b, string pb)
    {
        var c = new RackCable { FromDevice = a.Key, FromPort = pa, ToDevice = b.Key, ToPort = pb, Manual = true, ColorIndex = _cables.Count };
        _cables.Add(c);
        _undo.Add(() => _cables.Remove(c));
    }

    private bool Taken(RackDevice d, string port) => _cables.Any(c => c.Touches(d, port)) || _hiddenCables.Any(c => c.Touches(d, port));
    /// <summary>Cables the scan data points to, without the ones the user hid.</summary>
    private List<RackCable> Suggestions() => RackCable.DeriveCables(_devs).Where(s => !_dismissed.Contains(s.Id)).ToList();
    private RackDevice? Device(string key) => _devs.FirstOrDefault(d => d.Is(key));

    // ------------------------------------------------------------------ cables the scan is sure about

    /// <summary>
    /// A device without a cable is plugged in where the scan saw it: a switch port on which it is the only device, seen
    /// that way on one port only. A port with several devices behind it says nothing about the cable, so it is left.
    /// </summary>
    private void KnownCables()
    {
        var bare = _issues.Where(i => i.Code == "no-cable" && i.Device is not null).Select(i => i.Device!).ToHashSet();
        if (bare.Count == 0) return;
        var seen = Suggestions();
        var sure = new List<(RackDevice sw, RackPort port, RackDevice dev, string back)>();
        foreach (var s in seen)
        {
            if (Device(s.FromDevice) is not { } a || Device(s.ToDevice) is not { } b || a.FindPort(s.FromPort) is not { } p) continue;
            if (p.Devices.Count == 1 && NetSim.Bridges(a)) sure.Add((a, p, b, s.ToPort));
        }
        var names = new List<string>();
        foreach (var g in sure.Where(x => bare.Contains(x.dev)).GroupBy(x => x.dev))
        {
            if (g.Count() != 1) continue;
            var (sw, port, dev, back) = g.First();
            if (Taken(sw, port.Name) || _plan.RoutedIface(sw.Key, port.Name) is not null) continue;
            if (back.Length == 0) back = Nic(dev);
            if (back.Length == 0 || Taken(dev, back) || _plan.RoutedIface(dev.Key, back) is not null) continue;
            Plug(sw, port.Name, dev, back);
            names.Add($"{dev.Name} to {sw.Name} {port.Name}");
        }
        if (names.Count == 0) return;
        var now = Sim().Check();
        if (Count(now).e > Count(_issues).e) { TakeBack(); return; }
        _undo.Clear();
        _issues = now;
        Fixed.Add(names.Count == 1 ? $"Connected {names[0]}, the port where the scan saw it"
            : $"Connected {names.Count} devices to the switch port where the scan saw them: {Some(names)}");
    }

    /// <summary>The device's own network port: the one that takes PoE, else its first copper port that doesn't feed others.</summary>
    private string Nic(RackDevice d)
    {
        var free = d.Ports.Where(p => !p.IsAir && p.EffectiveMedia is not ("pon" or "coax" or "jack") && !p.Poe.StartsWith("out") && !Taken(d, p.Name)).ToList();
        return (free.FirstOrDefault(p => p.Poe == "in") ?? free.FirstOrDefault(p => !p.IsCage) ?? free.FirstOrDefault())?.Name ?? "";
    }

    // ------------------------------------------------------------------ VLANs on a cable

    /// <summary>
    /// Untagged VLAN differs on the two ends. The end somebody configured (or that was read from the device) counts, the
    /// other one follows. With both configured, the direction that leaves fewer problems wins.
    /// </summary>
    private bool FixNative(PlanIssue i)
    {
        var c = i.Cable!;
        if (Device(c.FromDevice) is not { } a || Device(c.ToDevice) is not { } b) return false;
        var pa = _plan.Get(a.Key, c.FromPort); var pb = _plan.Get(b.Key, c.ToPort);
        int va = pa?.Pvid ?? 1, vb = pb?.Pvid ?? 1;
        // (device to change, port, its VLAN now, the VLAN it gets)
        var ways = new List<(RackDevice d, string port, int from, int to)>();
        if (va > 0 && (pa is not null || pb is null)) ways.Add((b, c.ToPort, vb, va));
        if (vb > 0 && (pb is not null || pa is null)) ways.Add((a, c.FromPort, va, vb));
        if (ways.Count == 0) ways.Add(va > 0 ? (b, c.ToPort, vb, va) : (a, c.FromPort, va, vb));

        Action? best = null; string text = ""; (int e, int w, int size) score = default;
        foreach (var (d, port, from, to) in ways)
        {
            void One() => Port(d, port, p => { p.Pvid = to; p.Tagged.Remove(to); });
            // its management address came in over this cable: it moves along
            bool gateway = _plan.Vlans.Any(v => v.Router.Length > 0 && d.Is(v.Router));
            var dp = _plan.DevOrNull(d.Key);
            bool mgmt = !gateway && dp is { IpMode: "dhcp" } && dp.MgmtVlan == from && from > 0;
            void Mgmt() { int old = dp!.MgmtVlan; dp.MgmtVlan = to; _undo.Add(() => dp.MgmtVlan = old); }
            // nobody configured the device: it passes the VLAN on to all its ports, like out of the box
            bool raw = !gateway && !_plan.Ports.Any(p => p.Device == d.Key);
            void All()
            {
                foreach (var p in d.Ports.Where(p => _plan.Get(d.Key, p.Name) is null && _plan.RoutedIface(d.Key, p.Name) is null).ToList())
                    Port(d, p.Name, x => x.Pvid = to);
                if (mgmt) Mgmt();
            }
            string at = $"{d.Name} {port}: untagged VLAN {(from > 0 ? from.ToString() : "none")} → {to}, the same as the other end";
            var tries = new List<(Action act, string text, int size)> { (One, at, 1) };
            if (mgmt) tries.Add((() => { One(); Mgmt(); }, at + "; its management address moved to that VLAN too", 2));
            if (raw) tries.Add((All, $"{d.Name}: all its ports set to VLAN {to}, which arrives on {port}", 3));
            foreach (var (act, t, size) in tries)
            {
                act();
                var (good, now) = Judge(i);
                TakeBack();
                var (e, w) = Count(now);
                if (good && (best is null || (e, w, size).CompareTo(score) < 0)) { best = act; text = t; score = (e, w, size); }
            }
        }
        if (best is null) { _why[i.Text] = "matching the VLAN on both ends would cause another error"; return false; }
        best();
        return Keep(i, text);
    }

    /// <summary>A VLAN is tagged on one end only: tag it on the other end too.</summary>
    private bool FixTagged(PlanIssue i)
    {
        var c = i.Cable!;
        if (Device(c.FromDevice) is not { } a || Device(c.ToDevice) is not { } b) return false;
        var pa = _plan.Effective(a.Key, c.FromPort); var pb = _plan.Effective(b.Key, c.ToPort);
        var known = _plan.Vlans.Select(v => v.Id).ToHashSet();
        List<int> Tags(PortPlan p) => _plan.CarriedVlans(p).Where(v => _plan.Tags(p, v) && known.Contains(v)).ToList();
        var ta = Tags(pa); var tb = Tags(pb);
        foreach (var (d, port, miss) in new[] { (b, c.ToPort, ta.Except(tb).ToList()), (a, c.FromPort, tb.Except(ta).ToList()) })
        {
            if (miss.Count == 0) continue;
            // the untagged VLAN of that end can't be tagged there as well: the ends don't agree on it
            if (miss.Contains(_plan.Effective(d.Key, port).Pvid)) { _why[i.Text] = "one end sends the VLAN tagged, the other untagged"; continue; }
            Port(d, port, p => { p.Mode = "trunk"; p.Tagged = p.Tagged.Union(miss).OrderBy(x => x).ToList(); });
            if (Keep(i, $"{d.Name} {port}: added tagged VLAN {string.Join(", ", miss.OrderBy(x => x))}, the same as the other end")) return true;
        }
        return false;
    }

    private bool FixUnknownVlan(PlanIssue i)
    {
        if (i.Vlan is < 1 or > 4094 || _plan.Vlan(i.Vlan) is not null) return false;
        var v = new PlanVlan { Id = i.Vlan, Color = _plan.NextColor() };
        _plan.Vlans.Add(v);
        _undo.Add(() => _plan.Vlans.Remove(v));
        return Keep(i, $"Added VLAN {i.Vlan} to the VLAN list (its ports use it). It has no subnet yet");
    }

    // ------------------------------------------------------------------ internet

    public const string FiberBox = "Fiber (GPON ONT)", LeasedBox = "Leased line / Ethernet hand-off";

    /// <summary>The WAN port has no cable: to an internet box that hands over what the WAN expects, or to a new one.</summary>
    private bool FixWan(PlanIssue i)
    {
        var r = i.Wan!.Router; var f = i.Wan.Iface;
        if (r.FindPort(f.Port) is null || Taken(r, f.Port)) return false;
        // this router's WAN sits in a network another router here serves: it hangs behind that one, not on the internet
        var own = f.Mode == "static" && f.Ip.Length > 0 ? f.Ip.Split('/')[0] : r.Ip;
        if (Ip4.TryParse(own, out var ip) && _plan.Vlans.FirstOrDefault(v => v.Router.Length > 0 && !r.Is(v.Router) && Device(v.Router) is not null &&
                Ip4.TryCidr(v.Subnet, out var n, out var bits) && Ip4.In(ip, n, bits)) is { } up)
        {
            _why[i.Text] = $"{own} is in VLAN {up.Label} of {Device(up.Router)!.Name}, so this router belongs behind it: draw the cable to the port it is really plugged into";
            return false;
        }
        if (Suggestions().FirstOrDefault(s => s.Touches(r, f.Port)) is { } seen)
        {
            var other = Device(r.Is(seen.FromDevice) ? seen.ToDevice : seen.FromDevice);
            _why[i.Text] = $"the scan saw {other?.Name ?? "another device"} on this port: keep that suggested cable if it is right";
            return false;
        }
        bool Online() => Sim().Wans(r).Any(w => w.Ok && w.Iface == f);
        string to = $"Connected {r.Name} {f.Port} (WAN) to ";
        var give = HandOver(f);
        var boxes = _devs.Where(d => d.Kind == "isp" && d.U >= 0).OrderBy(d => d.Rack == r.Rack ? 0 : 1)
            .Select(d => (box: d, port: (d.Ports.Count > 1 ? d.Ports.Skip(1) : d.Ports).FirstOrDefault(p => !Taken(d, p.Name))?.Name ?? ""))
            .Where(x => x.port.Length > 0).ToList();
        // a box that already gives what this WAN is set to
        foreach (var (box, port) in boxes)
        {
            Plug(r, f.Port, box, port);
            if (!Online()) { TakeBack(); continue; }
            if (Keep(i, to + $"{box.Name} {port}")) return true;
        }
        // a box nothing uses yet: it hands over what the WAN is set to
        foreach (var (box, port) in boxes.Where(x => !x.box.Ports.Any(p => Taken(x.box, p.Name))))
        {
            var dp = _plan.Dev(box.Key);
            var old = dp.Isp;
            dp.Isp = give;
            _undo.Add(() => dp.Isp = old);
            Plug(r, f.Port, box, port);
            if (Keep(i, to + $"{box.Name} {port} and set that box to {GiveText(give)}, like the WAN")) return true;
        }
        if (_addBox(f.Mode == "static" ? LeasedBox : FiberBox, give) is not { } nb) { _why[i.Text] = "there is no room for an internet box in the rack"; return false; }
        _undo.Add(() => _removeBox(nb));
        var np = nb.Ports.Skip(1).First().Name;
        Plug(r, f.Port, nb, np);
        if (Keep(i, $"Added the internet box \"{nb.Name}\" ({GiveText(give)}). " + to + $"its {np} port. The box type is a guess: right-click it to pick yours")) return true;
        _why[i.Text] = "an internet box on that port would cause another error";
        return false;
    }

    private static string GiveText(IspPlan p) => p.Mode switch { "static" => $"static public block {p.Subnet}", "pppoe" => "PPPoE", _ => $"DHCP, {p.Subnet}" };

    /// <summary>What the provider's box has to give for this WAN as it is set up.</summary>
    private IspPlan HandOver(IfacePlan f)
    {
        if (f.Mode == "pppoe") return new IspPlan { Mode = "pppoe", Subnet = "", Gateway = "", PppoeUser = f.PppoeUser, PublicIp = "dynamic" };
        if (f.Mode == "static")
        {
            var p = IspPlan.DefaultFor(LeasedBox);
            p.Speed = "";
            if (Ip4.TryHostCidr(f.Ip, out var ip, out var bits) && bits is >= 8 and <= 30) { p.Subnet = $"{Ip4.Str(ip & Ip4.Mask(bits))}/{bits}"; p.Gateway = f.Gateway; }
            return p;
        }
        // home-gateway range that is not one of the plan's own networks
        var used = _plan.Vlans.Where(v => Ip4.TryCidr(v.Subnet, out _, out _)).Select(v => { Ip4.TryCidr(v.Subnet, out var n, out var b); return (n, b); }).ToList();
        var pre = new[] { "192.168.1", "192.168.0", "192.168.2", "192.168.100", "192.168.254", "10.0.0", "172.31.255" }.FirstOrDefault(x =>
        {
            Ip4.TryCidr(x + ".0/24", out var n, out _);
            return used.All(u => { int m = Math.Min(u.b, 24); return (u.n & Ip4.Mask(m)) != (n & Ip4.Mask(m)); });
        }) ?? "192.168.1";
        return new IspPlan { Mode = "dhcp", Subnet = pre + ".0/24", Gateway = pre + ".1" };
    }

    private bool FixNat(PlanIssue i)
    {
        if (_plan.Vlan(i.Vlan) is not { } v || Device(v.Router) is not { } r || Sim().Wans(r).FirstOrDefault(w => w.Ok) is not { } wan) return false;
        wan.Iface.Nat = true;
        _undo.Add(() => wan.Iface.Nat = false);
        return Keep(i, $"{wan.Name}: turned on NAT, so the private addresses get out");
    }

    // ------------------------------------------------------------------ what is left

    private static string Some(List<string> names, int max = 6) => string.Join(", ", names.Take(max)) + (names.Count > max ? $" and {names.Count - max} more" : "");

    private void ListLeft()
    {
        const int max = 12;
        var open = _issues.Where(i => i.Severity is "error" or "warn").ToList();
        var bareDevs = open.Where(i => i.Code == "no-cable").Select(i => i.Device!).ToList();
        var bare = bareDevs.Select(d => d.Name).ToList();
        int maybe = bare.Count == 0 ? 0 : Suggestions().Where(s => s.ToPort.Length > 0).SelectMany(s => new[] { Device(s.FromDevice), Device(s.ToDevice) }).Distinct().Count(d => d is not null && bareDevs.Contains(d));
        if (bare.Count > 0)
            Left.Add((bare.Count == 1 ? "1 device has" : $"{bare.Count} devices have") + " no cable in the rack, and the scan doesn't show for certain which port " + (bare.Count == 1 ? "it is" : "they are") +
                     $" plugged into: {Some(bare)}. Draw their cables, or log in to the switches (Vendor logins) so NetRecon can read the ports" +
                     (maybe > 0 ? $". {maybe} of them {(maybe == 1 ? "has" : "have")} a dashed suggested cable that is not certain: check those and press Keep suggested" : ""));
        // the same problem of several devices on one line
        var lines = open.Where(i => i.Code != "no-cable").GroupBy(i => i.Device is { } d ? i.Text.Replace(d.Name + " (management IP): ", "").Replace(d.Name, "the device") : i.Text).Select(g =>
        {
            var first = g.First();
            if (g.Count() > 1) return $"{g.Count()} devices, {g.Key}: {Some(g.Select(x => x.Device!.Name).ToList())}";
            return first.Text + (_why.TryGetValue(first.Text, out var why) ? $" ({why})" : "");
        }).ToList();
        Left.AddRange(lines.Take(max));
        if (lines.Count > max) Left.Add($"and {lines.Count - max} more, see the list below");
    }
}
