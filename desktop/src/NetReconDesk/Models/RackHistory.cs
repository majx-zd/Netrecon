using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace NetReconDesk.Models;

/// <summary>Undo / redo steps of one site's rack. A step is the whole rack and network plan as it was, so every kind of change can be taken back.</summary>
public sealed class RackHistory
{
    public const int MaxSteps = 100;
    /// <summary>Typing in the same field within this time is one step, not one per key.</summary>
    public static readonly TimeSpan TypingPause = TimeSpan.FromSeconds(2);

    private sealed record State(string Json, string Key);
    private sealed record Step(State Before, State After, string Text);

    private readonly List<Step> _undo = new();
    private readonly List<Step> _redo = new();
    private State _now = new("", "");
    private DateTime _lastTyped;

    public bool CanUndo => _undo.Count > 0;
    public bool CanRedo => _redo.Count > 0;
    public string UndoText => CanUndo ? _undo[^1].Text : "";
    public string RedoText => CanRedo ? _redo[^1].Text : "";

    public void Reset(RackLayout now)
    {
        _undo.Clear();
        _redo.Clear();
        _now = StateOf(now);
    }

    /// <summary>The rack changed without the user editing it (new scan data): not a step.</summary>
    public void Absorb(RackLayout now) => _now = StateOf(now);

    /// <param name="name">What the step is called ("" / null = worked out from the difference).</param>
    /// <summary>The user changed the rack. Returns false when nothing that counts is different.</summary>
    public bool Record(RackLayout layout, bool typing, DateTime time, string? name = null)
    {
        var old = _now;
        _now = StateOf(layout);
        if (_now.Key == old.Key) return false;
        var text = name is { Length: > 0 } ? name : Describe(Parse(old.Json), Parse(_now.Json));
        if (typing && CanUndo && !CanRedo && _undo[^1].Text == text && time - _lastTyped < TypingPause) _undo[^1] = _undo[^1] with { After = _now };
        else
        {
            _undo.Add(new Step(old, _now, text));
            if (_undo.Count > MaxSteps) _undo.RemoveAt(0);
        }
        _redo.Clear();
        _lastTyped = typing ? time : default;
        return true;
    }

    /// <summary>The rack to go back to and what is taken back, or null when there is nothing to undo.</summary>
    public (RackLayout Layout, string Text)? Undo() => Move(_undo, _redo, s => s.Before);
    public (RackLayout Layout, string Text)? Redo() => Move(_redo, _undo, s => s.After);

    private (RackLayout, string)? Move(List<Step> from, List<Step> to, Func<Step, State> target)
    {
        if (from.Count == 0) return null;
        var s = from[^1];
        from.RemoveAt(from.Count - 1);
        to.Add(s);
        _now = target(s);
        _lastTyped = default;
        return (Parse(_now.Json), s.Text);
    }

    private static RackLayout Parse(string json) => (json.Length > 0 ? JsonSerializer.Deserialize<RackLayout>(json) : null) ?? new RackLayout();

    /// <summary>Json is the full rack; Key leaves out what is not an edit: view settings, simulated leases, and empty entries made by looking at a device.</summary>
    private static State StateOf(RackLayout l)
    {
        var json = JsonSerializer.Serialize(l);
        var k = Parse(json);
        k.Initialized = true;
        k.ShowSuggested = true;
        k.CableColorMode = "";
        k.KeptForeign.Clear();
        k.DeviceOrder.Clear();
        foreach (var h in k.Plan.Hosts) h.LastLease = "";
        foreach (var d in k.Plan.Devices) d.LastLease = "";
        k.Plan.Devices.RemoveAll(IsUntouched);
        return new State(json, JsonSerializer.Serialize(k));
    }

    private static bool IsUntouched(DevicePlan d) => d.Ip.Length == 0 && d.IpMode == "static" && d.Interfaces.Count == 0 && d.Isp is null;

    // ------------------------------------------------------------------ what a step did

    private static string Same<T>(T x) => JsonSerializer.Serialize(x);
    private static string Quantity(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";

    /// <summary>What changed between two racks, as "move RB3011" or "connect RB3011 ether2 to SW-1 Port 1".</summary>
    public static string Describe(RackLayout a, RackLayout b)
    {
        var ia = Index(a);
        var ib = Index(b);
        string NameOf(string key) => (ib.GetValueOrDefault(key) ?? ia.GetValueOrDefault(key)) is { } i ? Label(i) : key.StartsWith("plan:") ? "a device" : key;
        string Names(List<string> keys) => keys.Count <= 2 ? string.Join(" and ", keys.Select(NameOf)) : $"{keys.Count} devices";

        var added = ib.Keys.Where(k => !ia.ContainsKey(k)).ToList();
        var removed = ia.Keys.Where(k => !ib.ContainsKey(k)).ToList();
        if (a.ShowVirtual != b.ShowVirtual) return (b.ShowVirtual ? "show" : "hide") + " VMs and containers";
        if (a.ShowUnknown != b.ShowUnknown) return (b.ShowUnknown ? "show" : "hide") + " unrecognised devices";
        if (added.Count > 0 && removed.Count > 0) return $"change the rack ({added.Count} added, {removed.Count} removed)";
        if (added.Count > 0) return "add " + Names(added);
        if (removed.Count > 0) return ib.Count == 0 && removed.Count > 1 ? "empty the rack" : "remove " + Names(removed);

        var marks = b.VirtualMarks.Where(m => !a.VirtualMarks.TryGetValue(m.Key, out var o) || o != m.Value).Select(m => m.Key).ToList();
        if (marks.Count > 0) return "mark " + Names(marks);
        if (b.KeptUnknown.Except(a.KeptUnknown).ToList() is { Count: > 0 } known) return "keep " + Names(known);
        // before "move": removing a rack renumbers the ones after it
        if (a.Racks.Count != b.Racks.Count) return b.Racks.Count > a.Racks.Count ? $"add {b.Racks[^1]}" : $"remove {a.Racks.FirstOrDefault(r => !b.Racks.Contains(r)) ?? "a rack"}";
        if (a.Units != b.Units) return $"rack height {b.Units}U";

        var both = ib.Keys.Where(ia.ContainsKey).ToList();
        var model = both.Where(k => ia[k].CatalogId != ib[k].CatalogId).ToList();
        if (model.Count > 0) return "change the model of " + Names(model);
        var ports = both.Where(k => ia[k].PortCount != ib[k].PortCount).ToList();
        if (ports.Count > 0) return "change the port count of " + Names(ports);
        var renamed = both.Where(k => ia[k].Name != ib[k].Name).ToList();
        if (renamed.Count == 1) return $"rename {Label(ia[renamed[0]])} to {Label(ib[renamed[0]])}";
        var sized = both.Where(k => ia[k].Height != ib[k].Height).ToList();
        if (sized.Count > 0) return "change the height of " + Names(sized);
        var moved = both.Where(k => ia[k].U != ib[k].U || ia[k].Rack != ib[k].Rack).ToList();
        if (moved.Count > 0) return "move " + Names(moved);

        if (Cables(a, b, NameOf) is { } cable) return cable;
        if (!a.Racks.SequenceEqual(b.Racks)) return "rename a rack";
        if (!a.HiddenSuggestions.SequenceEqual(b.HiddenSuggestions)) return "hide a suggested cable";
        return Plan(a.Plan, b.Plan, NameOf) ?? "change the rack";
    }

    private static Dictionary<string, RackItem> Index(RackLayout l) =>
        l.Items.GroupBy(i => i.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

    private static string Label(RackItem i) => i.Name.Length > 0 ? i.Name : i.Ip.Length > 0 ? i.Ip : "a device";

    private static string? Cables(RackLayout a, RackLayout b, Func<string, string> name)
    {
        static string Id(CableRecord c) => $"{c.FromDevice}|{c.FromPort}|{c.ToDevice}|{c.ToPort}";
        string Ends(CableRecord c) => $"{name(c.FromDevice)} {c.FromPort} {{0}} {name(c.ToDevice)} {c.ToPort}";
        var ca = a.Cables.GroupBy(Id).ToDictionary(g => g.Key, g => g.First());
        var cb = b.Cables.GroupBy(Id).ToDictionary(g => g.Key, g => g.First());
        var plugged = cb.Where(x => !ca.ContainsKey(x.Key)).Select(x => x.Value).ToList();
        var pulled = ca.Where(x => !cb.ContainsKey(x.Key)).Select(x => x.Value).ToList();
        if (plugged.Count == 1) return (pulled.Count == 0 ? "connect " : "re-plug ") + Ends(plugged[0]).Replace("{0}", "to");
        if (plugged.Count > 1) return "connect " + Quantity(plugged.Count, "cable", "cables");
        if (pulled.Count == 1) return "unplug " + Ends(pulled[0]).Replace("{0}", "from");
        if (pulled.Count > 1) return cb.Count == 0 ? "clear all cables" : "unplug " + Quantity(pulled.Count, "cable", "cables");
        var both = cb.Where(x => ca.ContainsKey(x.Key)).ToList();
        if (both.Any(x => ca[x.Key].Color != x.Value.Color)) return "change a cable's colour";
        var none = new CableInfo();
        var noted = both.Where(x => Same(ca[x.Key].Info ?? none) != Same(x.Value.Info ?? none)).ToList();
        if (noted.Count > 0)
        {
            bool Any(Func<CableInfo, object> f) => noted.Any(x => !f(ca[x.Key].Info ?? none).Equals(f(x.Value.Info ?? none)));
            var what = new[]
            {
                Any(i => i.Label) ? "label" : "", Any(i => i.Type) ? "type" : "", Any(i => i.Color) ? "colour" : "", Any(i => i.LengthM) ? "length" : "",
                Any(i => i.PanelPort) ? "patch panel port" : "", Any(i => i.Notes) ? "notes" : "",
            }.Where(w => w.Length > 0).ToList();
            return $"change the {(what.Count == 1 ? what[0] : "details")} of " + (noted.Count == 1 ? "cable " + Ends(noted[0].Value).Replace("{0}", "↔") : $"{noted.Count} cables");
        }
        if (both.Any(x => ca[x.Key].BendX != x.Value.BendX || ca[x.Key].BendY != x.Value.BendY)) return "change a cable's shape";
        return null;
    }

    private static string? Plan(NetworkPlan a, NetworkPlan b, Func<string, string> name)
    {
        var va = a.Vlans.Select(v => v.Id).ToHashSet();
        var vb = b.Vlans.Select(v => v.Id).ToHashSet();
        var plus = vb.Except(va).ToList();
        var minus = va.Except(vb).ToList();
        if (plus.Count > 0 && minus.Count == 0) return plus.Count == 1 ? $"add VLAN {plus[0]}" : $"add {plus.Count} VLANs";
        if (minus.Count > 0 && plus.Count == 0) return minus.Count == 1 ? $"remove VLAN {minus[0]}" : $"remove {minus.Count} VLANs";
        if (plus.Count > 0) return "change VLAN numbers";
        foreach (var v in b.Vlans)
            if (a.Vlans.FirstOrDefault(x => x.Id == v.Id) is { } o && Same(o) != Same(v)) return $"edit VLAN {v.Id}";

        // the ports that differ, by device and port
        string? Ports<T>(IEnumerable<T> xa, IEnumerable<T> xb, Func<T, (string dev, string port)> at, Func<T, string> value, string what)
        {
            var da = xa.GroupBy(at).ToDictionary(g => g.Key, g => value(g.First()));
            var db = xb.GroupBy(at).ToDictionary(g => g.Key, g => value(g.First()));
            var diff = da.Keys.Union(db.Keys).Where(k => da.GetValueOrDefault(k) != db.GetValueOrDefault(k)).ToList();
            if (diff.Count == 0) return null;
            return diff.Count == 1 ? $"{what} on {name(diff[0].dev)} {diff[0].port}"
                : diff.Select(d => d.dev).Distinct().Count() == 1 ? $"{what} on {diff.Count} ports of {name(diff[0].dev)}" : $"{what} on {diff.Count} ports";
        }
        if (Ports(a.Ports, b.Ports, p => (p.Device, p.Port), Same, "VLAN") is { } ports) return ports;
        if (Ports(a.Hosts, b.Hosts, p => (p.Device, p.Port), h => $"{h.Name}|{h.IpMode}|{h.Ip}|{h.ExpectVlan}", "host") is { } hosts) return hosts;
        if (Ports(a.PoeOff, b.PoeOff, p => (p.Device, p.Port), _ => "off", "PoE") is { } poe) return poe;

        static string Dev(DevicePlan? d) => d is null || IsUntouched(d) ? "" : $"{d.Ip}|{d.MgmtVlan}|{d.IpMode}|{Same(d.Interfaces)}|{Same(d.Isp)}";
        var devs = a.Devices.Concat(b.Devices).Select(d => d.Device).Distinct().Where(k => Dev(a.DevOrNull(k)) != Dev(b.DevOrNull(k))).ToList();
        if (devs.Count > 0) return devs.Count == 1 ? $"edit the configuration of {name(devs[0])}" : $"edit the configuration of {devs.Count} devices";
        return null;
    }
}
