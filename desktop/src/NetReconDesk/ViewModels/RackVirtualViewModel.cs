using System;
using System.Collections.Generic;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using NetReconDesk.Controls;
using NetReconDesk.Models;

namespace NetReconDesk.ViewModels;

/// <summary>
/// VMs and containers are not hardware, so the rack leaves them out until "VMs &amp; containers" is ticked. Hidden ones are only
/// set aside: their slot, cables and plan stay in the rack file. Ticked, those without a slot get a rack of their own.
/// </summary>
public partial class RackViewModel
{
    public const string VirtualRack = "VMs & containers";

    [ObservableProperty] private bool _showVirtual;
    [ObservableProperty] private string _virtualText = VirtualRack;

    /// <summary>Set aside, not in the rack: VMs, and devices nobody recognised (RackUnknownViewModel).</summary>
    private readonly List<RackDevice> _hidden = new();
    private readonly List<RackCable> _hiddenCables = new();
    /// <summary>IP → what the scan or a router's port tables say about it ("" = physical).</summary>
    private readonly Dictionary<string, string> _virtualByIp = new();

    private static bool IsVirtualRack(string name) => name.StartsWith(VirtualRack, StringComparison.Ordinal);

    private void StampVirtual()
    {
        _virtualByIp.Clear();
        foreach (var x in Devices.SelectMany(d => d.Ports).SelectMany(p => p.Devices))
            if (x.Ip.Length > 0 && VirtualMachines.FromMac(x.Mac) is { Length: > 0 } t) _virtualByIp[x.Ip] = t;
        if (_scan is not null)
            foreach (var h in _scan.Hosts.Where(h => h.Ip.Length > 0 && (h.Mac.Length > 0 || h.VirtualKind.Length > 0))) _virtualByIp[h.Ip] = h.VirtualKind;
        foreach (var d in Devices) d.Virtual = VirtualOf(d.Key, d.Ip);
    }

    /// <summary>The user's own mark, else what the network says, else what was known when it was last seen (VM switched off).</summary>
    private string VirtualOf(string key, string ip)
    {
        if (_layout.VirtualMarks.TryGetValue(key, out var mark))
            return !mark ? "" : ip.Length > 0 && _virtualByIp.GetValueOrDefault(ip) is { Length: > 0 } known ? known : "VM (marked by you)";
        if (ip.Length > 0 && _virtualByIp.TryGetValue(ip, out var t)) return t;
        return _layout.Items.FirstOrDefault(i => i.Key.Equals(key, StringComparison.OrdinalIgnoreCase))?.Virtual ?? "";
    }

    /// <summary>A virtual router the network runs on (gateway, serves a planned VLAN, or logged into) stays: without it the plan makes no sense.</summary>
    private bool InUseRouter(string kind, string ip, RackDevice? d) =>
        kind is "router" or "firewall" &&
        ((ip.Length > 0 && (_scan?.Gateways.Contains(ip) == true || _layout.Plan.Vlans.Any(v => v.Router == ip))) ||
         d is not null && (d.Exact || d.VendorInfo.Length > 0));

    private bool HidesVirtual(RackDevice d) => !ShowVirtual && d.Virtual.Length > 0 && !InUseRouter(d.Kind, d.Ip, d);
    private bool Hides(RackDevice d) => HidesVirtual(d) || HidesUnknown(d);

    /// <summary>Text for the status line when a hidden VM is added by hand, null when it may go in.</summary>
    private string? HiddenVirtualText(string key, string ip, string mac, string kind, string name)
    {
        if (ShowVirtual) return null;
        var v = VirtualOf(key, ip);
        if (v.Length == 0 && !_layout.VirtualMarks.ContainsKey(key)) v = VirtualMachines.FromMac(mac);
        return v.Length == 0 || InUseRouter(kind, ip, null) ? null
            : $"{name} is virtual ({v}), so the rack leaves it out. Tick \"{VirtualRack}\" above the rack to show it.";
    }

    /// <summary>After the rack was built from the file: sets VMs and unrecognised devices aside, or gives the ones shown again a valid slot.</summary>
    private void SplitHidden(List<RackDevice> placed)
    {
        _hidden.AddRange(placed.Where(Hides));
        placed.RemoveAll(_hidden.Contains);
        // shown ones whose slot was given away, or whose rack is gone. (The hidden ones don't hold a slot.)
        bool Homeless(RackDevice d) => d.Rack < 0 || d.Rack >= RackNames.Count || !RackPlacement.IsFree(placed, RackUnits, d.U, d.EffectiveHeight, d, d.Rack);
        foreach (var d in placed.Where(d => d.Virtual.Length > 0 || d.Rack < 0 || Unrecognised(d))) if (Homeless(d)) d.U = -1;
        // the "Unrecognised" rack closes: what the user kept from it moves to the normal racks
        if (!ShowUnknown) foreach (var d in placed.Where(d => d.Rack >= 0 && d.Rack < RackNames.Count && IsUnknownRack(RackNames[d.Rack]))) d.U = -1;
        foreach (var d in placed.Where(d => d.U < 0).ToList()) 
        {
            if (d.Virtual.Length > 0) PutInOwnRack(placed, d, VirtualRack);
            else if (Unrecognised(d)) PutInOwnRack(placed, d, UnknownRack);
            else PutInFreeSlot(placed, d);   // was unrecognised when it was set aside, and is known now
        }
        _hiddenCables.AddRange(_cablesList.Where(c => _hidden.Any(d => d.Is(c.FromDevice) || d.Is(c.ToDevice))));
        _cablesList.RemoveAll(_hiddenCables.Contains);

        // their own racks go too, unless something else was put in them; so do "Rack 7" and the like that held only unrecognised devices
        var emptied = _hidden.Where(d => !HidesVirtual(d)).Select(d => d.Rack).ToHashSet();
        var names = RackNames.ToList();
        for (int r = names.Count - 1; r >= 0 && names.Count > 1; r--)
        {
            if (placed.Any(d => d.Rack == r)) continue;
            bool own = !ShowVirtual && IsVirtualRack(names[r]) || !ShowUnknown && IsUnknownRack(names[r]);
            if (!own && !(emptied.Contains(r) && IsPlainRack(names[r]) && !_hidden.Any(d => d.Rack == r && HidesVirtual(d)))) continue;
            names.RemoveAt(r);
            foreach (var d in _hidden.Where(d => d.Rack == r)) d.Rack = -1;
            foreach (var d in placed.Concat(_hidden).Where(d => d.Rack > r)) d.Rack--;
        }
        if (names.Count != RackNames.Count) RackNames = names;
    }

    /// <summary>First free slot of the normal racks, else a new rack.</summary>
    private void PutInFreeSlot(List<RackDevice> placed, RackDevice d)
    {
        for (int r = 0; ; r++)
        {
            if (r == RackNames.Count) RackNames = RackNames.Append($"Rack {RackNames.Count + 1}").ToList();
            else if (IsVirtualRack(RackNames[r]) || IsUnknownRack(RackNames[r])) continue;
            if (d.EffectiveHeight > RackUnits) d.Height = RackUnits;
            for (int u = 0; u + d.EffectiveHeight <= RackUnits; u++)
                if (RackPlacement.IsFree(placed, RackUnits, u, d.EffectiveHeight, d, r)) { d.U = u; d.Rack = r; return; }
        }
    }

    private void PutInOwnRack(List<RackDevice> placed, RackDevice d, string rack)
    {
        for (int n = 1; n < 100; n++)
        {
            var name = n == 1 ? rack : $"{rack} {n}";
            int r = RackNames.IndexOf(name);
            if (r < 0) { RackNames = RackNames.Append(name).ToList(); r = RackNames.Count - 1; }
            for (int u = 0; u + d.EffectiveHeight <= RackUnits; u++)
                if (RackPlacement.IsFree(placed, RackUnits, u, d.EffectiveHeight, d, r)) { d.U = u; d.Rack = r; return; }
        }
    }

    /// <summary>Every VM and container of the site that has no slot yet goes into the VM rack. Returns how many.</summary>
    private int PlaceVirtual()
    {
        if (!ShowVirtual) return 0;
        int n = 0;
        foreach (var c in _allCandidates.Where(c => c.Virtual.Length > 0 && !c.InRack).OrderBy(c => RackDevice.NaturalKey(c.Ip)))
        {
            var dev = c.Populated ?? FindPopulated(c.Key, c.Ip, c.Name);
            if (dev is null || Placed.Contains(dev)) dev = new RackDevice { Name = c.DisplayName, Ip = c.Ip, Model = c.Model, Kind = c.Kind };
            if (dev.Ports.Count == 0) RackDevice.DefaultPorts(dev, 1);
            dev.Virtual = c.Virtual;
            dev.Height = 0;
            dev.U = -1;
            PutInOwnRack(Placed, dev, VirtualRack);
            if (dev.U < 0) continue;
            Placed.Add(dev);
            n++;
        }
        if (n > 0) OnRackLayoutChanged();
        return n;
    }

    partial void OnShowVirtualChanged(bool value)
    {
        if (_loadingLayout) return;
        RebuildRack();
        PlaceVirtual();
        int shown = Placed.Count(d => d.Virtual.Length > 0);
        Status = value
            ? shown == 0 ? "No VMs or containers were recognised on this network." : $"Showing {Count(shown)}. Wrong about one? Right-click it and choose \"This is a physical device\"."
            : $"VMs and containers are hidden. Their slots and cables are kept." +
              (shown > 0 ? $" Still shown because the network runs on {(shown == 1 ? "it" : "them")}: {string.Join(", ", Placed.Where(d => d.Virtual.Length > 0).Select(d => d.Name))}." : "");
    }

    private static string Count(int n) => $"{n} VM{(n == 1 ? "" : "s")} / container{(n == 1 ? "" : "s")}";

    /// <summary>Right-click in the rack: the scan was wrong about this device.</summary>
    public void MarkVirtual(RackDevice d, bool isVirtual)
    {
        var name = d.Name;
        _layout.VirtualMarks[d.Key] = isVirtual;
        RebuildRack();
        Status = isVirtual
            ? $"{name} is now treated as a VM / container" + (ShowVirtual ? "." : $" and hidden. Tick \"{VirtualRack}\" to see it.")
            : $"{name} is now treated as a physical device and always shown.";
    }

    private void RebuildRack()
    {
        Save();
        _importedLayout = _layout;
        _lastIssueTexts = null;   // the check compares with the rack before: nothing was changed by the user here
        ClearPath();
        SetDevices(Devices.ToList());
        if (SelectedDevice is { } s && _hidden.Contains(s)) { SelectedPort = null; SelectedDevice = null; }
    }

    private void RefreshVirtualText(int listed)
    {
        VirtualText = listed == 0 ? VirtualRack : $"{VirtualRack} ({listed})";
    }
}
