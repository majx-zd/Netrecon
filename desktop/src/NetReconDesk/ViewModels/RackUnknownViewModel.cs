using System;
using System.Collections.Generic;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;

namespace NetReconDesk.ViewModels;

/// <summary>
/// Devices nobody recognised (all that is known is an address and the maker of the network card) stay out of the rack until the
/// "Show unrecognised" button is on. They are set aside like VMs; shown, they stand in racks of their own.
/// </summary>
public partial class RackViewModel
{
    public const string UnknownRack = "Unrecognised";

    [ObservableProperty] private bool _showUnknown;
    [ObservableProperty] private bool _hasUnknown;
    [ObservableProperty] private string _unknownText = "Show unrecognised";

    private static bool IsUnknownRack(string name) => name.StartsWith(UnknownRack, StringComparison.Ordinal);

    /// <summary>The user put it in the rack by hand or said "I know this device".</summary>
    private bool IsKept(string key) => _layout.KeptUnknown.Contains(key, StringComparer.OrdinalIgnoreCase);

    private bool Unrecognised(RackDevice d) =>
        !d.Planned && !d.Exact && !d.HasCatalog && d.Kind != "isp" && d.Virtual.Length == 0 && !IsKept(d.Key) &&
        (d.Kind == "unknown" || d.Kind == "switch" && OnlyMakerKnown(d.Name, d.Ip, d.Model) && !SwitchProof(d));

    private bool Unrecognised(RackCandidate c) =>
        c.Populated is { } d ? Unrecognised(d) : Unrecognised(new RackDevice { Name = c.Name, Ip = c.Ip, Model = c.Model, Kind = c.Kind, Virtual = c.Virtual });

    /// <summary>No name and no model: "192.168.108.12, Cisco Systems, Inc".</summary>
    private static bool OnlyMakerKnown(string name, string ip, string model) =>
        (name.Length == 0 || name == ip || System.Net.IPAddress.TryParse(name, out _)) &&
        (model.Length == 0 || DeviceTyping.IsNetVendor(model) && !model.Any(char.IsDigit) && DeviceTyping.FromText(model) is null);

    /// <summary>Its own port tables, a login, or something the scan saw it do say that it is a switch.</summary>
    private bool SwitchProof(RackDevice d) =>
        d.Ports.Any(p => p.Devices.Any(x => x.Source != "scan (inferred)")) ||
        _scan?.Hosts.FirstOrDefault(h => d.Ip.Length > 0 && h.Ip == d.Ip) is { Type: "switch" } h && !DeviceTyping.OnlyWeakSigns(h);

    /// <summary>One with a cable is somewhere real, so it stays.</summary>
    private bool HidesUnknown(RackDevice d) =>
        !ShowUnknown && Unrecognised(d) && !_cablesList.Any(c => d.Is(c.FromDevice) || d.Is(c.ToDevice));

    private void RefreshUnknown()
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in Placed.Concat(_hidden)) { d.Unrecognised = Unrecognised(d); if (d.Unrecognised) keys.Add(d.Key); }
        foreach (var c in _allCandidates) if (Unrecognised(c)) keys.Add(c.Key);
        HasUnknown = keys.Count > 0 || ShowUnknown;
        UnknownText = (ShowUnknown ? "Hide unrecognised" : "Show unrecognised") + $" ({keys.Count})";
    }

    /// <summary>Every unrecognised device of the site that has no slot yet goes into racks of its own. Returns how many.</summary>
    private int PlaceUnknown()
    {
        if (!ShowUnknown) return 0;
        int n = 0;
        foreach (var c in _allCandidates.Where(c => !c.InRack && Unrecognised(c)).OrderBy(c => RackDevice.NaturalKey(c.Ip)).ToList())
        {
            var dev = c.Populated ?? FindPopulated(c.Key, c.Ip, c.Name);
            if (dev is null || Placed.Contains(dev)) dev = new RackDevice { Name = c.DisplayName, Ip = c.Ip, Model = c.Model, Kind = c.Kind };
            if (dev.Ports.Count == 0) RackDevice.DefaultPorts(dev);
            dev.Height = 0;
            dev.U = -1;
            PutInOwnRack(Placed, dev, UnknownRack);
            if (dev.U < 0) continue;
            Placed.Add(dev);
            n++;
        }
        if (n > 0) OnRackLayoutChanged();
        return n;
    }

    partial void OnShowUnknownChanged(bool value)
    {
        if (_loadingLayout) return;
        RebuildRack();
        PlaceUnknown();
        RefreshUnknown();
        int shown = Placed.Count(d => d.Unrecognised), cabled = value ? 0 : shown;
        static string N(int n) => $"{n} unrecognised device{(n == 1 ? "" : "s")}";
        Status = value
            ? shown == 0 ? "Every device of this site is recognised." : $"Showing {N(shown)}. Know one? Right-click it: Set model, or \"I know this device, keep it\"."
            : $"Unrecognised devices are hidden from the rack. They are still in the device list below." + (cabled > 0 ? $" {N(cabled)} with a cable stay{(cabled == 1 ? "s" : "")}." : "");
    }

    /// <summary>Right-click in the rack: this one is no stranger.</summary>
    public void KeepUnknown(RackDevice d)
    {
        if (!IsKept(d.Key)) _layout.KeptUnknown.Add(d.Key);
        OnRackLayoutChanged();
        Status = $"{d.Name} stays in the rack, also when unrecognised devices are hidden.";
    }
}
