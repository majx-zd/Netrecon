using System;
using System.Collections.Generic;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;

namespace NetReconDesk.ViewModels;

/// <summary>
/// Devices that older versions put in the rack as "switches" because of the maker of their network card. Their kind is corrected when the
/// rack is opened. Taking them out is the user's choice (one undo step, with a backup).
/// </summary>
public partial class RackViewModel
{
    [ObservableProperty] private bool _hasGuessed;
    [ObservableProperty] private string _guessedTitle = "";
    [ObservableProperty] private string _guessedText = "";
    [ObservableProperty] private string _guessedButton = "";

    /// <summary>Saved rack items say "switch" from the time the scan did. A model picked by hand always counts more than the scan.</summary>
    private void CorrectGuessedSwitches()
    {
        if (_scan is null || !_layout.Initialized) return;
        var byIp = _scan.Hosts.Where(h => h.Ip.Length > 0).GroupBy(h => h.Ip).ToDictionary(g => g.Key, g => g.First());
        var known = Devices.Where(d => d.Ip.Length > 0).GroupBy(d => d.Ip).ToDictionary(g => g.Key, g => g.First());
        RemoveGhostItems(known);
        foreach (var it in _layout.Items)
        {
            if (it.CatalogId.Length == 0 && it.Virtual.Length == 0 && it.Ip.Length > 0 && !it.Key.StartsWith("plan:") && it.Kind is "switch" or "router" or "ap" or "unknown" &&
                byIp.TryGetValue(it.Ip, out var sure) && !sure.TypeGuess && (sure.TypeSet || sure.Type is "router" or "switch" or "access-point") &&
                (sure.TypeSet || !known.TryGetValue(it.Ip, out var pop) || !pop.Exact) && RackDevice.RackKindOrNull(sure) is { } kind && kind != it.Kind)
            {
                it.Kind = kind;       // the model or the user tells what it is
                if (known.TryGetValue(it.Ip, out var k) && !k.Exact) k.Kind = kind;
                continue;
            }
            if (it.Kind != "switch" || it.CatalogId.Length > 0 || it.Virtual.Length > 0 || it.Ip.Length == 0 || it.Key.StartsWith("plan:")) continue;
            if (!byIp.TryGetValue(it.Ip, out var h) || h.Type is not ("unknown" or "camera/nvr" or "voip" or "access-point")) continue;
            if (known.TryGetValue(it.Ip, out var d) && d.Kind is not ("unknown" or "camera" or "nvr" or "voip" or "ap")) continue;   // a login or a neighbour list knows better
            it.Kind = d?.Kind ?? RackDevice.RackKindOf(h);
            it.PortCount = 0;     // the 8 ports were a placeholder
            it.Retyped = true;
        }
    }

    /// <summary>
    /// Scans read through a router listed up to hundreds of addresses that only the provider's router had answered for. Those never were
    /// devices, so they leave the rack too (they were hidden already). Cabled, named or kept ones stay.
    /// </summary>
    private void RemoveGhostItems(Dictionary<string, RackDevice> known)
    {
        if (_scan is not { Remote: true } scan) return;
        var there = scan.Hosts.Select(h => h.Ip).ToHashSet();
        var ghosts = _layout.Items.Where(it => it.Ip.Length > 0 && !there.Contains(it.Ip) && !known.ContainsKey(it.Ip) && !it.Key.StartsWith("plan:") && it.CatalogId.Length == 0 &&
                it.Virtual.Length == 0 && it.Kind is "unknown" or "switch" or "camera" && OnlyMakerKnown(it.Name, it.Ip, it.Model) && !IsKept(it.Key) &&
                !_layout.Cables.Any(c => c.FromDevice == it.Key || c.ToDevice == it.Key || c.FromDevice == it.Name || c.ToDevice == it.Name))
            .GroupBy(it => it.Model).Where(g => scan.GhostIps.Count > 0 ? g.Any(it => scan.GhostIps.Contains(it.Ip)) : g.Count() >= DeviceIdentity.GhostMin)
            .SelectMany(g => g).ToHashSet();
        if (ghosts.Count == 0) return;
        BackupLayout("clean-up");
        _layout.Items.RemoveAll(ghosts.Contains);
    }

    /// <summary>A cable drawn to a placeholder port keeps its port.</summary>
    private void KeepCabledPorts(RackDevice d)
    {
        foreach (var c in _cablesList)
        {
            if (d.Is(c.FromDevice) && c.FromPort.Length > 0 && d.FindPort(c.FromPort) is null) d.Ports.Add(new RackPort { Name = c.FromPort });
            if (d.Is(c.ToDevice) && c.ToPort.Length > 0 && d.FindPort(c.ToPort) is null) d.Ports.Add(new RackPort { Name = c.ToPort });
        }
    }

    /// <summary>The ones worth taking out: no access points or recorders (they are at home in a rack), nothing the user cabled.</summary>
    private List<RackDevice> GuessedList() =>
        Placed.Where(d => d.Retyped && !d.HasCatalog && !Unrecognised(d) && d.Kind is not ("ap" or "nvr") && !Cables.Any(c => d.Is(c.FromDevice) || d.Is(c.ToDevice))).ToList();

    private void RefreshGuessed()
    {
        var list = GuessedList();
        HasGuessed = list.Count > 0;
        if (list.Count == 0) return;
        string N(int n, string one, string many) => $"{n} {(n == 1 ? one : many)}";
        int cams = list.Count(d => d.Kind == "camera"), phones = list.Count(d => d.Kind == "voip"), unknown = list.Count - cams - phones;
        GuessedTitle = $"{N(list.Count, "device in this rack is not a proven switch", "devices in this rack are not proven switches")}";
        var parts = new[] { cams > 0 ? N(cams, "camera", "cameras") : "", phones > 0 ? N(phones, "phone", "phones") : "", unknown > 0 ? $"{unknown} not identified" : "" }.Where(s => s.Length > 0);
        var ips = list.Select(d => d.Ip).ToHashSet();
        var shared = _scan?.Hosts.Where(h => h.SharedMac > 0 && ips.Contains(h.Ip)).GroupBy(h => h.Mac.ToLowerInvariant()).OrderByDescending(g => g.Count()).ToList() ?? new();
        GuessedText = $"NetRecon called them switches only because of the maker of their network card, and drew 8 ports as a placeholder. Now: {string.Join(", ", parts)}. " +
            (shared.Count > 0 ? $"{shared.Sum(g => g.Count())} of them answer with only {N(shared.Count, "MAC address", "different MAC addresses")} ({string.Join(", ", shared.Take(3).Select(g => $"{g.Key.ToUpperInvariant()}: {g.Count()} addresses"))}), so they are probably not separate devices: a router or access point is answering for them. " : "") +
            "Taking them out removes them from this rack only. The rack is backed up first and Ctrl+Z brings them back. A real switch among them: right-click it, Set model.";
        GuessedButton = list.Count == 1 ? "Take it out of the rack" : $"Take {list.Count} out of the rack";
    }

    [RelayCommand]
    private void KeepGuessed()
    {
        foreach (var d in Placed) d.Retyped = false;
        Save();
        RefreshGuessed();
    }

    [RelayCommand]
    private void RemoveGuessed()
    {
        var gone = GuessedList();
        if (gone.Count == 0) { RefreshGuessed(); return; }
        Save();
        BackupLayout("clean-up");
        var from = gone.Select(d => d.Rack).ToHashSet();
        foreach (var d in gone) TakeOut(d);
        foreach (var d in Placed) d.Retyped = false;
        // racks that only held these
        int racks = 0;
        for (int r = RackNames.Count - 1; r > 0; r--)
        {
            if (!from.Contains(r) || Placed.Concat(_hidden).Any(d => d.Rack == r)) continue;
            RackNames = RackNames.Where((_, i) => i != r).ToList();
            foreach (var d in Placed.Concat(_hidden).Where(d => d.Rack > r)) d.Rack--;
            racks++;
        }
        SelectedPort = null;
        SelectedDevice = null;
        Save();
        LoadSockets();
        Status = $"Took {gone.Count} device{(gone.Count == 1 ? "" : "s")} out of the rack of {Site}" + (racks > 0 ? $" and closed {racks} empty rack{(racks == 1 ? "" : "s")}" : "") +
                 ". They are still in the device list. Ctrl+Z brings them back.";
    }
}
