using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

/// <summary>
/// "Snap to rack": puts the devices tight under each other from the top, closes racks that stay empty, and fits the view.
/// The order of the devices, the cables and the plan are not touched. One undo step.
/// </summary>
public partial class RackViewModel
{
    /// <summary>The racks are resized to fit the visible area.</summary>
    [ObservableProperty] private bool _fitView = AppState.Settings.RackFitView;
    /// <summary>Close the gap after every device that is added or removed.</summary>
    [ObservableProperty] private bool _autoSnap = AppState.Settings.RackAutoSnap;
    /// <summary>Scan &amp; Populate aligns the devices when it added any.</summary>
    [ObservableProperty] private bool _populateSnap = true;

    partial void OnFitViewChanged(bool value) { AppState.Settings.RackFitView = value; AppState.Settings.Save(); }
    partial void OnAutoSnapChanged(bool value)
    {
        AppState.Settings.RackAutoSnap = value;
        AppState.Settings.Save();
        if (value && CloseGaps() > 0) OnRackLayoutChanged();
    }

    private static readonly Regex PlainRack = new(@"^Rack \d+$");
    /// <summary>"Rack 3" is a name the app gave. Racks the user named, and the ones for APs, VMs and unrecognised devices, stay what they are.</summary>
    private static bool IsPlainRack(string name) => PlainRack.IsMatch(name);

    [RelayCommand]
    private void SnapToRack()
    {
        FitView = true;
        if (Placed.Count == 0) { Status = "The rack is empty."; return; }
        CommitStep();   // edits made just before are their own step
        var (moved, closed) = SnapDevices();
        if (moved + closed > 0)
        {
            OnRackLayoutChanged();
            CommitStep("snap to rack");
        }
        Status = (moved + closed == 0 ? "Everything already sits tight in the rack" : $"Aligned {moved} device{(moved == 1 ? "" : "s")}" +
                 (closed > 0 ? $" and closed {closed} empty rack{(closed == 1 ? "" : "s")}" : "")) +
                 ". The view fits the rack." + (moved + closed > 0 ? " Ctrl+Z puts the devices back." : "");
    }

    /// <summary>Only inside each rack: nothing changes rack.</summary>
    [RelayCommand]
    private void SnapInsideRacks()
    {
        CommitStep();
        int n = CloseGaps();
        if (n > 0) { OnRackLayoutChanged(); CommitStep("close the gaps in the rack"); }
        Status = n == 0 ? "There are no gaps between the devices." : $"Moved {n} device{(n == 1 ? "" : "s")} up to close the gaps. Ctrl+Z puts them back.";
    }

    private static List<RackDevice> InRackOrder(IEnumerable<RackDevice> list) => list.Where(d => d.U >= 0).OrderBy(d => d.Rack).ThenBy(d => d.U).ToList();

    private int CloseGaps()
    {
        int moved = 0;
        foreach (var g in InRackOrder(Placed).GroupBy(d => d.Rack))
        {
            int u = 0;
            foreach (var d in g)
            {
                if (d.U != u) { d.U = u; moved++; }
                u += d.EffectiveHeight;
            }
        }
        return moved;
    }

    /// <summary>After an add or remove, when Auto-snap is on. The caller saves.</summary>
    private void SnapIfAuto() { if (AutoSnap) CloseGaps(); }

    /// <summary>Fills the plain racks one after the other, closes the gaps in all others, and drops plain racks with nothing left in them.</summary>
    private (int moved, int closed) SnapDevices()
    {
        var before = Placed.ToDictionary(d => d, d => (rack: RackNames.ElementAtOrDefault(d.Rack) ?? "", d.U));
        CloseGaps();

        var plain = Enumerable.Range(0, RackNames.Count).Where(r => IsPlainRack(RackNames[r])).ToList();
        var pool = InRackOrder(Placed.Where(d => plain.Contains(d.Rack)));
        int slot = 0, u = 0;
        for (int i = 0; i < pool.Count; i++)
        {
            var d = pool[i];
            int need = d.EffectiveHeight;
            // a patch panel stays with the switch under it
            if (d.Kind == "patch" && i + 1 < pool.Count && pool[i + 1].Kind is "switch" or "poe" && need + pool[i + 1].EffectiveHeight <= RackUnits) need += pool[i + 1].EffectiveHeight;
            if (u + need > RackUnits && u > 0 && slot + 1 < plain.Count) { slot++; u = 0; }
            if (u + d.EffectiveHeight > RackUnits)   // keeping pairs together used up the last rack
            {
                RackNames = RackNames.Append("Rack 0").ToList();   // gets its number below
                plain.Add(RackNames.Count - 1);
                slot++; u = 0;
            }
            d.Rack = plain[slot];
            d.U = u;
            u += d.EffectiveHeight;
        }

        // racks without devices go (one always stays), the plain ones are numbered again from 1
        var used = Placed.Select(d => d.Rack).ToHashSet();
        var keep = Enumerable.Range(0, RackNames.Count).Where(r => used.Contains(r) || !IsPlainRack(RackNames[r])).ToList();
        if (keep.Count == 0) keep.Add(0);
        int closed = RackNames.Count - keep.Count, no = 0;
        var plainSet = plain.ToHashSet();
        foreach (var h in _hidden) h.Rack = plainSet.Contains(h.Rack) ? -1 : keep.IndexOf(h.Rack);   // -1: gets a new slot when shown again
        foreach (var d in Placed) d.Rack = keep.IndexOf(d.Rack);
        var names = keep.Select(r => plainSet.Contains(r) ? $"Rack {++no}" : RackNames[r]).ToList();
        if (!names.SequenceEqual(RackNames)) RackNames = names;
        return (Placed.Count(d => before[d].U != d.U || before[d].rack != RackNames[d.Rack]), System.Math.Max(0, closed));
    }
}
