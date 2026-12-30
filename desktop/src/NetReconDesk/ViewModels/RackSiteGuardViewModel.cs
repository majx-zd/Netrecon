using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>A rack device whose address does not belong to the site's networks.</summary>
public sealed partial class ForeignRow : ObservableObject
{
    public ForeignRow(RackDevice d) { Device = d; }
    public RackDevice Device { get; }
    [ObservableProperty] private bool _remove = true;
    public string Text => Device.Name == Device.Ip || Device.Name.Length == 0 ? Device.Ip : $"{Device.Name} ({Device.Ip})";
}

/// <summary>Keeps sites apart: a router of another site is not read into this rack, and leftovers of other sites can be cleaned out.</summary>
public partial class RackViewModel
{
    public ObservableCollection<ForeignRow> Foreign { get; } = new();
    [ObservableProperty] private bool _hasForeign;
    [ObservableProperty] private string _foreignTitle = "";

    /// <summary>Show the site again from disk (e.g. after a login was moved to another site).</summary>
    public void ReloadSite()
    {
        OnPropertyChanged(nameof(VendorLoginCount));
        LoadSockets();
    }

    /// <summary>The other site this router address belongs to, or null when it can be used here.</summary>
    private string? OtherSiteOf(string host)
    {
        if (host.Length == 0) return null;
        var owners = VendorService.Store.Accounts.Where(a => !a.IsSnmp && a.Host.Equals(host, StringComparison.OrdinalIgnoreCase)).ToList();
        if (owners.Any(a => a.NetSite.Length > 0 && VendorService.ForSite(a, Site))) return null;
        var other = owners.FirstOrDefault(a => a.NetSite.Length > 0);
        if (other is null) return null;
        var nets = LocalNets();
        return nets.Count > 0 && InNets(host, nets) ? null : other.NetSite;   // same private range at two customers: fine
    }

    private string OtherSiteText(string host, string owner) =>
        $"{host} is the login of site {owner}, and it is not in the networks of {Site}. Pick {owner} in the site list next to Scan & Populate to read it, so its devices don't end up in {Site}.";

    private string UnassignedText()
    {
        var list = VendorService.Unassigned(Site);
        return list.Count == 0 ? "" :
            $"Not read because no site is set: {string.Join(", ", list.Select(a => a.DisplayName))}. Open Vendor logins, click the login and pick its site.";
    }

    /// <summary>Finds devices in the rack whose IP is in none of the site's networks (scan, own router logins).</summary>
    private void CheckForeign()
    {
        Foreign.Clear();
        var nets = LocalNets();
        if (_scan is not null && nets.Count > 0 && Site.Length > 0)
        {
            var own = _scan.Hosts.Where(h => !h.IsVpnPeer).Select(h => h.Ip).Concat(_scan.Gateways).ToHashSet();
            void Net(string cidr) { if (Models.Ip4.TryHostCidr(cidr, out var ip, out var bits)) nets.Add((ip & Models.Ip4.Mask(bits), Models.Ip4.Mask(bits))); }
            void Router(JsonObject mt)
            {
                own.Add(mt["_host"]?.ToString() ?? "");
                foreach (var a in (mt["addresses"] as JsonArray ?? new()).OfType<JsonObject>()) Net(a["address"]?.ToString() ?? "");
            }
            foreach (var p in VendorService.LoadCache(Site))      // only this site's logins
            {
                foreach (var d in p.Devices) own.Add(d.Ip);
                foreach (var v in p.Vlans) Net(v.Subnet);
                try { if (p.MikrotikJson.Length > 0 && JsonNode.Parse(p.MikrotikJson) is JsonObject mt) Router(mt); } catch { }
            }
            if (ReadMtCache() is { } cached && InNets(cached["_host"]?.ToString() ?? "", nets)) Router(cached);
            foreach (var d in Placed.Where(d => !d.Planned && d.Kind != "isp" && Ip4(d.Ip) != 0 && !own.Contains(d.Ip) && !_layout.KeptForeign.Contains(d.Ip) && !InNets(d.Ip, nets))
                                    .OrderBy(d => RackDevice.NaturalKey(d.Ip)))
                Foreign.Add(new ForeignRow(d));
        }
        HasForeign = Foreign.Count > 0;
        ForeignTitle = $"{Foreign.Count} device{(Foreign.Count == 1 ? "" : "s")} in this rack do{(Foreign.Count == 1 ? "es" : "")} not seem to belong to {Site}";
    }

    private JsonObject? ReadMtCache()
    {
        try { return File.Exists(MtCachePath) ? JsonNode.Parse(File.ReadAllText(MtCachePath)) as JsonObject : null; }
        catch { return null; }
    }

    [RelayCommand]
    private void KeepForeign()
    {
        foreach (var f in Foreign) _layout.KeptForeign.Add(f.Device.Ip);
        Save();
        CheckForeign();
    }

    [RelayCommand]
    private void RemoveForeign()
    {
        var ips = Foreign.Where(f => f.Remove).Select(f => f.Device.Ip).ToHashSet();
        var gone = Placed.Where(d => !d.Planned && ips.Contains(d.Ip)).ToList();   // by address: the rack may have been rebuilt since
        foreach (var f in Foreign.Where(f => !f.Remove)) _layout.KeptForeign.Add(f.Device.Ip);
        if (gone.Count == 0) { Save(); CheckForeign(); return; }
        Save();
        BackupLayout("clean-up");
        foreach (var d in gone) TakeOut(d);
        // a cached "Populate list" read of a removed router would bring it back
        if (ReadMtCache() is { } mt && gone.Any(d => d.Ip == mt["_host"]?.ToString()))
            try { File.Move(MtCachePath, MtCachePath + ".other-site", true); } catch { }
        SelectedPort = null;
        SelectedDevice = null;
        Save();
        LoadSockets();
        Status = $"Removed {gone.Count} device{(gone.Count == 1 ? "" : "s")} from the rack of {Site}: {string.Join(", ", gone.Select(d => d.Name.Length > 0 ? d.Name : d.Ip))}. " +
                 "The rack before this is saved as netrecon_rack_layout.before-clean-up-*.json in the site folder (Load… opens it).";
    }

    /// <summary>Removes a device with everything the plan says about it. The caller saves.</summary>
    private void TakeOut(RackDevice d)
    {
        Placed.Remove(d);
        foreach (var c in Cables.Where(c => d.Is(c.FromDevice) || d.Is(c.ToDevice)).ToList()) Cables.Remove(c);
        Plan.Ports.RemoveAll(x => d.Is(x.Device));
        Plan.Hosts.RemoveAll(x => d.Is(x.Device));
        Plan.PoeOff.RemoveAll(x => d.Is(x.Device));
        Plan.Devices.RemoveAll(x => d.Is(x.Device));
        // VLANs the removed router served: gone when nothing here uses them, else left without its subnet
        foreach (var v in Plan.Vlans.Where(v => v.Router.Length > 0 && d.Is(v.Router)).ToList())
        {
            if (v.Id != 1 && !Plan.Ports.Any(p => p.Pvid == v.Id || p.Tagged.Contains(v.Id))) { Plan.Vlans.Remove(v); continue; }
            v.Router = v.Subnet = v.Gateway = v.PoolStart = v.PoolEnd = "";
        }
    }
}
