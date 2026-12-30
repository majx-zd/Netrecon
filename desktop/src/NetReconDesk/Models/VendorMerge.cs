using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Models;

/// <summary>Puts what a vendor login returned (exact ports, link state, clients per port, VLANs) onto the rack devices.</summary>
public static class VendorMerge
{
    public sealed record Result(RackDevice Device, List<(string Port, VPort Source)> Ports, bool Added);

    public static Result Apply(List<RackDevice> list, VDevice vd, ScanData? scan, string source)
    {
        var scanByMac = scan?.Hosts.Where(h => h.Mac.Length > 0).GroupBy(h => VendorHttp.NormMac(h.Mac)).ToDictionary(g => g.Key, g => g.First())
                        ?? new Dictionary<string, HostInfo>();
        var ip = vd.Ip;
        if (ip.Length == 0 && vd.Mac.Length > 0 && scanByMac.TryGetValue(vd.Mac, out var hm)) ip = hm.Ip;

        var dev = (ip.Length > 0 ? list.FirstOrDefault(d => d.Ip == ip) : null)
                  ?? (vd.Name.Length > 0 ? list.FirstOrDefault(d => d.Matches(vd.Name)) : null);
        bool added = dev is null;
        if (dev is null) { dev = new RackDevice { Ip = ip, Name = vd.Name.Length > 0 ? vd.Name : ip }; list.Add(dev); }
        if (dev.Ip.Length == 0) dev.Ip = ip;
        // a hostname beats the bare IP the scan named most devices with
        if (vd.Name.Length > 0 && (dev.Name.Length == 0 || dev.Name == dev.Ip || System.Net.IPAddress.TryParse(dev.Name, out _))) dev.Name = vd.Name;
        dev.Model = vd.Model;
        dev.Kind = vd.Kind switch { "" => dev.Kind, _ => vd.Kind };
        dev.VendorInfo = string.Join("  ·  ", new[]
        {
            vd.Firmware.Length > 0 ? "fw " + vd.Firmware : "", vd.Serial.Length > 0 ? "S/N " + vd.Serial : "", vd.Status, vd.Uptime,
            vd.Mac.Length > 0 ? vd.Mac : "", "from " + source,
        }.Where(s => s.Length > 0));

        var map = new List<(string, VPort)>();
        var physical = vd.Ports.Where(p => p.Index > 0 || (p.Name.Length > 0 && p.Name is not ("WLAN" or "LAN"))).ToList();
        var virtualPorts = vd.Ports.Except(physical).ToList();
        if (physical.Count == 0 && virtualPorts.Count == 0) { RackDevice.Stamp(dev); return new Result(dev, map, added); }

        var oldSockets = dev.Ports.Where(p => p.Socket.Length > 0).ToDictionary(p => p.Name.ToLowerInvariant(), p => p.Socket);
        var model = DeviceCatalog.Match(vd.Model) ?? (dev.HasCatalog ? DeviceCatalog.Get(dev.CatalogId) : null);
        var built = model?.BuildPorts();
        // the catalog faceplate only fits if it has a port for every physical port the device reported
        if (built is not null && physical.Count > 0 && built.Count(p => !p.IsAir) < physical.Count) built = null;

        var ports = new List<RackPort>();
        if (built is not null)
        {
            var free = built.ToList();
            foreach (var vp in physical)
            {
                var target = free.FirstOrDefault(c => vp.Index > 0 && Num(c.Name) == vp.Index && (vp.Media.Length == 0 || SameFamily(c.EffectiveMedia, vp.Media)))
                             ?? free.FirstOrDefault(c => c.Name.Equals(vp.Name, StringComparison.OrdinalIgnoreCase))
                             ?? (vp.Media.Length > 0 ? free.FirstOrDefault(c => !c.IsAir && SameFamily(c.EffectiveMedia, vp.Media)) : null)
                             ?? free.FirstOrDefault(c => vp.Index > 0 && Num(c.Name) == vp.Index)
                             ?? free.FirstOrDefault(c => !c.IsAir);
                if (target is null) continue;
                free.Remove(target);
                ports.Add(Port(target.Name, vp));
                map.Add((target.Name, vp));
            }
        }
        else
        {
            foreach (var vp in physical)
            {
                var rp = Port(vp.Name, vp);
                rp.Media = vp.Media; rp.Speed = vp.Speed; rp.Poe = vp.Poe;
                ports.Add(rp);
                map.Add((vp.Name, vp));
            }
        }
        foreach (var vp in virtualPorts) { var rp = Port(vp.Name, vp); rp.Media = vp.Media; ports.Add(rp); }

        // clients → port devices, enriched with what the scan knows about the same MAC
        foreach (var (name, vp) in map.Concat(virtualPorts.Select(v => (v.Name, v))))
        {
            var rp = ports.First(p => p.Name == name);
            foreach (var c in vp.Clients)
            {
                if (c.Mac.Length > 0 && c.Mac.Equals(vd.Mac, StringComparison.OrdinalIgnoreCase)) continue;
                var pd = RackDevice.FromHost(scanByMac.GetValueOrDefault(c.Mac), c.Mac);
                if (pd.Ip.Length == 0) pd.Ip = c.Ip;
                if (pd.Name.Length == 0) pd.Name = c.Name;
                pd.Vlan = c.Vlan;
                pd.Source = source;
                if (!rp.Devices.Any(x => x.Mac.Equals(pd.Mac, StringComparison.OrdinalIgnoreCase))) rp.Devices.Add(pd);
            }
            // the device on the other end of an uplink / LLDP / CDP link: lets the rack draw that cable
            if (vp.IsUplink && vd.UplinkMac.Length > 0 && !rp.Devices.Any(x => x.Mac.Equals(vd.UplinkMac, StringComparison.OrdinalIgnoreCase)))
            {
                var up = RackDevice.FromHost(scanByMac.GetValueOrDefault(vd.UplinkMac), vd.UplinkMac);
                up.Source = source + " (uplink)"; up.RemotePort = vp.NeighborPort;
                rp.Devices.Add(up);
            }
            else if (vp.Neighbor.Length > 0 && rp.Devices.Count == 0)
                rp.Devices.Add(new PortDevice { Name = vp.Neighbor.Split(' ')[0], RemotePort = vp.NeighborPort, Type = "LLDP/CDP neighbour", Source = source + " (LLDP/CDP)" });
            rp.Devices = rp.Devices.OrderBy(x => x.Name.Length == 0).ThenBy(x => RackDevice.NaturalKey(x.Ip)).ToList();
            if (oldSockets.TryGetValue(name.ToLowerInvariant(), out var so)) rp.Socket = so;
        }

        dev.Ports.Clear();
        if (built is not null && model is not null)
        {
            dev.Ports.AddRange(ports);
            dev.Exact = false;
            DeviceCatalog.Apply(dev, model, setHeight: false);   // exact faceplate; keeps the data by port name
            dev.Height = 0;
            foreach (var (name, vp) in map) if (dev.FindPort(name) is { } rp && vp.Speed.Length > 0 && rp.Speed.Length == 0) rp.Speed = vp.Speed;
        }
        else
        {
            dev.Ports.AddRange(ports);
            dev.Exact = true;            // the device's own port list: no auto catalog over it
        }
        RackDevice.Stamp(dev);
        return new Result(dev, map, added);
    }

    private static RackPort Port(string name, VPort vp) => new()
    {
        Name = name, Running = vp.Up, Disabled = vp.Disabled, LinkSpeed = vp.Up == true ? vp.Speed : "",
        Comment = string.Join("  ·  ", new[] { vp.Label, vp.Neighbor.Length > 0 ? "→ " + vp.Neighbor : "", vp.IsUplink ? "uplink" : "" }.Where(s => s.Length > 0)),
    };

    private static int Num(string name) { var m = Regex.Match(name, @"(\d+)$"); return m.Success ? int.Parse(m.Groups[1].Value) : -1; }

    private static bool SameFamily(string a, string b) => (a.StartsWith("sfp") || a.StartsWith("qsfp")) == (b.StartsWith("sfp") || b.StartsWith("qsfp"));
}
