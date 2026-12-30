using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.Input;
using NetRecon.UI.Models;
using NetRecon.UI.Services;
using NetRecon.UI.Services.Vendors;

namespace NetRecon.UI.ViewModels;

/// <summary>
/// "Read config &amp; build rack": log in to the router (and the other saved logins), read the running configuration and
/// make the rack show the network as it really is: the real devices take the place of the planned ones, VLANs get the
/// real subnets / gateways / DHCP pools, every router port its real bridge / VLAN / WAN role, and neighbours become cables.
/// </summary>
public partial class RackViewModel
{
    /// <summary>Left panel MikroTik API box: one login, read the whole configuration, rebuild the rack's plan from it.</summary>
    [RelayCommand]
    private async Task ReadRouterConfigAsync()
    {
        if (Busy) return;
        if (Site.Length == 0) { Status = "Open or run a scan of this site first (or add the site on the Sites page): the rack is kept per site."; return; }
        var host = MtHost.Trim();
        if (host.Length == 0)
            host = VendorService.Store.Accounts.FirstOrDefault(a => a.Kind == "mikrotik" && a.GetSecret().Length > 0)?.Host
                   ?? Devices.FirstOrDefault(d => RackDevice.IsMikrotik(d.Model + " " + d.Name) && d.Ip.Length > 0)?.Ip ?? "";
        if (host.Length == 0) { Status = "Type the router's IP address in the MikroTik API box first."; return; }
        MtHost = host;
        var acc = VendorService.Store.Accounts.FirstOrDefault(a => a.Kind == "mikrotik" && a.Host.Equals(host, StringComparison.OrdinalIgnoreCase));
        if (MtPass.Length == 0 && (acc is null || acc.GetSecret().Length == 0))
        { Status = $"Type the password of {(MtUser.Length > 0 ? MtUser : "the router user")} for {host} first. A read-only RouterOS user is enough."; return; }
        if (acc is null)
        {
            acc = new VendorAccount { Kind = "mikrotik", Host = host, Remember = false, UseInScan = true };
            VendorService.Store.Accounts.Add(acc);
        }
        acc.Port = (int)MtPort;
        if (MtUser.Trim().Length > 0) acc.User = MtUser.Trim();
        if (MtPass.Length > 0) acc.SessionSecret = MtPass;   // this box keeps the password in memory only
        AppState.Settings.MikrotikUser = acc.User;
        AppState.Settings.MikrotikApiPort = acc.Port;
        Busy = true;
        Status = $"Logging in to {host} once (never retried) and reading its configuration…";
        try
        {
            var pull = await VendorService.PullAsync(acc);
            OnVendorPulled(pull);
        }
        catch (VendorException e)
        {
            Status = e.Message;
            if (e.Message.Contains("login failed")) MtPass = "";
        }
        finally { Busy = false; }
    }

    /// <summary>Vendor logins box: every saved login with a password, one after the other, then the rack is rebuilt.</summary>
    [RelayCommand]
    private async Task ReadAllConfigsAsync()
    {
        if (Busy) return;
        if (Site.Length == 0) { Status = "Open or run a scan of this site first: the rack is kept per site."; return; }
        var list = VendorService.Store.Accounts.Where(a => a.Kind != "snmp" && a.UseInScan).ToList();
        if (list.Count == 0) { Status = "No logins saved yet. Press \"Add or manage logins\", or type the MikroTik router's IP and password in the MikroTik API box and press Read config."; return; }
        Busy = true;
        var done = new List<string>(); var errors = new List<string>();
        try
        {
            foreach (var a in list)
            {
                if (a.GetSecret().Length == 0) { errors.Add($"{a.DisplayName}: no saved password"); continue; }
                Status = $"Reading the configuration of {a.DisplayName}…";
                try { var p = await VendorService.PullAsync(a); OnVendorPulled(p); done.Add(_lastConfigText); }
                catch (VendorException e) { errors.Add($"{a.DisplayName}: {e.Message}"); }
            }
            Status = string.Join(" ", done) + (errors.Count > 0 ? " Not read: " + string.Join("; ", errors) : "");
        }
        finally { Busy = false; OnPropertyChanged(nameof(VendorLoginCount)); }
    }

    private string _lastConfigText = "";

    /// <summary>Copy of the rack file before a configuration import changes the plan (one per import).</summary>
    private void BackupLayout(string why)
    {
        try
        {
            if (!File.Exists(LayoutPath)) return;
            var dir = AppState.Sites.SiteFolder(Site);
            File.Copy(LayoutPath, Path.Combine(dir, $"netrecon_rack_layout.before-{why}-{DateTime.Now:yyyyMMdd-HHmmss}.json"), true);
            foreach (var old in Directory.GetFiles(dir, $"netrecon_rack_layout.before-{why}-*.json").OrderByDescending(f => f).Skip(5)) File.Delete(old);   // keep the last 5
        }
        catch { }
    }

    // ------------------------------------------------------------------ real devices replace planned ones

    private static readonly HashSet<string> NetKinds = new() { "router", "firewall", "switch", "poe", "olt", "ap", "ptp", "nvr", "nas", "isp" };

    /// <summary>
    /// A device the logins / scan found that has the same catalog model as a device planned by hand takes over its slot,
    /// its cables, its port plans and its hosts (the planned copy goes). Returns the names of the devices swapped in.
    /// </summary>
    private List<string> AdoptPlannedTwins()
    {
        var names = new List<string>();
        foreach (var real in Devices.Where(d => NetKinds.Contains(d.Kind)).ToList())
        {
            var cid = real.HasCatalog ? real.CatalogId : DeviceCatalog.Match(real.Model + " " + real.Name)?.Id;
            if (cid is null || real.Planned) continue;
            var twin = Placed.Where(p => p.Planned && p.U >= 0 && p.CatalogId == cid).OrderBy(p => p.Rack).ThenBy(p => p.U).FirstOrDefault();
            if (twin is null) continue;
            bool realPlaced = Placed.Contains(real);
            // already in the rack: only move it when the planned copy carries the cabling and the real one has none
            if (realPlaced && (Cables.Any(c => real.Is(c.FromDevice) || real.Is(c.ToDevice)) || !Cables.Any(c => c.FromDevice == twin.Key || c.ToDevice == twin.Key))) continue;
            Adopt(twin, real);
            names.Add($"{real.Name} ({twin.Name})");
        }
        if (names.Count > 0) { Save(); RefreshSuggested(); }
        return names;
    }

    private void Adopt(RackDevice twin, RackDevice real)
    {
        string oldKey = twin.Key, newKey = real.Key;
        string Map(string port)
        {
            if (real.FindPort(port) is { } p) return p.Name;
            // "Port 5" planned, "5" / "ge-0/0/5" real: same number
            var m = Regex.Match(port, @"(\d+)$");
            if (m.Success)
            {
                var hits = real.Ports.Where(x => Regex.Match(x.Name, @"(\d+)$") is { Success: true } xm && xm.Groups[1].Value == m.Groups[1].Value && x.IsCage == (twin.FindPort(port)?.IsCage ?? false)).ToList();
                if (hits.Count == 1) return hits[0].Name;
            }
            return port;
        }
        foreach (var c in Cables)
        {
            if (c.FromDevice == oldKey) { c.FromDevice = newKey; c.FromPort = Map(c.FromPort); }
            if (c.ToDevice == oldKey) { c.ToDevice = newKey; c.ToPort = Map(c.ToPort); }
        }
        foreach (var pp in Plan.Ports.Where(p => p.Device == oldKey).ToList())
        {
            Plan.Ports.Remove(pp);
            var port = Map(pp.Port);
            if (Plan.Get(newKey, port) is null) { pp.Device = newKey; pp.Port = port; Plan.Ports.Add(pp); }
        }
        foreach (var h in Plan.Hosts.Where(h => h.Device == oldKey)) { h.Device = newKey; h.Port = Map(h.Port); }
        foreach (var x in Plan.PoeOff.Where(x => x.Device == oldKey)) { x.Device = newKey; x.Port = Map(x.Port); }
        var odp = Plan.DevOrNull(oldKey);
        if (odp is not null)
        {
            Plan.Devices.Remove(odp);
            if (Plan.DevOrNull(newKey) is null)
            {
                odp.Device = newKey;
                foreach (var f in odp.Interfaces) f.Port = Map(f.Port);
                Plan.Devices.Add(odp);
            }
        }
        foreach (var v in Plan.Vlans.Where(v => v.Router == oldKey)) v.Router = newKey;
        real.U = twin.U; real.Rack = twin.Rack; real.Height = twin.Height;
        Placed.Remove(twin);
        if (!Placed.Contains(real)) Placed.Add(real);
    }

    // ------------------------------------------------------------------ neighbours → rack devices and cables

    /// <summary>Switches / routers / APs a router sees as neighbours but the scan didn't list: added as candidates so they go into the rack.</summary>
    private int AddNeighborDevices(IEnumerable<VendorPull> pulls)
    {
        int n = 0;
        foreach (var (router, mt) in RouterJsons(pulls))
            foreach (var nb in RouterConfigImport.Neighbors(router, mt))
            {
                var kind = RouterConfigImport.KindOf(nb);
                if (kind is null || NeighborDevice(nb, router) is not null) continue;
                var name = nb.Identity.Length > 0 ? nb.Identity : nb.Address;
                if (name.Length == 0) continue;
                var model = string.Join(" ", new[] { nb.Platform, nb.Board }.Where(s => s.Length > 0));
                var d = new RackDevice { Name = name, Ip = nb.Address, Model = model, Kind = kind, VendorInfo = $"seen by {router.Name} on {nb.LocalPort}" };
                if (DeviceCatalog.Match($"{nb.Board} {model} {name}") is { } cm) DeviceCatalog.Apply(d, cm, setHeight: false);
                else RackDevice.DefaultPorts(d);
                Devices.Add(d);
                n++;
            }
        if (n > 0) BuildCandidates();
        return n;
    }

    private RackDevice? NeighborDevice(RouterConfigImport.Neighbor nb, RackDevice router, IEnumerable<RackDevice>? among = null)
    {
        var pool = (among ?? Devices.Concat(Placed)).Where(d => d != router).Distinct().ToList();
        if (nb.Address.Length > 0 && pool.FirstOrDefault(d => d.Ip == nb.Address) is { } byIp) return byIp;
        if (nb.Identity.Length > 0 && pool.FirstOrDefault(d => d.Matches(nb.Identity)) is { } byName) return byName;
        if (nb.Mac.Length > 0 && _scan?.Hosts.FirstOrDefault(h => h.Mac.Equals(nb.Mac, StringComparison.OrdinalIgnoreCase)) is { Ip.Length: > 0 } h)
            return pool.FirstOrDefault(d => d.Ip == h.Ip);
        return null;
    }

    private IEnumerable<(RackDevice router, JsonObject mt)> RouterJsons(IEnumerable<VendorPull> pulls)
    {
        foreach (var p in pulls.Where(p => p.MikrotikJson.Length > 0))
        {
            JsonObject? mt = null;
            try { mt = JsonNode.Parse(p.MikrotikJson) as JsonObject; } catch { }
            if (mt is null) continue;
            var host = mt["_host"]?.ToString() ?? "";
            var identity = mt["identity"]?.ToString() ?? "";
            var own = (mt["addresses"] as JsonArray ?? new()).OfType<JsonObject>().Select(a => (a["address"]?.ToString() ?? "").Split('/')[0]).Where(a => a.Length > 0).ToHashSet();
            var all = Placed.Concat(Devices).Distinct().ToList();
            var router = all.FirstOrDefault(d => d.Exact && d.Ip.Length > 0 && (d.Ip == host || own.Contains(d.Ip)))
                         ?? all.FirstOrDefault(d => d.Ip.Length > 0 && (d.Ip == host || own.Contains(d.Ip)))
                         ?? all.FirstOrDefault(d => identity.Length > 0 && d.Name == identity && !d.Planned);
            if (router is not null) yield return (router, mt);
        }
    }

    // ------------------------------------------------------------------ the configuration itself

    /// <summary>Applies the routers' running configuration to the plan and cables the neighbours. Returns a one-line summary.</summary>
    private string ApplyRouterConfigs(IEnumerable<VendorPull> pulls)
    {
        var parts = new List<string>();
        foreach (var (router, mt) in RouterJsons(pulls).ToList())
        {
            if (!Placed.Contains(router)) { parts.Add($"{router.Name} is not in the rack (rack full?), so its configuration was not applied."); continue; }
            var r = RouterConfigImport.Apply(Plan, router, mt);
            var extra = new List<string>();

            // the internet box behind each WAN gets the addresses the router really has from it. A router in front of ours
            // (the provider's home gateway, double NAT) is the internet connection for this network: it acts as one.
            foreach (var (port, wan, realIp, gw) in r.WanPorts)
            {
                var cab = Cables.FirstOrDefault(c => c.Touches(router, port));
                if (cab is null) { extra.Add($"WAN {port} has no cable in the rack: drag one from {port} to your internet box"); continue; }
                bool here = router.Is(cab.FromDevice) && cab.FromPort.Equals(port, StringComparison.OrdinalIgnoreCase);
                var other = Placed.FirstOrDefault(d => d.Is(here ? cab.ToDevice : cab.FromDevice));
                if (other is null || other == router) continue;
                if (other.Kind != "isp" && !NetSim.Routes(other)) { extra.Add($"WAN {port} is cabled to {other.Name} ({RackDevice.KindLabelOf(other.Kind)}), check that cable"); continue; }
                bool wasRouter = other.Kind != "isp";
                // a router in front that has its own uplink in the rack (e.g. ZTE behind a fiber ONT) stays a router:
                // the simulation chains them (double NAT). Only remember what it hands out on its LAN.
                bool hasUplink = wasRouter && other.Ports.Any(p => Sim().FarEnd(other, p.Name) is { } ue && ue.d != router && (ue.d.Kind == "isp" || NetSim.Routes(ue.d)));
                if (hasUplink)
                {
                    var odp2 = Plan.Dev(other.Key);
                    var lan = odp2.Isp ??= new IspPlan();
                    string a2 = wan.Mode == "static" ? wan.Ip : realIp;
                    if (wan.Mode != "pppoe" && a2.Contains('/') && Models.Ip4.TryParse(a2.Split('/')[0], out var ip2) && int.TryParse(a2.Split('/')[1], out var b2))
                    {
                        lan.Mode = "dhcp"; lan.Dhcp = true;
                        lan.Subnet = $"{Models.Ip4.Str(ip2 & Models.Ip4.Mask(b2))}/{b2}";
                        if (gw.Length > 0) lan.Gateway = gw;
                    }
                    extra.Add($"{other.Name} is a router in front of {router.Name} (double NAT): it hands out {lan.Subnet} (gateway {lan.Gateway}) and has its own uplink");
                    continue;
                }
                if (wasRouter)
                {
                    other.Kind = "isp";
                    Plan.Devices.RemoveAll(x => x.Device == other.Key);
                    Plan.Ports.RemoveAll(x => x.Device == other.Key);
                    foreach (var v in Plan.Vlans.Where(v => v.Router == other.Key)) { v.Router = router.Key; }
                }
                var odp = Plan.Dev(other.Key);
                var isp = odp.Isp ??= IspPlan.DefaultFor(other.Model);
                string addr = wan.Mode == "static" ? wan.Ip : realIp;
                switch (wan.Mode)
                {
                    case "pppoe": isp.Mode = "pppoe"; isp.PppoeUser = wan.PppoeUser; break;
                    case "static" or "dhcp" when addr.Contains('/') && Models.Ip4.TryParse(addr.Split('/')[0], out var ipn) && int.TryParse(addr.Split('/')[1], out var bits):
                        isp.Mode = wan.Mode;
                        isp.Subnet = $"{Models.Ip4.Str(ipn & Models.Ip4.Mask(bits))}/{bits}";
                        if (gw.Length > 0) isp.Gateway = gw;
                        if (wan.Mode == "dhcp") isp.Dhcp = true;
                        break;
                }
                isp.Up = true;
                extra.Add((wasRouter ? $"{other.Name} is the provider's router in front of {router.Name}, so it now acts as the internet connection: " : $"{other.Name}: ") +
                          (isp.Mode == "pppoe" ? $"bridge mode, {router.Name} dials PPPoE" : $"hands out {isp.Subnet} (gateway {isp.Gateway})"));
            }

            // an unmanaged / unplanned switch behind an access port is in that port's VLAN
            var visited = new HashSet<RackDevice>();
            foreach (var pp in Plan.Ports.Where(p => p.Device == router.Key && p.Mode == "access" && p.Pvid > 1).ToList())
                foreach (var (sw, sp) in SwitchesBehind(router, pp.Port).ToList())
                    if (visited.Add(sw) && Plan.Ports.All(x => x.Device != sw.Key))
                    {
                        SetPortVlan(sw.Key, sp, pp.Pvid, false);
                        int n = 1 + FillSwitch(sw, pp.Pvid, visited);
                        extra.Add($"{sw.Name} hangs on {pp.Port} (VLAN {pp.Pvid}), so its {n} ports are in VLAN {pp.Pvid}");
                    }

            // neighbours (MNDP / CDP / LLDP) → cables where both ports are free
            int cabled = 0;
            foreach (var nb in RouterConfigImport.Neighbors(router, mt))
            {
                var other = NeighborDevice(nb, router, Placed);
                if (other is null || other.U < 0) continue;
                var rp = nb.RemotePort.Length > 0 ? other.FindPort(nb.RemotePort) : null;
                if (rp is null && Regex.Match(nb.RemotePort, @"(\d+)$") is { Success: true } m)
                {
                    var hits = other.Ports.Where(x => Regex.Match(x.Name, @"(\d+)$") is { Success: true } xm && xm.Groups[1].Value == m.Groups[1].Value).ToList();
                    if (hits.Count == 1) rp = hits[0];
                }
                if (rp is null) continue;
                if (Cables.Any(c => c.Touches(router, nb.LocalPort) && c.Touches(other, rp.Name))) continue;
                if (Cables.Any(c => c.Touches(router, nb.LocalPort) || c.Touches(other, rp.Name)))
                { extra.Add($"{router.Name} {nb.LocalPort} sees {other.Name} {rp.Name}, but one of them already has another cable in the rack (kept yours)"); continue; }
                Cables.Add(new RackCable { FromDevice = router.Key, FromPort = nb.LocalPort, ToDevice = other.Key, ToPort = rp.Name, Manual = true, ColorIndex = Cables.Count });
                cabled++;
            }
            if (cabled > 0) extra.Add($"{cabled} cable{(cabled == 1 ? "" : "s")} from neighbour discovery");

            parts.Add($"{router.Name}: {r.Summary}" + (r.LanIp.Length > 0 ? $", LAN {r.LanIp}" : "") + ". " +
                      string.Join("; ", r.Lines.Take(8)) + (r.Lines.Count > 8 ? $" (+{r.Lines.Count - 8} more)" : "") + "." +
                      (extra.Count > 0 ? " " + string.Join(". ", extra) + "." : ""));
        }
        return string.Join(" ", parts);
    }
}
