using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Controls;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>
/// One-click "Scan &amp; Populate": scan the network this PC is on (no logins), pull the saved vendor logins,
/// then put every active network device into the rack with its real model faceplate and the cables the scan can prove.
/// </summary>
public partial class RackViewModel
{
    [ObservableProperty] private bool _scanPopulating;
    [ObservableProperty] private string _scanPopulateText = "";
    // what goes into the rack (the button's ▾ menu); network gear (routers, firewalls, switches) always does
    [ObservableProperty] private bool _populateWireless = true;
    [ObservableProperty] private bool _populateStorage = true;
    [ObservableProperty] private bool _populateNvr = true;
    [ObservableProperty] private bool _populatePatchPanels;
    [ObservableProperty] private bool _populateVendors = true;
    [ObservableProperty] private bool _populateCables = true;
    /// <summary>Use the last scan instead of running a new one (also what happens when scanning is not possible).</summary>
    [ObservableProperty] private bool _populateUseLastScan;

    private EngineProcess? _scanProc;

    public int VendorLoginCount => VendorService.ScanLogins(Site).Count;

    [RelayCommand]
    private async Task ScanAndPopulateAsync()
    {
        if (ScanPopulating)
        {
            // second click = stop the scan (the engine still writes what it found)
            if (_remoteCts is not null) { _remoteCts.Cancel(); ScanPopulateText = "Stopping…"; return; }
            if (_scanProc is not null && !_scanProc.HasExited) { _scanProc.RequestStop(); ScanPopulateText = "Stopping the scan, keeping what it found…"; }
            return;
        }
        if (Site.Length == 0) { Status = "Pick the site you are scanning first (the list next to Scan & Populate, + adds a new one)."; return; }
        if (!PopulateUseLastScan && AppState.Schedule.BusyText is { } busy) { Status = busy; return; }
        var site = Site;
        // the address in the box is a public one and has not been read yet: it is this site's login
        if (MtRemote && MtHost.Trim().Length > 0 && !VendorService.IsRemote(site) && CommitBox(MtHost.Trim(), site) is null) return;
        else if (MtRemote && MtPass.Length > 0 && MtHost.Trim().Length > 0 && CommitBox(MtHost.Trim(), site) is null) return;
        ScanPopulating = true;
        var step = ScanProgress.Begin();
        try
        {
            var scan = _scan;
            var pulled = new List<string>();
            var failed = new List<string>();
            bool remote = VendorService.IsRemote(site);
            double scanShare = 0;
            if (remote && !(PopulateUseLastScan && scan is not null))
            {
                // this PC is somewhere else: only the site's router is asked, there is no fall back to a local scan
                _remoteCts = new System.Threading.CancellationTokenSource();
                var r0 = await RemoteScan.RunAsync(site, t => Dispatcher.UIThread.Post(() => ScanPopulateText = t), _remoteCts.Token, ScanStep.Part(step, 0, 0.97));
                bool stopped = _remoteCts.IsCancellationRequested;
                _remoteCts = null;
                if (r0.LoginFailed) MtPass = "";
                if (r0.Scan is null)
                {
                    Status = stopped ? "Stopped. Nothing was changed." : $"{site} could not be read: {r0.FailedText.TrimEnd('.')}. Nothing was scanned: the network this PC is on is not {site}.";
                    ScanPopulateText = "";
                    return;
                }
                scan = r0.Scan;
                AppState.Alerts.OnNewScan(site, scan, partial: r0.Failed.Count > 0);
                pulled = r0.Pulled;
                failed = r0.Failed;
            }
            else if (!remote)
            {
                bool canScan = EngineService.IsWindows && AppState.Engine.ResolveEnginePath() is not null;
                if (!PopulateUseLastScan && canScan)
                {
                    // the logins read after the scan get the last part of the bar
                    scanShare = PopulateVendors && VendorLoginCount > 0 ? 0.85 : 0.97;
                    var fresh = await RunScanAsync(ScanStep.Part(step, 0, scanShare));
                    if (fresh is not null) scan = fresh;
                    else if (scan is null) return;
                    else ScanPopulateText = "The scan did not finish, so the last scan is used.";
                }
                else if (scan is null)
                {
                    Status = canScan ? "No scan of this site yet: untick \"Use the last scan\" in the ▾ menu." : "Scanning needs the Windows engine. Open a scan from Sites first.";
                    ScanPopulateText = "";
                    return;
                }
            }
            if (scan is null) return;

            if (!ReferenceEquals(scan, _scan) && AppState.SameSite(AppState.CurrentSite, site))
            {
                AppState.CurrentScan = scan;   // other pages follow; Load() below is skipped for the same scan
                Load(scan);
            }
            if (!AppState.SameSite(Site, site)) { Status = $"The site was changed to {Site} during the scan. The scan of {site} is saved; nothing was added to this rack."; ScanPopulateText = ""; return; }
            if (Site.Length == 0) { Status = "The scan has no site name, so the rack can't be saved."; return; }

            // vendor logins (once each, never retried)
            if (PopulateVendors && pulled.Count == 0 && failed.Count == 0)
            {
                var logins = VendorService.ScanLogins(site);
                double each = (0.97 - scanShare) / Math.Max(1, logins.Count), from = scanShare;
                foreach (var a in logins)
                {
                    var part = ScanStep.Part(step, from, from + each);
                    from += each;
                    if (a.GetSecret().Length == 0) { failed.Add($"{a.DisplayName} (no saved password)"); continue; }
                    ScanPopulateText = $"Reading {a.DisplayName}…";
                    try
                    {
                        var pull = await VendorService.PullAsync(a, step: part);
                        VendorService.SaveCache(site, pull);
                        pulled.Add(a.DisplayName);
                    }
                    catch (VendorException e) { failed.Add($"{a.DisplayName}: {e.Message}"); }
                }
            }
            if (!AppState.SameSite(Site, site)) { Status = $"The site was changed to {Site} during the scan. The scan of {site} is saved; nothing was added to this rack."; ScanPopulateText = ""; return; }
            if (pulled.Count > 0) { LoadSockets(); AddNeighborDevices(VendorService.LoadCache(Site)); ImportVendorVlans(VendorService.LoadCache(Site)); }

            ScanPopulateText = "Placing devices in the rack…";
            var adopted = AdoptPlannedTwins();
            var r = AutoPlace();
            int cables = 0;
            if (PopulateCables) cables = KeepSuggestedCables();
            var infra = scan.Hosts.Count(h => RackDevice.RackKindOrNull(h) is not null);
            Status = $"Scan & Populate: {scan.Hosts.Count} devices on the network, {r.found} belong in a rack. " +
                     (r.added > 0 ? $"Added {r.added} to the rack" : "Nothing new to add") + (r.already > 0 ? $", {r.already} were already in it" : "") +
                     (r.newRacks > 0 ? $", opened {r.newRacks} more rack{(r.newRacks == 1 ? "" : "s")}" : "") +
                     (r.panels > 0 ? $", planned {r.panels} patch panel{(r.panels == 1 ? "" : "s")}" : "") +
                     (adopted.Count > 0 ? $", real devices took the place of the planned ones: {string.Join(", ", adopted)}" : "") +
                     (cables > 0 ? $", {cables} cables the scan proves" : "") + ". " +
                     (pulled.Count > 0 ? $"Live data from {string.Join(", ", pulled)}. " : "") +
                     (failed.Count > 0 ? $"Not read: {string.Join("; ", failed)}. " : "") +
                     (PopulateVendors && UnassignedText() is { Length: > 0 } un ? un + " " : "") +
                     UnidentifiedText() +
                     (r.skipped.Count > 0 ? $"Left out ({string.Join(", ", r.skipped)}): tick them in the ▾ menu. " : "") +
                     "Patch panels and other passive gear can't be seen on the network: add them with + Add model.";
            CheckForeign();
            ScanPopulateText = r.added > 0 ? $"✓ {r.added} added" : "✓ rack is up to date";
            _ = ClearScanTextLater();
        }
        catch (Exception e) { Status = "Scan & Populate failed: " + e.Message; ScanPopulateText = ""; }
        finally { ScanPopulating = false; ScanProgress.End(); _scanProc = null; _remoteCts = null; }
    }

    private async Task ClearScanTextLater()
    {
        var mine = ScanPopulateText;
        await Task.Delay(12000);
        if (ScanPopulateText == mine) ScanPopulateText = "";
    }

    /// <summary>Same engine as the Scan page, tuned for the rack: no security audit, SNMP MAC tables on.</summary>
    private async Task<ScanData?> RunScanAsync(Action<ScanStep>? step)
    {
        var s = AppState.Settings;
        var site = Site;
        var outDir = AppState.Sites.NewScanFolder(site);
        Directory.CreateDirectory(outDir);
        var args = new List<string> { "--site", site, "--no-audit", "--snmp", VendorService.SnmpCommunities(site, s.Snmp.Length > 0 ? s.Snmp : "public"), "--snmp-tables" };
        if (s.Adapter.Length > 0) { args.Add("-i"); args.Add(s.Adapter); }
        foreach (var r in s.RangesFor(site).Split(new[] { ',', ';', ' ', '\n' }, StringSplitOptions.RemoveEmptyEntries)) { args.Add("--range"); args.Add(r.Trim()); }
        if (s.ListenSeconds > 0) { args.Add("--listen"); args.Add(s.ListenSeconds.ToString()); }
        if (s.NoNpcap) args.Add("--no-npcap");
        if (s.CsvSemicolon) args.Add("--csv-semicolon");
        args.Add("-o"); args.Add(outDir);

        ScanPopulateText = $"Scanning {site}…";
        var started = DateTime.Now;
        _scanProc = AppState.Engine.Start(args, AppState.Sites.SiteFolder(site), VendorService.SnmpV3Env(site));
        _scanProc.LineReceived += l =>
        {
            if (l.Level is LogLevel.Info or LogLevel.Good && l.Text.Length > 0)
                Dispatcher.UIThread.Post(() => ScanPopulateText = $"Scanning ({(DateTime.Now - started):mm\\:ss}): " + (l.Text.Length > 70 ? l.Text[..70] + "…" : l.Text));
        };
        _scanProc.Progressed += d => step?.Invoke(new(d));
        await _scanProc.WaitAsync();
        if (!File.Exists(Path.Combine(outDir, "scan.json")))
        {
            try { if (!Directory.EnumerateFileSystemEntries(outDir).Any()) Directory.Delete(outDir); } catch { }
            Status = "The scan did not write a result. Open the Scan page to see the engine log.";
            return null;
        }
        var scan = ScanData.Load(outDir);
        AppState.Alerts.OnNewScan(site, scan, partial: _scanProc.StopRequested);
        return scan;
    }

    private static readonly Regex NvrRx = new(@"\b(nvr|dvr|xvr|hvr|recorder|unvr)|NVR\d|DS-\d{2}\d*N|DHI-NVR", RegexOptions.IgnoreCase);
    private string UnidentifiedText() =>
        _allCandidates.Count(c => !c.InRack && Unrecognised(c)) is var n and > 0
            ? $"{n} device{(n == 1 ? "" : "s")} could not be identified (only the maker of the network card is known) and {(n == 1 ? "was" : "were")} left out: press Show unrecognised above the rack to see {(n == 1 ? "it" : "them")}. " : "";

    private bool WantKind(RackCandidate c, out string group)
    {
        group = "";
        var host = _scan?.Hosts.FirstOrDefault(h => c.Ip.Length > 0 && h.Ip == c.Ip);
        var text = $"{c.Name} {c.Model} {c.TypeLabel} {host?.Model} {string.Join(' ', host?.Hostnames ?? new())} {c.Populated?.Model}";
        switch (c.Kind)
        {
            case "router" or "firewall" or "switch" or "poe" or "olt": return true;
            case "ap" or "ptp": group = "access points"; return PopulateWireless;
            case "nas" or "server": group = "NAS & servers"; return PopulateStorage;
            case "camera" or "nvr":
                if (c.Kind == "camera" && !NvrRx.IsMatch(text)) { group = ""; return false; }   // IP cameras hang on walls
                group = "NVRs"; return PopulateNvr;
            case "pdu": group = "UPS"; return PopulateStorage;
            default: return false;                                                             // BMC, PBX, printers …
        }
    }

    /// <summary>Puts every wanted device that is not in the rack yet into the first free slots (new racks when full).</summary>
    private (int found, int added, int already, int newRacks, int panels, List<string> skipped) AutoPlace()
    {
        var want = new List<RackCandidate>();
        var skipped = new HashSet<string>();
        foreach (var c in _allCandidates)
        {
            if (c.Virtual.Length > 0 && c.Kind is not ("router" or "firewall")) continue;   // hidden, or placed in their own rack below
            if (Unrecognised(c)) continue;   // left out, or placed in their own racks below
            if (WantKind(c, out var g)) want.Add(c);
            else if (g.Length > 0) skipped.Add(g);
        }
        int already = want.Count(c => c.InRack);
        int added = 0, newRacks = 0, panels = 0;
        var aps = want.Count(c => !c.InRack && c.Kind is "ap" or "ptp");
        int apRack = -1;
        foreach (var c in want.Where(c => !c.InRack).OrderBy(c => KindOrder(c.Kind)).ThenBy(c => RackDevice.NaturalKey(c.Ip)))
        {
            RackDevice dev;
            if (c.Populated is { } pop && !Placed.Contains(pop)) dev = pop;
            else if (FindPopulated(c.Key, c.Ip, c.Name) is { } fp && !Placed.Contains(fp)) dev = fp;
            else
            {
                dev = new RackDevice { Name = c.DisplayName, Ip = c.Ip, Model = c.Model, Kind = c.Kind };
                if (DeviceCatalog.Match($"{c.Model} {c.Name}") is { } cm) DeviceCatalog.Apply(dev, cm, setHeight: false);
                else RackDevice.DefaultPorts(dev);
            }
            if (dev.Ports.Count == 0) RackDevice.DefaultPorts(dev);
            if (dev.Kind == "camera" && NvrRx.IsMatch($"{c.Name} {c.Model}")) dev.Kind = "nvr";
            dev.Height = 0;

            // many access points: they get a rack of their own so the network racks stay readable
            int preferred = 0;
            if (c.Kind is "ap" or "ptp" && aps > 4)
            {
                if (apRack < 0)
                {
                    apRack = RackNames.FindIndex(n => n.Equals("Wireless", StringComparison.OrdinalIgnoreCase));
                    if (apRack < 0) { RackNames = RackNames.Append("Wireless").ToList(); apRack = RackNames.Count - 1; newRacks++; }
                }
                preferred = apRack;
            }

            // a planned patch panel right above each big switch, cabled 1:1 to the ports that have something plugged in
            RackDevice? panel = null;
            if (PopulatePatchPanels && dev.Kind == "switch")
            {
                var copper = dev.Ports.Where(p => p.EffectiveMedia is "rj45" or "combo").ToList();
                var pname = $"Patch panel {dev.Name}";
                if (copper.Count >= 16 && !Placed.Any(d => d.Name == pname))
                {
                    var pm = DeviceCatalog.Get(DeviceCatalog.All.First(m => m.Model == (copper.Count > 24 ? "Patch panel 48-port" : "Patch panel 24-port")).Id)!;
                    panel = new RackDevice { PlanId = Guid.NewGuid().ToString("N")[..8], Name = pname, Model = pm.Title, Kind = "patch" };
                    DeviceCatalog.Apply(panel, pm);
                }
            }

            int at = -1;
            for (int tries = 0; tries < 6 && at < 0; tries++)
            {
                int need = dev.EffectiveHeight + (panel?.EffectiveHeight ?? 0);
                // panel + switch want to sit together: look for a gap that fits both
                for (int r = preferred; r < RackNames.Count && at < 0; r++)
                    for (int u = 0; u + need <= RackUnits && at < 0; u++)
                        if (RackPlacement.IsFree(Placed, RackUnits, u, need, dev, r)) { at = u; dev.Rack = r; }
                if (at < 0) { RackNames = RackNames.Append($"Rack {RackNames.Count + 1}").ToList(); newRacks++; }
            }
            if (at < 0) continue;
            if (panel is not null)
            {
                panel.Rack = dev.Rack; panel.U = at; Placed.Add(panel); panels++;
                at += panel.EffectiveHeight;
            }
            dev.U = at;
            Placed.Add(dev);
            added++;
            if (panel is not null)
            {
                int color = Placed.Count(d => d.Kind == "switch");
                var jacks = panel.Ports.ToList();
                var copper = dev.Ports.Where(p => p.EffectiveMedia is "rj45" or "combo").ToList();
                for (int i = 0; i < copper.Count && i < jacks.Count; i++)
                    if (copper[i].Devices.Count > 0 || copper[i].Running == true)
                        Cables.Add(new RackCable { FromDevice = panel.Key, FromPort = jacks[i].Name, ToDevice = dev.Key, ToPort = copper[i].Name, Manual = true, ColorIndex = color });
            }
        }
        // switches that were already in the rack get their planned panel too: right above or below when there is room
        if (PopulatePatchPanels)
            foreach (var sw in Placed.Where(d => d.Kind == "switch" && d.U >= 0).ToList())
            {
                var copper = sw.Ports.Where(p => p.EffectiveMedia is "rj45" or "combo").ToList();
                var pname = $"Patch panel {sw.Name}";
                if (copper.Count < 16 || Placed.Any(d => d.Name == pname)) continue;
                var pm = DeviceCatalog.All.First(m => m.Model == (copper.Count > 24 ? "Patch panel 48-port" : "Patch panel 24-port"));
                var panel = new RackDevice { PlanId = Guid.NewGuid().ToString("N")[..8], Name = pname, Model = pm.Title, Kind = "patch" };
                DeviceCatalog.Apply(panel, pm);
                panel.Rack = sw.Rack;
                int h = panel.EffectiveHeight;
                int at = RackPlacement.IsFree(Placed, RackUnits, sw.U - h, h, panel, sw.Rack) ? sw.U - h
                       : RackPlacement.IsFree(Placed, RackUnits, sw.U + sw.EffectiveHeight, h, panel, sw.Rack) ? sw.U + sw.EffectiveHeight
                       : FindSlot(panel, sw.U, sw.Rack);
                if (at < 0) { RackNames = RackNames.Append($"Rack {RackNames.Count + 1}").ToList(); newRacks++; at = FindSlot(panel, 0, RackNames.Count - 1); }
                if (at < 0) continue;
                panel.U = at;
                Placed.Add(panel);
                panels++;
                int color = Placed.IndexOf(sw);
                var jacks = panel.Ports.ToList();
                for (int i = 0; i < copper.Count && i < jacks.Count; i++)
                    if ((copper[i].Devices.Count > 0 || copper[i].Running == true) && !Cables.Any(c => c.Touches(sw, copper[i].Name)))
                        Cables.Add(new RackCable { FromDevice = panel.Key, FromPort = jacks[i].Name, ToDevice = sw.Key, ToPort = copper[i].Name, Manual = true, ColorIndex = color });
            }
        added += PlaceVirtual();
        added += PlaceUnknown();
        if (added + panels > 0 && PopulateSnap) SnapDevices();
        if (added > 0 || newRacks > 0 || panels > 0) OnRackLayoutChanged();
        return (want.Count, added, already, newRacks, panels, skipped.ToList());
    }

    /// <summary>Turns the scan's suggested cables with both ports known into real cables; returns how many.</summary>
    private int KeepSuggestedCables()
    {
        int before = Cables.Count;
        AcceptSuggestedCommand.Execute(null);
        return Cables.Count - before;
    }

    /// <summary>VLANs and port VLANs read from the devices go into the network plan where the plan has nothing yet.</summary>
    /// <param name="force">Read config: what the devices really have replaces what was planned for their ports and VLANs.</param>
    private void ImportVendorVlans(IEnumerable<VendorPull> pulls, bool force = false)
    {
        bool changed = false;
        foreach (var p in pulls)
        {
            foreach (var v in p.Vlans.Where(v => v.Id is > 0 and < 4095))
            {
                var pv = Plan.Vlan(v.Id);
                if (pv is null) { pv = new PlanVlan { Id = v.Id, Name = v.Name, Color = Plan.Vlans.Count + 1 }; Plan.Vlans.Add(pv); changed = true; }
                if (pv.Name.Length == 0 && v.Name.Length > 0) { pv.Name = v.Name; changed = true; }
                if (force && v.Name.Length > 0 && pv.Name != v.Name) { pv.Name = v.Name; changed = true; }
                if ((pv.Subnet.Length == 0 || force) && v.Subnet.Length > 0)
                {
                    pv.Subnet = v.Subnet; pv.Gateway = v.Gateway; pv.Dhcp = v.Dhcp; changed = true;
                    var gw = Devices.FirstOrDefault(d => d.Ip.Length > 0 && d.Ip == v.Gateway) ?? Devices.FirstOrDefault(d => d.Kind is "router" or "firewall" && d.Ports.Count > 0);
                    if (gw is not null && pv.Router.Length == 0) pv.Router = gw.Key;
                }
            }
        }
        foreach (var r in _vendorResults)
        {
            var dev = r.Device;
            foreach (var (name, vp) in r.Ports)
            {
                if (vp.Pvid <= 1 && vp.Tagged.Count == 0 && !vp.Disabled)    // factory default: nothing to plan
                {
                    if (force && Plan.Get(dev.Key, name) is not null) { Plan.Clear(dev.Key, name); changed = true; }
                    continue;
                }
                if (Plan.Get(dev.Key, name) is not null && !force) continue;  // never overwrite what the user planned (Read config does)
                if (vp.Disabled) { var off = Plan.Set(dev.Key, name); off.Mode = "off"; off.Tagged = new(); changed = true; continue; }
                var pp = Plan.Set(dev.Key, name);
                pp.Mode = vp.Tagged.Count > 0 || vp.Trunk ? "trunk" : "access";
                pp.Pvid = vp.Pvid;
                pp.Tagged = vp.Tagged.ToList();
                foreach (var t in vp.Tagged.Append(vp.Pvid).Where(t => t > 0 && Plan.Vlan(t) is null)) Plan.Vlans.Add(new PlanVlan { Id = t, Color = Plan.Vlans.Count + 1 });
                changed = true;
            }
        }
        if (changed) { Save(); RefreshPlan(true); }
    }

    /// <summary>Called by the Vendor logins page after "Pull now": show the result in the rack straight away.</summary>
    /// <summary>
    /// Called after a login was read (Vendor logins page, Read config): the rack is rebuilt to match the real network.
    /// The real devices take the place of the planned ones, the routers' configuration becomes the network plan
    /// (VLANs, subnets, DHCP pools, port VLANs, WAN), and neighbours become cables. The rack file is backed up first.
    /// </summary>
    public void OnVendorPulled(VendorPull pull, string site)
    {
        if (Site.Length == 0) { Status = "Open or run a scan first: live data is kept per site."; return; }
        VendorService.SaveCache(site, pull);
        // off site: what the router reported is the scan of that site, for every page
        if (VendorService.RemoteLogins(site).Any(a => a.Id == pull.AccountId))
        {
            var scan = RemoteScan.SaveFromPull(site, pull);
            AppState.Alerts.OnNewScan(site, scan, partial: VendorService.ScanLogins(site).Skip(1).Any());   // only this login was read
            if (AppState.SameSite(site, Site)) { AppState.CurrentScan = scan; Load(scan); }
        }
        if (!AppState.SameSite(site, Site)) { _lastConfigText = Status = $"{pull.Note} Saved for site {site}. Switch to {site} and press Read config & build rack to update its rack."; return; }
        BackupLayout("read-config");
        LoadSockets();
        var pulls = new[] { pull };
        int neighbours = AddNeighborDevices(pulls);
        var adopted = AdoptPlannedTwins();
        ImportVendorVlans(pulls, force: true);
        var r = AutoPlace();
        if (PopulateCables) KeepSuggestedCables();
        var cfg = ApplyRouterConfigs(pulls);
        Save();
        RefreshSuggested();
        RefreshPlan(true);
        _lastConfigText = $"{pull.Note} " +
                 (adopted.Count > 0 ? $"Real devices replaced the planned ones: {string.Join(", ", adopted)}. " : "") +
                 (r.added > 0 ? $"Added {r.added} device{(r.added == 1 ? "" : "s")} to the rack" + (neighbours > 0 ? $" ({neighbours} found as neighbours)" : "") + ". " : "") +
                 (cfg.Length > 0 ? cfg + " " : "The rack already had them; ports, clients and VLANs are updated. ") +
                 "Your rack before this read is saved as netrecon_rack_layout.before-read-config-*.json in the site folder.";
        Status = _lastConfigText;
        OnPropertyChanged(nameof(VendorLoginCount));
        CheckForeign();
    }
}
