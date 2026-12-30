using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace NetRecon.Core;

/// <summary>The scan flow of the Windows engine's run(), minus everything that needs raw packets (ARP, Npcap, LLDP/CDP, DHCP discover).</summary>
public sealed class Scanner
{
    public const string Version = "1.0.12-android";

    private readonly ScanOptions _opt;
    private readonly LocalNetwork _net;
    private readonly IScanLog _log;
    public Inventory Inv { get; } = new();

    public Scanner(ScanOptions opt, LocalNetwork net, IScanLog log) { _opt = opt; _net = net; _log = log; }

    private void L(LogKind k, string s) => _log.Log(k, s);

    private static List<uint> HuntTargets()
    {
        var t = new List<uint>();
        var seen = new HashSet<uint>();
        void Add(uint a, uint b, uint c, uint d) { uint x = (a << 24) | (b << 16) | (c << 8) | d; if (seen.Add(x)) t.Add(x); }
        for (uint b = 0; b < 256; b++) { Add(192, 168, b, 1); Add(192, 168, b, 254); }
        for (uint a = 16; a < 32; a++) for (uint b = 0; b < 256; b++) Add(172, a, b, 1);
        for (uint a = 0; a < 256; a++) { Add(10, a, 0, 1); Add(10, a, 1, 1); }
        for (uint a = 0; a < 11; a++) for (uint b = 2; b < 256; b++) Add(10, a, b, 1);
        return t;
    }

    /// <summary>VPN overlays (port of the engine 1.0.7 overlay_discovery): ARP/broadcast don't cross them and their ranges are far too
    /// big to sweep, so peers come from the VPN (Tailscale CLI where there is one, routes of the VPN network) and are probed with
    /// long timeouts only when "probe VPN peers" is on. Android can't read the Tailscale peer list: type peer IPs in Extra ranges.</summary>
    private void OverlayDiscovery(Inventory inv, ScanOptions opt, List<Net> localNets, CancellationToken ct)
    {
        bool probe = opt.IncludeVpn || inv.OverlayOf(_net.Ip).Length > 0;
        var routed = new SortedSet<Net>(_net.VpnRoutes.Where(r => r.Prefix >= 8 && Ip.IsPrivate(r.Addr) && Ip.VpnRangeKind(r.Addr).Length == 0
                                                            && !inv.Overlays.Any(o => o.net.Equals(r))));
        bool ts = inv.Overlays.Any(o => o.kind.Contains("Tailscale") || (o.net.Addr >> 24) == 100);
        if (ts)
        {
            var st = Tailscale.TryStatus();
            if (st is not null)
            {
                var rts = new List<Net>();
                int n = Tailscale.Apply(inv, st, out var sum, rts);
                foreach (var r in rts) if (Ip.IsPrivate(r.Addr)) routed.Add(r);
                inv.Local["tailscale"] = sum;
                L(LogKind.Good, $"Tailscale {sum["tailnet"].S()}: {n} peers, {sum["online"].N()} online ({sum["direct"].N()} direct, {sum["relayed"].N()} relayed via DERP)");
            }
            else L(LogKind.Info, "Tailscale is on, but Android doesn't let other apps read its peer list - type peer IPs (100.x.y.z, see the Tailscale app) or subnets in Extra ranges to scan them");
        }
        var peers = new List<uint>();
        lock (inv.Mu)
            foreach (var (ip, h) in inv.Hosts)
            {
                if (ip == _net.Ip || h.Info.Has("this_scanner") || inv.OverlayOf(ip).Length == 0) continue;
                if (h.Info.Has("vpn_online") && !h.Info["vpn_online"].T()) continue;
                if (_net.OtherInterfaces.Any(o => o.ip == ip)) continue;
                if (opt.Ranges.Any(r => Net.TryParse(r, out var rn) && rn.Contains(ip))) continue;   // typed: already swept, always scanned
                peers.Add(ip);
            }
        if (probe && peers.Count > 0)
        {
            _log.Stage("Probing VPN peers", 0.22);
            L(LogKind.Info, $"probing {peers.Count} VPN peers (unicast, long timeouts for relayed paths) ...");
            var a = Probes.OverlayAlive(inv, peers, "vpn-ping", ct);
            L(LogKind.Good, $"{a.Count} of {peers.Count} VPN peers answered");
        }
        else if (peers.Count > 0) L(LogKind.Info, $"{peers.Count} VPN peers listed, not probed (turn on \"probe VPN overlay peers\" to scan them)");
        if (routed.Count == 0) return;
        inv.Local["vpn_routed_subnets"] = new JsonArray(routed.Select(r => (JsonNode)r.ToString()).ToArray());
        if (!probe) { L(LogKind.Info, $"subnets reachable through the VPN: {string.Join(", ", routed).Cut(300)} - not swept (turn on VPN probing or add them to Extra ranges)"); return; }
        foreach (var r in routed)
        {
            if (ct.IsCancellationRequested) break;
            if (inv.ExtraSubnets.Contains(r) || localNets.Any(n => n.Contains(r.Addr) || r.Contains(n.Addr))) continue;
            if (r.Count > 1024) { L(LogKind.Warn, $"{r} (through VPN) is large - skipped; add it to Extra ranges to sweep it"); continue; }
            inv.ExtraSubnets.Add(r);
            _log.Stage($"Sweeping {r} via VPN", 0.24);
            var a = Probes.OverlayAlive(inv, r.Hosts(), "vpn-subnet", ct, true);
            L(LogKind.Good, $"  {a.Count} hosts alive in {r} (through VPN)");
        }
    }

    /// <summary>Runs the scan and writes scan.json/report.html into <paramref name="outdir"/>. Returns the report path.</summary>
    public string Run(string outdir, CancellationToken ct)
    {
        var inv = Inv;
        var opt = _opt;
        inv.Started = DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss");
        var t0 = DateTime.Now;
        if (_net.Ip == 0) throw new InvalidOperationException("No IPv4 address - connect the phone to the Wi-Fi you want to scan.");

        var lan = new Net(_net.Ip, _net.Prefix <= 0 ? 24 : _net.Prefix);
        var localNets = new List<Net> { lan };
        var local = new JsonObject
        {
            ["iface"] = _net.Iface, ["description"] = _net.Description, ["ip"] = Ip.Str(_net.Ip), ["prefix"] = _net.Prefix,
            ["mac"] = _net.Mac, ["hostname"] = _net.Hostname, ["os"] = "Android " + _net.DeviceModel,
            ["networks"] = new JsonArray(lan.ToString()), ["gateways"] = _net.Gateways.ToJson(), ["dns"] = _net.Dns.ToJson(),
            ["dns_suffix"] = _net.Domains.ToJson(), ["platform"] = "android",
        };
        if (_net.DhcpServer.Length > 0) local["dhcp_server"] = _net.DhcpServer;
        if (_net.Ssid.Length > 0) { local["wifi_ssid"] = _net.Ssid; local["wifi_bssid"] = _net.Bssid; }
        inv.Local = local;

        // VPN overlays: other interfaces of the phone (tun0 = Android VPN app, Tailscale etc.) + well-known ranges
        var ov = new JsonArray();
        // engine 1.0.10: overlay peers are only enumerated with "probe VPN peers" on, or when the phone itself sits on an overlay (no LAN)
        bool listOvl = opt.IncludeVpn || Ip.VpnRangeKind(_net.Ip).Length > 0;
        foreach (var (name, desc, ip, prefix) in _net.OtherInterfaces)
        {
            var kind = Ip.VpnAdapterKind(name, desc);
            if (kind.Length == 0) kind = Ip.VpnRangeKind(ip);
            if (kind.Length == 0 && name.StartsWith("tun")) kind = "VPN app (" + name + ")";
            if (kind.Length == 0 || ip == 0) continue;
            var n = new Net(ip, prefix > 0 ? prefix : 24);
            // Tailscale/WireGuard on Android: tun0 carries 100.x.y.z/32 - the overlay is the whole well-known range
            if (n.Prefix >= 31 && Ip.VpnRangeKind(ip).Length > 0) n = (ip >> 24) == 100 ? new Net(ip, 10) : new Net(ip, 8);
            inv.Overlays.Add((n, kind));
            ov.Add(new JsonObject { ["kind"] = kind, ["iface"] = name, ["description"] = desc, ["net"] = n.ToString(), ["ip"] = Ip.Str(ip), ["scanning_adapter"] = false });
            L(LogKind.Warn, $"VPN overlay: \"{name}\" ({kind}) {n} - {(!listOvl ? "peers not listed (turn on \"Also probe VPN overlay peers\" to include them)" : opt.IncludeVpn ? "peers listed and probed" : "peers listed, not probed")}");
        }
        local["vpn_overlays"] = ov;
        if (inv.OverlayOf(_net.Ip).Length > 0) L(LogKind.Warn, "the phone's main network looks like a VPN overlay - turn the VPN app off to scan the LAN");

        L(LogKind.Info, $"{_net.Description} {_net.Iface}  ip {Ip.Str(_net.Ip)}/{_net.Prefix}  gw {string.Join(",", _net.Gateways)}  dns {string.Join(",", _net.Dns)}");
        if (_net.Ssid.Length > 0) L(LogKind.Warn, $"Wi-Fi \"{_net.Ssid}\" - Android without root can't see MAC addresses, LLDP/CDP or VLAN tags; Windows PCs still report their MAC via NetBIOS");

        bool hm = opt.Hosts.Count > 0;
        var hostSet = new SortedSet<uint>();
        if (hm)
        {
            foreach (var s in opt.Hosts) if (Ip.TryParse(s, out var x) && Ip.ValidHost(x)) hostSet.Add(x);
            if (hostSet.Count == 0) throw new InvalidOperationException("no valid device IP");
            L(LogKind.Info, $"device audit: {string.Join(", ", opt.Hosts)} (no network sweep)");
        }
        var me = inv.Add(_net.Ip, _net.Mac, "self", _net.Hostname);
        if (me is not null) me.Info["this_scanner"] = true;
        if (_net.DhcpServer.Length > 0 && !hm)
        {
            var h = inv.Add(_net.DhcpServer, "", "dhcp-server");
            if (h is not null) h.Info["dhcp_server"] = true;
        }

        bool auditOn = !opt.NoAudit && (opt.Profile != "quick" || opt.ForceAudit || hm);
        var comms = (opt.Snmp.Length > 0 ? opt.Snmp : auditOn ? "public,private" : "").Split(',').Select(c => c.Trim()).Where(c => c.Length > 0).ToList();
        if (auditOn) L(LogKind.Info, "security audit enabled (SMB/RDP/TLS/VNC/FTP/DB checks, default SNMP communities, egress test)");

        using var listenStop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task? llmnr = hm ? null : Task.Run(() => Probes.ListenLlmnr(inv, _net.Ip, listenStop.Token));
        Task? mdns = null, ssdp = null;
        var bigNets = new List<string>();
        try
        {
            if (!hm)
            {
                _log.Stage("mDNS / SSDP", 0.02);
                mdns = Task.Run(() => Probes.MdnsDiscover(inv, _net.Ip, 3500, ct));
                ssdp = Task.Run(() => Probes.SsdpSearch(inv, _net.Ip, 4000, ct));
                foreach (var n0 in localNets)
                {
                    var n = n0;
                    if (ct.IsCancellationRequested) break;
                    if (n.Count > (ulong)opt.MaxHosts && !opt.Force)
                    {
                        int p = 32;
                        while ((1UL << (32 - p)) < (ulong)opt.MaxHosts) p--;
                        var cap = new Net(_net.Ip, p);
                        L(LogKind.Warn, $"{n} is large ({n.Count} addrs) - sweeping {cap} only");
                        bigNets.Add(n.ToString());
                        n = cap;
                    }
                    _log.Stage($"Sweeping {n}", 0.05);
                    L(LogKind.Info, $"ping + TCP sweep {n} ...");
                    var tg = n.Hosts().Where(x => x != _net.Ip).ToList();
                    var alive = Probes.IcmpSweep(inv, tg, "icmp", ct).ToHashSet();
                    L(LogKind.Good, $"ICMP: {alive.Count} hosts answered");
                    if (opt.Profile != "quick" || alive.Count < 2)
                    {
                        var rest = tg.Where(x => !alive.Contains(x)).ToList();
                        var t = Probes.TcpAlive(inv, rest, ct);
                        L(LogKind.Good, $"TCP ping: {t.Count} more hosts");
                    }
                }
                foreach (var r in opt.Ranges)
                {
                    if (!Net.TryParse(r, out var n) || ct.IsCancellationRequested) continue;
                    if (n.Count > 4096) { L(LogKind.Warn, $"{n} is too large for a phone - skipped (max /20)"); continue; }
                    inv.ExtraSubnets.Add(n);
                    _log.Stage($"Sweeping {n}", 0.2);
                    L(LogKind.Info, $"sweeping extra range {n} ...");
                    var tg = n.Hosts();
                    if (inv.OverlayOf(n.Addr).Length > 0 || _net.VpnRoutes.Any(v => v.Contains(n.Addr)))
                    {   // through a VPN (Tailscale peer, subnet router, possibly relayed via DERP): long timeouts + retries
                        var va = Probes.OverlayAlive(inv, tg, "icmp", ct, tg.Count > 16);
                        L(LogKind.Good, $"{va.Count} hosts alive in {n} (through VPN)");
                        continue;
                    }
                    var all = Probes.IcmpSweep(inv, tg, "icmp", ct).ToHashSet();
                    if (opt.Profile != "quick") foreach (var x in Probes.TcpAlive(inv, tg.Where(x => !all.Contains(x)).ToList(), ct)) all.Add(x);
                    L(LogKind.Good, $"{all.Count} hosts alive in {n}");
                }
                // engine 1.0.10: VPN overlay peers are only enumerated/listed when "Also probe VPN overlay peers" is on, or when the
                // phone has no LAN and is itself on an overlay. Otherwise the device list stays limited to the LAN and typed ranges.
                bool probeOvlPeers = opt.IncludeVpn || inv.OverlayOf(_net.Ip).Length > 0;
                if (inv.Overlays.Count > 0 && probeOvlPeers && !ct.IsCancellationRequested) OverlayDiscovery(inv, opt, localNets, ct);
                if (opt.Profile == "deep" && !ct.IsCancellationRequested)
                {
                    var tg = HuntTargets();
                    _log.Stage("Hunting other subnets", 0.25);
                    L(LogKind.Info, $"hunting for other internal subnets ({tg.Count} probes to x.x.x.1 / .254) ...");
                    var alive = Probes.IcmpSweep(inv, tg, "hunt", ct, 800, 128);
                    var found = new SortedSet<Net>(alive.Where(a => !localNets.Any(n => n.Contains(a))).Select(a => new Net(a, 24)));
                    L(LogKind.Good, $"found {found.Count} other subnets responding: {string.Join(", ", found).Cut(300)}");
                    foreach (var n in found.Take(opt.MaxSweep))
                    {
                        if (ct.IsCancellationRequested) break;
                        inv.ExtraSubnets.Add(n);
                        var a = Probes.IcmpSweep(inv, n.Hosts(), "icmp", ct);
                        L(LogKind.Good, $"  {n}: {a.Count} hosts");
                    }
                }
            }
            else
            {
                foreach (var x in hostSet) inv.Add(x, "", "target");
                Probes.IcmpSweep(inv, hostSet.ToList(), "icmp", ct);
            }
            mdns?.Wait(ct);

            // ---- targets
            var targets = new List<uint>();
            var vpnTargets = new List<uint>();   // VPN peers get longer timeouts (relayed paths)
            lock (inv.Mu)
            {
                int skipped = 0, offline = 0;
                var asked = opt.Ranges.Select(r => Net.TryParse(r, out var n) ? n : (Net?)null).Where(n => n is not null).Select(n => n!.Value).ToList();
                bool probeOvl = opt.IncludeVpn || inv.OverlayOf(_net.Ip).Length > 0;
                foreach (var (ip, h) in inv.Hosts)
                {
                    if (ip == _net.Ip) continue;
                    bool ovl = inv.OverlayOf(ip).Length > 0 || h.Sources.Contains("vpn-subnet");
                    bool typed = asked.Any(n => n.Contains(ip));   // ranges/IPs typed by the user are always scanned
                    if (hm) { if (hostSet.Contains(ip)) (ovl ? vpnTargets : targets).Add(ip); continue; }
                    if (ovl && !typed && !probeOvl) { skipped++; continue; }
                    if (ovl && !typed && h.Info.Has("vpn_online") && !h.Info["vpn_online"].T() && !h.Info.Has("vpn_reachable")) { offline++; continue; }
                    (ovl ? vpnTargets : targets).Add(ip);
                }
                if (skipped > 0) L(LogKind.Info, $"{skipped} VPN overlay peers not port-scanned (they are not on the customer LAN)");
                if (offline > 0) L(LogKind.Info, $"{offline} Tailscale peers are offline - listed, not port-scanned");
            }
            var ports = opt.Ports.Length > 0 ? Txt.ParsePorts(opt.Ports) : (opt.Profile == "quick" ? Probes.QuickPorts : Probes.CommonPorts).ToList();
            if (auditOn) foreach (var p in Audit.AuditPorts) if (!ports.Contains(p)) ports.Add(p);
            if (!ct.IsCancellationRequested)
            {
                _log.Stage($"Port scan: {targets.Count} hosts", 0.3);
                L(LogKind.Info, $"port scan: {targets.Count} hosts x {ports.Count} ports ...");
                int open = Probes.PortScan(inv, targets, ports, opt.TimeoutMs, opt.Workers, ct, f => _log.Stage($"Port scan: {targets.Count} hosts", 0.3 + 0.3 * f));
                if (vpnTargets.Count > 0 && !ct.IsCancellationRequested)
                {
                    int vt = Math.Max(opt.TimeoutMs, 2500);
                    L(LogKind.Info, $"port scan of {vpnTargets.Count} VPN peers (timeout {vt} ms for relayed paths) ...");
                    open += Probes.PortScan(inv, vpnTargets, ports, vt, opt.Workers, ct, f => _log.Stage($"Port scan: {vpnTargets.Count} VPN peers", 0.45 + 0.15 * f));
                }
                targets.AddRange(vpnTargets);
                L(LogKind.Good, $"{open} open ports");
            }
            if (opt.Profile != "quick" && !ct.IsCancellationRequested)
            {
                _log.Stage("Web titles / TLS certificates", 0.62);
                L(LogKind.Info, "grabbing banners / web titles / TLS certs ...");
                Probes.Banners(inv, ct);
            }
            if (!ct.IsCancellationRequested)
            {
                _log.Stage("NetBIOS / reverse DNS", 0.7);
                L(LogKind.Info, "NetBIOS / reverse DNS ...");
                int nb = Probes.NetbiosScan(inv, targets, ct);
                int rd = Probes.ReverseDns(inv, targets, ct);
                L(LogKind.Good, $"NetBIOS answers {nb}, rDNS names {rd}");
            }
            if (auditOn && !ct.IsCancellationRequested)
            {
                _log.Stage("Security audit probes", 0.76);
                L(LogKind.Info, "security audit: probing SMB / RDP / VNC / FTP / databases / TLS ...");
                Audit.ProbeHosts(inv, _net.Ip, ct, _log);
            }
            if (comms.Count > 0 && !ct.IsCancellationRequested)
            {
                _log.Stage("SNMP", 0.84);
                L(LogKind.Info, $"SNMP sweep (communities: {string.Join(", ", comms)}) ...");
                var found = Probes.SnmpSweep(inv, targets, comms, ct);
                L(LogKind.Good, $"SNMP answered by {found.Count} hosts");
                string[] swrx = { "switch", "catalyst", "procurve", "aruba", "routeros", "cisco", "juniper", "edgeswitch", "unifi", "netgear",
                                  "zyxel", "tp-link", "d-link", "hpe", "comware", "dell", "fs.com", "mikrotik" };
                foreach (var (ip, comm) in found)
                {
                    var d = inv.Find(ip)?.Snmp.At("sysDescr").S().ToLowerInvariant() ?? "";
                    if (!swrx.Any(d.Contains) || ct.IsCancellationRequested) continue;
                    L(LogKind.Info, $"  reading MAC/VLAN/LLDP tables from {ip} ...");
                    var t = Probes.SnmpSwitch(ip, comm, ct);
                    if (t.At("mac_count").N() > 0 || t.At("lldp").Arr().Count > 0)
                    {
                        inv.Switches[ip] = t;
                        L(LogKind.Good, $"  {ip}: {t.At("mac_count").N()} MACs on {t.At("ports").Obj().Count} ports, {t.At("lldp").Arr().Count} LLDP neighbours");
                    }
                }
            }
            // AD
            var doms = _net.Domains.Where(d => d.Contains('.') && !d.EndsWith(".local") || d.Length > 0).Distinct().ToList();
            if (doms.Count > 0 && _net.Dns.Count > 0 && !ct.IsCancellationRequested && !hm)
            {
                _log.Stage("Active Directory", 0.88);
                inv.Ad = Probes.AdDiscovery(inv, _net.Dns, doms, _log);
            }
            if (auditOn && !ct.IsCancellationRequested && !hm)
            {
                _log.Stage("Firewall egress / DNS checks", 0.9);
                L(LogKind.Info, "security audit: firewall egress / DNS bypass / zone transfer / Wi-Fi checks ...");
                Audit.NetworkProbes(inv, opt, _net, _log);
            }
            if (!opt.NoInternet && !ct.IsCancellationRequested && !hm)
            {
                inv.Pub = Probes.PublicInfo();
                if (inv.Pub.Has("ip")) L(LogKind.Good, $"public IP {inv.Pub.At("ip").S()} ({inv.Pub.At("org").S()})");
            }
            try { ssdp?.Wait(ct); } catch { }
        }
        catch (OperationCanceledException) { }
        finally
        {
            listenStop.Cancel();
            try { llmnr?.Wait(2000); } catch { }
        }
        if (ct.IsCancellationRequested) L(LogKind.Warn, "stopped - writing the report with what was found so far");

        // ---- analysis
        _log.Stage("Analysing", 0.95);
        if (hm)
        {
            lock (inv.Mu) foreach (var k in inv.Hosts.Keys.Where(k => !hostSet.Contains(k)).ToList()) inv.Hosts.Remove(k);
            local["device_audit"] = true;
        }
        var gateways = new HashSet<string>(_net.Gateways);
        foreach (var h in inv.Hosts.Values)
        {
            if (h.Mac.Length > 0) { h.Vendor = Oui.Lookup(h.Mac); h.Virt = Analyze.VendorVirtual(h.Mac); }
            if (h.Info.Has("this_scanner")) { h.Type = "this-scanner"; h.TypeReasons = new() { "this phone" }; if (_net.DeviceModel.Length > 0) h.Model = _net.DeviceModel; }
            else { var c = Analyze.Classify(h, inv, gateways); h.Type = c.type; h.TypeReasons = c.why; }
            h.Os = h.Info.Has("this_scanner") ? "Android" : Analyze.OsHint(h);
            if (h.Info["tailscale"] is JsonObject ts && ts["os"].S() is { Length: > 0 } tos && (h.Os.Length == 0 || h.Os.EndsWith("(TTL)"))) h.Os = tos;
            inv.TagOverlay(h);
        }
        inv.Findings = Analyze.MakeFindings(inv);
        if (auditOn) Audit.Evaluate(inv, gateways, _net, _log);
        if (bigNets.Count > 0)
            inv.Findings.Add(new JsonObject { ["severity"] = "info", ["title"] = "Large subnet only partially swept", ["detail"] = string.Join(", ", bigNets) + " - only the part around the phone was swept" });
        inv.Findings.Add(new JsonObject
        {
            ["severity"] = "info", ["title"] = "Layer-2 discovery not available on Android",
            ["detail"] = "Without root Android can't capture raw packets: no MAC addresses (except NetBIOS), LLDP/CDP switch port, VLAN tags, STP or rogue-DHCP detection. Run the Windows NetRecon on a cable for those.",
        });
        var subnetOf = new Dictionary<string, string>();
        var topo = Analyze.BuildTopology(inv, localNets, gateways, subnetOf);
        _log.Stage("Writing report", 0.98);
        var report = Report.ExportAll(inv, topo, subnetOf, outdir, opt, (DateTime.Now - t0).TotalSeconds);
        L(LogKind.Good, $"{inv.Hosts.Count} devices, report saved");
        _log.Stage("Done", 1);
        return report;
    }
}
