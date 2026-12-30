using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using NetReconDesk.Models;

namespace NetReconDesk.Services.Vendors;

/// <summary>
/// Scan of a site this PC is not at. Nothing is sent to the network this PC is on: the site's router (reached on its public
/// address) is asked what is behind it, and on MikroTik the router itself sweeps its LANs (/tool/ip-scan). The answer is
/// written as a normal scan.json of the site, so every page shows it like any other scan.
/// </summary>
public static class RemoteScan
{
    public sealed class Result
    {
        public ScanData? Scan;
        public List<VendorPull> Pulls { get; } = new();
        public List<string> Pulled { get; } = new();
        public List<string> Failed { get; } = new();
        public bool LoginFailed;
        public string FailedText => Failed.Count == 0 ? "No login to read this site with." : string.Join("; ", Failed);
    }

    /// <summary>Reads every login of a remote site once and saves the result as a scan. Scan is null when nothing could be read.</summary>
    public static async Task<Result> RunAsync(string site, Action<string>? progress, CancellationToken ct = default, Action<ScanStep>? step = null)
    {
        var r = new Result();
        var started = DateTime.Now;
        var logins = VendorService.ScanLogins(site);
        for (int i = 0; i < logins.Count; i++)
        {
            var a = logins[i];
            var part = ScanStep.Part(step, (double)i / logins.Count, (i + 1.0) / logins.Count);
            if (logins.Count > 1) part?.Invoke(new(0, $"Login {i + 1} of {logins.Count}"));
            if (ct.IsCancellationRequested) break;
            if (a.GetSecret().Length == 0) { r.Failed.Add($"{a.DisplayName}: no password saved, type it in the login first"); continue; }
            progress?.Invoke($"Reading {a.DisplayName}" + (a.Kind == "mikrotik" ? ", the router scans its own networks…" : "…"));
            try
            {
                var pull = await VendorService.PullAsync(a, ct, part);
                VendorService.SaveCache(site, pull);
                r.Pulls.Add(pull);
                r.Pulled.Add(a.DisplayName);
            }
            catch (VendorException e)
            {
                r.Failed.Add(ct.IsCancellationRequested ? $"{a.DisplayName}: stopped" : $"{a.DisplayName}: {e.Message}");
                if (e.Message.Contains("login failed")) r.LoginFailed = true;
            }
        }
        if (r.Pulls.Count > 0 && !ct.IsCancellationRequested) r.Scan = Save(site, r.Pulls, started);
        return r;
    }

    /// <summary>One login of a remote site was read by itself: save it as a scan, together with the site's other remote reads of the last minutes.</summary>
    public static ScanData SaveFromPull(string site, VendorPull pull)
    {
        var ids = VendorService.ScanLogins(site).Select(a => a.Id).ToHashSet();
        var pulls = VendorService.LoadCache(site).Where(p => p.AccountId != pull.AccountId && ids.Contains(p.AccountId) && (pull.Time - p.Time).Duration() < TimeSpan.FromMinutes(15)).Append(pull);
        return Save(site, pulls.ToList(), pull.Time);
    }

    private static ScanData Save(string site, List<VendorPull> pulls, DateTime started)
    {
        var dir = AppState.Sites.NewScanFolder(site);
        for (int n = 2; File.Exists(Path.Combine(dir, "scan.json")); n++) dir = AppState.Sites.NewScanFolder(site) + "_" + n;
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "scan.json"), Build(site, pulls, started).ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        return ScanData.Load(dir);
    }

    // ------------------------------------------------------------------ router JSON → scan.json

    private sealed class RHost
    {
        public string Ip = "", Mac = "", Model = "", Kind = "", Descr = "", Text = "", NetName = "";
        public double? Rtt;
        public List<string> Names { get; } = new();
        public SortedSet<string> Sources { get; } = new(StringComparer.Ordinal);
    }

    private static string S(JsonNode? o, string k) => (o as JsonObject)?[k]?.ToString() ?? "";

    public static JsonObject Build(string site, List<VendorPull> pulls, DateTime started)
    {
        var hosts = new Dictionary<string, RHost>();
        var nets = new List<(uint net, int bits)>();
        var gateways = new List<string>();
        var dns = new List<string>();
        var dhcp = new JsonArray();
        var vlans = new JsonObject();
        var findings = new JsonArray();
        var via = new List<string>();

        void Net(string cidr) { if (Ip4.TryHostCidr(cidr, out var ip, out var bits) && !nets.Contains((ip & Ip4.Mask(bits), bits))) nets.Add((ip & Ip4.Mask(bits), bits)); }
        bool InSite(string ip) => Ip4.TryParse(ip, out var v) && nets.Any(n => Ip4.In(v, n.net, n.bits) && (n.bits > 30 || (v != n.net && v != (n.net | ~Ip4.Mask(n.bits)))));
        RHost? Host(string ip, string mac, string name, string source)
        {
            if (!InSite(ip)) return null;
            if (!hosts.TryGetValue(ip, out var h)) hosts[ip] = h = new RHost { Ip = ip };
            if (h.Mac.Length == 0) h.Mac = mac.ToLowerInvariant();
            name = name.Trim().TrimEnd('.');
            if (name.Length > 0 && !h.Names.Contains(name, StringComparer.OrdinalIgnoreCase)) h.Names.Add(name);
            h.Sources.Add(source);
            return h;
        }

        // the networks of the site first, so that everything else can be checked against them
        var routers = new List<(JsonObject mt, List<(string iface, string cidr)> lans)>();
        var facts = new List<DeviceFact>();
        foreach (var p in pulls)
        {
            if (p.Source.Length > 0) via.Add(p.Source);
            if (p.MikrotikJson.Length > 0 && JsonNode.Parse(p.MikrotikJson) is JsonObject mt)
            {
                var lans = RouterConfigImport.LanNetworks(mt);
                routers.Add((mt, lans));
                facts.AddRange(RouterFacts.From(mt));
                foreach (var l in lans) Net(l.cidr);
            }
            foreach (var v in p.Vlans) { if (v.Subnet.Length > 0) Net(v.Subnet); vlans[v.Id.ToString()] = new JsonObject { ["names"] = new JsonArray(v.Name) }; }
        }
        // controllers that report devices but no subnets
        if (nets.Count == 0)
            foreach (var ip in pulls.SelectMany(p => p.Devices).SelectMany(d => d.Ports.SelectMany(x => x.Clients).Select(c => c.Ip).Append(d.Ip)))
                if (Ip4.TryParse(ip, out _) && !NetMap.IsPublic(ip) && !ip.StartsWith("127.") && !ip.StartsWith("0.")) Net(ip + "/24");

        foreach (var (mt, lans) in routers)
        {
            IEnumerable<JsonObject> Rows(string k) => (mt[k] as JsonArray ?? new JsonArray()).OfType<JsonObject>();
            var ifMac = Rows("interfaces").Where(x => S(x, "mac-address").Length > 0).GroupBy(x => S(x, "name")).ToDictionary(g => g.Key, g => S(g.First(), "mac-address"));
            var own = new HashSet<string>();
            foreach (var l in lans) own.Add(l.cidr.Split('/')[0]);
            // one device in the list, under its address on the main LAN (the bridge itself, not a VLAN on it), not one per network
            var bridges = Rows("bridges").Select(b => S(b, "name")).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (lans.Count > 0)
            {
                var (iface, cidr) = lans.OrderByDescending(l => bridges.Contains(l.iface))
                                        .ThenByDescending(l => Rows("bridge_ports").Count(b => S(b, "bridge").Equals(l.iface, StringComparison.OrdinalIgnoreCase))).First();
                var ip = cidr.Split('/')[0];
                gateways.Add(ip);
                var h = Host(ip, ifMac.GetValueOrDefault(iface, ""), S(mt, "identity"), "router login")!;
                h.Kind = "router";
                h.Model = $"MikroTik {(S(mt, "model") is { Length: > 0 } m ? m : S(mt, "board"))}".Trim();
                h.Descr = $"RouterOS {S(mt, "version")}" + (own.Count > 1 ? $" (also {string.Join(", ", own.Where(x => x != ip))})" : "");
            }
            foreach (var x in Rows("ip_scan").Where(x => !own.Contains(S(x, "address"))))
                if (Host(S(x, "address"), S(x, "mac-address"), "", "scanned by the router") is { } h)
                {
                    foreach (var n in new[] { S(x, "dns"), S(x, "netbios"), S(x, "snmp") }) if (n.Length > 0) Host(h.Ip, "", n, "scanned by the router");
                    var t = Regex.Match(S(x, "time"), @"^(?:(\d+)s)?(?:(\d+)ms)?(?:(\d+)us)?$");
                    if (t.Success && t.Length > 0)
                        h.Rtt = (double.TryParse(t.Groups[1].Value, out var sec) ? sec * 1000 : 0) + (double.TryParse(t.Groups[2].Value, out var ms) ? ms : 0) + (double.TryParse(t.Groups[3].Value, out var us) ? us / 1000 : 0);
                }
            foreach (var a in Rows("arp"))
                if (S(a, "mac-address").Length > 0 && S(a, "complete") != "false" && S(a, "disabled") != "true" && S(a, "status") is not ("failed" or "incomplete"))
                    Host(S(a, "address"), S(a, "mac-address"), "", "router ARP table");
            foreach (var l in Rows("leases").Where(l => S(l, "disabled") != "true"))
            {
                var ip = S(l, "active-address") is { Length: > 0 } aa ? aa : S(l, "address");
                var name = S(l, "host-name") is { Length: > 0 } hn ? hn : S(l, "comment");
                // a bound lease of a device that didn't answer is a device that has left
                if (hosts.ContainsKey(ip) || (S(l, "status") == "bound" && !Rows("ip_scan").Any()))
                    Host(ip, S(l, "mac-address"), name, "DHCP lease");
            }
            foreach (var n in Rows("neighbors"))
            {
                var ip = S(n, "address").Split(',')[0].Trim();
                if (ip.Length == 0) ip = S(n, "address4");
                if (own.Contains(ip) || Host(ip, S(n, "mac-address"), S(n, "identity"), "neighbour discovery") is not { } h) continue;
                if (h.Model.Length == 0) h.Model = $"{S(n, "platform")} {S(n, "board")}".Trim();
                if (h.Descr.Length == 0) h.Text = S(n, "system-description");
                if (h.Kind.Length == 0) h.Kind = RouterConfigImport.KindOf(new RouterConfigImport.Neighbor("", S(n, "identity"), ip, "", S(n, "platform"), S(n, "board"), "", RouterConfigImport.CapsOf(n), S(n, "system-description"), S(n, "interface-name").Contains("bridge", StringComparison.OrdinalIgnoreCase))) ?? "";
            }
            foreach (var srv in Rows("dhcp_servers").Where(x => S(x, "disabled") != "true"))
                if (lans.FirstOrDefault(l => l.iface == S(srv, "interface")) is { cidr: not null } lan && Ip4.TryHostCidr(lan.cidr, out var gip, out var gb))
                {
                    var net = $"{Ip4.Str(gip & Ip4.Mask(gb))}/{gb}";
                    var dn = Rows("dhcp_networks").FirstOrDefault(d => S(d, "address") == net);
                    var servers = S(dn, "dns-server").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    foreach (var d in servers) if (!dns.Contains(d)) dns.Add(d);
                    dhcp.Add(new JsonObject
                    {
                        ["server"] = lan.cidr.Split('/')[0], ["server_mac"] = ifMac.GetValueOrDefault(lan.iface, ""), ["subnet"] = net,
                        ["router"] = new JsonArray(S(dn, "gateway")), ["dns"] = new JsonArray(servers.Select(d => (JsonNode)d).ToArray()), ["domain"] = S(dn, "domain"),
                    });
                }
            if (S(mt, "_plain") == "true")
                findings.Add(new JsonObject
                {
                    ["severity"] = "high", ["title"] = "Router login goes over the internet without encryption",
                    ["detail"] = $"{S(mt, "_host")}: the RouterOS API (port 8728) answers on the public address and sends the user name and password in clear text. Use api-ssl (8729) with a certificate or a VPN, and allow the service only from the addresses you manage from.",
                });
        }
        foreach (var p in pulls)
            foreach (var d in p.Devices)
            {
                if (Host(d.Ip, d.Mac, d.Name, p.Source) is { } h)
                {
                    h.Kind = d.Kind; h.Model = $"{(d.Model.Contains(d.Vendor, StringComparison.OrdinalIgnoreCase) ? "" : d.Vendor + " ")}{d.Model}".Trim(); h.Descr = d.Firmware;
                }
                foreach (var c in d.Ports.SelectMany(x => x.Clients)) Host(c.Ip, c.Mac, c.Name, p.Source);
            }

        // the name of the network a device is in, for the ones that say nothing about themselves ("bridge_104_videonadzor")
        var named = routers.SelectMany(r => r.lans).Select(l => { Ip4.TryHostCidr(l.cidr, out var ip, out var bits); return (net: ip & Ip4.Mask(bits), bits, l.iface); }).ToList();
        foreach (var h in hosts.Values)
            if (Ip4.TryParse(h.Ip, out var v)) h.NetName = named.Where(n => Ip4.In(v, n.net, n.bits)).OrderByDescending(n => n.bits).FirstOrDefault().iface ?? "";

        string SubnetOf(string ip)
        {
            Ip4.TryParse(ip, out var v);
            var n = nets.Where(n => Ip4.In(v, n.net, n.bits)).OrderByDescending(n => n.bits).First();
            return $"{Ip4.Str(n.net)}/{n.bits}";
        }
        var list = new JsonArray();
        foreach (var h in hosts.Values.OrderBy(h => ScanData.IpKey(h.Ip)))
        {
            var vendor = OuiNames.Lookup(h.Mac);
            var (type, why) = Classify(h, vendor);
            list.Add(new JsonObject
            {
                ["ip"] = h.Ip, ["mac"] = h.Mac, ["vendor"] = vendor, ["model"] = h.Model, ["os"] = h.Descr.StartsWith("RouterOS") ? h.Descr : "",
                ["hostnames"] = new JsonArray(h.Names.Select(n => (JsonNode)n).ToArray()), ["type"] = type, ["type_label"] = TypeLabels.GetValueOrDefault(type, type),
                ["type_reasons"] = new JsonArray(why), ["subnet"] = SubnetOf(h.Ip), ["rtt_ms"] = h.Rtt,
                ["sources"] = new JsonArray(h.Sources.Select(n => (JsonNode)n).ToArray()), ["ports"] = new JsonObject(),
            });
        }
        var publicIp = routers.Select(x => S(x.mt, "_host")).FirstOrDefault(NetMap.IsPublic) ?? "";
        return new JsonObject
        {
            ["meta"] = new JsonObject
            {
                ["site"] = site, ["started"] = started.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture),
                ["duration_s"] = Math.Round(Math.Max(0, (DateTime.Now - started).TotalSeconds), 1), ["profile"] = "remote",
                ["version"] = "read through the router", ["npcap"] = false, ["admin"] = false, ["remote"] = true, ["remote_via"] = string.Join(", ", via.Distinct()),
            },
            ["local"] = new JsonObject
            {
                ["gateways"] = new JsonArray(gateways.Distinct().Select(g => (JsonNode)g).ToArray()), ["dns"] = new JsonArray(dns.Select(d => (JsonNode)d).ToArray()),
            },
            ["public"] = new JsonObject { ["ip"] = publicIp },
            ["subnets"] = new JsonArray(nets.OrderBy(n => n.net).Select(n => (JsonNode)$"{Ip4.Str(n.net)}/{n.bits}").ToArray()),
            ["hosts"] = list, ["findings"] = findings, ["dhcp_servers"] = dhcp, ["router_facts"] = RouterFacts.ToJson(facts), ["l2"] = new JsonObject { ["vlans"] = vlans },
        };
    }

    // ------------------------------------------------------------------ device type from name, vendor and model (same words as the engine, no ports here)

    private static readonly Dictionary<string, string> TypeLabels = new()
    {
        ["router"] = "Router / gateway", ["firewall"] = "Firewall", ["switch"] = "Switch", ["access-point"] = "Wi-Fi AP", ["nas"] = "NAS / storage",
        ["hypervisor"] = "Hypervisor", ["bmc/oob"] = "Out-of-band mgmt (iLO/iDRAC/IPMI)", ["printer"] = "Printer / MFP", ["camera/nvr"] = "Camera / NVR",
        ["voip"] = "VoIP phone/PBX", ["ups/pdu"] = "UPS / PDU", ["media/iot"] = "Media device", ["iot"] = "IoT / smart device", ["windows-server"] = "Windows server",
        ["windows"] = "Windows PC", ["linux"] = "Linux / Unix host", ["apple-mac"] = "Apple Mac", ["mobile"] = "Phone / tablet", ["unknown"] = "Unknown",
    };

    private static readonly (Regex rx, string type)[] Words = new[]
    {
        (@"idrac|integrated lights-out|\bilo\b|ipmi|megarac|xclarity|cimc", "bmc/oob"),
        (@"fortigate|fortinet|sophos|watchguard|sonicwall|palo ?alto|pfsense|opnsense|check ?point|netgate|draytek", "firewall"),
        (@"synology|diskstation|qnap|asustor|readynas|truenas|freenas|terramaster|unraid|\bnas\b|_nas", "nas"),
        (@"\bproxmox-ve\b|\bpve\d*\b|esxi|vcenter|xcp-ng|xenserver", "hypervisor"),
        (@"laserjet|officejet|deskjet|printer|kyocera|ricoh|brother|xerox|lexmark|konica|bizhub|epson|canon|\bnpi[0-9a-f]{6}\b", "printer"),
        (@"\bnvr|\bdvr|camera", "camera/nvr"),
        (@"avaya|mitel", "voip"),
        (@"\bapc\b|american power|smart-ups|eaton|cyberpower|schneider|\bups\b|\bpdu\b", "ups/pdu"),
        (@"chromecast|sonos|roku|apple ?tv|smart ?tv|webos|tizen|bravia|fire ?tv", "media/iot"),
        (@"espressif|tuya|shelly|esphome|tasmota|philips hue|signify|home ?assistant", "iot"),
        (@"\b(uap|u6|u7|eap\d{3})|access ?point|aironet|ruckus", "access-point"),
        (@"android|iphone|ipad|galaxy|pixel|oneplus|redmi|\(randomized", "mobile"),
        (@"macbook|\bimac|mac ?mini|mac ?pro", "apple-mac"),
        (@"\bwin-[a-z0-9]{11}\b|windows server|\bsrv|server", "windows-server"),
        (@"desktop-[a-z0-9]{7}|laptop-|windows|\bpc\b|-pc\b", "windows"),
        (@"ubuntu|debian|centos|fedora|raspberry|linux", "linux"),
        (@"mikrotik|routerboard|routeros|\bzte\b|technicolor|sagemcom|fritz|speedport", "router"),
        (@"samsung|xiaomi|oppo|vivo|motorola|honor|apple", "mobile"),
        (@"intel|realtek|dell|lenovo|hewlett|hp inc|asustek|micro-star|giga-byte|gigabyte|liteon|azurewave|chicony", "windows"),
    }.Select(x => (new Regex(x.Item1, RegexOptions.IgnoreCase | RegexOptions.Compiled), x.Item2)).ToArray();

    private static (string type, string why) Classify(RHost h, string vendor)
    {
        if (h.Kind.Length > 0)
            return (h.Kind switch { "ap" => "access-point", "nvr" or "camera" => "camera/nvr", "gateway" => "router", var k => k }, "says so itself");
        var self = $"{string.Join(' ', h.Names)} {h.Model} {h.Text} {vendor}";
        if (DeviceTyping.FromText(self) is { } t) return (t.type, $"'{t.word}'");
        var text = $"{string.Join(' ', h.Names)} {h.Model} {vendor}";
        foreach (var (rx, type) in Words) if (rx.Match(text) is { Success: true } m) return (type, $"'{m.Value}'");
        if (DeviceTyping.FromNetworkName(h.NetName) is { } byNet) return (byNet, $"is in the network '{h.NetName}'");
        return ("unknown", DeviceTyping.IsNetVendor(vendor) ? DeviceTyping.VendorOnly : "nothing known but its address");
    }
}

/// <summary>Vendor of a MAC address, from the IEEE list inside the app (engine/oui.txt, same as the engine's).</summary>
public static class OuiNames
{
    private static readonly Lazy<Dictionary<string, string>> Db = new(() =>
    {
        var db = new Dictionary<string, string>(40000);
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("oui.txt");
        if (s is null) return db;
        using var r = new StreamReader(s);
        while (r.ReadLine() is { } line) if (line.IndexOf('\t') == 8) db[line[..8].ToLowerInvariant()] = line[9..].Trim();
        return db;
    });

    public static string Lookup(string mac)
    {
        if (mac.Length < 8) return "";
        if (Db.Value.TryGetValue(mac[..8].ToLowerInvariant(), out var v)) return v;
        return int.TryParse(mac[..2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var b) && (b & 2) != 0 ? "(randomized / private MAC)" : "";
    }
}
