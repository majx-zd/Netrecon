using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NetRecon.Core;

/// <summary>classification, OS hints, findings, topology (port of analyze.cpp)</summary>
public static class Analyze
{
    public static readonly Dictionary<string, string> TypeLabel = new()
    {
        {"router", "Router / gateway"}, {"firewall", "Firewall"}, {"switch", "Switch"}, {"access-point", "Wi-Fi AP"},
        {"nas", "NAS / storage"}, {"hypervisor", "Hypervisor"}, {"bmc/oob", "Out-of-band mgmt (iLO/iDRAC/IPMI)"},
        {"printer", "Printer / MFP"}, {"camera/nvr", "Camera / NVR"}, {"voip", "VoIP phone/PBX"}, {"ups/pdu", "UPS / PDU"},
        {"media/iot", "Media device"}, {"iot", "IoT / smart device"}, {"domain-controller", "Domain controller"},
        {"windows-server", "Windows server"}, {"windows", "Windows PC"}, {"linux", "Linux / Unix host"},
        {"apple-mac", "Apple Mac"}, {"mobile", "Phone / tablet"}, {"this-scanner", "This phone"}, {"unknown", "Unknown"},
    };

    public static string VendorVirtual(string mac)
    {
        if (mac.Length < 8) return "";
        return mac[..8] switch
        {
            "00:50:56" or "00:0c:29" or "00:05:69" => "VMware", "00:15:5d" => "Hyper-V", "52:54:00" => "KVM/QEMU",
            "bc:24:11" => "Proxmox", "08:00:27" => "VirtualBox", "00:16:3e" => "Xen", _ => "",
        };
    }

    private static Regex R(string r) => new(r, RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly (Regex rx, string type, int w)[] Keywords =
    {
        (R("routeros|mikrotik|routerboard|winbox"), "router", 6),
        (R("fortigate|fortinet|sophos|watchguard|sonicwall|palo ?alto|pfsense|opnsense|check ?point|netgate|draytek|untangle|meraki mx"), "firewall", 8),
        (R("cisco ios|ios-xe|nx-os|catalyst|procurve|aruba ?os|arubaos|comware|junos|edgeswitch|unifi switch|usw-|netgear.*switch|switch"), "switch", 4),
        (R("unifi|uap|u6-|u7-|access ?point|aironet|ruckus|aruba.*ap|eap[0-9]{3}|omada|airos"), "access-point", 5),
        (R("synology|diskstation|qnap|asustor|readynas|truenas|freenas|terramaster|unraid"), "nas", 8),
        (R("proxmox|pve-|esxi|vmware esx|vcenter|hyper-v server|xcp-ng|xenserver|ovirt"), "hypervisor", 8),
        (R("idrac|integrated lights-out|\\bilo\\b|ipmi|supermicro bmc|megarac|\\bimm\\b|xclarity|cimc"), "bmc/oob", 9),
        (R("laserjet|officejet|deskjet|jetdirect|printer|kyocera|ricoh|brother|xerox|lexmark|konica|bizhub|epson|canon|imagerunner|_ipp|_pdl-datastream|_printer"), "printer", 6),
        (R("hikvision|dahua|axis|uniview|reolink|hanwha|vivotek|nvr|dvr|ipcam|network camera|_axis-video|rtsp"), "camera/nvr", 6),
        (R("yealink|polycom|grandstream|snom|fanvil|avaya|mitel|gigaset|cisco ip phone"), "voip", 6),
        (R("\\bapc\\b|smart-ups|network management card|eaton|cyberpower|schneider|\\bups\\b|\\bpdu\\b"), "ups/pdu", 6),
        (R("chromecast|googlecast|sonos|roku|apple ?tv|airplay|_raop|smart ?tv|webos|tizen|bravia|fire ?tv|shield"), "media/iot", 5),
        (R("espressif|tuya|shelly|esphome|tasmota|philips hue|_hap|homekit|home assistant|_matter|nest"), "iot", 5),
        (R("windows server|microsoft-iis|exchange|sharepoint"), "windows-server", 6),
        (R("msft 5\\.0|windows|microsoft-httpapi"), "windows", 3),
        (R("android-dhcp|android|iphone|ipad|galaxy|pixel|oneplus|redmi"), "mobile", 5),
        (R("macbook|imac|mac ?mini|mac ?pro|_companion-link|_afpovertcp"), "apple-mac", 5),
        (R("ubuntu|debian|centos|red ?hat|rocky|alma|fedora|openssh|linux|raspbian|raspberry"), "linux", 2),
        (R("zte|huawei|technicolor|sagemcom|fritz|speedport|zyxel|tp-link.*router|archer|gpon|\\bont\\b"), "router", 3),
    };

    private static string HostBlob(Host h)
    {
        var b = new System.Text.StringBuilder();
        b.Append(h.Vendor).Append(' ').Append(h.Model).Append(' ').Append(string.Join(" ", h.Hostnames)).Append(' ');
        foreach (var s in h.MdnsServices) b.Append(s).Append(' ');
        b.Append(h.Ssdp.ToJsonString()).Append(' ').Append(h.Dhcp.ToJsonString()).Append(' ').Append(h.Snmp.At("sysDescr").S()).Append(' ').Append(h.Info.At("mdns_name").S()).Append(' ');
        foreach (var p in h.Ports.Values)
            foreach (var kv in p)
                if (kv.Key is not "name" and not "status") b.Append(kv.Value).Append(' ');
        return b.ToString().ToLowerInvariant();
    }

    private static readonly Regex RxPhone = new("samsung|xiaomi|oneplus|oppo|vivo|motorola|huawei device|honor|realme");
    private static readonly Regex RxNet = new("cisco|juniper|aruba|hewlett packard enterprise|extreme|ubiquiti|mikrotik|routerboard|netgear|zyxel|d-link|tp-link|allied|edgecore|ruckus");
    private static readonly Regex RxPc = new("intel|realtek|dell|lenovo|hewlett|hp inc|asustek|micro-star|gigabyte|liteon|azurewave|chicony");

    public static (string type, List<string> why) Classify(Host h, Inventory inv, ISet<string> gateways)
    {
        var score = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var why = new Dictionary<string, List<string>>();
        void Vote(string t, int w, string r)
        {
            score[t] = score.GetValueOrDefault(t) + w;
            if (!why.ContainsKey(t)) why[t] = new();
            why[t].Add(r);
        }
        var ports = h.Ports.Keys.ToHashSet();
        bool Has(int p) => ports.Contains(p);
        var blob = HostBlob(h);
        int ttl = h.Ttl;

        if (gateways.Contains(h.Ip)) Vote("router", 12, "default gateway");
        if (h.Info.Has("dhcp_server")) Vote("router", 2, "DHCP server");
        foreach (var k in Keywords)
        {
            var m = k.rx.Match(blob);
            if (m.Success) Vote(k.type, k.w, "'" + m.Value + "'");
        }
        if (h.Info.Has("domain_controller") || h.Netbios.Has("domain_controller")) Vote("domain-controller", 15, "AD SRV / NetBIOS <1C>");
        if (Has(88) && Has(389) && Has(445) && (Has(53) || Has(636))) Vote("domain-controller", 12, "kerberos+ldap+smb");
        if (Has(8291) || Has(8728) || Has(8729)) Vote("router", 7, "winbox/api port");
        if (Has(8006)) Vote("hypervisor", 8, "port 8006");
        if (Has(902) && Has(443)) Vote("hypervisor", 6, "ports 902+443");
        if ((Has(5000) || Has(5001)) && !Has(3389)) Vote("nas", 2, "port 5000/5001");
        if (Has(9100) || Has(515) || Has(631)) Vote("printer", 6, "print ports");
        if (Has(554) || Has(37777)) Vote("camera/nvr", 3, "rtsp");
        if (Has(5060)) Vote("voip", 3, "sip");
        if (Has(3389) && Has(445)) Vote("windows", 4, "rdp+smb");
        else if ((Has(135) || Has(445)) && !Has(22)) Vote("windows", 3, "msrpc/smb");
        if (score.ContainsKey("windows") && (Has(1433) || Has(80) || Has(443) || Has(5985) || (h.Netbios.Has("file_server") && ports.Count > 5)))
            Vote("windows-server", 3, "server services");
        if (Has(22) && !Has(135) && !Has(445)) Vote("linux", 2, "ssh");
        if (Has(23) && !Has(135) && !Has(445) && !Has(3389)) Vote("switch", 1, "telnet");
        if (ttl > 0)
        {
            if (ttl > 128) { Vote("switch", 1, "ttl " + ttl); Vote("router", 1, "ttl " + ttl); }
            else if (ttl > 64) Vote("windows", 1, "ttl " + ttl);
            else Vote("linux", 1, "ttl " + ttl);
        }
        var vc = h.Dhcp.At("dhcp_vendor_class").S().ToLowerInvariant();
        if (vc.StartsWith("msft")) Vote("windows", 4, "DHCP class MSFT");
        if (vc.Contains("android")) Vote("mobile", 6, "DHCP class android");
        if (h.Vendor.StartsWith("(randomized")) Vote("mobile", 4, "randomized MAC");
        var v = h.Vendor.ToLowerInvariant();
        if (v.Contains("apple")) Vote(Has(22) || Has(445) || Has(548) || Has(5900) ? "apple-mac" : "mobile", 3, "Apple OUI");
        if (RxPhone.IsMatch(v) && ports.Count == 0) Vote("mobile", 3, "phone vendor OUI");
        if (RxNet.IsMatch(v)) Vote("switch", 2, "network vendor OUI");
        if (RxPc.IsMatch(v) && !score.ContainsKey("windows") && ports.Count == 0) Vote("windows", 1, "PC vendor OUI");
        if (score.Count == 0) return ("unknown", new());
        string best = "";
        int bs = -1;
        foreach (var kv in score) if (kv.Value > bs) { bs = kv.Value; best = kv.Key; }
        if (best == "windows" && score.GetValueOrDefault("windows-server") >= 3) best = "windows-server";
        return (best, why[best]);
    }

    private static readonly (Regex, string)[] OsRx =
    {
        (new("routeros"), "MikroTik RouterOS"), (new("windows server"), "Windows Server"),
        (new("msft 5\\.0|windows|microsoft"), "Windows"), (new("ubuntu"), "Ubuntu Linux"),
        (new("debian"), "Debian Linux"), (new("proxmox"), "Proxmox VE"), (new("esxi"), "VMware ESXi"),
        (new("synology|dsm"), "Synology DSM"), (new("qnap|qts"), "QNAP QTS"), (new("cisco ios"), "Cisco IOS"),
        (new("fortios|fortigate"), "FortiOS"), (new("android"), "Android"),
        (new("freebsd|pfsense|opnsense"), "FreeBSD"), (new("linux|openssh"), "Linux/Unix"),
    };

    public static string OsHint(Host h)
    {
        var blob = HostBlob(h);
        foreach (var (rx, os) in OsRx) if (rx.IsMatch(blob)) return os;
        int ttl = h.Ttl;
        if (ttl > 0) return ttl > 128 ? "Network OS (TTL)" : ttl > 64 ? "Windows (TTL)" : "Linux/Unix (TTL)";
        return "";
    }

    public static List<JsonObject> MakeFindings(Inventory inv)
    {
        var F = new List<JsonObject>();
        void Add(string sev, string title, string detail) => F.Add(new JsonObject { ["severity"] = sev, ["title"] = title, ["detail"] = detail });
        if (inv.Bproto.GetValueOrDefault("LLMNR") > 0 || inv.Bproto.GetValueOrDefault("NBNS") > 0)
            Add("medium", "LLMNR / NBT-NS broadcast name resolution in use",
                $"LLMNR {inv.Bproto.GetValueOrDefault("LLMNR")} / NBNS {inv.Bproto.GetValueOrDefault("NBNS")} packets seen - spoofable (Responder). Disable via GPO where possible.");
        (int port, string sev, string title)[] risky = { (23, "medium", "Telnet open"), (21, "low", "FTP open"), (5900, "medium", "VNC open"),
            (3389, "info", "RDP open"), (7547, "medium", "TR-069 open on LAN"), (1723, "low", "PPTP VPN") };
        foreach (var r in risky)
        {
            var hs = inv.Hosts.Values.Where(h => h.Ports.ContainsKey(r.port)).Select(h => h.Ip).ToList();
            if (hs.Count == 0) continue;
            int cnt = hs.Count;
            Add(r.sev, $"{r.title} ({cnt} host{(cnt > 1 ? "s" : "")})", string.Join(", ", hs.Take(40)));
        }
        var weak = new List<string>(); var conf = new List<string>(); var oob = new List<string>(); var httponly = new List<string>(); var apipa = new List<string>();
        var mgmt = new HashSet<string> { "router", "switch", "firewall", "access-point", "nas", "printer" };
        foreach (var h in inv.Hosts.Values)
        {
            var c = h.Snmp.At("community").S();
            if (c is "public" or "private") weak.Add(h.Ip + " (" + c + ")");
            if (h.MacConflicts.Count > 0) conf.Add(h.Ip + ": " + h.Mac + " / " + string.Join(", ", h.MacConflicts));
            if (h.Type == "bmc/oob") oob.Add(h.Ip);
            if (mgmt.Contains(h.Type) && h.Ports.ContainsKey(80) && !h.Ports.Keys.Any(Probes.HttpsPorts.Contains)) httponly.Add(h.Ip);
            if (h.Ip.StartsWith("169.254.")) apipa.Add(h.Ip);
        }
        if (weak.Count > 0) Add("high", "SNMP with default community", string.Join(", ", weak));
        if (conf.Count > 0) Add("medium", "IP address conflicts / proxy-ARP", string.Join("; ", conf));
        if (oob.Count > 0) Add("medium", "Out-of-band management reachable from this segment", string.Join(", ", oob));
        if (httponly.Count > 0) Add("low", "Management web UI over plain HTTP only", string.Join(", ", httponly));
        if (apipa.Count > 0) Add("low", "APIPA (169.254.x.x) hosts - DHCP failures", string.Join(", ", apipa));
        var order = new Dictionary<string, int> { { "high", 0 }, { "medium", 1 }, { "low", 2 }, { "info", 3 } };
        return F.OrderBy(f => order.GetValueOrDefault(f.At("severity").S(), 3)).ToList();
    }

    // ------------------------------------------------------------------ topology
    public static JsonObject BuildTopology(Inventory inv, List<Net> localNets, ISet<string> gateways, Dictionary<string, string> subnetOf)
    {
        var nodes = new SortedDictionary<string, JsonObject>(StringComparer.Ordinal);
        var edges = new List<JsonObject>();
        var seen = new HashSet<(string, string)>();
        JsonObject Node(string id, string label, string kind)
        {
            if (!nodes.TryGetValue(id, out var n)) { n = new JsonObject { ["id"] = id, ["label"] = label, ["kind"] = kind }; nodes[id] = n; }
            return n;
        }
        void Edge(string a, string b, string kind, string label = "")
        {
            if (a == b || seen.Contains((a, b)) || seen.Contains((b, a))) return;
            seen.Add((a, b));
            edges.Add(new JsonObject { ["source"] = a, ["target"] = b, ["kind"] = kind, ["label"] = label });
        }
        if (inv.Pub.Has("ip"))
        {
            var n = Node("internet", "Internet\n" + inv.Pub.At("ip").S(), "internet");
            n["detail"] = inv.Pub.DeepClone();
        }
        var all = new List<Net>(localNets);
        void AddNet(Net n) { if (!all.Contains(n)) all.Add(n); }
        foreach (var n in inv.ExtraSubnets) AddNet(n);
        foreach (var o in inv.Overlays) AddNet(o.net);
        foreach (var ip in inv.Hosts.Keys)
        {
            var k = Ip.VpnRangeKind(ip);
            if (k is "Radmin VPN" or "Hamachi") AddNet(new Net(ip, 8));
            else if (k.Length > 0) AddNet(new Net((100u << 24) | (64u << 16), 10));
        }
        foreach (var (ip, h) in inv.Hosts)
        {
            Net? best = null;
            foreach (var n in all) if (n.Contains(ip) && (best is null || n.Prefix > best.Value.Prefix)) best = n;
            var chosen = best ?? new Net(ip, 24);
            if (best is null) AddNet(chosen);
            subnetOf[h.Ip] = chosen.ToString();
        }
        var cnt = subnetOf.Values.GroupBy(x => x).ToDictionary(g => g.Key, g => g.Count());
        foreach (var n in all)
        {
            var s = n.ToString();
            bool local = localNets.Contains(n);
            if (!cnt.ContainsKey(s) && !local) continue;
            var nd = Node("net:" + s, s + "\n" + cnt.GetValueOrDefault(s) + " hosts", "subnet");
            nd["local"] = local;
        }
        var gwNodes = gateways.Where(g => inv.Find(g) is not null).ToList();
        foreach (var g in gwNodes) if (nodes.ContainsKey("internet")) Edge("internet", g, "wan");
        // switch port map from SNMP FDB
        var swOfMac = new Dictionary<string, (string sw, string port, int count)>();
        foreach (var (swIp, t) in inv.Switches)
            foreach (var p in t.At("ports").Obj())
            {
                var arr = p.Value.Arr();
                foreach (var m in arr.OfType<JsonObject>())
                {
                    var mac = m.At("mac").S();
                    if (!swOfMac.TryGetValue(mac, out var cur) || arr.Count < cur.count) swOfMac[mac] = (swIp, p.Key, arr.Count);
                }
            }
        foreach (var h in inv.Hosts.Values)
        {
            var label = h.Ip;
            if (h.Hostnames.Count > 0) label = h.Hostnames.OrderBy(x => x.Length).First().Split('.')[0];
            var n = Node(h.Ip, label, "host");
            n["type"] = h.Type;
            n["ip"] = h.Ip;
            if (h.Mac.Length > 0 && swOfMac.TryGetValue(h.Mac, out var sp) && sp.count <= 4 && sp.sw != h.Ip)
            {
                Edge(sp.sw, h.Ip, "switchport", sp.port);
                var sw = inv.Find(sp.sw);
                h.SwitchPort = (sw is not null && sw.Hostnames.Count > 0 ? sw.Hostnames[0] : sp.sw) + " " + sp.port;
            }
            else if (gwNodes.Contains(h.Ip)) Edge(h.Ip, "net:" + subnetOf[h.Ip], "gateway");
            else Edge("net:" + subnetOf[h.Ip], h.Ip, "member");
        }
        foreach (var n in all)
        {
            var s = n.ToString(); var id = "net:" + s;
            if (!nodes.ContainsKey(id)) continue;
            bool linked = false;
            foreach (var g in gwNodes) if (Ip.TryParse(g, out var a) && n.Contains(a)) { Edge(g, id, "gateway"); linked = true; }
            if (!linked && gwNodes.Count > 0) Edge(gwNodes[0], id, "routed?");
        }
        foreach (var (swIp, t) in inv.Switches)
            foreach (var nb in t.At("lldp").Arr().OfType<JsonObject>())
            {
                var remote = nb.At("remote").S().Split('.')[0].ToLowerInvariant();
                foreach (var h in inv.Hosts.Values)
                    foreach (var hn in h.Hostnames)
                        if (hn.Split('.')[0].ToLowerInvariant() == remote) Edge(swIp, h.Ip, "lldp", nb.At("local_port").S());
            }
        return new JsonObject
        {
            ["nodes"] = new JsonArray(nodes.Values.Select(x => (JsonNode)x).ToArray()),
            ["edges"] = new JsonArray(edges.Select(x => (JsonNode)x).ToArray()),
        };
    }
}
