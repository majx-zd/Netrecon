using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;

namespace NetReconDesk.Models;

/// <summary>
/// scan.json written by netrecon.exe (C++) or netrecon.py - same format.
/// Parsed loosely with JsonNode so older/newer engine versions keep loading.
/// </summary>
public sealed class ScanData
{
    public string Folder { get; init; } = "";
    public string JsonPath => Path.Combine(Folder, "scan.json");
    public string ReportPath => Path.Combine(Folder, "report.html");
    public JsonObject Raw { get; init; } = new();

    public string Site { get; init; } = "";
    public string Started { get; init; } = "";
    public DateTime? StartedAt { get; init; }
    public double DurationS { get; init; }
    public string Profile { get; init; } = "";
    public string EngineVersion { get; init; } = "";
    public bool Npcap { get; init; }
    public bool Admin { get; init; }
    /// <summary>Read through the site's router over the internet: devices only, no port scan and no security audit.</summary>
    public bool Remote { get; init; }
    public string RemoteVia { get; init; } = "";

    public string LocalIp { get; init; } = "";
    public string LocalIface { get; init; } = "";
    public string LocalMac { get; init; } = "";
    public string LocalHostname { get; init; } = "";
    public string WifiSsid { get; init; } = "";
    public List<string> Gateways { get; init; } = new();
    public List<string> Dns { get; init; } = new();
    public string PublicIp { get; init; } = "";
    public string PublicOrg { get; init; } = "";
    public string AdDomain { get; init; } = "";
    public List<string> VpnOverlays { get; init; } = new();   // "Radmin VPN 26.0.0.0/8 (adapter Radmin VPN)"

    public List<string> Subnets { get; init; } = new();
    public List<HostInfo> Hosts { get; init; } = new();
    /// <summary>Addresses left out because one device answered for all of them (the provider's router, proxy ARP).</summary>
    public HashSet<string> GhostIps { get; init; } = new();
    public string GhostMac { get; init; } = "";
    /// <summary>Networks of the internet provider that an older deep scan went into. Their devices are left out.</summary>
    public List<string> ForeignNets { get; init; } = new();
    public int ForeignCount { get; init; }
    public string LeftOutText => string.Join(" ", new[]
    {
        GhostIps.Count > 0 ? $"Left out: {GhostIps.Count} addresses where no device was found, only {GhostMac.ToUpperInvariant()} answering for all of them (most likely the provider's router)." : "",
        ForeignCount > 0 ? $"Left out: {ForeignCount} devices in the internet provider's network, reached over a public address. They are not at this site." : "",
    }.Where(s => s.Length > 0));
    public List<Finding> Findings { get; init; } = new();
    public List<DhcpServer> DhcpServers { get; init; } = new();
    public List<Neighbor> Neighbors { get; init; } = new();
    public Dictionary<string, SwitchTable> Switches { get; init; } = new();
    public List<TopoNode> TopoNodes { get; init; } = new();
    public List<TopoEdge> TopoEdges { get; init; } = new();
    public Dictionary<string, VlanInfo> Vlans { get; init; } = new();

    public SecuritySummary Security { get; init; } = new();

    public int OpenPortCount => Hosts.Sum(h => h.Ports.Count);

    public static ScanData Load(string pathOrFolder)
    {
        var path = Directory.Exists(pathOrFolder) ? Path.Combine(pathOrFolder, "scan.json") : pathOrFolder;
        var root = JsonNode.Parse(File.ReadAllText(path))?.AsObject() ?? throw new InvalidDataException("scan.json is empty");
        return Parse(root, Path.GetDirectoryName(Path.GetFullPath(path)) ?? "");
    }

    public static ScanData Parse(JsonObject root, string folder)
    {
        var meta = root["meta"] as JsonObject ?? new JsonObject();
        var local = root["local"] as JsonObject ?? new JsonObject();
        var pub = root["public"] as JsonObject ?? new JsonObject();
        var ad = root["ad"] as JsonObject ?? new JsonObject();
        var started = J.S(meta["started"]);
        DateTime? startedAt = DateTime.TryParse(started, out var dt) ? dt : null;

        var hosts = new List<HostInfo>();
        foreach (var h in J.Arr(root["hosts"])) if (h is JsonObject o) hosts.Add(HostInfo.Parse(o));
        hosts.Sort((a, b) => IpKey(a.Ip).CompareTo(IpKey(b.Ip)));

        var findings = J.Arr(root["findings"]).OfType<JsonObject>().Select(f => new Finding
        {
            Severity = J.S(f["severity"]).ToLowerInvariant(),
            Title = J.S(f["title"]),
            Evidence = J.S(f["detail"]),
        }).ToList();

        var dhcp = J.Arr(root["dhcp_servers"]).OfType<JsonObject>().Select(d => new DhcpServer
        {
            Server = J.S(d["server"]), Mac = J.S(d["server_mac"]), Subnet = J.S(d["subnet"]), Offered = J.S(d["offered"]),
            Router = string.Join(", ", J.Strs(d["router"])), Dns = string.Join(", ", J.Strs(d["dns"])), Domain = J.S(d["domain"]),
            Vlan = J.S(d["vlan"]),
        }).ToList();

        var l2 = root["l2"] as JsonObject ?? new JsonObject();
        var neigh = new List<Neighbor>();
        foreach (var n in J.Arr(l2["lldp"]).OfType<JsonObject>())
            neigh.Add(new Neighbor
            {
                Proto = "LLDP", Switch = J.S(n["sys_name"]), Port = J.S(n["port_id"]), PortDesc = J.S(n["port_desc"]),
                Vlan = J.S(n["pvid"]), VoiceVlan = J.S((n["med"] as JsonObject)?["voice_vlan"]), Model = J.S(n["sys_desc"]),
                Mgmt = string.Join(", ", J.Strs(n["mgmt_ip"])), Chassis = J.S(n["chassis_id"]),
            });
        foreach (var n in J.Arr(l2["cdp"]).OfType<JsonObject>())
            neigh.Add(new Neighbor
            {
                Proto = "CDP", Switch = J.S(n["device_id"]), Port = J.S(n["port_id"]), Vlan = J.S(n["native_vlan"]),
                VoiceVlan = J.S(n["voice_vlan"]), Model = J.S(n["platform"]), Mgmt = string.Join(", ", J.Strs(n["mgmt_ip"])),
                Chassis = J.S(n["src_mac"]),
            });

        var vlans = new Dictionary<string, VlanInfo>();
        if (l2["vlans"] is JsonObject vo)
            foreach (var kv in vo)
                if (kv.Value is JsonObject v)
                    vlans[kv.Key] = new VlanInfo { Id = kv.Key, Frames = (long)J.D(v["frames"]), Macs = (long)J.D(v["macs"]), Names = string.Join(", ", J.Strs(v["names"])) };

        var switches = new Dictionary<string, SwitchTable>();
        if (root["switches"] is JsonObject so)
            foreach (var kv in so)
                if (kv.Value is JsonObject s)
                {
                    var t = new SwitchTable { Ip = kv.Key, MacCount = (int)J.D(s["mac_count"]) };
                    if (s["ports"] is JsonObject po)
                        foreach (var p in po)
                            t.Ports[p.Key] = J.Arr(p.Value).OfType<JsonObject>().Select(m => new MacEntry { Mac = J.S(m["mac"]), Vlan = J.S(m["vlan"]) }).ToList();
                    switches[kv.Key] = t;
                }

        var topo = root["topology"] as JsonObject ?? new JsonObject();
        var nodes = J.Arr(topo["nodes"]).OfType<JsonObject>().Select(n => new TopoNode
        {
            Id = J.S(n["id"]), Label = J.S(n["label"]), Kind = J.S(n["kind"]), Type = J.S(n["type"]), Ip = J.S(n["ip"]),
        }).ToList();
        var edges = J.Arr(topo["edges"]).OfType<JsonObject>().Select(e => new TopoEdge
        {
            Source = J.S(e["source"]), Target = J.S(e["target"]), Kind = J.S(e["kind"]), Label = J.S(e["label"]),
        }).ToList();

        var subnets = J.Strs(root["subnets"]);
        VirtualMachines.Mark(hosts);
        var id = DeviceIdentity.Apply(hosts, root, folder);
        VirtualMachines.Mark(hosts);     // again, a guest is recognised by its type too
        subnets.RemoveAll(id.ForeignNets.Contains);
        return new ScanData
        {
            Folder = folder, Raw = root,
            Site = J.S(meta["site"]), Started = started, StartedAt = startedAt, DurationS = J.D(meta["duration_s"]),
            Profile = J.S(meta["profile"]), EngineVersion = J.S(meta["version"]), Npcap = J.B(meta["npcap"]), Admin = J.B(meta["admin"]), Remote = J.B(meta["remote"]), RemoteVia = J.S(meta["remote_via"]),
            LocalIp = J.S(local["ip"]), LocalIface = J.S(local["iface"]), LocalMac = J.S(local["mac"]), LocalHostname = J.S(local["hostname"]),
            WifiSsid = J.S(local["wifi_ssid"]), Gateways = J.Strs(local["gateways"]), Dns = J.Strs(local["dns"]),
            VpnOverlays = J.Arr(local["vpn_overlays"]).OfType<JsonObject>().Select(o => $"{J.S(o["kind"])}  {J.S(o["net"])}  (adapter {J.S(o["iface"])})").ToList(),
            PublicIp = J.S(pub["ip"]), PublicOrg = J.S(pub["org"]), AdDomain = J.S(ad["domain"]),
            GhostIps = id.Ghosts, GhostMac = id.GhostMac, ForeignNets = id.ForeignNets, ForeignCount = id.Foreign,
            Subnets = subnets, Hosts = hosts, Findings = findings, DhcpServers = dhcp, Neighbors = neigh,
            Switches = switches, TopoNodes = nodes, TopoEdges = edges, Vlans = vlans,
            Security = SecuritySummary.Parse(root["security"] as JsonObject, hosts),
        };
    }

    public static long IpKey(string ip)
    {
        var p = ip.Split('.');
        if (p.Length != 4) return long.MaxValue;
        long k = 0;
        foreach (var x in p) k = k * 256 + (int.TryParse(x, out var n) ? n : 0);
        return k;
    }
}

public sealed class HostInfo
{
    public string Ip { get; init; } = "";
    public string Mac { get; internal set; } = "";
    public string Vendor { get; internal set; } = "";
    public List<string> Hostnames { get; init; } = new();
    public string Type { get; private set; } = "";
    public string TypeLabel { get; private set; } = "";
    public string Os { get; private set; } = "";
    public string Model { get; internal set; } = "";
    public string Virtual { get; init; } = "";
    /// <summary>"Proxmox VM / container", "Docker container" … ("" = physical). Filled by VirtualMachines.Mark.</summary>
    public string VirtualKind { get; internal set; } = "";
    /// <summary>For the device page: the VM / container text, else what the engine wrote (VPN peers).</summary>
    public string VirtualChip => VirtualKind.Length > 0 ? VirtualKind : IsVpnPeer ? Virtual : "";
    public string Subnet { get; init; } = "";
    public string SwitchPort { get; init; } = "";
    public double? RttMs { get; init; }
    public int? Score { get; init; }
    public List<string> Sources { get; init; } = new();
    /// <summary>Other MAC addresses that answered for this IP in the same scan.</summary>
    public List<string> MacConflicts { get; init; } = new();
    public List<string> TypeReasons { get; private set; } = new();
    public List<PortInfo> Ports { get; init; } = new();
    public List<Finding> Audit { get; init; } = new();
    public string SnmpDescr { get; init; } = "";
    /// <summary>How many addresses of the scan answered with this device's MAC address (0 = fewer than DeviceTyping.SharedMin).</summary>
    public int SharedMac
    {
        get => _sharedMac;
        internal set { _sharedMac = value; if (value > 0) TypeReasons = TypeReasons.Append(SharedText).ToList(); }
    }
    private int _sharedMac;
    private string SharedText => $"same network card as {_sharedMac - 1} other addresses, probably one device answering for all of them";
    /// <summary>A recorder (NVR / DVR), told apart from a camera by its model or name.</summary>
    public bool IsRecorder => Type == "camera/nvr" && TypeLabel != DeviceIdentity.CameraLabel && (TypeLabel == DeviceIdentity.RecorderLabel || DeviceTyping.IsRecorder($"{Model} {string.Join(' ', Hostnames)} {SnmpDescr}"));
    /// <summary>The type is only likely (from the maker of the network card and the like).</summary>
    public bool TypeGuess { get; private set; }
    /// <summary>The type was set by the user.</summary>
    public bool TypeSet { get; private set; }
    public bool IsOutdoorAp => TypeLabel == DeviceIdentity.OutdoorLabel;
    /// <summary>Type for lists: "Smart TV ?" = a guess.</summary>
    public string TypeText => TypeGuess ? TypeLabel + " ?" : TypeLabel;
    public string TypeSure => TypeSet ? "set by you" : TypeGuess ? "a guess" : "";
    public bool IsScanner { get; init; }
    public string VpnOverlay { get; init; } = "";
    public bool IsVpnPeer => VpnOverlay.Length > 0;
    /// <summary>"Tailscale  relay (DERP fra)  online" etc. for the VPN chip; falls back to the overlay kind.</summary>
    public string VpnDetail { get; init; } = "";

    /// <summary>Runs Windows: PCs, servers, domain controllers, and this PC when the scan was made on Windows.</summary>
    public bool IsWindows => Type switch
    {
        "windows" or "windows-server" => true,
        "domain-controller" => !NonWindowsOs(Os),          // a Samba / Synology DC is not Windows
        "this-scanner" or "unknown" or "" => Os.StartsWith("Windows", StringComparison.Ordinal) && !Os.EndsWith("(TTL)", StringComparison.Ordinal),
        _ => false,
    };
    private static bool NonWindowsOs(string os) => os.Length > 0 && !os.StartsWith("Windows", StringComparison.Ordinal) && !os.EndsWith("(TTL)", StringComparison.Ordinal);

    public string Name => Hostnames.FirstOrDefault() ?? "";
    public string DisplayName => string.IsNullOrEmpty(Name) ? Ip : Name;
    public string PortSummary => string.Join(", ", Ports.Select(p => p.Port).Take(12)) + (Ports.Count > 12 ? " …" : "");
    public string VendorModel => string.IsNullOrEmpty(Model) ? Vendor : string.IsNullOrEmpty(Vendor) ? Model : $"{Vendor} · {Model}";
    public string ScoreText => Score?.ToString() ?? "–";
    public string WorstSeverity => Audit.Count == 0 ? "" : Audit.OrderBy(a => Finding.Rank(a.Severity)).First().Severity;
    public string SearchText { get; private set; } = "";

    public static HostInfo Parse(JsonObject o)
    {
        var ports = new List<PortInfo>();
        if (o["ports"] is JsonObject po)
            foreach (var kv in po)
            {
                var p = kv.Value as JsonObject ?? new JsonObject();
                ports.Add(new PortInfo
                {
                    Port = int.TryParse(kv.Key, out var n) ? n : 0, Service = J.S(p["name"]), Title = J.S(p["title"]),
                    Banner = J.S(p["banner"]), Server = J.S(p["server"]), Cert = J.S(p["cert_cn"] ?? p["cert"]),
                });
            }
        ports.Sort((a, b) => a.Port.CompareTo(b.Port));
        var info = o["info"] as JsonObject;
        var h = new HostInfo
        {
            Ip = J.S(o["ip"]), Mac = J.S(o["mac"]), Vendor = J.S(o["vendor"]), Hostnames = J.Strs(o["hostnames"]),
            Type = J.S(o["type"]), TypeLabel = J.S(o["type_label"]), Os = J.S(o["os"]), Model = J.S(o["model"]),
            Virtual = J.S(o["virtual"]), Subnet = J.S(o["subnet"]), SwitchPort = J.S(o["switch_port"]),
            RttMs = o["rtt_ms"] is null ? null : J.D(o["rtt_ms"]),
            Score = o["score"] is null ? null : (int)J.D(o["score"]),
            Sources = J.Strs(o["sources"]), MacConflicts = J.Strs(o["mac_conflicts"]), TypeReasons = J.Strs(o["type_reasons"]), Ports = ports,
            Audit = J.Arr(o["audit"]).OfType<JsonObject>().Select(Finding.Parse).OrderBy(f => Finding.Rank(f.Severity)).ToList(),
            SnmpDescr = J.S((o["snmp"] as JsonObject)?["sysDescr"]),
            IsScanner = info is not null && J.B(info["this_scanner"]),
            VpnOverlay = info is null ? "" : J.S(info["vpn_overlay"]),
            VpnDetail = VpnText(info),
        };
        h.UpgradeOldScan(o);
        h.FillSearch();
        return h;
    }

    internal void FillSearch() =>
        SearchText = string.Join(" ", new[] { IsWindows ? "windows os" : "", Ip, Mac, Vendor, TypeLabel, Os, Model, SwitchPort, Virtual, VpnDetail }
            .Concat(Hostnames).Concat(Ports.Select(p => p.Port + " " + p.Service + " " + p.Title))).ToLowerInvariant();

    /// <summary>What DeviceIdentity (or the user) says this device is.</summary>
    internal void Identify(DeviceIdentity.Verdict v, bool byUser)
    {
        (Type, TypeLabel, TypeGuess, TypeSet) = (v.Type, v.Label, v.Guess && !byUser, byUser);
        TypeReasons = v.Why.Length > 0 ? new() { v.Why } : new();
        if (_sharedMac > 0) TypeReasons.Add(SharedText);
        FillSearch();
    }

    /// <summary>
    /// Scans saved by engine 1.0.12 and older: "This laptop" is now "This PC", and VMs whose only "hypervisor" evidence was
    /// the Proxmox network-card vendor are typed again from their ports, name and TTL (same rules as engine 1.0.13).
    /// </summary>
    private void UpgradeOldScan(JsonObject o)
    {
        if (Type == "this-scanner" && TypeLabel is "This laptop" or "This PC")
        {
            TypeLabel = "This PC";
            if (Os.Length == 0) Os = "Windows";
            return;
        }
        if (DeviceTyping.Retype(this) is { } re)
        {
            (Type, TypeLabel) = (re.type, re.type switch { "camera/nvr" => "Camera / NVR", "voip" => "VoIP phone/PBX", "access-point" => "Wi-Fi AP", _ => "Unknown" });
            TypeReasons = new() { re.why };
            return;
        }
        if (Virtual != "Proxmox") return;
        var ports = Ports.Select(p => p.Port).ToHashSet();
        bool Has(int p) => ports.Contains(p);
        var text = string.Join(" ", Ports.Select(p => p.Detail).Concat(Hostnames).Append(Model).Append(SnmpDescr)).ToLowerInvariant();
        if (Has(8006) || (Has(902) && Has(443)) || text.Contains("proxmox") || text.Contains("pve-")) return;   // a real (nested) hypervisor

        var ttl = (int)J.D(o["ttl"]);
        if (ttl == 0) ttl = (int)J.D(o["ttl_passive"]);
        if (Os == "Proxmox VE")
            Os = text.Contains("linux") || text.Contains("openssh") ? "Linux/Unix"
               : ttl > 128 ? "Network OS (TTL)" : ttl > 64 ? "Windows (TTL)" : ttl > 0 ? "Linux/Unix (TTL)" : "";
        if (Type != "hypervisor" || TypeReasons.Any(r => r != "'proxmox'")) return;

        var winName = Hostnames.Any(n => WindowsName.IsMatch(n));
        var smb = (Has(3389) && Has(445)) || ((Has(135) || Has(445)) && !Has(22));
        var iis = text.Contains("windows server") || text.Contains("microsoft-iis");
        var win = iis || smb || winName || text.Contains("microsoft-httpapi") || (ttl is > 64 and <= 128 && !Has(22));
        if (win)
        {
            var server = iis || Has(1433) || Has(80) || Has(443) || Has(5985);
            (Type, TypeLabel) = server ? ("windows-server", "Windows server") : ("windows", "Windows PC");
            TypeReasons = new() { iis ? "IIS / Windows Server banner" : smb ? "msrpc/smb/rdp" : winName ? "default Windows computer name" : "ttl " + ttl };
        }
        else if (Has(22) || (ttl is > 0 and <= 64) || Os.StartsWith("Linux", StringComparison.Ordinal))
        {
            (Type, TypeLabel) = ("linux", "Linux / Unix host");
            TypeReasons = new() { Has(22) ? "ssh" : "ttl " + ttl };
        }
        else
        {
            (Type, TypeLabel) = ("unknown", "Unknown");
            TypeReasons = new();
        }
    }

    private static readonly System.Text.RegularExpressions.Regex WindowsName =
        new(@"^((desktop|laptop)-[a-z0-9]{7}|win-[a-z0-9]{11})(\..*)?$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    private static string VpnText(JsonObject? info)
    {
        if (info is null) return "";
        var kind = J.S(info["vpn_overlay"]);
        if (info["tailscale"] is not JsonObject t) return kind;
        var s = $"Tailscale {J.S(t["hostname"])}: {J.S(t["connection"])}";
        if (J.S(t["endpoint"]).Length > 0) s += " " + J.S(t["endpoint"]);
        if (J.S(t["os"]).Length > 0) s += $" ({J.S(t["os"])})";
        if (info["vpn_reachable"] is not null) s += ", answered probes";
        return s;
    }
}

public sealed class PortInfo
{
    public int Port { get; init; }
    public string Service { get; init; } = "";
    public string Title { get; init; } = "";
    public string Banner { get; init; } = "";
    public string Server { get; init; } = "";
    public string Cert { get; init; } = "";
    public string Detail => string.Join("  ·  ", new[] { Title, Server, Banner, Cert }.Where(s => !string.IsNullOrWhiteSpace(s)));
    public bool IsWeb => Port is 80 or 443 or 8080 or 8443 or 8000 or 8006 or 8888 or 9443 || Service.StartsWith("http");
}

public sealed class Finding
{
    public string Id { get; init; } = "";
    public string Severity { get; init; } = "info";
    public string Title { get; init; } = "";
    public string Category { get; init; } = "";
    public string Evidence { get; init; } = "";
    public string Why { get; init; } = "";
    public string Fix { get; init; } = "";
    public List<string> Hosts { get; init; } = new();
    public int Count { get; init; }
    public string HostsText => string.Join(", ", Hosts.Take(8)) + (Hosts.Count > 8 ? $" (+{Hosts.Count - 8})" : "");
    public string SeverityUpper => Severity.ToUpperInvariant();
    public bool HasWhy => !string.IsNullOrWhiteSpace(Why);
    public bool HasFix => !string.IsNullOrWhiteSpace(Fix);
    public bool HasEvidence => !string.IsNullOrWhiteSpace(Evidence);

    public static int Rank(string sev) => sev switch { "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 4 };

    public static Finding Parse(JsonObject f) => new()
    {
        Id = J.S(f["id"]), Severity = J.S(f["severity"]).ToLowerInvariant(), Title = J.S(f["title"]), Category = J.S(f["category"]),
        Evidence = J.S(f["evidence"] ?? f["detail"]), Why = J.S(f["why"]), Fix = J.S(f["fix"]), Hosts = J.Strs(f["hosts"]),
        Count = (int)J.D(f["count"]),
    };
}

public sealed class SecuritySummary
{
    public bool Present { get; init; }
    public int Score { get; init; }
    public string Grade { get; init; } = "–";
    public int Critical { get; init; }
    public int High { get; init; }
    public int Medium { get; init; }
    public int Low { get; init; }
    public int Info { get; init; }
    public List<Finding> Top { get; init; } = new();
    public List<Finding> Network { get; init; } = new();
    public List<int> EgressOpen { get; init; } = new();
    public bool DnsBypass { get; init; }

    public static SecuritySummary Parse(JsonObject? s, List<HostInfo> hosts)
    {
        if (s is null) return new SecuritySummary();
        var c = s["counts"] as JsonObject ?? new JsonObject();
        var probes = s["probes"] as JsonObject ?? new JsonObject();
        return new SecuritySummary
        {
            Present = true, Score = (int)J.D(s["score"]), Grade = J.S(s["grade"]) is { Length: > 0 } g ? g : "–",
            Critical = (int)J.D(c["critical"]), High = (int)J.D(c["high"]), Medium = (int)J.D(c["medium"]), Low = (int)J.D(c["low"]), Info = (int)J.D(c["info"]),
            Top = J.Arr(s["top"]).OfType<JsonObject>().Select(Finding.Parse).ToList(),
            Network = J.Arr(s["network"]).OfType<JsonObject>().Select(Finding.Parse).OrderBy(f => Finding.Rank(f.Severity)).ToList(),
            EgressOpen = J.Arr(probes["egress_open"]).Select(x => (int)J.D(x)).ToList(),
            DnsBypass = J.B(probes["dns_bypass_8888"]),
        };
    }
}

public sealed class DhcpServer
{
    public string Server { get; init; } = "";
    public string Mac { get; init; } = "";
    public string Subnet { get; init; } = "";
    public string Offered { get; init; } = "";
    public string Router { get; init; } = "";
    public string Dns { get; init; } = "";
    public string Domain { get; init; } = "";
    public string Vlan { get; init; } = "";
}

public sealed class Neighbor
{
    public string Proto { get; init; } = "";
    public string Switch { get; init; } = "";
    public string Port { get; init; } = "";
    public string PortDesc { get; init; } = "";
    public string Vlan { get; init; } = "";
    public string VoiceVlan { get; init; } = "";
    public string Model { get; init; } = "";
    public string Mgmt { get; init; } = "";
    public string Chassis { get; init; } = "";
}

public sealed class SwitchTable
{
    public string Ip { get; init; } = "";
    public int MacCount { get; init; }
    public Dictionary<string, List<MacEntry>> Ports { get; } = new();
}

public sealed class MacEntry
{
    public string Mac { get; init; } = "";
    public string Vlan { get; init; } = "";
}

public sealed class VlanInfo
{
    public string Id { get; init; } = "";
    public long Frames { get; init; }
    public long Macs { get; init; }
    public string Names { get; init; } = "";
}

public sealed class TopoNode
{
    public string Id { get; init; } = "";
    public string Label { get; init; } = "";
    public string Kind { get; init; } = "";
    public string Type { get; init; } = "";
    public string Ip { get; init; } = "";
}

public sealed class TopoEdge
{
    public string Source { get; init; } = "";
    public string Target { get; init; } = "";
    public string Kind { get; init; } = "";
    public string Label { get; init; } = "";
}

/// <summary>Small JsonNode helpers - tolerate nulls / numbers-as-strings.</summary>
internal static class J
{
    public static string S(JsonNode? n)
    {
        if (n is null) return "";
        if (n is JsonValue v)
        {
            if (v.TryGetValue<string>(out var s)) return s;
            if (v.TryGetValue<double>(out var d)) return d.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (v.TryGetValue<bool>(out var b)) return b ? "true" : "false";
        }
        return n.ToJsonString();
    }

    public static double D(JsonNode? n)
    {
        if (n is JsonValue v)
        {
            if (v.TryGetValue<double>(out var d)) return d;
            if (v.TryGetValue<string>(out var s) && double.TryParse(s, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out d)) return d;
        }
        return 0;
    }

    public static bool B(JsonNode? n) => n is JsonValue v && v.TryGetValue<bool>(out var b) && b;
    public static IEnumerable<JsonNode?> Arr(JsonNode? n) => n as JsonArray ?? new JsonArray();
    public static List<string> Strs(JsonNode? n) => Arr(n).Select(S).Where(s => s.Length > 0).ToList();
}
