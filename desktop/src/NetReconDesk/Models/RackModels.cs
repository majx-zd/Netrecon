using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Services;

namespace NetReconDesk.Models;

public sealed partial class PortDevice
{
    public string Switch { get; set; } = "";
    public string Port { get; set; } = "";
    public string Socket { get; set; } = "";
    public string Name { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Mac { get; set; } = "";
    public string Vendor { get; set; } = "";
    public string Type { get; set; } = "";
    public string Os { get; set; } = "";
    public string Vlan { get; set; } = "";
    public string Source { get; set; } = "";
    /// <summary>LLDP/CDP: the port on the neighbour this port is cabled to (lets a suggested cable know both ends).</summary>
    public string RemotePort { get; set; } = "";

    public string DisplayName => Name.Length > 0 ? Name : Ip.Length > 0 ? Ip : Mac;
    public string Short => DisplayName + (Ip.Length > 0 && Name.Length > 0 ? $" ({Ip})" : "");

    public string Details
    {
        get
        {
            var sb = new StringBuilder();
            void L(string k, string v) { if (v.Length > 0) sb.Append(k.PadRight(8)).Append(v).Append('\n'); }
            L("Name", Name); L("IP", Ip); L("MAC", Mac); L("Vendor", Vendor); L("Type", Type); L("OS", Os);
            L("VLAN", Vlan); L("Switch", Switch.Length > 0 ? $"{Switch} {Port}" : Port); L("Socket", Socket); L("Source", Source);
            return sb.ToString().TrimEnd();
        }
    }

    [RelayCommand] private void CopyIp() => Clip.Set(Ip);
    [RelayCommand] private void CopyMac() => Clip.Set(Mac);
    [RelayCommand] private void CopyName() => Clip.Set(Name);
    [RelayCommand] private void CopyVendor() => Clip.Set(Vendor);
    [RelayCommand] private void CopyAll() => Clip.Set(Details);

    public static string CsvHeader => "switch;port;socket;name;ip;mac;vendor;type;vlan;source";
    public string CsvLine => string.Join(";", new[] { Switch, Port, Socket, Name, Ip, Mac, Vendor, Type, Vlan, Source }.Select(v => v.Contains(';') || v.Contains('"') ? "\"" + v.Replace("\"", "\"\"") + "\"" : v));
}

public sealed class RackPort
{
    public string Name { get; init; } = "";
    public string DefaultName { get; init; } = "";        // MikroTik default-name (ether5) when the port was renamed
    public List<PortDevice> Devices { get; set; } = new();
    public string Socket { get; set; } = "";              // wall socket label from the socket walk
    public bool? Running { get; set; }                     // link state from the MikroTik API (null = unknown)
    public bool Disabled { get; set; }
    public string Comment { get; set; } = "";
    public bool Uplink => Devices.Count > 3;

    /// <summary>Physical connector: rj45, sfp, sfp+, sfp28, qsfp+, qsfp28, combo, jack ("" = guess from the name).</summary>
    public string Media { get; set; } = "";
    /// <summary>Line rate: 100M, 1G, 2.5G, 5G, 10G, 25G, 40G, 100G ("" = unknown).</summary>
    public string Speed { get; set; } = "";
    /// <summary>Speed the link runs at right now, as the device reported it ("" = not read).</summary>
    public string LinkSpeed { get; set; } = "";
    /// <summary>PoE: "" none, "in" powered by PoE, "out" 802.3af, "out+" PoE+ (at), "out++" PoE++ (bt).</summary>
    public string Poe { get; set; } = "";
    /// <summary>Faceplate block (ports of one block are drawn together, blocks are separated by a gap); -1 = automatic.</summary>
    public int Block { get; set; } = -1;

    public string EffectiveMedia => Media.Length > 0 ? Media : GuessMedia(DefaultName.Length > 0 ? DefaultName : Name);
    public string EffectiveSpeed => Speed.Length > 0 ? Speed : EffectiveMedia switch
    {
        "sfp+" => "10G", "sfp28" => "25G", "qsfp+" => "40G", "qsfp28" => "100G", _ => "",
    };
    public bool IsCage => EffectiveMedia is "sfp" or "sfp+" or "sfp28" or "qsfp+" or "qsfp28" or "pon";
    public bool IsAir => EffectiveMedia == "air";

    public static string GuessMedia(string name)
    {
        var n = (name ?? "").ToLowerInvariant();
        if (n.StartsWith("qsfp28")) return "qsfp28";
        if (n.StartsWith("qsfp")) return "qsfp+";
        if (n.StartsWith("sfp28")) return "sfp28";
        if (n.StartsWith("sfp-sfpplus") || n.StartsWith("sfpplus") || n.StartsWith("sfp+")) return "sfp+";
        if (n.StartsWith("sfp")) return "sfp";
        return "rj45";
    }

    public string MediaLabel => EffectiveMedia switch
    {
        "sfp" => "SFP", "sfp+" => "SFP+", "sfp28" => "SFP28", "qsfp+" => "QSFP+", "qsfp28" => "QSFP28", "combo" => Speed == "10G" ? "Combo 10G RJ45/SFP+" : "Combo RJ45/SFP", "jack" => "RJ45 jack",
        "air" => "Radio link", "pon" => "GPON (fiber)", "coax" => "Coax (F connector)",
        _ => Speed switch { "100M" => "FE", "1G" => "GE", "" => "RJ45", _ => Speed + " RJ45" },
    };

    /// <summary>Max line rate in Mbit/s (0 = unknown / not Ethernet). Plain RJ45 with no known speed counts as 1G.</summary>
    public int RateMbps => EffectiveSpeed switch
    {
        "100M" => 100, "1G" => 1000, "2.5G" => 2500, "5G" => 5000, "10G" => 10000, "25G" => 25000, "40G" => 40000, "100G" => 100000,
        _ => EffectiveMedia == "rj45" ? 1000 : 0,
    };

    public static string FmtRate(int mbps) => mbps >= 1000 ? (mbps / 1000.0).ToString("0.#", System.Globalization.CultureInfo.InvariantCulture) + "G" : mbps + "M";

    /// <summary>"Fast Ethernet", "Gigabit" … for the port window.</summary>
    public static string RateName(int mbps) => mbps switch
    {
        100 => "Fast Ethernet", 1000 => "Gigabit", 2500 => "2.5 Gigabit", 5000 => "5 Gigabit", 10000 => "10 Gigabit", _ => mbps > 0 ? FmtRate(mbps) : "",
    };

    public string PoeLabel => Poe switch
    {
        "in" => "PoE in (powered)", "out" => "PoE out (802.3af)", "out+" => "PoE+ out (802.3at)", "out++" => "PoE++ out (802.3bt)", _ => "",
    };

    /// <summary>"SFP+ 10G · PoE+ out" for tooltips.</summary>
    public string TypeText => string.Join("  ·  ", new[]
    {
        IsCage ? $"{MediaLabel} cage" + (EffectiveSpeed.Length > 0 ? $" {EffectiveSpeed}" : "") : MediaLabel,
        PoeLabel,
    }.Where(s => s.Length > 0));
    public string ShortLabel
    {
        get
        {
            var m = Regex.Match(DefaultName.Length > 0 ? DefaultName : Name, @"(\d+)$");
            var n = DefaultName.Length > 0 ? DefaultName : Name;
            return m.Success ? (n.StartsWith("sfp", StringComparison.OrdinalIgnoreCase) ? "S" + m.Groups[1].Value : m.Groups[1].Value) : n.Length > 4 ? n[..4] : n;
        }
    }
}

public sealed class RackDevice
{
    public string Name { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Model { get; set; } = "";
    public string Kind { get; set; } = "switch";
    public bool Exact { get; set; }                        // port list came from the device itself (MikroTik API)
    /// <summary>Live facts from a vendor login (firmware, serial, status, source), shown in the device window.</summary>
    public string VendorInfo { get; set; } = "";
    /// <summary>Catalog model applied to the faceplate (DeviceCatalog id), "-" = never auto-match, "" = none.</summary>
    public string CatalogId { get; set; } = "";
    /// <summary>Set for devices added from the model catalog for planning (not found by a scan).</summary>
    public string PlanId { get; set; } = "";
    public bool Planned => PlanId.Length > 0;
    public bool HasCatalog => CatalogId.Length > 0 && CatalogId != "-";
    /// <summary>What kind of VM or container it is ("" = physical hardware).</summary>
    public string Virtual { get; set; } = "";
    /// <summary>Was put in the rack as a "switch" because of its network card only, and the scan knows better now. The rack page asks what to do.</summary>
    public bool Retyped { get; set; }
    /// <summary>Only its address and the maker of its network card are known (set by the rack page).</summary>
    public bool Unrecognised { get; set; }
    /// <summary>Badge on the faceplate and in lists; a virtual router keeps its router badge.</summary>
    public string KindLabel => BadgeOf(Kind, Virtual);
    public static string BadgeOf(string kind, string virt) =>
        virt.Length == 0 || kind is "router" or "firewall" ? KindLabelOf(kind) : VirtualMachines.IsContainer(virt) ? "CONTAINER" : "VM";
    public List<RackPort> Ports { get; init; } = new();
    public string Title => string.IsNullOrEmpty(Ip) || Name == Ip ? Name : $"{Name}  ·  {Ip}";

    /// <summary>Stable identity for the rack layout file: IP when known, else name.</summary>
    public string Key => Ip.Length > 0 ? Ip : Planned ? "plan:" + PlanId : Name;
    /// <summary>Top rack unit (0 = top of the rack); -1 = not placed in the rack.</summary>
    public int U { get; set; } = -1;
    /// <summary>Which rack it stands in (0 = first).</summary>
    public int Rack { get; set; }
    /// <summary>Height in rack units (0 = automatic from the port count / kind).</summary>
    public int Height { get; set; }
    public int EffectiveHeight => Height > 0 ? Height : AutoHeight(this);

    public static int AutoHeight(RackDevice d) =>
        DeviceCatalog.Get(d.CatalogId) is { } m ? m.U : d.Virtual.Length > 0 ? 1 : d.Kind is "nas" or "server" ? 2 : d.Ports.Count > 26 ? 2 : 1;

    public bool Is(string key) => !string.IsNullOrEmpty(key) && (Key.Equals(key, StringComparison.OrdinalIgnoreCase) || Matches(key));

    public bool Matches(string sw) =>
        !string.IsNullOrEmpty(sw) && (string.Equals(sw, Name, StringComparison.OrdinalIgnoreCase) || sw == Ip ||
            // "sw1.corp.local" == "sw1", but never compare IP addresses by their first octet ("192" == "192")
            (!LooksLikeIp(Name) && !LooksLikeIp(sw) && Name.Length > 0 &&
             Name.Split('.')[0].Equals(sw.Split('.')[0], StringComparison.OrdinalIgnoreCase)));

    private static bool LooksLikeIp(string s) => System.Net.IPAddress.TryParse(s ?? "", out _);

    public RackPort? FindPort(string name)
    {
        var n = NormPort(name);
        return Ports.FirstOrDefault(p => p.Name.Equals(n, StringComparison.OrdinalIgnoreCase) || p.DefaultName.Equals(n, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Natural sort so ether2 &lt; ether10 and Gi1/0/2 &lt; Gi1/0/10.</summary>
    public static string NaturalKey(string s) => Regex.Replace(s, @"\d+", m => m.Value.PadLeft(6, '0'));

    /// <summary>CDP on MikroTik reports "bridge-name/ether5"; keep Cisco-style "Gi1/0/5" as is.</summary>
    public static string NormPort(string p)
    {
        p = (p ?? "").Trim();
        if (p.StartsWith("TenGigabitEthernet", StringComparison.OrdinalIgnoreCase)) p = "Te" + p[18..];
        else if (p.StartsWith("GigabitEthernet", StringComparison.OrdinalIgnoreCase)) p = "Gi" + p[15..];
        else if (p.StartsWith("FastEthernet", StringComparison.OrdinalIgnoreCase)) p = "Fa" + p[12..];
        var i = p.LastIndexOf('/');
        return i >= 0 && i + 1 < p.Length && char.IsLetter(p[i + 1]) ? p[(i + 1)..] : p;
    }

    private static void SortPorts(RackDevice d) => d.Ports.Sort((a, b) => string.CompareOrdinal(NaturalKey(PortKey(a)), NaturalKey(PortKey(b))));
    private static string PortKey(RackPort p) => (p.DefaultName.Length > 0 ? p.DefaultName : p.Name).ToLowerInvariant().Replace("sfp", "zsfp");

    public static PortDevice FromHost(HostInfo? h, string mac)
    {
        var d = new PortDevice { Mac = mac.ToUpperInvariant() };
        if (h is null) return d;
        d.Name = h.Name; d.Ip = h.Ip; d.Vendor = h.VendorModel; d.Type = h.TypeLabel; d.Os = h.Os;
        if (d.Mac.Length == 0) d.Mac = h.Mac.ToUpperInvariant();
        return d;
    }

    public static List<RackDevice> FromScan(ScanData? scan, IEnumerable<SocketRow> sockets)
    {
        var list = new List<RackDevice>();
        var socketList = sockets.ToList();
        var byMac = scan?.Hosts.Where(h => h.Mac.Length > 0).GroupBy(h => h.Mac.ToLowerInvariant()).ToDictionary(g => g.Key, g => g.First())
                    ?? new Dictionary<string, HostInfo>();

        if (scan is not null)
            foreach (var (ip, table) in scan.Switches)
            {
                var host = scan.Hosts.FirstOrDefault(h => h.Ip == ip);
                var dev = new RackDevice
                {
                    Name = host?.Name is { Length: > 0 } n ? n : ip, Ip = ip, Model = host?.SnmpDescr is { Length: > 0 } sd ? sd : host?.Model ?? "",
                    Kind = host?.Type is "router" or "camera/nvr" or "voip" or "access-point" ? RackKindOf(host) : "switch",
                };
                foreach (var (pname, macs) in table.Ports.OrderBy(p => NaturalKey(p.Key)))
                {
                    var port = new RackPort { Name = pname };
                    port.Devices = macs.Select(m =>
                    {
                        var pd = FromHost(byMac.TryGetValue(m.Mac.ToLowerInvariant(), out var h) ? h : null, m.Mac);
                        pd.Vlan = m.Vlan; pd.Source = "SNMP MAC table"; pd.Switch = dev.Name; pd.Port = pname;
                        return pd;
                    }).ToList();
                    dev.Ports.Add(port);
                }
                list.Add(dev);
            }

        // switches only seen via LLDP/CDP or the socket walk
        var seen = (scan?.Neighbors.Select(n => (sw: n.Switch, ip: n.Mgmt.Split(',')[0].Trim(), model: n.Model)) ?? Enumerable.Empty<(string, string, string)>())
            .Concat(socketList.Select(s => (sw: s.Switch, ip: s.MgmtIp.Split(',')[0].Trim(), model: s.Model)));
        foreach (var n in seen)
        {
            if (string.IsNullOrEmpty(n.sw)) continue;
            var ex = list.FirstOrDefault(d => d.Matches(n.sw) || (n.ip.Length > 0 && d.Ip == n.ip));
            if (ex is not null) { if (ex.Model.Length == 0) ex.Model = n.model; continue; }
            list.Add(new RackDevice { Name = n.sw, Ip = n.ip, Model = n.model, Kind = IsMikrotik(n.model) ? "router" : DeviceTyping.FromText(n.model) is { } nt ? RackKindFromType(nt.type) : "switch" });
        }

        // merge socket labels + make sure identified ports exist
        foreach (var s in socketList.Where(s => s.Switch.Length > 0 && s.Port.Length > 0))
        {
            var dev = list.FirstOrDefault(d => d.Matches(s.Switch) || (s.MgmtIp.Length > 0 && d.Ip == s.MgmtIp.Split(',')[0].Trim()));
            if (dev is null) continue;
            var port = dev.FindPort(s.Port);
            if (port is null) { port = new RackPort { Name = NormPort(s.Port) }; dev.Ports.Add(port); SortPorts(dev); }
            if (s.Label.Length > 0) port.Socket = s.Label;
        }

        // hosts whose scan already knows the switch port ("sw ether5")
        if (scan is not null)
            foreach (var h in scan.Hosts.Where(h => h.SwitchPort.Length > 0))
            {
                var parts = h.SwitchPort.Split(' ', 2, StringSplitOptions.TrimEntries);
                if (parts.Length != 2) continue;
                var dev = list.FirstOrDefault(d => d.Matches(parts[0]));
                var port = dev?.FindPort(parts[1]);
                if (port is null || port.Devices.Any(x => x.Mac.Equals(h.Mac, StringComparison.OrdinalIgnoreCase) || x.Ip == h.Ip)) continue;
                var pd = FromHost(h, h.Mac); pd.Source = "scan"; pd.Switch = dev!.Name; pd.Port = port.Name;
                port.Devices.Add(pd);
            }

        foreach (var d in list) { FillGaps(d); Stamp(d); }
        return list;
    }

    /// <summary>
    /// Credential-free rack population: creates rack devices from scan data alone (no MikroTik/SNMP login needed).
    /// Infrastructure hosts (routers, switches, APs, firewalls) become rack devices. All other hosts are placed
    /// on the nearest gateway/router by subnet. LLDP/CDP gives port-level detail where available.
    /// </summary>
    public static List<RackDevice> PopulateFromScan(ScanData? scan, IEnumerable<SocketRow> sockets)
    {
        var list = FromScan(scan, sockets);
        if (scan is null) return list;

        // Track which MACs are already placed on a port
        var placed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in list)
            foreach (var p in d.Ports)
                foreach (var x in p.Devices)
                    if (x.Mac.Length > 0) placed.Add(x.Mac);

        // Build a gateway→subnet map: for each subnet, find or create a rack device for its gateway
        var subnetGateways = new Dictionary<string, RackDevice>(StringComparer.OrdinalIgnoreCase);
        var gatewayIps = new HashSet<string>(scan.Gateways);

        // Also treat hosts typed as "router" or "firewall" as gateways
        foreach (var h in scan.Hosts.Where(h => h.Type is "router" or "firewall" or "l3switch"))
            gatewayIps.Add(h.Ip);

        // Create rack devices for all rackable hosts (not just network infra)
        foreach (var h in scan.Hosts.Where(h => IsRackable(h.Type)))
        {
            if (h.IsVpnPeer) continue;
            var existing = list.FirstOrDefault(d => d.Ip == h.Ip || d.Matches(h.Name));
            if (existing is null)
            {
                existing = new RackDevice
                {
                    Name = h.DisplayName, Ip = h.Ip,
                    Model = h.SnmpDescr is { Length: > 0 } sd ? sd : h.VendorModel,
                    Kind = RackKindOf(h),
                };
                FillGaps(existing);
                list.Add(existing);
            }
            // Map this device's subnet to its rack device (gateways only)
            if (gatewayIps.Contains(h.Ip) && h.Subnet.Length > 0 && !subnetGateways.ContainsKey(h.Subnet))
                subnetGateways[h.Subnet] = existing;
        }

        // For each gateway IP from the scan, ensure there's a rack device and a subnet mapping
        foreach (var gw in scan.Gateways)
        {
            var gwHost = scan.Hosts.FirstOrDefault(h => h.Ip == gw);
            var existing = list.FirstOrDefault(d => d.Ip == gw);
            if (existing is null)
            {
                existing = new RackDevice
                {
                    Name = gwHost?.DisplayName ?? gw, Ip = gw,
                    Model = gwHost?.VendorModel ?? "", Kind = "router",
                };
                FillGaps(existing);
                list.Add(existing);
            }
            // Figure out which subnet this gateway covers
            var subnet = gwHost?.Subnet ?? "";
            if (subnet.Length == 0)
            {
                // Infer subnet from the gateway IP (/24)
                var parts = gw.Split('.');
                if (parts.Length == 4) subnet = $"{parts[0]}.{parts[1]}.{parts[2]}.0/24";
            }
            if (subnet.Length > 0 && !subnetGateways.ContainsKey(subnet))
                subnetGateways[subnet] = existing;
        }

        // If no gateways/routers found, create a "Network" pseudo-device as catch-all
        RackDevice? catchAll = null;
        if (subnetGateways.Count == 0 && list.Count == 0)
        {
            catchAll = new RackDevice { Name = "Network", Kind = "switch" };
            list.Add(catchAll);
        }

        // Place every unplaced host on its subnet's gateway/router
        var portName = "LAN";   // Generic port name for inferred placement
        foreach (var h in scan.Hosts)
        {
            if (h.IsVpnPeer || h.IsScanner) continue;
            if (h.Mac.Length > 0 && placed.Contains(h.Mac)) continue;
            if (h.Ip.Length > 0 && list.Any(d => d.Ip == h.Ip)) continue;   // skip infrastructure devices (they're rack devices)

            // Find the right rack device: match by subnet first, then by /24 guess, then catch-all
            RackDevice? target = null;
            if (h.Subnet.Length > 0) subnetGateways.TryGetValue(h.Subnet, out target);
            if (target is null)
            {
                var parts = h.Ip.Split('.');
                if (parts.Length == 4)
                {
                    var guess = $"{parts[0]}.{parts[1]}.{parts[2]}.0/24";
                    subnetGateways.TryGetValue(guess, out target);
                }
            }
            // Fall back to any gateway on the same /24
            if (target is null)
            {
                target = list.FirstOrDefault(d => d.Kind is "router" or "firewall" or "switch" && SameSubnet24(d.Ip, h.Ip));
            }
            target ??= catchAll ?? list.FirstOrDefault();
            if (target is null) continue;

            // Find or create a "LAN" port (or use the first port with room)
            var port = target.Ports.FirstOrDefault(p => p.Name == portName);
            if (port is null) { port = new RackPort { Name = portName }; target.Ports.Add(port); }
            var pd = FromHost(h, h.Mac);
            pd.Source = "scan (inferred)"; pd.Switch = target.Name; pd.Port = portName;
            port.Devices.Add(pd);
            if (h.Mac.Length > 0) placed.Add(h.Mac);
        }

        // Sort and stamp
        foreach (var d in list)
        {
            foreach (var p in d.Ports)
                p.Devices = p.Devices.OrderBy(x => x.Name.Length == 0).ThenBy(x => NaturalKey(x.Ip)).ToList();
            Stamp(d);
        }
        return list;
    }

    private static bool SameSubnet24(string a, string b)
    {
        var pa = a.Split('.'); var pb = b.Split('.');
        return pa.Length == 4 && pb.Length == 4 && pa[0] == pb[0] && pa[1] == pb[1] && pa[2] == pb[2];
    }

    public static bool IsRackable(string type) => type is
        "router" or "switch" or "ap" or "access-point" or "firewall" or "l3switch" or "bridge"
        or "nas" or "hypervisor" or "server" or "windows-server" or "domain-controller"
        or "camera/nvr" or "bmc/oob" or "printer" or "pdu" or "ups" or "ups/pdu"
        or "voip" or "pbx";

    public static string RackKindFromType(string type) => type switch
    {
        "router" or "l3switch" => "router",
        "firewall" => "firewall",
        "ap" or "access-point" or "wlan-ap" => "ap",
        "nas" => "nas",
        "hypervisor" or "server" or "windows-server" or "domain-controller" => "server",
        "camera/nvr" => "camera",
        "unknown" => "unknown",
        "bmc/oob" => "bmc",
        "printer" => "printer",
        "pdu" or "ups" or "ups/pdu" => "pdu",
        "voip" => "voip",
        "pbx" => "pbx",
        _ => "switch",
    };

    /// <summary>Rack kind of a scanned host; recorders and cameras have the same engine type.</summary>
    public static string RackKindOf(HostInfo h) => h.IsRecorder ? "nvr" : RackKindFromType(h.Type);
    public static string? RackKindOrNull(HostInfo h) => h.IsRecorder ? "nvr" : RackKindOrNull(h.Type, h.Vendor);

    /// <summary>
    /// Engine host type → rack kind for the drag-and-drop device list, or null for things that do not belong in a
    /// rack (PCs, laptops, phones, printers, IoT). Unknown types fall back to a vendor guess; "unknown" = network brand, but nothing says what it is.
    /// </summary>
    public static string? RackKindOrNull(string type, string vendor)
    {
        switch (type)
        {
            case "router" or "l3switch" or "gateway": return "router";
            case "firewall": return "firewall";
            case "switch" or "bridge": return "switch";
            case "ap" or "access-point" or "wlan-ap": return "ap";
            case "nas": return "nas";
            case "hypervisor" or "server" or "windows-server" or "domain-controller": return "server";
            case "camera/nvr": return "camera";
            case "bmc/oob": return "bmc";
            case "pdu" or "ups" or "ups/pdu": return "pdu";
            case "pbx": return "pbx";
            case "" or "unknown": break;
            default: return null;   // windows, apple-mac, linux desktops, mobile, printer, media/iot, voip phones, this-scanner …
        }
        var v = vendor ?? "";
        if (Regex.IsMatch(v, @"synology|qnap|asustor|terramaster|truenas|netapp", RegexOptions.IgnoreCase)) return "nas";
        if (Regex.IsMatch(v, @"fortinet|sophos|palo ?alto|watchguard|sonicwall|netgate|pfsense|opnsense", RegexOptions.IgnoreCase)) return "firewall";
        if (Regex.IsMatch(v, @"mikrotik|routerboard", RegexOptions.IgnoreCase)) return "router";
        if (Regex.IsMatch(v, @"ubiquiti|ruckus|aruba|cambium|engenius|meraki|grandstream wifi", RegexOptions.IgnoreCase)) return "ap";
        if (Regex.IsMatch(v, @"cisco|juniper|hewlett|hpe|netgear|d-link|zyxel|allied telesis|extreme networks", RegexOptions.IgnoreCase)) return "unknown";   // offered in the list, never called a switch
        if (Regex.IsMatch(v, @"supermicro|vmware|proxmox|dell emc|idrac|ilo", RegexOptions.IgnoreCase)) return "server";
        return null;
    }

    public static string KindLabelOf(string kind) => kind switch
    {
        "router" => "ROUTER", "firewall" => "FIREWALL", "switch" => "SWITCH", "ap" => "AP", "nas" => "NAS", "server" => "SERVER",
        "camera" => "CAMERA", "bmc" => "BMC", "pdu" => "UPS/PDU", "voip" => "PHONE", "pbx" => "PBX", "unknown" => "UNKNOWN", "patch" => "PATCH",
        "poe" => "POE SW", "olt" => "FIBER", "isp" => "INTERNET", "ptp" => "WIRELESS", "nvr" => "NVR", "cam" => "CAMERA", _ => kind.ToUpperInvariant(),
    };

    public static Avalonia.Media.Color KindColorOf(string kind) => kind switch
    {
        "router" => Palette.Accent, "ap" => Palette.Blue, "firewall" => Palette.Red, "nas" => Palette.Teal, "server" => Palette.Purple,
        "camera" => Palette.Pink, "bmc" => Palette.Pink, "pdu" => Palette.Green, "voip" or "pbx" => Palette.Blue, "patch" => Avalonia.Media.Color.Parse("#B0BEC5"),
        "poe" => Palette.Yellow, "olt" => Palette.Green, "isp" => Palette.Blue, "ptp" => Palette.Teal, "nvr" => Palette.Yellow, "cam" => Palette.Pink,
        _ => Avalonia.Media.Color.Parse("#90A4AE"),
    };

    /// <summary>Filter category shown on the device list chips.</summary>
    public static string CategoryOf(string kind) => kind switch
    {
        "router" => "Router", "firewall" => "Firewall", "switch" => "Switch", "ap" => "AP",
        "nas" => "NAS", "server" => "Server", "camera" or "cam" or "nvr" => "Camera", "voip" => "Phone", "unknown" => "Unknown", _ => "Other",
    };

    /// <summary>Default faceplate for a device added by hand (no port data from SNMP/MikroTik).</summary>
    public static void DefaultPorts(RackDevice d, int count = 0)
    {
        if (count <= 0)
        {
            count = ModelPortCount(d.Model.Length > 0 ? d.Model : d.Name);
            if (count == 0) count = d.Kind switch { "router" => 5, "firewall" => 6, "switch" => 8, "ap" => 2, "nas" => 2, "server" => 2, _ => 1 };
        }
        var prefix = d.Kind is "router" or "switch" && IsMikrotik(d.Model + " " + d.Name) ? "ether" : d.Kind is "switch" or "router" or "firewall" ? "port" : "lan";
        d.Ports.Clear();
        for (int i = 1; i <= count; i++) d.Ports.Add(new RackPort { Name = prefix + i });
    }

    /// <summary>Copies switch/port/socket into each device entry (for the list and the copy menu).</summary>
    public static void Stamp(RackDevice d)
    {
        foreach (var p in d.Ports)
            foreach (var x in p.Devices) { x.Switch = d.Name; x.Port = p.Name; x.Socket = p.Socket; }
    }

    public static bool IsMikrotik(string model) => Regex.IsMatch(model ?? "", @"mikrotik|routeros|\b(RB|CRS|CCR|hEX|hAP|cAP|wAP|CSS|L009|RB5009)", RegexOptions.IgnoreCase);

    /// <summary>Front-panel copper port count for common models (CDP/LLDP only show the one port we're plugged into).</summary>
    public static int ModelPortCount(string model)
    {
        var m = model ?? "";
        (string rx, int n)[] table =
        {
            (@"RB(3011|4011|2011)", 10), (@"RB5009|L009", 8), (@"hEX\s*S|RB760", 5), (@"hEX|RB750", 5), (@"RB260|CSS106", 5),
            (@"CRS3(26|28)-24|CSS326-24|CRS326", 24), (@"CRS354|CRS3\d\d-48", 48), (@"CRS112", 8), (@"CRS109|CRS125", 8),
            (@"CCR2004-16G", 16), (@"CCR1036|CCR1016|CCR1072", 12), (@"CCR1009", 8), (@"CCR2116|CCR2216", 13),
            (@"hAP\s*ac", 5), (@"hAP", 5),
        };
        foreach (var (rx, n) in table) if (Regex.IsMatch(m, rx, RegexOptions.IgnoreCase)) return n;
        return 0;
    }

    private static readonly int[] StdSizes = { 5, 8, 10, 12, 16, 24, 28, 48, 52 };

    /// <summary>Known ports are only the ones with learned MACs; fill the faceplate up to the model's (or a standard) port count.</summary>
    public static void FillGaps(RackDevice d)
    {
        if (d.Exact) return;
        int byModel = ModelPortCount(d.Model.Length > 0 ? d.Model : d.Name);
        var parsed = d.Ports.Select(p => Regex.Match(p.Name, @"^(.*?)(\d+)$")).Where(m => m.Success).ToList();
        string prefix;
        int max;
        if (parsed.Count == 0)
        {
            if (byModel == 0 || !IsMikrotik(d.Model + " " + d.Name)) return;
            prefix = "ether"; max = 0;
        }
        else
        {
            var main = parsed.GroupBy(m => m.Groups[1].Value).OrderByDescending(g => g.Count()).First();
            prefix = main.Key;
            if (Regex.IsMatch(prefix, @"(sfp|te|xe|qsfp|ten|twe|fo|hu)", RegexOptions.IgnoreCase) && !prefix.Contains('/')) return;
            max = main.Max(m => int.Parse(m.Groups[2].Value));
        }
        int target = byModel >= max && byModel > 0 && (prefix == "ether" || prefix.Contains('/')) ? byModel : StdSizes.FirstOrDefault(n => n >= max);
        if (target == 0 || target > 52) return;
        for (int i = 1; i <= target; i++)
            if (!d.Ports.Any(p => p.Name.Equals(prefix + i, StringComparison.OrdinalIgnoreCase)))
                d.Ports.Add(new RackPort { Name = prefix + i });
        SortPorts(d);
    }

    /// <summary>
    /// Replaces a MikroTik's faceplate with the router's own port list and fills each port from the bridge host table
    /// (MAC learned on that port), ARP (IP) and DHCP leases (host name), enriched with what the scan knows per MAC.
    /// </summary>
    public static RackDevice ApplyMikrotik(List<RackDevice> list, JsonObject mt, string host, ScanData? scan)
    {
        string S(JsonNode? o, string k) => (o as JsonObject)?[k]?.ToString() ?? "";
        IEnumerable<JsonObject> Rows(string k) => (mt[k] as JsonArray ?? new JsonArray()).OfType<JsonObject>();
        var identity = S(mt, "identity");
        var model = S(mt, "model") is { Length: > 0 } mm ? mm : S(mt, "board");

        // the router's own addresses: the scan may know it by its LAN address while the login used the WAN one
        var ownIps = Rows("addresses").Select(a => S(a, "address").Split('/')[0]).Where(a => a.Length > 0).ToList();
        var lanIp = Rows("addresses").Where(a => S(a, "dynamic") != "true" && Rows("bridge_ports").Any(b => S(b, "bridge") == S(a, "interface")))
                                     .Select(a => S(a, "address").Split('/')[0]).FirstOrDefault() ?? "";
        var dev = list.FirstOrDefault(d => d.Ip == host) ?? list.FirstOrDefault(d => d.Ip.Length > 0 && ownIps.Contains(d.Ip))
                  ?? list.FirstOrDefault(d => identity.Length > 0 && d.Matches(identity))
                  ?? list.FirstOrDefault(d => model.Length > 0 && d.Ports.Count > 0 && d.Name.Equals(model, StringComparison.OrdinalIgnoreCase));
        if (dev is null) { dev = new RackDevice(); list.Insert(0, dev); }
        if (identity.Length > 0) dev.Name = identity;
        if (dev.Ip.Length == 0) dev.Ip = lanIp.Length > 0 ? lanIp : host;
        dev.Model = $"MikroTik {model}" + (S(mt, "version") is { Length: > 0 } v ? $"  ·  RouterOS {v}" : "");
        dev.Kind = "router";
        dev.Exact = true;

        var oldSockets = dev.Ports.Where(p => p.Socket.Length > 0).ToDictionary(p => NormPort(p.Name).ToLowerInvariant(), p => p.Socket);
        dev.Ports.Clear();
        var rates = Rows("ethernet_monitor").Where(r => S(r, "name").Length > 0).GroupBy(r => S(r, "name")).ToDictionary(g => g.Key, g => S(g.First(), "rate").Replace("bps", ""));
        foreach (var e in Rows("ethernet"))
        {
            var p = new RackPort
            {
                Name = S(e, "name"), DefaultName = S(e, "default-name"), Comment = S(e, "comment"),
                Running = S(e, "running") == "true", Disabled = S(e, "disabled") == "true", LinkSpeed = rates.GetValueOrDefault(S(e, "name"), ""),
            };
            if (oldSockets.TryGetValue(p.Name.ToLowerInvariant(), out var so) || (p.DefaultName.Length > 0 && oldSockets.TryGetValue(p.DefaultName.ToLowerInvariant(), out so)))
                p.Socket = so;
            dev.Ports.Add(p);
        }
        if (dev.Ports.Count == 0) { dev.Exact = false; FillGaps(dev); }
        SortPorts(dev);

        var scanByMac = scan?.Hosts.Where(h => h.Mac.Length > 0).GroupBy(h => h.Mac.ToLowerInvariant()).ToDictionary(g => g.Key, g => g.First())
                        ?? new Dictionary<string, HostInfo>();
        var arp = new Dictionary<string, JsonObject>();
        foreach (var a in Rows("arp")) { var m = S(a, "mac-address").ToLowerInvariant(); if (m.Length > 0) arp[m] = a; }
        var lease = new Dictionary<string, JsonObject>();
        foreach (var l in Rows("leases")) { var m = S(l, "mac-address").ToLowerInvariant(); if (m.Length > 0) lease[m] = l; }

        PortDevice Make(string mac, string vlan, string src)
        {
            var key = mac.ToLowerInvariant();
            var pd = FromHost(scanByMac.TryGetValue(key, out var h) ? h : null, mac);
            pd.Vlan = vlan; pd.Source = src;
            if (lease.TryGetValue(key, out var le))
            {
                if (pd.Ip.Length == 0) pd.Ip = S(le, "address");
                if (pd.Name.Length == 0) pd.Name = S(le, "host-name") is { Length: > 0 } hn ? hn : S(le, "comment");
            }
            if (pd.Ip.Length == 0 && arp.TryGetValue(key, out var ar)) pd.Ip = S(ar, "address");
            return pd;
        }

        // Build a bridge member → physical port mapping from bridge_ports:
        // e.g. bridge_ports might say interface=ether2 is in bridge "bridge". If a bridge_host
        // reports on-interface as the bridge name, we can try distributing via the bridge_ports.
        var bridgeMembers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var bridgeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var bp in Rows("bridge_ports"))
        {
            var br = S(bp, "bridge");
            var iface = S(bp, "interface");
            if (br.Length > 0 && iface.Length > 0)
            {
                bridgeNames.Add(br);
                if (!bridgeMembers.TryGetValue(br, out var members))
                    bridgeMembers[br] = members = new List<string>();
                members.Add(iface);
            }
        }

        // Map every MAC to the physical port it was learned on. Priority:
        //   1. switch-chip host table (true physical port even with hardware offload - RB3011/hEX/CRS)
        //   2. bridge host table (on-interface = physical slave port, else the bridge member interface)
        //   3. ARP interface (covers routed/WAN ports that are not in a bridge)
        //   4. ARP on a bridge interface: place on a "LAN" virtual port (never drop)
        // Before, bridge-host and ARP were handled separately and anything whose interface didn't resolve to an
        // ethernet port (e.g. a LAN learned on the "bridge" interface) was silently dropped - so on this RB3011
        // only the WAN-side ARP hosts showed and the 192.168.1.x LAN vanished.
        var place = new Dictionary<string, (string iface, string vlan, string src)>();
        int bridgeHostCount = 0, bridgeOnBridgeCount = 0, switchHostCount = 0;
        void Place(string mac, string iface, string vlan, string src, bool overwrite)
        {
            mac = mac.ToLowerInvariant();
            iface = (iface ?? "").Trim();
            if (mac.Length == 0 || iface.Length == 0) return;
            if (iface.Contains(',')) iface = iface.Split(',')[0].Trim();   // "ether3,ether4" -> first
            if (!overwrite && place.ContainsKey(mac)) return;
            place[mac] = (iface, vlan, src);
        }
        foreach (var b in Rows("bridge_hosts"))
        {
            if (S(b, "local") == "true") continue;
            bridgeHostCount++;
            var oi = S(b, "on-interface");
            var iface = oi.Length > 0 ? oi : S(b, "interface");
            // If on-interface is a bridge name (hardware offload: CPU sees bridge, not the port),
            // place on "LAN" so the device is not lost. The switch-chip FDB table (switch_hosts)
            // will override this with the real physical port if available.
            if (bridgeNames.Contains(iface))
            {
                bridgeOnBridgeCount++;
                iface = "LAN";   // virtual port — will be overwritten by switch_hosts if present
            }
            Place(S(b, "mac-address"), iface, S(b, "vid"), "MikroTik bridge host table", overwrite: false);
        }
        foreach (var h in Rows("switch_hosts"))   // highest priority: overwrites bridge-host guess
        {
            switchHostCount++;
            var p = S(h, "ports"); if (p.Length == 0) p = S(h, "port");
            Place(S(h, "mac-address"), p, S(h, "vlan-id"), "MikroTik switch host table", overwrite: true);
        }
        foreach (var a in Rows("arp"))            // routed/WAN ports not in a bridge, and anything not learned above
        {
            var m = S(a, "mac-address");
            if (m.Length == 0 || place.ContainsKey(m.ToLowerInvariant())) continue;
            var iface = S(a, "interface");
            // ARP on a bridge interface: place on "LAN" rather than dropping
            if (bridgeNames.Contains(iface)) iface = "LAN";
            Place(m, iface, "", "MikroTik ARP", overwrite: false);
        }

        // Store diagnostic counts in the JSON for the status line
        if (mt["_diag"] is null)
            mt["_diag"] = new JsonObject
            {
                ["bridge_hosts"] = bridgeHostCount,
                ["bridge_on_bridge"] = bridgeOnBridgeCount,
                ["switch_hosts"] = switchHostCount,
                ["arp"] = Rows("arp").Count(),
                ["placed"] = place.Count,
            };

        var ownMacs = Rows("ethernet").Select(e => S(e, "mac-address").ToLowerInvariant()).Where(m => m.Length > 0).ToHashSet();
        // get-or-create a port by interface name; creates non-ethernet names (a bridge or VLAN interface) so a
        // device is never dropped just because its interface is not a listed ethernet port.
        RackPort PortByName(string iface)
        {
            var p = dev.FindPort(iface);
            if (p is not null) return p;
            p = new RackPort { Name = NormPort(iface) };
            dev.Ports.Add(p);
            SortPorts(dev);
            return p;
        }
        foreach (var kv in place)
        {
            if (ownMacs.Contains(kv.Key)) continue;   // don't list the router itself on its own port
            var port = PortByName(kv.Value.iface);
            if (port.Devices.Any(x => x.Mac.Equals(kv.Key, StringComparison.OrdinalIgnoreCase))) continue;
            port.Devices.Add(Make(kv.Key, kv.Value.vlan, kv.Value.src));
        }
        foreach (var p in dev.Ports) p.Devices = p.Devices.OrderBy(x => x.Name.Length == 0).ThenBy(x => NaturalKey(x.Ip)).ToList();
        CatalogFace(dev, model);
        Stamp(dev);
        return dev;
    }

    /// <summary>
    /// Real port list (names as configured on the device) drawn with the catalog model's faceplate: connector type, speed,
    /// PoE and port groups come from the matching model (by the factory port name), the names stay the device's own.
    /// </summary>
    public static void CatalogFace(RackDevice dev, string model)
    {
        if (dev.CatalogId == "-") return;
        var m = DeviceCatalog.Get(dev.CatalogId) ?? DeviceCatalog.Match(model) ?? DeviceCatalog.Match(dev.Model);
        if (m is null) return;
        var tpl = m.BuildPorts();
        int matched = 0;
        foreach (var p in dev.Ports)
        {
            var t = tpl.FirstOrDefault(x => x.Name.Equals(p.DefaultName.Length > 0 ? p.DefaultName : p.Name, StringComparison.OrdinalIgnoreCase))
                    ?? tpl.FirstOrDefault(x => x.Name.Equals(p.Name, StringComparison.OrdinalIgnoreCase));
            if (t is null) continue;
            p.Media = t.Media; p.Speed = t.Speed; p.Poe = t.Poe; p.Block = t.Block;
            matched++;
        }
        if (matched == 0) return;
        int extra = tpl.Count == 0 ? 0 : tpl.Max(x => x.Block) + 1;
        foreach (var p in dev.Ports.Where(p => p.Block < 0)) p.Block = extra;   // e.g. the virtual "LAN" port
        dev.CatalogId = m.Id;
    }
}

/// <summary>One row of netrecon_ports.csv (socket walk).</summary>
public sealed class SocketRow
{
    public string Time { get; init; } = "";
    public string Site { get; init; } = "";
    public string Label { get; init; } = "";
    public string Protocol { get; init; } = "";
    public string Switch { get; init; } = "";
    public string Model { get; init; } = "";
    public string Port { get; init; } = "";
    public string PortDesc { get; init; } = "";
    public string Vlan { get; init; } = "";
    public string Voice { get; init; } = "";
    public string MgmtIp { get; init; } = "";
    public string SwitchMac { get; init; } = "";
    public string Link { get; init; } = "";
    public string OurIp { get; init; } = "";
    public string PortShort => RackDevice.NormPort(Port);

    public static List<SocketRow> Load(string path)
    {
        var rows = new List<SocketRow>();
        if (!File.Exists(path)) return rows;
        string text;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        using (var sr = new StreamReader(fs, Encoding.UTF8)) text = sr.ReadToEnd();
        var lines = text.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Length > 0).ToList();
        if (lines.Count < 2) return rows;
        var sep = lines[0].Count(c => c == ';') > lines[0].Count(c => c == ',') ? ';' : ',';
        foreach (var l in lines.Skip(1))
        {
            var f = SplitCsv(l, sep);
            string F(int i) => i < f.Count ? f[i] : "";
            rows.Add(new SocketRow
            {
                Time = F(0), Site = F(1), Label = F(2), Protocol = F(3), Switch = F(4), Model = F(5), Port = F(6), PortDesc = F(7),
                Vlan = F(8), Voice = F(9), MgmtIp = F(10), SwitchMac = F(11), Link = F(12), OurIp = F(13),
            });
        }
        // LLDP and CDP from the same switch give two rows per socket: keep one
        return rows.GroupBy(r => (r.Time, r.Label, RackDevice.NormPort(r.Port).ToLowerInvariant()))
                   .Select(g => g.OrderBy(r => r.Protocol.Equals("LLDP", StringComparison.OrdinalIgnoreCase) ? 0 : 1).First()).ToList();
    }

    private static List<string> SplitCsv(string line, char sep)
    {
        var res = new List<string>();
        var sb = new StringBuilder();
        bool q = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (q)
            {
                if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else if (c == '"') q = false;
                else sb.Append(c);
            }
            else if (c == '"') q = true;
            else if (c == sep) { res.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        res.Add(sb.ToString());
        return res;
    }
}

/// <summary>A cable connection between two ports on two rack devices (Reason-style visual link).</summary>
public sealed class RackCable
{
    public string FromDevice { get; set; } = "";     // RackDevice.Key (or name for derived cables)
    public string FromPort { get; set; } = "";
    public string ToDevice { get; set; } = "";
    public string ToPort { get; set; } = "";
    public int ColorIndex { get; set; }
    public string Label { get; set; } = "";
    /// <summary>Documentation of the real cable: label, type, colour, length, patch panel port, notes.</summary>
    public CableInfo Info { get; set; } = new();
    /// <summary>true = drawn/confirmed by the user and saved; false = suggested from the scan (MAC tables).</summary>
    public bool Manual { get; set; }
    /// <summary>User drag offset of the cable's belly (moves both Bézier control points).</summary>
    public double BendX { get; set; }
    public double BendY { get; set; }

    public static readonly string[] CableColors = { "#4FC3F7", "#81C784", "#EF5350", "#FF8A1E", "#BA68C8", "#FFD54F", "#4DB6AC", "#F06292" };
    public static readonly string[] CableColorNames = { "Blue", "Green", "Red", "Orange", "Purple", "Yellow", "Teal", "Pink" };
    /// <summary>The written-down jacket colour, else the colour the cable got when it was drawn.</summary>
    public string ColorHex => CableInfo.HexOf(Info.Color) ?? CableColors[((ColorIndex % CableColors.Length) + CableColors.Length) % CableColors.Length];

    public bool Touches(RackDevice d, string port) =>
        (d.Is(FromDevice) && FromPort.Equals(port, StringComparison.OrdinalIgnoreCase)) ||
        (d.Is(ToDevice) && ToPort.Equals(port, StringComparison.OrdinalIgnoreCase));

    public bool SameEnds(RackCable o) =>
        (FromDevice == o.FromDevice && FromPort.Equals(o.FromPort, StringComparison.OrdinalIgnoreCase) && ToDevice == o.ToDevice && ToPort.Equals(o.ToPort, StringComparison.OrdinalIgnoreCase)) ||
        (FromDevice == o.ToDevice && FromPort.Equals(o.ToPort, StringComparison.OrdinalIgnoreCase) && ToDevice == o.FromDevice && ToPort.Equals(o.FromPort, StringComparison.OrdinalIgnoreCase));

    public string Id => $"{FromDevice}|{FromPort}|{ToDevice}|{ToPort}";

    /// <summary>Derive cable connections from the rack device list. A cable exists when a device on port X
    /// of switch A is itself another rack device B (matched by IP or name).</summary>
    public static List<RackCable> DeriveCables(IList<RackDevice> devices)
    {
        var cables = new List<RackCable>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int ci = 0;
        foreach (var d in devices)
        {
            foreach (var p in d.Ports)
            {
                foreach (var pd in p.Devices)
                {
                    var target = devices.FirstOrDefault(t => t != d &&
                        ((pd.Ip.Length > 0 && t.Ip == pd.Ip) ||
                         (pd.Name.Length > 0 && t.Matches(pd.Name))));
                    if (target is null) continue;
                    var key1 = $"{d.Name}|{p.Name}|{target.Name}";
                    var key2 = $"{target.Name}||{d.Name}|{p.Name}";
                    if (seen.Contains(key1) || seen.Contains(key2)) continue;
                    // find which port on the target device connects back (if any)
                    var backPort = "";
                    foreach (var tp in target.Ports)
                        if (tp.Devices.Any(x => (x.Ip.Length > 0 && x.Ip == d.Ip) || (x.Name.Length > 0 && d.Matches(x.Name))))
                        { backPort = tp.Name; break; }
                    if (backPort.Length == 0 && pd.RemotePort.Length > 0 && target.FindPort(pd.RemotePort) is { } rp) backPort = rp.Name;
                    var label = $"{d.Name} {p.Name}  ↔  {target.Name}" + (backPort.Length > 0 ? $" {backPort}" : "");
                    cables.Add(new RackCable { FromDevice = d.Key, FromPort = p.Name, ToDevice = target.Key, ToPort = backPort, ColorIndex = ci++, Label = label });
                    seen.Add(key1);
                    if (backPort.Length > 0) seen.Add($"{target.Name}|{backPort}|{d.Name}");
                }
            }
        }
        return cables;
    }
}

/// <summary>One device placed in the rack, as saved in netrecon_rack_layout.json.</summary>
public sealed class RackItem
{
    public string Key { get; set; } = "";
    public string Name { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Model { get; set; } = "";
    public string Kind { get; set; } = "switch";
    public int U { get; set; }
    public int Rack { get; set; }
    public int Height { get; set; }
    /// <summary>Faceplate port count chosen by hand (0 = from scan / model).</summary>
    public int PortCount { get; set; }
    /// <summary>Model catalog id whose port layout is drawn ("" = auto-match, "-" = scanned ports only).</summary>
    public string CatalogId { get; set; } = "";
    /// <summary>VM / container text when it was last seen, so a switched-off VM is still known to be one.</summary>
    public string Virtual { get; set; } = "";
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    public bool Retyped { get; set; }
    /// <summary>Only in exported site / plan files: the device's port names, so a scanned device that isn't on the loading site still gets its ports.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? PortNames { get; set; }
}

/// <summary>A cable the user drew (or confirmed), as saved in netrecon_rack_layout.json.</summary>
public sealed class CableRecord
{
    public string FromDevice { get; set; } = "";
    public string FromPort { get; set; } = "";
    public string ToDevice { get; set; } = "";
    public string ToPort { get; set; } = "";
    public int Color { get; set; }
    public double BendX { get; set; }
    public double BendY { get; set; }
    /// <summary>Only written when something is documented.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public CableInfo? Info { get; set; }
}

/// <summary>Persisted rack layout per site: rack size, placed devices (U slots), user cables.</summary>
public sealed class RackLayout
{
    public int Version { get; set; } = 2;
    public int Units { get; set; } = 16;
    /// <summary>false until the rack was first auto-filled, so an emptied rack stays empty.</summary>
    public bool Initialized { get; set; }
    public bool ShowSuggested { get; set; } = true;
    /// <summary>Show VMs and containers in the rack (off: only hardware).</summary>
    public bool ShowVirtual { get; set; }
    /// <summary>Show devices nobody recognised (off: they are left out).</summary>
    public bool ShowUnknown { get; set; }
    /// <summary>Unrecognised devices the user added or confirmed by hand (keys): always shown.</summary>
    public List<string> KeptUnknown { get; set; } = new();
    /// <summary>Device key → virtual or not, set by hand; wins over what the scan says.</summary>
    public Dictionary<string, bool> VirtualMarks { get; set; } = new();
    /// <summary>Rack names, one per rack (all racks have Units height).</summary>
    public List<string> Racks { get; set; } = new() { "Rack 1" };
    public List<RackItem> Items { get; set; } = new();
    public List<CableRecord> Cables { get; set; } = new();
    /// <summary>Suggested (scan-derived) cables the user dismissed, by RackCable.Id.</summary>
    public List<string> HiddenSuggestions { get; set; } = new();
    /// <summary>Devices outside this site's networks the user chose to keep (IPs), so they are not asked about again.</summary>
    public List<string> KeptForeign { get; set; } = new();
    /// <summary>VLAN / IP plan for the network simulation.</summary>
    public NetworkPlan Plan { get; set; } = new();
    /// <summary>vlan / pair / manual (see RackCanvas.CableColorMode).</summary>
    public string CableColorMode { get; set; } = "vlan";
    /// <summary>v1 files: device order only.</summary>
    public List<string> DeviceOrder { get; set; } = new();

    public static RackLayout Load(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var json = File.ReadAllText(path);
                var l = JsonSerializer.Deserialize<RackLayout>(json) ?? new RackLayout();
                if (l.Units < 4) l.Units = 16;
                return l;
            }
        }
        catch { }
        return new RackLayout();
    }

    /// <returns>What went wrong, or null.</returns>
    public string? Save(string path)
    {
        try { File.WriteAllText(path, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true })); return null; }
        catch (Exception e) { return e.Message; }
    }
}

/// <summary>A device that can be dragged from the list into the rack (routers, switches, APs, NAS, servers … never PCs).</summary>
public sealed partial class RackCandidate : CommunityToolkit.Mvvm.ComponentModel.ObservableObject
{
    public string Key { get; init; } = "";
    public string Name { get; init; } = "";
    public string Ip { get; init; } = "";
    public string Mac { get; init; } = "";
    public string Model { get; init; } = "";
    public string Kind { get; init; } = "switch";
    public string TypeLabel { get; init; } = "";
    public string Source { get; init; } = "";
    public string Virtual { get; init; } = "";
    /// <summary>Port-level data from Populate (MikroTik / SNMP), when the device is a populated rack device.</summary>
    public RackDevice? Populated { get; init; }

    [CommunityToolkit.Mvvm.ComponentModel.ObservableProperty] private bool _inRack;

    public string Category => Virtual.Length > 0 ? "VM" : RackDevice.CategoryOf(Kind);
    public string DisplayName => Name.Length > 0 ? Name : Ip;
    public string KindLabel => RackDevice.BadgeOf(Kind, Virtual) is var k && k == "FIREWALL" ? "FW" : k == "CONTAINER" ? "CONT." : k;
    public Avalonia.Media.IBrush KindBrush => Palette.Brush(RackDevice.KindColorOf(Kind));
    public string PortsText => Populated is { Ports.Count: > 0 } p ? $"{p.Ports.Count} ports" : "";
    public string Details => string.Join("\n", new[]
    {
        DisplayName, Ip.Length > 0 && Name.Length > 0 ? Ip : "", Mac, Model, TypeLabel, Virtual, PortsText, Source.Length > 0 ? "from " + Source : "",
    }.Where(x => x.Length > 0));
}
