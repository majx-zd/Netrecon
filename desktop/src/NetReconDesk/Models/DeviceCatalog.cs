using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace NetReconDesk.Models;

/// <summary>
/// One real hardware model with its exact front-panel port layout, used to plan racks
/// ("Add model" menu, "Model catalog" tab, right-click → Set model).
/// </summary>
public sealed class CatalogModel
{
    public string Vendor { get; init; } = "";
    public string Model { get; init; } = "";
    /// <summary>Rack kind: router, switch, firewall, ap, nas, server, pdu, patch.</summary>
    public string Kind { get; init; } = "switch";
    /// <summary>Menu group (Vendor → Type → Model): the device kind, or "poe" / "olt" for PoE switches and fiber gear, which act as switches.</summary>
    public string MenuType { get; init; } = "switch";
    public int U { get; init; } = 1;
    public bool Desktop { get; init; }
    /// <summary>
    /// Port spec: comma separated "name[..last]:MEDIA[:poe]" items, "|" starts a new block on the faceplate.
    /// e.g. "ether1:GE:in, ether2..9:GE, ether10:GE:out | sfp1:SFP". Ranges replace the trailing number.
    /// MEDIA = GE, FE, 2.5G, 5G, 10G (copper), SFP, SFP+, SFP28, QSFP+, QSFP28, COMBO, JACK (patch panel).
    /// poe = in, out (802.3af), out+ (PoE+ at), out++ (PoE++ bt).
    /// </summary>
    public string Ports { get; init; } = "";
    public string Note { get; init; } = "";
    /// <summary>Extra names the scan may report for this model (for auto-matching scanned devices).</summary>
    public string[] Aliases { get; init; } = Array.Empty<string>();

    public string Id => Vendor + "/" + Model;
    public string Title => $"{Vendor} {Model}";

    private List<RackPort>? _ports;
    /// <summary>Fresh port objects for a new faceplate (never shared between devices).</summary>
    public List<RackPort> BuildPorts() => DeviceCatalog.Parse(Ports);
    private List<RackPort> Template => _ports ??= BuildPorts();

    public int PortCount => Template.Count;

    /// <summary>"10×GE · 1×SFP · PoE in/out" style summary.</summary>
    public string Summary
    {
        get
        {
            var parts = Template.GroupBy(p => p.MediaLabel).Select(g => $"{g.Count()}×{g.Key}").ToList();
            int poeOut = Template.Count(p => p.Poe.StartsWith("out")), poeIn = Template.Count(p => p.Poe == "in");
            if (poeOut > 0) parts.Add($"{poeOut}× PoE out");
            if (poeIn > 0 && poeOut == 0) parts.Add("PoE in");
            return string.Join(" · ", parts);
        }
    }

    public string KindLabel => RackDevice.KindLabelOf(MenuType);
    public string SizeText => Desktop ? "desktop" : $"{U}U";
    public Avalonia.Media.IBrush KindBrush => Palette.Brush(RackDevice.KindColorOf(MenuType));
    public string Details => string.Join("\n", new[] { Title, $"{KindLabel} · {SizeText}", Summary, Note }.Where(s => s.Length > 0));
    public string MenuHeader => $"{Model}      {ShortSummary}" + (U > 1 ? $" · {U}U" : Desktop ? " · desktop" : "");

    /// <summary>"24×GE · 4×SFP · 24 PoE" (menu-sized).</summary>
    public string ShortSummary
    {
        get
        {
            var parts = Template.GroupBy(p => p.MediaLabel.Replace(" RJ45", "").Replace("Combo RJ45/SFP", "combo")).Select(g => $"{g.Count()}×{g.Key}").ToList();
            int poeOut = Template.Count(p => p.Poe.StartsWith("out"));
            if (poeOut > 0) parts.Add($"{poeOut} PoE");
            return string.Join(" · ", parts);
        }
    }

    private string? _matchKey;
    internal string MatchKey => _matchKey ??= DeviceCatalog.Norm(Regex.Replace(Model, @"[-]?(RM|IN|L)$", "", RegexOptions.IgnoreCase));
}

public static class DeviceCatalog
{
    public static readonly string[] Vendors =
        { "MikroTik", "Ubiquiti", "Cisco", "Linksys", "Huawei", "ZTE", "TP-Link", "Netgear", "D-Link", "Zyxel", "Aruba", "HPE", "Dell", "Cambium", "Planet", "LevelOne",
          "Hikvision", "Dahua", "DVC", "Fortinet", "Synology", "Internet", "Generic" };

    /// <summary>Menu order of the device types (Vendor → Type → Model).</summary>
    public static readonly (string kind, string label)[] Types =
    {
        ("isp", "Internet connections"), ("router", "Routers / gateways"), ("firewall", "Firewalls"), ("switch", "Switches"), ("poe", "PoE switches"), ("ap", "Access points"),
        ("ptp", "Wireless links / antennas"), ("olt", "Fiber (GPON OLT / ONT)"), ("nvr", "NVRs (video recorders)"), ("cam", "IP cameras"),
        ("nas", "NAS"), ("server", "Servers"), ("patch", "Patch panels"), ("pdu", "UPS / PDU"),
    };

    public static readonly IReadOnlyList<CatalogModel> All = new List<CatalogModel>
    {
        // ------------------------------------------------------------------ MikroTik (RouterOS interface names)
        M("MikroTik", "RB3011UiAS-RM", "router", "ether1:GE:in, ether2..5:GE | ether6..9:GE, ether10:GE:out | sfp1:SFP", note: "Dual switch chip: ether1-5 and ether6-10", aliases: "RB3011"),
        M("MikroTik", "RB4011iGS+RM", "router", "ether1:GE:in, ether2..5:GE | ether6..9:GE, ether10:GE:out | sfp-sfpplus1:SFP+", aliases: "RB4011"),
        M("MikroTik", "RB5009UG+S+IN", "router", "ether1:2.5G:in, ether2..7:GE, ether8:GE:out | sfp-sfpplus1:SFP+", desktop: true, note: "Desktop, rack-mount kit available", aliases: "RB5009"),
        M("MikroTik", "L009UiGS-RM", "router", "ether1:GE:in, ether2..7:GE, ether8:GE:out | sfp1:SFP", note: "SFP port supports 2.5G", aliases: "L009"),
        M("MikroTik", "hEX S (RB760iGS)", "router", "ether1:GE:in, ether2..4:GE, ether5:GE:out | sfp1:SFP", desktop: true, aliases: new[] { "RB760iGS", "hEX S" }),
        M("MikroTik", "hEX (RB750Gr3)", "router", "ether1:GE:in, ether2..5:GE", desktop: true, aliases: new[] { "RB750Gr3" }),
        M("MikroTik", "hAP ax3", "ap", "ether1:2.5G:in, ether2..5:GE", desktop: true, note: "Wi-Fi 6 router/AP", aliases: new[] { "C53UiG+5HPaxD2HPaxD", "hAP ax3", "hAP ax^3" }),
        M("MikroTik", "cAP ax", "ap", "ether1:GE:in, ether2:GE:out", desktop: true, note: "Ceiling AP", aliases: new[] { "cAPGi-5HaxD2HaxD" }),
        M("MikroTik", "CRS305-1G-4S+IN", "switch", "ether1:GE:in | sfp-sfpplus1..4:SFP+", desktop: true, aliases: "CRS305"),
        M("MikroTik", "CRS310-8G+2S+IN", "switch", "ether1:2.5G:in, ether2..8:2.5G | sfp-sfpplus1..2:SFP+", desktop: true),
        M("MikroTik", "CRS112-8P-4S-IN", "switch", "ether1..8:GE:out | sfp9..12:SFP", desktop: true),
        M("MikroTik", "CSS610-8G-2S+IN", "switch", "ether1..8:GE | sfp-sfpplus1..2:SFP+", desktop: true, note: "SwOS"),
        M("MikroTik", "CRS326-24G-2S+RM", "switch", "ether1..24:GE | sfp-sfpplus1..2:SFP+"),
        M("MikroTik", "CRS328-24P-4S+RM", "switch", "ether1..24:GE:out+ | sfp-sfpplus1..4:SFP+", note: "500 W PoE budget"),
        M("MikroTik", "CRS317-1G-16S+RM", "switch", "ether1:GE | sfp-sfpplus1..16:SFP+"),
        M("MikroTik", "CRS326-24S+2Q+RM", "switch", "ether1:GE | sfp-sfpplus1..24:SFP+ | qsfpplus1-1:QSFP+, qsfpplus2-1:QSFP+"),
        M("MikroTik", "CRS354-48G-4S+2Q+RM", "switch", "ether1..48:GE | sfp-sfpplus1..4:SFP+ | qsfpplus1-1:QSFP+, qsfpplus2-1:QSFP+"),
        M("MikroTik", "CCR2004-16G-2S+", "router", "ether1..16:GE | sfp-sfpplus1..2:SFP+"),
        M("MikroTik", "CCR2004-1G-12S+2XS", "router", "ether1:GE | sfp-sfpplus1..12:SFP+ | sfp28-1..2:SFP28", note: "ether1 = management"),
        M("MikroTik", "CCR2116-12G-4S+", "router", "ether1:GE | ether2..13:GE | sfp-sfpplus1..4:SFP+", note: "ether1 = management"),

        // ------------------------------------------------------------------ Ubiquiti UniFi (UniFi port numbers)
        M("Ubiquiti", "UDM-Pro", "router", "Port 1..8:GE | Port 9:GE, Port 10:SFP+ | Port 11:SFP+", note: "Port 9 = WAN RJ45, Port 10 = WAN SFP+, Port 11 = LAN SFP+", aliases: new[] { "UDM Pro", "UniFi Dream Machine Pro", "UDMPRO" }),
        M("Ubiquiti", "UDM-SE", "router", "Port 1..6:GE:out, Port 7..8:GE:out+ | Port 9:2.5G | Port 10:SFP+, Port 11:SFP+", note: "Port 9 = 2.5G WAN, Port 10 = WAN SFP+, Port 11 = LAN SFP+", aliases: new[] { "UniFi Dream Machine SE", "UDMSE" }),
        M("Ubiquiti", "UCG-Ultra", "router", "Port 1..4:GE | Port 5:2.5G", desktop: true, note: "Port 5 = 2.5G WAN", aliases: new[] { "Cloud Gateway Ultra" }),
        M("Ubiquiti", "USW-Pro-24", "switch", "Port 1..24:GE | Port 25..26:SFP+"),
        M("Ubiquiti", "USW-Pro-24-PoE", "switch", "Port 1..16:GE:out+, Port 17..24:GE:out++ | Port 25..26:SFP+", note: "400 W PoE budget"),
        M("Ubiquiti", "USW-Pro-48", "switch", "Port 1..48:GE | Port 49..52:SFP+"),
        M("Ubiquiti", "USW-Pro-48-PoE", "switch", "Port 1..40:GE:out+, Port 41..48:GE:out++ | Port 49..52:SFP+", note: "600 W PoE budget"),
        M("Ubiquiti", "USW-Enterprise-48-PoE", "switch", "Port 1..32:2.5G:out+, Port 33..48:2.5G:out++ | Port 49..52:SFP+", note: "48× 2.5 GbE, 720 W PoE budget"),
        M("Ubiquiti", "USW-24-PoE", "switch", "Port 1..16:GE:out+, Port 17..24:GE | Port 25..26:SFP", note: "95 W PoE budget"),
        M("Ubiquiti", "USW-48-PoE", "switch", "Port 1..32:GE:out+, Port 33..48:GE | Port 49..52:SFP", note: "195 W PoE budget"),
        M("Ubiquiti", "USW-Lite-16-PoE", "switch", "Port 1..8:GE:out+, Port 9..16:GE", desktop: true, note: "45 W PoE budget"),
        M("Ubiquiti", "USW-Lite-8-PoE", "switch", "Port 1..4:GE:out+, Port 5..8:GE", desktop: true, note: "52 W PoE budget"),
        M("Ubiquiti", "USW-Flex-Mini", "switch", "Port 1:GE:in, Port 2..5:GE", desktop: true, note: "Powered by USB-C or PoE on Port 1"),
        M("Ubiquiti", "USW-Aggregation", "switch", "Port 1..8:SFP+"),
        M("Ubiquiti", "U6-Pro", "ap", "Port 1:GE:in", desktop: true, note: "Ceiling AP"),
        M("Ubiquiti", "U7-Pro", "ap", "Port 1:2.5G:in", desktop: true, note: "Ceiling AP"),

        // ------------------------------------------------------------------ Planet
        M("Planet", "GS-4210-8P2S", "switch", "Port 1..8:GE:out+ | Port 9..10:SFP", desktop: true),
        M("Planet", "GS-4210-24T2S", "switch", "Port 1..24:GE | Port 25..26:SFP"),
        M("Planet", "GS-4210-24P2S", "switch", "Port 1..24:GE:out+ | Port 25..26:SFP"),
        M("Planet", "GS-4210-48T4S", "switch", "Port 1..48:GE | Port 49..52:SFP"),

        // ------------------------------------------------------------------ TP-Link (Omada)
        M("TP-Link", "TL-SG3428", "switch", "Gi1/0/1..24:GE | Gi1/0/25..28:SFP", aliases: "SG3428"),
        M("TP-Link", "TL-SG3428MP", "switch", "Gi1/0/1..24:GE:out+ | Gi1/0/25..28:SFP", aliases: "SG3428MP"),
        M("TP-Link", "TL-SG3428X", "switch", "Gi1/0/1..24:GE | Te1/0/25..28:SFP+", aliases: "SG3428X"),
        M("TP-Link", "TL-SG3452", "switch", "Gi1/0/1..48:GE | Gi1/0/49..52:SFP", aliases: "SG3452"),
        M("TP-Link", "TL-SG3452P", "switch", "Gi1/0/1..48:GE:out+ | Gi1/0/49..52:SFP", aliases: "SG3452P"),
        M("TP-Link", "ER605", "router", "Port 1..5:GE", desktop: true, note: "Port 1 = WAN, 2-4 WAN/LAN, 5 = LAN"),
        M("TP-Link", "ER7206", "router", "Port 1:SFP | Port 2..6:GE", note: "Port 1 = SFP WAN, Port 2 = WAN"),

        // ------------------------------------------------------------------ Cisco
        M("Cisco", "Catalyst C1000-24T-4G-L", "switch", "Gi1/0/1..24:GE | Gi1/0/25..28:SFP", aliases: "C1000-24T-4G"),
        M("Cisco", "Catalyst C1000-24P-4G-L", "switch", "Gi1/0/1..24:GE:out+ | Gi1/0/25..28:SFP", note: "195 W PoE budget", aliases: "C1000-24P-4G"),
        M("Cisco", "Catalyst C1000-48T-4G-L", "switch", "Gi1/0/1..48:GE | Gi1/0/49..52:SFP", aliases: "C1000-48T-4G"),
        M("Cisco", "Catalyst C1000-24T-4X-L", "switch", "Gi1/0/1..24:GE | Te1/0/1..4:SFP+", aliases: "C1000-24T-4X"),
        M("Cisco", "Catalyst C9200L-24T-4G", "switch", "Gi1/0/1..24:GE | Gi1/1/1..4:SFP", aliases: "C9200L-24T-4G"),
        M("Cisco", "SG350-28", "switch", "gi1..24:GE | gi25..26:COMBO, gi27..28:SFP", note: "gi25-26 are RJ45/SFP combo ports"),
        M("Cisco", "SG350-28P", "switch", "gi1..24:GE:out+ | gi25..26:COMBO, gi27..28:SFP", note: "gi25-26 are RJ45/SFP combo ports"),
        M("Cisco", "CBS350-24T-4G", "switch", "Gi1/0/1..24:GE | Gi1/0/25..28:SFP"),
        M("Cisco", "CBS350-48T-4G", "switch", "Gi1/0/1..48:GE | Gi1/0/49..52:SFP"),


        // ------------------------------------------------------------------ TP-Link (more)
        M("TP-Link", "TL-SG108", "switch", "Port 1..8:GE", desktop: true, note: "Unmanaged"),
        M("TP-Link", "TL-SG1016D", "switch", "Port 1..16:GE", note: "Unmanaged"),
        M("TP-Link", "TL-SG1024D", "switch", "Port 1..24:GE", note: "Unmanaged"),
        M("TP-Link", "TL-SG2210P", "switch", "Gi1/0/1..8:GE:out+ | Gi1/0/9..10:SFP", desktop: true, aliases: "SG2210P"),
        M("TP-Link", "TL-SX3008F", "switch", "Te1/0/1..8:SFP+", aliases: "SX3008F"),
        M("TP-Link", "EAP650", "ap", "ETH:GE:in", desktop: true, note: "Ceiling AP"),
        M("TP-Link", "EAP670", "ap", "ETH:2.5G:in", desktop: true, note: "Ceiling AP"),

        // ------------------------------------------------------------------ Netgear
        M("Netgear", "GS308", "switch", "Port 1..8:GE", desktop: true, note: "Unmanaged"),
        M("Netgear", "GS316", "switch", "Port 1..16:GE", desktop: true, note: "Unmanaged"),
        M("Netgear", "GS324", "switch", "Port 1..24:GE", note: "Unmanaged"),
        M("Netgear", "GS724T", "switch", "g1..24:GE | g25..26:SFP", aliases: "GS724T"),
        M("Netgear", "GS728TP", "switch", "g1..24:GE:out+ | g25..28:SFP"),
        M("Netgear", "GS752TP", "switch", "g1..48:GE:out+ | g49..52:SFP"),
        M("Netgear", "XS508M", "switch", "Port 1..7:10G | Port 8:COMBO+", desktop: true, note: "Port 8 = 10G RJ45/SFP+ combo"),
        M("Netgear", "M4250-26G4F-PoE+", "switch", "1/0/1..24:GE:out+ | 1/0/25..26:GE | 1/0/27..30:SFP", note: "AV Line"),

        // ------------------------------------------------------------------ D-Link
        M("D-Link", "DGS-1100-08V2", "switch", "Port 1..8:GE", desktop: true),
        M("D-Link", "DGS-1016D", "switch", "Port 1..16:GE", note: "Unmanaged"),
        M("D-Link", "DGS-1210-28", "switch", "Port 1..24:GE | Port 25..28:SFP"),
        M("D-Link", "DGS-1210-28P", "switch", "Port 1..24:GE:out+ | Port 25..28:SFP"),
        M("D-Link", "DGS-1210-52", "switch", "Port 1..48:GE | Port 49..52:SFP"),
        M("D-Link", "DGS-1510-28X", "switch", "Port 1..24:GE | Port 25..28:SFP+"),
        M("D-Link", "DXS-1210-12TC", "switch", "Port 1..8:10G | Port 9..10:COMBO+ | Port 11..12:SFP+", note: "Ports 9-10 = 10G RJ45/SFP+ combo"),
        M("D-Link", "DAP-2610", "ap", "LAN:GE:in", desktop: true, note: "Ceiling AP"),

        // ------------------------------------------------------------------ Zyxel
        M("Zyxel", "GS1900-8", "switch", "Port 1..8:GE", desktop: true),
        M("Zyxel", "GS1900-24", "switch", "Port 1..24:GE | Port 25..26:SFP"),
        M("Zyxel", "GS1900-24HP", "switch", "Port 1..24:GE:out+ | Port 25..26:SFP"),
        M("Zyxel", "XGS1930-28", "switch", "Port 1..24:GE | Port 25..28:SFP+"),
        M("Zyxel", "XS1930-10", "switch", "Port 1..8:10G | Port 9..10:SFP+"),
        M("Zyxel", "USG FLEX 100", "firewall", "P1:GE | P2:SFP | P3..6:GE", desktop: true, note: "P1 = WAN, P2 = SFP, P3-P6 = LAN/DMZ"),
        M("Zyxel", "USG FLEX 200", "firewall", "P1..2:GE | P3:SFP | P4..7:GE", desktop: true, note: "P1-P2 = WAN, P3 = SFP, P4-P7 = LAN/DMZ"),
        M("Zyxel", "NWA210AX", "ap", "Uplink:2.5G:in", desktop: true, note: "Ceiling AP"),

        // ------------------------------------------------------------------ Aruba (HPE Networking)
        M("Aruba", "Instant On 1930 24G 4SFP+", "switch", "1..24:GE | 25..28:SFP+", note: "JL682A", aliases: "JL682A"),
        M("Aruba", "Instant On 1930 24G PoE 4SFP+", "switch", "1..24:GE:out+ | 25..28:SFP+", note: "JL683A, 195 W", aliases: "JL683A"),
        M("Aruba", "Instant On 1930 48G 4SFP+", "switch", "1..48:GE | 49..52:SFP+", note: "JL685A", aliases: "JL685A"),
        M("Aruba", "CX 6100 24G 4SFP+", "switch", "1/1/1..24:GE | 1/1/25..28:SFP+", note: "JL678A", aliases: "JL678A"),
        M("Aruba", "CX 6100 48G PoE 4SFP+", "switch", "1/1/1..48:GE:out+ | 1/1/49..52:SFP+", note: "JL675A, 370 W", aliases: "JL675A"),
        M("Aruba", "2930F 24G 4SFP+", "switch", "1..24:GE | 25..28:SFP+", note: "JL253A", aliases: "JL253A"),
        M("Aruba", "Instant On AP22", "ap", "E0:GE:in", desktop: true, note: "Ceiling AP"),
        M("Aruba", "Instant On AP25", "ap", "E0:2.5G:in", desktop: true, note: "Ceiling AP"),

        // ------------------------------------------------------------------ HPE
        M("HPE", "OfficeConnect 1820 24G", "switch", "1..24:GE | 25..26:SFP", note: "J9980A", aliases: "J9980A"),
        M("HPE", "OfficeConnect 1820 48G", "switch", "1..48:GE | 49..50:SFP", note: "J9981A", aliases: "J9981A"),
        M("HPE", "OfficeConnect 1920S 24G 2SFP", "switch", "1..24:GE | 25..26:SFP", note: "JL381A", aliases: "JL381A"),
        M("HPE", "2530-24G", "switch", "1..24:GE | 25..28:SFP", note: "J9776A", aliases: "J9776A"),
        M("HPE", "2530-48G", "switch", "1..48:GE | 49..52:SFP", note: "J9775A", aliases: "J9775A"),
        M("HPE", "ProLiant DL360 Gen10", "server", "NIC 1..4:GE | iLO:GE", note: "1U server"),
        M("HPE", "ProLiant DL380 Gen10", "server", "NIC 1..4:GE | iLO:GE", u: 2, note: "2U server"),

        // ------------------------------------------------------------------ Dell
        M("Dell", "X1026", "switch", "g1..24:GE | g25..26:SFP"),
        M("Dell", "N1524", "switch", "Gi1/0/1..24:GE | Te1/0/1..4:SFP+"),
        M("Dell", "N1524P", "switch", "Gi1/0/1..24:GE:out+ | Te1/0/1..4:SFP+"),
        M("Dell", "N1548", "switch", "Gi1/0/1..48:GE | Te1/0/1..4:SFP+"),
        M("Dell", "PowerSwitch S3048-ON", "switch", "1/1..48:GE | 1/49..52:SFP+", aliases: "S3048"),
        M("Dell", "PowerEdge R250", "server", "NIC 1..2:GE | iDRAC:GE", note: "1U server"),
        M("Dell", "PowerEdge R650", "server", "NIC 1..4:GE | iDRAC:GE", note: "1U server"),
        M("Dell", "PowerEdge R750", "server", "NIC 1..4:GE | iDRAC:GE", u: 2, note: "2U server"),

        // ------------------------------------------------------------------ LevelOne
        M("LevelOne", "GSW-1657", "switch", "Port 1..16:GE", note: "Unmanaged"),
        M("LevelOne", "GSW-2457", "switch", "Port 1..24:GE", note: "Unmanaged"),
        M("LevelOne", "GES-2128", "switch", "Port 1..24:GE | Port 25..28:SFP"),
        M("LevelOne", "GES-2452", "switch", "Port 1..48:GE | Port 49..52:SFP"),

        // ------------------------------------------------------------------ Fortinet / Synology
        M("Fortinet", "FortiGate 60F", "firewall", "wan1..2:GE | dmz:GE | internal1..5:GE, a:GE, b:GE", desktop: true, aliases: new[] { "FG-60F", "FGT60F" }),
        M("Fortinet", "FortiGate 100F", "firewall", "wan1..2:GE, dmz:GE, mgmt:GE, ha1..2:GE | port1..16:GE | port17..20:SFP | x1..2:SFP+", aliases: new[] { "FG-100F", "FGT100F" }),
        M("Synology", "RS822+", "nas", "LAN 1..4:GE", note: "4-bay rackmount"),
        M("Synology", "RS1221+", "nas", "LAN 1..4:GE", u: 2, note: "8-bay rackmount"),
        M("Synology", "DS920+", "nas", "LAN 1..2:GE", desktop: true),

        // ------------------------------------------------------------------ MikroTik wireless (APs, antennas, 60 GHz)
        M("MikroTik", "hAP ax2", "ap", "ether1:GE:in, ether2..5:GE", desktop: true, note: "Wi-Fi 6 router/AP", aliases: "C52iG-5HaxD2HaxD"),
        M("MikroTik", "wAP ax", "ap", "ether1:GE:in", desktop: true, note: "Wall / outdoor AP", aliases: "wAPG-5HaxD2HaxD"),
        M("MikroTik", "cAP ac", "ap", "ether1:GE:in, ether2:GE:out", desktop: true, note: "Ceiling AP", aliases: "RBcAPGi-5acD2nD"),
        M("MikroTik", "Audience", "ap", "ether1:GE:in, ether2:GE", desktop: true, note: "Tri-band mesh AP", aliases: "RBD25G-5HPacQD2HPnD"),
        M("MikroTik", "NetMetal ax", "ap", "ether1:GE:in | sfp1:SFP", desktop: true, note: "Outdoor AP / base station"),
        M("MikroTik", "mANTBox ax 15s", "ap", "ether1:GE:in | sfp1:SFP", desktop: true, note: "Sector antenna base station (outdoor)", aliases: "L22UGS-5HaxD2HaxD-15S"),
        M("MikroTik", "SXTsq 5 ac", "ptp", "ether1:GE:in | wlan1:AIR", desktop: true, note: "5 GHz CPE / PtP (outdoor)", aliases: "RBSXTsqG-5acD"),
        M("MikroTik", "LHG XL 5 ax", "ptp", "ether1:GE:in | wlan1:AIR", desktop: true, note: "5 GHz dish CPE / PtP (outdoor)", aliases: "LHGG-5axD-XL"),
        M("MikroTik", "LHG 60G", "ptp", "ether1:GE:in | wlan60-1:AIR", desktop: true, note: "60 GHz PtP (outdoor)", aliases: "RBLHGG-60ad"),
        M("MikroTik", "Cube 60Pro ac", "ptp", "ether1:GE:in | wlan60-1:AIR", desktop: true, note: "60 GHz PtP with 5 GHz backup", aliases: "CubeG-5ac60adpair"),
        M("MikroTik", "Wireless Wire nRAY", "ptp", "ether1:GE:in | sfp1:SFP | wlan60-1:AIR", desktop: true, note: "60 GHz 2 Gbps PtP, one unit of the pair", aliases: "nRAYG-60adpair"),
        M("MikroTik", "CRS354-48P-4S+2Q+RM", "poe", "ether1..48:GE:out+ | sfp-sfpplus1..4:SFP+ | qsfpplus1-1:QSFP+, qsfpplus2-1:QSFP+", note: "750 W PoE budget"),
        M("MikroTik", "netPower 16P", "poe", "ether1..16:GE:out | sfp-sfpplus1..2:SFP+", desktop: true, note: "Outdoor, ether1 also PoE-in", aliases: "CRS318-16P-2S+OUT"),
        M("MikroTik", "CRS326-24G-2S+RM SwOS (CSS326)", "switch", "Port1..24:GE | SFP1..2:SFP+", note: "CSS326-24G-2S+RM, SwOS", aliases: "CSS326"),

        // ------------------------------------------------------------------ Ubiquiti: more UniFi + UISP wireless + Protect
        M("Ubiquiti", "U6-Lite", "ap", "Port 1:GE:in", desktop: true, note: "Ceiling AP"),
        M("Ubiquiti", "U6-LR", "ap", "Port 1:GE:in", desktop: true, note: "Ceiling AP, long range"),
        M("Ubiquiti", "U6-Mesh", "ap", "Port 1:GE:in", desktop: true, note: "Indoor/outdoor mesh AP"),
        M("Ubiquiti", "U6-Enterprise", "ap", "Port 1:2.5G:in", desktop: true, note: "Wi-Fi 6E, PoE+"),
        M("Ubiquiti", "U7-Pro-Max", "ap", "Port 1:2.5G:in", desktop: true, note: "Wi-Fi 7, PoE+"),
        M("Ubiquiti", "UAP-AC-PRO", "ap", "Port 1:GE:in, Port 2:GE", desktop: true, note: "Ceiling AP"),
        M("Ubiquiti", "UBB (Building-to-Building Bridge)", "ptp", "Port 1:GE:in | air:AIR", desktop: true, note: "60 GHz UniFi bridge, one unit of the pair", aliases: "UBB"),
        M("Ubiquiti", "USW-Ultra", "poe", "Port 1:GE:in, Port 2..8:GE:out", desktop: true, note: "Powered by PoE++ on Port 1, passes PoE on 2-8"),
        M("Ubiquiti", "USW-Flex", "poe", "Port 1:GE:in, Port 2..5:GE:out", desktop: true, note: "PoE-powered, 46 W out with PoE++ in"),
        M("Ubiquiti", "USW-16-PoE", "poe", "Port 1..8:GE:out+, Port 9..16:GE | Port 17..18:SFP", note: "42 W PoE budget"),
        M("Ubiquiti", "USW-24", "switch", "Port 1..24:GE | Port 25..26:SFP"),
        M("Ubiquiti", "USW-48", "switch", "Port 1..48:GE | Port 49..52:SFP"),
        M("Ubiquiti", "USW-Pro-Max-24-PoE", "poe", "Port 1..16:GE:out+, Port 17..24:2.5G:out++ | Port 25..26:SFP+", note: "400 W PoE budget"),
        M("Ubiquiti", "UNVR", "nvr", "Port 1:GE | Port 2:SFP+", note: "UniFi Protect NVR, 4 bays"),
        M("Ubiquiti", "UNVR-Pro", "nvr", "Port 1:GE | Port 2:SFP+", u: 2, note: "UniFi Protect NVR, 7 bays"),
        M("Ubiquiti", "G5 Bullet", "cam", "LAN:FE:in", desktop: true, note: "UniFi Protect camera"),
        M("Ubiquiti", "G5 Dome", "cam", "LAN:FE:in", desktop: true, note: "UniFi Protect camera"),
        M("Ubiquiti", "G5 Turret Ultra", "cam", "LAN:FE:in", desktop: true, note: "UniFi Protect camera"),
        M("Ubiquiti", "AI Pro", "cam", "LAN:GE:in", desktop: true, note: "4K UniFi Protect camera, PoE+"),
        M("Ubiquiti", "airFiber 60 LR", "ptp", "Data:GE:in | air:AIR", desktop: true, note: "60 GHz PtP with 5 GHz backup, one unit of the pair", aliases: "AF60-LR"),
        M("Ubiquiti", "airFiber 60 XG", "ptp", "Data:GE:in | SFP:SFP+ | air:AIR", desktop: true, note: "60 GHz up to 6 Gbps, one unit of the pair", aliases: "AF60-XG"),
        M("Ubiquiti", "airFiber 5XHD", "ptp", "Data:GE:in | air:AIR", desktop: true, note: "5 GHz PtP radio (needs antenna)", aliases: "AF-5XHD"),
        M("Ubiquiti", "airFiber 24", "ptp", "Data:GE:in, Config:FE | air:AIR", desktop: true, note: "24 GHz PtP, one unit of the pair", aliases: "AF-24"),
        M("Ubiquiti", "Wave Pro", "ptp", "Data:GE:in | air:AIR", desktop: true, note: "60 GHz PtP / PtMP", aliases: "Wave-Pro"),
        M("Ubiquiti", "Rocket 5AC Prism", "ap", "LAN:GE:in | air:AIR", desktop: true, note: "airMAX base station radio (sector antenna)", aliases: "R5AC-Prism"),
        M("Ubiquiti", "LiteAP AC", "ap", "LAN:GE:in | air:AIR", desktop: true, note: "airMAX sector AP", aliases: "LAP-GPS"),
        M("Ubiquiti", "LiteBeam 5AC Gen2", "ptp", "LAN:GE:in | air:AIR", desktop: true, note: "airMAX CPE / PtP", aliases: "LBE-5AC-Gen2"),
        M("Ubiquiti", "PowerBeam 5AC Gen2", "ptp", "LAN:GE:in | air:AIR", desktop: true, note: "airMAX dish CPE / PtP", aliases: "PBE-5AC-Gen2"),
        M("Ubiquiti", "NanoStation 5AC Loco", "ptp", "LAN:GE:in | air:AIR", desktop: true, note: "airMAX CPE", aliases: "Loco5AC"),

        // ------------------------------------------------------------------ Huawei (port layouts approximate: check the datasheet)
        M("Huawei", "S5735-L24T4X-A", "switch", "GE0/0/1..24:GE | XGE0/0/1..4:SFP+", aliases: "S5735-L24T4X"),
        M("Huawei", "S5735-L24P4X-A", "poe", "GE0/0/1..24:GE:out+ | XGE0/0/1..4:SFP+", note: "PoE+ 380 W", aliases: "S5735-L24P4X"),
        M("Huawei", "S5735-L48T4X-A", "switch", "GE0/0/1..48:GE | XGE0/0/1..4:SFP+", aliases: "S5735-L48T4X"),
        M("Huawei", "S5735-L48P4X-A", "poe", "GE0/0/1..48:GE:out+ | XGE0/0/1..4:SFP+", aliases: "S5735-L48P4X"),
        M("Huawei", "S310-24T4S", "switch", "GE0/0/1..24:GE | GE0/0/25..28:SFP"),
        M("Huawei", "S220-8P2T", "poe", "GE0/0/1..8:GE:out+ | GE0/0/9..10:GE", desktop: true),
        M("Huawei", "S1730S-L24T-A", "switch", "Port 1..24:GE", note: "Web-managed"),
        M("Huawei", "AR6120", "router", "GE0/0/0..1:COMBO | GE0/0/2..9:GE", note: "WAN on GE0/0/0-1"),
        M("Huawei", "AR6140-16G4XG", "router", "GE0/0/0..15:GE | XGE0/0/0..3:SFP+"),
        M("Huawei", "AR651", "router", "GE0/0/0:GE | GE0/0/1..8:GE", desktop: true, note: "GE0/0/0 = WAN"),
        M("Huawei", "USG6510E", "firewall", "GE0/0/0..9:GE | GE0/0/10..11:SFP", desktop: true, note: "HiSecEngine"),
        M("Huawei", "AirEngine 5761-11", "ap", "GE0:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Huawei", "AirEngine 5762-12", "ap", "GE0:GE:in, GE1:GE", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Huawei", "AirEngine 6761-21", "ap", "GE0:2.5G:in, GE1:GE", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Huawei", "AirEngine 6760R-51", "ap", "GE0:GE:in | SFP:SFP", desktop: true, note: "Outdoor Wi-Fi 6 AP"),
        M("Huawei", "EchoLife HG8245H", "olt", "PON:PON | LAN1..4:GE", desktop: true, note: "GPON ONT with Wi-Fi (also 2 phone ports)"),
        M("Huawei", "EchoLife HG8546M", "olt", "PON:PON | LAN1:GE, LAN2..4:FE", desktop: true, note: "GPON ONT with Wi-Fi"),
        M("Huawei", "MA5800-X2", "olt", "PON 0/1/0..15:PON | GE 0/3/0..1:GE, 10GE 0/3/2..3:SFP+", u: 2, note: "GPON OLT, one 16-port board shown"),
        M("Huawei", "MA5608T", "olt", "PON 0/1/0..15:PON | GE 0/0/0..3:GE, SFP 0/0/4..5:SFP", u: 2, note: "Compact GPON OLT, one board shown"),

        // ------------------------------------------------------------------ ZTE (port layouts approximate: check the datasheet)
        M("ZTE", "ZXR10 5250-28TM", "switch", "gei-0/1/1/1..24:GE | xgei-0/1/1/25..28:SFP+", aliases: "5250-28TM"),
        M("ZTE", "ZXR10 5250-52TM", "switch", "gei-0/1/1/1..48:GE | xgei-0/1/1/49..52:SFP+", aliases: "5250-52TM"),
        M("ZTE", "ZXR10 5250-28PM", "poe", "gei-0/1/1/1..24:GE:out+ | xgei-0/1/1/25..28:SFP+", aliases: "5250-28PM"),
        M("ZTE", "ZXR10 2928E", "switch", "gei_1/1..24:GE | gei_1/25..28:COMBO", aliases: "2928E"),
        M("ZTE", "ZXR10 5960-56QU", "switch", "xgei-0/1/1/1..48:SFP+ | 100gei-0/1/1/49..56:QSFP28", aliases: "5960-56QU"),
        M("ZTE", "ZXR10 1800-2S", "router", "gei-0/0/0/1..4:GE | gei-0/0/0/5..6:COMBO", note: "Branch router"),
        M("ZTE", "ZXA10 C320", "olt", "gpon-olt_1/2/1..16:PON | gei_1/3/1..2:SFP, xgei_1/3/3..4:SFP+", u: 2, note: "GPON OLT, one 16-port board shown"),
        M("ZTE", "ZXA10 C600", "olt", "gpon-olt_1/1/1..16:PON | xgei_1/3/1..4:SFP+", u: 2, note: "GPON/XGS-PON OLT, one board shown"),
        M("ZTE", "ZXHN F670L", "olt", "PON:PON | LAN1..4:GE", desktop: true, note: "GPON ONT with Wi-Fi (also 1 phone port)"),
        M("ZTE", "ZXHN F680", "olt", "PON:PON | LAN1..4:GE", desktop: true, note: "GPON ONT with Wi-Fi"),
        M("ZTE", "ZXHN F601", "olt", "PON:PON | LAN1:GE", desktop: true, note: "GPON ONT bridge"),
        M("ZTE", "ZXHN H298A", "router", "WAN:GE | LAN1..4:GE", desktop: true, note: "Home gateway with Wi-Fi"),

        // ------------------------------------------------------------------ Cambium Networks
        M("Cambium", "cnMatrix EX2010-P", "poe", "Port 1..8:GE:out+ | Port 9..10:SFP", desktop: true),
        M("Cambium", "cnMatrix EX2028-P", "poe", "Port 1..24:GE:out+ | Port 25..28:SFP+"),
        M("Cambium", "cnMatrix EX2052-P", "poe", "Port 1..48:GE:out+ | Port 49..52:SFP+"),
        M("Cambium", "cnMatrix EX2028", "switch", "Port 1..24:GE | Port 25..28:SFP+"),
        M("Cambium", "cnPilot e410", "ap", "ETH1:GE:in, ETH2:GE", desktop: true, note: "Ceiling AP"),
        M("Cambium", "cnPilot e600", "ap", "ETH1:GE:in, ETH2:GE", desktop: true, note: "Ceiling AP"),
        M("Cambium", "XV2-2", "ap", "ETH1:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Cambium", "XV2-2T", "ap", "ETH1:GE:in", desktop: true, note: "Outdoor Wi-Fi 6 AP"),
        M("Cambium", "ePMP 3000", "ap", "MAIN:GE:in, AUX:GE | air:AIR", desktop: true, note: "Sector base station"),
        M("Cambium", "ePMP Force 300-25", "ptp", "ETH:GE:in | air:AIR", desktop: true, note: "5 GHz CPE / PtP"),
        M("Cambium", "ePMP Force 400C", "ptp", "ETH:GE:in | air:AIR", desktop: true, note: "5/6 GHz CPE"),
        M("Cambium", "PTP 550", "ptp", "MAIN:GE:in, AUX:GE | SFP:SFP | air:AIR", desktop: true, note: "5 GHz licensed-exempt PtP, one unit of the pair"),
        M("Cambium", "PTP 670", "ptp", "MAIN:GE:in, AUX:GE | SFP:SFP | air:AIR", desktop: true, note: "Sub-6 GHz PtP, one unit of the pair"),
        M("Cambium", "cnWave V5000", "ptp", "Main:GE:in, Aux:GE | SFP:SFP+ | air:AIR", desktop: true, note: "60 GHz distribution node"),
        M("Cambium", "cnWave V1000", "ptp", "ETH:GE:in | air:AIR", desktop: true, note: "60 GHz client node"),

        // ------------------------------------------------------------------ Hikvision
        M("Hikvision", "DS-7608NI-K2/8P", "nvr", "PoE 1..8:FE:out | LAN:GE", note: "8-ch NVR with 8 PoE ports", aliases: "DS-7608NI"),
        M("Hikvision", "DS-7616NI-K2/16P", "nvr", "PoE 1..16:FE:out | LAN:GE", note: "16-ch NVR with 16 PoE ports", aliases: "DS-7616NI"),
        M("Hikvision", "DS-7732NI-K4/16P", "nvr", "PoE 1..16:FE:out | LAN:GE", u: 2, note: "32-ch NVR, 4 bays", aliases: "DS-7732NI"),
        M("Hikvision", "DS-9664NI-I8", "nvr", "LAN1..2:GE", u: 2, note: "64-ch NVR, 8 bays", aliases: "DS-9664NI"),
        M("Hikvision", "DS-2CD2043G2-I", "cam", "LAN:FE:in", desktop: true, note: "4 MP bullet camera"),
        M("Hikvision", "DS-2CD2143G2-I", "cam", "LAN:FE:in", desktop: true, note: "4 MP dome camera"),
        M("Hikvision", "DS-2CD2347G2-LU", "cam", "LAN:FE:in", desktop: true, note: "4 MP ColorVu turret camera"),
        M("Hikvision", "DS-2DE4425IW-DE", "cam", "LAN:FE:in", desktop: true, note: "4 MP PTZ camera"),
        M("Hikvision", "DS-3E0310P-E/M", "poe", "Port 1..8:FE:out | Port 9..10:GE", desktop: true, note: "Unmanaged, uplink 9-10", aliases: "DS-3E0310P"),
        M("Hikvision", "DS-3E0318P-E/M", "poe", "Port 1..16:FE:out | Port 17..18:GE", note: "Unmanaged, uplink 17-18", aliases: "DS-3E0318P"),
        M("Hikvision", "DS-3E0326P-E/M", "poe", "Port 1..24:FE:out | Port 25..26:GE", note: "Unmanaged, uplink 25-26", aliases: "DS-3E0326P"),
        M("Hikvision", "DS-3E1510P-EI", "poe", "Port 1..8:GE:out+ | Port 9..10:SFP", desktop: true, note: "Smart managed", aliases: "DS-3E1510P"),

        // ------------------------------------------------------------------ Dahua
        M("Dahua", "NVR4108HS-8P-4KS2/L", "nvr", "PoE 1..8:FE:out | LAN:GE", desktop: true, note: "8-ch NVR with 8 PoE ports", aliases: "NVR4108HS"),
        M("Dahua", "NVR4216-16P-4KS2/L", "nvr", "PoE 1..16:FE:out | LAN:GE", note: "16-ch NVR with 16 PoE ports", aliases: "NVR4216"),
        M("Dahua", "NVR5232-EI", "nvr", "LAN1..2:GE", note: "32-ch NVR", aliases: "NVR5232"),
        M("Dahua", "NVR5464-EI", "nvr", "LAN1..2:GE", u: 2, note: "64-ch NVR, 4 bays", aliases: "NVR5464"),
        M("Dahua", "IPC-HFW2441S-S", "cam", "LAN:FE:in", desktop: true, note: "4 MP bullet camera"),
        M("Dahua", "IPC-HDW2441T-S", "cam", "LAN:FE:in", desktop: true, note: "4 MP eyeball camera"),
        M("Dahua", "IPC-HDBW2441E-S", "cam", "LAN:FE:in", desktop: true, note: "4 MP dome camera"),
        M("Dahua", "SD49425XB-HNR", "cam", "LAN:FE:in", desktop: true, note: "4 MP PTZ camera"),
        M("Dahua", "PFS3010-8ET-96", "poe", "Port 1..8:FE:out | Port 9..10:GE", desktop: true, note: "Unmanaged, uplink 9-10", aliases: "PFS3010"),
        M("Dahua", "PFS3218-16ET-135", "poe", "Port 1..16:FE:out+ | Port 17..18:COMBO", note: "Unmanaged, ports 1-16 are 100M (Fast Ethernet), gigabit only on uplink 17-18. The all-gigabit model is PFS3218-16GT-135", aliases: "PFS3218"),
        M("Dahua", "PFS3218-16GT-135", "poe", "Port 1..16:GE:out+ | Port 17..18:SFP", note: "Unmanaged, all-gigabit, SFP uplink 17-18"),
        M("Dahua", "PFS4226-24ET-240", "poe", "Port 1..24:FE:out | Port 25..26:COMBO", note: "Managed, uplink 25-26", aliases: "PFS4226"),

        // ------------------------------------------------------------------ DVC (layouts by class: check the exact model)
        M("DVC", "NVR 8ch PoE", "nvr", "PoE 1..8:FE:out | LAN:GE", desktop: true, note: "Typical 8-ch PoE NVR layout"),
        M("DVC", "NVR 16ch PoE", "nvr", "PoE 1..16:FE:out | LAN:GE", note: "Typical 16-ch PoE NVR layout"),
        M("DVC", "NVR 32ch", "nvr", "LAN1..2:GE", u: 2, note: "Typical 32-ch NVR layout"),
        M("DVC", "IP bullet camera", "cam", "LAN:FE:in", desktop: true),
        M("DVC", "IP dome camera", "cam", "LAN:FE:in", desktop: true),
        M("DVC", "IP PTZ camera", "cam", "LAN:FE:in", desktop: true),
        M("DVC", "PoE switch 8+2", "poe", "Port 1..8:FE:out | Port 9..10:GE", desktop: true, note: "Unmanaged"),
        M("DVC", "PoE switch 16+2", "poe", "Port 1..16:FE:out | Port 17..18:GE", note: "Unmanaged"),

        // ------------------------------------------------------------------ more PoE / unmanaged switches
        M("TP-Link", "TL-SG1008P", "poe", "Port 1..4:GE:out, Port 5..8:GE", desktop: true, note: "Unmanaged, 64 W PoE"),
        M("TP-Link", "TL-SG1210P", "poe", "Port 1..8:GE:out | Port 9:GE, Port 10:SFP", desktop: true, note: "Unmanaged, 63 W PoE"),
        M("TP-Link", "TL-SF1016P", "poe", "Port 1..8:FE:out, Port 9..16:FE", desktop: true, note: "Unmanaged"),
        M("TP-Link", "TL-SG105", "switch", "Port 1..5:GE", desktop: true, note: "Unmanaged"),
        M("TP-Link", "EAP245", "ap", "ETH1:GE:in, ETH2:GE", desktop: true, note: "Ceiling AP"),
        M("TP-Link", "EAP225-Outdoor", "ap", "ETH:GE:in", desktop: true, note: "Outdoor AP"),
        M("TP-Link", "CPE510", "ptp", "LAN0:FE:in, LAN1:FE | air:AIR", desktop: true, note: "5 GHz outdoor CPE / PtP"),
        M("TP-Link", "CPE710", "ptp", "LAN:GE:in | air:AIR", desktop: true, note: "5 GHz outdoor CPE / PtP"),
        M("Netgear", "GS305", "switch", "Port 1..5:GE", desktop: true, note: "Unmanaged"),
        M("Netgear", "GS308P", "poe", "Port 1..4:GE:out, Port 5..8:GE", desktop: true, note: "Unmanaged, 53 W PoE"),
        M("Netgear", "GS316PP", "poe", "Port 1..16:GE:out+", desktop: true, note: "Unmanaged, 183 W PoE"),
        M("Netgear", "GS324PP", "poe", "Port 1..24:GE:out+", note: "Unmanaged, 380 W PoE"),
        M("D-Link", "DGS-1008P", "poe", "Port 1..4:GE:out, Port 5..8:GE", desktop: true, note: "Unmanaged"),
        M("D-Link", "DGS-1024D", "switch", "Port 1..24:GE", note: "Unmanaged"),
        M("D-Link", "DGS-1210-10P", "poe", "Port 1..8:GE:out | Port 9..10:SFP", desktop: true),
        M("Zyxel", "GS1100-16", "switch", "Port 1..16:GE", desktop: true, note: "Unmanaged"),
        M("Zyxel", "GS1100-24E", "switch", "Port 1..24:GE", note: "Unmanaged"),
        M("Zyxel", "GS1300-10HP", "poe", "Port 1..8:GE:out+ | Port 9..10:COMBO", desktop: true, note: "Unmanaged PoE+ for surveillance"),
        M("Planet", "FGSD-1008HPS", "poe", "Port 1..8:GE:out+ | Port 9..10:SFP", desktop: true, note: "Unmanaged PoE+"),
        M("Planet", "GSD-1008HP", "poe", "Port 1..8:GE:out+", desktop: true, note: "Unmanaged PoE+"),
        M("Planet", "WDAP-C7200AC", "ptp", "LAN:GE:in | air:AIR", desktop: true, note: "Outdoor wireless bridge"),
        M("LevelOne", "GEP-1020", "poe", "Port 1..8:GE:out+ | Port 9..10:SFP", desktop: true, note: "Unmanaged PoE+"),
        M("LevelOne", "GEP-2421W", "poe", "Port 1..24:GE:out+ | Port 25..26:SFP", note: "Web-smart PoE+"),
        M("LevelOne", "FEP-1612W", "poe", "Port 1..16:FE:out | Port 17..18:COMBO", note: "PoE switch for cameras"),
        M("Aruba", "Instant On 1930 8G PoE 2SFP", "poe", "1..8:GE:out+ | 9..10:SFP", desktop: true, note: "JL681A"),
        M("Cisco", "CBS110-16PP", "poe", "Port 1..8:GE:out+, Port 9..16:GE", desktop: true, note: "Unmanaged, 64 W PoE"),
        M("Cisco", "CBS250-24P-4G", "poe", "Gi1..24:GE:out+ | Gi25..28:SFP", note: "195 W PoE"),

        // ------------------------------------------------------------------ Linksys (business LGS switches, LAPAC/LAPN APs, LRT VPN routers; home routers and Velop mesh)
        M("Linksys", "LRT224", "router", "WAN 1..2:GE | LAN 1..4:GE", desktop: true, note: "Dual-WAN gigabit VPN router, rack kit available"),
        M("Linksys", "LRT214", "router", "WAN:GE, DMZ/WAN:GE | LAN 1..4:GE", desktop: true, note: "Gigabit VPN router, DMZ port can be a 2nd WAN"),
        M("Linksys", "WRT3200ACM", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 5 router (OpenWrt capable)"),
        M("Linksys", "WRT32X", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 5 gaming router"),
        M("Linksys", "WRT1900ACS", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 5 router (OpenWrt capable)"),
        M("Linksys", "WRT54GL", "router", "Internet:FE | LAN 1..4:FE", desktop: true, note: "Classic Wi-Fi 4 router"),
        M("Linksys", "E8450", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 6 AX3200 router"),
        M("Linksys", "E9450", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 6 AX5400 router"),
        M("Linksys", "E7350", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 6 AX1800 router"),
        M("Linksys", "E5600", "router", "Internet:FE | LAN 1..4:FE", desktop: true, note: "Wi-Fi 5 AC1200 router, 10/100 ports"),
        M("Linksys", "EA6350", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 5 AC1200 router"),
        M("Linksys", "EA7500", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 5 AC1900 router"),
        M("Linksys", "EA8300", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 5 tri-band router"),
        M("Linksys", "EA9500", "router", "Internet:GE | LAN 1..8:GE", desktop: true, note: "Wi-Fi 5 tri-band router, 8 LAN"),
        M("Linksys", "MR7350", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 6 mesh router"),
        M("Linksys", "MR9600", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 6 mesh router"),
        M("Linksys", "Velop MX4200", "ap", "Internet:GE | LAN 1..3:GE", desktop: true, note: "Wi-Fi 6 tri-band mesh node", aliases: "MX4200"),
        M("Linksys", "Velop MX5300", "ap", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 6 tri-band mesh node", aliases: "MX5300"),
        M("Linksys", "Velop Pro 6E MX6200", "ap", "Internet:GE | LAN 1..3:GE", desktop: true, note: "Wi-Fi 6E mesh node", aliases: "MX6200"),
        M("Linksys", "Velop Pro 7 MBE7000", "ap", "Internet:2.5G | LAN 1..3:GE", desktop: true, note: "Wi-Fi 7 mesh node (port layout: check the datasheet)", aliases: "MBE7000"),
        M("Linksys", "Velop WHW0303", "ap", "Port 1..2:GE", desktop: true, note: "Wi-Fi 5 tri-band mesh node, ports auto WAN/LAN", aliases: "WHW0303"),
        M("Linksys", "LGS105", "switch", "Port 1..5:GE", desktop: true, note: "Unmanaged"),
        M("Linksys", "LGS108", "switch", "Port 1..8:GE", desktop: true, note: "Unmanaged"),
        M("Linksys", "LGS108P", "poe", "Port 1..4:GE:out+, Port 5..8:GE", desktop: true, note: "Unmanaged, 4 PoE+ ports"),
        M("Linksys", "LGS116", "switch", "Port 1..16:GE", desktop: true, note: "Unmanaged"),
        M("Linksys", "LGS116P", "poe", "Port 1..8:GE:out+, Port 9..16:GE", desktop: true, note: "Unmanaged, 8 PoE+ ports"),
        M("Linksys", "LGS124", "switch", "Port 1..24:GE", note: "Unmanaged"),
        M("Linksys", "LGS124P", "poe", "Port 1..12:GE:out+, Port 13..24:GE", note: "Unmanaged, 12 PoE+ ports"),
        M("Linksys", "LGS308", "switch", "Port 1..8:GE", desktop: true, note: "Smart managed"),
        M("Linksys", "LGS308P", "poe", "Port 1..4:GE:out+, Port 5..8:GE", desktop: true, note: "Smart managed, 4 PoE+ ports"),
        M("Linksys", "LGS308MP", "poe", "Port 1..8:GE:out+", desktop: true, note: "Smart managed, high-power PoE+ on all 8"),
        M("Linksys", "LGS318", "switch", "Port 1..16:GE | Port 17..18:COMBO", note: "Smart managed, 17-18 RJ45/SFP combo"),
        M("Linksys", "LGS318P", "poe", "Port 1..16:GE:out+ | Port 17..18:COMBO", note: "Smart managed, 125 W PoE+, 17-18 RJ45/SFP combo"),
        M("Linksys", "LGS326", "switch", "Port 1..24:GE | Port 25..26:COMBO", note: "Smart managed, 25-26 RJ45/SFP combo"),
        M("Linksys", "LGS326P", "poe", "Port 1..12:GE:out+, Port 13..24:GE | Port 25..26:COMBO", note: "Smart managed, 12 PoE+ ports, 25-26 RJ45/SFP combo"),
        M("Linksys", "LGS326MP", "poe", "Port 1..24:GE:out+ | Port 25..26:COMBO", note: "Smart managed, high-power PoE+ on all 24"),
        M("Linksys", "LGS352", "switch", "Port 1..48:GE | Port 49..50:GE, Port 51..52:COMBO", note: "Smart managed, 51-52 RJ45/SFP combo"),
        M("Linksys", "LGS528", "switch", "Port 1..24:GE | Port 25..28:SFP", note: "Managed"),
        M("Linksys", "LGS528P", "poe", "Port 1..24:GE:out+ | Port 25..28:SFP", note: "Managed PoE+"),
        M("Linksys", "LGS552", "switch", "Port 1..48:GE | Port 49..52:SFP", note: "Managed"),
        M("Linksys", "LGS552P", "poe", "Port 1..48:GE:out+ | Port 49..52:SFP", note: "Managed PoE+"),
        M("Linksys", "LGS310C", "switch", "Port 1..8:GE | Port 9..10:SFP", desktop: true, note: "Cloud managed"),
        M("Linksys", "LGS310MPC", "poe", "Port 1..8:GE:out+ | Port 9..10:SFP", desktop: true, note: "Cloud managed PoE+"),
        M("Linksys", "LGS328C", "switch", "Port 1..24:GE | Port 25..28:SFP+", note: "Cloud managed"),
        M("Linksys", "LGS328PC", "poe", "Port 1..24:GE:out+ | Port 25..28:SFP+", note: "Cloud managed PoE+"),
        M("Linksys", "LGS328MPC", "poe", "Port 1..24:GE:out+ | Port 25..28:SFP+", note: "Cloud managed, high-power PoE+"),
        M("Linksys", "LGS352C", "switch", "Port 1..48:GE | Port 49..52:SFP+", note: "Cloud managed"),
        M("Linksys", "LGS352MPC", "poe", "Port 1..48:GE:out+ | Port 49..52:SFP+", note: "Cloud managed, high-power PoE+"),
        M("Linksys", "LAPAC1200", "ap", "LAN:GE:in", desktop: true, note: "Wi-Fi 5 ceiling AP"),
        M("Linksys", "LAPAC1750PRO", "ap", "LAN:GE:in", desktop: true, note: "Wi-Fi 5 ceiling AP"),
        M("Linksys", "LAPAC2600", "ap", "LAN 1:GE:in, LAN 2:GE", desktop: true, note: "Wi-Fi 5 Wave 2 ceiling AP, LAN 2 can aggregate"),
        M("Linksys", "LAPAC1300C", "ap", "LAN:GE:in", desktop: true, note: "Cloud managed Wi-Fi 5 AP"),
        M("Linksys", "LAPAC2600C", "ap", "LAN 1:GE:in, LAN 2:GE", desktop: true, note: "Cloud managed Wi-Fi 5 AP"),
        M("Linksys", "LAPN300", "ap", "LAN:GE:in", desktop: true, note: "Wi-Fi 4 ceiling AP"),
        M("Linksys", "LAPN600", "ap", "LAN:GE:in", desktop: true, note: "Wi-Fi 4 dual-band ceiling AP"),

        // ------------------------------------------------------------------ MikroTik (more)
        M("MikroTik", "RB2011UiAS-RM", "router", "ether1:GE:in, ether2..5:GE | ether6..9:FE, ether10:FE:out | sfp1:SFP", note: "ether1-5 gigabit, ether6-10 10/100", aliases: "RB2011"),
        M("MikroTik", "RB1100AHx4", "router", "ether1..13:GE", note: "13 gigabit ports, Dude edition has M.2", aliases: "RB1100"),
        M("MikroTik", "RB5009UPr+S+IN", "router", "ether1:2.5G:out, ether2..8:GE:out | sfp-sfpplus1:SFP+", desktop: true, note: "PoE out on all 8 ports", aliases: "RB5009UPr"),
        M("MikroTik", "hEX lite (RB750r2)", "router", "ether1..5:FE", desktop: true, aliases: "RB750r2"),
        M("MikroTik", "hEX PoE (RB960PGS)", "router", "ether1:GE:in, ether2..5:GE:out | sfp1:SFP", desktop: true, aliases: "RB960PGS"),
        M("MikroTik", "hAP ac2", "ap", "ether1:GE:in, ether2..5:GE", desktop: true, note: "Wi-Fi 5 router/AP", aliases: "RBD52G-5HacD2HnD"),
        M("MikroTik", "hAP ac3", "ap", "ether1:GE:in, ether2..4:GE, ether5:GE:out", desktop: true, note: "Wi-Fi 5 router/AP", aliases: "RBD53iG-5HacD2HnD"),
        M("MikroTik", "cAP lite", "ap", "ether1:FE:in", desktop: true, note: "Ceiling AP 2.4 GHz", aliases: "RBcAPL-2nD"),
        M("MikroTik", "Chateau LTE12", "router", "ether1..5:GE | lte1:AIR", desktop: true, note: "LTE router with Wi-Fi", aliases: "D53G-5HacD2HnD-TC"),
        M("MikroTik", "CCR1009-7G-1C-1S+", "router", "ether1..7:GE | combo1:COMBO | sfp-sfpplus1:SFP+", aliases: "CCR1009"),
        M("MikroTik", "CCR1036-12G-4S", "router", "ether1..12:GE | sfp1..4:SFP", aliases: "CCR1036"),
        M("MikroTik", "CCR2216-1G-12XS-2XQ", "router", "ether1:GE | sfp28-1..12:SFP28 | qsfp28-1-1:QSFP28, qsfp28-2-1:QSFP28", note: "ether1 = management", aliases: "CCR2216"),
        M("MikroTik", "CRS309-1G-8S+IN", "switch", "ether1:GE:in | sfp-sfpplus1..8:SFP+", desktop: true, aliases: "CRS309"),
        M("MikroTik", "CRS304-4XG-IN", "switch", "ether1..4:10G | ether5:FE", desktop: true, note: "ether5 = management"),
        M("MikroTik", "CRS312-4C+8XG-RM", "switch", "ether1..8:10G | combo1..4:COMBO+ | ether9:FE", note: "ether9 = management", aliases: "CRS312"),
        M("MikroTik", "CRS320-8P-8B-4S+RM", "poe", "ether1..8:GE:out+, ether9..16:GE:out++ | sfp-sfpplus1..4:SFP+", note: "8× PoE+ and 8× PoE++ (802.3bt)", aliases: "CRS320"),
        M("MikroTik", "CRS504-4XQ-IN", "switch", "qsfp28-1-1:QSFP28, qsfp28-2-1:QSFP28, qsfp28-3-1:QSFP28, qsfp28-4-1:QSFP28 | ether1:FE", desktop: true, note: "ether1 = management", aliases: "CRS504"),
        M("MikroTik", "CRS510-8XS-2XQ-IN", "switch", "sfp28-1..8:SFP28 | qsfp28-1-1:QSFP28, qsfp28-2-1:QSFP28 | ether1:FE", desktop: true, note: "ether1 = management", aliases: "CRS510"),
        M("MikroTik", "CRS518-16XS-2XQ-RM", "switch", "sfp28-1..16:SFP28 | qsfp28-1-1:QSFP28, qsfp28-2-1:QSFP28 | ether1:FE", note: "ether1 = management", aliases: "CRS518"),
        M("MikroTik", "CSS106-5G-1S (RB260GS)", "switch", "Port1..5:GE | SFP1:SFP", desktop: true, note: "SwOS", aliases: new[] { "CSS106", "RB260GS" }),

        // ------------------------------------------------------------------ Ubiquiti (more gateways, switches, APs, EdgeMAX)
        M("Ubiquiti", "UDM-Pro-Max", "router", "Port 1..8:GE | Port 9:2.5G | Port 10:SFP+, Port 11:SFP+", note: "Port 9 = 2.5G WAN, Port 10 = WAN SFP+, Port 11 = LAN SFP+", aliases: "UDMPROMAX"),
        M("Ubiquiti", "UDR (Dream Router)", "router", "Port 1..2:GE, Port 3..4:GE:out | Port 5:GE", desktop: true, note: "Port 5 = WAN, 3-4 PoE out", aliases: new[] { "UDR", "UniFi Dream Router" }),
        M("Ubiquiti", "UCG-Max", "router", "Port 1..4:2.5G | Port 5:2.5G", desktop: true, note: "Port 5 = 2.5G WAN", aliases: "Cloud Gateway Max"),
        M("Ubiquiti", "UXG-Pro", "router", "Port 1:GE, Port 2:GE | Port 3:SFP+, Port 4:SFP+", note: "Port 1 = WAN RJ45, Port 3 = WAN SFP+, 2 and 4 = LAN"),
        M("Ubiquiti", "UXG-Max", "router", "Port 1..4:2.5G | Port 5:2.5G", desktop: true, note: "Port 5 = WAN"),
        M("Ubiquiti", "USG", "router", "LAN:GE, WAN:GE, WAN2/LAN2:GE", desktop: true, note: "UniFi Security Gateway (legacy)", aliases: new[] { "UniFi Security Gateway", "USG-3P" }),
        M("Ubiquiti", "USW-Pro-8-PoE", "poe", "Port 1..4:GE:out++, Port 5..8:GE:out+ | Port 9..10:SFP+", desktop: true, note: "120 W PoE budget"),
        M("Ubiquiti", "USW-Enterprise-8-PoE", "poe", "Port 1..8:2.5G:out+ | Port 9..10:SFP+", desktop: true, note: "120 W PoE budget"),
        M("Ubiquiti", "USW-Pro-Max-16-PoE", "poe", "Port 1..12:GE:out+, Port 13..16:2.5G:out++ | Port 17..18:SFP+", note: "180 W PoE budget"),
        M("Ubiquiti", "USW-Pro-Max-48-PoE", "poe", "Port 1..32:GE:out+, Port 33..48:2.5G:out++ | Port 49..52:SFP+", note: "720 W PoE budget"),
        M("Ubiquiti", "USW-Pro-Aggregation", "switch", "Port 1..28:SFP+ | Port 29..32:SFP28"),
        M("Ubiquiti", "USW-Lite-8", "switch", "Port 1..8:GE", desktop: true),
        M("Ubiquiti", "USW-16", "switch", "Port 1..16:GE | Port 17..18:SFP", desktop: true),
        M("Ubiquiti", "U6+", "ap", "Port 1:GE:in", desktop: true, note: "Ceiling AP", aliases: "U6-Plus"),
        M("Ubiquiti", "U7-Lite", "ap", "Port 1:2.5G:in", desktop: true, note: "Wi-Fi 7 ceiling AP"),
        M("Ubiquiti", "U7-Pro-XG", "ap", "Port 1:10G:in", desktop: true, note: "Wi-Fi 7 ceiling AP, 10G uplink"),
        M("Ubiquiti", "U7-Outdoor", "ap", "Port 1:2.5G:in", desktop: true, note: "Outdoor Wi-Fi 7 AP"),
        M("Ubiquiti", "U6-IW", "ap", "Port 1:GE:in, Port 2..4:GE, Port 5:GE:out", desktop: true, note: "In-wall AP with switch ports", aliases: "U6-InWall"),
        M("Ubiquiti", "UAP-AC-Lite", "ap", "Port 1:GE:in", desktop: true, note: "Ceiling AP (legacy)"),
        M("Ubiquiti", "UAP-AC-LR", "ap", "Port 1:GE:in", desktop: true, note: "Ceiling AP, long range (legacy)"),
        M("Ubiquiti", "UAP-nanoHD", "ap", "Port 1:GE:in", desktop: true, note: "Ceiling AP (legacy)"),
        M("Ubiquiti", "EdgeRouter X", "router", "eth0:GE:in, eth1..3:GE, eth4:GE:out", desktop: true, aliases: "ER-X"),
        M("Ubiquiti", "EdgeRouter 4", "router", "eth0..2:GE | eth3:SFP", desktop: true, aliases: "ER-4"),
        M("Ubiquiti", "EdgeRouter 12", "router", "eth0..9:GE | eth10..11:SFP", desktop: true, aliases: "ER-12"),

        // ------------------------------------------------------------------ Cisco (more Catalyst, Business, ISR, Meraki)
        M("Cisco", "Catalyst C9200L-24P-4G", "poe", "Gi1/0/1..24:GE:out+ | Gi1/1/1..4:SFP", aliases: "C9200L-24P-4G"),
        M("Cisco", "Catalyst C9200L-48P-4G", "poe", "Gi1/0/1..48:GE:out+ | Gi1/1/1..4:SFP", aliases: "C9200L-48P-4G"),
        M("Cisco", "Catalyst C9200L-48T-4X", "switch", "Gi1/0/1..48:GE | Te1/1/1..4:SFP+", aliases: "C9200L-48T-4X"),
        M("Cisco", "Catalyst C9300-24T", "switch", "Gi1/0/1..24:GE | Te1/1/1..4:SFP+", note: "Uplinks shown with C9300-NM-4X module", aliases: "C9300-24T"),
        M("Cisco", "Catalyst C9300-48P", "poe", "Gi1/0/1..48:GE:out+ | Te1/1/1..4:SFP+", note: "Uplinks shown with C9300-NM-4X module", aliases: "C9300-48P"),
        M("Cisco", "Catalyst 2960X-24TS-L", "switch", "Gi1/0/1..24:GE | Gi1/0/25..28:SFP", aliases: "WS-C2960X-24TS"),
        M("Cisco", "Catalyst 2960X-24PS-L", "poe", "Gi1/0/1..24:GE:out+ | Gi1/0/25..28:SFP", note: "370 W PoE budget", aliases: "WS-C2960X-24PS"),
        M("Cisco", "Catalyst 2960X-48FPS-L", "poe", "Gi1/0/1..48:GE:out+ | Gi1/0/49..52:SFP", note: "740 W PoE budget", aliases: "WS-C2960X-48FPS"),
        M("Cisco", "Catalyst 2960-24TT-L", "switch", "Fa0/1..24:FE | Gi0/1..2:GE", aliases: "WS-C2960-24TT"),
        M("Cisco", "Catalyst C1200-24T-4G", "switch", "Gi1/0/1..24:GE | Gi1/0/25..28:SFP", aliases: "C1200-24T-4G"),
        M("Cisco", "Catalyst C1200-24P-4G", "poe", "Gi1/0/1..24:GE:out+ | Gi1/0/25..28:SFP", aliases: "C1200-24P-4G"),
        M("Cisco", "Catalyst C1300-24P-4X", "poe", "Gi1/0/1..24:GE:out+ | Te1/0/1..4:SFP+", aliases: "C1300-24P-4X"),
        M("Cisco", "Catalyst C1300-48T-4X", "switch", "Gi1/0/1..48:GE | Te1/0/1..4:SFP+", aliases: "C1300-48T-4X"),
        M("Cisco", "CBS250-8T-D", "switch", "Gi1..8:GE", desktop: true),
        M("Cisco", "CBS250-24T-4G", "switch", "Gi1..24:GE | Gi25..28:SFP"),
        M("Cisco", "CBS350-24P-4G", "poe", "Gi1/0/1..24:GE:out+ | Gi1/0/25..28:SFP", note: "195 W PoE budget"),
        M("Cisco", "CBS350-48P-4G", "poe", "Gi1/0/1..48:GE:out+ | Gi1/0/49..52:SFP", note: "370 W PoE budget"),
        M("Cisco", "ISR 4331", "router", "Gi0/0/0..1:COMBO, Gi0/0/2:GE", u: 1, note: "Plus NIM slots", aliases: "ISR4331"),
        M("Cisco", "ISR 1111-8P", "router", "Gi0/0/0:COMBO, Gi0/0/1:GE | Gi0/1/0..7:GE:out", desktop: true, note: "Gi0/0/0-1 = WAN, Gi0/1/x = LAN switch", aliases: "C1111-8P"),
        M("Cisco", "Meraki MX67", "firewall", "Internet:GE | Port 2..5:GE", desktop: true, note: "Port 2 can be a 2nd WAN", aliases: "Meraki MX67"),
        M("Cisco", "Meraki MX68", "firewall", "Internet 1..2:GE | Port 3..10:GE, Port 11..12:GE:out+", desktop: true, aliases: "Meraki MX68"),
        M("Cisco", "Meraki MX85", "firewall", "Internet 1..2:GE, Internet 3..4:SFP | Port 5..12:GE | Port 13..14:SFP", note: "Port layout approximate: check the datasheet", aliases: "Meraki MX85"),
        M("Cisco", "Meraki MS120-24P", "poe", "Port 1..24:GE:out+ | Port 25..28:SFP", aliases: "MS120-24P"),
        M("Cisco", "Meraki MS120-48LP", "poe", "Port 1..48:GE:out+ | Port 49..52:SFP", note: "370 W PoE budget", aliases: "MS120-48LP"),
        M("Cisco", "Meraki MS225-48FP", "poe", "Port 1..48:GE:out+ | Port 49..52:SFP+", note: "740 W PoE budget", aliases: "MS225-48FP"),
        M("Cisco", "Meraki MR36", "ap", "Port 1:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP", aliases: "Meraki MR36"),
        M("Cisco", "Meraki MR46", "ap", "Port 1:2.5G:in", desktop: true, note: "Wi-Fi 6 ceiling AP, mGig", aliases: "Meraki MR46"),
        M("Cisco", "Catalyst 9120AXI", "ap", "Gi0:2.5G:in", desktop: true, note: "Wi-Fi 6 ceiling AP", aliases: "C9120AXI"),

        // ------------------------------------------------------------------ TP-Link (more Omada / Archer / Deco)
        M("TP-Link", "ER8411", "router", "SFP WAN:SFP+, SFP WAN/LAN:SFP+ | Port 1..8:GE", note: "10G SFP+ WAN, 8 GE WAN/LAN"),
        M("TP-Link", "ER707-M2", "router", "Port 1..2:2.5G | Port 3..8:GE", desktop: true, note: "2× 2.5G WAN/LAN, 6× GE"),
        M("TP-Link", "TL-SG2218", "switch", "Gi1/0/1..16:GE | Gi1/0/17..18:SFP", aliases: "SG2218"),
        M("TP-Link", "TL-SG2428P", "poe", "Gi1/0/1..24:GE:out+ | Gi1/0/25..28:SFP", note: "250 W PoE budget", aliases: "SG2428P"),
        M("TP-Link", "TL-SG2452P", "poe", "Gi1/0/1..48:GE:out+ | Gi1/0/49..52:SFP", aliases: "SG2452P"),
        M("TP-Link", "TL-SG3428XMP", "poe", "Gi1/0/1..24:GE:out+ | Te1/0/25..28:SFP+", note: "384 W PoE budget", aliases: "SG3428XMP"),
        M("TP-Link", "TL-SG3210XHP-M2", "poe", "Tw1/0/1..8:2.5G:out+ | Te1/0/9..10:SFP+", note: "240 W PoE budget", aliases: "SG3210XHP-M2"),
        M("TP-Link", "TL-SX3016F", "switch", "Te1/0/1..16:SFP+", aliases: "SX3016F"),
        M("TP-Link", "TL-SG116", "switch", "Port 1..16:GE", desktop: true, note: "Unmanaged"),
        M("TP-Link", "TL-SG116E", "switch", "Port 1..16:GE", desktop: true, note: "Easy Smart"),
        M("TP-Link", "TL-SG108PE", "poe", "Port 1..4:GE:out, Port 5..8:GE", desktop: true, note: "Easy Smart, 64 W PoE"),
        M("TP-Link", "EAP610", "ap", "ETH:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("TP-Link", "EAP653", "ap", "ETH:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("TP-Link", "EAP660 HD", "ap", "ETH:2.5G:in", desktop: true, note: "Wi-Fi 6 ceiling AP", aliases: "EAP660"),
        M("TP-Link", "EAP773", "ap", "ETH:2.5G:in", desktop: true, note: "Wi-Fi 7 ceiling AP"),
        M("TP-Link", "EAP225", "ap", "ETH:GE:in", desktop: true, note: "Wi-Fi 5 ceiling AP"),
        M("TP-Link", "EAP610-Outdoor", "ap", "ETH:GE:in", desktop: true, note: "Outdoor Wi-Fi 6 AP"),
        M("TP-Link", "Archer AX55", "router", "WAN:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 6 router"),
        M("TP-Link", "Archer AX73", "router", "WAN:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 6 router"),
        M("TP-Link", "Deco X50", "ap", "Port 1..3:GE", desktop: true, note: "Wi-Fi 6 mesh unit, ports auto WAN/LAN"),

        // ------------------------------------------------------------------ Netgear (more)
        M("Netgear", "GS108E", "switch", "Port 1..8:GE", desktop: true, note: "Plus (smart)"),
        M("Netgear", "GS308T", "switch", "Port 1..8:GE", desktop: true, note: "Smart managed Pro"),
        M("Netgear", "GS110TP", "poe", "g1..8:GE:out | g9..10:SFP", desktop: true, note: "Smart managed Pro"),
        M("Netgear", "GS510TP", "poe", "g1..8:GE:out+ | g9..10:SFP", desktop: true, note: "Smart managed Pro"),
        M("Netgear", "GS724TP", "poe", "g1..24:GE:out+ | g25..26:SFP", note: "Smart managed Pro"),
        M("Netgear", "GS748T", "switch", "g1..48:GE | g49..52:SFP", note: "Smart managed Pro"),
        M("Netgear", "M4300-28G", "switch", "1/0/1..24:GE | 1/0/25..26:10G | 1/0/27..28:SFP+", note: "Fully managed, stackable"),
        M("Netgear", "M4250-10G2F-PoE+", "poe", "1/0/1..8:GE:out+ | 1/0/9..10:SFP", desktop: true, note: "AV Line (port layout: check the datasheet)"),
        M("Netgear", "WAX214", "ap", "LAN:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Netgear", "WAX218", "ap", "LAN:2.5G:in", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Netgear", "Orbi RBR750", "router", "Internet:GE | LAN 1..3:GE", desktop: true, note: "Wi-Fi 6 mesh router", aliases: "RBR750"),

        // ------------------------------------------------------------------ D-Link (more)
        M("D-Link", "DES-1008D", "switch", "Port 1..8:FE", desktop: true, note: "Unmanaged 10/100"),
        M("D-Link", "DES-1016D", "switch", "Port 1..16:FE", desktop: true, note: "Unmanaged 10/100"),
        M("D-Link", "DGS-1100-24V2", "switch", "Port 1..24:GE", note: "Smart managed"),
        M("D-Link", "DGS-1100-10MPV2", "poe", "Port 1..8:GE:out+ | Port 9..10:SFP", desktop: true, note: "Smart managed PoE+"),
        M("D-Link", "DGS-1210-10", "switch", "Port 1..8:GE | Port 9..10:SFP", desktop: true),
        M("D-Link", "DGS-1210-28MP", "poe", "Port 1..24:GE:out+ | Port 25..28:SFP", note: "370 W PoE budget"),
        M("D-Link", "DGS-1210-52MP", "poe", "Port 1..48:GE:out+ | Port 49..52:SFP", note: "370 W PoE budget"),
        M("D-Link", "DGS-1250-28X", "switch", "Port 1..24:GE | Port 25..28:SFP+"),
        M("D-Link", "DGS-1250-28XMP", "poe", "Port 1..24:GE:out+ | Port 25..28:SFP+", note: "370 W PoE budget"),
        M("D-Link", "DGS-1510-52X", "switch", "Port 1..48:GE | Port 49..52:SFP+"),
        M("D-Link", "DSR-250", "router", "WAN:GE | LAN 1..8:GE", desktop: true, note: "VPN router"),
        M("D-Link", "DIR-842", "router", "Internet:GE | LAN 1..4:GE", desktop: true, note: "Wi-Fi 5 router"),
        M("D-Link", "DAP-2662", "ap", "LAN:GE:in", desktop: true, note: "Ceiling AP"),
        M("D-Link", "DAP-2680", "ap", "LAN:GE:in", desktop: true, note: "Ceiling AP"),
        M("D-Link", "DBA-1210P", "ap", "LAN:GE:in", desktop: true, note: "Nuclias cloud AP"),

        // ------------------------------------------------------------------ Zyxel (more)
        M("Zyxel", "GS1900-10HP", "poe", "Port 1..8:GE:out+ | Port 9..10:SFP", desktop: true),
        M("Zyxel", "GS1900-48", "switch", "Port 1..48:GE | Port 49..50:SFP"),
        M("Zyxel", "GS1900-24EP", "poe", "Port 1..12:GE:out+, Port 13..24:GE", note: "12 PoE+ ports"),
        M("Zyxel", "GS1920-24HPv2", "poe", "Port 1..24:GE:out+ | Port 25..28:COMBO", note: "25-28 RJ45/SFP combo"),
        M("Zyxel", "GS1920-48HPv2", "poe", "Port 1..44:GE:out+ | Port 45..48:GE, Port 49..50:COMBO", note: "Port layout approximate: check the datasheet"),
        M("Zyxel", "XGS1930-28HP", "poe", "Port 1..24:GE:out+ | Port 25..28:SFP+"),
        M("Zyxel", "XGS1930-52", "switch", "Port 1..48:GE | Port 49..52:SFP+"),
        M("Zyxel", "USG FLEX 500", "firewall", "P1..7:GE | P8:SFP", note: "Ports configurable WAN/LAN/DMZ"),
        M("Zyxel", "ATP200", "firewall", "P1..2:GE | P3:SFP | P4..7:GE", desktop: true, note: "P1-P2 = WAN, P3 = SFP, P4-P7 = LAN/DMZ"),
        M("Zyxel", "ATP500", "firewall", "P1..7:GE | P8:SFP", note: "Ports configurable WAN/LAN/DMZ"),
        M("Zyxel", "NWA50AX", "ap", "Uplink:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Zyxel", "NWA110AX", "ap", "Uplink:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Zyxel", "WAX630S", "ap", "Uplink:2.5G:in, LAN:GE", desktop: true, note: "Wi-Fi 6 smart-antenna AP"),

        // ------------------------------------------------------------------ Aruba (more)
        M("Aruba", "CX 6200F 24G 4SFP+", "switch", "1/1/1..24:GE | 1/1/25..28:SFP+", note: "JL724A", aliases: "JL724A"),
        M("Aruba", "CX 6200F 24G Class4 PoE 4SFP+", "poe", "1/1/1..24:GE:out+ | 1/1/25..28:SFP+", note: "JL725A, 370 W", aliases: "JL725A"),
        M("Aruba", "CX 6200F 48G Class4 PoE 4SFP+", "poe", "1/1/1..48:GE:out+ | 1/1/49..52:SFP+", note: "JL727A, 740 W", aliases: "JL727A"),
        M("Aruba", "CX 6300M 48G Class4 PoE 4SFP56", "poe", "1/1/1..48:GE:out+ | 1/1/49..52:SFP28", note: "JL661A", aliases: "JL661A"),
        M("Aruba", "2930F 24G PoE+ 4SFP+", "poe", "1..24:GE:out+ | 25..28:SFP+", note: "JL255A, 370 W", aliases: "JL255A"),
        M("Aruba", "2930F 48G PoE+ 4SFP+", "poe", "1..48:GE:out+ | 49..52:SFP+", note: "JL256A, 740 W", aliases: "JL256A"),
        M("Aruba", "2540 24G 4SFP+", "switch", "1..24:GE | 25..28:SFP+", note: "JL354A", aliases: "JL354A"),
        M("Aruba", "Instant On 1930 24G Class4 PoE 4SFP+ 370W", "poe", "1..24:GE:out+ | 25..28:SFP+", note: "JL684A", aliases: "JL684A"),
        M("Aruba", "Instant On 1830 8G", "switch", "1..8:GE", desktop: true, note: "JL810A", aliases: "JL810A"),
        M("Aruba", "Instant On 1830 24G 2SFP", "switch", "1..24:GE | 25..26:SFP", note: "JL812A", aliases: "JL812A"),
        M("Aruba", "Instant On 1960 24G 2XGT 2SFP+", "switch", "1..24:GE | 25..26:10G | 27..28:SFP+", note: "JL806A", aliases: "JL806A"),
        M("Aruba", "AP-505", "ap", "E0:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Aruba", "AP-515", "ap", "E0:2.5G:in, E1:GE", desktop: true, note: "Wi-Fi 6 ceiling AP"),
        M("Aruba", "AP-635", "ap", "E0:2.5G:in", desktop: true, note: "Wi-Fi 6E ceiling AP"),
        M("Aruba", "Instant On AP11", "ap", "E0:GE:in", desktop: true, note: "Ceiling AP"),
        M("Aruba", "Instant On AP15", "ap", "E0:GE:in", desktop: true, note: "Ceiling AP"),
        M("Aruba", "9004 Gateway", "router", "GE0/0/0..3:GE", desktop: true, note: "SD-Branch / mobility gateway"),

        // ------------------------------------------------------------------ HPE (more)
        M("HPE", "OfficeConnect 1950 24G 2SFP+ 2XGT", "switch", "1..24:GE | 25..26:10G | 27..28:SFP+", note: "JG960A", aliases: "JG960A"),
        M("HPE", "OfficeConnect 1950 48G 2SFP+ 2XGT", "switch", "1..48:GE | 49..50:10G | 51..52:SFP+", note: "JG961A", aliases: "JG961A"),
        M("HPE", "2530-24G-PoE+", "poe", "1..24:GE:out+ | 25..28:SFP", note: "J9773A, 195 W", aliases: "J9773A"),
        M("HPE", "2530-8G-PoE+", "poe", "1..8:GE:out+ | 9..10:COMBO", desktop: true, note: "J9774A", aliases: "J9774A"),
        M("HPE", "5130-24G-4SFP+ EI", "switch", "GE1/0/1..24:GE | XGE1/0/25..28:SFP+", note: "JG932A", aliases: "JG932A"),
        M("HPE", "ProCurve 2610-24", "switch", "1..24:FE | 25..26:GE, 27..28:SFP", note: "J9085A", aliases: "J9085A"),
        M("HPE", "ProLiant DL20 Gen10 Plus", "server", "NIC 1..2:GE | iLO:GE", note: "1U server"),
        M("HPE", "ProLiant DL360 Gen11", "server", "NIC 1..4:GE | iLO:GE", note: "1U server, OCP NIC shown as 4× GE"),
        M("HPE", "ProLiant DL380 Gen11", "server", "NIC 1..4:GE | iLO:GE", u: 2, note: "2U server, OCP NIC shown as 4× GE"),

        // ------------------------------------------------------------------ Dell (more)
        M("Dell", "N2024", "switch", "Gi1/0/1..24:GE | Te1/0/1..2:SFP+"),
        M("Dell", "N2048P", "poe", "Gi1/0/1..48:GE:out+ | Te1/0/1..2:SFP+"),
        M("Dell", "N1548P", "poe", "Gi1/0/1..48:GE:out+ | Te1/0/1..4:SFP+"),
        M("Dell", "PowerEdge R350", "server", "NIC 1..2:GE | iDRAC:GE", note: "1U server"),
        M("Dell", "PowerEdge R660", "server", "NIC 1..4:GE | iDRAC:GE", note: "1U server"),
        M("Dell", "PowerEdge R760", "server", "NIC 1..4:GE | iDRAC:GE", u: 2, note: "2U server"),

        // ------------------------------------------------------------------ Fortinet (more FortiGate, FortiSwitch, FortiAP)
        M("Fortinet", "FortiGate 40F", "firewall", "wan:GE | lan1..3:GE, a:GE", desktop: true, note: "a = FortiLink", aliases: new[] { "FG-40F", "FGT40F" }),
        M("Fortinet", "FortiGate 70F", "firewall", "wan1..2:GE, dmz:GE | internal1..7:GE", desktop: true, aliases: new[] { "FG-70F", "FGT70F" }),
        M("Fortinet", "FortiGate 80F", "firewall", "wan1..2:COMBO | port1..6:GE, a:GE, b:GE", desktop: true, note: "wan1-2 shared RJ45/SFP (port layout: check the datasheet)", aliases: new[] { "FG-80F", "FGT80F" }),
        M("Fortinet", "FortiGate 200F", "firewall", "mgmt:GE, ha1..2:GE | port1..16:GE | port17..24:SFP | x1..4:SFP+", aliases: new[] { "FG-200F", "FGT200F" }),
        M("Fortinet", "FortiSwitch 108F-POE", "poe", "port1..8:GE:out+ | port9..10:SFP", desktop: true, aliases: "FS-108F-POE"),
        M("Fortinet", "FortiSwitch 124F-POE", "poe", "port1..24:GE:out+ | port25..28:SFP+", aliases: "FS-124F-POE"),
        M("Fortinet", "FortiSwitch 148F-FPOE", "poe", "port1..48:GE:out+ | port49..52:SFP+", note: "740 W PoE budget", aliases: "FS-148F-FPOE"),
        M("Fortinet", "FortiSwitch 124F", "switch", "port1..24:GE | port25..28:SFP+", aliases: "FS-124F"),
        M("Fortinet", "FortiAP 231F", "ap", "lan1:GE:in", desktop: true, note: "Wi-Fi 6 ceiling AP", aliases: "FAP-231F"),
        M("Fortinet", "FortiAP 431F", "ap", "lan1:2.5G:in, lan2:GE", desktop: true, note: "Wi-Fi 6 ceiling AP", aliases: "FAP-431F"),

        // ------------------------------------------------------------------ Synology (more)
        M("Synology", "DS224+", "nas", "LAN 1..2:GE", desktop: true),
        M("Synology", "DS923+", "nas", "LAN 1..2:GE", desktop: true, note: "Optional 10G E10G22 card"),
        M("Synology", "DS1522+", "nas", "LAN 1..4:GE", desktop: true),
        M("Synology", "DS1821+", "nas", "LAN 1..4:GE", desktop: true),
        M("Synology", "RS1619xs+", "nas", "LAN 1..4:GE", note: "4-bay rackmount"),
        M("Synology", "RS2423+", "nas", "LAN 1..2:GE | LAN 3:10G", u: 2, note: "12-bay rackmount (port layout: check the datasheet)"),
        M("Synology", "RT6600ax", "router", "WAN:2.5G | LAN 1..4:GE", desktop: true, note: "Wi-Fi 6 router (LAN 4 can be a 2nd WAN)"),

        // ------------------------------------------------------------------ Planet (more)
        M("Planet", "GS-4210-16P4C", "poe", "Port 1..16:GE:out+ | Port 17..20:COMBO"),
        M("Planet", "GS-4210-48P4S", "poe", "Port 1..48:GE:out+ | Port 49..52:SFP"),
        M("Planet", "GS-5220-24T4X", "switch", "Port 1..24:GE | Port 25..28:SFP+"),
        M("Planet", "GS-5220-24P4X", "poe", "Port 1..24:GE:out+ | Port 25..28:SFP+"),
        M("Planet", "FSD-1008HP", "poe", "Port 1..8:FE:out+", desktop: true, note: "Unmanaged 10/100 PoE+"),

        // ------------------------------------------------------------------ LevelOne / CCTV (more)
        M("LevelOne", "GSW-0507", "switch", "Port 1..5:GE", desktop: true, note: "Unmanaged"),
        M("LevelOne", "GSW-0807", "switch", "Port 1..8:GE", desktop: true, note: "Unmanaged"),
        M("Hikvision", "DS-7104NI-Q1/4P", "nvr", "PoE 1..4:FE:out | LAN:FE", desktop: true, note: "4-ch NVR with 4 PoE ports", aliases: "DS-7104NI"),
        M("Hikvision", "DS-3E0105P-E/M", "poe", "Port 1..4:FE:out | Port 5:FE", desktop: true, note: "Unmanaged, uplink 5", aliases: "DS-3E0105P"),
        M("Dahua", "NVR4232-4KS2/L", "nvr", "LAN:GE", note: "32-ch NVR", aliases: "NVR4232"),
        M("Dahua", "PFS3005-4ET-60", "poe", "Port 1..4:FE:out | Port 5:FE", desktop: true, note: "Unmanaged, uplink 5", aliases: "PFS3005"),

        // ------------------------------------------------------------------ Generic (more)
        M("Generic", "Patch panel 12-port", "patch", "1..12:JACK"),
        M("Generic", "Patch panel 16-port", "patch", "1..16:JACK"),
        M("Generic", "Fiber patch panel 24× LC", "patch", "1..24:JACK", note: "Fiber LC duplex"),
        M("Generic", "UPS 1U", "pdu", "mgmt:GE"),
        M("Generic", "PDU 1U (managed)", "pdu", "mgmt:GE"),

        // ------------------------------------------------------------------ Internet connections (the ISP side: plug the router's WAN into a LAN port)
        M("Internet", "Fiber (GPON ONT)", "isp", "Fiber:PON | LAN 1..4:GE", desktop: true, note: "Optical fiber; ISP router mode hands out DHCP, bridge mode = PPPoE or static"),
        M("Internet", "VDSL / ADSL modem", "isp", "DSL:JACK | LAN 1..4:GE", desktop: true, note: "Phone line; usually PPPoE"),
        M("Internet", "Cable modem (DOCSIS)", "isp", "Coax:COAX | LAN 1:GE", desktop: true, note: "Coax / cable TV line"),
        M("Internet", "5G / LTE router", "isp", "SIM:AIR | LAN 1..2:GE", desktop: true, note: "Mobile; usually CGNAT (no public IP)"),
        M("Internet", "Starlink", "isp", "Dish:AIR | LAN:GE", desktop: true, note: "Satellite; CGNAT"),
        M("Internet", "Fixed wireless (WISP)", "isp", "Radio:AIR | LAN:GE", desktop: true, note: "Antenna from a wireless ISP"),
        M("Internet", "Leased line / Ethernet hand-off", "isp", "Line:SFP | LAN:GE", desktop: true, note: "Business fiber with a static public IP block"),

        // ------------------------------------------------------------------ Generic building blocks
        M("Generic", "Patch panel 24-port", "patch", "1..24:JACK"),
        M("Generic", "Patch panel 48-port", "patch", "1..48:JACK"),
        M("Generic", "Switch 8-port", "switch", "port1..8:GE", desktop: true),
        M("Generic", "Switch 16-port", "switch", "port1..16:GE"),
        M("Generic", "Switch 24-port + 2 SFP", "switch", "port1..24:GE | sfp1..2:SFP"),
        M("Generic", "Switch 48-port + 4 SFP+", "switch", "port1..48:GE | sfp1..4:SFP+"),
        M("Generic", "Server 1U", "server", "eth1..2:GE | ipmi:GE"),
        M("Generic", "Server 2U", "server", "eth1..4:GE | ipmi:GE", u: 2),
        M("Generic", "UPS 2U", "pdu", "mgmt:GE", u: 2),
        M("Generic", "PoE switch 8-port unmanaged", "poe", "Port 1..8:GE:out", desktop: true),
        M("Generic", "PoE switch 16+2 unmanaged", "poe", "Port 1..16:FE:out | Port 17..18:GE"),
        M("Generic", "Switch 5-port unmanaged", "switch", "Port 1..5:GE", desktop: true),
        M("Generic", "Wireless bridge (one end)", "ptp", "LAN:GE:in | air:AIR", desktop: true, note: "Cable the two \"air\" ports of a pair to draw the radio link"),
        M("Generic", "Access point", "ap", "LAN:GE:in", desktop: true),
        M("Generic", "IP camera", "cam", "LAN:FE:in", desktop: true),
        M("Generic", "NVR 8ch PoE", "nvr", "PoE 1..8:FE:out | LAN:GE", desktop: true),
        M("Generic", "PoE injector", "poe", "Data in:GE, PoE out:GE:out", desktop: true),
    };

    private static CatalogModel M(string vendor, string model, string kind, string ports, int u = 1, bool desktop = false, string note = "", object? aliases = null) =>
        new()
        {
            Vendor = vendor, Model = model, Kind = kind is "poe" or "olt" ? "switch" : kind, MenuType = kind, U = u, Desktop = desktop, Ports = ports,
            Note = desktop && note.Length == 0 ? "Desktop unit (on a shelf, 1U)" : note,
            Aliases = aliases switch { string s => new[] { s }, string[] a => a, _ => Array.Empty<string>() },
        };

    public static CatalogModel? Get(string? id) => string.IsNullOrEmpty(id) ? null : All.FirstOrDefault(m => m.Id.Equals(id, StringComparison.OrdinalIgnoreCase));

    internal static string Norm(string s) => Regex.Replace((s ?? "").ToUpperInvariant().Replace("+", "P"), "[^A-Z0-9]", "");

    /// <summary>Best catalog model for a scanned model string ("MikroTik RB3011UiAS · RouterOS 7.16"), or null.</summary>
    public static CatalogModel? Match(string? scannedModel)
    {
        var raw = (scannedModel ?? "").ToUpperInvariant().Replace("+", "P");
        // normalised text plus, for every kept character, its position in the raw text (to see separators the normalising removed)
        var sbn = new System.Text.StringBuilder();
        var pos = new List<int>();
        for (int k = 0; k < raw.Length; k++)
            if (raw[k] is >= 'A' and <= 'Z' or >= '0' and <= '9') { sbn.Append(raw[k]); pos.Add(k); }
        var n = sbn.ToString();
        if (n.Length < 4) return null;
        CatalogModel? best = null;
        int bestLen = 0;
        foreach (var m in All)
        {
            if (m.Vendor == "Generic") continue;
            foreach (var key in m.Aliases.Select(Norm).Append(m.MatchKey))
            {
                if (key.Length < 5 || key.Length <= bestLen || !n.Contains(key)) continue;
                // CRS326-24G-2S+ must not match CRS326-24G-2S+... fine, but RB3011 must not match "RB30110": next char can't be a digit
                int i = n.IndexOf(key, StringComparison.Ordinal);
                int endRaw = pos[i + key.Length - 1];
                // a digit right after the key (no separator in between) means another model: "RB30110" is not "RB3011"
                if (endRaw + 1 < raw.Length && char.IsDigit(raw[endRaw + 1]) && char.IsDigit(key[^1])) continue;
                best = m; bestLen = key.Length;
            }
        }
        return best;
    }

    private static readonly Regex ItemRx = new(@"^(.*?)(\d+)(?:\.\.(\d+))?$");

    public static List<RackPort> Parse(string spec)
    {
        var list = new List<RackPort>();
        int block = 0;
        foreach (var blockText in spec.Split('|'))
        {
            foreach (var raw in blockText.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var f = raw.Split(':');
                var name = f[0].Trim();
                var media = f.Length > 1 ? f[1].Trim().ToUpperInvariant() : "GE";
                var poe = f.Length > 2 ? f[2].Trim().ToLowerInvariant() : "";
                var (m, speed) = media switch
                {
                    "FE" => ("rj45", "100M"), "GE" => ("rj45", "1G"), "2.5G" => ("rj45", "2.5G"), "5G" => ("rj45", "5G"), "10G" => ("rj45", "10G"),
                    "COMBO+" => ("combo", "10G"), "SFP" => ("sfp", "1G"), "SFP+" => ("sfp+", "10G"), "SFP28" => ("sfp28", "25G"),
                    "QSFP+" => ("qsfp+", "40G"), "QSFP28" => ("qsfp28", "100G"), "COMBO" => ("combo", "1G"), "JACK" => ("jack", ""),
                    "AIR" => ("air", ""), "PON" => ("pon", "2.5G"), "COAX" => ("coax", ""),
                    _ => ("rj45", "1G"),
                };
                var mm = ItemRx.Match(name);
                if (mm.Success && mm.Groups[3].Success)
                {
                    int a = int.Parse(mm.Groups[2].Value), b = int.Parse(mm.Groups[3].Value);
                    for (int i = a; i <= b; i++)
                        list.Add(new RackPort { Name = mm.Groups[1].Value + i, Media = m, Speed = speed, Poe = poe, Block = block });
                }
                else list.Add(new RackPort { Name = name, Media = m, Speed = speed, Poe = poe, Block = block });
            }
            block++;
        }
        return list;
    }

    /// <summary>
    /// Gives a rack device the model's exact faceplate. What was known about ports that keep their name (learned devices,
    /// socket labels, link state) is kept; learned ports that don't exist on the model (e.g. the inferred "LAN") stay at the end.
    /// </summary>
    public static void Apply(RackDevice d, CatalogModel m, bool setHeight = true)
    {
        var old = d.Ports.ToList();
        var ports = m.BuildPorts();
        foreach (var p in ports)
        {
            var o = old.FirstOrDefault(x => x.Name.Equals(p.Name, StringComparison.OrdinalIgnoreCase) || (x.DefaultName.Length > 0 && x.DefaultName.Equals(p.Name, StringComparison.OrdinalIgnoreCase)))
                    // SNMP bridge tables name ports by number ("5"): that is the faceplate's "Port 5" / "Gi5" / "ether5"
                    ?? old.FirstOrDefault(x => x.Name.All(char.IsDigit) && x.Name.Length > 0 && Regex.Match(p.Name, @"(\d+)$") is { Success: true } pm && pm.Groups[1].Value == x.Name.TrimStart('0') && !p.IsAir);
            if (o is null) continue;
            p.Devices = o.Devices; p.Socket = o.Socket; p.Running = o.Running; p.LinkSpeed = o.LinkSpeed; p.Disabled = o.Disabled; p.Comment = o.Comment;
            old.Remove(o);
        }
        int extraBlock = ports.Count == 0 ? 0 : ports.Max(p => p.Block) + 1;
        foreach (var o in old.Where(o => o.Devices.Count > 0 || o.Socket.Length > 0))
        {
            o.Block = extraBlock;
            ports.Add(o);
        }
        d.Ports.Clear();
        d.Ports.AddRange(ports);
        d.CatalogId = m.Id;
        if (d.Model.Length == 0 || d.Planned) d.Model = m.Title;
        if (d.Kind is "switch" or "" || d.Planned) d.Kind = m.Kind;
        if (setHeight) d.Height = m.U;
        RackDevice.Stamp(d);
    }
}
