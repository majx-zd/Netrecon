using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace NetReconDesk.Services.Discovery;

/// <summary>One announcement or answer heard from a device, already decoded.</summary>
public sealed class Sighting
{
    public string Proto { get; init; } = "";
    /// <summary>How much this protocol is trusted for names and models: vendor protocol 3, LLDP/CDP 2, SSDP/ONVIF/mDNS 1.</summary>
    public int Rank { get; init; } = 1;
    public string Vendor { get; set; } = "";
    public string Name { get; set; } = "";
    public string Model { get; set; } = "";
    public string Version { get; set; } = "";
    /// <summary>router, switch, ap, ptp, firewall, nvr, camera, nas, server, printer, media, pc or "".</summary>
    public string Kind { get; set; } = "";
    public string Mac { get; set; } = "";
    public List<string> Ips { get; } = new();
    /// <summary>An id that stays the same on every port of the device (RouterOS software id, serial number).</summary>
    public string Id { get; set; } = "";
    public string Serial { get; set; } = "";
    /// <summary>The device's own port facing us (MNDP / LLDP / CDP).</summary>
    public string RemotePort { get; set; } = "";
    public long UptimeS { get; set; }
    public int WebPort { get; set; }
    public string Note { get; set; } = "";
    /// <summary>UPnP description to read for name and model.</summary>
    public string Location { get; set; } = "";
    public List<string> Services { get; } = new();

    public bool Empty => Name.Length == 0 && Model.Length == 0 && Mac.Length == 0 && Vendor.Length == 0 && Services.Count == 0 && Location.Length == 0;

    public void AddIp(string ip) { if (ip.Length > 0 && ip != "0.0.0.0" && !Ips.Contains(ip) && Ips.Count < 16) Ips.Add(ip); }
}

/// <summary>Shared text rules: everything that comes from the network is trimmed, shortened and stripped of control characters.</summary>
public static class DiscoText
{
    public static string Clean(string? s, int max = 120)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder();
        foreach (var c in s)
        {
            if (c == '\0') break;
            if (char.IsControl(c)) { if (sb.Length > 0 && sb[^1] != ' ') sb.Append(' '); continue; }
            if (char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format || c == '\uFFFD') continue;
            sb.Append(c);
            if (sb.Length >= max) break;
        }
        return sb.ToString().Trim();
    }

    public static string Utf(ReadOnlySpan<byte> b, int max = 120) => Clean(Encoding.UTF8.GetString(b), max);

    public static string Mac(ReadOnlySpan<byte> b)
    {
        if (b.Length != 6) return "";
        bool zero = true;
        foreach (var x in b) if (x != 0) zero = false;
        if (zero || (b[0] & 1) == 1) return "";
        return string.Join(":", b.ToArray().Select(x => x.ToString("x2")));
    }

    /// <summary>Any usual way of writing a MAC → aa:bb:cc:dd:ee:ff, or "".</summary>
    public static string Mac(string? s)
    {
        var hex = Regex.Replace(s ?? "", "[^0-9A-Fa-f]", "");
        return hex.Length == 12 ? Mac(Convert.FromHexString(hex)) : "";
    }

    private static readonly (string rx, string vendor)[] Vendors =
    {
        (@"mikrotik|routeros|routerboard|\bRB\d{3,4}|\bC[RS]S\d{3}", "MikroTik"), (@"ubiquiti|ubnt|unifi|airos|edgeos|edgeswitch|\bUSW\b|\bUDM", "Ubiquiti"),
        (@"cisco|catalyst|meraki", "Cisco"), (@"tp-?link|omada|archer", "TP-Link"), (@"d-?link|\bD[GX]S-\d", "D-Link"), (@"netgear", "Netgear"), (@"linksys|velop", "Linksys"),
        (@"zyxel|zywall", "Zyxel"), (@"aruba|procurve|hewlett packard enterprise|instant on", "Aruba"), (@"fortinet|fortigate|fortiswitch|fortiap", "Fortinet"),
        (@"juniper|junos", "Juniper"), (@"\bzte\b|zxhn|zxv10", "ZTE"), (@"huawei|echolife", "Huawei"), (@"cambium|cnpilot|epmp", "Cambium"), (@"ruckus", "Ruckus"),
        (@"hikvision|\bDS-[2-9]", "Hikvision"), (@"dahua|\bDHI?-|\bIPC-H", "Dahua"), (@"\baxis\b", "Axis"), (@"synology|diskstation", "Synology"), (@"qnap", "QNAP"),
        (@"\basus|asustek", "ASUS"), (@"avm|fritz!?box", "AVM"), (@"draytek|vigor", "DrayTek"), (@"openwrt", "OpenWrt"), (@"pfsense|netgate", "Netgate"), (@"opnsense", "OPNsense"),
        (@"dell|idrac", "Dell"), (@"hewlett|\bhp\b|laserjet|officejet", "HP"), (@"brother", "Brother"), (@"\bcanon\b", "Canon"), (@"\bepson\b", "Epson"), (@"\bxerox\b", "Xerox"),
        (@"samsung", "Samsung"), (@"\bLG\b", "LG"), (@"sonos", "Sonos"), (@"apple|macbook|homepod", "Apple"), (@"google|chromecast", "Google"), (@"philips hue|signify", "Philips Hue"),
        (@"grandstream", "Grandstream"), (@"yealink", "Yealink"), (@"planet technology", "Planet"), (@"levelone", "LevelOne"), (@"\bvmware\b", "VMware"),
    };

    public static string VendorOf(string text)
    {
        foreach (var (rx, v) in Vendors) if (Regex.IsMatch(text, rx, RegexOptions.IgnoreCase)) return v;
        return "";
    }

    private const RegexOptions I = RegexOptions.IgnoreCase;

    /// <summary>What the device is, from vendor and model. "" when the model says nothing.</summary>
    public static string KindOf(string vendor, string model)
    {
        var m = model;
        switch (vendor)
        {
            case "MikroTik":
                if (Regex.IsMatch(m, @"\bC[RS]S\d|netpower|\bFTC\d|swos", I)) return "switch";
                if (Regex.IsMatch(m, @"\b(cAP|wAP|mAP)", I)) return "ap";
                if (Regex.IsMatch(m, @"SXT|LHG|LDF|mANT|DISC|NetMetal|NetBox|BaseBox|OmniTIK|Groove|Metal|Cube|QRT|DynaDish", I)) return "ptp";
                return "router";
            case "Ubiquiti":
                if (Regex.IsMatch(m, @"UDM|UDR|UDW|UCG|UXG|USG|Dream|Gateway|EdgeRouter|\bER-|^UX\b", I)) return "router";
                if (Regex.IsMatch(m, @"UNVR|NVR", I)) return "nvr";
                if (Regex.IsMatch(m, @"UVC|\bG[3-6]\b|Camera|Bullet|Dome|Doorbell|Turret", I) && !Regex.IsMatch(m, "BulletM|Bullet M|Bullet AC", I)) return "camera";
                if (Regex.IsMatch(m, @"\bUS-|\bUSW|\bUS\d|EdgeSwitch|\bES-|Switch|\bUSL|\bUSF|\bUSM", I)) return "switch";
                if (Regex.IsMatch(m, @"UCK|Cloud ?Key", I)) return "server";
                if (Regex.IsMatch(m, @"\bU[67]|UAP|\bUAL|nanoHD|\bUBB|\bU2|\bU5|\bU7|FlexHD|BeaconHD|Access Point", I)) return "ap";
                if (Regex.IsMatch(m, @"beam|station|rocket|airfiber|\bAF|litea|loco|\bLAP|\bPBE|\bLBE|\bNBE|bullet|prism|wave", I)) return "ptp";
                return "";
            case "Dahua" or "Hikvision":
                if (Regex.IsMatch(m, @"NVR|XVR|DVR|HCVR|\bDS-(7|8|9)\d", I)) return "nvr";
                if (Regex.IsMatch(m, @"PFS\d|\bDS-3[ET]|switch", I)) return "switch";
                if (Regex.IsMatch(m, @"VTO|VTH|VTS|ASI|ASC|\bDS-K", I)) return "door";
                return "camera";
            case "Synology" or "QNAP": return "nas";
            case "Fortinet": return Regex.IsMatch(m, "switch|FS-", I) ? "switch" : Regex.IsMatch(m, @"FortiAP|\bFAP", I) ? "ap" : "firewall";
            case "Netgate" or "OPNsense": return "firewall";
        }
        if (Regex.IsMatch(m, @"switch|\bWS-C|\bC9[2-6]\d\d|\bC1[023]00|\bSG[235]\d\d|\bCBS\d|\bGS\d{3}|\bTL-S|\bDGS-|\bDXS-|procurve|\bJ\d{4}A|\bT[12]\d00G", I)) return "switch";
        if (Regex.IsMatch(m, @"\bAIR-|access point|\bEAP\d|\bDAP-|\bNWA|cnpilot|\bWAX?\d{3}", I)) return "ap";
        if (Regex.IsMatch(m, @"router|gateway|\bISR|archer|zxhn|fritz|vigor|\bH298", I)) return "router";
        if (Regex.IsMatch(m, @"laserjet|officejet|printer|\bMFC-|ecotank", I)) return "printer";
        return "";
    }

    public static string KindLabel(string kind) => kind switch
    {
        "router" => "Router", "switch" => "Switch", "ap" => "Access point", "ptp" => "Wireless link", "firewall" => "Firewall", "nvr" => "Recorder (NVR)", "camera" => "Camera",
        "door" => "Intercom / access", "nas" => "NAS", "server" => "Server / controller", "printer" => "Printer", "media" => "TV / media", "phone" => "IP phone", "pc" => "Computer", _ => "Device",
    };

    public static string Group(string kind) => kind switch
    {
        "router" or "switch" or "ap" or "ptp" or "firewall" => "net",
        "nvr" or "camera" or "door" => "cam",
        _ => "other",
    };
}
