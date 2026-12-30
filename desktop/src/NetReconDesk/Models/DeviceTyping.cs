using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace NetReconDesk.Models;

/// <summary>
/// What a device is, where there is no engine to ask: scans read through a router, neighbour lists, and scans saved by older versions.
/// The rule everywhere: the maker of the network card (Cisco, HP, Ubiquiti …) never makes a device a switch. These makers also build
/// cameras, phones and access points. Without another sign the type stays "unknown".
/// </summary>
public static class DeviceTyping
{
    private const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.Compiled;

    // same words as "what a device says about itself" in engine/src/analyze.cpp
    private static readonly (Regex rx, string type)[] Strong =
    {
        (new(@"\bsep[0-9a-f]{12}\b|\bsip[0-9a-f]{12}\b|\bata[0-9a-f]{12}\b|cisco (unified )?ip ?phone|\bcp-[0-9]{4}|\bspa[35][0-9]{2}g?\b|cisco.{0,20}\bata ?1[0-9]{2}|poly(com)? (vvx|ccx|edge|soundpoint|soundstation)|\bvvx ?[0-9]{3}|yealink|polycom|grandstream|\bsnom|fanvil|gigaset", O), "voip"),
        (new(@"\bpfs[0-9]{4}|\bds-3[et][0-9]", O), "switch"),
        (new(@"civs-|cisco video surveillance|ip ?camera|network camera|\bnetcam\b|\bdh-?i?-?(ipc|nvr|xvr|sd)|\bipc-[a-z]|\bds-2[cd][a-z0-9]|\bds-[789][0-9]{3}|meraki mv|mobotix|foscam|amcrest|avigilon|milesight|tiandy|pelco|geovision|hikvision|dahua|\baxis\b|uniview|reolink|hanwha|vivotek|ipcam", O), "camera/nvr"),
        (new(@"aironet|\bair-[a-z]{0,3}ap|k9w[78]\b|cisco ap software|\bap[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b|instantos|\biap-[0-9]|\bzoneflex|cnpilot|meraki mr[0-9]|fortiap|arubaos \(model: [0-9]{3}|\beap[0-9]{3}|\buap\b|access ?point", O), "access-point"),
        (new(@"\bws-c[0-9]{4}|\bc9[2-6][0-9]{2}(l|\b)|\bs[gf][235][0-9]{2}\b|\bcbs[0-9]{3}|\btl-s[gfx][0-9]|\bd[gx]s-[0-9]{4}|\bgs[0-9]{3,4}[a-z]|\bx?gs1[0-9]{3}\b|\bus-[0-9]{1,2}\b|\busw\b|usw-|catalyst|procurve|switch|\bsw[-_ ]?[0-9]{1,3}\b", O), "switch"),
    };

    /// <summary>Type from the words in a name, model or description, or null.</summary>
    public static (string type, string word)? FromText(string text)
    {
        foreach (var (rx, type) in Strong) if (rx.Match(text) is { Success: true } m) return (type, m.Value);
        return null;
    }

    /// <summary>Type from LLDP / CDP capabilities ("bridge,telephone"), or null. Phones and access points bridge too, so they come first.</summary>
    public static string? FromCaps(string caps)
    {
        var c = caps.ToLowerInvariant();
        if (c.Contains("phone")) return "voip";
        if (c.Contains("wlan") && !c.Contains("router")) return "access-point";
        if (c.Contains("router")) return "router";
        return c.Contains("bridge") || c.Contains("switch") ? "switch" : null;
    }

    private static readonly Regex NetVendor = new(@"cisco|juniper|aruba|hewlett packard enterprise|extreme|ubiquiti|netgear|zyxel|d-link|tp-link|allied|edgecore|ruckus|planet technology", O);
    public static bool IsNetVendor(string vendor) => NetVendor.IsMatch(vendor);

    private static readonly Regex CameraNet = new(@"video ?_?nadzor|nadzor|kamer|camera|cctv|ip_?cam|surveil|\bnvr", O);
    private static readonly Regex PhoneNet = new(@"voip|telefon|\bphones?\b|_phones?\b|\bsip\b", O);

    /// <summary>What the name of a VLAN or bridge says about the unidentified devices in it ("bridge_104_videonadzor"), or null.</summary>
    public static string? FromNetworkName(string name) => CameraNet.IsMatch(name) ? "camera/nvr" : PhoneNet.IsMatch(name) ? "voip" : null;

    private static readonly Regex Recorder = new(@"\b(nvr|dvr|xvr|hvr|recorder|unvr)|NVR\d|\bDS-[789]\d{3}|DHI-NVR", O);
    public static bool IsRecorder(string text) => Recorder.IsMatch(text);

    public const string VendorOnly = "only the maker of the network card is known";

    /// <summary>
    /// Scans saved before 0.60.0 (engine 1.0.15 and older): a "switch" whose only sign was the network card is typed again from its ports.
    /// Null = leave it as it is.
    /// </summary>
    public static (string type, string why)? Retype(HostInfo h)
    {
        if (h.Type != "switch") return null;
        var self = $"{string.Join(' ', h.Hostnames)} {h.Model} {h.SnmpDescr} {string.Join(' ', h.Ports.Select(p => $"{p.Title} {p.Server} {p.Banner} {p.Cert}"))}";
        if (!OnlyWeakSigns(h)) return null;
        if (FromText(self) is { } t) return t.type == "switch" ? null : (t.type, $"'{t.word}'");
        var ports = h.Ports.Select(p => p.Port).ToHashSet();
        if (ports.Contains(37777)) return ("camera/nvr", "Dahua port 37777");
        if (ports.Contains(554)) return ("camera/nvr", "video stream (RTSP)");
        if (ports.Contains(5060)) return ("voip", "sip");
        // telnet or a network-gear TTL next to the network card: still the best guess
        if (h.TypeReasons.Any(r => r == "telnet" || r.StartsWith("ttl "))) return null;
        return ("unknown", VendorOnly);
    }

    /// <summary>The scan's reasons for the type come down to the network card (telnet or a TTL prove nothing either).</summary>
    public static bool OnlyWeakSigns(HostInfo h)
    {
        bool Weak(string r) => r is "network vendor OUI" or "telnet" || r.StartsWith("ttl ") ||
                               (r.StartsWith('\'') && r.Trim('\'') is { Length: > 0 } w && NetVendor.IsMatch(w) && h.Vendor.Contains(w, System.StringComparison.OrdinalIgnoreCase));
        return h.TypeReasons.Count > 0 && h.TypeReasons.All(Weak);
    }

    /// <summary>Addresses that share one network card in a scan. From this many on it is worth telling: one device probably answers for all of them.</summary>
    public const int SharedMin = 5;

    public static void MarkShared(List<HostInfo> hosts)
    {
        foreach (var g in hosts.Where(h => h.Mac.Length > 0 && !h.IsVpnPeer).GroupBy(h => h.Mac.ToLowerInvariant()))
        {
            var n = g.Count();
            if (n < SharedMin) continue;
            foreach (var h in g) h.SharedMac = n;
        }
    }
}
