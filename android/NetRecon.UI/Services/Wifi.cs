using System;
using System.Collections.Generic;
using System.Linq;
using NetRecon.UI.Models;

namespace NetRecon.UI.Services;

/// <summary>One access point (BSSID) heard in a Wi-Fi scan.</summary>
public sealed class WifiBss
{
    public string Bssid { get; set; } = "";
    public int Rssi { get; set; } = -100;          // dBm, straight from Android
    public int FrequencyMhz { get; set; }
    public int ChannelWidthMhz { get; set; }
    public string Standard { get; set; } = "";     // 802.11n/ac/ax/be when Android reports it
    public bool Wps { get; set; }
    public string Capabilities { get; set; } = ""; // raw "[WPA2-PSK-CCMP][ESS]"
    /// <summary>0..100 %, same scale the desktop shows (netsh percent ≈ 2 × (dBm + 100)).</summary>
    public int Signal => Math.Clamp(2 * (Rssi + 100), 0, 100);
    public int Channel => FrequencyMhz switch
    {
        2484 => 14,
        >= 2412 and < 2484 => (FrequencyMhz - 2407) / 5,
        >= 5950 and <= 7125 => (FrequencyMhz - 5950) / 5,
        >= 5000 and < 5950 => (FrequencyMhz - 5000) / 5,
        _ => 0,
    };
    public string Band => FrequencyMhz switch
    {
        0 => "", < 3000 => "2.4 GHz", >= 5925 => "6 GHz", _ => "5 GHz",
    };
}

public sealed class WifiNetwork
{
    public string Ssid { get; set; } = "";
    public string Auth { get; set; } = "";       // Open / WEP / WPA-Personal / WPA2-Personal / WPA3-Personal / ...-Enterprise / OWE
    public string Encryption { get; set; } = ""; // None / WEP / TKIP / CCMP / GCMP
    public List<WifiBss> Bss { get; } = new();
    public bool Hidden => Ssid.Length == 0;
    public int BestSignal => Bss.Count == 0 ? 0 : Bss.Max(b => b.Signal);
    public int BestRssi => Bss.Count == 0 ? -100 : Bss.Max(b => b.Rssi);
    public string Channels => string.Join(", ", Bss.Select(b => b.Channel).Where(c => c > 0).Distinct().OrderBy(c => c));
    public string Band => string.Join(" + ", Bss.Select(b => b.Band).Where(s => s.Length > 0).Distinct().OrderBy(s => s));
    public string Radio => Bss.Select(b => b.Standard).FirstOrDefault(s => s.Length > 0) ?? "";
    public bool Wps => Bss.Any(b => b.Wps);

    /// <summary>open / weak / ok / strong (same classes as the desktop).</summary>
    public string SecurityClass
    {
        get
        {
            var a = Auth.ToLowerInvariant();
            var e = Encryption.ToLowerInvariant();
            if (a.Contains("owe")) return "ok";          // Enhanced Open: encrypted, no password
            if (a.Length == 0 || a.Contains("open") || e == "none" || e.Length == 0 && !a.Contains("wpa")) return "open";
            if (a.Contains("wep") || e.Contains("wep") || (a.Contains("wpa") && !a.Contains("wpa2") && !a.Contains("wpa3")) || e.Contains("tkip")) return "weak";
            if (a.Contains("wpa3")) return "strong";
            return "ok";
        }
    }

    /// <summary>Android ScanResult.capabilities ("[WPA2-PSK-CCMP][RSN-SAE-CCMP][WPS][ESS]") → auth, encryption.</summary>
    public static (string auth, string enc) FromCapabilities(string caps)
    {
        var c = caps.ToUpperInvariant();
        string enc = c.Contains("GCMP") ? "GCMP" : c.Contains("CCMP") ? "CCMP" : c.Contains("TKIP") ? "TKIP" : "";
        if (c.Contains("TKIP") && c.Contains("CCMP")) enc = "CCMP+TKIP";
        if (c.Contains("WEP")) return ("WEP", "WEP");
        bool ent = c.Contains("EAP") || c.Contains("802.1X") || c.Contains("SUITE_B") || c.Contains("SUITE-B");
        bool sae = c.Contains("SAE"), psk = c.Contains("PSK");
        bool rsn = c.Contains("RSN") || c.Contains("WPA2");
        if (c.Contains("OWE")) return ("OWE (Enhanced Open)", enc.Length > 0 ? enc : "CCMP");
        if (ent) return (c.Contains("SUITE") || c.Contains("EAP-SUITE") ? "WPA3-Enterprise" : rsn ? "WPA2-Enterprise" : "WPA-Enterprise", enc);
        if (sae && psk) return ("WPA2/WPA3-Personal", enc);
        if (sae) return ("WPA3-Personal", enc);
        if (psk) return (rsn ? "WPA2-Personal" : "WPA-Personal", enc);
        return ("Open", "None");
    }
}

/// <summary>What the phone's Wi-Fi scan returned.</summary>
public sealed class WifiScanResult
{
    public bool Available { get; set; } = true;     // false: no Wi-Fi radio, or Wi-Fi switched off
    public string Note { get; set; } = "";          // why the list may be empty / stale (permission, throttling, location off)
    public bool NeedsPermission { get; set; }
    public bool Throttled { get; set; }             // Android limits apps to 4 fresh scans per 2 minutes
    public string ConnectedSsid { get; set; } = "";
    public string ConnectedBssid { get; set; } = "";
    public int ConnectedRssi { get; set; }
    public int ConnectedFrequency { get; set; }
    public int LinkSpeedMbps { get; set; }
    public List<WifiNetwork> Networks { get; } = new();

    /// <summary>Group raw BSS entries by SSID+security, strongest first.</summary>
    public static List<WifiNetwork> Group(IEnumerable<(string ssid, string caps, WifiBss bss)> raw)
    {
        var map = new Dictionary<string, WifiNetwork>();
        foreach (var (ssid, caps, b) in raw)
        {
            var (auth, enc) = WifiNetwork.FromCapabilities(caps);
            var key = ssid + "\u0001" + auth;
            if (ssid.Length == 0) key += "\u0001" + b.Bssid;   // hidden networks: one row per AP
            if (!map.TryGetValue(key, out var n)) map[key] = n = new WifiNetwork { Ssid = ssid, Auth = auth, Encryption = enc };
            if (n.Bss.All(x => !string.Equals(x.Bssid, b.Bssid, StringComparison.OrdinalIgnoreCase))) n.Bss.Add(b);
        }
        foreach (var n in map.Values) n.Bss.Sort((a, b) => b.Rssi.CompareTo(a.Rssi));
        return map.Values.OrderByDescending(n => n.BestRssi).ToList();
    }
}

/// <summary>
/// Passive Wi-Fi security review (same checks as the desktop "Wi-Fi security" page): open and WEP/TKIP networks,
/// evil-twin candidates, APs outside an authorized BSSID list, hidden SSIDs, plus WPS (Android reports it, Windows doesn't).
/// No deauth, no handshake capture, no cracking.
/// </summary>
public static class WifiAudit
{
    public static List<Finding> Assess(IReadOnlyList<WifiNetwork> nets, string knownBssids)
    {
        var known = knownBssids.Split(new[] { '\n', '\r', ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                               .Select(s => s.Trim().ToUpperInvariant()).Where(s => s.Length >= 11).ToHashSet();
        var fs = new List<Finding>();

        var open = nets.Where(n => n.SecurityClass == "open" && !n.Hidden).ToList();
        if (open.Count > 0)
            fs.Add(new Finding
            {
                Severity = "high", Category = "Wi-Fi", Title = $"{open.Count} open Wi-Fi network(s) with no encryption",
                Evidence = string.Join(", ", open.Select(n => n.Ssid).Take(10)),
                Why = "Anyone in range can read the traffic and join. On a business site an open SSID is often a misconfigured guest network or a rogue AP someone plugged in.",
                Fix = "Put guests on WPA2/WPA3 with a rotating passphrase or a captive portal, on an isolated VLAN. If an open SSID is not yours, find and remove the AP broadcasting it.",
            });
        var weak = nets.Where(n => n.SecurityClass == "weak").ToList();
        if (weak.Count > 0)
            fs.Add(new Finding
            {
                Severity = "high", Category = "Wi-Fi", Title = $"{weak.Count} network(s) using WEP / WPA-TKIP",
                Evidence = string.Join(", ", weak.Select(n => $"{(n.Hidden ? "hidden" : n.Ssid)} ({n.Auth} {n.Encryption})").Take(10)),
                Why = "WEP and WPA/TKIP are broken and can be cracked in minutes. They also drag the whole radio down to legacy rates.",
                Fix = "Move these SSIDs to WPA2-AES at minimum, WPA3 where the clients support it, and disable TKIP / WEP on the AP.",
            });
        foreach (var g in nets.Where(n => !n.Hidden).GroupBy(n => n.Ssid).Where(g => g.Count() > 1))
        {
            var classes = g.Select(n => n.SecurityClass).Distinct().ToList();
            if (classes.Contains("open") && classes.Any(c => c != "open"))
                fs.Add(new Finding
                {
                    Severity = "medium", Category = "Wi-Fi", Title = $"\"{g.Key}\" is advertised both secured and open",
                    Evidence = string.Join("  ", g.SelectMany(n => n.Bss).Select(b => b.Bssid)),
                    Why = "An attacker can stand up an open AP with your SSID so clients auto-join it (evil twin), then intercept traffic.",
                    Fix = "Confirm every BSSID for this SSID is one of your APs. Remove any you don't own. Use 802.11w (management-frame protection) and WPA3 to make spoofing harder.",
                });
        }
        if (known.Count > 0)
        {
            var rogue = nets.SelectMany(n => n.Bss.Select(b => (n.Ssid, b.Bssid))).Where(x => !known.Contains(x.Bssid.ToUpperInvariant())).ToList();
            if (rogue.Count > 0)
                fs.Add(new Finding
                {
                    Severity = "medium", Category = "Wi-Fi", Title = $"{rogue.Count} access point(s) not in your authorized list",
                    Evidence = string.Join("  ", rogue.Select(x => $"{x.Bssid} ({(x.Ssid.Length > 0 ? x.Ssid : "hidden")})").Take(16)),
                    Why = "These BSSIDs are broadcasting near you but aren't on the list you entered. They may be neighbours, or a rogue AP on your network.",
                    Fix = "Check each one. Neighbours are fine; trace any that appear on your own switches (look for its MAC in the switch MAC tables) and unplug it.",
                });
        }
        var wps = nets.Where(n => n.Wps && n.SecurityClass != "open").ToList();
        if (wps.Count > 0)
            fs.Add(new Finding
            {
                Severity = "low", Category = "Wi-Fi", Title = $"WPS is enabled on {wps.Count} network(s)",
                Evidence = string.Join(", ", wps.Select(n => n.Hidden ? "hidden" : n.Ssid).Take(10)),
                Why = "WPS PIN mode can be brute-forced on many routers (Reaver/Pixie-Dust), which gives away the Wi-Fi password regardless of its strength.",
                Fix = "Turn WPS off on your own routers/APs (often under Wireless > WPS). Neighbours' networks are not your concern.",
            });
        var hidden = nets.Count(n => n.Hidden);
        if (hidden > 0)
            fs.Add(new Finding
            {
                Severity = "low", Category = "Wi-Fi", Title = $"{hidden} hidden SSID(s) nearby",
                Why = "Hiding the SSID is not a security control (clients still broadcast it) but a hidden SSID you don't recognise is worth identifying.",
                Fix = "Hidden networks of your own are fine. Otherwise identify the AP; hiding is sometimes used to make a rogue AP less obvious.",
            });
        return fs.OrderBy(f => Finding.Rank(f.Severity)).ToList();
    }
}
