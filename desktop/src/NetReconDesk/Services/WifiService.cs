using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace NetReconDesk.Services;

public sealed class WifiBss
{
    public string Bssid { get; set; } = "";
    public int Signal { get; set; }           // 0..100 %
    public int Channel { get; set; }
    public string Radio { get; set; } = "";   // 802.11ac etc.
    public string Band => Channel <= 0 ? "" : Channel <= 14 ? "2.4 GHz" : Channel >= 32 && Channel <= 177 ? "5 GHz" : Channel >= 1 && Channel > 177 ? "6 GHz" : "5 GHz";
    public int Rssi => Signal <= 0 ? -100 : Signal / 2 - 100;   // netsh gives %, approximate dBm
    public string Vendor { get; set; } = "";
}

public sealed class WifiNetwork
{
    public string Ssid { get; set; } = "";
    public string Auth { get; set; } = "";       // Open / WEP / WPA2-Personal / WPA3-…
    public string Encryption { get; set; } = ""; // None / WEP / TKIP / CCMP
    public List<WifiBss> Bss { get; } = new();
    public bool Hidden => Ssid.Length == 0;
    public int BestSignal => Bss.Count == 0 ? 0 : Bss.Max(b => b.Signal);
    public string Channels => string.Join(", ", Bss.Select(b => b.Channel).Where(c => c > 0).Distinct().OrderBy(c => c));
    public string Band => Bss.Select(b => b.Band).FirstOrDefault(s => s.Length > 0) ?? "";
    public string Radio => Bss.Select(b => b.Radio).FirstOrDefault(s => s.Length > 0) ?? "";

    /// <summary>open / weak / ok / strong — for colouring and the security view.</summary>
    public string SecurityClass
    {
        get
        {
            var a = Auth.ToLowerInvariant();
            var e = Encryption.ToLowerInvariant();
            if (a.Length == 0 || a.Contains("open") || e == "none" || e.Length == 0 && !a.Contains("wpa")) return "open";
            if (a.Contains("wep") || e.Contains("wep") || (a.Contains("wpa") && !a.Contains("wpa2") && !a.Contains("wpa3")) || e.Contains("tkip")) return "weak";
            if (a.Contains("wpa3")) return "strong";
            return "ok";
        }
    }
}

public sealed class WifiIface
{
    public bool Present { get; set; }
    public string Name { get; set; } = "";
    public string State { get; set; } = "";
    public string Ssid { get; set; } = "";
    public string Bssid { get; set; } = "";
    public int Signal { get; set; }
    public int Channel { get; set; }
    public string Radio { get; set; } = "";
    public string Note { get; set; } = "";
}

public sealed class WifiProfile
{
    public string Name { get; set; } = "";
    public string Auth { get; set; } = "";
    public bool KeyStored { get; set; }
    public string Key { get; set; } = "";
    public string Connect { get; set; } = "";   // auto / manual
}

/// <summary>
/// Windows Wi-Fi via <c>netsh wlan</c>. Parsing is locale-tolerant: it keys off acronyms that Windows never translates
/// (SSID, BSSID, MAC/percent/number shapes, and standard security tokens like WPA2/CCMP/WEP/Open), not the localized labels,
/// so it works on the user's Croatian Windows too.
/// </summary>
public static class WifiService
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    private static readonly Regex MacRx = new(@"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", RegexOptions.Compiled);
    private static readonly Regex PctRx = new(@"(\d{1,3})\s*%", RegexOptions.Compiled);

    private static async Task<(int code, string output)> Netsh(string args, int timeoutMs = 15000)
    {
        if (!IsWindows) return (-1, "");
        var psi = new ProcessStartInfo("netsh", args)
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        try
        {
            using var p = Process.Start(psi);
            if (p is null) return (-1, "");
            var outTask = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch { } return (-2, ""); }
            return (p.ExitCode, await outTask);
        }
        catch (Exception e) { return (-3, e.Message); }
    }

    private static string ValueAfterColon(string line)
    {
        int i = line.IndexOf(':');
        return i < 0 ? "" : line[(i + 1)..].Trim();
    }

    public static async Task<WifiIface> GetInterfaceAsync()
    {
        var (code, outp) = await Netsh("wlan show interfaces");
        var wi = new WifiIface();
        if (!IsWindows) { wi.Note = "Wi-Fi scanning is only available on Windows."; return wi; }
        if (code == -2) { wi.Note = "netsh timed out."; return wi; }
        // adapter present iff there is a BSSID/MAC or an "SSID"/"GUID" acronym somewhere in the block
        bool present = MacRx.IsMatch(outp) || Regex.IsMatch(outp, @"\bSSID\b") || outp.Contains("GUID");
        wi.Present = present;
        if (!present)
        {
            wi.Note = outp.Trim().Length > 0 && code == 0
                ? "No wireless interface on this machine. Plug in a Wi-Fi adapter to scan."
                : "The WLAN service is not running, or there is no Wi-Fi adapter.";
            return wi;
        }
        foreach (var raw in outp.Split('\n'))
        {
            var line = raw.TrimEnd();
            var v = ValueAfterColon(line);
            if (MacRx.IsMatch(v) && wi.Bssid.Length == 0 && line.Contains("BSSID", StringComparison.OrdinalIgnoreCase)) wi.Bssid = MacRx.Match(v).Value;
            else if (Regex.IsMatch(line, @"^\s*SSID\s*:") || Regex.IsMatch(line, @"^\s*SSID\s+\d")) { if (wi.Ssid.Length == 0) wi.Ssid = v; }
            var m = PctRx.Match(line);
            if (m.Success && wi.Signal == 0) wi.Signal = int.Parse(m.Groups[1].Value);
            if (Regex.IsMatch(v, @"^802\.11", RegexOptions.IgnoreCase) && wi.Radio.Length == 0) wi.Radio = v;
            if (Regex.IsMatch(line, @"(Channel|Kanal)", RegexOptions.IgnoreCase) && int.TryParse(v, out var ch)) wi.Channel = ch;
        }
        wi.State = wi.Ssid.Length > 0 ? "connected" : "disconnected";
        return wi;
    }

    public static async Task<List<WifiNetwork>> ScanAsync()
    {
        var list = new List<WifiNetwork>();
        var (_, outp) = await Netsh("wlan show networks mode=bssid");
        if (outp.Length == 0) return list;
        WifiNetwork? net = null;
        WifiBss? bss = null;
        foreach (var raw in outp.Split('\n'))
        {
            var line = raw.TrimEnd();
            if (line.TrimStart().Length == 0) continue;
            // "SSID 7 : CoffeeShop"  (SSID is never localized)
            var sm = Regex.Match(line, @"^\s*SSID\s+\d+\s*:\s?(.*)$");
            if (sm.Success)
            {
                net = new WifiNetwork { Ssid = sm.Groups[1].Value.Trim() };
                list.Add(net);
                bss = null;
                continue;
            }
            if (net is null) continue;
            var bm = Regex.Match(line, @"^\s*BSSID\s+\d+\s*:\s*(" + MacRx + ")");
            if (bm.Success)
            {
                bss = new WifiBss { Bssid = bm.Groups[1].Value.ToUpperInvariant() };
                net.Bss.Add(bss);
                continue;
            }
            var v = ValueAfterColon(line);
            // security tokens are standard, not localized
            if (net.Auth.Length == 0 && Regex.IsMatch(v, @"^(Open|WPA3?[\w\- ]*|WPA2?[\w\- ]*|WEP|802\.1X|RSNA[\w\- ]*)$", RegexOptions.IgnoreCase) && bss is null)
                net.Auth = v;
            if (net.Encryption.Length == 0 && Regex.IsMatch(v, @"^(None|WEP|TKIP|CCMP|GCMP|AES)$", RegexOptions.IgnoreCase) && bss is null)
                net.Encryption = v;
            if (bss is not null)
            {
                var pm = PctRx.Match(line);
                if (pm.Success && bss.Signal == 0) bss.Signal = int.Parse(pm.Groups[1].Value);
                else if (bss.Radio.Length == 0 && Regex.IsMatch(v, @"^802\.11", RegexOptions.IgnoreCase)) bss.Radio = v;
                else if (bss.Channel == 0 && Regex.IsMatch(v, @"^\d{1,3}$") && !line.Contains('%')) bss.Channel = int.Parse(v);
            }
        }
        foreach (var n in list)
            if (n.Auth.Length == 0 && n.Encryption.Length == 0) n.Auth = "Open";
        return list.OrderByDescending(n => n.BestSignal).ToList();
    }

    public static async Task<List<WifiProfile>> GetProfilesAsync(bool withKeys)
    {
        var res = new List<WifiProfile>();
        var (_, outp) = await Netsh("wlan show profiles");
        foreach (var line in outp.Split('\n'))
        {
            // "    All User Profile     : HomeNet"  — grab the value after the last colon on profile lines
            if (!line.Contains(':')) continue;
            if (!Regex.IsMatch(line, @"(Profile|Profil)", RegexOptions.IgnoreCase)) continue;
            var name = ValueAfterColon(line);
            if (name.Length == 0 || name.Contains('<')) continue;
            res.Add(new WifiProfile { Name = name });
        }
        if (withKeys)
            foreach (var p in res)
            {
                var (_, d) = await Netsh($"wlan show profile name=\"{p.Name}\" key=clear");
                foreach (var line in d.Split('\n'))
                {
                    var v = ValueAfterColon(line);
                    if (p.Auth.Length == 0 && Regex.IsMatch(v, @"^(Open|WPA|WEP|RSNA|802\.1X)", RegexOptions.IgnoreCase)) p.Auth = v;
                    if (Regex.IsMatch(line, @"(Key Content|Sadr.aj klju|Ključ)", RegexOptions.IgnoreCase)) { p.Key = v; p.KeyStored = v.Length > 0; }
                    if (Regex.IsMatch(line, @"(Connection mode|Na.in povez)", RegexOptions.IgnoreCase)) p.Connect = v.Contains("auto", StringComparison.OrdinalIgnoreCase) || v.Contains("samo", StringComparison.OrdinalIgnoreCase) ? "auto" : "manual";
                }
            }
        return res;
    }
}
