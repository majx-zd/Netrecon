using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NetReconDesk.Models;

/// <summary>Firmware / OS version of a device, where it was read and what the built-in list knows about it.</summary>
public sealed class FirmwareInfo
{
    /// <summary>"RouterOS", "IOS", "SwOS" … ("" = the maker's own firmware number).</summary>
    public string Os { get; init; } = "";
    public string Version { get; init; } = "";
    /// <summary>"SNMP", "router login" …</summary>
    public string Source { get; init; } = "";
    public DateTime? Time { get; init; }
    /// <summary>Only a program version from a banner (OpenSSH, Dropbear), not the firmware itself.</summary>
    public bool Weak { get; init; }
    /// <summary>Order between sources read at the same time (lower = better).</summary>
    public int Rank { get; init; }

    private List<FirmwareVuln>? _vulns;
    /// <summary>Known problems of this version, worst first.</summary>
    public List<FirmwareVuln> Vulns => _vulns ??= Os == "RouterOS" ? RouterOsVulns.For(Version) : new();
    public bool IsVulnerable => Vulns.Count > 0;
    public string Severity => Vulns.Count > 0 ? Vulns[0].Severity : "";

    public string Text => string.Join(" ", new[] { Os, Version }.Where(s => s.Length > 0));
    public string SourceText => $"from {Source}" + (Time is { } t ? $", {t:dd.MM.yyyy HH:mm}" : "") + (Weak ? "  ·  version of the SSH server program, not of the firmware" : "");
    public string VulnTitle => !IsVulnerable ? "" : $"{Vulns.Count} known vulnerabilit{(Vulns.Count == 1 ? "y" : "ies")}, worst: {Severity}";
    public string UpdateText => IsVulnerable ? "Update to " + RouterOsVulns.UpdateTo(Version) + "." : "";
    /// <summary>What the check can say when nothing is flagged ("" = this OS is not in the list).</summary>
    public string CheckedText => Os != "RouterOS" || IsVulnerable ? "" : RosVersion.TryParse(Version, out _) ? $"No known vulnerability in the built-in list ({RouterOsVulns.ListDate})." : "";
    public string Details => string.Join("\n", new[] { Text, SourceText, VulnTitle }.Concat(Vulns.Select(v => $"  {v.Severity.ToUpperInvariant(),-8} {v.Cve}: {v.Title}"))
        .Append(UpdateText).Append(CheckedText).Where(s => s.Length > 0));
}

/// <summary>Finds a version in the texts devices send about themselves (SNMP, LLDP/CDP, banners).</summary>
public static class FirmwareText
{
    private const RegexOptions I = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private const string RosVer = @"v?(\d+\.\d+(?:\.\d+)?(?:(?:alpha|beta|rc)\d+)?)(?![\w.]*\d)";

    /// <summary>SNMP sysDescr, LLDP system description, CDP software text, OS text of the scan.</summary>
    public static (string os, string version) FromDescription(string? text)
    {
        var s = text ?? "";
        if (s.Length == 0) return default;
        if (M(s, @"\bSwOS\b(?:\s+Lite)?\s+v?(\d+\.[\w.]+)") is { } sw) return ("SwOS", sw);
        if (M(s, @"\b(?:RouterOS|MikroTik)\s+" + RosVer) is { } ros) return ("RouterOS", ros);
        if (Regex.IsMatch(s, @"\bRouterOS\b", I)) return default;                       // "RouterOS RB3011UiAS": the model, not a version
        if (M(s, @"NX-OS.*?\bVersion\s+([\w.()\-]+)") is { } nx) return ("NX-OS", nx);
        if (M(s, @"\bIOS[ -]?XE\b.*?\bVersion\s+([\w.()\-]+)") is { } xe) return ("IOS XE", xe);
        if (M(s, @"\bIOS\b.*?\bVersion\s+([\w.()\-]+)") is { } ios) return ("IOS", ios);
        if (M(s, @"\bWindows Version\s+([\d.]+)") is { } win) return ("Windows", win + (M(s, @"\(Build\s+(\d+)") is { } b ? " build " + b : ""));
        if (M(s, @"^Linux\s+\S+\s+(\d+\.\d+[\w.\-+]*)") is { } lx) return ("Linux kernel", lx);
        if (M(s, @"\brevision\s+([A-Z]{1,3}\.\d+[\w.]*)") is { } hp) return ("", hp);    // Aruba / HP: "revision YC.16.11.0012, ROM …"
        return M(s, @"\b(?:firmware|software|version|revision|fw)(?:\s+(?:version|revision|release))?\s*[:=]?\s*v?(\d+\.\d[\w.()\-]*)") is { } g ? ("", g) : default;
    }

    /// <summary>MikroTik writes its version in the FTP and Telnet greeting: "220 gw FTP server (MikroTik 6.49.10) ready".</summary>
    public static (string os, string version) FromBanner(string? banner) =>
        M(banner ?? "", @"\bMikroTik\s+" + RosVer) is { } v ? ("RouterOS", v) : default;

    /// <summary>
    /// SSH greeting. RouterOS answers "SSH-2.0-ROSSSH" and most switches a protocol name only, so this gives at best the
    /// version of the SSH program (and the Debian release behind it).
    /// </summary>
    public static (string os, string version) FromSsh(string? banner)
    {
        var s = banner ?? "";
        if (M(s, @"\+deb(\d+)u\d+") is { } deb) return ("Debian", deb);
        if (M(s, @"\bOpenSSH_(?:for_Windows_)?(\d+\.\d+(?:p\d+)?)") is { } o) return ("OpenSSH", o);
        if (M(s, @"\bdropbear_(\d{4}\.\d+|\d+\.\d+)") is { } d) return ("Dropbear", d);
        return default;
    }

    private static string? M(string s, string rx)
    {
        var m = Regex.Match(s, rx, I | RegexOptions.Singleline);
        if (!m.Success) return null;
        var v = m.Groups[1].Value.TrimEnd('.', '-', ',');
        while (v.EndsWith(')') && v.Count(c => c == ')') > v.Count(c => c == '(')) v = v[..^1];
        return v.Length > 0 ? v : null;
    }

    /// <summary>Everything one scanned host said about its own version.</summary>
    public static IEnumerable<FirmwareInfo> FromHost(JsonObject host, DateTime? time)
    {
        FirmwareInfo? Make((string os, string version) v, string source, int rank, bool weak = false) =>
            string.IsNullOrEmpty(v.version) ? null : new FirmwareInfo { Os = v.os, Version = v.version, Source = source, Time = time, Rank = rank, Weak = weak };

        var list = new List<FirmwareInfo?>();
        var snmp = host["snmp"] as JsonObject;
        if (snmp is not null)
        {
            var descr = J.S(snmp["sysDescr"]);
            if (J.S(snmp["rosVersion"]) is { Length: > 0 } ros) list.Add(Make(("RouterOS", ros.Split(' ')[0]), "SNMP", 0));
            list.Add(Make(FromDescription(descr), "SNMP", 1));
            if (!Regex.IsMatch(descr, "RouterOS|SwOS", I))
                foreach (var k in new[] { "swRevision", "fwRevision" })
                    if (Regex.Match(J.S(snmp[k]), @"^\S*\d\S*") is { Success: true } m) list.Add(Make(("", m.Value), "SNMP", 2));
        }
        if (J.S(host["os"]).StartsWith("RouterOS ", StringComparison.Ordinal)) list.Add(Make(FromDescription(J.S(host["os"])), "router login", 0));
        if (host["ports"] is JsonObject ports)
            foreach (var (port, name) in new[] { ("21", "FTP greeting"), ("23", "Telnet greeting") })
                list.Add(Make(FromBanner(J.S((ports[port] as JsonObject)?["banner"])), name, 3));
        if (host["ports"] is JsonObject all)
            foreach (var kv in all)
                if (J.S((kv.Value as JsonObject)?["banner"]) is var b && b.StartsWith("SSH-", StringComparison.Ordinal)) list.Add(Make(FromSsh(b), "SSH greeting", 9, weak: true));
        return list.OfType<FirmwareInfo>();
    }

    /// <summary>The newest real firmware reading wins; an SSH program version only shows when there is nothing better.</summary>
    public static FirmwareInfo? Best(IEnumerable<FirmwareInfo> all) =>
        all.OrderBy(f => f.Weak).ThenByDescending(f => f.Time ?? DateTime.MinValue).ThenBy(f => f.Rank).FirstOrDefault();
}

/// <summary>RouterOS version number: 6.49.10, 7.24, 7.25beta3, 7.1rc4.</summary>
public readonly record struct RosVersion(int Major, int Minor, int Patch, int Stage, int StageNo) : IComparable<RosVersion>
{
    private static readonly Regex Rx = new(@"^v?(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?(?:(alpha|beta|rc)(\d{1,4}))?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static bool TryParse(string? s, out RosVersion v)
    {
        v = default;
        var m = Rx.Match((s ?? "").Trim());
        if (!m.Success) return false;
        int N(int g) => m.Groups[g].Success ? int.Parse(m.Groups[g].Value) : 0;
        v = new RosVersion(N(1), N(2), N(3), m.Groups[4].Value.ToLowerInvariant() switch { "alpha" => 0, "beta" => 1, "rc" => 2, _ => 3 }, N(5));
        return true;
    }

    public static RosVersion Parse(string s) => TryParse(s, out var v) ? v : throw new FormatException(s);
    public bool SameBranch(RosVersion o) => Major == o.Major && Minor == o.Minor;
    public int CompareTo(RosVersion o) => (Major, Minor, Patch, Stage, StageNo).CompareTo((o.Major, o.Minor, o.Patch, o.Stage, o.StageNo));
}

/// <summary>One known problem. FixedIn has the first good version of every release branch that got the fix.</summary>
public sealed record FirmwareVuln(string Cve, string Severity, string Title, string FixedIn, string From = "")
{
    private readonly RosVersion[] _fixed = FixedIn.Split(',').Select(s => RosVersion.Parse(s.Trim())).ToArray();
    private readonly RosVersion? _from = From.Length > 0 ? RosVersion.Parse(From) : null;
    public string FixedText => "Fixed in " + string.Join(", ", _fixed.OrderBy(v => v).Select(v => FixedIn.Split(',').Select(s => s.Trim()).First(s => RosVersion.Parse(s) == v)));

    /// <summary>
    /// Good when it is at or past the fix of its own branch, or past the newest fix of its major version.
    /// A major version without any fix listed is one the problem does not exist in.
    /// </summary>
    public bool Affects(RosVersion v)
    {
        if (_from is { } from && v.CompareTo(from) < 0) return false;
        var major = _fixed.Where(f => f.Major == v.Major).ToList();
        if (major.Count == 0) return false;
        return v.CompareTo(major.Max()) < 0 && !major.Any(f => f.SameBranch(v) && v.CompareTo(f) >= 0);
    }
}

/// <summary>
/// Known RouterOS vulnerabilities, from MikroTik's advisories (mikrotik.com/supportsec) and changelogs. To update: add a line,
/// then the newest releases and the date below. Left out on purpose: CVE-2026-67280 (the router's own SSH client does not check
/// host keys), because no v6 or 7.24 long-term release fixes it and it would flag fully updated routers forever.
/// </summary>
public static class RouterOsVulns
{
    public const string ListDate = "26.12.2026";
    private const string Newest6 = "6.49.24", NewestLongTerm = "7.24.8", NewestStable = "7.25.3";
    private const string September2026 = "6.49.21, 7.23.4, 7.24.2, 7.25beta3";

    public static readonly IReadOnlyList<FirmwareVuln> All = new FirmwareVuln[]
    {
        new("CVE-2026-67279", "critical", "SSH: commands run without a login. Used in real attacks.", September2026),
        new("CVE-2026-86060", "critical", "SSH: a crafted user name gets extra rights. Used in real attacks.", September2026),
        new("CVE-2026-84411", "critical", "WebFig (www, www-ssl): one web request without a login can take over the router.", "6.49.23, 7.23.8, 7.24"),
        new("CVE-2018-14847", "critical", "WinBox: anyone who reaches port 8291 can read the user database. Used in mass attacks.", "6.40.8, 6.42.1, 6.43rc4", From: "6.29"),
        new("CVE-2018-7445", "critical", "SMB file sharing: takeover without a login, if SMB is on.", "6.41.3, 6.42rc27"),
        new("CVE-2026-67276", "high", "SSH: key login can pass without the private key under some conditions.", September2026),
        new("CVE-2026-67281", "high", "WebFig: files, also those with passwords, can be read without a login.", "7.23.4, 7.24.2, 7.25beta3", From: "7.20"),
        new("CVE-2026-67278", "high", "Forged TLS certificates and SSH host keys are accepted.", "7.23.6, 7.24.3, 7.25beta3"),
        new("CVE-2026-103903", "high", "WinBox: a low-rights user can become admin.", "7.24.5, 7.25rc1"),
        new("CVE-2026-139281", "high", "IPv6: crafted fragments can get past the firewall, if IPv6 is in use.", "6.49.24, 7.24.8, 7.25.3"),
        new("CVE-2026-67277", "high", "Bandwidth test server: a request can crash the router or leak memory.", September2026),
        new("CVE-2025-10948", "high", "REST API: memory overflow through a crafted request.", "7.20.1, 7.21beta2"),
        new("CVE-2023-30799", "high", "An admin user can get full system (root) rights.", "6.49.7, 7.7"),
        new("CVE-2023-32154", "medium", "IPv6: takeover from the local network, only if router advertisements are accepted (off by default).", "6.48.7, 6.49.8, 7.9.1"),
        new("CVE-2026-98432", "medium", "TCP services on the router: timing bug that can restart it.", "7.24.6, 7.25.1, 7.26beta5"),
        new("CVE-2024-54772", "medium", "WinBox: shows which user names exist.", "6.49.18, 7.18", From: "6.43"),
    };

    public static List<FirmwareVuln> For(string version) =>
        RosVersion.TryParse(version, out var v) ? All.Where(x => x.Affects(v)).OrderBy(x => Finding.Rank(x.Severity)).ToList() : new();

    public static string UpdateTo(string version) => RosVersion.TryParse(version, out var v) && v.Major <= 6
        ? $"{Newest6} or newer (v6), or move to RouterOS 7"
        : $"{NewestLongTerm} (long-term) or {NewestStable} (stable), or newer";
}
