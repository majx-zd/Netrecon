using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;

namespace NetReconDesk.Models;

public sealed class ChangeItem
{
    public string Kind { get; init; } = "";        // new-device, gone-device, new-port, closed-port, new-finding, resolved-finding, score
    public string Severity { get; init; } = "info"; // critical/high/medium/low/info — for colour
    public bool Positive { get; init; }             // a good change (resolved finding, closed port, score up)
    public string Ip { get; init; } = "";
    public string Headline { get; init; } = "";
    public string Detail { get; init; } = "";

    [JsonIgnore] public string Glyph => Kind switch
    {
        "new-device" => "plus", "gone-device" => "minus", "new-port" or "closed-port" => "port",
        "new-finding" or "resolved-finding" => "alert", _ => "score",
    };
}

/// <summary>
/// Diff of two scans of the same site: devices that appeared / vanished, ports that opened / closed on devices present in
/// both, findings that appeared / cleared, and the security-score change. Devices are matched by MAC (stable across DHCP),
/// falling back to IP.
/// </summary>
public sealed class ScanDiff
{
    public DateTime When { get; init; }
    public string FromFolder { get; init; } = "";
    public string ToFolder { get; init; } = "";
    public List<ChangeItem> Items { get; } = new();

    public int NewDevices { get; private set; }
    public int GoneDevices { get; private set; }
    public int NewPorts { get; private set; }
    public int NewFindings { get; private set; }
    public int ScoreBefore { get; init; }
    public int ScoreAfter { get; init; }
    public bool HasChanges => Items.Count > 0;

    public string Summary
    {
        get
        {
            var p = new List<string>();
            if (NewDevices > 0) p.Add($"+{NewDevices} new");
            if (GoneDevices > 0) p.Add($"−{GoneDevices} gone");
            if (NewPorts > 0) p.Add($"+{NewPorts} port{(NewPorts == 1 ? "" : "s")}");
            if (NewFindings > 0) p.Add($"+{NewFindings} finding{(NewFindings == 1 ? "" : "s")}");
            return p.Count == 0 ? "no changes" : string.Join(" · ", p);
        }
    }

    internal static string Key(HostInfo h) => h.Mac.Length > 0 ? "m:" + h.Mac.ToLowerInvariant() : "i:" + h.Ip;
    internal static string Label(HostInfo h) => (h.DisplayName.Length > 0 ? h.DisplayName : h.Ip) + (h.Name.Length > 0 && h.Ip.Length > 0 ? $" ({h.Ip})" : "");
    private static string FKey(Finding f) => f.Severity + "|" + f.Title;

    public static ScanDiff Compare(ScanData prev, ScanData cur)
    {
        var d = new ScanDiff
        {
            When = cur.StartedAt ?? DateTime.Now, FromFolder = prev.Folder, ToFolder = cur.Folder,
            ScoreBefore = prev.Security.Score, ScoreAfter = cur.Security.Score,
        };
        // read through the router (no ports, no audit) against a scan from this PC: only the device lists can be compared
        bool mixed = prev.Remote != cur.Remote;
        var prevByKey = prev.Hosts.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());
        var curByKey = cur.Hosts.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());

        foreach (var h in cur.Hosts.Where(h => !prevByKey.ContainsKey(Key(h)) && !(mixed && h.IsScanner)))
        {
            d.NewDevices++;
            var ports = h.Ports.Count > 0 ? "open ports " + string.Join(", ", h.Ports.Select(p => p.Port).OrderBy(x => x)) : "no open ports";
            d.Items.Add(new ChangeItem
            {
                Kind = "new-device", Severity = "medium", Ip = h.Ip, Headline = "New device: " + Label(h),
                Detail = string.Join("   ·   ", new[] { h.TypeLabel, h.VendorModel, h.Mac, ports }.Where(s => s.Length > 0)),
            });
        }
        foreach (var h in prev.Hosts.Where(h => !curByKey.ContainsKey(Key(h)) && !(mixed && h.IsScanner)))
        {
            d.GoneDevices++;
            d.Items.Add(new ChangeItem
            {
                Kind = "gone-device", Severity = "low", Positive = false, Ip = h.Ip, Headline = "Device gone: " + Label(h),
                Detail = string.Join("   ·   ", new[] { h.TypeLabel, h.VendorModel, h.Mac }.Where(s => s.Length > 0)),
            });
        }
        if (mixed) return d;
        // ports on devices present in both
        foreach (var h in cur.Hosts)
        {
            if (!prevByKey.TryGetValue(Key(h), out var old)) continue;
            var before = old.Ports.Select(p => p.Port).ToHashSet();
            var after = h.Ports.Select(p => p.Port).ToHashSet();
            var opened = h.Ports.Where(p => !before.Contains(p.Port)).ToList();
            var closed = old.Ports.Where(p => !after.Contains(p.Port)).ToList();
            foreach (var p in opened)
            {
                d.NewPorts++;
                d.Items.Add(new ChangeItem
                {
                    Kind = "new-port", Severity = "medium", Ip = h.Ip, Headline = $"New open port {p.Port} on {Label(h)}",
                    Detail = string.Join("  ·  ", new[] { p.Service, p.Detail }.Where(s => s.Length > 0)),
                });
            }
            foreach (var p in closed)
                d.Items.Add(new ChangeItem
                {
                    Kind = "closed-port", Severity = "info", Positive = true, Ip = h.Ip, Headline = $"Port {p.Port} closed on {Label(h)}",
                    Detail = p.Service,
                });
        }
        // findings (network-wide)
        var prevF = prev.Findings.GroupBy(FKey).ToDictionary(g => g.Key, g => g.First());
        var curF = cur.Findings.GroupBy(FKey).ToDictionary(g => g.Key, g => g.First());
        foreach (var f in cur.Findings.Where(f => !prevF.ContainsKey(FKey(f))))
        {
            d.NewFindings++;
            d.Items.Add(new ChangeItem
            {
                Kind = "new-finding", Severity = f.Severity, Headline = "New finding: " + f.Title,
                Detail = f.HostsText.Length > 0 ? f.HostsText : f.Evidence,
            });
        }
        foreach (var f in prev.Findings.Where(f => !curF.ContainsKey(FKey(f))))
            d.Items.Add(new ChangeItem
            {
                Kind = "resolved-finding", Severity = "info", Positive = true, Headline = "Resolved: " + f.Title,
                Detail = f.HostsText,
            });
        // security-audit findings: network-wide, and per device for devices present in both scans
        // (the analysis list above doesn't contain audit results such as "Redis without authentication")
        var prevN = prev.Security.Network.GroupBy(FKey).ToDictionary(g => g.Key, g => g.First());
        var curN = cur.Security.Network.GroupBy(FKey).ToDictionary(g => g.Key, g => g.First());
        foreach (var f in cur.Security.Network.Where(f => !prevN.ContainsKey(FKey(f)) && !curF.ContainsKey(FKey(f))))
        {
            d.NewFindings++;
            d.Items.Add(new ChangeItem { Kind = "new-finding", Severity = f.Severity, Headline = "New finding: " + f.Title, Detail = f.Evidence });
        }
        foreach (var f in prev.Security.Network.Where(f => !curN.ContainsKey(FKey(f)) && !prevF.ContainsKey(FKey(f))))
            d.Items.Add(new ChangeItem { Kind = "resolved-finding", Severity = "info", Positive = true, Headline = "Resolved: " + f.Title, Detail = f.Evidence });
        foreach (var h in cur.Hosts)
        {
            if (!prevByKey.TryGetValue(Key(h), out var old)) continue;
            var before = old.Audit.Where(f => f.Severity != "info").GroupBy(FKey).ToDictionary(g => g.Key, g => g.First());
            var after = h.Audit.Where(f => f.Severity != "info").GroupBy(FKey).ToDictionary(g => g.Key, g => g.First());
            foreach (var f in after.Values.Where(f => !before.ContainsKey(FKey(f))))
            {
                d.NewFindings++;
                d.Items.Add(new ChangeItem { Kind = "new-finding", Severity = f.Severity, Ip = h.Ip, Headline = $"New finding on {Label(h)}: {f.Title}", Detail = f.Evidence });
            }
            foreach (var f in before.Values.Where(f => !after.ContainsKey(FKey(f))))
                d.Items.Add(new ChangeItem { Kind = "resolved-finding", Severity = "info", Positive = true, Ip = h.Ip, Headline = $"Fixed on {Label(h)}: {f.Title}", Detail = f.Evidence });
        }
        // score
        if (prev.Security.Present && cur.Security.Present && Math.Abs(cur.Security.Score - prev.Security.Score) >= 3)
        {
            bool up = cur.Security.Score > prev.Security.Score;
            d.Items.Add(new ChangeItem
            {
                Kind = "score", Severity = up ? "info" : "medium", Positive = up,
                Headline = $"Security score {prev.Security.Score} → {cur.Security.Score} ({(up ? "+" : "")}{cur.Security.Score - prev.Security.Score})",
                Detail = $"grade {prev.Security.Grade} → {cur.Security.Grade}",
            });
        }
        // order: bad news first (by severity), good news last
        d.Items.Sort((a, b) =>
        {
            if (a.Positive != b.Positive) return a.Positive ? 1 : -1;
            return Finding.Rank(a.Severity).CompareTo(Finding.Rank(b.Severity));
        });
        return d;
    }
}
