using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>Result of the last Wi-Fi security review (live netsh data, not stored in scan.json).</summary>
public sealed record WifiReview(DateTime When, string Summary, List<Finding> Findings);

public sealed class ReportOptions
{
    public ScanData Scan { get; init; } = null!;
    /// <summary>Earlier scan of the same site ("before fixes") for the fix-verification section.</summary>
    public ScanData? Baseline { get; init; }
    public bool Network { get; init; } = true;
    public bool Security { get; init; } = true;
    public bool Vulnerabilities { get; init; } = true;
    public bool Changes { get; init; } = true;
    public bool ReAudits { get; init; } = true;
    public bool Wifi { get; init; } = true;
    public bool Notes { get; init; } = true;
    public string MinSeverity { get; init; } = "low";
    public string NotesText { get; init; } = "";
    public WifiReview? WifiReview { get; init; }
    /// <summary>Site folder, for device re-audits (&lt;site&gt;\device-audits). Empty = skip.</summary>
    public string SiteFolder { get; init; } = "";
    public string Title { get; init; } = "";
}

/// <summary>
/// Builds the report document: network state, security status, vulnerabilities (with why / how to fix),
/// fix verification against an earlier scan, device re-audits done after the scan, Wi-Fi review and the
/// technician's notes on what was changed.
/// </summary>
public static class ReportBuilder
{
    private static string Dt(DateTime? d, string fallback) => d?.ToString("dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture) ?? fallback;
    public static string When(ScanData s) => Dt(s.StartedAt, s.Started.Length > 0 ? s.Started : Path.GetFileName(s.Folder));

    private static string HostKey(HostInfo h) => h.Mac.Length > 0 ? "m:" + h.Mac.ToLowerInvariant() : "i:" + h.Ip;
    public static string Label(HostInfo h) => h.Name.Length > 0 ? $"{h.Name} ({h.Ip})" : h.Ip;
    private static string Up(string s) => s.Length == 0 ? "" : s.ToUpperInvariant();

    /// <summary>A finding with where it was found. DevKey "" = network-wide.</summary>
    public sealed record Item(string DevKey, string Device, Finding F)
    {
        public string Key => DevKey + "|" + F.Severity + "|" + F.Title;
        public string LooseKey => DevKey + "|" + F.Title;
    }

    /// <summary>Every finding of a scan: network-wide (analysis + security audit, deduplicated) and per device.</summary>
    public static List<Item> AllFindings(ScanData s, int maxRank)
    {
        var res = new List<Item>();
        var seen = new HashSet<string>();
        foreach (var f in s.Security.Network.Concat(s.Findings))
        {
            if (Finding.Rank(f.Severity) > maxRank || !seen.Add(f.Severity + "|" + f.Title)) continue;
            res.Add(new Item("", f.HostsText.Length > 0 ? "network: " + f.HostsText : "network", f));
        }
        foreach (var h in s.Hosts.Where(h => !h.IsScanner))
            foreach (var f in h.Audit.Where(f => Finding.Rank(f.Severity) <= maxRank).GroupBy(f => f.Severity + "|" + f.Title).Select(g => g.First()))
                res.Add(new Item(HostKey(h), Label(h), f));
        return res.OrderBy(i => Finding.Rank(i.F.Severity)).ThenBy(i => i.DevKey.Length == 0 ? 0 : 1).ToList();
    }

    private static RFinding ToR(Item i, string status = "") => new()
    {
        Severity = i.F.Severity, Title = i.F.Title, Device = i.Device, Category = i.F.Category,
        Evidence = i.F.Evidence, Why = i.F.Why, Fix = i.F.Fix, Status = status,
    };

    public static Report Build(ReportOptions o)
    {
        var s = o.Scan;
        var r = new Report
        {
            Site = s.Site,
            Title = o.Title.Length > 0 ? o.Title : $"Network & security report: {(s.Site.Length > 0 ? s.Site : "scan")}",
        };
        r.Subtitle = $"Scan of {When(s)}" + (o.Baseline is not null && o.Changes ? $", compared with the scan of {When(o.Baseline)}" : "") +
                     $". Report created {DateTime.Now:dd.MM.yyyy HH:mm} by NetRecon.";
        int maxRank = Finding.Rank(o.MinSeverity);

        r.Sections.Add(Summary(o, maxRank));
        if (o.Network) r.Sections.Add(Network(s));
        if (o.Security) r.Sections.Add(Security(s, maxRank));
        if (o.Vulnerabilities) r.Sections.Add(Vulns(s, maxRank));
        if (o.Changes && o.Baseline is not null) r.Sections.Add(Changes(o.Baseline, s, maxRank));
        if (o.ReAudits && o.SiteFolder.Length > 0 && ReAudits(s, o.SiteFolder, maxRank) is { } ra)
        {
            r.Sections.Add(ra);
            var items = ra.Blocks.OfType<RFindings>().SelectMany(f => f.Items).ToList();
            if (r.Sections[0].Blocks.OfType<RKeyValues>().FirstOrDefault() is { } kv)
                kv.Add("Device re-audits after the scan", $"{items.Count(i => i.Status == "fixed")} more fixed, {items.Count(i => i.Status == "open")} still open, {items.Count(i => i.Status == "new")} new (see that section)");
        }
        if (o.Wifi && o.WifiReview is not null) r.Sections.Add(Wifi(o.WifiReview));
        if (o.Notes && o.NotesText.Trim().Length > 0)
        {
            var n = new ReportSection("Changes made / remediation notes", "Notes");
            foreach (var para in o.NotesText.Replace("\r", "").Split("\n\n", StringSplitOptions.RemoveEmptyEntries)) n.Text(para.Trim());
            r.Sections.Add(n);
        }
        return r;
    }

    // ------------------------------------------------------------------ summary

    private static ReportSection Summary(ReportOptions o, int maxRank)
    {
        var s = o.Scan;
        var sec = new ReportSection("Summary", "Summary");
        var kv = new RKeyValues()
            .Add("Site", s.Site).Add("Scan date", When(s)).Add("Scan profile", s.Profile)
            .Add("Devices found", s.Hosts.Count.ToString()).Add("Subnets", string.Join(", ", s.Subnets))
            .Add("Open ports (all devices)", s.OpenPortCount.ToString());
        if (s.Security.Present) kv.Add("Security score", $"{s.Security.Score} / 100 (grade {s.Security.Grade})");
        else kv.Add("Security score", "no security audit in this scan");
        if (o.Baseline is { } b && o.Changes && !b.Remote && !s.Remote)
        {
            kv.Add("Compared with", $"scan of {When(b)}");
            if (b.Security.Present && s.Security.Present)
            {
                var d = s.Security.Score - b.Security.Score;
                kv.Add("Score change", $"{b.Security.Score} -> {s.Security.Score} ({(d >= 0 ? "+" : "")}{d}), grade {b.Security.Grade} -> {s.Security.Grade}");
            }
            var before = AllFindings(b, maxRank);
            var after = AllFindings(s, maxRank);
            var afterKeys = after.Select(i => i.LooseKey).ToHashSet();
            var beforeKeys = before.Select(i => i.LooseKey).ToHashSet();
            kv.Add("Findings fixed", before.Count(i => !afterKeys.Contains(i.LooseKey)).ToString())
              .Add("Findings still open", after.Count(i => beforeKeys.Contains(i.LooseKey)).ToString())
              .Add("New findings", after.Count(i => !beforeKeys.Contains(i.LooseKey)).ToString());
        }
        sec.Add(kv);
        if (s.Security.Present)
            sec.Add(new RStats()
                .Add("Score", s.Security.Score.ToString(), s.Security.Score >= 80 ? "good" : s.Security.Score >= 60 ? "medium" : "high")
                .Add("Grade", s.Security.Grade, s.Security.Score >= 80 ? "good" : s.Security.Score >= 60 ? "medium" : "high")
                .Add("Critical", s.Security.Critical.ToString(), s.Security.Critical > 0 ? "critical" : "")
                .Add("High", s.Security.High.ToString(), s.Security.High > 0 ? "high" : "")
                .Add("Medium", s.Security.Medium.ToString(), s.Security.Medium > 0 ? "medium" : "")
                .Add("Low", s.Security.Low.ToString(), s.Security.Low > 0 ? "low" : ""));
        return sec;
    }

    // ------------------------------------------------------------------ network state

    private static ReportSection Network(ScanData s)
    {
        var sec = new ReportSection("Network state", "Network");
        sec.Add(new RKeyValues()
            .Add("Read through", s.RemoteVia).Add("Scanned from", string.Join("  ", new[] { s.LocalHostname, s.LocalIp, s.LocalIface.Length > 0 ? $"({s.LocalIface})" : "" }.Where(x => x.Length > 0)))
            .Add("Gateway(s)", string.Join(", ", s.Gateways)).Add("DNS server(s)", string.Join(", ", s.Dns))
            .Add("Public IP", s.PublicIp.Length > 0 ? s.PublicIp + (s.PublicOrg.Length > 0 ? $" ({s.PublicOrg})" : "") : "")
            .Add("AD domain", s.AdDomain).Add("Wi-Fi SSID", s.WifiSsid)
            .Add("VPN overlays", string.Join("; ", s.VpnOverlays))
            .Add("Scan duration", s.DurationS > 0 ? $"{s.DurationS:0} s" : "")
            .Add("Engine", s.EngineVersion + (s.Npcap ? ", Npcap" : "") + (s.Admin ? ", admin" : "")));

        var types = new RTable("Devices by type", new RColumn("Type", 2), new RColumn("Count", 1));
        foreach (var g in s.Hosts.GroupBy(h => h.TypeLabel.Length > 0 ? h.TypeLabel : "unknown").OrderByDescending(g => g.Count()))
            types.Row("", g.Key, g.Count().ToString());
        sec.Add(types);

        var nets = new RTable("Subnets", new RColumn("Subnet", 2), new RColumn("Devices", 1));
        foreach (var n in s.Subnets) nets.Row("", n, s.Hosts.Count(h => h.Subnet == n).ToString());
        if (nets.Rows.Count > 0) sec.Add(nets);

        if (s.Vlans.Count > 0)
        {
            var vl = new RTable("VLANs seen on the wire", new RColumn("VLAN", 0.6f), new RColumn("Frames", 0.8f), new RColumn("MACs", 0.6f), new RColumn("Names", 3));
            foreach (var v in s.Vlans.Values.OrderBy(v => int.TryParse(v.Id, out var n) ? n : 9999)) vl.Row("", v.Id, v.Frames.ToString(), v.Macs.ToString(), v.Names);
            sec.Add(vl);
        }

        var dh = new RTable("DHCP servers", new RColumn("Server", 1.2f), new RColumn("MAC", 1.2f), new RColumn("Subnet", 1.2f), new RColumn("Router", 1.1f), new RColumn("DNS", 1.4f), new RColumn("VLAN", 0.5f));
        foreach (var d in s.DhcpServers) dh.Row(s.DhcpServers.Count > 1 ? "medium" : "", d.Server, d.Mac, d.Subnet, d.Router, d.Dns, d.Vlan);
        dh.Empty = "No DHCP server answered (or DHCP probe not run).";
        sec.Add(dh);
        if (s.DhcpServers.Select(d => d.Server).Distinct().Count() > 1)
            sec.Text("More than one DHCP server answered. Check that each one is intended (a rogue DHCP server hands out wrong gateways).", TextStyle.Bad);

        if (s.Neighbors.Count > 0)
        {
            var nb = new RTable("This PC is plugged into (LLDP / CDP)", new RColumn("Proto", 0.5f), new RColumn("Switch", 1.5f), new RColumn("Port", 1.2f), new RColumn("VLAN", 0.5f), new RColumn("Model", 2.5f), new RColumn("Mgmt IP", 1));
            foreach (var n in s.Neighbors) nb.Row("", n.Proto, n.Switch, n.Port + (n.PortDesc.Length > 0 ? $" ({n.PortDesc})" : ""), n.Vlan, n.Model, n.Mgmt);
            sec.Add(nb);
        }

        var dev = new RTable("Devices", new RColumn("IP", 1.25f), new RColumn("Name", 1.3f), new RColumn("Type", 0.9f), new RColumn("Vendor / model", 1.5f),
            new RColumn("MAC", 1.1f), new RColumn("OS", 1.1f), new RColumn("Switch port", 0.9f), new RColumn("Open ports", 1.4f), new RColumn("Score", 0.45f))
        { OwnSheet = "Devices", Empty = "No devices." };
        foreach (var h in s.Hosts)
            dev.Row(h.Score is int sc && sc < 60 ? "high" : "", h.Ip + (h.IsScanner ? " (this PC)" : ""), string.Join(", ", h.Hostnames), h.TypeLabel, h.VendorModel,
                h.Mac, h.Os, h.SwitchPort, string.Join(", ", h.Ports.Select(p => p.Service.Length > 0 ? $"{p.Port}/{p.Service}" : p.Port.ToString())), h.ScoreText);
        sec.Add(dev);
        return sec;
    }

    // ------------------------------------------------------------------ security status

    private static ReportSection Security(ScanData s, int maxRank)
    {
        var sec = new ReportSection("Security status", "Security");
        if (!s.Security.Present)
        {
            sec.Text(s.Remote ? "This site was read through its router over the internet, so there is no port scan or security audit. Run a scan on site or over its VPN for that." : "This scan has no security audit. Run a standard or deep scan (or quick with \"Security audit\" ticked) to get a score and findings.", TextStyle.Muted);
            return sec;
        }
        var x = s.Security;
        sec.Add(new RStats()
            .Add("Score", x.Score.ToString(), x.Score >= 80 ? "good" : x.Score >= 60 ? "medium" : "high")
            .Add("Grade", x.Grade, x.Score >= 80 ? "good" : x.Score >= 60 ? "medium" : "high")
            .Add("Critical", x.Critical.ToString(), x.Critical > 0 ? "critical" : "")
            .Add("High", x.High.ToString(), x.High > 0 ? "high" : "")
            .Add("Medium", x.Medium.ToString(), x.Medium > 0 ? "medium" : "")
            .Add("Low", x.Low.ToString(), x.Low > 0 ? "low" : ""));
        sec.Add(new RKeyValues()
            .Add("Outbound ports open to internet", x.EgressOpen.Count > 0 ? string.Join(", ", x.EgressOpen) : "none detected / test not run")
            .Add("External DNS (8.8.8.8) usable", x.DnsBypass ? "yes, clients can bypass your DNS filtering" : "no"));

        var top = new RTable("Top actions", new RColumn("Severity", 0.7f, true), new RColumn("Finding", 2.2f), new RColumn("Devices", 1.5f), new RColumn("How to fix", 3.2f));
        foreach (var f in x.Top) top.Row(f.Severity, Up(f.Severity), f.Title, f.HostsText, f.Fix);
        top.Empty = "No actions. Nothing to fix.";
        sec.Add(top);

        var dev = new RTable("Devices with findings (worst first)", new RColumn("Device", 2), new RColumn("Type", 1), new RColumn("Score", 0.5f),
            new RColumn("Crit", 0.4f), new RColumn("High", 0.4f), new RColumn("Med", 0.4f), new RColumn("Low", 0.4f), new RColumn("Worst finding", 2.6f));
        foreach (var h in s.Hosts.Where(h => !h.IsScanner && h.Audit.Any(f => f.Severity != "info")).OrderBy(h => h.Score ?? 101))
        {
            int C(string v) => h.Audit.Count(f => f.Severity == v);
            var w = h.Audit.OrderBy(f => Finding.Rank(f.Severity)).First();
            dev.Row(w.Severity, Label(h), h.TypeLabel, h.ScoreText, C("critical").ToString(), C("high").ToString(), C("medium").ToString(), C("low").ToString(), w.Title);
        }
        dev.Empty = "No device has findings.";
        sec.Add(dev);
        int clean = s.Hosts.Count(h => !h.IsScanner && h.Audit.All(f => f.Severity == "info"));
        sec.Text($"{clean} device(s) have no findings above info.", TextStyle.Muted);
        return sec;
    }

    // ------------------------------------------------------------------ vulnerabilities

    private static ReportSection Vulns(ScanData s, int maxRank)
    {
        var sec = new ReportSection("Vulnerabilities and findings", "Findings") { MergeFindings = true };
        var all = AllFindings(s, maxRank);
        sec.Text($"{all.Count} finding(s) at {Up(maxRank switch { 0 => "critical", 1 => "high", 2 => "medium", 3 => "low", _ => "info" })} or above, worst first. Each one says what was seen, why it matters and how to fix it.", TextStyle.Muted);
        var net = new RFindings("Network, firewall and Wi-Fi") { Empty = "No network-wide findings." };
        net.Items.AddRange(all.Where(i => i.DevKey.Length == 0).Select(i => ToR(i)));
        sec.Add(net);
        var dev = new RFindings("Per device") { Empty = "No device findings." };
        dev.Items.AddRange(all.Where(i => i.DevKey.Length > 0).Select(i => ToR(i)));
        sec.Add(dev);
        return sec;
    }

    // ------------------------------------------------------------------ fix verification

    private static ReportSection Changes(ScanData before, ScanData after, int maxRank)
    {
        var sec = new ReportSection("Fix verification: before and after", "Before-After");
        if (before.Remote || after.Remote)
        {
            sec.Text("Not compared: one of these scans was read through the router over the internet and has no port scan or security audit, so a missing finding does not mean it was fixed.", TextStyle.Muted);
            return sec;
        }
        sec.Text($"Before: scan of {When(before)}.  After: scan of {When(after)}. A finding counts as fixed when the later scan no longer sees it on the same device.", TextStyle.Muted);

        if (before.Security.Present && after.Security.Present)
        {
            var cmp = new RTable("Score and counts", new RColumn("", 1.2f), new RColumn("Before", 1), new RColumn("After", 1), new RColumn("Change", 1));
            void Line(string name, int b, int a, bool higherIsBetter)
            {
                var d = a - b;
                var tone = d == 0 ? "" : (d > 0) == higherIsBetter ? "good" : "high";
                cmp.Row(tone, name, b.ToString(), a.ToString(), d == 0 ? "=" : (d > 0 ? "+" : "") + d);
            }
            Line("Security score", before.Security.Score, after.Security.Score, true);
            cmp.Row("", "Grade", before.Security.Grade, after.Security.Grade, before.Security.Grade == after.Security.Grade ? "=" : $"{before.Security.Grade} -> {after.Security.Grade}");
            Line("Critical", before.Security.Critical, after.Security.Critical, false);
            Line("High", before.Security.High, after.Security.High, false);
            Line("Medium", before.Security.Medium, after.Security.Medium, false);
            Line("Low", before.Security.Low, after.Security.Low, false);
            Line("Devices", before.Hosts.Count, after.Hosts.Count, true);
            Line("Open ports", before.OpenPortCount, after.OpenPortCount, false);
            sec.Add(cmp);
        }

        var b = AllFindings(before, maxRank);
        var a = AllFindings(after, maxRank);
        var aKeys = a.Select(i => i.LooseKey).ToHashSet();
        var bKeys = b.Select(i => i.LooseKey).ToHashSet();
        var afterDevs = after.Hosts.Select(HostKey).ToHashSet();

        var fixedF = new RFindings("Fixed (seen before, gone now)") { Empty = "Nothing fixed yet between these two scans.", OwnSheet = "Fixed" };
        foreach (var i in b.Where(i => !aKeys.Contains(i.LooseKey)))
            fixedF.Items.Add(ToR(i, i.DevKey.Length > 0 && !afterDevs.Contains(i.DevKey) ? "device not seen" : "fixed"));
        sec.Add(fixedF);

        var open = new RFindings("Still open") { Empty = "Nothing left open from the earlier scan.", OwnSheet = "Still open" };
        open.Items.AddRange(a.Where(i => bKeys.Contains(i.LooseKey)).Select(i => ToR(i, "open")));
        sec.Add(open);

        var nw = new RFindings("New since the earlier scan") { Empty = "No new findings.", OwnSheet = "New findings" };
        nw.Items.AddRange(a.Where(i => !bKeys.Contains(i.LooseKey)).Select(i => ToR(i, "new")));
        sec.Add(nw);

        var diff = ScanDiff.Compare(before, after);
        var ch = new RTable("Device and port changes", new RColumn("Change", 0.8f, true), new RColumn("What", 2.5f), new RColumn("Detail", 3));
        foreach (var c in diff.Items.Where(c => c.Kind is "new-device" or "gone-device" or "new-port" or "closed-port"))
        {
            var label = c.Kind switch { "new-device" => "new device", "gone-device" => "gone", "new-port" => "port opened", _ => "port closed" };
            ch.Row(c.Positive ? "good" : c.Kind == "gone-device" ? "" : "medium", label, c.Headline, c.Detail);
        }
        ch.Empty = "No devices appeared or vanished and no ports opened or closed.";
        sec.Add(ch);
        return sec;
    }

    // ------------------------------------------------------------------ device re-audits after the scan

    private static ReportSection? ReAudits(ScanData s, string siteFolder, int maxRank)
    {
        var root = Path.Combine(siteFolder, "device-audits");
        if (!Directory.Exists(root)) return null;
        var scanTime = s.StartedAt ?? Directory.GetLastWriteTime(s.Folder);
        var latest = new Dictionary<string, (string folder, DateTime when)>();
        foreach (var d in Directory.GetDirectories(root))
        {
            var js = Path.Combine(d, "scan.json");
            if (!File.Exists(js)) continue;
            var name = Path.GetFileName(d);
            var us = name.IndexOf('_');
            if (us <= 0) continue;
            var ip = name[..us].Replace('-', ':');
            var when = File.GetLastWriteTime(js);
            if (when <= scanTime) continue;
            if (!latest.TryGetValue(ip, out var cur) || when > cur.when) latest[ip] = (d, when);
        }
        if (latest.Count == 0) return null;

        var sec = new ReportSection("Device re-audits after the scan", "Re-audits");
        sec.Text("Devices re-checked with \"Audit security\" after the scan (newest audit per device), compared with what the scan found on them.", TextStyle.Muted);
        var sum = new RTable("Re-audited devices", new RColumn("Device", 2), new RColumn("Audited", 1.1f), new RColumn("Score before", 0.7f), new RColumn("Score now", 0.7f),
            new RColumn("Fixed", 0.5f), new RColumn("Still open", 0.6f), new RColumn("New", 0.5f));
        var items = new RFindings("Re-audit results") { Empty = "No findings.", OwnSheet = "Re-audit findings" };
        foreach (var (ip, (folder, when)) in latest.OrderBy(kv => ScanData.IpKey(kv.Key)))
        {
            ScanData au;
            try { au = ScanData.Load(folder); } catch { continue; }
            var now = au.Hosts.FirstOrDefault(h => h.Ip == ip);
            var was = s.Hosts.FirstOrDefault(h => h.Ip == ip);
            var label = was is not null ? Label(was) : now is not null ? Label(now) : ip;
            if (now is null)
            {
                sum.Row("", label, Dt(when, ""), was?.ScoreText ?? "-", "no answer", "", "", "");
                continue;
            }
            var bF = (was?.Audit ?? new()).Where(f => Finding.Rank(f.Severity) <= maxRank).GroupBy(f => f.Title).Select(g => g.First()).ToList();
            var aF = now.Audit.Where(f => Finding.Rank(f.Severity) <= maxRank).GroupBy(f => f.Title).Select(g => g.First()).ToList();
            var aT = aF.Select(f => f.Title).ToHashSet();
            var bT = bF.Select(f => f.Title).ToHashSet();
            int fx = 0, op = 0, nw = 0;
            foreach (var f in bF.Where(f => !aT.Contains(f.Title))) { fx++; items.Items.Add(R(f, label, "fixed")); }
            foreach (var f in aF) { if (bT.Contains(f.Title)) { op++; items.Items.Add(R(f, label, "open")); } else { nw++; items.Items.Add(R(f, label, "new")); } }
            sum.Row(op + nw == 0 ? "good" : "", label, Dt(when, ""), was?.ScoreText ?? "-", now.ScoreText, fx.ToString(), op.ToString(), nw.ToString());
        }
        sec.Add(sum);
        sec.Add(items);
        return sec;

        static RFinding R(Finding f, string dev, string status) => new()
        {
            Severity = f.Severity, Title = f.Title, Device = dev, Category = f.Category, Evidence = f.Evidence, Why = f.Why, Fix = f.Fix, Status = status,
        };
    }

    // ------------------------------------------------------------------ Wi-Fi

    private static ReportSection Wifi(WifiReview w)
    {
        var sec = new ReportSection("Wi-Fi security review", "Wi-Fi");
        sec.Text($"Passive review of nearby Wi-Fi, run {w.When:dd.MM.yyyy HH:mm} from this PC. {w.Summary}", TextStyle.Muted);
        var f = new RFindings("Wi-Fi findings") { Empty = "No Wi-Fi security issues flagged." };
        f.Items.AddRange(w.Findings.Select(x => new RFinding { Severity = x.Severity, Title = x.Title, Device = "Wi-Fi", Category = x.Category, Evidence = x.Evidence, Why = x.Why, Fix = x.Fix }));
        sec.Add(f);
        return sec;
    }
}
