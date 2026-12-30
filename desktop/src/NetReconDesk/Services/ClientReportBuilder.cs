using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using Avalonia;
using NetReconDesk.Controls;
using NetReconDesk.Models;
using SkiaSharp;

namespace NetReconDesk.Services;

public sealed class ClientReportOptions
{
    public ScanData Scan { get; init; } = null!;
    /// <summary>Earlier scan to show progress against. Ignored when the two can't be compared.</summary>
    public ScanData? Baseline { get; init; }
    public string Client { get; init; } = "";
    public BrandSettings Brand { get; init; } = new();
    public string MinSeverity { get; init; } = "low";
    /// <summary>The technician's notes, "" = leave out.</summary>
    public string Notes { get; init; } = "";
    /// <summary>Print the engine's fix text (commands, menu paths) under each recommendation.</summary>
    public bool TechnicalSteps { get; init; }
    /// <summary>List the PC that made the scan and its VPN peers too. Off by default: they are usually the technician's.</summary>
    public bool OwnDevices { get; init; }
    public ClientMap? Map { get; init; }
}

/// <summary>The network map, recorded as vectors. Simplified = only network equipment, because all devices would be unreadable on paper.</summary>
public sealed record ClientMap(SKPicture Map, Size MapSize, SKPicture Legend, Size LegendSize, bool Simplified);

/// <summary>One issue with every device it was found on.</summary>
public sealed class ClientIssue
{
    public int Number { get; set; }
    public string Severity { get; init; } = "";
    public string Title { get; init; } = "";
    public string Category { get; init; } = "";
    public string Why { get; init; } = "";
    public string Fix { get; init; } = "";
    public string Action { get; init; } = "";
    public string Evidence { get; init; } = "";
    /// <summary>Empty = the network as a whole.</summary>
    public List<string> Devices { get; init; } = new();
    public string Key => Severity + "|" + Title;
    public string Affects => Devices.Count switch { 0 => "the network", 1 => "1 device", var n => n + " devices" };
}

public sealed class ClientReport
{
    public ScanData Scan { get; init; } = null!;
    public string Client { get; init; } = "";
    public BrandSettings Brand { get; init; } = new();
    public DateTime Created { get; } = DateTime.Now;
    public List<HostInfo> Hosts { get; init; } = new();
    public List<(string Net, int Devices)> Subnets { get; init; } = new();
    public List<ClientIssue> Issues { get; init; } = new();
    public int MaxRank { get; init; }
    public string LeftOut { get; init; } = "";
    public string Progress { get; init; } = "";
    public string Notes { get; init; } = "";
    public bool TechnicalSteps { get; init; }
    public ClientMap? Map { get; init; }
    public int Count(string severity) => Issues.Count(i => i.Severity == severity);
}

/// <summary>Turns a scan into the content of the client report: the same finding on several devices is one issue, texts are
/// for the customer, and the technician's own PC and VPN peers stay out unless asked for.</summary>
public static class ClientReportBuilder
{
    public static ClientReport Build(ClientReportOptions o)
    {
        var s = o.Scan;
        int maxRank = Finding.Rank(o.MinSeverity);
        var hosts = s.Hosts.Where(h => o.OwnDevices || !IsOwn(h)).ToList();
        var issues = Issues(s, maxRank, o.OwnDevices);
        for (int i = 0; i < issues.Count; i++) issues[i].Number = i + 1;
        int me = s.Hosts.Count(h => h.IsScanner), peers = s.Hosts.Count(h => h.IsVpnPeer && !h.IsScanner);
        var left = new List<string>();
        if (!o.OwnDevices && me > 0) left.Add("the computer used for the scan");
        if (!o.OwnDevices && peers > 0) left.Add(peers == 1 ? "1 computer connected over VPN" : $"{peers} computers connected over VPN");
        return new ClientReport
        {
            Scan = s, Client = o.Client.Trim().Length > 0 ? o.Client.Trim() : s.Site, Brand = o.Brand, Hosts = hosts, Issues = issues, MaxRank = maxRank,
            Subnets = hosts.Where(h => h.Subnet.Length > 0).GroupBy(h => h.Subnet).Select(g => (g.Key, g.Count())).OrderBy(g => ScanData.IpKey(g.Key.Split('/')[0])).ToList(),
            LeftOut = left.Count > 0 ? "Not listed: " + string.Join(" and ", left) + "." : "",
            Progress = Progress(o, issues, maxRank), Notes = o.Notes.Trim(), TechnicalSteps = o.TechnicalSteps, Map = o.Map,
        };
    }

    public static bool IsOwn(HostInfo h) => h.IsScanner || h.IsVpnPeer;

    private static readonly Regex HostCount = new(@"\s*\(\d+ hosts?\)$");
    private static readonly Regex Ip = new(@"(?<![\d.])\d{1,3}(\.\d{1,3}){3}(?![\d.])");

    private static List<ClientIssue> Issues(ScanData s, int maxRank, bool ownDevices)
    {
        var own = ownDevices ? new HashSet<string>() : s.Hosts.Where(IsOwn).Select(h => h.Ip).ToHashSet();
        var perDevice = s.Hosts.Where(h => !h.IsScanner && !own.Contains(h.Ip)).SelectMany(h => h.Audit.Select(f => (Host: (HostInfo?)h, F: f))).ToList();
        var network = s.Security.Network.Where(f => ownDevices || !f.Id.StartsWith("vpn_overlay")).Select(f => (Host: (HostInfo?)null, F: f)).ToList();
        var covered = perDevice.Concat(network).Select(x => x.F.Id).ToHashSet();

        var all = perDevice.Concat(network).ToList();
        foreach (var f in s.Findings)
        {
            var ids = ClientAdvice.Ids(f);
            if (ids.Any(covered.Contains)) continue;
            // its details are a list of addresses: take out the ones that are not the customer's
            var parts = f.Evidence.Split(", ").ToList();
            var keep = parts.Where(p => !Ip.Matches(p).Any(m => own.Contains(m.Value))).ToList();
            if (keep.Count == 0) continue;
            var title = HostCount.Replace(f.Title, "");
            var on = keep.Select(p => s.Hosts.FirstOrDefault(h => h.Ip == p.Split(' ')[0])).ToList();
            if (on.All(h => h is not null))
                foreach (var h in on) all.Add((h, new Finding { Id = ids.FirstOrDefault() ?? "", Severity = f.Severity, Title = title }));
            else all.Add((null, new Finding { Id = ids.FirstOrDefault() ?? "", Severity = f.Severity, Title = title, Evidence = string.Join(", ", keep) }));
        }

        return all.Where(x => Finding.Rank(x.F.Severity) <= maxRank).GroupBy(x => (x.F.Severity, x.F.Title)).Select(g =>
        {
            var f = g.First().F;
            var evidence = g.Select(x => x.F.Evidence.Trim()).Where(e => e.Length > 0).Distinct().ToList();
            var action = ClientAdvice.For(f);
            return new ClientIssue
            {
                Severity = f.Severity, Title = f.Title, Category = f.Category, Why = Quotes(f.Why), Fix = Quotes(f.Fix),
                // a rule this version does not know yet: the first sentence of the technician's text is better than nothing
                Action = action.Length > 0 ? action : f.Fix.Length > 0 ? Quotes(FirstSentence(f.Fix)) : "Check this point and decide what to do: " + f.Title,
                Evidence = evidence.Count == 0 ? "" : (evidence.Count > 1 ? "for example: " : "") + Quotes(evidence[0]),
                Devices = g.Where(x => x.Host is not null).Select(x => ReportBuilder.Label(x.Host!)).Distinct().ToList(),
            };
        }).OrderBy(i => Finding.Rank(i.Severity)).ThenByDescending(i => i.Devices.Count).ThenBy(i => i.Title, StringComparer.Ordinal).ToList();
    }

    private static string FirstSentence(string s)
    {
        var line = s.Split('\n')[0];
        var m = Regex.Match(line, @"^.{20,}?[.](?=\s|$)");
        return m.Success ? m.Value : line;
    }

    /// <summary>`command` → “command”</summary>
    private static string Quotes(string s) => Regex.Replace(s, "`([^`\n]*)`", "“$1”");

    private static string Progress(ClientReportOptions o, List<ClientIssue> now, int maxRank)
    {
        // only like with like: a quick scan finds less than a deep one, and that is not an improvement
        if (o.Baseline is not { } b || b.Remote || o.Scan.Remote || !b.Security.Present || !o.Scan.Security.Present || b.Profile != o.Scan.Profile) return "";
        var before = ClientReportBuilder.Issues(b, maxRank, o.OwnDevices).Select(i => i.Key).ToHashSet();
        var after = now.Select(i => i.Key).ToHashSet();
        int gone = before.Count(k => !after.Contains(k)), fresh = after.Count(k => !before.Contains(k));
        int x = b.Security.Score, y = o.Scan.Security.Score;
        var score = x == y ? $"the security score stayed at {y}" : $"the security score went from {x} to {y}";
        static string Issues(int n, string how) => n == 0 ? $"No issue is {how}." : n == 1 ? $"1 issue is {how}." : $"{n} issues are {how}.";
        return $"Since the scan of {Day(b)}, {score} out of 100. {Issues(gone, "no longer found")} {Issues(fresh, "new")}";
    }

    public static string Day(ScanData s) => s.StartedAt?.ToString("d MMMM yyyy", CultureInfo.InvariantCulture) ?? s.Started;

    // ------------------------------------------------------------------ map

    /// <summary>Below this scale the device names on the map get too small to read on paper.</summary>
    private const double MinScale = 0.36;
    public static readonly Size Landscape = new(770, 400), Portrait = new(523, 620);
    public static double FitScale(Size s) => Math.Max(Fit(s, Landscape), Fit(s, Portrait));
    public static double Fit(Size s, Size box) => Math.Min(1, Math.Min(box.Width / s.Width, box.Height / s.Height));

    /// <summary>Records the map the Topology page shows for this scan, arranged as the user left it. UI thread only.</summary>
    public static ClientMap? RecordMap(ScanData s, string siteFolder, bool ownDevices)
    {
        var m = NewMap(s, siteFolder, ownDevices);
        if (m.Nodes.Count(n => n != m.Root) == 0) return null;
        var file = MapLayoutFile.Load(siteFolder);
        var placed = file.Apply("cables/" + file.Arrange, m);
        if (placed.Count > 0) ForceLayout.PlaceNew(m, placed); else Arrange(m, file.Arrange);

        bool simplified = false;
        if (FitScale(NetMapPainter.BoundsOf(m).Size) < MinScale)
        {
            var ends = m.Nodes.Where(n => !n.IsInfra && n != m.Root && n.Parent is not null && !m.Children(n).Any()).ToList();
            if (ends.Count > 0 && m.Nodes.Count - ends.Count > 1)
            {
                foreach (var g in ends.GroupBy(n => n.Parent!)) g.Key.Sub = g.Count() == 1 ? "+ 1 device" : $"+ {g.Count()} devices";
                var set = ends.ToHashSet();
                m.Remove(set.Contains);
                Arrange(m, "tree");
                var tree = FitScale(NetMapPainter.BoundsOf(m).Size);
                Arrange(m, "force");
                if (tree > FitScale(NetMapPainter.BoundsOf(m).Size)) Arrange(m, "tree");
                simplified = true;
            }
        }
        var o = new MapExporter.Options("", "", true, "", "", !simplified, !simplified);
        var (size, draw) = MapExporter.MapOnly(m, o);
        var (legendSize, legend) = MapExporter.LegendOnly(m, o, 900);
        return new ClientMap(SkiaMapCanvas.Record(size, draw), size, SkiaMapCanvas.Record(legendSize, legend), legendSize, simplified);
    }

    private static void Arrange(NetMap m, string how) { if (how == "tree") m.Layout(); else ForceLayout.Run(m); }

    private static NetMap NewMap(ScanData s, string siteFolder, bool ownDevices)
    {
        var m = NetMap.Build(s, NetMap.RackFor(s, siteFolder), siteFolder.Length > 0 ? RackLayout.Load(System.IO.Path.Combine(siteFolder, "netrecon_rack_layout.json")) : null);
        if (!ownDevices) m.Remove(n => n.Scanner || n.Glyph == Glyph.Vpn || n.Host is { } h && IsOwn(h));
        foreach (var n in m.Nodes) n.Scanner = false;      // no "YOU" on a customer's map
        return m;
    }
}
