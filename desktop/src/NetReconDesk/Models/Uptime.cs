using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace NetReconDesk.Models;

/// <summary>One device of a site with its availability per day.</summary>
public sealed class UptimeDevice
{
    public string Mac { get; set; } = "";
    public List<string> Ips { get; set; } = new();
    public string Name { get; set; } = "";
    public string Type { get; set; } = "";
    public string TypeLabel { get; set; } = "";
    public string Subnet { get; set; } = "";
    /// <summary>Last seen by a remote read or by a scan from this PC: only the same kind of scan can miss it.</summary>
    public bool Remote { get; set; }

    public bool Online { get; set; }
    /// <summary>First scan of the present state (online or offline) and how many scans in a row said so.</summary>
    public DateTime Since { get; set; }
    public int InRow { get; set; }
    public DateTime LastSeen { get; set; }
    /// <summary>Last scan that could tell whether the device is there.</summary>
    public DateTime LastCheck { get; set; }
    /// <summary>"2026-12-26" → [seconds online, seconds known, scans, times it went offline]</summary>
    public Dictionary<string, int[]> Days { get; set; } = new();

    [JsonIgnore] public string Ip => Ips.FirstOrDefault() ?? "";
    [JsonIgnore] public string Label => Name.Length > 0 ? Name : Ip.Length > 0 ? Ip : Mac;
}

/// <summary>&lt;site&gt;\uptime.json</summary>
public sealed class UptimeFile
{
    public int Version { get; set; } = 1;
    public DateTime? LastScan { get; set; }
    public bool LastRemote { get; set; }
    public List<UptimeDevice> Devices { get; set; } = new();
}

/// <summary>One day of the bar strip. Known = 0: no scan could tell.</summary>
public sealed record UptimeDay(DateTime Date, double Up, double Known, int Scans, int Drops);

/// <summary>Availability over the last N days, today included.</summary>
public sealed record UptimeWindow(int Days, double Up, double Known, int Scans, int Drops)
{
    public double? Percent => Known > 0 ? 100 * Up / Known : null;
    public string Text => UptimeTracker.Percent(Percent);
    public string Title => $"{Days} days";
    public string Coverage => Known > 0 ? $"{UptimeTracker.Span(TimeSpan.FromSeconds(Known))} known" : "no data yet";
}

/// <summary>What the pages show for a device. A copy, so it can be read while a new scan is worked in.</summary>
public sealed class UptimeInfo
{
    public static readonly int[] Periods = { 7, 30, 90 };

    public string Label { get; init; } = "";
    public string Ip { get; init; } = "";
    public string Type { get; init; } = "";
    public string TypeLabel { get; init; } = "";
    public bool Online { get; init; }
    public DateTime LastSeen { get; init; }
    public string StatusText { get; init; } = "";
    public List<UptimeWindow> Windows { get; init; } = new();
    /// <summary>The last 90 days, oldest first, today last.</summary>
    public List<UptimeDay> Days { get; init; } = new();

    public UptimeWindow Window(int days) => Windows.First(w => w.Days == days);
    public string Summary => string.Join("  ·  ", Windows.Select(w => $"{w.Text} ({w.Days} d)"));
    /// <summary>PCs and phones are switched off by people; a low number is only worth a colour on gear that should always run.</summary>
    public bool ShouldAlwaysRun => AlertDetector.OfflineSeverity(Type) != "low";
}

/// <summary>
/// Turns scans into availability. A scan only sees one moment, so it stands for the time around it: half way to the scan
/// before and after, at most <see cref="Reach"/> each way. Time further away from any scan is unknown and counts neither way.
/// </summary>
public static class UptimeTracker
{
    public const int KeepDays = 90;
    public static readonly TimeSpan Reach = TimeSpan.FromHours(12);

    /// <param name="partial">The scan was stopped or a login failed: what is missing in it says nothing.</param>
    /// <param name="fromDisk">An old scan: nobody knows any more whether it was stopped, so a nearly empty network says nothing.</param>
    public static void Process(UptimeFile f, ScanData scan, bool partial, bool fromDisk)
    {
        if (scan.StartedAt is not { } when || when <= f.LastScan) return;
        f.LastScan = when;
        f.LastRemote = scan.Remote;

        DeviceIdentity.ForgetGhosts(f.Devices, scan, d => d.Mac, d => d.Ips);
        HashSet<UptimeDevice> seen = new(), scanner = new();
        foreach (var h in scan.Hosts.Where(h => !h.IsVpnPeer && AlertDetector.Heard(h) && (h.Ip.Length > 0 || h.Mac.Length > 0)))
        {
            var d = Find(f, h);
            // the PC that scans is always there while it scans, that is no measurement
            if (h.IsScanner) { if (d is not null) scanner.Add(d); continue; }
            if (d is null) f.Devices.Add(d = new UptimeDevice());
            var first = seen.Add(d);
            if (h.Mac.Length > 0) d.Mac = h.Mac.ToLowerInvariant();
            if (first) { d.Ips = new(); d.Subnet = AlertDetector.SubnetOf(h); }
            if (h.Ip.Length > 0 && !d.Ips.Contains(h.Ip)) d.Ips.Add(h.Ip);
            if (h.Name.Length > 0) d.Name = h.Name;
            if (d.Type is "" or "switch" || h.Type is not ("" or "unknown")) { d.Type = h.Type; d.TypeLabel = h.TypeLabel; }
            d.Remote = scan.Remote;
        }
        foreach (var d in seen) Check(d, when, true);

        if (!partial && scan.Profile != "passive-only")
        {
            var local = J.Strs((scan.Raw["local"] as JsonObject)?["networks"]).ToHashSet();
            foreach (var net in f.Devices.Where(d => d.Remote == scan.Remote && !scanner.Contains(d) && scan.Subnets.Contains(d.Subnet)).GroupBy(d => d.Subnet).ToList())
            {
                // nobody at all: this PC was cut off itself, or the network was not part of the scan
                if (!net.Any(seen.Contains)) continue;
                var were = net.Where(d => d.Online).ToList();
                var gone = were.Count(d => !seen.Contains(d));
                if (were.Count > 2 && gone >= 0.7 * were.Count && !scan.Remote && (fromDisk || !local.Contains(net.Key))) continue;
                foreach (var d in net.Where(d => !seen.Contains(d))) Check(d, when, false);
            }
        }
        Trim(f, when);
    }

    /// <summary>By MAC; by IP only when one side has no MAC, because DHCP hands an address to another device later.</summary>
    public static UptimeDevice? Find(UptimeFile f, HostInfo h)
    {
        var mac = h.Mac.ToLowerInvariant();
        return (mac.Length > 0 ? f.Devices.FirstOrDefault(d => d.Mac == mac) : null)
            ?? f.Devices.Where(d => h.Ip.Length > 0 && d.Ips.Contains(h.Ip) && (mac.Length == 0 || d.Mac.Length == 0)).OrderByDescending(d => d.LastSeen).FirstOrDefault();
    }

    private static void Check(UptimeDevice d, DateTime when, bool online)
    {
        var known = d.InRow > 0;
        if (known)
        {
            var half = (when - d.LastCheck) / 2;
            if (half > Reach) half = Reach;
            Add(d, d.LastCheck, d.LastCheck + half, d.Online);
            Add(d, when - half, when, online);
        }
        var day = Day(d, when);
        day[2]++;
        if (known && d.Online && !online) day[3]++;
        if (!known || d.Online != online) { d.Online = online; d.Since = when; d.InRow = 0; }
        d.InRow++;
        d.LastCheck = when;
        if (online) d.LastSeen = when;
    }

    private static void Add(UptimeDevice d, DateTime from, DateTime to, bool online)
    {
        while (from < to)
        {
            var end = from.Date.AddDays(1) < to ? from.Date.AddDays(1) : to;
            var sec = (int)Math.Round((end - from).TotalSeconds);
            var day = Day(d, from);
            day[1] += sec;
            if (online) day[0] += sec;
            from = end;
        }
    }

    private static string Key(DateTime t) => t.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static int[] Day(UptimeDevice d, DateTime t)
    {
        if (!d.Days.TryGetValue(Key(t), out var day) || day.Length < 4) d.Days[Key(t)] = day = new int[4];
        return day;
    }

    private static void Trim(UptimeFile f, DateTime when)
    {
        var oldest = when.Date.AddDays(-KeepDays);
        f.Devices.RemoveAll(d => d.LastSeen < oldest);
        var key = Key(oldest);
        foreach (var d in f.Devices)
            foreach (var k in d.Days.Keys.Where(k => string.CompareOrdinal(k, key) < 0).ToList()) d.Days.Remove(k);
    }

    // ------------------------------------------------------------------ for the pages

    public static UptimeInfo Info(UptimeDevice d, DateTime now)
    {
        var days = Enumerable.Range(0, KeepDays).Select(i => now.Date.AddDays(i - KeepDays + 1))
            .Select(t => d.Days.TryGetValue(Key(t), out var x) && x.Length >= 4 ? new UptimeDay(t, x[0], x[1], x[2], x[3]) : new UptimeDay(t, 0, 0, 0, 0)).ToList();
        return new UptimeInfo
        {
            Label = d.Label, Ip = d.Ip, Type = d.Type, TypeLabel = d.TypeLabel, Online = d.Online, LastSeen = d.LastSeen, Days = days,
            Windows = UptimeInfo.Periods.Select(n =>
            {
                var w = days.TakeLast(n).ToList();
                return new UptimeWindow(n, w.Sum(x => x.Up), w.Sum(x => x.Known), w.Sum(x => x.Scans), w.Sum(x => x.Drops));
            }).ToList(),
            StatusText = Status(d),
        };
    }

    private static string Status(UptimeDevice d)
    {
        if (!d.Online) return $"Offline since the scan of {d.Since:dd.MM.yyyy HH:mm} ({(d.InRow == 1 ? "1 scan" : d.InRow + " scans")} missed). Last answered {d.LastSeen:dd.MM.yyyy HH:mm}.";
        return d.InRow == 1 ? $"Online in the scan of {d.Since:dd.MM.yyyy HH:mm}."
            : $"Online for {Span(d.LastCheck - d.Since)}: answered all {d.InRow} scans since {d.Since:dd.MM.yyyy HH:mm}.";
    }

    /// <summary>Rounded down, so 100% always means "never missed".</summary>
    public static string Percent(double? p) => p switch
    {
        null => "–",
        >= 100 => "100%",
        > 0 and < 0.1 => "<0.1%",
        _ => (Math.Floor(p.Value * 10 + 1e-9) / 10).ToString("0.0", CultureInfo.CurrentCulture) + "%",
    };

    public static string Span(TimeSpan t) =>
        t.TotalDays >= 1 ? $"{(int)t.TotalDays} d" + (t.Hours > 0 ? $" {t.Hours} h" : "")
        : t.TotalHours >= 1 ? $"{t.Hours} h" + (t.Minutes > 0 ? $" {t.Minutes} min" : "")
        : $"{Math.Max(1, (int)t.TotalMinutes)} min";
}
