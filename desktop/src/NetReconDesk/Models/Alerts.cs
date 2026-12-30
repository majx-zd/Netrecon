using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace NetReconDesk.Models;

public sealed class Alert
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    /// <summary>Time of the scan that showed it.</summary>
    public DateTime When { get; set; }
    public string Kind { get; set; } = "";            // offline, new-device, security
    public string Severity { get; set; } = "info";    // critical/high/medium/low/info
    public string Title { get; set; } = "";
    public string Detail { get; set; } = "";
    /// <summary>A security level that went down.</summary>
    public bool Positive { get; set; }
    /// <summary>KnownDevice.Id of every device the alert is about (AlertDetector.NetworkSubject for the network itself).</summary>
    public List<string> Devices { get; set; } = new();
    /// <summary>Offline alerts: the devices that have not come back yet.</summary>
    public List<string> Missing { get; set; } = new();
    public DateTime? BackAt { get; set; }
    /// <summary>Security alerts: scan depth and what changed, so quick and standard scans don't report the same thing twice.</summary>
    public string Profile { get; set; } = "";
    public string Fingerprint { get; set; } = "";

    public DateTime? AcknowledgedAt { get; set; }
    public DateTime? DismissedAt { get; set; }
    [JsonIgnore] public bool Unread => AcknowledgedAt is null && DismissedAt is null;
}

/// <summary>A device seen at the site at least once. Remembered so a laptop that comes back is not "new" again.</summary>
public sealed class KnownDevice
{
    public string Id { get; set; } = "";
    public string Mac { get; set; } = "";
    public List<string> Ips { get; set; } = new();
    public string Name { get; set; } = "";
    public string Type { get; set; } = "";
    public string TypeLabel { get; set; } = "";
    public string Vendor { get; set; } = "";
    public string Subnet { get; set; } = "";
    public DateTime LastSeen { get; set; }
    public bool Online { get; set; }
    /// <summary>Last seen by reading the router (Remote site) or by a scan from this PC: only the same kind of scan can miss it.</summary>
    public bool Remote { get; set; }
    /// <summary>The PC the scan ran on. It travels, so it never raises an alert.</summary>
    public bool Scanner { get; set; }

    [JsonIgnore] public string Ip => Ips.FirstOrDefault() ?? "";
    [JsonIgnore] public string Label => Name.Length > 0 && Name != Ip ? $"{Name} ({Ip})" : Ip.Length > 0 ? Ip : Mac;
}

public sealed class FindingState
{
    public string Severity { get; set; } = "";
    public string Title { get; set; } = "";
}

/// <summary>Result of the last security audit of one scan depth.</summary>
public sealed class AuditState
{
    public string Engine { get; set; } = "";
    /// <summary>device id → finding → level</summary>
    public Dictionary<string, Dictionary<string, FindingState>> Subjects { get; set; } = new();
}

/// <summary>&lt;site&gt;\alerts.json: the alerts of the site and what it looked like at the last scan.</summary>
public sealed class AlertFile
{
    public int Version { get; set; } = 1;
    public DateTime? LastScan { get; set; }
    public int NextDevice { get; set; } = 1;
    public List<Alert> Alerts { get; set; } = new();
    public List<KnownDevice> Devices { get; set; } = new();
    public List<string> Subnets { get; set; } = new();
    public Dictionary<string, AuditState> Audits { get; set; } = new();
}

/// <summary>
/// Turns a new scan into alerts by comparing it with what is known about the site: a device stopped answering, a device was
/// never seen before, the security level of a device or of the network changed. Anything the scan cannot tell (stopped early,
/// passive only, network not scanned, no audit) raises nothing.
/// </summary>
public static class AlertDetector
{
    public const string NetworkSubject = "network";
    private const int MaxAlerts = 500, ManyNew = 10, ManyOffline = 5, ManyRoaming = 3;

    // these sources name an address without the device having answered now
    private static readonly HashSet<string> Hearsay = new(StringComparer.OrdinalIgnoreCase)
        { "arp-cache", "traceroute", "ad-srv", "rdns", "dhcp-server", "DHCP lease" };

    internal static bool Heard(HostInfo h) => h.Sources.Count == 0 || h.IsScanner || h.Sources.Any(s => !Hearsay.Contains(s));

    /// <param name="partial">The scan was stopped or a login failed: what is missing in it says nothing.</param>
    /// <param name="silent">Only learn the scan, raise nothing (first scan of a site).</param>
    public static List<Alert> Process(AlertFile f, ScanData scan, bool partial, bool silent)
    {
        var when = scan.StartedAt ?? DateTime.Now;
        var raised = new List<Alert>();
        var seen = new HashSet<string>();
        var fresh = new List<(KnownDevice dev, HostInfo host)>();
        var match = new List<(KnownDevice dev, HostInfo host)>();
        var knownNets = f.Subnets.ToHashSet();
        var ghosts = DeviceIdentity.ForgetGhosts(f.Devices, scan, d => d.Mac, d => d.Ips);

        // ---- who is there
        foreach (var h in scan.Hosts.Where(h => !h.IsVpnPeer && Heard(h) && (h.Ip.Length > 0 || h.Mac.Length > 0)))
        {
            var mac = h.Mac.ToLowerInvariant();
            var dev = mac.Length > 0 ? f.Devices.FirstOrDefault(d => d.Mac == mac) : null;
            dev ??= f.Devices.Where(d => h.Ip.Length > 0 && d.Ips.Contains(h.Ip) && (mac.Length == 0 || d.Mac.Length == 0))
                             .OrderByDescending(d => d.LastSeen).FirstOrDefault();
            if (dev is null)
            {
                dev = new KnownDevice { Id = "d" + f.NextDevice++ };
                f.Devices.Add(dev);
                fresh.Add((dev, h));
            }
            var first = seen.Add(dev.Id);
            if (mac.Length > 0) dev.Mac = mac;
            if (first && h.Ip.Length > 0) dev.Ips = new() { h.Ip };
            else if (h.Ip.Length > 0 && !dev.Ips.Contains(h.Ip)) dev.Ips.Add(h.Ip);
            if (h.Name.Length > 0) dev.Name = h.Name;
            if (dev.Type is "" or "switch" || h.Type is not ("" or "unknown")) { dev.Type = h.Type; dev.TypeLabel = h.TypeLabel; }
            if (h.VendorModel.Length > 0) dev.Vendor = h.VendorModel;
            if (first) dev.Subnet = SubnetOf(h);
            if (first) dev.Scanner = h.IsScanner; else dev.Scanner |= h.IsScanner;
            dev.LastSeen = when;
            dev.Online = true;
            dev.Remote = scan.Remote;
            match.Add((dev, h));
        }
        foreach (var m in match) if (!f.Subnets.Contains(SubnetOf(m.host))) f.Subnets.Add(SubnetOf(m.host));

        // ---- back online
        foreach (var a in f.Alerts.Where(a => a.Kind == "offline" && a.BackAt is null))
            if (a.Missing.RemoveAll(seen.Contains) > 0 && a.Missing.Count == 0) a.BackAt = when;

        if (!silent) NewDevices(fresh.Where(x => !ghosts.Contains(x.host.Ip)).ToList(), knownNets, when, raised);
        if (!partial && scan.Profile != "passive-only") Offline(f, scan, seen, when, silent, raised);
        if (!partial && !scan.Remote && scan.Security.Present) Security(f, scan, match, fresh.Select(x => x.dev.Id).ToHashSet(), when, silent, raised);

        if (f.LastScan is null || when > f.LastScan) f.LastScan = when;
        raised = raised.OrderBy(a => Finding.Rank(a.Severity)).ToList();
        f.Alerts.InsertRange(0, raised);
        Trim(f);
        return raised;
    }

    internal static string SubnetOf(HostInfo h)
    {
        if (h.Subnet.Length > 0) return h.Subnet;
        var p = h.Ip.Split('.');
        return p.Length == 4 ? $"{p[0]}.{p[1]}.{p[2]}.0/24" : "";
    }

    private static string Join(params string[] parts) => string.Join("  ·  ", parts.Where(s => s.Length > 0));
    private static string Describe(KnownDevice d) => Join(d.TypeLabel, d.Vendor, string.Join(", ", d.Ips), d.Mac);
    private static string Names(IEnumerable<KnownDevice> devs)
    {
        var all = devs.OrderBy(d => ScanData.IpKey(d.Ip)).ToList();
        return string.Join("\n", all.Take(30).Select(d => Join(d.Label, d.TypeLabel))) + (all.Count > 30 ? $"\n… and {all.Count - 30} more" : "");
    }

    // ------------------------------------------------------------------ new device

    private static void NewDevices(List<(KnownDevice dev, HostInfo host)> fresh, HashSet<string> knownNets, DateTime when, List<Alert> raised)
    {
        foreach (var net in fresh.Where(x => !x.dev.Scanner).GroupBy(x => x.dev.Subnet))
        {
            var list = net.ToList();
            var newNet = !knownNets.Contains(net.Key);
            // a network scanned for the first time, or a crowd: one alert with the list
            if (list.Count > (newNet ? 2 : ManyNew))
            {
                raised.Add(new Alert
                {
                    Kind = "new-device", When = when, Severity = Worse(newNet ? "low" : "medium", list.Select(x => x.host.WorstSeverity)),
                    Title = newNet ? $"New network {net.Key} with {list.Count} devices" : $"{list.Count} new devices on {net.Key}",
                    Detail = Names(list.Select(x => x.dev)), Devices = list.Select(x => x.dev.Id).ToList(),
                });
                continue;
            }
            foreach (var (dev, h) in list)
            {
                var bad = h.Audit.Where(a => a.Severity is "critical" or "high" or "medium").Select(a => $"{a.Title} ({a.Severity})").ToList();
                var randomMac = RandomMac(dev.Mac) && h.VirtualKind.Length == 0;
                raised.Add(new Alert
                {
                    Kind = "new-device", When = when, Severity = Worse(randomMac && (dev.Type is "mobile" or "unknown" or "") ? "low" : "medium", new[] { h.WorstSeverity }),
                    Title = "New device: " + dev.Label,
                    Detail = Join(Describe(dev), h.Ports.Count > 0 ? "open ports " + h.PortSummary : "no open ports found")
                             + (randomMac ? "\nUses a random network address, as phones do. It may be a device you already know." : "")
                             + (bad.Count > 0 ? "\n" + string.Join("\n", bad) : ""),
                    Devices = { dev.Id },
                });
            }
        }
    }

    /// <summary>Locally administered address: phones and laptops with "private Wi-Fi address" make up a new one.</summary>
    internal static bool RandomMac(string mac) => mac.Length > 1 && (mac[1] is '2' or '6' or 'a' or 'e');

    // ------------------------------------------------------------------ offline

    /// <summary>high = the network depends on it, medium = should always be on, low = comes and goes with people.</summary>
    public static string OfflineSeverity(string type) => type switch
    {
        "router" or "firewall" or "switch" or "access-point" or "nas" or "hypervisor" or "server" or "windows-server" or "domain-controller" or "ups/pdu" => "high",
        "camera/nvr" or "printer" or "voip" or "iot" or "linux" or "bmc/oob" => "medium",
        _ => "low",
    };

    private static void Offline(AlertFile f, ScanData scan, HashSet<string> seen, DateTime when, bool silent, List<Alert> raised)
    {
        var local = J.Strs((scan.Raw["local"] as JsonObject)?["networks"]).ToHashSet();
        foreach (var net in f.Devices.Where(d => d.Online && d.Remote == scan.Remote).GroupBy(d => d.Subnet).ToList())
        {
            if (!scan.Subnets.Contains(net.Key)) continue;                      // not scanned this time
            var gone = net.Where(d => !seen.Contains(d.Id)).ToList();
            if (gone.Count == 0) continue;
            var most = gone.Count > ManyOffline && gone.Count >= 0.7 * net.Count();
            // behind a router and nearly nobody there: most likely the range was not part of this scan
            if (net.Count() > 2 && gone.Count >= 0.7 * net.Count() && !scan.Remote && !local.Contains(net.Key)) continue;
            foreach (var d in gone) d.Online = false;
            gone.RemoveAll(d => d.Scanner);
            if (silent || gone.Count == 0) continue;

            if (most)
            {
                raised.Add(Off(gone, "high", $"{gone.Count} devices on {net.Key} went offline", "Most of this network did not answer. Check its switch, or whether this PC was connected to the right network.\n" + Names(gone)));
                continue;
            }
            var roaming = gone.Where(d => OfflineSeverity(d.Type) == "low").ToList();
            if (roaming.Count > ManyRoaming)
            {
                raised.Add(Off(roaming, "low", $"{roaming.Count} PCs, phones and other devices went offline on {net.Key}", Names(roaming)));
                gone.RemoveAll(roaming.Contains);
            }
            foreach (var d in gone)
                raised.Add(Off(new() { d }, OfflineSeverity(d.Type), "Offline: " + d.Label, Join(Describe(d), $"last seen {d.LastSeen:dd.MM.yyyy HH:mm}")));
        }

        Alert Off(List<KnownDevice> devs, string sev, string title, string detail) => new()
        {
            Kind = "offline", When = when, Severity = sev, Title = title, Detail = detail,
            Devices = devs.Select(d => d.Id).ToList(), Missing = devs.Select(d => d.Id).ToList(),
        };
    }

    // ------------------------------------------------------------------ security

    private static void Security(AlertFile f, ScanData scan, List<(KnownDevice dev, HostInfo host)> match, HashSet<string> fresh, DateTime when, bool silent, List<Alert> raised)
    {
        var now = new Dictionary<string, Dictionary<string, FindingState>> { [NetworkSubject] = Map(scan.Security.Network) };
        var names = new Dictionary<string, string> { [NetworkSubject] = "Network" };
        foreach (var g in match.GroupBy(m => m.dev.Id))
        {
            now[g.Key] = Map(g.SelectMany(m => m.host.Audit));
            names[g.Key] = g.First().dev.Label;
        }

        // a quick scan sees fewer ports than a standard one, so each depth is compared with its own last audit
        var known = f.Audits.TryGetValue(scan.Profile, out var last);
        last ??= new AuditState();
        // a new engine version brings new checks: learn them, they are no change at the site
        if (known && last.Engine == scan.EngineVersion && !silent)
            foreach (var (id, after) in now)
            {
                if (fresh.Contains(id)) continue;                               // its findings are in the new-device alert
                var before = last.Subjects.GetValueOrDefault(id) ?? new();
                if (Change(id, names[id], before, after, scan.Profile, when) is not { } a) continue;
                var prev = f.Alerts.FirstOrDefault(x => x.Kind == "security" && x.Devices.Contains(id));
                if (prev is not null && prev.Profile != a.Profile && prev.Fingerprint == a.Fingerprint) continue;
                raised.Add(a);
            }
        last.Engine = scan.EngineVersion;
        foreach (var (id, after) in now) last.Subjects[id] = after;
        f.Audits[scan.Profile] = last;
    }

    internal static Dictionary<string, FindingState> Map(IEnumerable<Finding> list) =>
        list.Where(x => x.Severity is not ("info" or "")).GroupBy(x => x.Id + "|" + x.Title)
            .ToDictionary(g => g.Key, g => g.OrderBy(x => Finding.Rank(x.Severity)).Select(x => new FindingState { Severity = x.Severity, Title = x.Title }).First());

    private static string Worst(IEnumerable<FindingState> s) => s.Select(x => x.Severity).OrderBy(Finding.Rank).FirstOrDefault() ?? "none";
    private static string Worse(string sev, IEnumerable<string> others) => others.Where(s => s.Length > 0).Append(sev).OrderBy(Finding.Rank).First();

    private static Alert? Change(string id, string name, Dictionary<string, FindingState> before, Dictionary<string, FindingState> after, string profile, DateTime when)
    {
        var added = after.Where(x => !before.ContainsKey(x.Key)).Select(x => x.Value).OrderBy(x => Finding.Rank(x.Severity)).ToList();
        var moved = after.Where(x => before.TryGetValue(x.Key, out var b) && b.Severity != x.Value.Severity).Select(x => (now: x.Value, was: before[x.Key].Severity)).ToList();
        var cleared = before.Where(x => !after.ContainsKey(x.Key)).Select(x => x.Value).ToList();
        var up = added.Concat(moved.Where(m => Finding.Rank(m.now.Severity) < Finding.Rank(m.was)).Select(m => m.now)).ToList();
        string was = Worst(before.Values), now = Worst(after.Values);
        var fell = Finding.Rank(now) > Finding.Rank(was) || (now == "none" && was != "none");
        if (up.Count == 0 && moved.Count == 0 && !fell) return null;             // the level stays, a lesser finding went away

        var lines = added.Select(x => $"New: {x.Title} ({x.Severity})")
            .Concat(moved.Select(m => $"{m.now.Title}: {m.was} → {m.now.Severity}"))
            .Concat(cleared.Select(x => $"No longer found: {x.Title} ({x.Severity})")).ToList();
        return new Alert
        {
            Kind = "security", When = when, Profile = profile, Devices = { id }, Positive = up.Count == 0,
            Severity = up.Count == 0 ? "info" : Worst(up),
            Title = was != now ? $"{name}: security level {was} → {now}"
                  : added.Count > 0 ? $"{name}: {(added.Count == 1 ? "new finding" : added.Count + " new findings")}, level stays {now}"
                  : $"{name}: a finding changed its level",
            Detail = string.Join("\n", lines),
            Fingerprint = string.Join("\n", lines.OrderBy(x => x, StringComparer.Ordinal)),
        };
    }

    private static void Trim(AlertFile f)
    {
        if (f.Alerts.Count <= MaxAlerts) return;
        var drop = f.Alerts.OrderBy(a => a.DismissedAt is not null ? 0 : a.AcknowledgedAt is not null ? 1 : 2).ThenBy(a => a.When)
                           .Take(f.Alerts.Count - MaxAlerts).ToHashSet();
        f.Alerts.RemoveAll(drop.Contains);
    }
}
