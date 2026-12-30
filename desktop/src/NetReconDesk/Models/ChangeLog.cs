using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace NetReconDesk.Models;

/// <summary>One line of the change timeline.</summary>
public sealed class ChangeEvent
{
    /// <summary>When it was noticed: time of the scan, the device login or the config backup.</summary>
    public DateTime When { get; set; }
    /// <summary>The reading it was compared with. The change happened between the two.</summary>
    public DateTime? Since { get; set; }
    /// <summary>new-device, offline, online, ip, link-down, link-up, services, config, security.</summary>
    public string Kind { get; set; } = "";
    public string Severity { get; set; } = "info";
    /// <summary>A change for the better: device is back, finding fixed.</summary>
    public bool Positive { get; set; }
    public string Title { get; set; } = "";
    public string Detail { get; set; } = "";
    /// <summary>What noticed it, for the heading ("Scan (standard), 24 devices").</summary>
    public string Source { get; set; } = "";
    /// <summary>LogDevice.Id of the devices it is about, ChangeDetector.Network for the network itself.</summary>
    public List<string> Devices { get; set; } = new();
    /// <summary>Config backup file, to open the comparison.</summary>
    [JsonIgnore] public string ConfigFile { get; set; } = "";
}

/// <summary>A device of the site as the last scans saw it.</summary>
public sealed class LogDevice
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
    /// <summary>Last seen by reading the router, not by a scan from this PC: only the same kind of scan can miss it.</summary>
    public bool Remote { get; set; }
    public bool Scanner { get; set; }
    /// <summary>Scan depth → open ports at the last scan of that depth.</summary>
    public Dictionary<string, PortsSeen> Services { get; set; } = new();

    [JsonIgnore] public string Ip => Ips.FirstOrDefault() ?? "";
    [JsonIgnore] public string Label => Name.Length > 0 && Name != Ip ? (Ip.Length > 0 ? $"{Name} ({Ip})" : Name) : Ip.Length > 0 ? Ip : Mac;
}

public sealed class PortsSeen
{
    public DateTime When { get; set; }
    public List<int> Ports { get; set; } = new();
}

/// <summary>Result of the last security audit of one scan depth.</summary>
public sealed class AuditSeen
{
    public DateTime When { get; set; }
    public string Engine { get; set; } = "";
    public int Score { get; set; }
    public string Grade { get; set; } = "";
    /// <summary>device id → finding → level</summary>
    public Dictionary<string, Dictionary<string, FindingState>> Subjects { get; set; } = new();
}

/// <summary>&lt;site&gt;\change_log.json: the changes found so far and what the next scan is compared with.</summary>
public sealed class ChangeLogFile
{
    public const int CurrentVersion = 1;
    public int Version { get; set; } = CurrentVersion;
    /// <summary>Scan folder name → scan time, for every scan already compared.</summary>
    public Dictionary<string, DateTime> Scans { get; set; } = new();
    /// <summary>Scans that were stopped or could not read every login: what is missing in them says nothing.</summary>
    public List<string> Partial { get; set; } = new();
    /// <summary>Scans older than the timeline that could not be sorted in, because scans of it were deleted.</summary>
    public int LeftOut { get; set; }
    public DateTime? FirstScan { get; set; }
    public DateTime? LastScan { get; set; }
    public int NextDevice { get; set; } = 1;
    public List<LogDevice> Devices { get; set; } = new();
    public List<string> Subnets { get; set; } = new();
    public Dictionary<string, AuditSeen> Audits { get; set; } = new();
    public List<ChangeEvent> Events { get; set; } = new();
}

/// <summary>
/// Compares each scan with what the scans before it showed. The same caution as AlertDetector: a network that was not scanned, a
/// stopped scan or a scan without audit is not a change, and port lists and audits are only compared between scans of the same depth.
/// </summary>
public static class ChangeDetector
{
    public const string Network = "network";
    private const int Crowd = 10;

    /// <summary>Adds the changes of one scan to the log. Scans must come oldest first; the first one is only learned.</summary>
    public static void Process(ChangeLogFile f, ScanData scan, DateTime when, bool partial)
    {
        var first = f.FirstScan is null;
        var source = scan.Remote ? $"Read through the router, {scan.Hosts.Count} devices" : $"Scan ({(scan.Profile.Length > 0 ? scan.Profile : "standard")}), {scan.Hosts.Count} devices";
        var found = new List<ChangeEvent>();
        var knownNets = f.Subnets.ToHashSet();
        var ghosts = DeviceIdentity.ForgetGhosts(f.Devices, scan, d => d.Mac, d => d.Ips);

        // ---- who is there
        var groups = new Dictionary<LogDevice, List<HostInfo>>();
        var fresh = new List<LogDevice>();
        foreach (var h in scan.Hosts.Where(h => !h.IsVpnPeer && AlertDetector.Heard(h) && (h.Ip.Length > 0 || h.Mac.Length > 0)))
        {
            var mac = h.Mac.ToLowerInvariant();
            var dev = mac.Length > 0 ? f.Devices.FirstOrDefault(d => d.Mac == mac) : null;
            dev ??= f.Devices.Where(d => h.Ip.Length > 0 && d.Ips.Contains(h.Ip) && (mac.Length == 0 || d.Mac.Length == 0))
                             .OrderByDescending(d => d.LastSeen).FirstOrDefault();
            if (dev is null)
            {
                dev = new LogDevice { Id = "d" + f.NextDevice++ };
                f.Devices.Add(dev);
                fresh.Add(dev);
            }
            if (mac.Length > 0) dev.Mac = mac;
            if (fresh.Contains(dev) && h.Ip.Length > 0 && !dev.Ips.Contains(h.Ip)) dev.Ips.Add(h.Ip);
            if (!groups.TryGetValue(dev, out var list)) groups[dev] = list = new();
            list.Add(h);
        }

        foreach (var (dev, hosts) in groups)
        {
            var isNew = fresh.Contains(dev);
            var sameKind = dev.Remote == scan.Remote;
            var (lastSeen, wasOnline) = (dev.LastSeen, dev.Online);
            var ips = hosts.Select(h => h.Ip).Where(x => x.Length > 0).Distinct().ToList();
            var before = dev.Ips;

            foreach (var h in hosts)
            {
                if (h.Name.Length > 0) { dev.Name = h.Name; break; }
            }
            foreach (var h in hosts)
            {
                if (dev.Type is "" or "switch" || h.Type is not ("" or "unknown")) (dev.Type, dev.TypeLabel) = (h.Type, h.TypeLabel);
                if (h.VendorModel.Length > 0) dev.Vendor = h.VendorModel;
            }
            dev.Scanner = hosts.Any(h => h.IsScanner);
            dev.Subnet = AlertDetector.SubnetOf(hosts[0]);
            dev.LastSeen = when;
            dev.Online = true;
            dev.Remote = scan.Remote;
            if (ips.Count > 0) dev.Ips = ips;
            if (isNew || dev.Scanner) continue;                                  // the PC with NetRecon travels: not a change of the site

            if (!wasOnline)
                found.Add(new ChangeEvent { Kind = "online", Positive = true, Since = lastSeen, Title = "Back online: " + dev.Label, Detail = Join(Describe(dev), $"last seen {lastSeen:dd.MM.yyyy HH:mm}"), Devices = { dev.Id } });
            // an address that is gone counts only when its network was scanned
            var gone = before.Where(ip => !ips.Contains(ip) && scan.Subnets.Any(n => InNet(ip, n))).ToList();
            var added = ips.Where(ip => !before.Contains(ip)).ToList();
            if (sameKind && !partial && gone.Count > 0 && added.Count > 0)
                found.Add(new ChangeEvent
                {
                    Kind = "ip", Severity = "low", Since = lastSeen, Devices = { dev.Id },
                    Title = $"IP changed: {(dev.Name.Length > 0 ? dev.Name + "  " : "")}{string.Join(", ", gone)} → {string.Join(", ", added)}",
                    Detail = Join(dev.TypeLabel, dev.Vendor, dev.Mac),
                });
        }

        if (!first) NewDevices(fresh.Where(d => !d.Ips.Any(ghosts.Contains)).ToList(), groups, knownNets, found);
        if (!partial && scan.Profile != "passive-only") Offline(f, scan, groups.Keys.ToHashSet(), first, found);
        // a stopped scan may have checked only some of the ports
        if (!partial && !scan.Remote && scan.Profile != "passive-only") Services(scan, groups, when, found);
        if (!partial && !scan.Remote && scan.Security.Present) Security(f, scan, groups, fresh, when, found);

        foreach (var net in groups.Keys.Select(d => d.Subnet).Where(n => !knownNets.Contains(n)).Distinct()) f.Subnets.Add(net);
        foreach (var e in found) { e.When = when; e.Source = source; }
        f.Events.AddRange(found);
        f.FirstScan ??= when;
        f.LastScan = when;
    }

    private static bool InNet(string ip, string cidr) => Ip4.TryParse(ip, out var v) && Ip4.TryCidr(cidr, out var net, out var bits) && Ip4.In(v, net, bits);
    private static string Join(params string[] parts) => string.Join("  ·  ", parts.Where(s => s.Length > 0));
    private static string Describe(LogDevice d) => Join(d.TypeLabel, d.Vendor, d.Mac);
    private static string Names(IEnumerable<LogDevice> devs) => string.Join("\n", devs.OrderBy(d => ScanData.IpKey(d.Ip)).Select(d => Join(d.Label, d.TypeLabel)));

    private static void NewDevices(List<LogDevice> fresh, Dictionary<LogDevice, List<HostInfo>> groups, HashSet<string> knownNets, List<ChangeEvent> found)
    {
        foreach (var net in fresh.Where(d => !d.Scanner).GroupBy(d => d.Subnet))
        {
            var list = net.ToList();
            var newNet = !knownNets.Contains(net.Key);
            if (list.Count > (newNet ? 2 : Crowd))
            {
                found.Add(new ChangeEvent
                {
                    Kind = "new-device", Severity = newNet ? "low" : "medium", Devices = list.Select(d => d.Id).ToList(), Detail = Names(list),
                    Title = newNet ? $"New network {net.Key} with {list.Count} devices" : $"{list.Count} new devices on {net.Key}",
                });
                continue;
            }
            foreach (var d in list)
            {
                var ports = groups[d].SelectMany(h => h.Ports).Select(p => p.Port).Distinct().OrderBy(p => p).ToList();
                var random = AlertDetector.RandomMac(d.Mac) && (d.Type is "mobile" or "unknown" or "");
                found.Add(new ChangeEvent
                {
                    Kind = "new-device", Severity = random ? "low" : "medium", Title = "New device: " + d.Label, Devices = { d.Id },
                    Detail = Join(Describe(d), ports.Count > 0 ? "open ports " + PortList(ports) : "")
                             + (random ? "\nUses a random network address, as phones do. It may be a device you already know." : ""),
                });
            }
        }
    }

    private static void Offline(ChangeLogFile f, ScanData scan, HashSet<LogDevice> seen, bool first, List<ChangeEvent> found)
    {
        var local = J.Strs((scan.Raw["local"] as JsonObject)?["networks"]).ToHashSet();
        foreach (var net in f.Devices.Where(d => d.Online && d.Remote == scan.Remote).GroupBy(d => d.Subnet).ToList())
        {
            if (!scan.Subnets.Contains(net.Key)) continue;                       // not scanned this time
            var gone = net.Where(d => !seen.Contains(d)).ToList();
            if (gone.Count == 0) continue;
            var most = gone.Count >= 0.7 * net.Count();
            // behind a router and nearly nobody there: most likely the range was not part of this scan
            if (net.Count() > 2 && most && !scan.Remote && !local.Contains(net.Key)) continue;
            foreach (var d in gone) d.Online = false;
            gone.RemoveAll(d => d.Scanner);
            if (first || gone.Count == 0) continue;
            if (most && gone.Count > 5)
            {
                found.Add(new ChangeEvent { Kind = "offline", Severity = "high", Since = gone.Max(d => d.LastSeen), Title = $"{gone.Count} devices on {net.Key} went offline", Detail = Names(gone), Devices = gone.Select(d => d.Id).ToList() });
                continue;
            }
            foreach (var d in gone)
                found.Add(new ChangeEvent { Kind = "offline", Severity = AlertDetector.OfflineSeverity(d.Type), Since = d.LastSeen, Title = "Went offline: " + d.Label, Detail = Join(Describe(d), $"last seen {d.LastSeen:dd.MM.yyyy HH:mm}"), Devices = { d.Id } });
        }
    }

    private static string PortList(IEnumerable<int> ports) => string.Join(", ", ports);

    private static void Services(ScanData scan, Dictionary<LogDevice, List<HostInfo>> groups, DateTime when, List<ChangeEvent> found)
    {
        var lane = scan.Profile + (scan.Security.Present ? "+audit" : "");       // the audit checks more ports
        foreach (var (dev, hosts) in groups)
        {
            var info = hosts.SelectMany(h => h.Ports).GroupBy(p => p.Port).ToDictionary(g => g.Key, g => g.First());
            var now = info.Keys.OrderBy(p => p).ToList();
            if (dev.Services.TryGetValue(lane, out var last) && !dev.Scanner)
            {
                var opened = now.Except(last.Ports).ToList();
                var closed = last.Ports.Except(now).ToList();
                if (opened.Count > 0)
                    found.Add(new ChangeEvent
                    {
                        Kind = "services", Severity = "medium", Since = last.When, Devices = { dev.Id }, Title = $"Service port{(opened.Count == 1 ? "" : "s")} opened on {dev.Label}: {PortList(opened)}",
                        Detail = string.Join("\n", opened.Select(p => Join(p.ToString(), info[p].Service, Cut(info[p].Detail))).Where(t => t.Contains('·'))),
                    });
                if (closed.Count > 0)
                    found.Add(new ChangeEvent { Kind = "services", Since = last.When, Devices = { dev.Id }, Title = $"Service port{(closed.Count == 1 ? "" : "s")} closed on {dev.Label}: {PortList(closed)}" });
            }
            dev.Services[lane] = new PortsSeen { When = when, Ports = now };
        }
    }

    private static string Cut(string s) => s.Length > 120 ? s[..120] + "…" : s;

    private static void Security(ChangeLogFile f, ScanData scan, Dictionary<LogDevice, List<HostInfo>> groups, List<LogDevice> fresh, DateTime when, List<ChangeEvent> found)
    {
        var now = new Dictionary<string, Dictionary<string, FindingState>> { [Network] = AlertDetector.Map(scan.Security.Network) };
        var names = new Dictionary<string, string> { [Network] = "the network" };
        foreach (var (dev, hosts) in groups) { now[dev.Id] = AlertDetector.Map(hosts.SelectMany(h => h.Audit)); names[dev.Id] = dev.Label; }

        var known = f.Audits.TryGetValue(scan.Profile, out var last);
        last ??= new AuditSeen();
        // a new engine version brings new checks: learn them, they are no change at the site
        if (known && last.Engine == scan.EngineVersion)
        {
            var isNew = fresh.Select(d => d.Id).ToHashSet();
            foreach (var (id, after) in now)
            {
                // a device audited for the first time at this depth has nothing to compare with
                if (isNew.Contains(id) || !last.Subjects.TryGetValue(id, out var before)) continue;
                foreach (var (key, x) in after)
                    if (!before.TryGetValue(key, out var old))
                        Add(id, x.Severity, false, $"New finding on {names[id]}: {x.Title}", x.Severity);
                    else if (old.Severity != x.Severity)
                    {
                        var better = Finding.Rank(x.Severity) > Finding.Rank(old.Severity);
                        Add(id, better ? "info" : x.Severity, better, $"Finding on {names[id]} changed: {x.Title}", $"{old.Severity} → {x.Severity}");
                    }
                foreach (var (key, x) in before)
                    if (!after.ContainsKey(key)) Add(id, "info", true, $"No longer found on {names[id]}: {x.Title}", "was " + x.Severity);
            }
            if (Math.Abs(scan.Security.Score - last.Score) >= 3)
            {
                var up = scan.Security.Score > last.Score;
                Add(Network, up ? "info" : "medium", up, $"Security score {last.Score} → {scan.Security.Score}", $"grade {last.Grade} → {scan.Security.Grade}");
            }
        }
        (last.When, last.Engine, last.Score, last.Grade) = (when, scan.EngineVersion, scan.Security.Score, scan.Security.Grade);
        foreach (var (id, after) in now) last.Subjects[id] = after;
        f.Audits[scan.Profile] = last;

        void Add(string id, string sev, bool good, string title, string detail) =>
            found.Add(new ChangeEvent { Kind = "security", Severity = sev, Positive = good, Since = last.When, Title = title, Detail = detail, Devices = { id } });
    }
}
