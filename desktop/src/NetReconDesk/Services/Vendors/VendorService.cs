using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using NetReconDesk.Models;

namespace NetReconDesk.Services.Vendors;

/// <summary>Runs vendor logins and keeps the last result per site (so the rack shows it again without logging in).</summary>
public static class VendorService
{
    public static VendorStore Store { get; } = VendorStore.Load();
    public static event Action? Changed;
    public static void NotifyChanged() { Store.Save(); Changed?.Invoke(); }

    /// <summary>A site's saved login data was replaced (firmware versions, ports …).</summary>
    public static event Action<string>? CacheSaved;

    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = false };

    /// <summary>One login + read. Never retried: a failed login clears the remembered-for-this-session password.</summary>
    public static async Task<VendorPull> PullAsync(VendorAccount a, CancellationToken ct = default, Action<ScanStep>? step = null)
    {
        // the same private address usually exists on the network this PC is on: never send this site's password there
        if (a.NetSite.Length > 0 && a.NetSite != AllSites && IsRemote(a.NetSite) && !UsableNow(a, a.NetSite))
            throw new VendorException($"{a.NetSite} is set to Remote site, so {a.Host} is not reachable from here. When you are on site or connected by VPN, turn Remote site off on the login with the public address.");
        try
        {
            var pull = a.Kind switch
            {
                "unifi" => await UniFiConnector.PullAsync(a, ct),
                "unifi-cloud" => await UniFiConnector.PullCloudAsync(a, ct),
                "omada" => await OmadaConnector.PullAsync(a, ct),
                "aruba" => await ArubaConnector.PullAsync(a, ct),
                "meraki" => await MerakiConnector.PullAsync(a, ct),
                "mikrotik" => await RouterOsApi.PullAsync(a, ct, step),
                "snmp" => new VendorPull { Source = "SNMP", Note = "SNMP communities are used by Scan & Populate (the scan asks every device with them)." },
                "snmp3" => await TestSnmp3Async(a, ct),
                _ => await SshCliConnector.PullAsync(a, ct, step),
            };
            pull.AccountId = a.Id;
            a.LastOk = true;
            a.LastPull = DateTime.Now;
            a.LastStatus = pull.Note;
            return pull;
        }
        catch (VendorException e) { a.LastOk = false; a.LastStatus = e.Message; if (e.Message.Contains("login failed")) a.SessionSecret = ""; throw; }
        catch (TaskCanceledException) { a.LastOk = false; a.LastStatus = "Timed out: the device or controller did not answer."; throw new VendorException(a.LastStatus); }
        catch (System.Net.Http.HttpRequestException e) { a.LastOk = false; a.LastStatus = $"Could not connect: {e.InnerException?.Message ?? e.Message}"; throw new VendorException(a.LastStatus); }
        catch (Exception e) when (e is not VendorException) { a.LastOk = false; a.LastStatus = e.Message; throw new VendorException(e.Message); }
        finally { NotifyChanged(); }
    }

    // ------------------------------------------------------------------ which login belongs to which site

    public const string AllSites = "*";

    /// <summary>
    /// Is this login used for the site? Every login belongs to one site (or is marked for all sites). One that is not
    /// assigned yet is only used while there is a single site; SNMP communities work everywhere unless assigned.
    /// </summary>
    public static bool ForSite(VendorAccount a, string site) =>
        a.NetSite == AllSites || (a.NetSite.Length > 0 ? AppState.SameSite(a.NetSite, site) : a.Kind == "snmp" || AppState.Sites.SiteNames().Take(2).Count() < 2);

    /// <summary>The logins Scan &amp; Populate and Read config use for a site (without the SNMP ones).</summary>
    public static List<VendorAccount> ScanLogins(string site) =>
        Store.Accounts.Where(a => !a.IsSnmp && ForSite(a, site) && UsableNow(a, site) && (a.UseInScan || a.IsRemote)).ToList();

    // ------------------------------------------------------------------ sites this PC is not at

    /// <summary>Logins that make a site "remote": it is read only through them, never by scanning the network this PC is on.</summary>
    public static List<VendorAccount> RemoteLogins(string site) =>
        Store.Accounts.Where(a => a.IsRemote && a.NetSite != AllSites && ForSite(a, site)).ToList();

    public static bool IsRemote(string site) => site.Length > 0 && RemoteLogins(site).Count > 0;

    /// <summary>At a remote site only the logins over the internet (public address, cloud) work from here.</summary>
    public static bool UsableNow(VendorAccount a, string site) => a.IsRemote || a.Info.Method == "cloud" || !IsRemote(site);

    /// <summary>One line for the scan buttons ("" = normal site).</summary>
    public static string RemoteText(string site) =>
        IsRemote(site) ? $"Remote site: read only through {string.Join(", ", RemoteLogins(site).Select(a => a.Host))}. The network this PC is on is not scanned." : "";

    /// <summary>Why a tool that works on this PC's own network is refused for the site (null = go ahead).</summary>
    public static string? LocalToolBlock(string site, string what) =>
        IsRemote(site) ? $"{what} works from this PC, and {site} is set to Remote site: the same address here would be another device. On site or on VPN, turn Remote site off on the login {RemoteLogins(site)[0].Host}." : null;

    /// <summary>Logins no site uses because they are not assigned yet.</summary>
    public static List<VendorAccount> Unassigned(string site) =>
        Store.Accounts.Where(a => a.UseInScan && a.NetSite.Length == 0 && !ForSite(a, site)).ToList();

    /// <summary>
    /// Logins saved before 0.29 had no site. Assign those whose address clearly belongs to one site: it is the gateway in that
    /// site's newest scan, else inside that scan's subnets. When two sites match, or none, the login stays unassigned.
    /// </summary>
    public static void AssignSites()
    {
        var todo = Store.Accounts.Where(a => a.NetSite.Length == 0 && a.Kind != "snmp")
                        .Select(a => (a, ip: System.Text.RegularExpressions.Regex.Match(a.Host, @"\b\d{1,3}(\.\d{1,3}){3}\b").Value)).Where(x => x.ip.Length > 0).ToList();
        if (todo.Count == 0) return;
        var scans = new List<(string site, ScanData scan)>();
        foreach (var site in AppState.Sites.SiteNames())
            try { if (AppState.Sites.NewestScan(site) is { } f) scans.Add((site, ScanData.Load(f))); } catch { }
        bool changed = false;
        foreach (var (a, ip) in todo)
        {
            var hits = scans.Where(s => s.scan.Gateways.Contains(ip)).ToList();
            if (hits.Count == 0 && Ip4.TryParse(ip, out var v))
                hits = scans.Where(s => s.scan.Subnets.Any(n => Ip4.TryCidr(n, out var net, out var bits) && Ip4.In(v, net, bits))).ToList();
            if (hits.Count != 1) continue;
            a.NetSite = hits[0].site;
            changed = true;
        }
        if (changed) NotifyChanged();
    }

    // ------------------------------------------------------------------ per-site cache

    private static string CacheDir(string site) => Path.Combine(AppState.Sites.SiteFolder(site), "vendor");

    public static void SaveCache(string site, VendorPull pull)
    {
        if (site.Length == 0) return;
        try
        {
            Directory.CreateDirectory(CacheDir(site));
            var file = Path.Combine(CacheDir(site), $"{pull.AccountId}.json");
            VendorPull? before = null;
            try { if (File.Exists(file)) before = JsonSerializer.Deserialize<VendorPull>(File.ReadAllText(file)); } catch { }
            File.WriteAllText(file, JsonSerializer.Serialize(pull, Opts));
            AppState.Changes.OnDeviceRead(site, before, pull);
        }
        catch { return; }
        CacheSaved?.Invoke(site);
    }

    public static List<VendorPull> LoadCache(string site)
    {
        var list = new List<VendorPull>();
        if (site.Length == 0 || !Directory.Exists(CacheDir(site))) return list;
        var ids = Store.Accounts.Where(a => ForSite(a, site)).Select(a => a.Id).ToHashSet();   // another site's login never shows here
        foreach (var f in Directory.GetFiles(CacheDir(site), "*.json"))
        {
            try
            {
                var p = JsonSerializer.Deserialize<VendorPull>(File.ReadAllText(f));
                if (p is not null && ids.Contains(p.AccountId)) list.Add(p);   // a deleted login's data goes with it
            }
            catch { }
        }
        return list.OrderBy(p => p.Time).ToList();
    }

    public static void DeleteCache(string accountId)
    {
        try
        {
            foreach (var site in AppState.Sites.SiteNames())
            {
                var f = Path.Combine(CacheDir(site), $"{accountId}.json");
                if (File.Exists(f)) File.Delete(f);
            }
        }
        catch { }
    }

    /// <summary>Applies pulls to the populated device list; returns how many devices were touched.</summary>
    public static int ApplyAll(List<RackDevice> list, IEnumerable<VendorPull> pulls, ScanData? scan, List<VendorMerge.Result>? results = null)
    {
        int n = 0;
        foreach (var p in pulls)
        {
            if (p.MikrotikJson.Length > 0)
            {
                try
                {
                    if (JsonNode.Parse(p.MikrotikJson) is JsonObject mt)
                    {
                        var host = mt["_host"]?.ToString() ?? "";
                        var d = RackDevice.ApplyMikrotik(list, mt, host, scan);
                        d.VendorInfo = $"RouterOS {mt["version"]}" + (mt["serial"]?.ToString() is { Length: > 0 } sn ? $"  ·  S/N {sn}" : "") + $"  ·  from {p.Source}";
                        n++;
                    }
                }
                catch { }
                continue;
            }
            foreach (var vd in p.Devices)
            {
                var r = VendorMerge.Apply(list, vd, scan, p.Source);
                results?.Add(r);
                n++;
            }
        }
        return n;
    }

    /// <summary>SNMP communities from the SNMP logins (for the scan's --snmp).</summary>
    public static string SnmpCommunities(string site, string fallback)
    {
        var list = Store.Accounts.Where(a => a.Kind == "snmp" && a.UseInScan && ForSite(a, site)).SelectMany(a => a.GetSecret().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList();
        foreach (var f in (fallback ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) if (!list.Contains(f)) list.Add(f);
        return string.Join(",", list.Distinct());
    }

    /// <summary>SNMP v3 logins of the site, for scans and the traffic counters. Only this site's: a v3 user is a customer's secret.</summary>
    public static List<Tools.SnmpV3User> SnmpV3Users(string site) =>
        Store.Accounts.Where(a => a.Kind == "snmp3" && a.UseInScan && a.User.Length > 0 && a.HasSecrets && ForSite(a, site)).Select(a => a.SnmpUser).Distinct().ToList();

    /// <summary>
    /// The same logins for the scan engine. They travel in its environment, because a command line can be read by every user of
    /// the PC and is shown in the scan log.
    /// </summary>
    public static Dictionary<string, string>? SnmpV3Env(string site)
    {
        var users = SnmpV3Users(site);
        return users.Count == 0 ? null : new()
        {
            ["NETRECON_SNMPV3"] = JsonSerializer.Serialize(users.Select(u => new { user = u.User, auth = u.Auth, auth_pass = u.AuthPassword, priv = u.Priv, priv_pass = u.PrivPassword })),
        };
    }

    /// <summary>Logs in to the one device given as test address and reads its name.</summary>
    private static async Task<VendorPull> TestSnmp3Async(VendorAccount a, CancellationToken ct)
    {
        await using var src = new Tools.SnmpTrafficSource(a.Host, "", new[] { a.SnmpUser });
        var r = await Task.Run(() => src.ReadAsync(ct), ct);
        return new VendorPull { Source = "SNMP v3", Note = $"The login works: {a.Host} answered over {src.Via} and lists {r.Ports.Count} ports." };
    }
}
