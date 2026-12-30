using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using NetRecon.UI.Models;

namespace NetRecon.UI.Services.Vendors;

/// <summary>Runs vendor logins and keeps the last result per site (so the rack shows it again without logging in).</summary>
public static class VendorService
{
    public static VendorStore Store { get; } = VendorStore.Load();
    public static event Action? Changed;
    public static void NotifyChanged() { Store.Save(); Changed?.Invoke(); }

    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = false };

    /// <summary>One login + read. Never retried: a failed login clears the remembered-for-this-session password.</summary>
    public static async Task<VendorPull> PullAsync(VendorAccount a, CancellationToken ct = default)
    {
        try
        {
            var pull = a.Kind switch
            {
                "unifi" => await UniFiConnector.PullAsync(a, ct),
                "unifi-cloud" => await UniFiConnector.PullCloudAsync(a, ct),
                "omada" => await OmadaConnector.PullAsync(a, ct),
                "aruba" => await ArubaConnector.PullAsync(a, ct),
                "meraki" => await MerakiConnector.PullAsync(a, ct),
                "mikrotik" => await RouterOsApi.PullAsync(a, ct),
                "snmp" => new VendorPull { Source = "SNMP", Note = "SNMP communities are used by Scan & Populate (the scan asks every device with them)." },
                _ => await SshCliConnector.PullAsync(a, ct),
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

    // ------------------------------------------------------------------ per-site cache

    private static string CacheDir(string site) => Path.Combine(AppState.Sites.SiteFolder(site), "vendor");

    public static void SaveCache(string site, VendorPull pull)
    {
        if (site.Length == 0) return;
        try
        {
            Directory.CreateDirectory(CacheDir(site));
            File.WriteAllText(Path.Combine(CacheDir(site), $"{pull.AccountId}.json"), JsonSerializer.Serialize(pull, Opts));
        }
        catch { }
    }

    public static List<VendorPull> LoadCache(string site)
    {
        var list = new List<VendorPull>();
        if (site.Length == 0 || !Directory.Exists(CacheDir(site))) return list;
        var ids = Store.Accounts.Select(a => a.Id).ToHashSet();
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
    public static string SnmpCommunities(string fallback)
    {
        var list = Store.Accounts.Where(a => a.Kind == "snmp" && a.UseInScan).SelectMany(a => a.GetSecret().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList();
        foreach (var f in (fallback ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) if (!list.Contains(f)) list.Add(f);
        return string.Join(",", list.Distinct());
    }
}
