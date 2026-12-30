using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>A starred device. Name, address and type are what the last scan said, so it can still be named when it is gone.</summary>
public sealed class Favorite
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Mac { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Name { get; set; } = "";
    public string Type { get; set; } = "";
    public string TypeLabel { get; set; } = "";
    public DateTime Added { get; set; } = DateTime.Now;

    public string Label => Name.Length > 0 ? Name : Ip.Length > 0 ? Ip : Mac;
}

/// <summary>&lt;site&gt;\favorites.json</summary>
public sealed class FavoriteFile
{
    public int Version { get; set; } = 1;
    public List<Favorite> Devices { get; set; } = new();
}

/// <summary>
/// Starred devices per site, in &lt;site&gt;\favorites.json. The file is small and read every time, so a deleted or restored
/// site folder never shows old stars. Safe to call from any thread.
/// </summary>
public sealed class FavoriteService
{
    private const string FileName = "favorites.json";
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true, IgnoreReadOnlyProperties = true };
    private readonly object _lock = new();

    /// <summary>A star was set or removed (site name).</summary>
    public event Action<string>? Changed;
    /// <summary>Why favorites could not be read or saved ("" = fine).</summary>
    public string Error { get; private set; } = "";

    private static string PathOf(string site) => Path.Combine(AppState.Sites.SiteFolder(site), FileName);

    public List<Favorite> For(string site)
    {
        lock (_lock) return Read(site)?.Devices ?? new();
    }

    /// <summary>Stars a device. False = could not be saved, see Error.</summary>
    public bool Add(string site, HostInfo h) => Edit(site, f =>
    {
        if (SameAddress(f.Devices, h)) return;
        f.Devices.Add(new Favorite { Mac = h.Mac.ToLowerInvariant(), Ip = h.Ip, Name = h.Name, Type = h.Type, TypeLabel = h.TypeLabel });
    });

    // one MAC can carry several addresses in a scan (router, VM host): each of them can have its own star
    private static bool SameAddress(List<Favorite> list, HostInfo h) =>
        list.Any(d => d.Ip == h.Ip && (d.Mac.Length == 0 || h.Mac.Length == 0 || d.Mac.Equals(h.Mac, StringComparison.OrdinalIgnoreCase)));

    public bool Remove(string site, string id) => Edit(site, f => f.Devices.RemoveAll(d => d.Id == id));

    private bool Edit(string site, Action<FavoriteFile> change)
    {
        if (string.IsNullOrWhiteSpace(site)) return false;
        bool ok;
        lock (_lock) ok = Read(site) is { } f && Write(site, f, change);   // unreadable: don't replace it with an empty list
        if (ok) Changed?.Invoke(site);
        return ok;
    }

    /// <summary>The site's newest scan knows these devices better: new address after DHCP, new name.</summary>
    public void Learn(string site, IReadOnlyCollection<Favorite> seen)
    {
        if (seen.Count == 0) return;
        lock (_lock)
        {
            if (Read(site) is not { } f) return;
            var changed = false;
            foreach (var n in seen)
            {
                if (f.Devices.FirstOrDefault(d => d.Id == n.Id) is not { } d) continue;   // unstarred meanwhile
                changed |= Set(d.Mac, n.Mac, v => d.Mac = v) | Set(d.Ip, n.Ip, v => d.Ip = v) | Set(d.Name, n.Name, v => d.Name = v)
                         | Set(d.Type, n.Type, v => d.Type = v) | Set(d.TypeLabel, n.TypeLabel, v => d.TypeLabel = v);
            }
            if (changed) Write(site, f, _ => { });
        }
    }

    private static bool Set(string old, string now, Action<string> set)
    {
        if (now.Length == 0 || now == old) return false;
        set(now);
        return true;
    }

    /// <summary>
    /// Finds each favorite in a scan: by MAC (the address may have changed), else by IP when one side has no MAC (VPN peers,
    /// routed networks). Every device is used once.
    /// </summary>
    public static Dictionary<Favorite, T> Match<T>(IEnumerable<Favorite> favorites, IEnumerable<T> hosts, Func<T, string> mac, Func<T, string> ip) where T : class
    {
        var result = new Dictionary<Favorite, T>();
        var open = favorites.ToList();
        var free = hosts.ToList();
        bool SameMac(Favorite f, T h) => f.Mac.Length > 0 && f.Mac.Equals(mac(h), StringComparison.OrdinalIgnoreCase);
        bool SameIp(Favorite f, T h) => f.Ip.Length > 0 && f.Ip == ip(h);
        foreach (var rule in new Func<Favorite, T, bool>[]
                 {
                     (f, h) => SameMac(f, h) && SameIp(f, h),
                     SameMac,
                     (f, h) => SameIp(f, h) && (f.Mac.Length == 0 || mac(h).Length == 0),
                 })
            foreach (var f in open.ToList())
            {
                if (free.FirstOrDefault(h => rule(f, h)) is not { } hit) continue;
                result[f] = hit;
                open.Remove(f);
                free.Remove(hit);
            }
        return result;
    }

    // ------------------------------------------------------------------ file

    /// <summary>null = there is a file but it can't be read now.</summary>
    private FavoriteFile? Read(string site)
    {
        if (string.IsNullOrWhiteSpace(site)) return new();
        var path = PathOf(site);
        try
        {
            if (!File.Exists(path)) return new();
            var f = JsonSerializer.Deserialize<FavoriteFile>(File.ReadAllText(path)) ?? new();
            f.Devices = (f.Devices ?? new()).Where(d => d is not null).ToList();
            foreach (var d in f.Devices) { d.Id ??= Guid.NewGuid().ToString("N"); d.Mac ??= ""; d.Ip ??= ""; d.Name ??= ""; d.Type ??= ""; d.TypeLabel ??= ""; }
            Error = "";
            return f;
        }
        catch (JsonException)
        {
            // keep the damaged file for a look
            try { File.Move(path, Path.ChangeExtension(path, $".damaged-{DateTime.Now:yyyyMMdd-HHmmss}.json")); } catch { return null; }
            Error = $"favorites.json of {site} was damaged and has been set aside. Star the devices again.";
            return new();
        }
        catch (Exception e) { Error = $"The favorites of {site} could not be read: {e.Message}"; return null; }
    }

    private bool Write(string site, FavoriteFile f, Action<FavoriteFile> change)
    {
        var path = PathOf(site);
        try
        {
            change(f);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(f, Opts));
            File.Move(path + ".tmp", path, true);                               // never a half-written file
            Error = "";
            return true;
        }
        catch (Exception e) { Error = $"The favorites of {site} could not be saved: {e.Message}"; return false; }
    }
}
