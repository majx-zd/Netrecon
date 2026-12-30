using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace NetReconDesk.Services;

/// <summary>&lt;site&gt;\device_types.json: what the user said a device is ("This is a…"). Counts more than anything a scan finds, in old and new scans.</summary>
public static class DeviceTypeStore
{
    public const string FileName = "device_types.json";

    public sealed class Entry
    {
        /// <summary>MAC address, or the IP address of a device without one.</summary>
        public string Key { get; set; } = "";
        public string Type { get; set; } = "";
        public string Label { get; set; } = "";
        /// <summary>For people reading the file.</summary>
        public string Name { get; set; } = "";
        public DateTime Changed { get; set; }
    }
    private sealed class Data { public int Version { get; set; } = 1; public List<Entry> Devices { get; set; } = new(); }

    private static readonly object Gate = new();
    private static readonly Dictionary<string, (DateTime Stamp, Dictionary<string, Entry> Map)> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };

    public static IReadOnlyDictionary<string, Entry> For(string siteFolder)
    {
        lock (Gate)
        {
            try { return Read(siteFolder); }
            catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { return new Dictionary<string, Entry>(); }
        }
    }

    private static Dictionary<string, Entry> Read(string siteFolder)
    {
        var path = Path.Combine(siteFolder, FileName);
        if (siteFolder.Length == 0 || !File.Exists(path)) return new(StringComparer.OrdinalIgnoreCase);
        var stamp = File.GetLastWriteTimeUtc(path);
        if (Cache.TryGetValue(path, out var c) && c.Stamp == stamp) return c.Map;
        var map = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in JsonSerializer.Deserialize<Data>(File.ReadAllText(path))?.Devices ?? new())
            if (e is { Key.Length: > 0, Type.Length: > 0, Label.Length: > 0 }) map[e.Key] = e;
        Cache[path] = (stamp, map);
        return map;
    }

    /// <summary>Saves the user's choice; null type = decide by itself again. Returns why it could not be saved, "" = saved.</summary>
    public static string Set(string siteFolder, string key, string name, string? type, string label)
    {
        lock (Gate)
        {
            var path = Path.Combine(siteFolder, FileName);
            try
            {
                var map = new Dictionary<string, Entry>(Read(siteFolder), StringComparer.OrdinalIgnoreCase);
                if (type is null) map.Remove(key);
                else map[key] = new Entry { Key = key, Type = type, Label = label, Name = name, Changed = DateTime.Now };
                File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(new Data { Devices = map.Values.OrderBy(e => e.Key, StringComparer.Ordinal).ToList() }, Opts));
                File.Move(path + ".tmp", path, true);
                Cache.Remove(path);
                return "";
            }
            catch (JsonException) { return $"{FileName} of this site is damaged, so the type was not saved. Delete or repair the file: {path}"; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return $"The type could not be saved: {e.Message}"; }
        }
    }
}
