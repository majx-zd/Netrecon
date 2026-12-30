using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>One saved config file of a device.</summary>
public sealed class ConfigSnapshot
{
    public string File { get; set; } = "";
    public DateTime Time { get; set; }
    /// <summary>Login it was read with. The history follows the login, so renaming the device does not split it.</summary>
    public string AccountId { get; set; } = "";
    public string Device { get; set; } = "";
    public string Host { get; set; } = "";
    public string Kind { get; set; } = "";
    public string Source { get; set; } = "";
    /// <summary>MikroTik: passwords and keys were included on request.</summary>
    public bool Secrets { get; set; }
    public string Warning { get; set; } = "";
    /// <summary>Differences to the backup before it (PreviousFile), counted when it was saved.</summary>
    public string PreviousFile { get; set; } = "";
    public string Changes { get; set; } = "";

    [JsonIgnore] public string Path { get; set; } = "";
}

/// <summary>&lt;site&gt;\configs\&lt;device&gt;_yyyy-MM-dd_HHmmss.rsc (or .cfg), plus index.json that says which login each file came from.</summary>
public static class ConfigStore
{
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };
    private static readonly object Gate = new();

    public static string Folder(string site) => Path.Combine(AppState.Sites.SiteFolder(site), "configs");
    private static string IndexFile(string site) => Path.Combine(Folder(site), "index.json");

    /// <summary>All backups of a site, newest first. Files deleted by hand are left out; files copied in by hand are listed under their name.</summary>
    public static List<ConfigSnapshot> Load(string site)
    {
        if (site.Length == 0 || !Directory.Exists(Folder(site))) return new();
        lock (Gate)
        {
            var list = ReadIndex(site);
            foreach (var s in list) s.Path = Path.Combine(Folder(site), s.File);
            list.RemoveAll(s => !File.Exists(s.Path));
            var known = list.Select(s => s.File).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var f in Directory.GetFiles(Folder(site)).Where(f => Path.GetExtension(f).ToLowerInvariant() is ".rsc" or ".cfg" or ".txt" && !known.Contains(Path.GetFileName(f))))
            {
                var name = Path.GetFileNameWithoutExtension(f);
                var m = System.Text.RegularExpressions.Regex.Match(name, @"^(.*?)_(\d{4}-\d{2}-\d{2})(?:_(\d{6}))?(?:-\d+)?$");
                var time = m.Success && DateTime.TryParseExact(m.Groups[2].Value + (m.Groups[3].Success ? m.Groups[3].Value : "000000"), "yyyy-MM-ddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t) ? t : File.GetLastWriteTime(f);
                list.Add(new ConfigSnapshot { File = Path.GetFileName(f), Path = f, Time = time, Device = m.Success ? m.Groups[1].Value : name, Source = "file added by hand" });
            }
            return list.OrderByDescending(s => s.Time).ToList();
        }
    }

    private static List<ConfigSnapshot> ReadIndex(string site)
    {
        try { if (File.Exists(IndexFile(site))) return JsonSerializer.Deserialize<List<ConfigSnapshot>>(File.ReadAllText(IndexFile(site))) ?? new(); }
        catch { /* damaged index: the files are still listed by name */ }
        return new();
    }

    private static void WriteIndex(string site, List<ConfigSnapshot> list) => WriteFile(IndexFile(site), JsonSerializer.Serialize(list, Opts));

    /// <summary>Written next to the target and moved, so a full disk or a crash never leaves half a config under the real name.</summary>
    private static void WriteFile(string path, string text)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, text, new UTF8Encoding(false));
        File.Move(tmp, path, true);
    }

    /// <summary>Saves a config and fills in File, Path, PreviousFile and Changes.</summary>
    public static void Save(string site, ConfigSnapshot s, string text, ConfigSnapshot? previous)
    {
        var ext = s.Kind == "mikrotik" ? ".rsc" : ".cfg";
        if (previous is not null)
            try { s.Changes = ConfigDiff.Compare(File.ReadAllText(previous.Path), text).Summary; s.PreviousFile = previous.File; } catch (IOException) { }
        lock (Gate)
        {
            Directory.CreateDirectory(Folder(site));
            var stem = $"{SiteStore.SafeName(s.Device).Replace(' ', '_')}_{s.Time.ToString("yyyy-MM-dd_HHmmss", CultureInfo.InvariantCulture)}";
            s.File = stem + ext;
            for (int n = 2; File.Exists(Path.Combine(Folder(site), s.File)); n++) s.File = $"{stem}-{n}{ext}";
            s.Path = Path.Combine(Folder(site), s.File);
            WriteFile(s.Path, text.Replace("\r", "").TrimEnd('\n').Replace("\n", "\r\n") + "\r\n");
            var list = ReadIndex(site);
            list.Add(s);
            WriteIndex(site, list);
        }
    }

    /// <summary>Entries of config files an import just wrote into the site folder.</summary>
    public static void AddToIndex(string siteFolder, List<ConfigSnapshot> added)
    {
        lock (Gate)
        {
            var site = Path.GetFileName(siteFolder);
            var names = added.Select(s => s.File).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var list = ReadIndex(site);
            list.RemoveAll(s => names.Contains(s.File));
            list.AddRange(added);
            WriteIndex(site, list);
        }
    }

    public static void Delete(string site, ConfigSnapshot s)
    {
        lock (Gate)
        {
            File.Delete(s.Path);
            var list = ReadIndex(site);
            if (list.RemoveAll(x => x.File == s.File) > 0) WriteIndex(site, list);
        }
    }
}
