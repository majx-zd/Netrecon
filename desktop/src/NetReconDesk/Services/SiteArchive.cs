using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Services;

/// <summary>site.json inside a .nrsite file. Readable without the password, so it never holds a user name or a password.</summary>
public sealed class SiteManifest
{
    public const string FormatId = "netrecon-site";
    public string Format { get; set; } = FormatId;
    public int FileVersion { get; set; } = 1;
    public string Site { get; set; } = "";
    public DateTime Saved { get; set; } = DateTime.Now;
    public string AppVersion { get; set; } = "";
    /// <summary>Extra ranges of the site (Scan page).</summary>
    public string Ranges { get; set; } = "";
    /// <summary>The site's vendor logins without user and password: the saved device data belongs to them.</summary>
    public List<VendorAccount> Logins { get; set; } = new();
    /// <summary>Config backups that are not in the open part because they may hold passwords.</summary>
    public int ConfigsLeftOut { get; set; }
}

/// <summary>A message for the user: the file can't be used, or the password is wrong.</summary>
public sealed class SiteArchiveException : Exception { public SiteArchiveException(string m) : base(m) { } }

/// <summary>
/// One site as one file (.nrsite, a zip) to hand to a colleague.
///   site.json          SiteManifest
///   data/...           the files of the site folder, passwords removed
///   private.bin        only on request: logins with passwords and the untouched config backups, encrypted with a password
/// Only file names NetRecon itself writes go in and come out (see PartOf): other files in the site folder may be anything,
/// and an import never writes outside the site folder. Methods here don't touch the UI or shared state.
/// </summary>
public static class SiteArchive
{
    public const string Ext = "nrsite";
    public const int MinPassword = 8;
    private const string ManifestName = "site.json", DataDir = "data/", PrivateName = "private.bin", LoginsName = "logins.json";
    private const string NotesFile = "reports/remediation_notes.txt", ConfigIndex = "configs/index.json", RackEditor = "netrecon_rack.json";
    private const int MaxEntries = 200_000;
    private const long MaxTextFile = 400L << 20;

    private static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true };
    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private static readonly UTF8Encoding Utf8 = new(false);

    // ------------------------------------------------------------------ which files belong to a site

    public enum Part { None, Scan, Audit, Config, ConfigIndex, State, Extra }

    /// <summary>One file per site that changes in place. The name shown to the user.</summary>
    private static readonly Dictionary<string, string> StateFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        ["netrecon_rack_layout.json"] = "rack layout", [RackEditor] = "browser rack editor", ["netrecon_topology_layout.json"] = "network map",
        ["alerts.json"] = "alerts", ["change_log.json"] = "change timeline", ["port_links.json"] = "port link history", ["favorites.json"] = "favorites", [DeviceTypeStore.FileName] = "device types", ["ip_notes.json"] = "IP address notes", ["uptime.json"] = "uptime", ["monitor_changes.json"] = "monitoring history", ["netrecon_mikrotik.json"] = "MikroTik data",
        ["netrecon_ports.csv"] = "socket map", ["netrecon_port_devices.csv"] = "port list", [NotesFile] = "notes",
    };

    private static readonly Regex Reserved = new(@"^(con|prn|aux|nul|com\d|lpt\d)(\.|$)", RegexOptions.IgnoreCase);

    /// <summary>A plain file or folder name, valid on Windows, that can't lead anywhere else.</summary>
    public static bool IsSafeName(string n) =>
        n.Length is > 0 and <= 150 && n.Trim() == n && !n.StartsWith('.') && !n.EndsWith('.') && !Reserved.IsMatch(n) &&
        n.All(c => c >= ' ' && !"<>:\"/\\|?*".Contains(c));

    /// <summary>What a path inside the site folder is ("/" as separator).</summary>
    public static Part PartOf(string rel)
    {
        var p = rel.Split('/');
        if (p.Any(x => !IsSafeName(x))) return Part.None;
        if (StateFiles.ContainsKey(rel)) return Part.State;
        var dir = p[0].ToLowerInvariant();
        var ext = Path.GetExtension(p[^1]).ToLowerInvariant();
        if (p.Length == 3 && dir == "traffic") return ext == ".nrt" || p[2].Equals("device.json", StringComparison.OrdinalIgnoreCase) ? Part.Extra : Part.None;
        if (p.Length == 3 && dir is "scans" or "device-audits")
            return ext is ".json" or ".html" or ".csv" ? dir == "scans" ? Part.Scan : Part.Audit : Part.None;   // packet captures stay here
        if (p.Length != 2) return Part.None;
        return dir switch
        {
            "configs" when rel.Equals(ConfigIndex, StringComparison.OrdinalIgnoreCase) => Part.ConfigIndex,
            "configs" when ext is ".rsc" or ".cfg" or ".txt" => Part.Config,
            "vendor" when Regex.IsMatch(p[1], @"^[A-Za-z0-9]{1,40}\.json$") => Part.State,
            "reports" when ext is ".pdf" or ".docx" or ".xlsx" or ".txt" => Part.Extra,
            "rack-images" when ext is ".png" or ".svg" => Part.Extra,
            _ => Part.None,
        };
    }

    private static string StateName(string rel) => StateFiles.TryGetValue(rel, out var n) ? n : "device data of the logins";

    /// <summary>The engine puts the site into the name of this one, with its own rule (webui.cpp safe_site).</summary>
    private static string RackEditorFile(string site)
    {
        var sb = new StringBuilder();
        foreach (var c in site) sb.Append(c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '.' || c >= 0x80 ? c : '_');
        return $"netrecon_rack_{(sb.Length == 0 ? "site" : sb.ToString())}.json";
    }

    // ------------------------------------------------------------------ export

    /// <param name="Logins">Copies of the logins the site uses.</param>
    /// <param name="Shared">Ids of those other sites use too: they go out without their password in any case.</param>
    public sealed record ExportJob(string Site, string Folder, string File, List<VendorAccount> Logins, HashSet<string> Shared, string Ranges, string? Password);

    public sealed record ExportResult(int Scans, int Configs, int ConfigsLeftOut, int Logins, int SharedLogins, List<string> Unreadable, long Size);

    public static ExportResult Export(ExportJob job)
    {
        var withPrivate = job.Password is not null;
        var logins = job.Logins.Where(a => !a.IsSnmp || withPrivate && !job.Shared.Contains(a.Id)).ToList();
        var own = logins.Where(a => !job.Shared.Contains(a.Id)).ToList();
        var man = new SiteManifest
        {
            Site = job.Site, Ranges = job.Ranges, AppVersion = typeof(SiteArchive).Assembly.GetName().Version?.ToString(3) ?? "",
            Logins = logins.Where(a => !a.IsSnmp).Select(WithoutUser).ToList(),
        };
        var ids = man.Logins.Select(a => a.Id).ToHashSet();
        var unreadable = new List<string>();
        var originals = new List<(string rel, byte[] data, DateTime time)>();     // for private.bin
        int scans = 0, configs = 0, leftOut = 0;
        var tmp = job.File + ".tmp";
        try
        {
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.ReadWrite))
            using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
            {
                var index = ReadIndex(Path.Combine(job.Folder, "configs", "index.json"));
                var openIndex = new List<ConfigSnapshot>();
                foreach (var (full, rel) in SiteFiles(job.Site, job.Folder))
                {
                    var part = PartOf(rel);
                    if (part is Part.None or Part.ConfigIndex) continue;
                    if (rel.StartsWith("vendor/", StringComparison.OrdinalIgnoreCase) && !ids.Contains(Path.GetFileNameWithoutExtension(rel))) continue;
                    byte[] data; DateTime time;
                    try { data = Read(full); time = File.GetLastWriteTimeUtc(full); }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { unreadable.Add(rel); continue; }

                    if (part == Part.Config)
                    {
                        var name = Path.GetFileName(rel);
                        var snap = index.FirstOrDefault(s => s.File.Equals(name, StringComparison.OrdinalIgnoreCase));
                        // RouterOS leaves passwords out itself. Other vendors print hashes and keys in many forms: never in the open part.
                        var clean = snap is { Kind: "mikrotik", Secrets: false } ? Utf8.GetBytes(ScrubRouterOs(Utf8.GetString(data))) : null;
                        if (clean is null || !clean.AsSpan().SequenceEqual(data)) originals.Add((rel, data, time));
                        if (clean is null) { leftOut++; if (withPrivate) configs++; continue; }
                        configs++;
                        openIndex.Add(snap!);
                        Add(zip, DataDir + rel, clean, time);
                        continue;
                    }
                    try { data = Scrub(rel, data); }
                    catch (Exception e) when (e is JsonException or ArgumentException or InvalidOperationException) { unreadable.Add(rel); continue; }   // can't tell what is in it
                    if (part == Part.Scan && rel.EndsWith("/scan.json", StringComparison.OrdinalIgnoreCase)) scans++;
                    Add(zip, DataDir + rel, data, time);
                }
                if (openIndex.Count > 0) Add(zip, DataDir + ConfigIndex, JsonSerializer.SerializeToUtf8Bytes(openIndex, Pretty), DateTime.UtcNow);
                if (withPrivate)
                    Add(zip, PrivateName, Encrypt(PrivateZip(own, originals, index), job.Password!), DateTime.UtcNow);
                man.ConfigsLeftOut = leftOut;
                Add(zip, ManifestName, JsonSerializer.SerializeToUtf8Bytes(man, Pretty), DateTime.UtcNow);
            }
            File.Move(tmp, job.File, true);
        }
        catch { try { File.Delete(tmp); } catch { } throw; }
        return new ExportResult(scans, configs, withPrivate ? 0 : leftOut, withPrivate ? own.Count(a => a.Secret.Length > 0) : 0, logins.Count - own.Count, unreadable, new FileInfo(job.File).Length);
    }

    /// <summary>The files of a site folder, with the path they get in the archive. A scan still running has no scan.json and is left out.</summary>
    private static IEnumerable<(string full, string rel)> SiteFiles(string site, string folder)
    {
        var editor = Path.Combine(folder, RackEditorFile(site));
        if (File.Exists(editor)) yield return (editor, RackEditor);
        foreach (var f in Directory.EnumerateFiles(folder)) if (Path.GetFileName(f) != RackEditor) yield return (f, Path.GetFileName(f));
        foreach (var d in new[] { "configs", "vendor", "reports", "rack-images" }.Where(d => Directory.Exists(Path.Combine(folder, d))))
            foreach (var f in Directory.EnumerateFiles(Path.Combine(folder, d))) yield return (f, d + "/" + Path.GetFileName(f));
        if (Directory.Exists(Path.Combine(folder, "traffic")))
            foreach (var t in Directory.EnumerateDirectories(Path.Combine(folder, "traffic")))
                foreach (var f in Directory.EnumerateFiles(t)) yield return (f, $"traffic/{Path.GetFileName(t)}/{Path.GetFileName(f)}");
        foreach (var d in new[] { "scans", "device-audits" }.Where(d => Directory.Exists(Path.Combine(folder, d))))
            foreach (var s in Directory.EnumerateDirectories(Path.Combine(folder, d)).Where(s => File.Exists(Path.Combine(s, "scan.json"))))
                foreach (var f in Directory.EnumerateFiles(s)) yield return (f, $"{d}/{Path.GetFileName(s)}/{Path.GetFileName(f)}");
    }

    private static byte[] Read(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var ms = new MemoryStream();
        fs.CopyTo(ms);
        return ms.ToArray();
    }

    /// <summary>Zip times have no time zone: they are written and read as UTC.</summary>
    private static void Add(ZipArchive zip, string name, byte[] data, DateTime utc)
    {
        var e = zip.CreateEntry(name, name.EndsWith(".pdf") || name.EndsWith(".png") || name == PrivateName ? CompressionLevel.NoCompression : CompressionLevel.Optimal);
        e.LastWriteTime = new DateTimeOffset(utc.Year is >= 1980 and <= 2107 ? utc : DateTime.UtcNow, TimeSpan.Zero);
        using var s = e.Open();
        s.Write(data);
    }

    private static VendorAccount Copy(VendorAccount a) => JsonSerializer.Deserialize<VendorAccount>(JsonSerializer.Serialize(a))!;

    private static VendorAccount WithoutUser(VendorAccount a)
    {
        var c = Copy(a);
        c.User = c.Secret = c.PrivSecret = c.LastStatus = "";
        c.Host = Regex.Replace(c.Host, @"(^|//)[^/@]*@", "$1");       // http://user:pass@host
        return c;
    }

    // ------------------------------------------------------------------ taking passwords out

    private static readonly Regex SecretKey = new(@"^(.*passw(or)?d|pass|.*secret|.*passphrase|.*psk|.*(shared|private|api|auth|authentication|encryption)[-_]?key|.*community|communities|.*token|.*_pass)$", RegexOptions.IgnoreCase);
    private static readonly Regex HtmlSecret = new("\"([A-Za-z_-]*(?:password|passwd|secret|passphrase|community))\"(\\s*:\\s*)\"((?:[^\"\\\\]|\\\\.)*)\"", RegexOptions.IgnoreCase);

    /// <summary>The communities every device ships with are no secret, and the security findings are about them.</summary>
    private static bool Known(string v) => v.Length == 0 || v is "public" or "private";

    private static byte[] Scrub(string rel, byte[] data)
    {
        var ext = Path.GetExtension(rel).ToLowerInvariant();
        if (ext == ".html")      // report.html has the whole scan inside
        {
            var html = Utf8.GetString(data);
            var clean = HtmlSecret.Replace(html, m => Known(m.Groups[3].Value) ? m.Value : $"\"{m.Groups[1].Value}\"{m.Groups[2].Value}\"\"");
            return clean == html ? data : Utf8.GetBytes(clean);
        }
        if (ext != ".json") return data;
        var node = ParseJson(data);
        return ScrubNode(node) ? Utf8.GetBytes(node!.ToJsonString(Plain)) : data;
    }

    private static JsonNode? ParseJson(byte[] data) =>
        JsonNode.Parse(data.AsSpan().StartsWith(new byte[] { 0xEF, 0xBB, 0xBF }) ? data.AsSpan(3) : data);

    private static bool ScrubNode(JsonNode? node)
    {
        var changed = false;
        if (node is JsonArray arr) { foreach (var x in arr) changed |= ScrubNode(x); return changed; }
        if (node is not JsonObject o) return false;
        foreach (var (key, v) in o.ToList())
        {
            if (v is not JsonValue jv || !jv.TryGetValue<string>(out var s)) { changed |= ScrubNode(v); continue; }
            if (SecretKey.IsMatch(key)) { if (!Known(s)) { o[key] = ""; changed = true; } }
            else if (s.StartsWith('{') && s.EndsWith('}'))           // VendorPull.MikrotikJson: JSON in a string
            {
                JsonNode? inner;
                try { inner = JsonNode.Parse(s); } catch (JsonException) { continue; }
                if (ScrubNode(inner)) { o[key] = inner!.ToJsonString(Plain); changed = true; }
            }
        }
        return changed;
    }

    private static readonly Regex RosSecret = new(@"(?<![\w-])([\w-]*(?:password|secret|passphrase|shared-key|private-key|authentication-key|encryption-key|auth-key|enc-key|psk|community|static-key-\d|static-sta-private-key))=(""(?:[^""\\]|\\.)*""|[^\s""]\S*)", RegexOptions.IgnoreCase);
    private static readonly Regex RosName = new(@"(?<![\w-])name=(""(?:[^""\\]|\\.)*""|\S+)");

    /// <summary>
    /// RouterOS export without "show-sensitive" still prints SNMP communities (they are a name), and scripts can have a password in
    /// their text. Returns the text unchanged when there is nothing to take out.
    /// </summary>
    public static string ScrubRouterOs(string text)
    {
        const string gone = "REMOVED";
        var joined = Regex.Replace(text, @"\\\r?\n[ \t]*", "");                 // long lines are wrapped with a backslash, also inside a value
        var section = "";
        var lines = joined.Split('\n');
        var changed = false;
        for (int i = 0; i < lines.Length; i++)
        {
            var l = lines[i];
            if (l.StartsWith('/')) section = l;
            var n = RosSecret.Replace(l, m => Known(m.Groups[2].Value.Trim('"')) ? m.Value : $"{m.Groups[1].Value}={gone}");
            if (section.StartsWith("/snmp community")) n = RosName.Replace(n, m => Known(m.Groups[1].Value.Trim('"')) ? m.Value : "name=" + gone);
            if (n == l) continue;
            lines[i] = n;
            changed = true;
        }
        return changed ? string.Join("\n", lines) : text;
    }

    // ------------------------------------------------------------------ private.bin

    private sealed class PrivateLogin { public VendorAccount Login { get; set; } = new(); public string Password { get; set; } = ""; public string PrivPassword { get; set; } = ""; }

    private static byte[] PrivateZip(List<VendorAccount> logins, List<(string rel, byte[] data, DateTime time)> files, List<ConfigSnapshot> index)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            var list = logins.Select(a =>
            {
                var c = Copy(a);                                                // saved passwords only: one typed for this session was not to be kept
                var p = new PrivateLogin { Login = c, Password = SecretBox.Unprotect(a.Secret), PrivPassword = SecretBox.Unprotect(a.PrivSecret) };
                c.Secret = c.PrivSecret = c.LastStatus = "";
                return p;
            }).ToList();
            Add(zip, LoginsName, JsonSerializer.SerializeToUtf8Bytes(list, Pretty), DateTime.UtcNow);
            if (files.Count > 0) Add(zip, DataDir + ConfigIndex, JsonSerializer.SerializeToUtf8Bytes(index, Pretty), DateTime.UtcNow);
            foreach (var (rel, data, time) in files) Add(zip, DataDir + rel, data, time);
        }
        return ms.ToArray();
    }

    // "NRP1" | iterations (4) | salt (16) | nonce (12) | tag (16) | AES-256-GCM
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("NRP1");
    private const int Iterations = 600_000, Head = 4 + 4 + 16 + 12;

    private static byte[] Key(string password, ReadOnlySpan<byte> salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormC)), salt, iterations, HashAlgorithmName.SHA256, 32);

    private static byte[] Encrypt(byte[] data, string password)
    {
        var r = new byte[Head + 16 + data.Length];
        Magic.CopyTo(r, 0);
        BitConverter.TryWriteBytes(r.AsSpan(4), Iterations);
        RandomNumberGenerator.Fill(r.AsSpan(8, 28));
        using var aes = new AesGcm(Key(password, r.AsSpan(8, 16), Iterations), 16);
        aes.Encrypt(r.AsSpan(24, 12), data, r.AsSpan(Head + 16), r.AsSpan(Head, 16), r.AsSpan(0, Head));
        return r;
    }

    private static byte[] Decrypt(byte[] d, string password)
    {
        if (d.Length < Head + 16 || !d.AsSpan(0, 4).SequenceEqual(Magic)) throw new SiteArchiveException("The encrypted part of the file is damaged. Import it without a password to get the rest.");
        var it = BitConverter.ToInt32(d, 4);
        if (it is < 1000 or > 10_000_000) throw new SiteArchiveException("The encrypted part of the file is damaged. Import it without a password to get the rest.");
        var r = new byte[d.Length - Head - 16];
        using var aes = new AesGcm(Key(password, d.AsSpan(8, 16), it), 16);
        try { aes.Decrypt(d.AsSpan(24, 12), d.AsSpan(Head + 16), d.AsSpan(Head, 16), r, d.AsSpan(0, Head)); }
        catch (CryptographicException) { throw new SiteArchiveException("The password is wrong. Nothing was imported. Leave it empty to import the site without logins and passwords."); }
        return r;
    }

    // ------------------------------------------------------------------ look into a file

    public sealed record Info(string File, SiteManifest Manifest, int Scans, int Configs, bool HasPrivate);

    public static Info Inspect(string file)
    {
        using var zip = Open(file);
        var man = ReadManifest(zip, file);
        var rel = Names(zip).ToList();
        return new Info(file, man, rel.Count(r => PartOf(r) == Part.Scan && r.EndsWith("/scan.json", StringComparison.OrdinalIgnoreCase)), rel.Count(r => PartOf(r) == Part.Config), zip.GetEntry(PrivateName) is not null);
    }

    private static IEnumerable<string> Names(ZipArchive zip) => zip.Entries.Where(e => e.FullName.StartsWith(DataDir)).Select(e => e.FullName[DataDir.Length..]);

    private static ZipArchive Open(string file)
    {
        try { return ZipFile.OpenRead(file); }
        catch (InvalidDataException)
        {
            throw new SiteArchiveException(file.EndsWith("." + Models.PlanFile.SiteExt, StringComparison.OrdinalIgnoreCase) || file.EndsWith("." + Models.PlanFile.PlanExt, StringComparison.OrdinalIgnoreCase)
                ? "This is a rack file. Open it with Load on the Rack / Ports page."
                : $"{Path.GetFileName(file)} is not a NetRecon site file, or it is damaged.");
        }
    }

    private static SiteManifest ReadManifest(ZipArchive zip, string file)
    {
        SiteManifest? m = null;
        try { if (zip.GetEntry(ManifestName) is { Length: < 50_000_000 } e) m = JsonSerializer.Deserialize<SiteManifest>(ReadEntry(e)); }
        catch (Exception x) when (x is JsonException or InvalidDataException) { }
        if (m is null || m.Format != SiteManifest.FormatId) throw new SiteArchiveException($"{Path.GetFileName(file)} is not a NetRecon site file, or it is damaged.");
        if (m.FileVersion > 1) throw new SiteArchiveException($"This file was made with a newer NetRecon ({m.AppVersion}). Update NetRecon first.");
        m.Site ??= ""; m.Ranges ??= ""; m.AppVersion ??= ""; m.Logins ??= new();
        return m;
    }

    /// <summary>Never more than the size the file states, whatever is really packed in there.</summary>
    private static byte[] ReadEntry(ZipArchiveEntry e)
    {
        if (e.Length > MaxTextFile) throw new InvalidDataException(e.FullName + " is too large");
        var data = new byte[e.Length];
        using var s = e.Open();
        if (s.ReadAtLeast(data, data.Length, false) < data.Length || s.ReadByte() >= 0) throw new InvalidDataException(e.FullName + " is damaged");
        return data;
    }

    // ------------------------------------------------------------------ import

    /// <param name="Site">Name of the site here, new or existing.</param>
    /// <param name="TakeState">Existing site: use the rack, map, notes, alerts … of the file (the ones here are moved to a backup folder).</param>
    /// <param name="Known">Copies of all logins saved here.</param>
    public sealed record ImportJob(string File, string Site, string Folder, bool TakeState, string? Password, List<VendorAccount> Known);

    public sealed class ImportResult
    {
        public int Scans, ScansKept, Configs, ConfigsLeftOut, Damaged;
        public List<string> Taken { get; } = new();
        /// <summary>Things that were here already and stayed as they are.</summary>
        public List<string> Kept { get; } = new();
        public string Backup { get; set; } = "";
        public string Ranges { get; set; } = "";
        /// <summary>To add to the saved logins.</summary>
        public List<VendorAccount> NewLogins { get; } = new();
        /// <summary>A login that is here without a password, with the one from the file: id, user, password, privacy password.</summary>
        public List<(string id, string user, string pass, string priv)> Fill { get; } = new();
        public int LoginsWithoutPassword;
    }

    private sealed record Item(string Rel, byte[] Data, DateTime Time);

    public static ImportResult Import(ImportJob job)
    {
        var res = new ImportResult();
        using var zip = Open(job.File);
        var man = ReadManifest(zip, job.File);
        res.Ranges = man.Ranges;
        if (zip.Entries.Count > MaxEntries) throw new SiteArchiveException("The file has too many entries to be a NetRecon site.");
        CheckSpace(job.Folder, zip.Entries.Sum(e => e.Length));

        // the password first: a wrong one must not leave half an import behind
        ZipArchive? priv = null;
        if (!string.IsNullOrEmpty(job.Password) && zip.GetEntry(PrivateName) is { } pe)
        {
            var plain = Decrypt(ReadEntry(pe), job.Password);
            try { priv = new ZipArchive(new MemoryStream(plain), ZipArchiveMode.Read); }
            catch (InvalidDataException) { throw new SiteArchiveException("The encrypted part of the file is damaged. Import it without a password to get the rest."); }
        }
        using var _ = priv;
        res.ConfigsLeftOut = priv is null ? man.ConfigsLeftOut : 0;
        var ids = MapLogins(job, man, priv, res);

        var created = !Directory.Exists(job.Folder);
        var backup = Path.Combine(job.Folder, $"before-import-{DateTime.Now:yyyyMMdd-HHmmss}");
        try
        {
            Directory.CreateDirectory(Path.Combine(job.Folder, "scans"));
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var entries = zip.Entries.Where(e => e.FullName.StartsWith(DataDir)).Select(e => (rel: e.FullName[DataDir.Length..], e))
                             .Where(x => PartOf(x.rel) != Part.None && seen.Add(x.rel)).ToList();

            foreach (var g in entries.Where(x => PartOf(x.rel) is Part.Scan or Part.Audit).GroupBy(x => x.rel[..x.rel.LastIndexOf('/')], StringComparer.OrdinalIgnoreCase))
                ImportScan(job, g.Key, g.Select(x => (x.rel, x.e)).ToList(), res);

            ImportConfigs(job, entries.Where(x => PartOf(x.rel) is Part.Config or Part.ConfigIndex).Select(x => (x.rel, x.e)).ToList(), priv, ids, res);

            foreach (var (rel, e) in entries.Where(x => PartOf(x.rel) == Part.State))
            {
                Item it;
                try { it = ForSite(new Item(rel, ReadEntry(e), Time(e)), job.Site, ids); }
                catch (Exception x) when (Bad(x)) { res.Damaged++; continue; }
                if (it.Rel.Length == 0) continue;
                var path = PathIn(job.Folder, it.Rel);
                var name = StateName(rel);
                if (File.Exists(path) && new FileInfo(path).Length > 0)
                {
                    if (File.ReadAllBytes(path).AsSpan().SequenceEqual(it.Data)) continue;
                    if (!job.TakeState) { if (!res.Kept.Contains(name)) res.Kept.Add(name); continue; }
                    var old = PathIn(backup, it.Rel);
                    Directory.CreateDirectory(Path.GetDirectoryName(old)!);
                    File.Copy(path, old, true);
                    res.Backup = backup;
                }
                Write(path, it.Data, it.Time);
                if (!res.Taken.Contains(name)) res.Taken.Add(name);
            }

            foreach (var (rel, e) in entries.Where(x => PartOf(x.rel) == Part.Extra))
            {
                // the bandwidth history of a MikroTik is in a folder named after its login
                var path = PathIn(job.Folder, Regex.Replace(rel, "^traffic/mikrotik-([^/]+)/", m => $"traffic/mikrotik-{ids.GetValueOrDefault(m.Groups[1].Value, m.Groups[1].Value)}/", RegexOptions.IgnoreCase));
                if (File.Exists(path)) continue;
                try { Write(path, ReadEntry(e), Time(e)); } catch (InvalidDataException) { res.Damaged++; }
            }
        }
        catch when (created)
        {
            try { Directory.Delete(job.Folder, true); } catch { }               // this import made it, so nothing else is in there
            throw;
        }
        return res;
    }

    private static bool Bad(Exception x) => x is InvalidDataException or JsonException or ArgumentException or InvalidOperationException;
    private static DateTime Time(ZipArchiveEntry e) => DateTime.SpecifyKind(e.LastWriteTime.DateTime, DateTimeKind.Utc);
    private static string PathIn(string folder, string rel) => Path.Combine(new[] { folder }.Concat(rel.Split('/')).ToArray());

    private static void CheckSpace(string folder, long need)
    {
        long free;
        try { free = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(folder))!).AvailableFreeSpace; } catch { return; }     // network share
        if (need > free - (100L << 20)) throw new SiteArchiveException($"The site needs {need / 1048576.0:0} MB, and only {free / 1048576.0:0} MB are free on the drive of the data folder.");
    }

    private static void Write(string path, byte[] data, DateTime utc)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path + ".tmp", data);
        File.SetLastWriteTimeUtc(path + ".tmp", utc);
        File.Move(path + ".tmp", path, true);
    }

    private static void ImportScan(ImportJob job, string dir, List<(string rel, ZipArchiveEntry e)> files, ImportResult res)
    {
        var isScan = PartOf(files[0].rel) == Part.Scan;
        var target = PathIn(job.Folder, dir);
        if (File.Exists(Path.Combine(target, "scan.json"))) { if (isScan) res.ScansKept++; return; }
        var list = new List<Item>();
        try
        {
            foreach (var (rel, e) in files) list.Add(new Item(rel, ReadEntry(e), Time(e)));
            var i = list.FindIndex(x => x.Rel.EndsWith("/scan.json", StringComparison.OrdinalIgnoreCase));
            if (i < 0) { res.Damaged++; return; }
            var root = ParseJson(list[i].Data) as JsonObject ?? throw new InvalidDataException("scan.json is not a scan");
            if (root["meta"] is not JsonObject meta) root["meta"] = meta = new JsonObject();
            // opening a scan switches the app to the site named in it
            if (!AppState.SameSite(meta["site"]?.ToString(), job.Site)) { meta["site"] = job.Site; list[i] = list[i] with { Data = Utf8.GetBytes(root.ToJsonString(Plain)) }; }
            list.Add(list[i]); list.RemoveAt(i);                                // last: a folder with a scan.json is complete
        }
        catch (Exception x) when (Bad(x)) { res.Damaged++; return; }
        foreach (var it in list) Write(PathIn(job.Folder, it.Rel), it.Data, it.Time);
        // the newest scan of a site is found by the time of its folder
        try { Directory.SetLastWriteTimeUtc(target, ScanTime(Path.GetFileName(target)) ?? list[^1].Time); } catch (IOException) { }
        if (isScan) res.Scans++;
    }

    private static DateTime? ScanTime(string folder) =>
        DateTime.TryParseExact(folder, "yyyy-MM-dd_HHmmss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;

    /// <summary>Files that name the site or a login inside. Rel "" = not wanted.</summary>
    private static Item ForSite(Item it, string site, Dictionary<string, string> ids)
    {
        if (it.Rel.Equals(RackEditor, StringComparison.OrdinalIgnoreCase)) return it with { Rel = RackEditorFile(site) };
        if (Path.GetExtension(it.Rel).ToLowerInvariant() != ".json") return it;
        var node = ParseJson(it.Data);
        if (it.Rel.StartsWith("vendor/", StringComparison.OrdinalIgnoreCase))
        {
            if (node is not JsonObject o) throw new InvalidDataException(it.Rel);
            var id = Path.GetFileNameWithoutExtension(it.Rel);
            if (!ids.TryGetValue(id, out var here)) return it with { Rel = "" };
            if (here == id && o["AccountId"]?.ToString() == id) return it;
            o["AccountId"] = here;
            return it with { Rel = $"vendor/{here}.json", Data = Utf8.GetBytes(o.ToJsonString()) };
        }
        if (it.Rel.Equals("monitor_changes.json", StringComparison.OrdinalIgnoreCase) && node is JsonArray runs)
        {
            foreach (var r in runs.OfType<JsonObject>()) r["Site"] = site;
            return it with { Data = Utf8.GetBytes(runs.ToJsonString()) };
        }
        return it;
    }

    private static List<ConfigSnapshot> ReadIndex(string path) { try { return File.Exists(path) ? ParseIndex(Read(path)) : new(); } catch (IOException) { return new(); } }
    private static List<ConfigSnapshot> ParseIndex(byte[] json)
    {
        try { return (JsonSerializer.Deserialize<List<ConfigSnapshot?>>(json) ?? new()).Where(s => s?.File is not null).Select(s => s!).ToList(); }
        catch (JsonException) { return new(); }
    }

    private static void ImportConfigs(ImportJob job, List<(string rel, ZipArchiveEntry e)> open, ZipArchive? priv, Dictionary<string, string> ids, ImportResult res)
    {
        var files = open.ToDictionary(x => x.rel, x => (open: (ZipArchiveEntry?)x.e, full: (ZipArchiveEntry?)null), StringComparer.OrdinalIgnoreCase);
        if (priv is not null)
            foreach (var e in priv.Entries.Where(e => e.FullName.StartsWith(DataDir)))
            {
                var rel = e.FullName[DataDir.Length..];
                if (PartOf(rel) is Part.Config or Part.ConfigIndex) files[rel] = (files.GetValueOrDefault(rel).open, e);
            }
        if (files.Count == 0) return;
        var index = new List<ConfigSnapshot>();
        try { if (files.TryGetValue(ConfigIndex, out var ix)) index = ParseIndex(ReadEntry((ix.full ?? ix.open)!)); } catch (InvalidDataException) { res.Damaged++; }
        var added = new List<ConfigSnapshot>();
        foreach (var (rel, f) in files.Where(x => PartOf(x.Key) == Part.Config))
        {
            try
            {
                var path = PathIn(job.Folder, rel);
                var e = (f.full ?? f.open)!;
                var data = ReadEntry(e);
                // imported before without the password: the full file takes the place of the one with the passwords removed
                if (File.Exists(path) && (f.full is null || f.open is null || !File.ReadAllBytes(path).AsSpan().SequenceEqual(ReadEntry(f.open)))) continue;
                Write(path, data, Time(e));
                res.Configs++;
            }
            catch (InvalidDataException) { res.Damaged++; continue; }
            var name = Path.GetFileName(rel);
            if (index.FirstOrDefault(s => s.File.Equals(name, StringComparison.OrdinalIgnoreCase)) is not { } snap) continue;
            snap.AccountId = ids.GetValueOrDefault(snap.AccountId ?? "", snap.AccountId ?? "");
            added.Add(snap);
        }
        if (added.Count > 0) ConfigStore.AddToIndex(job.Folder, added);
    }

    /// <summary>
    /// Decides which saved login here stands for each login of the file. Imported logins always belong to the imported site only.
    /// Returns id in the file → id here.
    /// </summary>
    private static Dictionary<string, string> MapLogins(ImportJob job, SiteManifest man, ZipArchive? priv, ImportResult res)
    {
        var full = new List<PrivateLogin>();
        if (priv?.GetEntry(LoginsName) is { } e)
            try { full = JsonSerializer.Deserialize<List<PrivateLogin>>(ReadEntry(e)) ?? new(); }
            catch (Exception x) when (Bad(x)) { throw new SiteArchiveException("The encrypted part of the file is damaged. Import it without a password to get the rest."); }
        var map = new Dictionary<string, string>();
        var known = job.Known.ToList();
        foreach (var p in full.Concat(man.Logins.Where(a => a is not null && full.All(f => f?.Login?.Id != a.Id)).Select(a => new PrivateLogin { Login = a })))
        {
            if (p?.Login is not { } a) continue;
            var id = a.Id ?? "";
            if (a.Kind is null || VendorKind.All.All(k => k.Id != a.Kind) || a.Host is null || map.ContainsKey(id)) continue;
            p.Password ??= ""; p.PrivPassword ??= "";
            a.User ??= ""; a.Name ??= ""; a.Site ??= ""; a.SnmpAuth ??= ""; a.SnmpPriv ??= "";
            bool Same(VendorAccount k) => k.Kind == a.Kind && k.Host.Trim().Equals(a.Host.Trim(), StringComparison.OrdinalIgnoreCase) && k.Port == a.Port && k.Site == a.Site &&
                                          (k.User == a.User || k.User.Length == 0 || a.User.Length == 0) && (a.Kind != "snmp" || SecretBox.Unprotect(k.Secret) == p.Password);
            var here = known.Where(k => AppState.SameSite(k.NetSite, job.Site) || k.NetSite == VendorService.AllSites && k.Id == id).OrderByDescending(k => k.Id == id).FirstOrDefault(Same);
            if (here is not null)
            {
                map[id] = here.Id;
                if (p.Password.Length > 0 && here.Secret.Length == 0 && here.NetSite != VendorService.AllSites) res.Fill.Add((here.Id, a.User, p.Password, p.PrivPassword));
                continue;
            }
            if (!Regex.IsMatch(id, "^[A-Za-z0-9]{1,40}$") || known.Any(k => k.Id == id)) a.Id = new VendorAccount().Id;
            map[id] = a.Id!;
            a.NetSite = job.Site;
            a.Secret = a.PrivSecret = a.LastStatus = "";
            a.Remember = true;
            a.SetSecret(p.Password);
            a.SetPrivSecret(p.PrivPassword);
            if (!a.HasSecrets) res.LoginsWithoutPassword++;
            known.Add(a);
            res.NewLogins.Add(a);
        }
        return map;
    }
}
