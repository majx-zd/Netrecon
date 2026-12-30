using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace NetReconDesk.Services.Tools;

/// <summary>What one port did in one <see cref="TrafficBucket"/>. Seconds = time really measured; peaks in bit/s.</summary>
public sealed class PortSum
{
    public double In, Out, PeakIn, PeakOut, Seconds;
    public void Add(double bytesIn, double bytesOut, double peakIn, double peakOut, double seconds)
    {
        In += bytesIn;
        Out += bytesOut;
        PeakIn = Math.Max(PeakIn, peakIn);
        PeakOut = Math.Max(PeakOut, peakOut);
        Seconds += seconds;
    }
}

/// <summary>Five minutes of traffic of one device.</summary>
public sealed class TrafficBucket
{
    public const int Seconds = 300;
    public TrafficBucket(DateTime startUtc) => Start = startUtc;
    public DateTime Start { get; }
    public Dictionary<string, PortSum> Ports { get; } = new();
    public static DateTime StartOf(DateTime utc) => new(utc.Ticks - utc.Ticks % (Seconds * TimeSpan.TicksPerSecond), DateTimeKind.Utc);
}

/// <summary>Id = name of the port, which survives a renumbering after a reboot of the device.</summary>
public sealed record TrafficPort(string Id, string Name, string Note, bool Physical, double SpeedMbps);

/// <summary>One port over a period, cut into equal slots.</summary>
public sealed class PortSeries
{
    public PortSeries(TrafficPort info, int slots) { Info = info; Slots = new PortSum[slots]; }
    public TrafficPort Info { get; internal set; }
    /// <summary>Null = nothing recorded.</summary>
    public PortSum?[] Slots { get; }
    public PortSum Total { get; } = new();
    /// <summary>Rates of the single five-minute buckets, for the 95th percentile.</summary>
    internal List<float> RatesIn { get; } = new();
    internal List<float> RatesOut { get; } = new();
    public double AverageIn => Total.Seconds > 0 ? Total.In * 8 / Total.Seconds : 0;
    public double AverageOut => Total.Seconds > 0 ? Total.Out * 8 / Total.Seconds : 0;
    public double P95In => P95(RatesIn);
    public double P95Out => P95(RatesOut);

    private static double P95(List<float> rates)
    {
        if (rates.Count == 0) return 0;
        var s = rates.Order().ToList();
        return s[(int)Math.Ceiling(s.Count * 0.95) - 1];
    }
}

/// <summary>
/// Traffic history on disk: &lt;site&gt;\traffic\&lt;device&gt;\yyyy-MM.nrt, one file per month (UTC), only ever appended to.
///   file  = "NRT1" block*
///   block = B7, type, length (u32), FNV-1a of the payload (u32), payload; numbers in the payload are LEB128 varints
///   'P'   = port table: (number, physical, Mbit/s, id, name, note)*; a later entry replaces an earlier one
///   'T'   = five minutes: unix time / 300, seconds measured, then per port (step in number, own seconds?, idle?) and, unless idle, bytes in, bytes out, peak in, peak out (byte/s)
/// An idle port costs one byte. A block cut off by a power failure is skipped, the ones after it are still read.
/// </summary>
public static class TrafficStore
{
    private const byte Mark = 0xB7;
    private const int HeadSize = 10;
    private static readonly byte[] Magic = "NRT1"u8.ToArray();
    /// <summary>Older month files are deleted.</summary>
    public const int KeepMonths = 13;
    internal static readonly object Gate = new();

    public static string Folder(string site) => Path.Combine(AppState.Sites.SiteFolder(site), "traffic");
    public static string Folder(string site, string id) => Path.Combine(Folder(site), id);
    private static string MonthName(DateTime utc) => utc.ToString("yyyy-MM", CultureInfo.InvariantCulture);

    /// <summary>Devices with a history: folder name and title.</summary>
    public static List<(string Id, string Title)> Devices(string site)
    {
        var res = new List<(string, string)>();
        if (site.Length == 0 || !Directory.Exists(Folder(site))) return res;
        foreach (var d in Directory.GetDirectories(Folder(site)).Where(d => Months(d).Count > 0))
        {
            var id = Path.GetFileName(d);
            var title = id;
            try { title = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(d, "device.json")))?.GetValueOrDefault("title") ?? id; } catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { }
            res.Add((id, title));
        }
        return res;
    }

    public static void SaveTitle(string site, string id, string title)
    {
        lock (Gate)
        {
            Directory.CreateDirectory(Folder(site, id));
            File.WriteAllText(Path.Combine(Folder(site, id), "device.json"), JsonSerializer.Serialize(new Dictionary<string, string> { ["title"] = title }));
        }
    }

    public static void Delete(string site, string id)
    {
        lock (Gate) if (Directory.Exists(Folder(site, id))) Directory.Delete(Folder(site, id), true);
    }

    private static List<(DateTime Month, string File)> Months(string folder) =>
        !Directory.Exists(folder) ? new() : Directory.GetFiles(folder, "*.nrt")
            .Select(f => (DateTime.TryParseExact(Path.GetFileNameWithoutExtension(f), "yyyy-MM", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var m) ? m : default, f))
            .Where(x => x.Item1 != default).OrderBy(x => x.Item1).ToList();

    public static void Prune(string site, string id, DateTime nowUtc)
    {
        var oldest = new DateTime(nowUtc.Year, nowUtc.Month, 1, 0, 0, 0, DateTimeKind.Utc).AddMonths(-KeepMonths);
        lock (Gate) foreach (var (month, file) in Months(Folder(site, id))) if (month < oldest) File.Delete(file);
    }

    /// <summary>Time of the first recorded bucket.</summary>
    public static DateTime? First(string site, string id)
    {
        foreach (var (_, file) in Months(Folder(site, id)))
        {
            DateTime? first = null;
            Read(file, new(), (b, _) => { if (first is null || b.Start < first) first = b.Start; });
            if (first is not null) return first;
        }
        return null;
    }

    /// <summary>All ports of a device between two times, cut into slots. Extra = buckets that are not on disk yet.</summary>
    public static List<PortSeries> Load(string site, string id, DateTime fromUtc, DateTime toUtc, TimeSpan slot, IEnumerable<(TrafficBucket Bucket, IReadOnlyDictionary<string, TrafficPort> Ports)>? extra = null)
    {
        int slots = (int)Math.Ceiling((toUtc - fromUtc) / slot);
        var res = new Dictionary<string, PortSeries>();
        void Add(TrafficBucket b, Func<string, TrafficPort?> info)
        {
            if (b.Start < fromUtc || b.Start >= toUtc) return;
            int at = (int)((b.Start - fromUtc) / slot);
            foreach (var (port, s) in b.Ports)
            {
                if (s.Seconds <= 0 || info(port) is not { } pi) continue;
                if (!res.TryGetValue(port, out var p)) res[port] = p = new PortSeries(pi, slots);
                p.Info = pi;
                (p.Slots[at] ??= new PortSum()).Add(s.In, s.Out, s.PeakIn, s.PeakOut, s.Seconds);
                p.Total.Add(s.In, s.Out, s.PeakIn, s.PeakOut, s.Seconds);
                p.RatesIn.Add((float)(s.In * 8 / s.Seconds));
                p.RatesOut.Add((float)(s.Out * 8 / s.Seconds));
            }
        }
        foreach (var (month, file) in Months(Folder(site, id)))
            if (month < toUtc && month.AddMonths(1) > fromUtc)
                Read(file, new(), (b, ports) => Add(b, p => ports.GetValueOrDefault(p)));
        foreach (var (b, ports) in extra ?? Array.Empty<(TrafficBucket, IReadOnlyDictionary<string, TrafficPort>)>()) Add(b, p => ports.GetValueOrDefault(p));
        return res.Values.ToList();
    }

    // ------------------------------------------------------------------ the file format

    /// <summary>Port numbers of one month file.</summary>
    internal sealed class PortTable
    {
        public Dictionary<int, TrafficPort> ByNumber { get; } = new();
        public Dictionary<string, int> Numbers { get; } = new();
        public Dictionary<string, TrafficPort> ById { get; } = new();
        /// <summary>Highest number seen, also in traffic blocks whose table entry was damaged: it is never given to another port.</summary>
        public int Last = -1;
        public void Set(int n, TrafficPort p) { ByNumber[n] = p; Numbers[p.Id] = n; ById[p.Id] = p; Last = Math.Max(Last, n); }
    }

    internal static void Read(string file, PortTable table, Action<TrafficBucket, IReadOnlyDictionary<string, TrafficPort>>? bucket)
    {
        byte[] d;
        try
        {
            using var f = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            d = new byte[f.Length];
            d = d[..f.ReadAtLeast(d, d.Length, false)];
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return; }
        int i = Magic.Length;
        while (i + HeadSize <= d.Length)
        {
            uint len = BitConverter.ToUInt32(d, i + 2);
            if (d[i] != Mark || d[i + 1] is not ((byte)'P' or (byte)'T') || len > d.Length - i - HeadSize || Hash(d.AsSpan(i + HeadSize, (int)len)) != BitConverter.ToUInt32(d, i + 6)) { i++; continue; }
            var r = new Reader(d, i + HeadSize);
            int end = i + HeadSize + (int)len;
            if (d[i + 1] == 'P')
                while (r.At < end)
                {
                    int n = (int)r.Number();
                    bool physical = r.Number() != 0;
                    double speed = r.Number();
                    table.Set(n, new TrafficPort(r.Text(), r.Text(), r.Text(), physical, speed));
                }
            else
            {
                var b = new TrafficBucket(DateTime.UnixEpoch.AddSeconds(r.Number() * (double)TrafficBucket.Seconds));
                double common = r.Number();
                int n = -1;
                while (r.At < end)
                {
                    ulong head = r.Number();
                    n += (int)(head >> 2);
                    var s = new PortSum { Seconds = (head & 2) != 0 ? r.Number() : common };
                    if ((head & 1) == 0) { s.In = r.Number(); s.Out = r.Number(); s.PeakIn = r.Number() * 8.0; s.PeakOut = r.Number() * 8.0; }
                    table.Last = Math.Max(table.Last, n);
                    if (table.ByNumber.TryGetValue(n, out var p)) b.Ports[p.Id] = s;
                }
                bucket?.Invoke(b, table.ById);
            }
            i = end;
        }
    }

    internal static byte[] PortBlock(IEnumerable<(int Number, TrafficPort Port)> ports)
    {
        var m = new MemoryStream();
        foreach (var (n, p) in ports)
        {
            Number(m, (ulong)n);
            Number(m, p.Physical ? 1u : 0u);
            Number(m, (ulong)Math.Max(0, Math.Round(p.SpeedMbps)));
            foreach (var t in new[] { p.Id, p.Name, p.Note }) { var b = Encoding.UTF8.GetBytes(t); Number(m, (ulong)b.Length); m.Write(b); }
        }
        return Block('P', m.ToArray());
    }

    internal static byte[] TrafficBlock(TrafficBucket b, Dictionary<string, int> numbers)
    {
        var m = new MemoryStream();
        Number(m, (ulong)((b.Start - DateTime.UnixEpoch).TotalSeconds / TrafficBucket.Seconds));
        ulong Sec(PortSum s) => (ulong)Math.Clamp(Math.Round(s.Seconds), 1, TrafficBucket.Seconds * 2);
        var ports = b.Ports.Where(p => p.Value.Seconds > 0).Select(p => (n: numbers[p.Key], s: p.Value)).OrderBy(p => p.n).ToList();
        ulong common = ports.Count == 0 ? 0 : ports.GroupBy(p => Sec(p.s)).MaxBy(g => g.Count())!.Key;
        Number(m, common);
        int last = -1;
        foreach (var (n, s) in ports)
        {
            bool idle = s.In + s.Out <= 0, own = Sec(s) != common;
            Number(m, (ulong)(n - last) << 2 | (own ? 2u : 0u) | (idle ? 1u : 0u));
            last = n;
            if (own) Number(m, Sec(s));
            if (idle) continue;
            foreach (var v in new[] { s.In, s.Out, s.PeakIn / 8, s.PeakOut / 8 }) Number(m, (ulong)Math.Round(v));
        }
        return Block('T', m.ToArray());
    }

    private static byte[] Block(char type, byte[] payload)
    {
        var b = new byte[HeadSize + payload.Length];
        b[0] = Mark;
        b[1] = (byte)type;
        BitConverter.TryWriteBytes(b.AsSpan(2), (uint)payload.Length);
        BitConverter.TryWriteBytes(b.AsSpan(6), Hash(payload));
        payload.CopyTo(b, HeadSize);
        return b;
    }

    private static uint Hash(ReadOnlySpan<byte> d)
    {
        uint h = 2166136261;
        foreach (var b in d) h = (h ^ b) * 16777619;
        return h;
    }

    private static void Number(Stream s, ulong v)
    {
        while (v >= 0x80) { s.WriteByte((byte)(v | 0x80)); v >>= 7; }
        s.WriteByte((byte)v);
    }

    private struct Reader
    {
        private readonly byte[] _d;
        public int At;
        public Reader(byte[] d, int at) { _d = d; At = at; }
        public ulong Number()
        {
            ulong v = 0;
            for (int shift = 0; ; shift += 7) { byte b = _d[At++]; v |= (ulong)(b & 0x7F) << shift; if (b < 0x80) return v; }
        }
        public string Text() { int n = (int)Number(); At += n; return Encoding.UTF8.GetString(_d, At - n, n); }
    }

    /// <summary>Appends the buckets of one device.</summary>
    public sealed class Writer
    {
        private readonly string _site, _id;
        private string _file = "";
        private PortTable _table = new();
        private bool _closed;
        private TrafficBucket? _last;
        public Writer(string site, string id) { _site = site; _id = id; }

        /// <summary>After this nothing is written any more, so a history being deleted does not come back.</summary>
        public void Close() { lock (Gate) _closed = true; }

        public void Append(TrafficBucket b, IReadOnlyDictionary<string, TrafficPort> ports)
        {
            lock (Gate)
            {
                if (_closed || ReferenceEquals(b, _last) || b.Ports.Values.All(p => p.Seconds <= 0)) return;
                var file = Path.Combine(Folder(_site, _id), MonthName(b.Start) + ".nrt");
                if (file != _file || !File.Exists(file)) { _table = new(); Read(file, _table, null); _file = file; }
                var fresh = new List<(int, TrafficPort)>();
                foreach (var id in b.Ports.Keys)
                {
                    var p = ports[id];
                    if (_table.ById.TryGetValue(id, out var old) && old with { SpeedMbps = 0 } == p with { SpeedMbps = 0 } && (p.SpeedMbps <= 0 || Math.Round(p.SpeedMbps) == Math.Round(old.SpeedMbps))) continue;
                    if (p.SpeedMbps <= 0 && old is not null) p = p with { SpeedMbps = old.SpeedMbps };   // no link right now: keep the last known speed
                    int n = _table.Numbers.TryGetValue(id, out var k) ? k : _table.Last + 1;
                    _table.Set(n, p);
                    fresh.Add((n, p));
                }
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                    using var f = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.Read);
                    var data = new MemoryStream();
                    if (f.Position == 0) data.Write(Magic);
                    if (fresh.Count > 0) data.Write(PortBlock(fresh));
                    data.Write(TrafficBlock(b, _table.Numbers));
                    f.Write(data.GetBuffer(), 0, (int)data.Length);
                    _last = b;
                }
                catch { _file = ""; throw; }   // read the port table again before the next try
            }
        }
    }
}
