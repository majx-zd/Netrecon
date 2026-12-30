using System;
using System.Collections.Generic;
using System.Linq;

namespace NetReconDesk.Services.Tools;

/// <summary>Counters of one interface as the device reports them. In = received by the port, Out = sent by it.</summary>
public sealed record PortCounters(string Key, string Name)
{
    public string Note { get; init; } = "";
    public bool Up { get; init; }
    /// <summary>A real port (copper, SFP, radio), not a VLAN, bridge or tunnel.</summary>
    public bool Physical { get; init; } = true;
    public double SpeedMbps { get; init; }
    public ulong InBytes { get; init; }
    public ulong OutBytes { get; init; }
    public ulong? InPackets { get; init; }
    public ulong? OutPackets { get; init; }
    public ulong? Errors { get; init; }
    /// <summary>Old 32-bit counters start again from 0 every 4 GB.</summary>
    public bool Counter32 { get; init; }
}

/// <summary>One reading of a device. At = seconds on a steady clock, Uptime = device uptime in seconds (null = unknown).</summary>
public sealed record TrafficReading(double At, DateTime Time, double? Uptime, IReadOnlyList<PortCounters> Ports);

/// <summary>Live rate at one moment in bits per second; NaN = no value (first reading, restart, connection lost).</summary>
public readonly record struct TrafficPoint(DateTime Time, double In, double Out);

/// <summary>What is known about one port since monitoring was started.</summary>
public sealed class PortTraffic
{
    public PortTraffic(PortCounters c) { Now = c; First = c; }
    public PortCounters Now { get; internal set; }
    internal PortCounters First { get; set; }
    public List<TrafficPoint> History { get; } = new();
    public double In { get; internal set; } = double.NaN;
    public double Out { get; internal set; } = double.NaN;
    public double PeakIn { get; internal set; }
    public double PeakOut { get; internal set; }
    /// <summary>Bytes since monitoring started.</summary>
    public double SessionIn { get; internal set; }
    public double SessionOut { get; internal set; }

    public double Average(TimeSpan span, DateTime now)
    {
        double sum = 0; int n = 0;
        for (int i = History.Count - 1; i >= 0 && now - History[i].Time <= span; i--)
            if (!double.IsNaN(History[i].In)) { sum += History[i].In + History[i].Out; n++; }
        return n == 0 ? 0 : sum / n;
    }
}

/// <summary>Turns counter readings into rates and keeps an hour of them per port.</summary>
public sealed class TrafficTracker
{
    public static readonly TimeSpan Keep = TimeSpan.FromHours(1);
    /// <summary>Many switches refresh their counters only every few seconds: a reading identical to the last one is not a drop to zero.</summary>
    private const double StaleSeconds = 15;
    private TrafficReading? _last;
    /// <summary>_last is the first reading after Start or after an interruption; _repeated = the device gave the same values again.</summary>
    private bool _first = true, _repeated;
    public List<PortTraffic> Ports { get; } = new();

    /// <summary>Returns false when the reading brought nothing new.</summary>
    public bool Add(TrafficReading r)
    {
        var last = _last;
        double dt = last is null ? 0 : r.At - last.At;
        bool restarted = last?.Uptime is { } u0 && r.Uptime is { } u1 && u1 < u0;
        var old = last?.Ports.ToDictionary(p => p.Key) ?? new();
        if (last is not null && !restarted && dt < StaleSeconds && r.Ports.Count == last.Ports.Count &&
            r.Ports.All(p => old.TryGetValue(p.Key, out var o) && o.InBytes == p.InBytes && o.OutBytes == p.OutBytes && o.Up == p.Up)) { _repeated = true; return false; }
        // a device that repeats values may have given an old first one: its age is unknown, so no rate is made from it
        bool usable = !restarted && !(_first && _repeated);
        _first = last is null;
        _repeated = false;

        var known = Ports.ToDictionary(p => p.Now.Key);
        foreach (var c in r.Ports)
        {
            if (!known.TryGetValue(c.Key, out var t)) { t = new PortTraffic(c); Ports.Add(t); }
            double bin = double.NaN, bout = double.NaN;
            if (usable && dt > 0.05 && old.TryGetValue(c.Key, out var o) && o.Counter32 == c.Counter32)
            {
                var din = Delta(o.InBytes, c.InBytes, c.Counter32);
                var dout = Delta(o.OutBytes, c.OutBytes, c.Counter32);
                if (din is { } a && dout is { } b)
                {
                    bin = a * 8 / dt;
                    bout = b * 8 / dt;
                    t.SessionIn += a;
                    t.SessionOut += b;
                    t.PeakIn = Math.Max(t.PeakIn, bin);
                    t.PeakOut = Math.Max(t.PeakOut, bout);
                }
            }
            t.Now = c;
            Push(t, r.Time, bin, bout);
        }
        var present = r.Ports.Select(p => p.Key).ToHashSet();
        foreach (var gone in Ports.Where(p => !present.Contains(p.Now.Key)))   // unplugged USB adapter, closed tunnel
        {
            gone.Now = gone.Now with { Up = false };
            Push(gone, r.Time, double.NaN, double.NaN);
        }
        _last = r;
        return true;
    }

    /// <summary>The device did not answer: the chart gets a hole, and the next reading does not count the time in between as traffic.</summary>
    public void Lost(DateTime now)
    {
        _last = null;
        _first = true;
        _repeated = false;
        foreach (var p in Ports) Push(p, now, double.NaN, double.NaN);
    }

    private static void Push(PortTraffic t, DateTime time, double i, double o)
    {
        t.In = i;
        t.Out = o;
        t.History.Add(new TrafficPoint(time, i, o));
        int drop = 0;
        while (drop < t.History.Count && time - t.History[drop].Time > Keep) drop++;
        if (drop > 0) t.History.RemoveRange(0, drop);
    }

    /// <summary>Null when the counter was reset (a 64-bit one never wraps in practice).</summary>
    private static double? Delta(ulong before, ulong now, bool counter32) =>
        now >= before ? now - before : counter32 && before <= uint.MaxValue ? now + (double)(1UL << 32) - before : null;
}

public static class TrafficText
{
    public static string Rate(double bps) => double.IsNaN(bps) ? "–" : bps switch
    {
        < 1 => "0", < 1e3 => $"{bps:0} b/s", < 1e6 => $"{Short(bps / 1e3)} kb/s", < 1e9 => $"{Short(bps / 1e6)} Mb/s", _ => $"{Short(bps / 1e9)} Gb/s",
    };
    public static string Bytes(double b) => b switch
    {
        < 1024 => $"{b:0} B", < 1048576 => $"{Short(b / 1024)} KB", < 1073741824 => $"{Short(b / 1048576)} MB",
        < 1099511627776 => $"{Short(b / 1073741824)} GB", _ => $"{Short(b / 1099511627776)} TB",
    };
    public static string Count(ulong? n) => n switch
    {
        null => "–", < 10_000 => n.Value.ToString(), < 1_000_000 => $"{Short(n.Value / 1e3)} k", < 1_000_000_000 => $"{Short(n.Value / 1e6)} M", _ => $"{Short(n.Value / 1e9)} G",
    };
    public static string Speed(double mbps) => mbps <= 0 ? "" : mbps >= 1000 ? $"{mbps / 1000:0.#}G" : $"{mbps:0}M";
    private static string Short(double v) => v >= 100 ? v.ToString("0") : v.ToString("0.0");
}
