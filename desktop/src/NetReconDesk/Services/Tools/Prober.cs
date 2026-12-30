using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Services.Tools;

/// <summary>Answer to one echo request. Expired = a router on the way answered because the hop limit ran out.</summary>
public sealed record ProbeReply(bool Ok, bool Expired, string Address, double Ms, string Status);

/// <summary>Something that can send an echo request with a hop limit: this PC, or a MikroTik over its API.</summary>
public interface IProber : IAsyncDisposable
{
    /// <summary>Several requests may be under way at once.</summary>
    bool Parallel { get; }
    Task<ProbeReply> SendAsync(IPAddress target, int ttl, int timeoutMs, CancellationToken ct);
}

public sealed class PcProber : IProber
{
    public bool Parallel => true;

    public async Task<ProbeReply> SendAsync(IPAddress target, int ttl, int timeoutMs, CancellationToken ct)
    {
        using var ping = new Ping();
        var sw = Stopwatch.StartNew();
        try
        {
            var r = await ping.SendPingAsync(target, timeoutMs, new byte[32], new PingOptions(ttl, false));
            var ms = sw.Elapsed.TotalMilliseconds;
            var from = r.Address?.ToString() ?? "";
            return r.Status switch
            {
                IPStatus.Success => new(true, false, from, r.RoundtripTime, "reply"),
                // .NET gives no round-trip time for these, so it is measured here
                IPStatus.TtlExpired or IPStatus.TimeExceeded => new(false, true, from, Math.Round(ms), "hop limit reached"),
                IPStatus.TimedOut => new(false, false, "", 0, "timed out"),
                _ => new(false, false, from is "0.0.0.0" or "::" ? "" : from, 0, PingService.Humanize(r.Status)),
            };
        }
        catch (PingException e) { return new(false, false, "", 0, e.InnerException?.Message ?? e.Message); }
    }

    public ValueTask DisposeAsync() => default;
}

/// <summary>The router sends the ping, so it shows the path from the site itself (also when this PC is somewhere else). Needs the "test" policy.</summary>
public sealed class RouterOsProber : IProber
{
    private readonly VendorAccount _account;
    private RouterOsApi? _api;
    public RouterOsProber(VendorAccount a) { _account = a; }
    public bool Parallel => false;

    public async Task<ProbeReply> SendAsync(IPAddress target, int ttl, int timeoutMs, CancellationToken ct)
    {
        _api ??= await RouterOsApi.OpenAsync(_account, ct);
        try
        {
            var r = (await _api.PrintAsync("/ping", ct, "=address=" + target, "=count=1", "=ttl=" + ttl)).FirstOrDefault();
            if (r is null) return new(false, false, "", 0, "timed out");
            var status = r.GetValueOrDefault("status", "");
            var host = r.GetValueOrDefault("host", "");
            var ms = Millis(r.GetValueOrDefault("time", ""));
            if (status.Contains("ttl exceeded", StringComparison.OrdinalIgnoreCase)) return new(false, true, host, ms ?? 0, "hop limit reached");
            if (status.Contains("timeout", StringComparison.OrdinalIgnoreCase)) return new(false, false, "", 0, "timed out");
            if (ms is { } t && (status.Length == 0 || status == "echo reply")) return new(true, false, host, t, "reply");
            return new(false, false, host, 0, status.Length > 0 ? status : "timed out");
        }
        catch (RouterOsTrapException e) when (e.Message.Contains("permission", StringComparison.OrdinalIgnoreCase))
        { throw new VendorException($"The router refused to ping: the user {_account.User} needs the \"test\" policy (System → Users → Groups)."); }
        catch (RouterOsTrapException e) { return new(false, false, "", 0, e.Message); }
    }

    /// <summary>"12ms", "12ms345us", "1s20ms" → milliseconds</summary>
    private static double? Millis(string s)
    {
        double sum = 0;
        var parts = Regex.Matches(s, @"([\d.]+)(us|ms|s)");
        foreach (Match m in parts)
            sum += double.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) * (m.Groups[2].Value switch { "us" => 0.001, "ms" => 1, _ => 1000 });
        return parts.Count == 0 ? null : sum;
    }

    public async ValueTask DisposeAsync() { if (_api is not null) await _api.DisposeAsync(); }
}

public sealed record TraceHop(int Number, IReadOnlyList<ProbeReply> Replies)
{
    public string Address => Replies.FirstOrDefault(r => r.Address.Length > 0)?.Address ?? "";
    public bool Answered => Replies.Any(r => r.Ok || r.Expired);
    public bool Reached => Replies.Any(r => r.Ok);
    /// <summary>A router on the way says it can't deliver ("host unreachable").</summary>
    public string Refused => Reached || Replies.Any(r => r.Expired) ? "" : Replies.FirstOrDefault(r => r.Address.Length > 0)?.Status ?? "";
}

public static class Tracer
{
    public const int SilentLimit = 8;

    public static async Task<IPAddress> ResolveAsync(string host, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out var ip)) return ip;
        try { return (await Dns.GetHostAddressesAsync(host, ct).WaitAsync(TimeSpan.FromSeconds(8), ct)).OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).First(); }
        catch (Exception) when (!ct.IsCancellationRequested) { throw new VendorException($"The name {host} could not be found."); }
    }

    /// <summary>Raises the hop limit one by one until the target answers. Returns the last line to show.</summary>
    public static async Task<string> RunAsync(IProber p, IPAddress target, int maxHops, Action<TraceHop> onHop, CancellationToken ct)
    {
        const int tries = 3, timeout = 1500;
        int silent = 0;
        for (int ttl = 1; ttl <= maxHops; ttl++)
        {
            ct.ThrowIfCancellationRequested();
            var replies = new List<ProbeReply>();
            if (p.Parallel) replies.AddRange(await Task.WhenAll(Enumerable.Range(0, tries).Select(_ => p.SendAsync(target, ttl, timeout, ct))));
            else
                for (int i = 0; i < tries; i++) replies.Add(await p.SendAsync(target, ttl, timeout, ct));
            var hop = new TraceHop(ttl, replies);
            onHop(hop);
            if (hop.Reached) return $"Reached {target} in {ttl} {(ttl == 1 ? "hop" : "hops")}.";
            if (hop.Refused.Length > 0) return $"Stopped at hop {ttl}: {hop.Address} says {hop.Refused}.";
            if (!hop.Answered && replies.All(r => r.Status != "timed out")) return $"Stopped: {replies[0].Status}.";   // no route, no permission
            silent = hop.Answered ? 0 : silent + 1;
            if (silent >= SilentLimit) return $"Stopped after {SilentLimit} hops without an answer. The target is down, or a firewall on the way drops ping.";
        }
        return $"{target} not reached within {maxHops} hops.";
    }
}
