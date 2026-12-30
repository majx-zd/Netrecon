using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;

namespace NetReconDesk.Services;

public readonly record struct PingHop(int Seq, bool Ok, long Ms, string Status);

/// <summary>
/// ICMP echo to a single host, cross-platform via System.Net.NetworkInformation.
/// On Windows no admin is needed; on Linux raw ICMP may need privileges (we surface the error instead of failing silently).
/// </summary>
public static class PingService
{
    public static async Task RunAsync(string ip, int count, Action<PingHop> onHop, CancellationToken ct, int timeoutMs = 2000, int gapMs = 700)
    {
        using var ping = new Ping();
        var buffer = new byte[32];
        for (int i = 1; i <= count && !ct.IsCancellationRequested; i++)
        {
            PingHop hop;
            try
            {
                var r = await ping.SendPingAsync(ip, timeoutMs, buffer);
                hop = r.Status == IPStatus.Success
                    ? new PingHop(i, true, r.RoundtripTime, "ok")
                    : new PingHop(i, false, 0, Humanize(r.Status));
            }
            catch (Exception e)
            {
                hop = new PingHop(i, false, 0, e.InnerException?.Message ?? e.Message);
            }
            onHop(hop);
            if (i < count && !ct.IsCancellationRequested)
                try { await Task.Delay(gapMs, ct); } catch (OperationCanceledException) { }
        }
    }

    public static (int sent, int recv, double loss, long min, long max, double avg) Summarize(IReadOnlyList<PingHop> hops)
    {
        int sent = hops.Count;
        var ok = hops.Where(h => h.Ok).Select(h => h.Ms).ToList();
        int recv = ok.Count;
        double loss = sent == 0 ? 0 : 100.0 * (sent - recv) / sent;
        return recv == 0 ? (sent, 0, loss, 0, 0, 0) : (sent, recv, loss, ok.Min(), ok.Max(), ok.Average());
    }

    public static string Humanize(IPStatus s) => s switch
    {
        IPStatus.TimedOut => "timed out",
        IPStatus.DestinationHostUnreachable or IPStatus.DestinationUnreachable => "host unreachable",
        IPStatus.DestinationNetworkUnreachable => "network unreachable",
        IPStatus.DestinationPortUnreachable => "port unreachable",
        IPStatus.TtlExpired => "TTL expired",
        IPStatus.BadDestination => "bad destination",
        _ => s.ToString(),
    };
}
