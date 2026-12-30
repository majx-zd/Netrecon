using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Services.Tools;

/// <summary>Somewhere interface counters can be read from. All of them only read.</summary>
public interface ITrafficSource : IAsyncDisposable
{
    Task<TrafficReading> ReadAsync(CancellationToken ct);
}

internal static class Clock
{
    public static TrafficReading Reading(double? uptime, IReadOnlyList<PortCounters> ports) =>
        new(Stopwatch.GetTimestamp() / (double)Stopwatch.Frequency, DateTime.Now, uptime, ports);
}

/// <summary>The network cards of the PC NetRecon runs on.</summary>
public sealed class PcTrafficSource : ITrafficSource
{
    private static readonly Regex Virtual = new("virtual|vEthernet|hyper-v|vmware|virtualbox|\\btap\\b|tap-|\\btun|wintun|radmin|tailscale|wireguard|zerotier|openvpn|hamachi|\\bvpn\\b|docker|^veth|^br-|loopback|bluetooth",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public Task<TrafficReading> ReadAsync(CancellationToken ct)
    {
        var list = new List<PortCounters>();
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            try
            {
                var s = n.GetIPStatistics();
                bool up = n.OperationalStatus == OperationalStatus.Up;
                long speed = 0;
                try { speed = n.Speed; } catch { }
                list.Add(new PortCounters(n.Id, n.Name)
                {
                    Note = n.Description == n.Name ? "" : n.Description, Up = up, SpeedMbps = up && speed > 0 && speed < 1_000_000_000_000 ? speed / 1e6 : 0,
                    Physical = n.NetworkInterfaceType != NetworkInterfaceType.Tunnel && n.NetworkInterfaceType != NetworkInterfaceType.Ppp && !Virtual.IsMatch(n.Name + " " + n.Description),
                    InBytes = (ulong)Math.Max(0, s.BytesReceived), OutBytes = (ulong)Math.Max(0, s.BytesSent),
                    InPackets = (ulong)Math.Max(0, s.UnicastPacketsReceived + Safe(() => s.NonUnicastPacketsReceived)),
                    OutPackets = (ulong)Math.Max(0, s.UnicastPacketsSent + Safe(() => s.NonUnicastPacketsSent)),
                    Errors = (ulong)Math.Max(0, s.IncomingPacketsWithErrors + s.OutgoingPacketsWithErrors),
                });
            }
            catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException) { }
        }
        return Task.FromResult(Clock.Reading(null, list.OrderByDescending(p => p.Up).ToList()));
    }

    private static long Safe(Func<long> f) { try { return f(); } catch (PlatformNotSupportedException) { return 0; } }
    public ValueTask DisposeAsync() => default;
}

/// <summary>
/// A MikroTik over the RouterOS API. One login, then the connection stays open.
/// Ports bridged in the switch chip never reach the router's CPU, so /interface alone would show almost nothing on them:
/// the port's own hardware counters (/interface/ethernet print stats) win where the model has them.
/// </summary>
public sealed class RouterOsTrafficSource : ITrafficSource
{
    private readonly VendorAccount _account;
    private RouterOsApi? _api;
    private bool _noHardware;
    private bool _statsWord;
    private Dictionary<string, double> _rates = new();
    private long _ratesAt;
    public RouterOsTrafficSource(VendorAccount a) { _account = a; }

    public async Task<TrafficReading> ReadAsync(CancellationToken ct)
    {
        _api ??= await RouterOsApi.OpenAsync(_account, ct);
        var rows = await _api.PrintAsync("/interface/print", ct, _statsWord ? new[] { "=stats=" } : Array.Empty<string>());
        if (!_statsWord && rows.Count > 0 && !rows.Any(r => r.ContainsKey("rx-byte")))
        {
            _statsWord = true;
            rows = await _api.PrintAsync("/interface/print", ct, "=stats=");
        }
        var hw = new Dictionary<string, Dictionary<string, string>>();
        if (!_noHardware)
        {
            try { foreach (var r in await _api.PrintAsync("/interface/ethernet/print", ct, "=stats=")) if (r.TryGetValue("name", out var n)) hw[n] = r; }
            catch (RouterOsTrapException) { _noHardware = true; }
        }
        var reading = Clock.Reading(null, Array.Empty<PortCounters>());   // the time belongs to the counters, not to the questions below
        // the negotiated link speed is only in "monitor"; it rarely changes, so not on every reading
        if (hw.Count > 0 && (_ratesAt == 0 || Stopwatch.GetElapsedTime(_ratesAt).TotalSeconds > 30))
        {
            _ratesAt = Stopwatch.GetTimestamp();
            try
            {
                var m = await _api.PrintAsync("/interface/ethernet/monitor", ct, "=numbers=" + string.Join(",", hw.Keys), "=once=");
                _rates = m.Where(r => r.ContainsKey("name")).GroupBy(r => r["name"]).ToDictionary(g => g.Key, g => SpeedOf(g.First().GetValueOrDefault("rate", "")));
            }
            catch (RouterOsTrapException) { }
        }
        double? uptime = null;
        try { uptime = Uptime((await _api.PrintAsync("/system/resource/print", ct, "=.proplist=uptime")).FirstOrDefault()?.GetValueOrDefault("uptime") ?? ""); }
        catch (RouterOsTrapException) { }

        var list = new List<PortCounters>();
        foreach (var r in rows)
        {
            var name = r.GetValueOrDefault("name", "");
            if (name.Length == 0) continue;
            var type = r.GetValueOrDefault("type", "");
            if (type == "loopback") continue;
            ulong rx = N(r, "rx-byte") ?? 0, tx = N(r, "tx-byte") ?? 0;
            ulong? rp = N(r, "rx-packet"), tp = N(r, "tx-packet");
            ulong? err = Sum(r, "rx-error", "tx-error");
            double speed = 0;
            if (hw.TryGetValue(name, out var h))
            {
                speed = _rates.GetValueOrDefault(name);
                ulong hrx = N(h, "rx-bytes") ?? 0, htx = N(h, "tx-bytes") ?? 0;
                if (hrx + htx > 0)
                {
                    rx = hrx;
                    tx = htx;
                    rp = Sum(h, "rx-unicast", "rx-broadcast", "rx-multicast") ?? N(h, "rx-packet") ?? rp;
                    tp = Sum(h, "tx-unicast", "tx-broadcast", "tx-multicast") ?? N(h, "tx-packet") ?? tp;
                }
                if (Sum(h, "rx-fcs-error", "rx-align-error", "rx-fragment", "rx-jabber", "rx-too-short", "rx-too-long", "tx-late-collision", "tx-excessive-collision") is { } he) err = (err ?? 0) + he;
            }
            list.Add(new PortCounters(name, name)
            {
                Note = r.GetValueOrDefault("comment", ""), Up = r.GetValueOrDefault("running", "") == "true",
                Physical = type is "ether" or "wlan" or "wifi" or "wifiwave2" or "lte" or "wireless" or "sfp" || type.StartsWith("cap"),
                SpeedMbps = speed, InBytes = rx, OutBytes = tx, InPackets = rp, OutPackets = tp, Errors = err,
            });
        }
        return reading with { Uptime = uptime, Ports = list };
    }

    private static ulong? N(Dictionary<string, string> r, string key) =>
        r.TryGetValue(key, out var s) && ulong.TryParse(s.Replace(" ", ""), out var v) ? v : null;

    private static ulong? Sum(Dictionary<string, string> r, params string[] keys)
    {
        ulong? sum = null;
        foreach (var k in keys) if (N(r, k) is { } v) sum = (sum ?? 0) + v;
        return sum;
    }

    /// <summary>"1Gbps", "2.5Gbps", "100Mbps" → Mb/s</summary>
    private static double SpeedOf(string s)
    {
        var m = Regex.Match(s, @"^([\d.]+)\s*([GM])", RegexOptions.IgnoreCase);
        return m.Success && double.TryParse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture, out var v) ? m.Groups[2].Value is "G" or "g" ? v * 1000 : v : 0;
    }

    /// <summary>"3w2d4h5m6s" → seconds</summary>
    private static double? Uptime(string s)
    {
        double sum = 0;
        var parts = Regex.Matches(s, @"(\d+)([wdhms])");
        foreach (Match m in parts) sum += double.Parse(m.Groups[1].Value) * (m.Groups[2].Value switch { "w" => 604800, "d" => 86400, "h" => 3600, "m" => 60, _ => 1 });
        return parts.Count == 0 ? null : sum;
    }

    public async ValueTask DisposeAsync() { if (_api is not null) await _api.DisposeAsync(); }
}

/// <summary>Any switch, router, AP or NAS that answers SNMP v3 or v2c (IF-MIB).</summary>
public sealed class SnmpTrafficSource : ITrafficSource
{
    private const string If = "1.3.6.1.2.1.2.2.1.", Ifx = "1.3.6.1.2.1.31.1.1.1.", SysUpTime = "1.3.6.1.2.1.1.3.0";
    private const string Descr = If + "2", Type = If + "3", Speed = If + "5", Oper = If + "8",
        In32 = If + "10", InPk32 = If + "11", InErr = If + "14", Out32 = If + "16", OutPk32 = If + "17", OutErr = If + "20",
        Name = Ifx + "1", In64 = Ifx + "6", InU = Ifx + "7", InM = Ifx + "8", InB = Ifx + "9",
        Out64 = Ifx + "10", OutU = Ifx + "11", OutM = Ifx + "12", OutB = Ifx + "13", High = Ifx + "15", Alias = Ifx + "18";

    private readonly string _host;
    private readonly string[] _communities;
    private readonly IReadOnlyList<SnmpV3User> _users;
    private SnmpClient? _c;
    private Dictionary<string, Dictionary<uint, SnmpValue>> _static = new();
    private long _staticAt;
    private bool? _has64;

    /// <summary>How the device was read, for the status line ("" before the first answer).</summary>
    public string Via { get; private set; } = "";

    /// <summary>v3 users are tried before the communities.</summary>
    public SnmpTrafficSource(string host, string communities, IReadOnlyList<SnmpV3User>? users = null)
    {
        _users = users ?? Array.Empty<SnmpV3User>();
        _host = host;
        _communities = communities.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToArray();
    }

    public async Task<TrafficReading> ReadAsync(CancellationToken ct)
    {
        _c ??= await FindAsync(ct);
        if (_static.Count == 0 || Stopwatch.GetElapsedTime(_staticAt).TotalSeconds > 30)
        {
            _static = await _c.ColumnsAsync(new[] { Name, Descr, Alias, Type, High, Speed }, ct);
            _staticAt = Stopwatch.GetTimestamp();
        }
        var up = await _c.GetAsync(ct, SysUpTime);
        double? uptime = up.Count > 0 && !up[0].Value.Missing ? up[0].Value.Number / 100.0 : null;
        // bytes first and together, so in and out belong to the same moment
        var v = _has64 != false ? await _c.ColumnsAsync(new[] { In64, Out64, Oper }, ct) : new();
        _has64 ??= v[In64].Count > 0;
        if (_has64 == false) v = await _c.ColumnsAsync(new[] { In32, Out32, Oper }, ct);
        var reading = Clock.Reading(uptime, Array.Empty<PortCounters>());
        foreach (var kv in await _c.ColumnsAsync(_has64 == true ? new[] { InErr, OutErr, InU, InM, InB, OutU, OutM, OutB } : new[] { InErr, OutErr, InPk32, OutPk32 }, ct)) v[kv.Key] = kv.Value;

        ulong? N(string col, uint i) => v.TryGetValue(col, out var d) && d.TryGetValue(i, out var x) ? x.Number : null;
        string T(string col, uint i) => _static[col].TryGetValue(i, out var x) ? x.Text : "";
        ulong? Add(params ulong?[] x) => x.All(n => n is null) ? null : x.Aggregate(0UL, (s, n) => s + (n ?? 0));
        string inCol = _has64 == true ? In64 : In32, outCol = _has64 == true ? Out64 : Out32;
        var list = new List<PortCounters>();
        foreach (var i in v[inCol].Keys.OrderBy(i => i))
        {
            if (N(outCol, i) is not { } o) continue;
            var type = _static[Type].TryGetValue(i, out var t) ? t.Number : 6;
            if (type == 24) continue;   // loopback
            var name = T(Name, i) is { Length: > 0 } n ? n : T(Descr, i) is { Length: > 0 } d ? d : $"Port {i}";
            var note = T(Alias, i) is { Length: > 0 } al ? al : T(Descr, i);
            double high = _static[High].TryGetValue(i, out var h) ? h.Number : 0;
            double speed = high > 0 ? high : _static[Speed].TryGetValue(i, out var sp) ? sp.Number / 1e6 : 0;
            bool isUp = N(Oper, i) == 1;
            list.Add(new PortCounters(i.ToString(), name)
            {
                Note = note == name ? "" : note, Up = isUp, Physical = type is 6 or 62 or 69 or 71 or 117, SpeedMbps = isUp ? speed : 0,
                InBytes = N(inCol, i)!.Value, OutBytes = o, Counter32 = _has64 != true,
                InPackets = Add(N(InU, i), N(InM, i), N(InB, i)) ?? N(InPk32, i), OutPackets = Add(N(OutU, i), N(OutM, i), N(OutB, i)) ?? N(OutPk32, i),
                Errors = Add(N(InErr, i), N(OutErr, i)),
            });
        }
        if (list.Count == 0) throw new SnmpException($"{_host} answers SNMP but lists no interface counters.");
        return reading with { Ports = list };
    }

    /// <summary>The first v3 user, else the first community, the device answers to.</summary>
    private async Task<SnmpClient> FindAsync(CancellationToken ct)
    {
        var host = _host;
        int port = 161;
        if (host.Count(c => c == ':') == 1 && int.TryParse(host[(host.IndexOf(':') + 1)..], out var p)) { port = p; host = host[..host.IndexOf(':')]; }
        if (!IPAddress.TryParse(host, out var ip))
        {
            try { ip = await Tracer.ResolveAsync(host, ct); }
            catch (VendorException e) { throw new SnmpException(e.Message); }
        }
        // one question without a login finds out whether it speaks v3 at all, so v2c-only devices don't cost a wait per user
        string refused = "";
        foreach (var user in _users)
        {
            SnmpClient? c = null;
            try
            {
                c = new SnmpClient(ip, port, user) { Tries = 2 };
                if ((await c.GetAsync(ct, SysUpTime)).All(v => v.Value.Missing)) throw new SnmpException(SnmpClient.NoAccess);
                c.Tries = 3;
                Via = $"SNMP v3 as {user.User}, {user.Level}";
                return c;
            }
            catch (SnmpException e)
            {
                c?.Dispose();
                refused = $"{refused}{(refused.Length > 0 ? "; " : "")}{user.User}: {e.Message}";
                if (e.Message == SnmpClient.NoV3) break;
            }
            catch { c?.Dispose(); throw; }
        }
        foreach (var com in _communities)
        {
            var c = new SnmpClient(ip, port, com) { Tries = 2 };
            try { await c.GetAsync(ct, SysUpTime); c.Tries = 3; Via = "SNMP v2c" + (refused.Length > 0 && !refused.EndsWith(SnmpClient.NoV3) ? $" (v3 login refused: {refused})" : ""); return c; }
            catch (SnmpException) { c.Dispose(); }
            catch { c.Dispose(); throw; }
        }
        if (refused.Length > 0 && !refused.EndsWith(SnmpClient.NoV3)) throw new SnmpException($"{_host} refused the SNMP v3 login: {refused}.");
        throw new SnmpException($"{_host} did not answer SNMP. Turn on SNMP v2c on the device with a read-only community, allow this PC's address, and type that community here. For SNMP v3, add the login on the Vendor logins page.");
    }

    public ValueTask DisposeAsync() { _c?.Dispose(); _c = null; return default; }   // also used between tries: the next read connects again
}
