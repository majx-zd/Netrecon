using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetReconDesk.Services.Tools;

public sealed class SnmpException : Exception { public SnmpException(string m) : base(m) { } }

/// <summary>One value of an SNMP answer. Number for counters / gauges / integers, Text for strings.</summary>
public readonly record struct SnmpValue(byte Tag, ulong Number, string Text)
{
    /// <summary>noSuchObject, noSuchInstance, endOfMibView or NULL.</summary>
    public bool Missing => Tag is 0x80 or 0x81 or 0x82 or 0x05;
}

/// <summary>Minimal SNMP v2c / v3 reader (GET and GETBULK, nothing is ever written) for one device.</summary>
public sealed class SnmpClient : IDisposable
{
    private readonly UdpClient _udp;
    private readonly byte[] _community = Array.Empty<byte>();
    private readonly SnmpV3Session? _v3;
    private bool _v3Worked;
    private int _requestId = Random.Shared.Next(1, 1_000_000);
    private int _repetitions = 20;

    private SnmpClient(IPAddress ip, int port)
    {
        _udp = new UdpClient(ip.AddressFamily);
        _udp.Connect(ip, port);
    }
    public SnmpClient(IPAddress ip, int port, string community) : this(ip, port) { _community = Encoding.UTF8.GetBytes(community); }
    public SnmpClient(IPAddress ip, int port, SnmpV3User user) : this(ip, port) { _v3 = new SnmpV3Session(user); }

    public const string NoAccess = "the user is accepted but may not read anything: it needs a read view on the device, or the privacy password";
    public const string NoV3 = "it does not answer SNMP v3";
    public int TimeoutMs { get; set; } = 1500;
    public int Tries { get; set; } = 3;

    public async Task<List<(uint[] Oid, SnmpValue Value)>> GetAsync(CancellationToken ct, params string[] oids)
    {
        var (error, vars) = await RequestAsync(0xA0, 0, 0, oids.Select(Parse).ToList(), ct);
        if (error == 16) throw new SnmpException(NoAccess);   // authorizationError
        if (error != 0) throw new SnmpException($"SNMP error {error}");
        return vars;
    }

    /// <summary>Reads table columns side by side. Result: column → row index → value. A column the device lacks comes back empty.</summary>
    public async Task<Dictionary<string, Dictionary<uint, SnmpValue>>> ColumnsAsync(IEnumerable<string> columns, CancellationToken ct)
    {
        var result = new Dictionary<string, Dictionary<uint, SnmpValue>>();
        var queue = new Queue<string[]>(columns.Chunk(6));
        while (queue.TryDequeue(out var chunk))
        {
            var open = chunk.Select(c => (name: c, root: Parse(c), next: Parse(c))).ToList();
            foreach (var c in chunk) result[c] = new();
            for (int round = 0; open.Count > 0 && round < 2000; round++)
            {
                var (error, vars) = await RequestAsync(0xA5, 0, _repetitions, open.Select(o => o.next).ToList(), ct);
                if (error == 1 && _repetitions > 1) { _repetitions /= 2; continue; }   // tooBig
                if (error != 0)
                {
                    // some agents fail the whole request over one column they lack: ask for each on its own, and do without the one that fails
                    if (chunk.Length > 1) foreach (var c in chunk) queue.Enqueue(new[] { c });
                    break;
                }
                if (vars.Count == 0) break;
                var done = new bool[open.Count];
                var moved = new bool[open.Count];
                for (int i = 0; i < vars.Count; i++)
                {
                    int c = i % open.Count;
                    if (done[c]) continue;
                    var (oid, val) = vars[i];
                    var col = open[c];
                    // past the end of the column, or a device that answers the same row again
                    if (val.Missing || !Under(oid, col.root) || Compare(oid, col.next) <= 0) { done[c] = true; continue; }
                    result[col.name][oid[^1]] = val;
                    open[c] = (col.name, col.root, oid);
                    moved[c] = true;
                }
                for (int c = open.Count - 1; c >= 0; c--) if (done[c] || !moved[c] && vars.Count >= open.Count) open.RemoveAt(c);
            }
        }
        return result;
    }

    private async Task<(int error, List<(uint[], SnmpValue)> vars)> RequestAsync(byte pdu, int a, int b, List<uint[]> oids, CancellationToken ct)
    {
        if (_v3 is { Known: false }) await DiscoverAsync(ct);
        for (int fixes = 0; ; fixes++)
        {
            int id = ++_requestId;
            var body = Ber.Tlv(pdu, Ber.Int(id), Ber.Int(a), Ber.Int(b), Ber.Tlv(0x30, oids.Select(o => Ber.Tlv(0x30, Ber.Oid(o), new byte[] { 5, 0 })).ToArray()));
            SnmpV3Session.Message? m = null;
            Reply? r;
            try
            {
                r = await ExchangeAsync(() => _v3?.Build(id, body) ?? Ber.Tlv(0x30, Ber.Int(1), Ber.Tlv(0x04, _community), body), d =>
                {
                    if (_v3 is null) return Decode(Unwrap(d)) is var x && x.Id == id ? x : null;   // anything else is a late answer to an earlier try
                    m = _v3.Open(d);
                    return m is not null && m.Id == id && Decode(m.Pdu) is var y && (m.Report || y.Id == id) ? y : null;
                }, ct);
            }
            catch (CryptographicException e) { throw new SnmpException($"Windows refused the SNMP v3 encryption ({e.Message.TrimEnd('.')}). FIPS mode blocks MD5 and DES: use SHA and AES."); }
            if (r is null)
                throw new SnmpException(_v3 is null || _v3Worked ? "no SNMP answer" : "it speaks SNMP v3 but does not answer this user, often because of a wrong privacy password or protocol");
            if (m is not { Report: true }) { _v3Worked = true; return (r.Error, r.Vars); }
            var oid = r.Vars.Count > 0 ? r.Vars[0].Oid : Array.Empty<uint>();
            // the device restarted, or its clock was not in the first answer
            if (!SnmpV3Session.Correctable(oid) || fixes >= 2) throw new SnmpException(SnmpV3Session.ReportText(oid));
            _v3!.Follow(m);
        }
    }

    private async Task DiscoverAsync(CancellationToken ct)
    {
        int id = ++_requestId;
        var m = await ExchangeAsync(() => SnmpV3Session.Discovery(id), d => _v3!.Open(d) is { } x && x.Id == id && x.Engine.Length > 0 ? x : null, ct);
        _v3!.Follow(m ?? throw new SnmpException(NoV3));
    }

    /// <summary>Sends until something answers that parse accepts. Null = no answer.</summary>
    private async Task<T?> ExchangeAsync<T>(Func<byte[]> message, Func<byte[], T?> parse, CancellationToken ct) where T : class
    {
        for (int t = 0; t < Tries; t++)
        {
            using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
            wait.CancelAfter(TimeoutMs);
            try
            {
                await _udp.SendAsync(message(), wait.Token);
                while (true)
                {
                    var r = await _udp.ReceiveAsync(wait.Token);
                    try { if (parse(r.Buffer) is { } reply) return reply; }
                    catch (Exception e) when (e is IndexOutOfRangeException or ArgumentException or OverflowException) { }
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            catch (SocketException) when (!ct.IsCancellationRequested) { await Task.Delay(200, ct); }   // port unreachable
        }
        return null;
    }

    private static uint[] Parse(string oid) => oid.Split('.').Select(uint.Parse).ToArray();
    private static bool Under(uint[] o, uint[] root) => o.Length > root.Length && o.AsSpan(0, root.Length).SequenceEqual(root);
    private static int Compare(uint[] a, uint[] b) => a.AsSpan().SequenceCompareTo(b);

    /// <summary>v2c message → its PDU</summary>
    private static byte[] Unwrap(byte[] d)
    {
        var msg = Ber.Read(d, 0);
        var community = Ber.Read(d, Ber.Read(d, msg.start).end);
        return d[community.end..msg.end];
    }

    private sealed record Reply(int Id, int Error, List<(uint[] Oid, SnmpValue Value)> Vars);

    private static Reply Decode(byte[] d)
    {
        var pdu = Ber.Read(d, 0);
        if (pdu.tag is not (0xA2 or 0xA8)) throw new ArgumentException("not a response");
        var id = Ber.Read(d, pdu.start);
        var error = Ber.Read(d, id.end);
        var index = Ber.Read(d, error.end);
        var list = Ber.Read(d, index.end);
        var vars = new List<(uint[], SnmpValue)>();
        for (int p = list.start; p < list.end;)
        {
            var vb = Ber.Read(d, p);
            p = vb.end;
            var o = Ber.Read(d, vb.start);
            var v = Ber.Read(d, o.end);
            var oid = new List<uint> { (uint)(d[o.start] / 40), (uint)(d[o.start] % 40) };
            uint cur = 0;
            for (int i = o.start + 1; i < o.end; i++) { cur = cur << 7 | (uint)(d[i] & 0x7F); if ((d[i] & 0x80) == 0) { oid.Add(cur); cur = 0; } }
            vars.Add((oid.ToArray(), v.tag == 0x04
                ? new SnmpValue(v.tag, 0, Encoding.UTF8.GetString(d, v.start, v.end - v.start).TrimEnd('\0', ' '))
                : new SnmpValue(v.tag, v.tag == 0x06 ? 0 : Ber.Number(d, v.start, v.end), "")));
        }
        return new((int)Ber.Number(d, id.start, id.end), (int)Ber.Number(d, error.start, error.end), vars);
    }

    public void Dispose() => _udp.Dispose();
}

/// <summary>The little of ASN.1 BER that SNMP needs.</summary>
internal static class Ber
{
    public static byte[] Tlv(byte tag, params byte[][] parts)
    {
        int n = parts.Sum(p => p.Length);
        var len = n < 0x80 ? new[] { (byte)n } : n < 0x100 ? new byte[] { 0x81, (byte)n } : new byte[] { 0x82, (byte)(n >> 8), (byte)n };
        var r = new byte[1 + len.Length + n];
        r[0] = tag;
        len.CopyTo(r, 1);
        int at = 1 + len.Length;
        foreach (var p in parts) { p.CopyTo(r, at); at += p.Length; }
        return r;
    }

    public static byte[] Int(long v)
    {
        var b = new List<byte>();
        do { b.Insert(0, (byte)v); v >>= 8; } while (v > 0);
        if ((b[0] & 0x80) != 0) b.Insert(0, 0);
        return Tlv(0x02, b.ToArray());
    }

    public static byte[] Oid(uint[] o)
    {
        var r = new List<byte> { (byte)(o[0] * 40 + o[1]) };
        foreach (var n in o.Skip(2))
        {
            var part = new List<byte> { (byte)(n & 0x7F) };
            for (var x = n >> 7; x > 0; x >>= 7) part.Insert(0, (byte)(x & 0x7F | 0x80));
            r.AddRange(part);
        }
        return Tlv(0x06, r.ToArray());
    }

    /// <summary>Field at pos. Broken data throws IndexOutOfRange or Argument exceptions.</summary>
    public static (byte tag, int start, int end) Read(byte[] d, int pos)
    {
        byte tag = d[pos++];
        int len = d[pos++];
        if (len >= 0x80) { int n = len & 0x7F; if (n > 4) throw new ArgumentException("length"); len = 0; while (n-- > 0) len = len << 8 | d[pos++]; }
        if (len < 0 || len > d.Length - pos) throw new ArgumentException("length");
        return (tag, pos, pos + len);
    }

    public static ulong Number(byte[] d, int s, int e) { ulong v = 0; for (; s < e; s++) v = v << 8 | d[s]; return v; }
}
