using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace NetRecon.Core;

/// <summary>
/// Hand-made TLS ClientHello. Used for two things the platform TLS stack can't be trusted with on Android:
/// does the server still accept TLS 1.0/1.1 (Android's own TLS refuses those), and the server certificate of old devices
/// whose ciphers Android won't negotiate. In TLS &lt;= 1.2 the Certificate message travels in the clear.
/// </summary>
public static class Tls
{
    public sealed class Result
    {
        public bool Answered;          // got a ServerHello
        public ushort Version;         // version the server picked
        public bool Alert;
        public X509Certificate2? Cert;
    }

    private static readonly ushort[] LegacySuites = { 0xC013, 0xC014, 0xC009, 0xC00A, 0x002F, 0x0035, 0x0033, 0x0039, 0x000A, 0x0005, 0x0004, 0x00FF };
    private static readonly ushort[] ModernSuites = { 0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9, 0x009C, 0x009D, 0xC027, 0xC028, 0xC023, 0xC024,
                                                      0xC013, 0xC014, 0xC009, 0xC00A, 0x002F, 0x0035, 0x000A, 0x00FF };

    public static byte[] ClientHello(ushort version)
    {
        var body = new List<byte>();
        body.Add((byte)(version >> 8)); body.Add((byte)version);
        var rnd = new byte[32];
        Random.Shared.NextBytes(rnd);
        body.AddRange(rnd);
        body.Add(0);                                       // session id
        var suites = version >= 0x0303 ? ModernSuites : LegacySuites;
        body.Add((byte)(suites.Length * 2 >> 8)); body.Add((byte)(suites.Length * 2));
        foreach (var s in suites) { body.Add((byte)(s >> 8)); body.Add((byte)s); }
        body.Add(1); body.Add(0);                          // compression: null
        var ext = new List<byte>();
        void Ext(ushort type, byte[] data)
        {
            ext.Add((byte)(type >> 8)); ext.Add((byte)type);
            ext.Add((byte)(data.Length >> 8)); ext.Add((byte)data.Length);
            ext.AddRange(data);
        }
        Ext(0x000a, new byte[] { 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18 });   // groups x25519, p256, p384
        Ext(0x000b, new byte[] { 0x01, 0x00 });                                       // ec point formats
        Ext(0xff01, new byte[] { 0x00 });                                             // renegotiation info
        if (version >= 0x0303)
            Ext(0x000d, new byte[] { 0x00, 0x10, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x01, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04, 0x02, 0x03 });
        body.Add((byte)(ext.Count >> 8)); body.Add((byte)ext.Count);
        body.AddRange(ext);

        var hs = new List<byte> { 1, (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)body.Count };
        hs.AddRange(body);
        var rec = new List<byte> { 22, 0x03, 0x01, (byte)(hs.Count >> 8), (byte)hs.Count };
        rec.AddRange(hs);
        return rec.ToArray();
    }

    /// <summary>Offer TLS up to <paramref name="version"/> (0x0302 = TLS 1.1, 0x0303 = TLS 1.2).</summary>
    public static Result Probe(uint ip, int port, ushort version, int timeoutMs = 3000)
    {
        var r = new Result();
        using var s = Net2.TcpConnect(ip, port, 2500);
        if (s is null) return r;
        s.ReceiveTimeout = timeoutMs;
        s.SendTimeout = timeoutMs;
        try
        {
            s.Send(ClientHello(version));
            var hsBuf = new MemoryStream();
            var hdr = new byte[5];
            var deadline = Environment.TickCount64 + timeoutMs + 1000;
            while (Environment.TickCount64 < deadline)
            {
                if (!ReadExact(s, hdr, 5)) break;
                int type = hdr[0], len = (hdr[3] << 8) | hdr[4];
                if (len > 1 << 15) break;
                var payload = new byte[len];
                if (!ReadExact(s, payload, len)) break;
                if (type == 21) { r.Alert = true; break; }
                if (type != 22) break;   // change cipher spec / app data: nothing readable after this
                hsBuf.Write(payload);
                // walk complete handshake messages
                var all = hsBuf.ToArray();
                int off = 0;
                bool done = false;
                while (off + 4 <= all.Length)
                {
                    int mt = all[off], ml = (all[off + 1] << 16) | (all[off + 2] << 8) | all[off + 3];
                    if (off + 4 + ml > all.Length) break;
                    var m = new ReadOnlySpan<byte>(all, off + 4, ml);
                    if (mt == 2 && ml >= 2) { r.Answered = true; r.Version = (ushort)((m[0] << 8) | m[1]); FixTls13(m, r); }
                    else if (mt == 11 && ml >= 6)
                    {
                        int cl = (m[3] << 16) | (m[4] << 8) | m[5];
                        if (6 + cl <= ml && cl > 0)
                            try { r.Cert = X509CertificateLoader.LoadCertificate(m.Slice(6, cl).ToArray()); } catch { }
                        done = true;
                    }
                    else if (mt == 14) done = true;                 // ServerHelloDone
                    off += 4 + ml;
                }
                if (done) break;
                if (r.Answered && r.Version >= 0x0304) break;     // TLS 1.3: the rest is encrypted
            }
        }
        catch { }
        return r;
    }

    private static void FixTls13(ReadOnlySpan<byte> sh, Result r)
    {
        // TLS 1.3 servers answer legacy_version 0x0303 + supported_versions extension; we never offer 1.3, so nothing to do
    }

    private static bool ReadExact(Socket s, byte[] buf, int n)
    {
        int got = 0;
        while (got < n)
        {
            int k;
            try { k = s.Receive(buf, got, n - got, SocketFlags.None); } catch { return false; }
            if (k <= 0) return false;
            got += k;
        }
        return true;
    }

    /// <summary>Certificate fields with the same keys the Windows engine writes.</summary>
    public static void CertMeta(X509Certificate2 c, Dictionary<string, string> meta)
    {
        string sub = c.GetNameInfo(X509NameType.SimpleName, false), iss = c.GetNameInfo(X509NameType.SimpleName, true);
        meta["cert"] = "CN=" + sub + (iss.Length > 0 && iss != sub ? ", issuer=" + iss : "");
        meta["cert_expires"] = c.NotAfter.ToString("yyyy-MM-dd");
        meta["cert_self_signed"] = c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData) ? "1" : "0";
        try
        {
            var kalg = c.PublicKey.Oid.Value ?? "";
            meta["cert_keyalg"] = kalg;
            int bits = kalg == "1.2.840.113549.1.1.1" ? c.GetRSAPublicKey()?.KeySize ?? 0
                     : kalg == "1.2.840.10045.2.1" ? c.GetECDsaPublicKey()?.KeySize ?? 0 : 0;
            if (bits > 0) meta["cert_bits"] = bits.ToString();
        }
        catch { }
        if (c.SignatureAlgorithm.Value is { } sig) meta["cert_sigalg"] = sig;
    }
}
