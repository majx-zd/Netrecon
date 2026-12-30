using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;

namespace NetRecon.Core;

// ------------------------------------------------------------------ DNS messages (dns.cpp)
public sealed class DnsRR
{
    public string Name = "";
    public ushort Type;
    public string A = "";              // A: ip / PTR,CNAME: name / SRV: target
    public List<string> Txt = new();
    public ushort Port;
}

public sealed class DnsMsg
{
    public ushort Id, Flags;
    public bool Qr => (Flags & 0x8000) != 0;
    public List<string> Questions = new();
    public List<DnsRR> Rrs = new();   // answers + authority + additional
}

public static class Dns
{
    public static byte[] Query(ushort id, IEnumerable<(string name, ushort type)> qs, bool rd)
    {
        var ms = new MemoryStream();
        var list = qs.ToList();
        void U16(int v) { ms.WriteByte((byte)(v >> 8)); ms.WriteByte((byte)v); }
        U16(id); U16(rd ? 0x0100 : 0); U16(list.Count); U16(0); U16(0); U16(0);
        foreach (var (name, type) in list)
        {
            foreach (var label in name.TrimEnd('.').Split('.'))
            {
                var b = Encoding.UTF8.GetBytes(label);
                if (b.Length == 0) continue;
                ms.WriteByte((byte)Math.Min(63, b.Length));
                ms.Write(b, 0, Math.Min(63, b.Length));
            }
            ms.WriteByte(0);
            U16(type); U16(1);
        }
        return ms.ToArray();
    }

    private static bool ReadName(byte[] p, int n, ref int off, out string name)
    {
        var sb = new StringBuilder();
        int pos = off, jumps = 0;
        bool jumped = false;
        name = "";
        while (true)
        {
            if (pos >= n) return false;
            int l = p[pos];
            if ((l & 0xC0) == 0xC0)
            {
                if (pos + 1 >= n || ++jumps > 20) return false;
                if (!jumped) off = pos + 2;
                pos = ((l & 0x3F) << 8) | p[pos + 1];
                jumped = true;
                continue;
            }
            pos++;
            if (l == 0) break;
            if (pos + l > n) return false;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.UTF8.GetString(p, pos, l));
            pos += l;
        }
        if (!jumped) off = pos;
        name = sb.ToString();
        return true;
    }

    public static bool Parse(byte[] p, int n, out DnsMsg m)
    {
        m = new DnsMsg();
        if (n < 12) return false;
        m.Id = (ushort)((p[0] << 8) | p[1]);
        m.Flags = (ushort)((p[2] << 8) | p[3]);
        int qd = (p[4] << 8) | p[5], an = (p[6] << 8) | p[7], ns = (p[8] << 8) | p[9], ar = (p[10] << 8) | p[11];
        int off = 12;
        for (int i = 0; i < qd; i++)
        {
            if (!ReadName(p, n, ref off, out var q) || off + 4 > n) return false;
            m.Questions.Add(q);
            off += 4;
        }
        int total = an + ns + ar;
        for (int i = 0; i < total; i++)
        {
            if (!ReadName(p, n, ref off, out var name) || off + 10 > n) return i > 0;
            var rr = new DnsRR { Name = name, Type = (ushort)((p[off] << 8) | p[off + 1]) };
            int rdlen = (p[off + 8] << 8) | p[off + 9];
            off += 10;
            if (off + rdlen > n) return i > 0;
            switch (rr.Type)
            {
                case 1:
                    if (rdlen == 4) rr.A = $"{p[off]}.{p[off + 1]}.{p[off + 2]}.{p[off + 3]}";
                    break;
                case 12: case 5: case 2:
                    { int t = off; ReadName(p, n, ref t, out rr.A); }
                    break;
                case 33:
                    if (rdlen >= 7) { rr.Port = (ushort)((p[off + 4] << 8) | p[off + 5]); int t = off + 6; ReadName(p, n, ref t, out rr.A); }
                    break;
                case 16:
                    {
                        int j = 0;
                        while (j < rdlen)
                        {
                            int l = p[off + j];
                            if (j + 1 + l > rdlen) break;
                            rr.Txt.Add(Encoding.UTF8.GetString(p, off + j + 1, l));
                            j += 1 + l;
                        }
                    }
                    break;
            }
            off += rdlen;
            m.Rrs.Add(rr);
        }
        return true;
    }

    /// <summary>feed an mDNS response into the inventory (same logic as the engine's mdns_ingest)</summary>
    public static void MdnsIngest(Inventory inv, DnsMsg m, uint src, bool srcLocal)
    {
        if (!m.Qr) return;
        lock (inv.Mu)
        {
            foreach (var rr in m.Rrs)
            {
                var name = Txt.Printable(rr.Name).TrimEnd('.');
                if (rr.Type == 1 && rr.A.Length > 0) inv.Add(rr.A, "", "mdns", name);
                else if (rr.Type == 12)
                {
                    var target = Txt.Printable(rr.A);
                    if (name.EndsWith("in-addr.arpa"))
                    {
                        var p = name.Split('.');
                        if (p.Length >= 4) inv.Add($"{p[3]}.{p[2]}.{p[1]}.{p[0]}", "", "mdns", target);
                    }
                    else if (name == "_services._dns-sd._udp.local") inv.MdnsTypes.Add(target);
                    else if (srcLocal)
                    {
                        var h = inv.Add(src, "", "mdns");
                        if (h is null) continue;
                        var svc = name.EndsWith(".local") ? name[..^6] : name;
                        h.MdnsServices.Add(svc);
                        if (target.EndsWith("." + name))
                        {
                            var friendly = target[..(target.Length - name.Length - 1)];
                            if (friendly.Length > 0 && !h.Info.Has("mdns_name")) h.Info["mdns_name"] = friendly;
                        }
                    }
                }
                else if (rr.Type == 33 && srcLocal)
                {
                    var h = inv.Add(src, "", "mdns");
                    if (h is null || rr.A.Length == 0) continue;
                    Inventory.AddName(h, rr.A);
                    var svc = name.Split('.').Where(x => x.StartsWith('_')).ToList();
                    if (svc.Count > 0) h.MdnsServices.Add(string.Join(".", svc));
                }
                else if (rr.Type == 16 && srcLocal)
                {
                    var h = inv.Add(src, "", "mdns");
                    if (h is null) continue;
                    foreach (var t in rr.Txt)
                    {
                        var s = Txt.Printable(t);
                        int eq = s.IndexOf('=');
                        if (eq < 0) continue;
                        var k = s[..eq].ToLowerInvariant();
                        var v = s[(eq + 1)..];
                        if (v.Length == 0) continue;
                        if (k is "md" or "model" or "ty" or "usb_mdl" or "product" or "am" && h.Model.Length == 0)
                        {
                            if (v.Length > 1 && v[0] == '(' && v[^1] == ')') v = v[1..^1];
                            h.Model = v;
                        }
                        if (k is "fn" or "n" && !h.Info.Has("mdns_name")) h.Info["mdns_name"] = v;
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------ SNMP v2c (hand-rolled BER, winnet.cpp)
public sealed class SnmpVal { public string Oid = ""; public JsonNode? Val; public bool End; }

public static class Snmp
{
    private static byte[] Len(int n)
    {
        if (n < 128) return new[] { (byte)n };
        var b = new List<byte>();
        while (n > 0) { b.Insert(0, (byte)(n & 255)); n >>= 8; }
        b.Insert(0, (byte)(0x80 | b.Count));
        return b.ToArray();
    }

    private static byte[] Tlv(byte tag, byte[] v) => new[] { tag }.Concat(Len(v.Length)).Concat(v).ToArray();

    private static byte[] Int(long v)
    {
        var b = new List<byte>();
        do { b.Insert(0, (byte)(v & 255)); v >>= 8; } while (v != 0 && v != -1);
        if ((v == 0 && (b[0] & 0x80) != 0) || (v == -1 && (b[0] & 0x80) == 0)) b.Insert(0, (byte)(v & 255));
        return Tlv(0x02, b.ToArray());
    }

    private static byte[] Oid(string oid)
    {
        var p = oid.Split('.');
        if (p.Length < 2) return Tlv(0x06, Array.Empty<byte>());
        var b = new List<byte> { (byte)(int.Parse(p[0]) * 40 + int.Parse(p[1])) };
        for (int i = 2; i < p.Length; i++)
        {
            ulong v = ulong.Parse(p[i]);
            var enc = new List<byte> { (byte)(v & 0x7F) };
            v >>= 7;
            while (v != 0) { enc.Insert(0, (byte)(0x80 | (v & 0x7F))); v >>= 7; }
            b.AddRange(enc);
        }
        return Tlv(0x06, b.ToArray());
    }

    public static byte[] Msg(string comm, byte pdu, int reqid, int a, int b, IEnumerable<string> oids)
    {
        var vbl = oids.SelectMany(o => Tlv(0x30, Oid(o).Concat(new byte[] { 0x05, 0x00 }).ToArray())).ToArray();
        var p = Int(reqid).Concat(Int(a)).Concat(Int(b)).Concat(Tlv(0x30, vbl)).ToArray();
        return Tlv(0x30, Int(1).Concat(Tlv(0x04, Encoding.ASCII.GetBytes(comm))).Concat(Tlv(pdu, p)).ToArray());
    }

    private ref struct Ber
    {
        private readonly ReadOnlySpan<byte> _p;
        private int _off;
        public Ber(ReadOnlySpan<byte> p) { _p = p; _off = 0; }
        public bool Next(out byte tag, out ReadOnlySpan<byte> v)
        {
            tag = 0; v = default;
            if (_off + 2 > _p.Length) return false;
            tag = _p[_off++];
            int l = _p[_off++];
            if ((l & 0x80) != 0)
            {
                int k = l & 0x7F;
                if (k > 4 || _off + k > _p.Length) return false;
                l = 0;
                while (k-- > 0) l = (l << 8) | _p[_off++];
            }
            if (l < 0 || _off + l > _p.Length) return false;
            v = _p.Slice(_off, l);
            _off += l;
            return true;
        }
    }

    public static string OidDecode(ReadOnlySpan<byte> v)
    {
        if (v.Length == 0) return "";
        var sb = new StringBuilder($"{v[0] / 40}.{v[0] % 40}");
        ulong cur = 0;
        for (int i = 1; i < v.Length; i++)
        {
            cur = (cur << 7) | (uint)(v[i] & 0x7F);
            if ((v[i] & 0x80) == 0) { sb.Append('.').Append(cur); cur = 0; }
        }
        return sb.ToString();
    }

    public static bool Parse(ReadOnlySpan<byte> d, out string comm, out int reqid, out List<SnmpVal> vbs)
    {
        comm = ""; reqid = 0; vbs = new List<SnmpVal>();
        var top = new Ber(d);
        if (!top.Next(out var t, out var v) || t != 0x30) return false;
        var msg = new Ber(v);
        if (!msg.Next(out _, out _)) return false;
        if (!msg.Next(out t, out v) || t != 0x04) return false;
        comm = Encoding.ASCII.GetString(v);
        if (!msg.Next(out t, out v) || t != 0xA2) return false;
        var pdu = new Ber(v);
        if (!pdu.Next(out _, out v)) return false;
        foreach (var x in v) reqid = (reqid << 8) | x;
        if (!pdu.Next(out _, out _) || !pdu.Next(out _, out _)) return false;
        if (!pdu.Next(out t, out v) || t != 0x30) return false;
        var list = new Ber(v);
        while (list.Next(out t, out v))
        {
            if (t != 0x30) continue;
            var vb = new Ber(v);
            if (!vb.Next(out var ot, out var ov) || ot != 0x06 || !vb.Next(out var vt, out var vv)) continue;
            var sv = new SnmpVal { Oid = OidDecode(ov) };
            switch (vt)
            {
                case 0x02: case 0x41: case 0x42: case 0x43: case 0x46:
                    {
                        long x = (vt == 0x02 && vv.Length > 0 && (vv[0] & 0x80) != 0) ? -1 : 0;
                        for (int i = 0; i < vv.Length && i < 8; i++) x = (x << 8) | vv[i];
                        sv.Val = x;
                        break;
                    }
                case 0x04:
                    {
                        bool pr = vv.Length > 0;
                        for (int i = 0; i < vv.Length; i++)
                            if (vv[i] < 0x20 && vv[i] != '\r' && vv[i] != '\n' && vv[i] != '\t' && !(i == vv.Length - 1 && vv[i] == 0)) pr = false;
                        sv.Val = pr ? Txt.Printable(vv) : vv.Length == 6 ? Txt.MacStr(vv) : Convert.ToHexString(vv).ToLowerInvariant();
                        break;
                    }
                case 0x06: sv.Val = OidDecode(vv); break;
                case 0x40: if (vv.Length == 4) sv.Val = $"{vv[0]}.{vv[1]}.{vv[2]}.{vv[3]}"; break;
                case 0x05: case 0x80: case 0x81: case 0x82: sv.End = true; break;
                default: sv.Val = Convert.ToHexString(vv).ToLowerInvariant(); break;
            }
            vbs.Add(sv);
        }
        return true;
    }
}
