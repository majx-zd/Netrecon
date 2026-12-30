using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace NetRecon.Core;

/// <summary>IPv4 helpers. Addresses are uint in host byte order, like the C++ engine.</summary>
public static class Ip
{
    public static string Str(uint h) => $"{h >> 24}.{(h >> 16) & 255}.{(h >> 8) & 255}.{h & 255}";

    public static bool TryParse(string? s, out uint ip)
    {
        ip = 0;
        if (string.IsNullOrWhiteSpace(s)) return false;
        var p = s.Trim().Split('.');
        if (p.Length != 4) return false;
        foreach (var x in p)
        {
            if (!int.TryParse(x, NumberStyles.None, CultureInfo.InvariantCulture, out var n) || n < 0 || n > 255) return false;
            ip = (ip << 8) | (uint)n;
        }
        return true;
    }

    public static uint Parse(string s) => TryParse(s, out var ip) ? ip : 0;
    public static IPAddress Addr(uint h) => new(new[] { (byte)(h >> 24), (byte)(h >> 16), (byte)(h >> 8), (byte)h });
    public static uint From(IPAddress a)
    {
        var b = a.MapToIPv4().GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    public static bool ValidHost(uint h)
    {
        uint a = h >> 24;
        return h != 0 && a != 0 && a != 127 && a < 224 && h != 0xFFFFFFFF;
    }

    public static bool IsPrivate(uint h)
    {
        uint a = h >> 24, b = (h >> 16) & 255;
        return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127);
    }

    /// <summary>26/8 Radmin, 25/8 Hamachi, 100.64/10 Tailscale/CGNAT.</summary>
    public static string VpnRangeKind(uint h)
    {
        uint a = h >> 24, b = (h >> 16) & 255;
        if (a == 26) return "Radmin VPN";
        if (a == 25) return "Hamachi";
        if (a == 100 && b >= 64 && b <= 127) return "Tailscale / CGNAT";
        return "";
    }

    /// <summary>Interface name/description -> VPN product, "" if not a VPN (Android: tun0 etc. are reported as "VPN").</summary>
    public static string VpnAdapterKind(string name, string description)
    {
        var s = (name + " | " + description).ToLowerInvariant();
        (string k, string v)[] K =
        {
            ("radmin", "Radmin VPN"), ("hamachi", "Hamachi"), ("tailscale", "Tailscale"), ("zerotier", "ZeroTier"),
            ("wireguard", "WireGuard"), ("nordlynx", "NordVPN"), ("netbird", "NetBird"), ("openvpn", "OpenVPN"),
            ("forticlient", "FortiClient"), ("fortinet", "FortiClient"), ("anyconnect", "Cisco AnyConnect"),
            ("globalprotect", "GlobalProtect"), ("pangp", "GlobalProtect"), ("wintun", "WireGuard"),
        };
        foreach (var (k, v) in K) if (s.Contains(k)) return v;
        return "";
    }
}

public readonly struct Net : IComparable<Net>, IEquatable<Net>
{
    public readonly uint Addr;
    public readonly int Prefix;
    public Net(uint a, int prefix) { Prefix = Math.Clamp(prefix, 0, 32); Addr = a & MaskOf(Prefix); }
    public static uint MaskOf(int p) => p == 0 ? 0 : 0xFFFFFFFFu << (32 - p);
    public uint Mask => MaskOf(Prefix);
    public bool Contains(uint a) => (a & Mask) == Addr;
    public ulong Count => 1UL << (32 - Prefix);
    public override string ToString() => $"{Ip.Str(Addr)}/{Prefix}";

    public static bool TryParse(string? s, out Net n)
    {
        n = default;
        if (string.IsNullOrWhiteSpace(s)) return false;
        s = s.Trim();
        int slash = s.IndexOf('/');
        if (slash < 0) { if (!Ip.TryParse(s, out var a)) return false; n = new Net(a, 32); return true; }
        if (!Ip.TryParse(s[..slash], out var ip) || !int.TryParse(s[(slash + 1)..], out var p) || p < 0 || p > 32) return false;
        n = new Net(ip, p);
        return true;
    }

    /// <summary>usable host addresses (network/broadcast excluded for prefixes below /31)</summary>
    public List<uint> Hosts()
    {
        var r = new List<uint>();
        if (Prefix >= 31) { for (ulong i = 0; i < Count; i++) r.Add(Addr + (uint)i); return r; }
        for (ulong i = 1; i < Count - 1; i++) r.Add(Addr + (uint)i);
        return r;
    }

    public int CompareTo(Net o) => Addr != o.Addr ? Addr.CompareTo(o.Addr) : Prefix.CompareTo(o.Prefix);
    public bool Equals(Net o) => Addr == o.Addr && Prefix == o.Prefix;
    public override bool Equals(object? obj) => obj is Net n && Equals(n);
    public override int GetHashCode() => HashCode.Combine(Addr, Prefix);
}

public static class Txt
{
    public static string Printable(ReadOnlySpan<byte> b)
    {
        var sb = new StringBuilder(b.Length);
        foreach (var c in b)
        {
            if (c == 0) continue;
            sb.Append(c >= 0x20 && c < 0x7F ? (char)c : c >= 0x80 ? '?' : ' ');
        }
        return sb.ToString().Trim();
    }

    public static string Printable(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
        {
            if (c == '\0') continue;
            sb.Append(c < 0x20 ? ' ' : c);
        }
        return sb.ToString();
    }

    public static string Cut(this string s, int n) => s.Length <= n ? s : s[..n];
    public static string Join(this IEnumerable<string> v, string sep) => string.Join(sep, v);

    public static List<int> ParsePorts(string spec)
    {
        var r = new SortedSet<int>();
        foreach (var part in spec.Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var d = part.Split('-');
            if (d.Length == 2 && int.TryParse(d[0], out var a) && int.TryParse(d[1], out var b))
            {
                for (int p = Math.Max(1, a); p <= Math.Min(65535, b); p++) r.Add(p);
            }
            else if (int.TryParse(part, out var p) && p > 0 && p < 65536) r.Add(p);
        }
        return r.ToList();
    }

    public static string MacStr(ReadOnlySpan<byte> b) => string.Join(":", b[..6].ToArray().Select(x => x.ToString("x2")));
}

/// <summary>Small JsonNode helpers in the spirit of the engine's Json struct.</summary>
public static class Js
{
    public static string S(this JsonNode? n)
    {
        if (n is null) return "";
        if (n is JsonValue v)
        {
            if (v.TryGetValue<string>(out var s)) return s;
            if (v.TryGetValue<long>(out var l)) return l.ToString(CultureInfo.InvariantCulture);
            if (v.TryGetValue<int>(out var i)) return i.ToString(CultureInfo.InvariantCulture);
            if (v.TryGetValue<double>(out var d)) return d.ToString(CultureInfo.InvariantCulture);
            if (v.TryGetValue<bool>(out var b)) return b ? "true" : "false";
        }
        return n.ToJsonString();
    }

    public static long N(this JsonNode? n)
    {
        if (n is JsonValue v)
        {
            if (v.TryGetValue<long>(out var l)) return l;
            if (v.TryGetValue<int>(out var i)) return i;
            if (v.TryGetValue<double>(out var d)) return (long)d;
            if (v.TryGetValue<bool>(out var b)) return b ? 1 : 0;
            if (v.TryGetValue<string>(out var s) && long.TryParse(s, out l)) return l;
        }
        return 0;
    }

    public static bool T(this JsonNode? n) => n switch
    {
        null => false,
        JsonArray a => a.Count > 0,
        JsonObject o => o.Count > 0,
        JsonValue v when v.TryGetValue<bool>(out var b) => b,
        JsonValue v when v.TryGetValue<string>(out var s) => s.Length > 0,
        JsonValue v => v.N() != 0,
        _ => false,
    };

    public static bool Has(this JsonObject o, string k) => o.TryGetPropertyValue(k, out var v) && v is not null;
    public static JsonNode? At(this JsonObject o, string k) => o.TryGetPropertyValue(k, out var v) ? v : null;
    public static JsonArray Arr(this JsonNode? n) => n as JsonArray ?? new JsonArray();
    public static JsonObject Obj(this JsonNode? n) => n as JsonObject ?? new JsonObject();
    public static JsonArray ToJson(this IEnumerable<string> v) => new(v.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    public static JsonNode? Clone(this JsonNode? n) => n?.DeepClone();
}
