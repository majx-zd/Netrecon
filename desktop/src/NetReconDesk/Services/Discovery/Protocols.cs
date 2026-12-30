using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace NetReconDesk.Services.Discovery;

/// <summary>
/// The discovery protocols of the vendors' own tools. Build* makes the question, Parse* decodes an answer and returns null
/// for anything that is not a well-formed answer (questions of other tools, garbage). All read-only: nothing here changes a device.
/// </summary>
public static class Protocols
{
    private static ushort U16(ReadOnlySpan<byte> b) => BinaryPrimitives.ReadUInt16BigEndian(b);
    private static uint U32(ReadOnlySpan<byte> b) => BinaryPrimitives.ReadUInt32BigEndian(b);
    private static string Ip(ReadOnlySpan<byte> b) => b.Length == 4 ? new IPAddress(b).ToString() : "";

    // ------------------------------------------------------------------ MikroTik MNDP (WinBox "Neighbors"), UDP 5678
    public static readonly byte[] MndpQuery = { 0, 0, 0, 0 };

    public static Sighting? Mndp(ReadOnlySpan<byte> d)
    {
        if (d.Length < 12) return null;
        var s = new Sighting { Proto = "MNDP", Rank = 3, Vendor = "MikroTik" };
        string platform = "", board = "", soft = "";
        int i = 4;
        while (i + 4 <= d.Length)
        {
            int t = U16(d[i..]), n = U16(d[(i + 2)..]);
            i += 4;
            if (i + n > d.Length) break;
            var v = d.Slice(i, n);
            i += n;
            switch (t)
            {
                case 1: s.Mac = DiscoText.Mac(v); break;
                case 5: s.Name = DiscoText.Utf(v); break;
                case 7: s.Version = DiscoText.Utf(v); break;
                case 8: platform = DiscoText.Utf(v); break;
                case 10: if (n == 4) s.UptimeS = BinaryPrimitives.ReadUInt32LittleEndian(v); break;   // little endian, unlike the rest
                case 11: soft = DiscoText.Utf(v, 40); break;
                case 12: board = DiscoText.Utf(v); break;
                case 16: s.RemotePort = DiscoText.Utf(v); break;
                case 17: s.AddIp(Ip(v)); break;
            }
        }
        if (s.Mac.Length == 0) return null;
        // other vendors' gear can speak MNDP too; the platform field names the maker
        if (platform.Length > 0 && !platform.Contains("MikroTik", StringComparison.OrdinalIgnoreCase)) s.Vendor = platform;
        s.Model = board;
        if (soft.Length > 0) s.Id = "mt:" + soft;
        s.Kind = s.Vendor == "MikroTik" ? DiscoText.KindOf("MikroTik", board + (s.Version.Contains("SwOS", StringComparison.OrdinalIgnoreCase) ? " SwOS" : "")) : "";
        return s;
    }

    // ------------------------------------------------------------------ Ubiquiti discovery (UniFi, airOS, EdgeMAX), UDP 10001
    public static readonly byte[] UbntV1 = { 1, 0, 0, 0 }, UbntV2 = { 2, 8, 0, 0 };

    public static Sighting? Ubiquiti(ReadOnlySpan<byte> d)
    {
        if (d.Length < 8 || d[0] is not (1 or 2)) return null;
        if (d[0] == 1 ? d[1] != 0 : d[1] is not (6 or 9 or 11)) return null;
        int end = Math.Min(d.Length, 4 + U16(d[2..]));
        var s = new Sighting { Proto = "Ubiquiti", Rank = 3, Vendor = "Ubiquiti" };
        string shortModel = "", model = "", product = "", display = "", host = "", fw = "";
        int i = 4;
        while (i + 3 <= end)
        {
            int t = d[i], n = U16(d[(i + 1)..]);
            i += 3;
            if (i + n > end) break;
            var v = d.Slice(i, n);
            i += n;
            switch (t)
            {
                case 0x01: if (n >= 6) s.Mac = DiscoText.Mac(v[..6]); break;
                case 0x02: if (n == 10) { if (s.Mac.Length == 0) s.Mac = DiscoText.Mac(v[..6]); s.AddIp(Ip(v[6..])); } break;
                case 0x03: fw = DiscoText.Utf(v); break;
                case 0x06: display = DiscoText.Utf(v); break;
                case 0x0A: if (n == 4) s.UptimeS = U32(v); break;
                case 0x0B: host = DiscoText.Utf(v); break;
                case 0x0C: shortModel = DiscoText.Utf(v); break;
                case 0x14: model = DiscoText.Utf(v); break;
                case 0x15: product = DiscoText.Utf(v); break;
                case 0x16: s.Version = DiscoText.Utf(v, 40); break;
                case 0x17: if (n is 1 or 4 && v[^1] == 1) s.Note = "Not adopted / factory default"; break;
            }
        }
        if (s.Mac.Length == 0) return null;
        s.Name = host.Length > 0 ? host : display;
        s.Model = model.Length > 0 ? model : product.Length > 0 ? product : shortModel;
        if (s.Version.Length == 0 && fw.Length > 0) s.Version = Regex.Match(fw, @"v?\d+\.\d+[\w.\-]*") is { Success: true } m ? m.Value : fw;
        s.Kind = DiscoText.KindOf("Ubiquiti", $"{model} {product} {shortModel}".Trim());
        return s;
    }

    // ------------------------------------------------------------------ TP-Link Easy Smart switches (Easy Smart utility), UDP 29808/29809
    // The utility scrambles its packets with RC4 started from this fixed table (the same in every device).
    private static readonly byte[] TpState =
    {
        191,155,227,202,99,162,79,104,49,18,190,164,30,76,189,131,23,52,86,106,207,125,126,169,196,28,172,58,188,132,160,3,36,120,144,168,12,231,116,44,41,97,108,213,42,198,32,148,
        218,107,247,112,204,14,66,68,91,224,206,235,33,130,203,178,1,134,199,78,249,123,7,145,73,208,209,100,74,115,72,118,8,22,243,147,64,96,5,87,60,113,233,152,31,219,143,174,232,
        153,245,158,254,70,170,75,77,215,211,59,71,133,214,157,151,6,46,81,94,136,166,210,4,43,241,29,223,176,67,63,186,137,129,40,248,255,55,15,62,183,222,105,236,197,127,54,179,194,
        229,185,37,90,237,184,25,156,173,26,187,220,2,225,0,240,50,251,212,253,167,17,193,205,177,21,181,246,82,226,38,101,163,182,242,92,20,11,95,13,230,16,121,124,109,195,117,39,98,
        239,84,56,139,161,47,201,51,135,250,10,19,150,45,111,27,24,142,80,85,83,234,138,216,57,93,65,154,141,122,34,140,128,238,88,89,9,146,171,149,53,102,61,114,69,217,175,103,228,35,
        180,252,200,192,165,159,221,244,110,119,48,
    };

    public static byte[] TpCrypt(ReadOnlySpan<byte> d)
    {
        var s = (byte[])TpState.Clone();
        var o = new byte[d.Length];
        int j = 0;
        for (int k = 0; k < d.Length; k++)
        {
            int i = (k + 1) & 255;
            j = (j + s[i]) & 255;
            (s[i], s[j]) = (s[j], s[i]);
            o[k] = (byte)(d[k] ^ s[(s[i] + s[j]) & 255]);
        }
        return o;
    }

    public static byte[] TpLinkQuery(byte[] myMac, ushort seq)
    {
        var b = new byte[36];
        b[0] = 1;                                   // version; opcode 0 = discovery; switch MAC 0 = everyone
        myMac.AsSpan(0, 6).CopyTo(b.AsSpan(8));
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(14), seq);
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(20), (ushort)b.Length);
        b[32] = b[33] = 0xFF;                       // end record FFFF 0000
        return TpCrypt(b);
    }

    public static Sighting? TpLink(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 40) return null;
        ReadOnlySpan<byte> d = TpCrypt(raw);
        if (d[0] != 1 || U16(d[20..]) != d.Length) return null;   // the length field proves the decoding worked
        var s = new Sighting { Proto = "TP-Link", Rank = 3, Vendor = "TP-Link", Kind = "switch", Mac = DiscoText.Mac(d.Slice(2, 6)) };
        int i = 32;
        while (i + 4 <= d.Length)
        {
            int t = U16(d[i..]), n = U16(d[(i + 2)..]);
            i += 4;
            if (t == 0xFFFF || i + n > d.Length) break;
            var v = d.Slice(i, n);
            i += n;
            switch (t)
            {
                case 1: s.Model = DiscoText.Utf(v); break;
                case 2: s.Name = DiscoText.Utf(v); break;
                case 3: if (DiscoText.Mac(v) is { Length: > 0 } m) s.Mac = m; break;
                case 4: s.AddIp(Ip(v)); break;
                case 7: s.Version = DiscoText.Utf(v); break;
            }
        }
        return s.Mac.Length == 0 ? null : s;
    }

    // ------------------------------------------------------------------ Netgear NSDP (Smart/Plus switches), UDP 63321/63322 (older: 63323/63324)
    public static byte[] NetgearQuery(byte[] myMac, ushort seq)
    {
        ushort[] ask = { 1, 3, 4, 6, 0xD };
        var b = new byte[32 + ask.Length * 4 + 4];
        b[0] = 1; b[1] = 1;                         // version 1, read request
        myMac.AsSpan(0, 6).CopyTo(b.AsSpan(8));
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(22), seq);
        "NSDP"u8.CopyTo(b.AsSpan(24));
        int i = 32;
        foreach (var t in ask) { BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(i), t); i += 4; }
        b[i] = b[i + 1] = 0xFF;
        return b;
    }

    public static Sighting? Netgear(ReadOnlySpan<byte> d)
    {
        if (d.Length < 36 || d[0] != 1 || d[1] != 2 || !d.Slice(24, 4).SequenceEqual("NSDP"u8)) return null;
        var s = new Sighting { Proto = "NSDP", Rank = 3, Vendor = "Netgear", Kind = "switch", Mac = DiscoText.Mac(d.Slice(14, 6)) };
        int i = 32;
        while (i + 4 <= d.Length)
        {
            int t = U16(d[i..]), n = U16(d[(i + 2)..]);
            i += 4;
            if (t == 0xFFFF || i + n > d.Length) break;
            var v = d.Slice(i, n);
            i += n;
            switch (t)
            {
                case 1: s.Model = DiscoText.Utf(v); break;
                case 3: s.Name = DiscoText.Utf(v); break;
                case 4: if (DiscoText.Mac(v) is { Length: > 0 } m) s.Mac = m; break;
                case 6: s.AddIp(Ip(v)); break;
                case 0xD: s.Version = DiscoText.Utf(v); break;
            }
        }
        return s.Mac.Length == 0 ? null : s;
    }

    // ------------------------------------------------------------------ Hikvision SADP, UDP 37020, 239.255.255.250
    public static byte[] HikQuery() => Encoding.UTF8.GetBytes(
        $"<?xml version=\"1.0\" encoding=\"utf-8\"?><Probe><Uuid>{Guid.NewGuid().ToString().ToUpperInvariant()}</Uuid><Types>inquiry</Types></Probe>");

    public static Sighting? Hikvision(ReadOnlySpan<byte> d)
    {
        var x = ParseXml(d);
        if (x is null || x.Name.LocalName != "ProbeMatch") return null;
        string G(string n) => DiscoText.Clean(x.Elements().FirstOrDefault(e => e.Name.LocalName == n)?.Value);
        var s = new Sighting { Proto = "SADP", Rank = 3, Vendor = "Hikvision", Model = G("DeviceDescription"), Mac = DiscoText.Mac(G("MAC")), Version = G("SoftwareVersion"), Serial = G("DeviceSN") };
        if (IPAddress.TryParse(G("IPv4Address"), out var ip)) s.AddIp(ip.ToString());
        if (int.TryParse(G("HttpPort"), out var p) && p is > 0 and < 65536) s.WebPort = p;
        if (G("Activated").Equals("false", StringComparison.OrdinalIgnoreCase)) s.Note = "Not activated: no password set yet";
        s.Kind = DiscoText.KindOf("Hikvision", s.Model);
        return s.Mac.Length == 0 && s.Ips.Count == 0 ? null : s;
    }

    // ------------------------------------------------------------------ Dahua DHDiscover (ConfigTool), UDP 37810, 239.255.255.251
    public static byte[] DahuaQuery()
    {
        var json = Encoding.ASCII.GetBytes("{\"method\":\"DHDiscover.search\",\"params\":{\"mac\":\"\",\"uni\":1}}\n");
        var b = new byte[32 + json.Length];
        b[0] = 0x20;                                // header size
        "DHIP"u8.CopyTo(b.AsSpan(4));
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(16), json.Length);
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(24), json.Length);
        json.CopyTo(b, 32);
        return b;
    }

    public static Sighting? Dahua(ReadOnlySpan<byte> d)
    {
        int at = d.IndexOf((byte)'{'), end = d.LastIndexOf((byte)'}');
        if (at < 0 || at > 64 || end <= at) return null;
        JsonObject? o;
        try { o = JsonNode.Parse(d[at..(end + 1)]) as JsonObject; } catch { return null; }
        if (o is null || Str(o, "method") != "client.notifyDevInfo") return null;
        var i = (o["params"] as JsonObject)?["deviceInfo"] as JsonObject;
        if (i is null) return null;
        var s = new Sighting
        {
            Proto = "Dahua", Rank = 3, Vendor = "Dahua", Mac = DiscoText.Mac(Str(o, "mac")), Name = Str(i, "MachineName"), Model = Str(i, "DeviceType"),
            Version = Str(i, "Version"), Serial = Str(i, "SerialNo"),
        };
        if (IPAddress.TryParse(Str(i["IPv4Address"] as JsonObject, "IPAddress"), out var ip)) s.AddIp(ip.ToString());
        if (int.TryParse(Str(i, "HttpPort"), out var p) && p is > 0 and < 65536) s.WebPort = p;
        var maker = Str(i, "Vendor");               // rebranded units say who sells them
        s.Kind = DiscoText.KindOf("Dahua", $"{s.Model} {Str(i, "DeviceClass")}");
        if (maker.Length > 0 && !Regex.IsMatch(maker, "dahua|private|general", RegexOptions.IgnoreCase)) s.Vendor = maker;
        if (s.Name == s.Serial) s.Name = "";
        return s.Mac.Length == 0 && s.Ips.Count == 0 ? null : s;
    }

    private static string Str(JsonObject? o, string k)
    {
        try { return DiscoText.Clean(o?[k]?.ToString()); } catch { return ""; }
    }

    // ------------------------------------------------------------------ ONVIF WS-Discovery, UDP 3702, 239.255.255.250
    public static byte[] OnvifQuery() => Encoding.UTF8.GetBytes(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" " +
        "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\"><e:Header>" +
        $"<w:MessageID>uuid:{Guid.NewGuid()}</w:MessageID><w:To e:mustUnderstand=\"true\">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>" +
        "<w:Action e:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>");

    public static Sighting? Onvif(ReadOnlySpan<byte> d)
    {
        var x = ParseXml(d);
        var scopes = x?.Descendants().FirstOrDefault(e => e.Name.LocalName == "Scopes")?.Value;
        if (scopes is null || !scopes.Contains("onvif", StringComparison.OrdinalIgnoreCase)) return null;
        string S(string key)
        {
            var m = Regex.Match(scopes, @"onvif://www\.onvif\.org/" + key + @"/(\S+)", RegexOptions.IgnoreCase);
            return m.Success ? DiscoText.Clean(Uri.UnescapeDataString(m.Groups[1].Value)) : "";
        }
        var s = new Sighting { Proto = "ONVIF", Name = S("name"), Model = S("hardware"), Kind = "camera", Mac = DiscoText.Mac(S("MAC")) };
        s.Vendor = DiscoText.VendorOf(s.Name + " " + s.Model);
        if (DiscoText.KindOf(s.Vendor, s.Model) == "nvr") s.Kind = "nvr";
        return s;
    }

    // ------------------------------------------------------------------ SSDP / UPnP, UDP 1900
    public static byte[] SsdpQuery(string st) => Encoding.ASCII.GetBytes($"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n");

    public static Sighting? Ssdp(ReadOnlySpan<byte> d)
    {
        var t = Encoding.UTF8.GetString(d[..Math.Min(d.Length, 4096)]);
        if (!t.StartsWith("HTTP/1.1 200", StringComparison.OrdinalIgnoreCase)) return null;
        string H(string n) => DiscoText.Clean(Regex.Match(t, @"^" + n + @":[ \t]*(.*)$", RegexOptions.IgnoreCase | RegexOptions.Multiline).Groups[1].Value, 300);
        var s = new Sighting { Proto = "UPnP", Location = H("LOCATION") };
        s.Vendor = DiscoText.VendorOf(H("SERVER"));
        if (H("ST").Contains("InternetGatewayDevice")) s.Kind = "router";
        return s;
    }

    /// <summary>UPnP device description (the XML at LOCATION).</summary>
    public static Sighting? UpnpDescription(byte[] xml)
    {
        var dev = ParseXml(xml)?.Descendants().FirstOrDefault(e => e.Name.LocalName == "device");
        if (dev is null) return null;
        string G(string n) => DiscoText.Clean(dev.Elements().FirstOrDefault(e => e.Name.LocalName == n)?.Value);
        var type = G("deviceType");
        var model = G("modelName");
        var num = G("modelNumber");
        if (num.Length > 0 && !model.Contains(num, StringComparison.OrdinalIgnoreCase)) model = (model + " " + num).Trim();
        var s = new Sighting { Proto = "UPnP", Name = G("friendlyName"), Model = model, Serial = G("serialNumber") };
        var all = $"{G("manufacturer")} {s.Name} {model}";
        s.Vendor = DiscoText.VendorOf(all) is { Length: > 0 } v ? v : G("manufacturer");
        s.Kind = type.Contains("InternetGatewayDevice") ? "router" : type.Contains("MediaRenderer") || type.Contains("dial", StringComparison.OrdinalIgnoreCase) ? "media"
               : type.Contains("Printer") ? "printer" : DiscoText.KindOf(s.Vendor, all);
        return s;
    }

    // ------------------------------------------------------------------ mDNS / Bonjour, UDP 5353
    public static readonly string[] MdnsTypes =
    {
        "_http._tcp.local", "_ssh._tcp.local", "_workstation._tcp.local", "_smb._tcp.local", "_csco-sb._tcp.local", "_ipp._tcp.local", "_pdl-datastream._tcp.local",
        "_googlecast._tcp.local", "_airplay._tcp.local", "_axis-video._tcp.local", "_device-info._tcp.local",
    };

    public static byte[] MdnsQuery()
    {
        var ms = new MemoryStream();
        ms.Write(new byte[] { 0, 0, 0, 0, 0, (byte)MdnsTypes.Length, 0, 0, 0, 0, 0, 0 });
        foreach (var t in MdnsTypes)
        {
            foreach (var l in t.Split('.')) { ms.WriteByte((byte)l.Length); ms.Write(Encoding.ASCII.GetBytes(l)); }
            ms.Write(new byte[] { 0, 0, 12, 0, 1 });   // PTR, IN
        }
        return ms.ToArray();
    }

    public static Sighting? Mdns(ReadOnlySpan<byte> d)
    {
        if (d.Length < 12 || (d[2] & 0x80) == 0) return null;   // answers only
        int qd = U16(d[4..]), rr = U16(d[6..]) + U16(d[8..]) + U16(d[10..]);
        int i = 12;
        for (int q = 0; q < qd; q++) { if (DnsName(d, ref i) is null || i + 4 > d.Length) return null; i += 4; }
        var s = new Sighting { Proto = "mDNS" };
        string host = "", instance = "", manufacturer = "", model = "";
        for (int r = 0; r < rr && i < d.Length && r < 200; r++)
        {
            var name = DnsName(d, ref i);
            if (name is null || i + 10 > d.Length) break;
            int type = U16(d[i..]), len = U16(d[(i + 8)..]);
            i += 10;
            if (i + len > d.Length) break;
            var data = d.Slice(i, len);
            int at = i;
            i += len;
            if (type == 12)
            {
                var target = DnsName(d, ref at);
                var m = Regex.Match(name, @"^_([^.]+)\._(tcp|udp)", RegexOptions.IgnoreCase);
                if (!m.Success) continue;
                if (!s.Services.Contains(m.Groups[1].Value) && s.Services.Count < 20) s.Services.Add(DiscoText.Clean(m.Groups[1].Value, 40));
                if (instance.Length == 0 && target is not null && target.IndexOf("._") is var cut and > 0) instance = DiscoText.Clean(target[..cut]);
            }
            else if (type == 33 && len > 6) { at += 6; host = DnsName(d, ref at) ?? host; }
            else if (type == 1 && len == 4) { if (host.Length == 0) host = name; }
            else if (type == 16)
                for (int k = 0; k < data.Length;)
                {
                    int n = data[k++];
                    if (n == 0 || k + n > data.Length) break;
                    var kv = DiscoText.Utf(data.Slice(k, n)).Split('=', 2);
                    k += n;
                    if (kv.Length < 2) continue;
                    switch (kv[0].ToLowerInvariant())
                    {
                        case "vendor" or "manufacturer" or "usb_mfg": manufacturer = kv[1]; break;
                        case "model" or "md" or "ty" or "usb_mdl" or "mdl": if (model.Length == 0) model = kv[1]; break;
                        case "macaddress" or "mac_address" or "mac": s.Mac = DiscoText.Mac(kv[1].Split('|')[0]); break;
                        case "serial" or "serialnumber": s.Serial = kv[1]; break;
                        case "fn": instance = kv[1]; break;
                    }
                }
        }
        if (s.Services.Count == 0 && host.Length == 0) return null;
        host = DiscoText.Clean(Regex.Replace(host, @"\.local\.?$", "", RegexOptions.IgnoreCase));
        bool Svc(params string[] n) => n.Any(x => s.Services.Contains(x, StringComparer.OrdinalIgnoreCase));
        s.Name = Svc("googlecast") && instance.Length > 0 ? instance : host.Length > 0 ? host : Regex.Replace(instance, @"\s*\[[0-9a-f:]{17}\]$", "");
        s.Model = model;
        s.Vendor = Svc("csco-sb") ? "Cisco" : Svc("axis-video") ? "Axis" : DiscoText.VendorOf($"{manufacturer} {model} {instance} {host}");
        s.Kind = Svc("csco-sb") ? "switch" : Svc("axis-video") ? "camera" : Svc("ipp", "pdl-datastream") ? "printer" : Svc("googlecast") ? "media"
               : DiscoText.KindOf(s.Vendor, $"{model} {host}") is { Length: > 0 } kd ? kd : Svc("workstation", "smb") ? "pc" : "";
        return s;
    }

    /// <summary>DNS name with compression pointers; null when malformed. Pointers may only go backwards, so it always ends.</summary>
    private static string? DnsName(ReadOnlySpan<byte> d, ref int i)
    {
        var sb = new StringBuilder();
        int p = i, limit = i;
        bool jumped = false;
        while (true)
        {
            if (p >= d.Length || sb.Length > 255) return null;
            int n = d[p];
            if (n == 0) { if (!jumped) i = p + 1; return sb.ToString(); }
            if ((n & 0xC0) == 0xC0)
            {
                if (p + 1 >= d.Length) return null;
                int to = ((n & 0x3F) << 8) | d[p + 1];
                if (!jumped) i = p + 2;
                jumped = true;
                if (to >= limit) return null;
                p = limit = to;
                continue;
            }
            if ((n & 0xC0) != 0 || p + 1 + n > d.Length) return null;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.UTF8.GetString(d.Slice(p + 1, n)));
            p += 1 + n;
        }
    }

    // ------------------------------------------------------------------ LLDP and CDP frames (only with Npcap)
    public static Sighting? Frame(ReadOnlySpan<byte> f)
    {
        if (f.Length < 22) return null;
        int o = 12;
        while (o + 4 < f.Length && U16(f[o..]) is 0x8100 or 0x88A8) o += 4;
        int et = U16(f[o..]);
        var src = DiscoText.Mac(f.Slice(6, 6));
        o += 2;
        if (et == 0x88CC) return Lldp(f[o..], src);
        if (et is > 12 and <= 1500 && f.Length > o + 12 && f.Slice(o, 8).SequenceEqual(new byte[] { 0xAA, 0xAA, 3, 0, 0, 0x0C, 0x20, 0 }))
            return Cdp(f.Slice(o + 8, Math.Min(f.Length - o, et) - 8), src);
        return null;
    }

    private static Sighting? Lldp(ReadOnlySpan<byte> d, string src)
    {
        var s = new Sighting { Proto = "LLDP", Rank = 2, Mac = src };
        string desc = "", model = "", maker = "", portDesc = "";
        int caps = 0, i = 0;
        while (i + 2 <= d.Length)
        {
            int h = U16(d[i..]), t = h >> 9, n = h & 0x1FF;
            i += 2;
            if (t == 0 || i + n > d.Length) break;
            var v = d.Slice(i, n);
            i += n;
            switch (t)
            {
                case 1: if (n == 7 && v[0] == 4 && DiscoText.Mac(v[1..]) is { Length: > 0 } m) s.Mac = m; break;
                case 2: if (n > 1) s.RemotePort = v[0] == 3 && n == 7 ? DiscoText.Mac(v[1..]) : DiscoText.Utf(v[1..]); break;
                case 4: portDesc = DiscoText.Utf(v); break;
                case 5: s.Name = DiscoText.Utf(v); break;
                case 6: desc = DiscoText.Utf(v, 250); break;
                case 7: if (n >= 4) caps = U16(v[2..]); break;
                case 8: if (n >= 6 && v[0] == 5 && v[1] == 1) s.AddIp(Ip(v.Slice(2, 4))); break;
                case 127:
                    if (n > 4 && v[0] == 0 && v[1] == 0x12 && v[2] == 0xBB)
                    {
                        if (v[3] == 9) maker = DiscoText.Utf(v[4..]);
                        else if (v[3] == 10) model = DiscoText.Utf(v[4..]);
                        else if (v[3] == 8) s.Serial = DiscoText.Utf(v[4..]);
                    }
                    break;
            }
        }
        if (s.Mac.Length == 0 || (s.Name.Length == 0 && desc.Length == 0 && caps == 0)) return null;   // plain PC network cards also send a bare LLDP frame
        if (s.RemotePort.Contains(':') && portDesc.Length > 0) s.RemotePort = portDesc;
        s.Vendor = DiscoText.VendorOf($"{maker} {desc} {model}");
        s.Model = ShortModel(s.Vendor, model.Length > 0 ? model : desc);
        s.Version = Regex.Match(desc, @"(?:version|routeros|firmware|revision|\bv)[ :]*v?((?:[A-Z]{2}\.)?\d+\.[\w.()\-]+)", RegexOptions.IgnoreCase).Groups[1].Value;
        s.Kind = (caps & 8) != 0 && (caps & 16) == 0 ? "ap" : (caps & 32) != 0 ? "phone"
               : DiscoText.KindOf(s.Vendor, $"{model} {desc}") is { Length: > 0 } k ? k : (caps & 16) != 0 && (caps & 4) == 0 ? "router" : (caps & 4) != 0 ? "switch" : (caps & 16) != 0 ? "router" : "";
        return s;
    }

    /// <summary>"Aruba JL356A 2540-24G Switch, revision YC.16…" → "JL356A 2540-24G Switch": the vendor and the version have columns of their own.</summary>
    private static string ShortModel(string vendor, string s)
    {
        s = Regex.Replace(s, @"[,;]?\s*\b(revision|version|software|firmware|ROM)\b.*$", "", RegexOptions.IgnoreCase);
        if (vendor.Length > 0 && s.StartsWith(vendor + " ", StringComparison.OrdinalIgnoreCase)) s = s[(vendor.Length + 1)..];
        return DiscoText.Clean(s, 80);
    }

    private static Sighting? Cdp(ReadOnlySpan<byte> d, string src)
    {
        var s = new Sighting { Proto = "CDP", Rank = 2, Mac = src };
        uint caps = 0;
        string soft = "";
        int i = 4;
        while (i + 4 <= d.Length)
        {
            int t = U16(d[i..]), n = U16(d[(i + 2)..]);
            if (n < 4 || i + n > d.Length) break;
            var v = d.Slice(i + 4, n - 4);
            i += n;
            switch (t)
            {
                case 1: s.Name = DiscoText.Utf(v); break;
                case 2 or 0x16:
                    if (v.Length >= 13 && v[4] == 1 && v[5] == 1 && v[6] == 0xCC && U16(v[7..]) == 4) s.AddIp(Ip(v.Slice(9, 4)));
                    break;
                case 3: s.RemotePort = DiscoText.Utf(v); break;
                case 4: if (v.Length >= 4) caps = U32(v); break;
                case 5: soft = DiscoText.Utf(v, 250); break;
                case 6: s.Model = DiscoText.Utf(v); break;
            }
        }
        if (s.Name.Length == 0 || s.Mac.Length == 0) return null;
        s.Vendor = DiscoText.VendorOf($"{s.Model} {soft}");
        s.Model = ShortModel(s.Vendor, s.Model);
        s.Version = Regex.Match(soft, @"Version\s+([\w.()\-]+)", RegexOptions.IgnoreCase) is { Success: true } mv ? mv.Groups[1].Value : DiscoText.Clean(soft, 40);
        s.Kind = (caps & 0x80) != 0 ? "phone" : DiscoText.KindOf(s.Vendor, s.Model) is { Length: > 0 } k ? k : (caps & 8) != 0 ? "switch" : (caps & 1) != 0 ? "router" : "";
        return s;
    }

    private static XElement? ParseXml(ReadOnlySpan<byte> d)
    {
        int end = d.LastIndexOf((byte)'>'), at = d.IndexOf((byte)'<');
        if (at < 0 || end <= at) return null;
        try
        {
            using var r = XmlReader.Create(new MemoryStream(d[at..(end + 1)].ToArray()), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 300_000 });
            return XElement.Load(r);
        }
        catch { return null; }
    }
}
