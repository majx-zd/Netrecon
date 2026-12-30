using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;

namespace NetRecon.Core;

/// <summary>Security audit: safe unauthenticated probes + rule catalogue (why / how to fix) + scoring. Port of audit.cpp.</summary>
public static partial class Audit
{
    public static readonly int[] AuditPorts = {111, 512, 513, 514, 2375, 2376, 4786, 6379, 9200, 10250, 11211, 27017};

    private static Rule? RuleOf(string id) => Rules.FirstOrDefault(r => r.Id == id);

    public static JsonObject Issue(string id, string evidence, string? sevOverride = null)
    {
        var r = RuleOf(id);
        if (r is null) return new JsonObject { ["id"] = id, ["severity"] = "info", ["title"] = id, ["evidence"] = evidence };
        return new JsonObject
        {
            ["id"] = id, ["severity"] = sevOverride ?? r.Sev, ["category"] = r.Cat, ["title"] = r.Title,
            ["why"] = r.Why, ["fix"] = r.Fix, ["evidence"] = evidence,
        };
    }

    private static JsonObject NetIssue(string id, string sev, string cat, string title, string why, string fix, string evidence) =>
        new() { ["id"] = id, ["severity"] = sev, ["category"] = cat, ["title"] = title, ["why"] = why, ["fix"] = fix, ["evidence"] = evidence };

    // ------------------------------------------------------------------ SMB
    private static byte[] Nbss(List<byte> smb)
    {
        var o = new List<byte> { 0, (byte)(smb.Count >> 16), (byte)(smb.Count >> 8), (byte)smb.Count };
        o.AddRange(smb);
        return o.ToArray();
    }
    private static void Le16(List<byte> s, int v) { s.Add((byte)(v & 255)); s.Add((byte)((v >> 8) & 255)); }
    private static void Le32(List<byte> s, uint v) { for (int i = 0; i < 4; i++) s.Add((byte)((v >> (8 * i)) & 255)); }
    private static int Rd16(byte[] s, int o) => o + 1 < s.Length ? s[o] | (s[o + 1] << 8) : -1;

    public static byte[] Smb1NegotiateBytes()
    {
        var h = new List<byte> { 0xff, (byte)'S', (byte)'M', (byte)'B', 0x72, 0, 0, 0, 0, 0x18 };
        Le16(h, 0xC853);
        h.AddRange(new byte[12]);
        Le16(h, 0xFFFF); Le16(h, 0xFEFF); Le16(h, 0); Le16(h, 0);
        var dialect = new List<byte> { 0x02 };
        dialect.AddRange(Encoding.ASCII.GetBytes("NT LM 0.12"));
        dialect.Add(0);
        h.Add(0);                       // word count
        Le16(h, dialect.Count);
        h.AddRange(dialect);
        return Nbss(h);
    }

    public static byte[] Smb2NegotiateBytes()
    {
        var h = new List<byte> { 0xfe, (byte)'S', (byte)'M', (byte)'B' };
        Le16(h, 64); Le16(h, 0); Le32(h, 0); Le16(h, 0); Le16(h, 1); Le32(h, 0); Le32(h, 0);
        h.AddRange(new byte[8 + 4 + 4 + 8 + 16]);
        var b = new List<byte>();
        int[] dialects = {0x0202, 0x0210, 0x0300, 0x0302, 0x0311};
        Le16(b, 36); Le16(b, 5); Le16(b, 1); Le16(b, 0); Le32(b, 0);
        for (int i = 0; i < 16; i++) b.Add((byte)(0x40 + i));
        int ctxOffPos = b.Count;
        Le32(b, 0); Le16(b, 1); Le16(b, 0);
        foreach (var d in dialects) Le16(b, d);
        while ((64 + b.Count) % 8 != 0) b.Add(0);
        uint off = (uint)(64 + b.Count);
        for (int i = 0; i < 4; i++) b[ctxOffPos + i] = (byte)((off >> (8 * i)) & 255);
        Le16(b, 1); Le16(b, 38); Le32(b, 0);
        Le16(b, 1); Le16(b, 32); Le16(b, 1);
        for (int i = 0; i < 32; i++) b.Add((byte)(i * 7 + 3));
        h.AddRange(b);
        return Nbss(h);
    }

    /// <summary>
    /// True only when the server really picked our SMB1 dialect "NT LM 0.12". A server with SMB1 off may still answer the
    /// SMB1 negotiate with STATUS_SUCCESS but WordCount=1 and DialectIndex=0xFFFF ("no dialect acceptable") - Samba and
    /// Synology DSM with "minimum SMB protocol = SMB2" do exactly that (engine 1.0.6 fix).
    /// </summary>
    public static bool Smb1NegotiateAccepted(byte[] r)
    {
        if (r.Length < 4 + 32 + 3 || r[0] != 0x00) return false;
        if (r[4] != 0xff || r[5] != 'S' || r[6] != 'M' || r[7] != 'B' || r[8] != 0x72) return false;
        if (r[9] != 0 || r[10] != 0 || r[11] != 0 || r[12] != 0) return false;
        byte wc = r[36];
        int idx = Rd16(r, 37);
        return wc == 17 && idx == 0;
    }

    private static void ProbeSmb(uint ip, JsonObject p)
    {
        var r1 = Net2.Xchg(ip, 445, Smb1NegotiateBytes(), 2500);
        p["smb1"] = Smb1NegotiateAccepted(r1);
        var r2 = Net2.Xchg(ip, 445, Smb2NegotiateBytes(), 2500);
        if (r2.Length >= 4 + 64 + 6 && r2[4] == 0xfe && r2[5] == 'S' && r2[6] == 'M' && r2[7] == 'B')
        {
            int body = 4 + 64;
            int secmode = Rd16(r2, body + 2), dialect = Rd16(r2, body + 4);
            p["smb2"] = true;
            p["smb_signing_required"] = (secmode & 0x02) != 0;
            p["smb_dialect"] = $"{dialect >> 8:x}.{dialect & 0xFF:x2}";
            p["smb_dialect_raw"] = dialect;
        }
    }

    // ------------------------------------------------------------------ RDP
    public static byte[] RdpRequestBytes(uint protocols)
    {
        var neg = new List<byte> { 0x01, 0x00 };
        Le16(neg, 8); Le32(neg, protocols);
        var x224 = new List<byte> { (byte)(6 + neg.Count), 0xE0, 0, 0, 0, 0, 0x00 };
        x224.AddRange(neg);
        int L = 4 + x224.Count;
        var t = new List<byte> { 0x03, 0x00, (byte)(L >> 8), (byte)(L & 255) };
        t.AddRange(x224);
        return t.ToArray();
    }

    private static int RdpNegotiate(uint ip, uint protocols)
    {
        var r = Net2.Xchg(ip, 3389, RdpRequestBytes(protocols), 2500);
        if (r.Length < 11 || r[0] != 0x03 || (r[5] & 0xF0) != 0xD0) return -100;
        if (r.Length < 19) return 0;
        byte type = r[11];
        uint val = (uint)(r[15] | (r[16] << 8) | (r[17] << 16) | (r[18] << 24));
        if (type == 0x02) return (int)val;
        if (type == 0x03) return -(int)val;
        return -100;
    }

    private static void ProbeRdp(uint ip, JsonObject p)
    {
        int sslOnly = RdpNegotiate(ip, 0x01), legacy = RdpNegotiate(ip, 0x00);
        if (sslOnly == -100 && legacy == -100) return;
        p["rdp_ssl_only_result"] = sslOnly;
        p["rdp_legacy_result"] = legacy;
        p["rdp_nla_required"] = sslOnly == -5 || legacy == -5;
        p["rdp_legacy_allowed"] = legacy == 0;
    }

    // ------------------------------------------------------------------ VNC / FTP / key-value stores
    private static void ProbeVnc(uint ip, JsonObject p)
    {
        using var s = Net2.TcpConnect(ip, 5900, 2500);
        if (s is null) return;
        s.ReceiveTimeout = 2500;
        try
        {
            var buf = new byte[256];
            int n = 0;
            while (n < 12) { int k = s.Receive(buf, n, 12 - n, 0); if (k <= 0) break; n += k; }
            if (n != 12 || Encoding.ASCII.GetString(buf, 0, 4) != "RFB ") return;
            var ver = Encoding.ASCII.GetString(buf, 0, 11);
            p["vnc_version"] = ver;
            int.TryParse(ver.Substring(8, 3), out var minor);
            s.Send(Encoding.ASCII.GetBytes(minor >= 7 ? "RFB 003.008\n" : "RFB 003.003\n"));
            if (minor >= 7)
            {
                var cnt = new byte[1];
                if (s.Receive(cnt, 1, 0) == 1 && cnt[0] > 0)
                {
                    n = s.Receive(buf, cnt[0], 0);
                    var types = new JsonArray();
                    bool none = false;
                    for (int i = 0; i < n; i++) { types.Add((int)buf[i]); if (buf[i] == 1) none = true; }
                    p["vnc_sec_types"] = types;
                    p["vnc_noauth"] = none;
                }
            }
            else
            {
                var t = new byte[4];
                if (s.Receive(t, 4, 0) == 4) p["vnc_noauth"] = ((t[0] << 24) | (t[1] << 16) | (t[2] << 8) | t[3]) == 1;
            }
        }
        catch { }
    }

    private static void ProbeFtp(uint ip, JsonObject p)
    {
        using var s = Net2.TcpConnect(ip, 21, 2500);
        if (s is null) return;
        s.ReceiveTimeout = 3000;
        string Rd()
        {
            var all = new StringBuilder();
            var b = new byte[1024];
            for (int k = 0; k < 4; k++)
            {
                int n;
                try { n = s.Receive(b); } catch { break; }
                if (n <= 0) break;
                all.Append(Encoding.Latin1.GetString(b, 0, n));
                var str = all.ToString();
                if (str.Length >= 4 && str[^1] == '\n')
                {
                    var last = str.Trim().Split('\n').Last().Trim();
                    if (last.Length >= 4 && last[3] == ' ') break;
                }
            }
            return all.ToString();
        }
        try
        {
            var banner = Rd();
            if (!banner.StartsWith("220")) return;
            s.Send(Encoding.ASCII.GetBytes("USER anonymous\r\n"));
            var r = Rd();
            if (r.StartsWith("331")) { s.Send(Encoding.ASCII.GetBytes("PASS netrecon@example.com\r\n")); r = Rd(); }
            p["ftp_anonymous"] = r.StartsWith("230");
            s.Send(Encoding.ASCII.GetBytes("QUIT\r\n"));
        }
        catch { }
    }

    private static void ProbeKv(uint ip, ISet<int> ports, JsonObject p)
    {
        string X(int port, string data, int want) => Encoding.Latin1.GetString(Net2.Xchg(ip, port, Encoding.ASCII.GetBytes(data), 2500, false, want));
        if (ports.Contains(6379))
        {
            var r = X(6379, "PING\r\n", 64);
            if (r.Length > 0) p["redis"] = r.StartsWith("+PONG") ? "noauth" : r.StartsWith("-NOAUTH") ? "auth" : r.StartsWith("-DENIED") ? "protected" : Txt.Printable(r).Cut(40);
        }
        if (ports.Contains(11211))
        {
            var r = X(11211, "stats\r\n", 256);
            if (r.Length > 0) p["memcached_noauth"] = r.StartsWith("STAT ");
        }
        if (ports.Contains(9200))
        {
            var r = X(9200, "GET / HTTP/1.0\r\nHost: x\r\n\r\n", 8192);
            if (r.Length > 0) p["elastic_noauth"] = r.Contains("\"cluster_name\"");
        }
        if (ports.Contains(2375))
        {
            var r = X(2375, "GET /version HTTP/1.0\r\nHost: x\r\n\r\n", 8192);
            if (r.Length > 0) p["docker_api"] = r.Contains("ApiVersion");
        }
    }

    /// <summary>does the server still accept TLS 1.0 / 1.1? (hand-made ClientHello capped at TLS 1.1)</summary>
    public static bool TlsLegacyOk(uint ip, int port)
    {
        var r = Tls.Probe(ip, port, 0x0302);
        return r.Answered && r.Version is >= 0x0301 and <= 0x0302;
    }

    public static void ProbeHosts(Inventory inv, uint myIp, CancellationToken ct, IScanLog log)
    {
        List<uint> targets;
        lock (inv.Mu) targets = inv.Hosts.Where(kv => kv.Key != myIp && kv.Value.Ports.Count > 0).Select(kv => kv.Key).ToList();
        int done = 0;
        Par.For(targets.Count, 24, ct, i =>
        {
            var ip = targets[i];
            HashSet<int> ports;
            lock (inv.Mu) ports = inv.Hosts[ip].Ports.Keys.ToHashSet();
            var p = new JsonObject();
            if (ports.Contains(445)) ProbeSmb(ip, p);
            if (ports.Contains(3389)) ProbeRdp(ip, p);
            if (ports.Contains(5900)) ProbeVnc(ip, p);
            if (ports.Contains(21)) ProbeFtp(ip, p);
            ProbeKv(ip, ports, p);
            var legacy = new JsonArray();
            foreach (var port in ports.Where(Probes.HttpsPorts.Contains).OrderBy(x => x)) if (TlsLegacyOk(ip, port)) legacy.Add(port);
            if (legacy.Count > 0) p["tls_legacy_ports"] = legacy;
            lock (inv.Mu) foreach (var kv in p.ToList()) inv.Hosts[ip].Probes[kv.Key] = kv.Value?.DeepClone();
            Interlocked.Increment(ref done);
        });
        log.Log(LogKind.Good, $"audit probes done on {done} hosts");
    }

    // ------------------------------------------------------------------ network-level probes
    private static bool UdpDnsOk(uint server, string name)
    {
        try
        {
            using var s = Net2.Udp();
            s.ReceiveTimeout = 2000;
            var q = Dns.Query(0x5151, new[] { (name, (ushort)1) }, true);
            Net2.UdpSend(s, server, 53, q);
            var buf = new byte[1500];
            int n = s.Receive(buf);
            return n > 12 && Dns.Parse(buf, n, out var m) && m.Id == 0x5151 && m.Rrs.Count > 0;
        }
        catch { return false; }
    }

    private static int AxfrRecords(string server, string zone)
    {
        using var s = Net2.TcpConnect(server, 53, 2500);
        if (s is null) return -1;
        s.ReceiveTimeout = 4000;
        try
        {
            var q = Dns.Query(0x4158, new[] { (zone, (ushort)252) }, false);
            var framed = new byte[q.Length + 2];
            framed[0] = (byte)(q.Length >> 8); framed[1] = (byte)q.Length;
            q.CopyTo(framed, 2);
            s.Send(framed);
            var lb = new byte[2];
            int got = 0;
            while (got < 2) { int k = s.Receive(lb, got, 2 - got, 0); if (k <= 0) return 0; got += k; }
            int L = (lb[0] << 8) | lb[1];
            var msg = new byte[L];
            int off = 0;
            while (off < L) { int k = s.Receive(msg, off, L - off, 0); if (k <= 0) break; off += k; }
            if (off == L && Dns.Parse(msg, L, out var m) && (m.Flags & 0x000F) == 0) return m.Rrs.Count;
        }
        catch { }
        return 0;
    }

    public static void NetworkProbes(Inventory inv, ScanOptions opt, LocalNetwork net, IScanLog log)
    {
        var np = new JsonObject();
        if (!opt.NoInternet)
        {
            int[] EG = {80, 443, 21, 22, 23, 25, 110, 135, 139, 445, 1433, 3306, 3389, 5900, 6667, 8080};
            var res = new int[EG.Length];
            uint pq = 0;
            try { pq = Ip.From(System.Net.Dns.GetHostAddresses("portquiz.net").First(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)); } catch { }
            if (pq != 0) Par.For(EG.Length, 16, CancellationToken.None, i => { using var s = Net2.TcpConnect(pq, EG[i], 3000); if (s is not null) res[i] = 1; });
            var open = new JsonArray(); var blocked = new JsonArray();
            for (int i = 0; i < EG.Length; i++) (res[i] == 1 ? open : blocked).Add(EG[i]);
            np["egress_baseline"] = res[0] == 1 || res[1] == 1;
            np["egress_open"] = open;
            np["egress_blocked"] = blocked;
            np["dns_bypass_8888"] = UdpDnsOk((8u << 24) | (8u << 16) | (8u << 8) | 8u, "example.com");
            np["dns_bypass_1111"] = UdpDnsOk((1u << 24) | (1u << 16) | (1u << 8) | 1u, "example.com");
            log.Log(LogKind.Good, $"egress test: open {open.ToJsonString()}");
        }
        var ax = new JsonObject();
        foreach (var d in inv.Ad)
        {
            var srv = d.Value.Obj().At("dns_server").S();
            int n = AxfrRecords(srv, d.Key);
            ax[d.Key] = n;
            if (n > 0) log.Log(LogKind.Warn, $"zone transfer of {d.Key} allowed by {srv} ({n} records)");
        }
        np["axfr"] = ax;
        if (net.WifiSecurity is not null && net.Ssid.Length > 0) np["wifi"] = net.WifiSecurity.DeepClone();
        inv.Security["probes"] = np;
    }

    // ------------------------------------------------------------------ evaluation
    private static bool VerLt(IList<int> a, IList<int> b)
    {
        for (int i = 0; i < Math.Max(a.Count, b.Count); i++)
        {
            int x = i < a.Count ? a[i] : 0, y = i < b.Count ? b[i] : 0;
            if (x != y) return x < y;
        }
        return false;
    }
    private static List<int> ParseVer(string s) => s.Split('.').Select(x => int.TryParse(x, out var n) ? n : 0).ToList();
    public static int SevW(string s) => s switch { "critical" => 40, "high" => 20, "medium" => 8, "low" => 3, _ => 0 };
    public static int SevRank(string s) => s switch { "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 4 };
    private static string Today => DateTime.Now.ToString("yyyy-MM-dd");
    private static int Atoi(string s) { var m = Regex.Match(s, "^\\s*-?\\d+"); return m.Success ? int.Parse(m.Value) : 0; }

    private static readonly Regex RxIis = new("Microsoft-IIS/(\\d+)\\.(\\d+)"), RxAp = new("Apache/(2\\.[0-4])\\.(\\d+)"),
        RxNgx = new("nginx/1\\.(\\d+)"), RxPhp = new("PHP/(\\d+)\\.(\\d+)"), RxSsh = new("OpenSSH[_-](\\d+)\\.(\\d+)(p\\d+)?"),
        RxRos = new("RouterOS (\\d+\\.\\d+(?:\\.\\d+)?)"), RxIos = new("IOS.*Version (\\d+)\\.(\\d+)");

    private static void EvalHost(Host h, Inventory inv, ISet<string> gateways)
    {
        var A = new JsonArray();
        h.Audit = A;
        void Add(string id, string ev, string? sev = null)
        {
            foreach (var x in A.OfType<JsonObject>())
                if (x.At("id").S() == id) { x["evidence"] = x.At("evidence").S() + "; " + ev; return; }
            A.Add(Issue(id, ev, sev));
        }
        var P = h.Probes;
        bool Has(int p) => h.Ports.ContainsKey(p);
        bool netdev = h.Type is "router" or "switch" or "firewall" or "access-point";
        bool win = h.Type is "windows" or "windows-server" or "domain-controller";
        bool dc = h.Type == "domain-controller";
        if (h.Info.Has("this_scanner")) return;

        // SMB
        if (P.At("smb1").T()) Add("smb1", "server accepted the SMB1 dialect 'NT LM 0.12' on 445 (full SMB1 negotiate response)");
        if (P.Has("smb_signing_required") && !P.At("smb_signing_required").T())
            Add(dc ? "smb_signing_dc" : "smb_signing", "SMB2 negotiate: SecurityMode = signing enabled but NOT required (dialect " + P.At("smb_dialect").S() + ")");
        if (win && P.Has("smb_dialect_raw"))
        {
            int d = (int)P.At("smb_dialect_raw").N();
            string? os = d switch
            {
                0x0202 => "Windows Vista / Server 2008", 0x0210 => "Windows 7 / Server 2008 R2", 0x0300 => "Windows 8 / Server 2012",
                0x0302 => "Windows 8.1 / Server 2012 R2", _ => null,
            };
            if (os is not null) Add("smb_eol", $"highest SMB dialect {P.At("smb_dialect").S()} => {os}");
        }
        if (h.Type == "windows" && Has(445)) Add("smb_workstation", "TCP 445 open");
        // RDP
        if (P.Has("rdp_nla_required"))
        {
            if (!P.At("rdp_nla_required").T())
                Add("rdp_nla", $"RDP negotiation: TLS-only request result {P.At("rdp_ssl_only_result").N()}, legacy request result {P.At("rdp_legacy_result").N()} (NLA not enforced)");
            if (P.At("rdp_legacy_allowed").T()) Add("rdp_legacy", "server accepted PROTOCOL_RDP (no TLS)");
        }
        if (Has(3389)) Add("rdp_open", "TCP 3389 open");
        // VNC / FTP / telnet / r-services
        if (Has(5900))
        {
            if (P.At("vnc_noauth").T()) Add("vnc_noauth", "RFB security type 1 (None) offered - " + P.At("vnc_version").S());
            else Add("vnc_open", "TCP 5900 open " + P.At("vnc_version").S());
        }
        if (Has(21))
        {
            if (P.At("ftp_anonymous").T()) Add("ftp_anon", "USER anonymous -> 230 login successful");
            else Add("ftp_open", "TCP 21 open " + h.PortGet(21, "banner"));
        }
        if (Has(23)) Add(netdev ? "telnet_netdev" : "telnet", "TCP 23 open " + h.PortGet(23, "banner").Cut(60));
        // engine 1.0.8: 512 alone is not r-services (Synology's web-terminal daemon uses it); require rlogin or rsh
        var rs = new List<string>();
        if (Has(512)) rs.Add("512/exec");
        if (Has(513)) rs.Add("513/login");
        if (Has(514)) rs.Add("514/shell");
        if (Has(513) || Has(514)) Add("rservices", "TCP " + string.Join(", ", rs) + " open");
        // exposed services
        if (P.At("redis").S() == "noauth") Add("redis_noauth", "PING -> +PONG without AUTH");
        if (P.At("memcached_noauth").T()) Add("memcached_noauth", "'stats' answered without auth");
        if (P.At("elastic_noauth").T()) Add("es_noauth", "GET / on 9200 returned cluster info without auth");
        if (P.At("docker_api").T()) Add("docker_api", "GET /version on 2375 answered");
        if (Has(10250)) Add("kubelet", "TCP 10250 open");
        if (Has(27017)) Add("mongo_open", "TCP 27017 open");
        var dbs = new[] { 1433, 3306, 5432, 1521 }.Where(Has).Select(p => p + "/" + Probes.PortName(p)).ToList();
        if (dbs.Count > 0) Add("db_exposed", "open: " + string.Join(", ", dbs));
        if (Has(4786)) Add("smart_install", "TCP 4786 open (Cisco Smart Install)");
        if (Has(111)) Add("rpcbind", "TCP 111 open");
        // SNMP
        var comm = h.Snmp.At("community").S();
        if (comm is "public" or "private") Add("snmp_default", "SNMP v2c GET answered with community '" + comm + "'");
        // web / TLS
        bool tlsAny = h.Ports.Keys.Any(Probes.HttpsPorts.Contains);
        bool adminDev = netdev || h.Type is "nas" or "printer" or "ups/pdu" or "camera/nvr" or "bmc/oob" or "voip";
        foreach (var (port, m) in h.Ports)
        {
            string Get(string k) => m.TryGetValue(k, out var v) ? v : "";
            bool http = !Probes.HttpsPorts.Contains(port) && (Get("status").Length > 0 || Get("title").Length > 0 || Get("server").Length > 0);
            bool redirectsHttps = Get("location").ToLowerInvariant().StartsWith("https://");
            if (http && adminDev && !tlsAny && !redirectsHttps && port is 80 or 8080 or 81 or 8000 or 5000)
                Add("http_admin", $"port {port}: {(Get("title").Length == 0 ? Get("server") : Get("title"))}");
            if (http && Get("www-authenticate").ToLowerInvariant().Contains("basic"))
                Add("basic_auth_http", $"port {port}: WWW-Authenticate {Get("www-authenticate").Cut(60)}");
            if (Probes.HttpsPorts.Contains(port))
            {
                var exp = Get("cert_expires");
                if (exp.Length > 0 && string.CompareOrdinal(exp, Today) < 0) Add("cert_expired", $"port {port}: certificate expired {exp} ({Get("cert")})");
                int bits = Atoi(Get("cert_bits"));
                string kalg = Get("cert_keyalg"), sig = Get("cert_sigalg");
                bool rsa = kalg.Length == 0 || kalg == "1.2.840.113549.1.1.1";
                if ((rsa && bits > 0 && bits < 2048) || sig == "1.2.840.113549.1.1.5" || sig == "1.2.840.113549.1.1.4")
                    Add("cert_weak", $"port {port}: {bits}-bit key, signature {(sig == "1.2.840.113549.1.1.5" ? "SHA-1" : sig == "1.2.840.113549.1.1.4" ? "MD5" : "ok")}");
                if (Get("cert_self_signed") == "1" && adminDev) Add("cert_self_signed", $"port {port}: {Get("cert")}");
            }
            var server = Get("server") + " " + Get("x-powered-by");
            Match mm;
            if ((mm = RxIis.Match(server)).Success && (Atoi(mm.Groups[1].Value) < 8 || (mm.Groups[1].Value == "8" && Atoi(mm.Groups[2].Value) <= 5)))
                Add("web_eol", $"port {port}: {mm.Value}");
            if ((mm = RxAp.Match(server)).Success)
            {
                if (mm.Groups[1].Value is "2.2" or "2.0") Add("web_eol", $"port {port}: Apache {mm.Groups[1].Value}.{mm.Groups[2].Value}");
                else if (mm.Groups[1].Value == "2.4" && Atoi(mm.Groups[2].Value) < 58) Add("web_old", $"port {port}: Apache 2.4.{mm.Groups[2].Value}");
            }
            if ((mm = RxNgx.Match(server)).Success && Atoi(mm.Groups[1].Value) < 20) Add("web_old", $"port {port}: {mm.Value}");
            if ((mm = RxPhp.Match(server)).Success)
            {
                int maj = Atoi(mm.Groups[1].Value), mn = Atoi(mm.Groups[2].Value);
                if (maj < 7) Add("web_eol", $"port {port}: PHP {maj}.{mn}");
                else if (maj == 7 || (maj == 8 && mn < 1)) Add("web_old", $"port {port}: PHP {maj}.{mn} (end of life)");
            }
            var banner = Get("banner");
            if ((mm = RxSsh.Match(banner)).Success)
            {
                var v = new List<int> { Atoi(mm.Groups[1].Value), Atoi(mm.Groups[2].Value) };
                if (VerLt(v, new[] { 7, 4 })) Add("ssh_old", banner.Cut(60));
                else if (!VerLt(v, new[] { 8, 5 }) && VerLt(v, new[] { 9, 8 }) && !h.Os.Contains("Windows")) Add("ssh_regresshion", banner.Cut(60));
            }
        }
        if (P.At("tls_legacy_ports") is JsonArray tl && tl.Count > 0)
            Add("tls_legacy", "TLS 1.0/1.1 handshake accepted on port(s) " + string.Join(", ", tl.Select(x => x.S())));
        // RouterOS / IOS versions (from SNMP; LLDP/CDP needs raw capture and isn't available on Android)
        var desc = h.Snmp.At("sysDescr").S();
        {
            Match mm;
            if ((mm = RxRos.Match(desc)).Success)
            {
                var v = ParseVer(mm.Groups[1].Value);
                if (VerLt(v, new[] { 6, 42, 1 })) Add("ros_winbox_cve", "RouterOS " + mm.Groups[1].Value);
                else if (v[0] == 6 && VerLt(v, new[] { 6, 49 })) Add("ros_old", "RouterOS " + mm.Groups[1].Value);
                else if (v[0] == 6) Add("ros_v6", "RouterOS " + mm.Groups[1].Value);
            }
            if ((mm = RxIos.Match(desc)).Success && Atoi(mm.Groups[1].Value) <= 12) Add("ios_old", "IOS " + mm.Groups[1].Value + "." + mm.Groups[2].Value);
        }
        // device classes
        if (h.Type == "bmc/oob") Add("bmc_exposed", "BMC web UI reachable: " + (h.PortGet(443, "title") is { Length: > 0 } t443 ? t443 : "ports open"));
        if (h.Type == "hypervisor") Add("hypervisor_exposed", Has(8006) ? "Proxmox web UI (8006) reachable" : "ESXi/hypervisor management reachable");
        if (h.Type == "camera/nvr")
        {
            Add("camera_vendor", (h.Vendor.Length == 0 ? "camera/NVR" : h.Vendor) + " on " + (h.Vlans.Count == 0 ? "shared subnet" : "VLAN " + h.Vlans.First()));
            if (Has(554)) Add("rtsp_open", "TCP 554 open");
        }
        if (h.Type is "media/iot" or "iot") Add("iot_flat", (h.Vendor.Length == 0 ? h.Type : h.Vendor) + (h.Model.Length == 0 ? "" : " " + h.Model));
        if (h.Type == "printer" && Has(9100)) Add("printer_raw", "TCP 9100 open");
        if (gateways.Contains(h.Ip) && h.Ssdp.ToJsonString().ToLowerInvariant().Contains("internetgatewaydevice"))
            Add("upnp_igd", "SSDP announces urn:schemas-upnp-org:device:InternetGatewayDevice");

        var sorted = A.OfType<JsonObject>().OrderBy(x => SevRank(x.At("severity").S())).Select(x => x.DeepClone()).ToList();
        A.Clear();
        foreach (var x in sorted) A.Add(x);
        double pen = sorted.Sum(x => SevW(x!["severity"].S()));
        h.Score = (int)Math.Round(100.0 * Math.Exp(-pen / 60.0), MidpointRounding.AwayFromZero);
    }

    public static void Evaluate(Inventory inv, ISet<string> gateways, LocalNetwork localNet, IScanLog log)
    {
        foreach (var h in inv.Hosts.Values) EvalHost(h, inv, gateways);
        var net = new List<JsonObject>();
        var NP = inv.Security.At("probes").Obj();
        void N(string id, string sev, string cat, string t, string why, string fix, string ev) => net.Add(NetIssue(id, sev, cat, t, why, fix, ev));

        // ---- name resolution: LLMNR is heard passively on UDP 5355 (NBNS on 137 needs root on Android)
        if (inv.Bproto.ContainsKey("LLMNR") || inv.Bproto.ContainsKey("NBNS"))
            N("llmnr", "medium", "Name resolution", "LLMNR / NetBIOS name resolution broadcasts",
              "When DNS fails, Windows asks the whole LAN by broadcast (LLMNR/NBT-NS). Any device can answer 'that's me' (Responder) and capture the user's NTLM hash, then crack it or relay it. This is the #1 finding in internal pentests.",
              "Before you switch these off: anything that finds PCs by bare name without DNS (e.g. \\\\SERVER over a VPN like Radmin, old printers/scanners, workgroup shares) stops resolving. Give those servers a DNS record (MikroTik `/ip dns static add name=SERVER address=x.x.x.x`) or use the IP first.\n" +
              "Domain: GPO Computer Config > Admin Templates > Network > DNS Client > 'Turn off multicast name resolution' = Enabled. NetBIOS: GPO startup script with the NetBT command below.\n" +
              "No domain - PowerShell (admin) on each PC:\n" +
              "1. LLMNR off (same registry value the GPO sets):\n" +
              "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Force | Out-Null\n" +
              "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast -Value 0 -Type DWord\n" +
              "2. NetBIOS over TCP/IP off on every adapter (2 = disabled, 0 = back to default):\n" +
              "Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces' | ForEach-Object { Set-ItemProperty -Path $_.PSPath -Name NetbiosOptions -Value 2 }\n" +
              "3. WPAD: stop the network handing out a proxy auto-config name (MikroTik, RouterOS 7):\n" +
              "/ip dns static add name=wpad type=NXDOMAIN comment=\"block WPAD\"\n" +
              "(DHCP option 001/43 for NetBIOS is not recommended on MikroTik: option 43 is also used by APs/phones for controller discovery.)",
              $"LLMNR {inv.Bproto.GetValueOrDefault("LLMNR")}, NBNS {inv.Bproto.GetValueOrDefault("NBNS")} packets seen");

        // flat network: risky device classes mixed with users/servers in one subnet
        {
            var classes = new SortedDictionary<string, SortedSet<string>>(StringComparer.Ordinal);
            var localNets = inv.Local.At("networks").Arr().Select(x => x.S()).ToList();
            foreach (var h in inv.Hosts.Values)
            {
                if (h.Info.Has("vpn_overlay")) continue;
                var nt = new Net(h.IpN, 24).ToString();
                foreach (var n in localNets) if (Net.TryParse(n, out var x) && x.Contains(h.IpN)) nt = x.ToString();
                string c = h.Type is "windows" or "apple-mac" or "linux" ? "workstations" :
                           h.Type is "windows-server" or "domain-controller" or "hypervisor" or "nas" ? "servers/storage" :
                           h.Type == "camera/nvr" ? "cameras" : h.Type is "iot" or "media/iot" ? "IoT/media" : h.Type == "printer" ? "printers" :
                           h.Type == "bmc/oob" ? "server management (BMC)" : h.Type == "mobile" ? "phones/guests" : "";
                if (c.Length > 0) { if (!classes.ContainsKey(nt)) classes[nt] = new(StringComparer.Ordinal); classes[nt].Add(c); }
            }
            foreach (var kv in classes)
                if (kv.Value.Count >= 3 && (kv.Value.Contains("servers/storage") || kv.Value.Contains("cameras") || kv.Value.Contains("IoT/media") || kv.Value.Contains("phones/guests")))
                    N("flat_network", "medium", "Network design", "Flat network: servers, workstations and IoT/guest devices share one subnet",
                      "With no segmentation, one compromised PC, phone or cheap camera can directly reach the file server, backups, hypervisor management and every other PC. Ransomware spreads unhindered, and a breach of the weakest device becomes a breach of everything.",
                      "Introduce VLANs with firewall rules between them: Management (switches/APs/BMC/hypervisors), Servers, Users, VoIP, Printers, Cameras/IoT (no internet), Guest (internet only, client isolation).\nOn MikroTik: bridge `vlan-filtering=yes`, VLAN interfaces + DHCP per VLAN, then `/ip firewall filter` rules: allow established/related, allow users -> servers on the needed ports only, drop IoT/guest -> internal.\nStart with the biggest wins: guests/phones and cameras out first.",
                      kv.Key + " contains: " + string.Join(", ", kv.Value));
        }
        // VPN overlays (Radmin, Hamachi, Tailscale, ZeroTier, WireGuard...): peers bypass the LAN firewall/segmentation
        {
            var peers = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
            foreach (var h in inv.Hosts.Values)
                if (h.Info.Has("vpn_overlay"))
                {
                    var k = h.Info.At("vpn_overlay").S();
                    if (!peers.ContainsKey(k)) peers[k] = new();
                    peers[k].Add(h.Hostnames.Count == 0 ? h.Ip : h.Hostnames[0] + " (" + h.Ip + ")");
                }
            var adapters = new Dictionary<string, string>();
            foreach (var o in inv.Local.At("vpn_overlays").Arr().OfType<JsonObject>())
                adapters[o.At("kind").S()] = o.At("iface").S() + " " + o.At("net").S();
            foreach (var a in adapters.Keys) if (!peers.ContainsKey(a)) peers[a] = new();
            foreach (var (kind, list) in peers)
            {
                bool consumer = kind is "Radmin VPN" or "Hamachi";
                var iface = adapters.GetValueOrDefault(kind, "");
                var alias = iface.Length == 0 ? kind : iface[..iface.LastIndexOf(' ')];
                string fix;
                if (consumer)
                    fix = "If staff use it on purpose (e.g. to reach a file server), keep it but lock it down:\n" +
                          "1. " + kind + " network list: remove members you don't recognise, use one company network with a strong password, leave any other networks.\n" +
                          "2. On the server that shares files to " + kind + " peers, allow SMB only from the LAN and the VPN range instead of Any (or list the peers' IPs). PowerShell (admin), locale-independent:\n" +
                          "Get-NetFirewallRule -Group \"@FirewallAPI.dll,-28502\" | Set-NetFirewallRule -RemoteAddress LocalSubnet," + (kind == "Hamachi" ? "25.0.0.0/8" : "26.0.0.0/8") + "\n" +
                          "3. On that server: SMBv1 off, SMB signing required, share/NTFS permissions per user or group (not Everyone).\n" +
                          "Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -Force\n" +
                          "4. Don't install " + kind + " on PCs that don't need it.\n" +
                          "If nobody should be using it: leave the network / uninstall it, or treat the adapter as untrusted on that PC:\n" +
                          "Get-NetConnectionProfile -InterfaceAlias \"" + alias + "\" | Set-NetConnectionProfile -NetworkCategory Public\n" +
                          "Longer term, a managed VPN (WireGuard on the MikroTik with per-user peers) gives the same file access with central control.";
                else if (kind.Contains("Tailscale"))
                    fix = "1. Tailscale admin console > Access controls: replace the default allow-all ACL with rules that only let the needed users/tags reach these devices.\n" +
                          "2. Machines page: remove devices you don't recognise, disable unused subnet routes and exit nodes.\n" +
                          "3. Turn on Tailnet lock / device approval for new devices.\n" +
                          "(If 100.64.0.0/10 is your ISP's CGNAT rather than Tailscale, this is expected and can be ignored.)";
                else if (kind == "ZeroTier")
                    fix = "1. ZeroTier Central: keep the network Private, deauthorize unknown members.\n2. Add flow rules that only allow the needed ports between members.\n3. Remove ZeroTier from servers that don't need it.";
                else
                    fix = "1. Check which routes the tunnel pushes (AllowedIPs / pushed routes) and that only intended peers can connect.\n" +
                          "2. Firewall the tunnel interface on this PC and on the VPN server so peers can only reach what they need.\n" +
                          "PowerShell (admin), to treat it as untrusted:\nGet-NetConnectionProfile -InterfaceAlias \"" + alias + "\" | Set-NetConnectionProfile -NetworkCategory Public";
                var ev = (iface.Length == 0 ? kind + " range seen" : "adapter " + iface) + "; " + list.Count + " peer(s)" +
                         (list.Count == 0 ? "" : ": " + string.Join(", ", list.Take(8)));
                N("vpn_overlay_" + kind.Split(' ')[0].ToLowerInvariant(), consumer ? "medium" : "info", "Network design",
                  kind + " overlay network on this network",
                  "A VPN overlay connects this machine directly to every other member of that VPN network, past the router's firewall and any VLANs. " +
                  (consumer ? kind + " has no central admin: anyone with the network name and password can join, and members can reach whatever the server shares on that adapter. That's fine for a known group of staff if membership and the firewall scope are kept tight. Its peers are listed for visibility only and were not scanned. They are not a flat-LAN problem, so VLANs don't help here."
                            : "That's fine when it's managed, but its access rules decide who can reach these devices, not the LAN segmentation. Its peers are listed for visibility only and were not scanned."),
                  fix, ev);
            }
        }
        {
            var mg = inv.Hosts.Values.Where(h => h.Type is "switch" or "access-point" && h.Ports.Count > 0 && h.IpN != 0).Select(h => h.Ip + " (" + h.Type + ")").ToList();
            if (mg.Count >= 1 && inv.Hosts.Count > 10)
                N("mgmt_user_lan", "low", "Network design", "Network device management reachable from the user network",
                  "Switches and access points answer on their admin interfaces from the normal user subnet, so any infected PC can try to log in or exploit them.",
                  "Move management IPs to a management VLAN and restrict admin services by source address (MikroTik: `/ip service set [find] address=<mgmt-subnet>`; Cisco: `access-class` on vty lines + `ip http access-class`).",
                  string.Join(", ", mg).Cut(300));
        }
        // ---- firewall / perimeter
        if (NP.At("egress_baseline").T())
        {
            var open = NP.At("egress_open").Arr().Select(x => (int)x.N()).ToHashSet();
            if (open.Contains(445) || open.Contains(139))
                N("egress_smb", "high", "Firewall / perimeter", "Outbound SMB (TCP 445/139) to the internet is allowed",
                  "A link or document that points to \\\\attacker-server\\share makes Windows send the user's NTLM hash to the internet automatically. Outbound SMB is also used for data exfiltration and worms. There's no legitimate reason to allow it.",
                  "Firewall: drop outbound TCP 445 and 139 (and UDP 137/138) to the WAN.\nMikroTik: If the router has no WAN interface list yet (custom configs often don't; check with `/interface list print`), create it first and put your internet interface in it (ether1, pppoe-out1, lte1...): `/interface list add name=WAN` + `/interface list member add list=WAN interface=ether1`.\nThen: `/ip firewall filter add chain=forward out-interface-list=WAN protocol=tcp dst-port=139,445 action=drop comment=\"block SMB out\"` and `/ip firewall filter add chain=forward out-interface-list=WAN protocol=udp dst-port=137,138 action=drop comment=\"block NetBIOS out\"`. Move both above any forward accept rules (Winbox: drag; CLI: `/ip firewall filter move [find comment=\"block SMB out\"] destination=0`). Without an interface list you can also use `out-interface=ether1` directly.",
                  "connected to portquiz.net:445 from inside");
            if (open.Contains(25))
                N("egress_smtp", "medium", "Firewall / perimeter", "Outbound SMTP (TCP 25) allowed from all clients",
                  "Infected PCs can send spam/phishing directly, which gets the company's public IP blacklisted and mail delivery broken. Only the mail server/relay needs port 25 outbound.",
                  "Allow TCP 25 outbound only from the mail server/relay (or none if using M365/Google). MikroTik: If the router has no WAN interface list yet (custom configs often don't; check with `/interface list print`), create it first and put your internet interface in it (ether1, pppoe-out1, lte1...): `/interface list add name=WAN` + `/interface list member add list=WAN interface=ether1`.\nThen: `/ip firewall filter add chain=forward out-interface-list=WAN protocol=tcp dst-port=25 src-address=!<mailserver> action=drop comment=\"block SMTP out\"` (drop `src-address=...` if there is no local mail server), placed above the forward accept rules.",
                  "connected to portquiz.net:25 from inside");
            var risky = new[] { 23, 1433, 3306, 3389, 5900, 6667, 135 }.Where(open.Contains).Select(p => p + "/" + (p == 6667 ? "irc" : Probes.PortName(p))).ToList();
            if (open.Count >= 14)
                N("egress_any", "medium", "Firewall / perimeter", "No outbound (egress) filtering - all tested ports reach the internet",
                  "Malware usually phones home over any port it can. Without egress filtering, command-and-control, tunneling and data exfiltration aren't hindered at all, and a compromised device can freely attack others.",
                  "Default-deny outbound and allow only needed services (80/443, DNS from your resolvers only, NTP, mail from the mail server, VPN). On MikroTik, build an allow-list in chain=forward for out-interface-list=WAN, then a final drop (create the WAN interface list first if `/interface list print` doesn't show one: `/interface list add name=WAN` + `/interface list member add list=WAN interface=<internet port>`). Log drops for a week before enforcing.",
                  $"{open.Count}/{NP.At("egress_open").Arr().Count + NP.At("egress_blocked").Arr().Count} tested ports open outbound");
            else if (risky.Count > 0)
                N("egress_misc", "low", "Firewall / perimeter", "Risky outbound ports allowed",
                  "Outbound RDP/VNC/database/IRC connections are rarely needed and are used by malware and data theft.",
                  "Block these ports outbound at the firewall unless a documented business need exists.",
                  "open outbound: " + string.Join(", ", risky));
        }
        if (NP.At("dns_bypass_8888").T() || NP.At("dns_bypass_1111").T())
            N("dns_bypass", "low", "Firewall / perimeter", "Clients can use external DNS servers directly",
              "Any DNS filtering or logging on the internal resolver/firewall (malware domain blocking, content filter, AD DNS) can be bypassed by using 8.8.8.8/1.1.1.1 directly. Malware also uses DNS for tunneling.",
              "Allow UDP/TCP 53 to the internet only from your DNS servers (DC/router), and redirect or drop all other DNS.\nMikroTik: `/ip firewall nat add chain=dstnat protocol=udp dst-port=53 in-interface-list=LAN dst-address=!<router-ip> action=redirect to-ports=53` (plus the same for tcp).\nAlso consider blocking DoH endpoints via a DNS filter.",
              "direct query to 8.8.8.8 / 1.1.1.1 answered");
        foreach (var kv in NP.At("axfr").Obj())
            if (kv.Value.N() > 0)
                N("axfr", "medium", "Name resolution", "DNS zone transfer (AXFR) allowed for " + kv.Key,
                  "Anyone on the network can download the complete DNS zone: every server, PC and service name with its IP. That's a full map for an attacker.",
                  "DNS Manager > zone " + kv.Key + " > Properties > Zone Transfers: untick 'Allow zone transfers' (AD-integrated zones replicate via AD anyway), or allow only to the listed name servers.",
                  $"AXFR returned {kv.Value.N()} records");
        if (NP.At("wifi") is JsonObject w)
        {
            string auth = w.At("auth").S(), ciph = w.At("cipher").S();
            var ssid = inv.Local.At("wifi_ssid").S();
            if (auth == "open" && !w.At("security_enabled").T())
                N("wifi_open", "high", "Wi-Fi", "Open Wi-Fi network (no encryption)",
                  "Everyone in range can join and sniff unencrypted traffic. If it's not an isolated guest network, outsiders are directly on the internal LAN.",
                  "Use WPA2/WPA3 with a strong passphrase. For guests, use a separate guest SSID/VLAN with client isolation and internet-only access (captive portal optional).",
                  "SSID \"" + ssid + "\" auth=" + auth);
            else if (auth == "wep-shared" || ciph.Contains("wep"))
                N("wifi_wep", "critical", "Wi-Fi", "Wi-Fi uses WEP",
                  "WEP can be cracked in minutes with freely available tools.",
                  "Switch to WPA2-AES (CCMP) or WPA3 immediately. Replace devices that only support WEP.",
                  "SSID \"" + ssid + "\" cipher=" + ciph);
            else if (ciph == "tkip" || auth is "wpa-psk" or "wpa-enterprise")
                N("wifi_tkip", "high", "Wi-Fi", "Wi-Fi uses legacy WPA / TKIP",
                  "WPA1/TKIP is deprecated and has known attacks. It also forces 802.11n/ac devices down to 54 Mbit/s.",
                  "Set the SSID to WPA2-AES (CCMP) only, or WPA2/WPA3 transition mode.",
                  "SSID \"" + ssid + "\" auth=" + auth + " cipher=" + ciph);
            else if (auth == "wpa2-psk")
                N("wifi_psk", "info", "Wi-Fi", "Wi-Fi uses a shared password (WPA2-PSK)",
                  "Fine for a small office, but everyone shares one key. Ex-employees keep access until it's changed, and a weak passphrase can be cracked offline from a captured handshake.",
                  "Use a long random passphrase (16+ characters), change it when staff leave, keep guests on a separate SSID. Consider WPA3-SAE or WPA2/3-Enterprise (802.1X with NPS/RADIUS) for staff.",
                  "SSID \"" + ssid + "\" " + auth + "/" + ciph);
        }
        var conf = inv.Hosts.Values.Where(h => h.MacConflicts.Count > 0).Select(h => h.Ip).ToList();
        if (conf.Count > 0)
            N("ip_conflict", "medium", "Layer 2", "IP address answered by multiple MAC addresses",
              "Either a real IP conflict (misconfiguration, outages) or ARP spoofing (man-in-the-middle) is going on.",
              "Check the listed IPs: find both MACs in the switch MAC table and correct the static IP. If one MAC belongs to an unknown device, investigate it as a possible attack. Consider Dynamic ARP Inspection on managed switches.",
              string.Join(", ", conf));

        var netSorted = net.OrderBy(x => SevRank(x.At("severity").S())).ToList();
        inv.Security["network"] = new JsonArray(netSorted.Select(x => (JsonNode)x).ToArray());

        // ---- summary: counts, overall score, top actions
        var counts = new Dictionary<string, int>();
        var agg = new SortedDictionary<string, (JsonObject sample, List<string> hosts)>(StringComparer.Ordinal);
        foreach (var h in inv.Hosts.Values)
            foreach (var x in h.Audit.OfType<JsonObject>())
            {
                var sev = x.At("severity").S();
                counts[sev] = counts.GetValueOrDefault(sev) + 1;
                var id = x.At("id").S();
                if (!agg.ContainsKey(id)) agg[id] = (x, new List<string>());
                agg[id].hosts.Add(h.Hostnames.Count == 0 ? h.Ip : h.Hostnames[0].Split('.')[0] + " (" + h.Ip + ")");
            }
        foreach (var x in netSorted)
        {
            var sev = x.At("severity").S();
            counts[sev] = counts.GetValueOrDefault(sev) + 1;
            var id = x.At("id").S();
            if (!agg.ContainsKey(id)) agg[id] = (x, new List<string>());
            agg[id].hosts.Add("network");
        }
        double penalty = 0;
        foreach (var kv in agg)
        {
            var sev = kv.Value.sample.At("severity").S();
            double wgt = sev switch { "critical" => 15, "high" => 7, "medium" => 3, "low" => 1, _ => 0 };
            penalty += wgt * Math.Min(2.0, 1.0 + 0.2 * (kv.Value.hosts.Count - 1));
        }
        int overall = (int)Math.Round(100.0 * Math.Exp(-penalty / 100.0), MidpointRounding.AwayFromZero);
        string grade = overall >= 90 ? "A" : overall >= 75 ? "B" : overall >= 60 ? "C" : overall >= 40 ? "D" : "F";
        var order = agg.Where(kv => kv.Value.sample.At("severity").S() != "info").ToList();
        order.Sort((a, b) =>
        {
            int ra = SevRank(a.Value.sample.At("severity").S()), rb = SevRank(b.Value.sample.At("severity").S());
            return ra != rb ? ra.CompareTo(rb) : b.Value.hosts.Count.CompareTo(a.Value.hosts.Count);
        });
        var top = new JsonArray();
        foreach (var (id, (s, hosts)) in order.Take(10))
            top.Add(new JsonObject
            {
                ["id"] = id, ["severity"] = s.At("severity").S(), ["title"] = s.At("title").S(), ["fix"] = s.At("fix").S(), ["why"] = s.At("why").S(),
                ["count"] = hosts.Count, ["hosts"] = hosts.Take(30).ToJson(),
            });
        var cnts = new JsonObject();
        foreach (var s in new[] { "critical", "high", "medium", "low", "info" }) cnts[s] = counts.GetValueOrDefault(s);
        inv.Security["score"] = overall;
        inv.Security["grade"] = grade;
        inv.Security["counts"] = cnts;
        inv.Security["top"] = top;
        inv.Security["date"] = Today;
        log.Log(overall >= 80 ? LogKind.Good : LogKind.Warn,
            $"security score {overall}/100 (grade {grade}): {cnts["critical"].N()} critical, {cnts["high"].N()} high, {cnts["medium"].N()} medium, {cnts["low"].N()} low");
    }
}
