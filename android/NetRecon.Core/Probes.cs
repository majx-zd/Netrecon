using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;

namespace NetRecon.Core;

/// <summary>Socket helpers (portable replacement for winnet.cpp's Winsock code).</summary>
public static class Net2
{
    /// <summary>1 = open, -1 = refused (host is up), 0 = no answer</summary>
    public static int TcpTry(uint ip, int port, int timeoutMs)
    {
        using var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            var t = s.ConnectAsync(new IPEndPoint(Ip.Addr(ip), port));
            if (!t.Wait(timeoutMs)) return 0;
            return 1;
        }
        catch (AggregateException ae) when (ae.InnerException is SocketException se)
        {
            return se.SocketErrorCode == SocketError.ConnectionRefused ? -1 : 0;
        }
        catch { return 0; }
    }

    public static Socket? TcpConnect(uint ip, int port, int timeoutMs)
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            var t = s.ConnectAsync(new IPEndPoint(Ip.Addr(ip), port));
            if (t.Wait(timeoutMs) && s.Connected) return s;
        }
        catch { }
        s.Dispose();
        return null;
    }

    public static Socket? TcpConnect(string host, int port, int timeoutMs)
    {
        if (Ip.TryParse(host, out var a)) return TcpConnect(a, port, timeoutMs);
        try
        {
            var addrs = System.Net.Dns.GetHostAddresses(host).Where(x => x.AddressFamily == AddressFamily.InterNetwork).ToList();
            return addrs.Count == 0 ? null : TcpConnect(Ip.From(addrs[0]), port, timeoutMs);
        }
        catch { return null; }
    }

    /// <summary>connect, optionally read a banner, send data, read the answer (tcp_xchg in audit.cpp)</summary>
    public static byte[] Xchg(uint ip, int port, byte[] data, int timeoutMs, bool readBannerFirst = false, int want = 4096)
    {
        using var s = TcpConnect(ip, port, 2500);
        if (s is null) return Array.Empty<byte>();
        s.ReceiveTimeout = timeoutMs;
        s.SendTimeout = timeoutMs;
        var outb = new List<byte>();
        var buf = new byte[4096];
        try
        {
            if (readBannerFirst) { int n = s.Receive(buf); if (n > 0) outb.AddRange(buf.Take(n)); }
            if (data.Length > 0) s.Send(data);
            int bas = outb.Count;
            while (outb.Count < want)
            {
                int n;
                try { n = s.Receive(buf); } catch { break; }
                if (n <= 0) break;
                outb.AddRange(buf.Take(n));
                var r = outb.Skip(bas).ToArray();
                byte f = r[0];
                if (r.Length >= 4 && f == 0x00)
                {
                    int L = (r[1] << 16) | (r[2] << 8) | r[3];
                    if (r.Length >= L + 4) break;
                }
                else if (r.Length >= 4 && f == 0x03 && r[1] == 0)
                {
                    int L = (r[2] << 8) | r[3];
                    if (r.Length >= L) break;
                }
                else
                {
                    var str = Encoding.Latin1.GetString(r);
                    if ((f == '+' || f == '-') && str.EndsWith("\r\n")) break;
                    if (str.EndsWith("END\r\n") || str.StartsWith("ERROR")) break;
                }
            }
        }
        catch { }
        return outb.ToArray();
    }

    public static Socket Udp(uint bindIp = 0)
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try { s.EnableBroadcast = true; } catch { }
        s.Bind(new IPEndPoint(bindIp == 0 ? IPAddress.Any : Ip.Addr(bindIp), 0));
        return s;
    }

    public static void UdpSend(Socket s, uint ip, int port, byte[] data)
    {
        try { s.SendTo(data, new IPEndPoint(Ip.Addr(ip), port)); } catch { }
    }

    public static void UdpCollect(Socket s, int waitMs, Action<byte[], int, uint> fn, CancellationToken ct = default)
    {
        var buf = new byte[65536];
        var end = Environment.TickCount64 + waitMs;
        while (!ct.IsCancellationRequested)
        {
            long left = end - Environment.TickCount64;
            if (left <= 0) break;
            if (!s.Poll((int)Math.Min(left, 250) * 1000, SelectMode.SelectRead)) continue;
            EndPoint from = new IPEndPoint(IPAddress.Any, 0);
            int n;
            try { n = s.ReceiveFrom(buf, ref from); } catch { continue; }
            if (n <= 0) continue;
            try { fn(buf, n, Ip.From(((IPEndPoint)from).Address)); } catch { }
        }
    }

    public static void SetMcast(Socket s, uint myIp)
    {
        try { s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, Ip.Addr(myIp).GetAddressBytes()); } catch { }
        try { s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 255); } catch { }
    }

    // ------------------------------------------------------------------ tiny HTTP/1.0 client (raw sockets + SslStream)
    public sealed class HttpResult
    {
        public bool Ok;
        public int Status;
        public Dictionary<string, string> Headers = new(StringComparer.OrdinalIgnoreCase);
        public string Body = "";
        public X509Certificate2? Cert;
    }

    public static HttpResult Http(uint ip, int port, string host, string path, bool https, int timeoutMs = 3000, int maxBytes = 16384)
    {
        var r = new HttpResult();
        using var s = TcpConnect(ip, port, Math.Min(timeoutMs, 2500));
        if (s is null) return r;
        s.ReceiveTimeout = timeoutMs; s.SendTimeout = timeoutMs;
        System.IO.Stream st = new NetworkStream(s, false);
        SslStream? ssl = null;
        try
        {
            if (https)
            {
                ssl = new SslStream(st, false, (_, _, _, _) => true);
                var opts = new SslClientAuthenticationOptions
                {
                    TargetHost = Ip.TryParse(host, out _) ? "" : host,
                    RemoteCertificateValidationCallback = (_, _, _, _) => true,
                    EnabledSslProtocols = SslProtocols.None,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                };
                var t = ssl.AuthenticateAsClientAsync(opts);
                if (!t.Wait(timeoutMs)) return r;
                if (ssl.RemoteCertificate is { } rc) r.Cert = rc as X509Certificate2 ?? new X509Certificate2(rc);
                st = ssl;
            }
            var req = $"GET {path} HTTP/1.0\r\nHost: {host}{(port is 80 or 443 ? "" : ":" + port)}\r\nUser-Agent: Mozilla/5.0 (NetRecon)\r\nAccept: */*\r\nConnection: close\r\n\r\n";
            var rb = Encoding.ASCII.GetBytes(req);
            st.Write(rb, 0, rb.Length);
            var ms = new System.IO.MemoryStream();
            var buf = new byte[8192];
            var deadline = Environment.TickCount64 + timeoutMs + 1000;
            while (ms.Length < maxBytes && Environment.TickCount64 < deadline)
            {
                int n;
                try { n = st.Read(buf, 0, buf.Length); } catch { break; }
                if (n <= 0) break;
                ms.Write(buf, 0, n);
            }
            var raw = Encoding.UTF8.GetString(ms.ToArray());
            int he = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var head = he >= 0 ? raw[..he] : raw;
            r.Body = he >= 0 ? raw[(he + 4)..] : "";
            var lines = head.Split('\n');
            if (lines.Length > 0 && lines[0].StartsWith("HTTP/"))
            {
                var parts = lines[0].Split(' ');
                if (parts.Length > 1) int.TryParse(parts[1], out r.Status);
                r.Ok = true;
            }
            foreach (var l in lines.Skip(1))
            {
                int c = l.IndexOf(':');
                if (c > 0) r.Headers[l[..c].Trim()] = l[(c + 1)..].Trim();
            }
        }
        catch { }
        finally { ssl?.Dispose(); st.Dispose(); }
        return r;
    }

    public static bool HttpGetUrl(string url, out string body, int timeoutMs = 3000, int maxBytes = 65536)
    {
        body = "";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return false;
        uint ip;
        if (!Ip.TryParse(u.Host, out ip))
        {
            try { ip = Ip.From(System.Net.Dns.GetHostAddresses(u.Host).First(a => a.AddressFamily == AddressFamily.InterNetwork)); }
            catch { return false; }
        }
        var r = Http(ip, u.Port, u.Host, u.PathAndQuery, u.Scheme == "https", timeoutMs, maxBytes);
        body = r.Body;
        return r.Ok && r.Status / 100 == 2;
    }
}

/// <summary>Discovery probes (port of the scanning half of winnet.cpp).</summary>
public static class Probes
{
    public static readonly int[] CommonPorts = {21, 22, 23, 25, 53, 80, 81, 88, 110, 135, 139, 143, 389, 443, 445, 465, 515, 548, 554,
        587, 631, 636, 873, 902, 993, 995, 1433, 1521, 1723, 1883, 2000, 2049, 3260, 3306, 3389,
        4443, 5000, 5001, 5060, 5357, 5432, 5900, 5985, 5986, 6443, 7547, 8000, 8006, 8008, 8080,
        8081, 8088, 8291, 8443, 8728, 8729, 8880, 8888, 9000, 9100, 9443, 10000, 10443, 37777, 49152};
    public static readonly int[] QuickPorts = {22, 23, 53, 80, 135, 139, 443, 445, 554, 631, 3389, 5000, 5001, 8006, 8080, 8291, 8443, 9100};
    public static readonly HashSet<int> HttpsPorts = new() {443, 4443, 5001, 5986, 6443, 8006, 8443, 8729, 9443, 10443};
    public static readonly HashSet<int> HttpPorts = new() {80, 81, 5000, 5357, 7547, 8000, 8008, 8080, 8081, 8088, 8880, 8888, 9000, 10000};
    public static readonly HashSet<int> BannerPorts = new() {21, 22, 23, 25, 110, 143, 587, 2000, 3306, 5900};

    private static readonly Dictionary<int, string> PortNames = new()
    {
        {21, "ftp"}, {22, "ssh"}, {23, "telnet"}, {25, "smtp"}, {53, "dns"}, {80, "http"}, {81, "http"}, {88, "kerberos"},
        {110, "pop3"}, {135, "msrpc"}, {139, "netbios"}, {143, "imap"}, {389, "ldap"}, {443, "https"}, {445, "smb"},
        {465, "smtps"}, {515, "lpd"}, {548, "afp"}, {554, "rtsp"}, {587, "submission"}, {631, "ipp"}, {636, "ldaps"},
        {873, "rsync"}, {902, "vmware"}, {993, "imaps"}, {995, "pop3s"}, {1433, "mssql"}, {1521, "oracle"},
        {1723, "pptp"}, {1883, "mqtt"}, {2000, "mikrotik-btest"}, {2049, "nfs"}, {3260, "iscsi"}, {3306, "mysql"},
        {3389, "rdp"}, {4443, "https-alt"}, {5000, "http/synology"}, {5001, "https/synology"}, {5060, "sip"},
        {5357, "wsd"}, {5432, "postgres"}, {5900, "vnc"}, {5985, "winrm"}, {5986, "winrm-s"}, {6443, "k8s-api"},
        {7547, "tr-069"}, {8000, "http-alt"}, {8006, "proxmox"}, {8008, "http-alt"}, {8080, "http-proxy"},
        {8081, "http-alt"}, {8088, "http-alt"}, {8291, "winbox"}, {8443, "https-alt"}, {8728, "routeros-api"},
        {8729, "routeros-api-s"}, {8880, "http-alt"}, {8888, "http-alt"}, {9000, "http-alt"}, {9100, "jetdirect"},
        {9443, "https-alt"}, {10000, "webmin"}, {10443, "https-alt"}, {37777, "dahua"}, {49152, "upnp"},
        {111, "rpcbind"}, {512, "rexec"}, {513, "rlogin"}, {514, "rsh"}, {2375, "docker"}, {2376, "docker-tls"},
        {4786, "cisco-smi"}, {6379, "redis"}, {9200, "elasticsearch"}, {10250, "kubelet"}, {11211, "memcached"}, {27017, "mongodb"},
    };
    public static string PortName(int p) => PortNames.TryGetValue(p, out var n) ? n : "";

    // ------------------------------------------------------------------ liveness
    /// <summary>ICMP echo. Android allows unprivileged ICMP sockets; if the runtime can't ping, returns false and TCP takes over.</summary>
    public static List<uint> IcmpSweep(Inventory inv, IList<uint> targets, string source, CancellationToken ct, int timeoutMs = 1000, int workers = 64)
    {
        var alive = new List<uint>();
        var broken = 0;
        Par.For(targets.Count, workers, ct, i =>
        {
            if (Volatile.Read(ref broken) > 20) return;
            try
            {
                using var p = new Ping();
                var r = p.Send(Ip.Addr(targets[i]), timeoutMs, new byte[16]);
                if (r.Status != IPStatus.Success) return;
                var h = inv.Add(targets[i], "", source);
                if (h is null) return;
                lock (inv.Mu)
                {
                    alive.Add(targets[i]);
                    if (h.RttMs < 0 || r.RoundtripTime < h.RttMs) h.RttMs = r.RoundtripTime;
                    if (r.Options?.Ttl is int ttl and > 0) h.Ttl = ttl;
                }
            }
            catch { Interlocked.Increment(ref broken); }
        });
        return alive;
    }

    public static HashSet<uint> TcpAlive(Inventory inv, IList<uint> targets, CancellationToken ct, int workers = 128, int timeoutMs = 900, bool overlay = false)
    {
        // peers on VPN overlays are mostly PCs/servers with ICMP blocked: try the Windows/remote-access ports first
        int[] P = overlay ? new[] {445, 3389, 22, 80, 443, 135, 139, 5985, 5900, 8080, 53, 8443} : new[] {445, 80, 443, 22, 3389, 135, 8080, 53};
        var alive = new HashSet<uint>();
        Par.For(targets.Count, workers, ct, i =>
        {
            foreach (var p in P)
            {
                if (ct.IsCancellationRequested) return;
                var t0 = Environment.TickCount64;
                if (Net2.TcpTry(targets[i], p, timeoutMs) != 0)
                {
                    var h = inv.Add(targets[i], "", "tcp-ping");
                    lock (inv.Mu)
                    {
                        alive.Add(targets[i]);
                        if (h is not null && h.RttMs < 0) h.RttMs = Environment.TickCount64 - t0;
                    }
                    return;
                }
            }
        });
        return alive;
    }

    /// <summary>VPN overlays / relayed paths (Tailscale DERP, Radmin relay...): unicast only, 2.5 s ICMP twice, then TCP.
    /// sweep = whole subnet (fewer TCP ports, shorter TCP timeout).</summary>
    public static HashSet<uint> OverlayAlive(Inventory inv, IList<uint> targets, string source, CancellationToken ct, bool sweep = false)
    {
        var alive = new HashSet<uint>();
        for (int round = 0; round < 2 && !ct.IsCancellationRequested; round++)
        {
            var todo = targets.Where(x => !alive.Contains(x)).ToList();
            if (todo.Count == 0) break;
            foreach (var x in IcmpSweep(inv, todo, source, ct, 2500, 64)) alive.Add(x);
        }
        var rest = targets.Where(x => !alive.Contains(x)).ToList();
        if (rest.Count > 0 && !ct.IsCancellationRequested)
            foreach (var x in TcpAlive(inv, rest, ct, 128, sweep ? 2000 : 2500, !sweep)) alive.Add(x);
        lock (inv.Mu) foreach (var x in alive) if (inv.Hosts.TryGetValue(x, out var h)) h.Info["vpn_reachable"] = true;
        return alive;
    }

    public static int PortScan(Inventory inv, IList<uint> ips, IList<int> ports, int timeoutMs, int workers, CancellationToken ct, Action<double>? progress = null)
    {
        var jobs = new List<(uint ip, int port)>();
        foreach (var ip in ips) foreach (var p in ports) jobs.Add((ip, p));
        int open = 0, done = 0;
        Par.For(jobs.Count, workers, ct, i =>
        {
            if (Net2.TcpTry(jobs[i].ip, jobs[i].port, timeoutMs) == 1)
            {
                Interlocked.Increment(ref open);
                var h = inv.Add(jobs[i].ip, "", "tcp");
                if (h is not null) lock (inv.Mu) h.Ports.TryAdd(jobs[i].port, new Dictionary<string, string> { ["name"] = PortName(jobs[i].port) });
            }
            int d = Interlocked.Increment(ref done);
            if (d % 200 == 0) progress?.Invoke((double)d / jobs.Count);
        });
        return open;
    }

    // ------------------------------------------------------------------ banners / web titles / certificates
    private static string HtmlTitle(string body)
    {
        var m = Regex.Match(body.Length > 16384 ? body[..16384] : body, "<title[^>]*>([\\s\\S]*?)</title>", RegexOptions.IgnoreCase);
        if (!m.Success) return "";
        var t = Regex.Replace(m.Groups[1].Value, "\\s+", " ");
        t = WebUtility.HtmlDecode(Txt.Printable(t)).Trim();
        return t.Cut(160);
    }

    public static Dictionary<string, string> GrabHttp(uint ip, int port, bool https)
    {
        var meta = new Dictionary<string, string>();
        var r = Net2.Http(ip, port, Ip.Str(ip), "/", https, 3000, 16384);
        if (r.Ok)
        {
            meta["status"] = r.Status.ToString();
            foreach (var k in new[] { "server", "location", "www-authenticate", "x-powered-by" })
                if (r.Headers.TryGetValue(k, out var v)) meta[k] = v;
            var t = HtmlTitle(r.Body);
            if (t.Length > 0) meta["title"] = t;
        }
        if (https)
        {
            var cert = r.Cert;
            if (cert is null)
            {
                // old device Android's TLS refused to talk to: read the certificate from a hand-made handshake
                var raw = Tls.Probe(ip, port, 0x0303);
                if (raw.Cert is null) raw = Tls.Probe(ip, port, 0x0302);
                cert = raw.Cert;
            }
            if (cert is not null) Tls.CertMeta(cert, meta);
        }
        foreach (var k in meta.Keys.ToList())
        {
            if (string.IsNullOrEmpty(meta[k])) meta.Remove(k);
            else meta[k] = meta[k].Cut(160);
        }
        return meta;
    }

    public static string GrabRaw(uint ip, int port)
    {
        using var s = Net2.TcpConnect(ip, port, 2500);
        if (s is null) return "";
        try
        {
            if (!s.Poll(2500 * 1000, SelectMode.SelectRead)) return "";
            var buf = new byte[512];
            int n = s.Receive(buf);
            if (n <= 0) return "";
            var b = Encoding.Latin1.GetString(buf, 0, n).Replace('\r', ' ').Replace('\n', ' ');
            return Txt.Printable(b).Cut(200);
        }
        catch { return ""; }
    }

    public static void Banners(Inventory inv, CancellationToken ct, int workers = 32)
    {
        var jobs = new List<(uint ip, int port)>();
        lock (inv.Mu)
            foreach (var kv in inv.Hosts)
                foreach (var p in kv.Value.Ports.Keys)
                    if (HttpsPorts.Contains(p) || HttpPorts.Contains(p) || BannerPorts.Contains(p)) jobs.Add((kv.Key, p));
        Par.For(jobs.Count, workers, ct, i =>
        {
            var (ip, port) = jobs[i];
            Dictionary<string, string> r;
            if (HttpsPorts.Contains(port)) r = GrabHttp(ip, port, true);
            else if (HttpPorts.Contains(port)) r = GrabHttp(ip, port, false);
            else
            {
                r = new();
                var b = GrabRaw(ip, port);
                if (b.Length > 0) r["banner"] = b;
            }
            if (r.Count == 0) return;
            lock (inv.Mu)
            {
                var pm = inv.Hosts[ip].Ports[port];
                foreach (var kv in r) pm[kv.Key] = kv.Value;
            }
        });
    }

    // ------------------------------------------------------------------ NetBIOS (node status, UDP 137)
    public static int NetbiosScan(Inventory inv, IList<uint> ips, CancellationToken ct)
    {
        using var s = Net2.Udp();
        var q = new List<byte>();
        ushort tid = (ushort)Environment.TickCount;
        q.Add((byte)(tid >> 8)); q.Add((byte)tid);
        q.AddRange(new byte[] { 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
        q.Add(0x20); q.AddRange(Encoding.ASCII.GetBytes("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        q.AddRange(new byte[] { 0, 0, 0x21, 0, 1 });
        var qb = q.ToArray();
        foreach (var ip in ips) { Net2.UdpSend(s, ip, 137, qb); Thread.Sleep(1); }
        int n = 0;
        Net2.UdpCollect(s, 2500, (d, len, src) =>
        {
            if (len < 57) return;
            int num = d[56];
            if (57 + num * 18 > len) return;
            lock (inv.Mu)
            {
                var h = inv.Add(src, "", "netbios");
                if (h is null) return;
                n++;
                var nb = new JsonObject();
                var names = new JsonArray();
                for (int k = 0; k < num; k++)
                {
                    int e = 57 + k * 18;
                    var nm = Txt.Printable(new ReadOnlySpan<byte>(d, e, 15));
                    byte suf = d[e + 15];
                    bool grp = (((d[e + 16] << 8) | d[e + 17]) & 0x8000) != 0;
                    names.Add($"{nm}<{suf:X2}>{(grp ? " (group)" : "")}");
                    if (suf == 0x00 && !grp) { nb["computer"] = nm; Inventory.AddName(h, nm); }
                    else if (suf == 0x00 && grp) nb["workgroup"] = nm;
                    else if (suf == 0x20) nb["file_server"] = true;
                    else if (suf == 0x1C && grp) { nb["domain_controller"] = true; nb["domain"] = nm; }
                }
                nb["names"] = names;
                if (57 + num * 18 + 6 <= len)
                {
                    var mac = Txt.MacStr(new ReadOnlySpan<byte>(d, 57 + num * 18, 6));
                    if (mac != "00:00:00:00:00:00")
                    {
                        nb["mac"] = mac;
                        if (h.Mac.Length == 0) { h.Mac = mac; h.Sources.Add("netbios-mac"); }   // the only MAC source without root on Android
                    }
                }
                h.Netbios = nb;
            }
        }, ct);
        return n;
    }

    public static int ReverseDns(Inventory inv, IList<uint> ips, CancellationToken ct)
    {
        int n = 0;
        var deadline = Environment.TickCount64 + 20000;
        Par.For(ips.Count, 32, ct, i =>
        {
            if (Environment.TickCount64 > deadline) return;
            try
            {
                var t = System.Net.Dns.GetHostEntryAsync(Ip.Addr(ips[i]));
                if (!t.Wait(3000)) return;
                var name = t.Result.HostName;
                if (string.IsNullOrEmpty(name) || name == Ip.Str(ips[i])) return;
                inv.Add(ips[i], "", "rdns", name);
                Interlocked.Increment(ref n);
            }
            catch { }
        });
        return n;
    }

    // ------------------------------------------------------------------ mDNS / SSDP
    private static readonly string[] MdnsTypes =
    {
        "_services._dns-sd._udp.local", "_workstation._tcp.local", "_ipp._tcp.local", "_ipps._tcp.local",
        "_printer._tcp.local", "_pdl-datastream._tcp.local", "_scanner._tcp.local", "_uscan._tcp.local", "_smb._tcp.local",
        "_afpovertcp._tcp.local", "_googlecast._tcp.local", "_airplay._tcp.local", "_raop._tcp.local", "_http._tcp.local",
        "_https._tcp.local", "_ssh._tcp.local", "_sftp-ssh._tcp.local", "_device-info._tcp.local", "_hap._tcp.local",
        "_sonos._tcp.local", "_spotify-connect._tcp.local", "_companion-link._tcp.local", "_rdlink._tcp.local",
        "_matter._tcp.local", "_home-assistant._tcp.local", "_esphomelib._tcp.local", "_axis-video._tcp.local", "_rtsp._tcp.local",
    };

    public static void MdnsDiscover(Inventory inv, uint myIp, int waitMs, CancellationToken ct)
    {
        // legacy-unicast queries (source port != 5353): responders answer unicast to us, no multicast listener needed
        using var s = Net2.Udp(myIp);
        Net2.SetMcast(s, myIp);
        const uint MC = (224u << 24) | 251;
        void Handler(byte[] d, int n, uint src) { if (Dns.Parse(d, n, out var m)) Dns.MdnsIngest(inv, m, src, src != 0); }
        ushort id = 0x4e52;
        foreach (var t in MdnsTypes) Net2.UdpSend(s, MC, 5353, Dns.Query(id++, new[] { (t, (ushort)12) }, false));
        Net2.UdpCollect(s, waitMs, Handler, ct);
        List<string> more;
        lock (inv.Mu) more = inv.MdnsTypes.Where(t => !MdnsTypes.Contains(t) && t.EndsWith(".local")).ToList();
        if (more.Count > 0 && !ct.IsCancellationRequested)
        {
            foreach (var t in more) Net2.UdpSend(s, MC, 5353, Dns.Query(id++, new[] { (t, (ushort)12) }, false));
            Net2.UdpCollect(s, 2000, Handler, ct);
        }
    }

    private static string XmlTag(string xml, string tag)
    {
        int a = xml.IndexOf("<" + tag + ">", StringComparison.Ordinal);
        if (a < 0) return "";
        a += tag.Length + 2;
        int b = xml.IndexOf("</" + tag + ">", a, StringComparison.Ordinal);
        return b < 0 ? "" : Txt.Printable(xml[a..b]).Cut(120);
    }

    public static int SsdpSearch(Inventory inv, uint myIp, int waitMs, CancellationToken ct)
    {
        using var s = Net2.Udp(myIp);
        Net2.SetMcast(s, myIp);
        uint MC = (239u << 24) | (255u << 16) | (255u << 8) | 250;
        var msg = Encoding.ASCII.GetBytes("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n");
        Net2.UdpSend(s, MC, 1900, msg);
        Net2.UdpSend(s, MC, 1900, msg);
        var locations = new Dictionary<string, uint>();
        Net2.UdpCollect(s, waitMs, (d, n, src) =>
        {
            var txt = Encoding.UTF8.GetString(d, 0, n);
            var hdr = new Dictionary<string, string>();
            foreach (var line in txt.Split('\n').Skip(1))
            {
                int c = line.IndexOf(':');
                if (c > 0) hdr[line[..c].Trim().ToLowerInvariant()] = line[(c + 1)..].Trim();
            }
            lock (inv.Mu)
            {
                var h = inv.Add(src, "", "ssdp");
                if (h is null) return;
                if (hdr.TryGetValue("server", out var sv)) h.Ssdp["server"] = sv;
                if (hdr.TryGetValue("location", out var loc) && Ip.IsPrivate(src)) locations[loc] = src;
            }
        }, ct);
        var locs = locations.ToList();
        Par.For(locs.Count, 16, ct, i =>
        {
            if (!Net2.HttpGetUrl(locs[i].Key, out var xml, 3000, 65536) || xml.Length == 0) return;
            lock (inv.Mu)
            {
                var h = inv.Add(locs[i].Value);
                if (h is null) return;
                foreach (var tag in new[] { "friendlyName", "manufacturer", "modelName", "modelNumber", "deviceType" })
                {
                    var v = XmlTag(xml, tag);
                    if (v.Length > 0 && !h.Ssdp.Has(tag)) h.Ssdp[tag] = v;
                }
                if (h.Model.Length == 0 && h.Ssdp.Has("modelName"))
                    h.Model = string.Join(" ", new[] { "manufacturer", "modelName", "modelNumber" }.Where(h.Ssdp.Has).Select(k => h.Ssdp.At(k).S()));
            }
        });
        return locations.Count;
    }

    // ------------------------------------------------------------------ DNS / AD
    public static bool DnsAsk(uint server, string name, ushort type, out DnsMsg msg, int timeoutMs = 2000)
    {
        msg = new DnsMsg();
        using var s = Net2.Udp();
        ushort id = (ushort)(Environment.TickCount ^ type);
        Net2.UdpSend(s, server, 53, Dns.Query(id, new[] { (name, type) }, true));
        DnsMsg? got = null;
        Net2.UdpCollect(s, timeoutMs, (d, n, src) =>
        {
            if (got is not null || src != server) return;
            if (Dns.Parse(d, n, out var m) && m.Id == id) got = m;
        });
        if (got is null) return false;
        msg = got;
        return true;
    }

    public static JsonObject AdDiscovery(Inventory inv, IList<string> dnsServers, IList<string> domains, IScanLog log)
    {
        var outj = new JsonObject();
        foreach (var dom in domains)
            foreach (var srv in dnsServers)
            {
                if (!Ip.TryParse(srv, out var sip)) continue;
                if (!DnsAsk(sip, "_ldap._tcp.dc._msdcs." + dom, 33, out var m)) continue;
                var dcs = new JsonArray();
                foreach (var rr in m.Rrs.Where(r => r.Type == 33 && r.A.Length > 0))
                {
                    var dc = new JsonObject { ["name"] = rr.A };
                    var ips = new JsonArray();
                    if (DnsAsk(sip, rr.A, 1, out var am))
                        foreach (var ar in am.Rrs.Where(a => a.Type == 1 && a.A.Length > 0))
                        {
                            ips.Add(ar.A);
                            var h = inv.Add(ar.A, "", "ad-srv", rr.A);
                            if (h is not null) lock (inv.Mu) h.Info["domain_controller"] = dom;
                        }
                    dc["ips"] = ips;
                    dcs.Add(dc);
                }
                if (dcs.Count > 0)
                {
                    outj[dom] = new JsonObject { ["dns_server"] = srv, ["domain_controllers"] = dcs };
                    log.Log(LogKind.Good, $"AD domain {dom}: DCs {string.Join(", ", dcs.Select(x => x!["name"].S()))}");
                    break;
                }
            }
        return outj;
    }

    // ------------------------------------------------------------------ SNMP
    private static readonly (string oid, string name)[] SysOids =
    {
        ("1.3.6.1.2.1.1.1.0", "sysDescr"), ("1.3.6.1.2.1.1.2.0", "sysObjectID"), ("1.3.6.1.2.1.1.5.0", "sysName"),
        ("1.3.6.1.2.1.1.6.0", "sysLocation"), ("1.3.6.1.2.1.1.4.0", "sysContact"), ("1.3.6.1.2.1.1.3.0", "sysUpTime"),
    };

    public static Dictionary<string, string> SnmpSweep(Inventory inv, IList<uint> ips, IList<string> comms, CancellationToken ct)
    {
        var found = new Dictionary<string, string>();
        using var s = Net2.Udp();
        foreach (var c in comms)
        {
            var m = Snmp.Msg(c, 0xA0, 0x4e52, 0, 0, SysOids.Select(o => o.oid));
            foreach (var ip in ips) { Net2.UdpSend(s, ip, 161, m); Thread.Sleep(1); }
        }
        Net2.UdpCollect(s, 2500, (d, n, src) =>
        {
            if (!Snmp.Parse(new ReadOnlySpan<byte>(d, 0, n), out var comm, out _, out var vbs)) return;
            var vals = new JsonObject();
            foreach (var vb in vbs)
                foreach (var o in SysOids)
                    if (vb.Oid == o.oid && !vb.End && vb.Val is not null) vals[o.name] = vb.Val.DeepClone();
            if (vals.Count == 0) return;
            lock (inv.Mu)
            {
                var h = inv.Add(src, "", "snmp");
                if (h is null || h.Snmp.Has("community")) return;
                vals["community"] = comm;
                h.Snmp = vals;
                if (vals.Has("sysName")) Inventory.AddName(h, vals.At("sysName").S());
                found[Ip.Str(src)] = comm;
            }
        }, ct);
        return found;
    }

    private static Dictionary<string, JsonNode?> SnmpWalk(string ip, string comm, string bas, CancellationToken ct, int maxRows = 20000)
    {
        var outd = new Dictionary<string, JsonNode?>();
        if (!Ip.TryParse(ip, out var a)) return outd;
        using var s = Net2.Udp();
        s.ReceiveTimeout = 1500;
        var cur = bas;
        int rid = 1000;
        var buf = new byte[65536];
        while (outd.Count < maxRows && !ct.IsCancellationRequested)
        {
            rid++;
            var m = Snmp.Msg(comm, 0xA5, rid, 0, 30, new[] { cur });
            List<SnmpVal> vbs = new();
            bool got = false;
            for (int attempt = 0; attempt < 2 && !got; attempt++)
            {
                Net2.UdpSend(s, a, 161, m);
                for (;;)
                {
                    int n;
                    try { n = s.Receive(buf); } catch { break; }
                    if (n <= 0) break;
                    if (Snmp.Parse(new ReadOnlySpan<byte>(buf, 0, n), out _, out var r, out vbs) && r == rid) { got = true; break; }
                }
            }
            if (!got || vbs.Count == 0) break;
            bool done = false;
            foreach (var vb in vbs)
            {
                if (!vb.Oid.StartsWith(bas + ".") || vb.Oid == cur || vb.End) { done = true; break; }
                outd[vb.Oid[(bas.Length + 1)..]] = vb.Val;
                cur = vb.Oid;
            }
            if (done) break;
        }
        return outd;
    }

    private static string MacFromOid(string[] p, int from) =>
        string.Join(":", Enumerable.Range(from, 6).Select(i => int.Parse(p[i]).ToString("x2")));

    /// <summary>bridge MAC table, port names, VLAN names and LLDP remote names of a switch (SNMP, works without root)</summary>
    public static JsonObject SnmpSwitch(string ip, string comm, CancellationToken ct)
    {
        var ifname = SnmpWalk(ip, comm, "1.3.6.1.2.1.31.1.1.1.1", ct);
        if (ifname.Count == 0) ifname = SnmpWalk(ip, comm, "1.3.6.1.2.1.2.2.1.2", ct);
        var bp2if = SnmpWalk(ip, comm, "1.3.6.1.2.1.17.1.4.1.2", ct);
        var vlanNames = new JsonObject();
        foreach (var kv in SnmpWalk(ip, comm, "1.3.6.1.2.1.17.7.1.4.3.1.1", ct))
            if (!kv.Key.Contains('.')) vlanNames[kv.Key] = kv.Value.S();
        var entries = new List<(string mac, int vlan, long port)>();
        foreach (var kv in SnmpWalk(ip, comm, "1.3.6.1.2.1.17.7.1.2.2.1.2", ct))
        {
            var p = kv.Key.Split('.');
            if (p.Length == 7) entries.Add((MacFromOid(p, 1), int.Parse(p[0]), kv.Value.N()));
        }
        if (entries.Count == 0)
            foreach (var kv in SnmpWalk(ip, comm, "1.3.6.1.2.1.17.4.3.1.2", ct))
            {
                var p = kv.Key.Split('.');
                if (p.Length == 6) entries.Add((MacFromOid(p, 0), 0, kv.Value.N()));
            }
        var ports = new JsonObject();
        foreach (var e in entries)
        {
            var bp = e.port.ToString();
            var pname = "bridgeport" + bp;
            if (bp2if.TryGetValue(bp, out var ifidx) && ifname.TryGetValue(ifidx.S(), out var nm)) pname = nm.S();
            if (ports[pname] is not JsonArray arr) { arr = new JsonArray(); ports[pname] = arr; }
            arr.Add(new JsonObject { ["mac"] = e.mac, ["vlan"] = e.vlan != 0 ? e.vlan : null });
        }
        var rem = SnmpWalk(ip, comm, "1.0.8802.1.1.2.1.4.1.1.9", ct);
        var loc = SnmpWalk(ip, comm, "1.0.8802.1.1.2.1.3.7.1.4", ct);
        if (loc.Count == 0) loc = SnmpWalk(ip, comm, "1.0.8802.1.1.2.1.3.7.1.3", ct);
        var lldp = new JsonArray();
        foreach (var kv in rem)
        {
            var p = kv.Key.Split('.');
            if (p.Length < 3) continue;
            lldp.Add(new JsonObject { ["local_port"] = loc.TryGetValue(p[1], out var lp) ? lp.S() : p[1], ["remote"] = kv.Value.S() });
        }
        return new JsonObject { ["ports"] = ports, ["vlan_names"] = vlanNames, ["lldp"] = lldp, ["mac_count"] = entries.Count };
    }

    // ------------------------------------------------------------------ public IP
    public static JsonObject PublicInfo()
    {
        var outj = new JsonObject();
        foreach (var url in new[] { "https://ipinfo.io/json", "https://api.ipify.org?format=json" })
        {
            try
            {
                using var hc = new System.Net.Http.HttpClient { Timeout = TimeSpan.FromSeconds(6) };
                var body = hc.GetStringAsync(url).GetAwaiter().GetResult();
                var o = JsonNode.Parse(body) as JsonObject;
                if (o is null) continue;
                foreach (var k in new[] { "ip", "org", "city", "country", "hostname" })
                    if (o.At(k) is JsonValue v && v.S().Length > 0) outj[k] = v.S();
                if (outj.Has("ip")) break;
            }
            catch { }
        }
        return outj;
    }

    // ------------------------------------------------------------------ passive LLMNR listener (no root needed: UDP 5355 is unprivileged)
    public static void ListenLlmnr(Inventory inv, uint myIp, CancellationToken stop)
    {
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            s.Bind(new IPEndPoint(IPAddress.Any, 5355));
            s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                new MulticastOption(IPAddress.Parse("224.0.0.252"), Ip.Addr(myIp)));
            Net2.UdpCollect(s, int.MaxValue / 2, (d, n, src) =>
            {
                if (src == myIp || n < 12 || (d[2] & 0x80) != 0) return;   // queries only
                lock (inv.Mu)
                {
                    inv.Bproto["LLMNR"] = inv.Bproto.GetValueOrDefault("LLMNR") + 1;
                    inv.Add(src, "", "llmnr");
                }
            }, stop);
        }
        catch { }
    }
}
