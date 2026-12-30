using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using NetReconDesk.Models;

namespace NetReconDesk.Services.Vendors;

/// <summary>The router answered, but refused the command (unknown on this model, no permission). The connection is still good.</summary>
public sealed class RouterOsTrapException : VendorException { public RouterOsTrapException(string m) : base(m) { } }

/// <summary>
/// Minimal MikroTik RouterOS API client (port 8728, or 8729 with TLS). Read-only "print" commands only.
/// Produces the same JSON the engine's /api/mikrotik returns, so RackDevice.ApplyMikrotik can use it unchanged.
/// </summary>
public sealed class RouterOsApi : IAsyncDisposable
{
    private TcpClient? _tcp;
    private Stream? _s;

    /// <summary>Address and API port of a login ("host:port" in the address wins).</summary>
    private static (string host, int port) Endpoint(VendorAccount a)
    {
        var host = a.Host.Trim();
        int port = a.Port > 0 ? a.Port : 8728;
        if (host.Contains(':') && int.TryParse(host[(host.LastIndexOf(':') + 1)..], out var hp)) { port = hp; host = host[..host.LastIndexOf(':')]; }
        return (host, port);
    }

    /// <summary>Connects and logs in once. The caller keeps the connection and disposes it.</summary>
    public static async Task<RouterOsApi> OpenAsync(VendorAccount a, CancellationToken ct)
    {
        if (a.User.Length == 0) throw new VendorException("Enter the MikroTik username.");
        var (host, port) = Endpoint(a);
        var api = new RouterOsApi();
        try
        {
            await api.ConnectAsync(host, port, port == 8729, a.AcceptSelfSigned, ct, a.IsRemote);
            await api.LoginAsync(a.User, a.GetSecret(), ct);
            return api;
        }
        catch { await api.DisposeAsync(); throw; }
    }

    /// <summary>Tables PullAsync asks for (the "Rows" calls and the three before them).</summary>
    public const int ReadCount = 26;
    /// <summary>Share of the bar for the tables when the router scans its networks afterwards (seconds against minutes).</summary>
    private const double RemoteReadShare = 0.15;

    public static async Task<VendorPull> PullAsync(VendorAccount a, CancellationToken ct, Action<ScanStep>? step = null)
    {
        var (host, port) = Endpoint(a);
        int reads = 0;
        var tables = ScanStep.Part(step, 0, a.IsRemote ? RemoteReadShare : 1);
        void Read() { tables?.Invoke(new((double)reads / ReadCount, $"Reading the router's settings, {Math.Min(reads + 1, ReadCount)} of {ReadCount}")); reads++; }
        step?.Invoke(new(0, "Logging in"));
        await using var api = await OpenAsync(a, ct);

        var mt = new JsonObject();
        async Task Rows(string key, string cmd, params string[] query)
        {
            if (key != "switch_hosts" || !mt.ContainsKey(key)) Read();   // its second try is the same table under another name
            try { mt[key] = new JsonArray((await api.PrintAsync(cmd, ct, query)).Select(r => (JsonNode)ToJson(r)).ToArray()); }
            catch (VendorException) { mt[key] = new JsonArray(); }   // command not on this model / version
        }
        Read();
        var identity = (await api.PrintAsync("/system/identity/print", ct)).FirstOrDefault();
        Read();
        var res = (await api.PrintAsync("/system/resource/print", ct)).FirstOrDefault();
        Dictionary<string, string>? rb = null;
        Read();
        try { rb = (await api.PrintAsync("/system/routerboard/print", ct)).FirstOrDefault(); } catch (VendorException) { }
        mt["identity"] = identity?.GetValueOrDefault("name") ?? "";
        mt["board"] = res?.GetValueOrDefault("board-name") ?? "";
        mt["model"] = rb?.GetValueOrDefault("model") ?? "";
        mt["version"] = (res?.GetValueOrDefault("version") ?? "").Split(' ')[0];
        mt["serial"] = rb?.GetValueOrDefault("serial-number") ?? "";
        await Rows("ethernet", "/interface/ethernet/print");
        // the speed each link runs at is only in "monitor" (read once, nothing is changed)
        var ether = ((JsonArray)mt["ethernet"]!).Select(e => e?["name"]?.ToString() ?? "").Where(n => n.Length > 0).ToList();
        if (ether.Count == 0) reads++;
        else await Rows("ethernet_monitor", "/interface/ethernet/monitor", "=numbers=" + string.Join(",", ether), "=once=");
        await Rows("bridge_ports", "/interface/bridge/port/print");
        await Rows("bridge_hosts", "/interface/bridge/host/print");
        await Rows("bridge_vlans", "/interface/bridge/vlan/print");
        await Rows("vlans", "/interface/vlan/print");
        await Rows("addresses", "/ip/address/print");
        await Rows("arp", "/ip/arp/print");
        await Rows("leases", "/ip/dhcp-server/lease/print");
        await Rows("dhcp_networks", "/ip/dhcp-server/network/print");
        await Rows("neighbors", "/ip/neighbor/print");
        await Rows("switch_hosts", "/interface/ethernet/switch/host/print");
        if (((JsonArray)mt["switch_hosts"]!).Count == 0) await Rows("switch_hosts", "/interface/ethernet/switch/unicast-fdb/print");
        // running configuration: what the rack's network plan is built from ("Read config & build rack")
        await Rows("interfaces", "/interface/print");
        await Rows("bridges", "/interface/bridge/print");
        await Rows("dhcp_servers", "/ip/dhcp-server/print");
        await Rows("pools", "/ip/pool/print");
        await Rows("dhcp_clients", "/ip/dhcp-client/print");
        await Rows("pppoe_clients", "/interface/pppoe-client/print");
        await Rows("nat", "/ip/firewall/nat/print");
        await Rows("list_members", "/interface/list/member/print");
        await Rows("routes", "/ip/route/print", "?dst-address=0.0.0.0/0");
        await Rows("switch_vlans", "/interface/ethernet/switch/vlan/print");
        await Rows("switch_ports", "/interface/ethernet/switch/port/print");
        mt["_host"] = host;
        string scanNote = "";
        if (a.IsRemote)
        {
            // off site: this PC can't look around there, so the router sweeps its own networks. Last on this connection, all else is already read.
            RouterConfigImport.DropProviderSide(mt);
            mt["_plain"] = port != 8729 && NetMap.IsPublic(host) ? "true" : "false";
            scanNote = await api.ScanLansAsync(mt, ct, ScanStep.Part(step, RemoteReadShare, 1));
        }

        var pull = new VendorPull { Source = $"MikroTik {host}", MikrotikJson = mt.ToJsonString() };
        // VLAN interfaces with an address → planned VLANs with their subnet
        var addrs = ((JsonArray)mt["addresses"]!).OfType<JsonObject>().ToList();
        foreach (var v in ((JsonArray)mt["vlans"]!).OfType<JsonObject>())
        {
            if (!int.TryParse(v["vlan-id"]?.ToString(), out var vid)) continue;
            var name = v["name"]?.ToString() ?? "";
            var ad = addrs.FirstOrDefault(x => x["interface"]?.ToString() == name)?["address"]?.ToString() ?? "";
            var net = addrs.FirstOrDefault(x => x["interface"]?.ToString() == name)?["network"]?.ToString() ?? "";
            if (pull.Vlans.All(x => x.Id != vid))
                pull.Vlans.Add(new VVlan { Id = vid, Name = name, Gateway = ad.Split('/')[0], Subnet = net.Length > 0 && ad.Contains('/') ? $"{net}/{ad.Split('/')[1]}" : "" });
        }
        int devs = ((JsonArray)mt["bridge_hosts"]!).Count;
        pull.Note = $"{mt["identity"]}: {((JsonArray)mt["ethernet"]!).Count} ports, {((JsonArray)mt["addresses"]!).Count} IP addresses, {((JsonArray)mt["dhcp_servers"]!).Count} DHCP servers, {pull.Vlans.Count} VLAN interfaces, {devs} bridge hosts, {((JsonArray)mt["leases"]!).Count} DHCP leases.{scanNote}";
        return pull;
    }

    /// <summary>
    /// Full "/export" through the API. The API can't return the text itself, so the router writes it to a temporary file,
    /// which is read back and deleted. Needs the write and ftp policies; files over 4 KB need RouterOS 7 with /file/read.
    /// </summary>
    public static async Task<DeviceConfig> ExportAsync(VendorAccount a, CancellationToken ct)
    {
        var (host, _) = Endpoint(a);
        await using var api = await OpenAsync(a, ct);
        var name = (await api.PrintAsync("/system/identity/print", ct)).FirstOrDefault()?.GetValueOrDefault("name") ?? "";
        var version = (await api.PrintAsync("/system/resource/print", ct)).FirstOrDefault()?.GetValueOrDefault("version") ?? "";
        var file = "netrecon-tmp-" + Guid.NewGuid().ToString("N")[..8];
        string text;
        bool asked = false;
        try
        {
            var words = new List<string> { "/export", "=file=" + file };
            words.AddRange(ConfigReader.ExportCommand(version, a.ConfigSecrets).Split(' ').Skip(1).Select(w => $"={w}="));
            asked = true;
            try { await api.CommandAsync(words.ToArray(), ct, waitSeconds: 240); }
            catch (RouterOsTrapException e) { throw new VendorException($"The router refused the export ({e.Message}). Reading through the API needs a user with the write, ftp and sensitive policies; SSH needs only read and ssh. Nothing was saved."); }
            text = await api.ReadFileAsync(file + ".rsc", ct);
        }
        catch (Exception e) when (asked)
        {
            // this connection may be in the middle of an answer: clean up on a new one
            string rest = $" The temporary file {file}.rsc may still be on the router: check Files.";
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                await using var again = await OpenAsync(a, cts.Token);
                rest = await again.RemoveFileAsync(file + ".rsc", rest);
            }
            catch (Exception) { }
            if (rest.Length == 0) throw;
            throw new VendorException((e is OperationCanceledException ? "Stopped. Nothing was saved." : e.Message) + rest);
        }
        var left = await api.RemoveFileAsync(file + ".rsc", "");
        var cfg = ConfigReader.CheckExport(name.Length > 0 ? name : a.DisplayName, text, $"API {host}");
        return left.Length > 0 ? cfg with { Warning = $"{cfg.Warning} {left}".Trim() } : cfg;
    }

    private async Task<string> ReadFileAsync(string file, CancellationToken ct)
    {
        // the file shows up, and grows, a moment after the command returns: wait until its size stands still
        long size = -1;
        Dictionary<string, string>? row = null;
        for (int n = 0; n < 60; n++)
        {
            row = (await PrintAsync("/file/print", ct, "?name=" + file)).FirstOrDefault();
            var now = row is not null && long.TryParse(row.GetValueOrDefault("size", ""), out var v) ? v : -1;
            if (now > 0 && now == size) break;
            size = now;
            await Task.Delay(500, ct);
        }
        if (row is null || size <= 0) throw new VendorException("The router did not write the export file (no free space, or the user lacks the write and ftp policies). Nothing was saved.");
        var sb = new StringBuilder();
        long got = 0;
        try
        {
            while (got < size)
            {
                var r = await CommandAsync(new[] { "/file/read", "=file=" + file, "=offset=" + got, "=chunk-size=32768" }, ct);
                var data = r.Select(x => x.attrs.GetValueOrDefault("data", "")).FirstOrDefault(x => x.Length > 0) ?? "";
                if (data.Length == 0) break;
                sb.Append(data);
                got += Encoding.UTF8.GetByteCount(data);
            }
        }
        catch (RouterOsTrapException) when (got == 0)
        {
            // before /file/read existed only small files could be read, as a property
            sb.Append(row.GetValueOrDefault("contents", ""));
            got = Encoding.UTF8.GetByteCount(sb.ToString());
        }
        if (got != size) throw new VendorException($"Only {got} of {size} bytes of the export could be read through the API. This RouterOS version needs SSH for that. Nothing was saved.");
        return sb.ToString();
    }

    /// <summary>Deletes the temporary export, also after an error or Cancel. Returns a warning when it is still there.</summary>
    private async Task<string> RemoveFileAsync(string file, string notFound)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            var id = (await PrintAsync("/file/print", cts.Token, "?name=" + file)).FirstOrDefault()?.GetValueOrDefault(".id");
            if (id is null) return notFound;
            await CommandAsync(new[] { "/file/remove", "=.id=" + id }, cts.Token);
            return "";
        }
        catch (Exception) { return $" The temporary file {file} could not be deleted from the router: remove it in Files."; }
    }

    private static JsonObject ToJson(Dictionary<string, string> r)
    {
        var o = new JsonObject();
        foreach (var kv in r) o[kv.Key.TrimStart('.')] = kv.Value;
        return o;
    }

    /// <summary>The router's own IP scan (/tool/ip-scan, ARP) of every LAN it has, up to /22 each. Needs the "test" policy.</summary>
    private async Task<string> ScanLansAsync(JsonObject mt, CancellationToken ct, Action<ScanStep>? step)
    {
        var found = new Dictionary<string, JsonObject>();
        mt["ip_scan"] = new JsonArray();
        var big = new List<string>();
        int done = 0;
        string error = "";
        var nets = RouterConfigImport.LanNetworks(mt).Select(l => { Ip4.TryHostCidr(l.cidr, out var ip, out var bits); return (net: $"{Ip4.Str(ip & Ip4.Mask(bits))}/{bits}", bits, l.iface); }).DistinctBy(n => n.net).ToList();
        static int Seconds(int bits) => bits >= 24 ? 10 : bits == 23 ? 15 : 25;
        var plan = nets.Where(n => n.bits >= 22).Take(16).ToList();
        double all = Math.Max(1, plan.Sum(n => Seconds(n.bits))), before = 0;
        foreach (var (net, bits, iface) in nets)
        {
            if (bits < 22 || done >= 16) { big.Add(net); continue; }
            int sec = Seconds(bits);
            // the router says nothing about how far it is, but each scan takes exactly the time it was given
            var from = before;
            var text = $"The router scans network {done + 1} of {plan.Count} ({net})" + (found.Count > 0 ? $", {found.Count} devices found" : "");
            var clock = System.Diagnostics.Stopwatch.StartNew();
            await using var tick = step is null ? null : new Timer(_ => step(new((from + Math.Min(sec, clock.Elapsed.TotalSeconds)) / all, text)), null, 0, 250);
            before += sec;
            try
            {
                // without the interface the question goes out everywhere, and a provider's router (proxy ARP) answers it for every free address
                foreach (var r in await TimedAsync(new[] { "/tool/ip-scan", "=interface=" + iface, "=address-range=" + net, $"=duration={sec}s" }, sec + 3, ct))
                {
                    if (r.GetValueOrDefault("address", "") is not { Length: > 0 } ip) continue;
                    if (!found.TryGetValue(ip, out var o)) found[ip] = o = new JsonObject();
                    foreach (var kv in r) if (kv.Value.Length > 0 && kv.Key != ".section") o[kv.Key.TrimStart('.')] = kv.Value;   // the list is sent again and again, more complete each time
                }
                done++;
            }
            catch (VendorException e) { error = e.Message; break; }
            catch (Exception e) when (e is IOException or OperationCanceledException && !ct.IsCancellationRequested) { error = "no answer to the scan"; break; }
        }
        mt["ip_scan"] = new JsonArray(found.Values.Select(o => (JsonNode)o).ToArray());
        return (done > 0 ? $" The router scanned {done} of its networks: {found.Count} devices answered." : "") +
               (error.Length > 0 ? $" The router did not scan {(done > 0 ? "all of them" : "its networks")} ({error}): the user needs the \"test\" policy for that. ARP, DHCP and neighbour tables are used." : "") +
               (big.Count > 0 ? $" Too large to scan, only known devices are listed: {string.Join(", ", big)}." : "");
    }

    /// <summary>A command that runs for a while. It is cancelled when the router keeps going past the limit.</summary>
    private async Task<List<Dictionary<string, string>>> TimedAsync(string[] words, int limitSeconds, CancellationToken ct)
    {
        const string tag = "scan";
        foreach (var w in words.Append(".tag=" + tag)) await WriteWord(w, ct);
        await WriteWord("", ct);
        var rows = new List<Dictionary<string, string>>();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bool cancelled = false;
        async Task CancelLater()
        {
            try { await Task.Delay(TimeSpan.FromSeconds(limitSeconds), stop.Token); } catch (OperationCanceledException) { return; }
            cancelled = true;
            foreach (var w in new[] { "/cancel", "=tag=" + tag, ".tag=stop", "" }) await WriteWord(w, ct);
        }
        var later = CancelLater();
        string trap = "";
        bool scanDone = false, stopDone = false;
        using var hard = CancellationTokenSource.CreateLinkedTokenSource(ct);
        hard.CancelAfter(TimeSpan.FromSeconds(limitSeconds + 10));
        try
        {
            while (!scanDone || (cancelled && !stopDone))
            {
                var words2 = new List<string>();
                while (true) { var w = await ReadWord(hard.Token, limitSeconds + 10); if (w.Length == 0) break; words2.Add(w); }
                if (words2.Count == 0) continue;
                bool mine = words2.Contains(".tag=" + tag);
                var attrs = new Dictionary<string, string>();
                foreach (var w in words2.Skip(1).Where(w => w.StartsWith('='))) if (w.IndexOf('=', 1) is > 0 and var i) attrs[w[1..i]] = w[(i + 1)..];
                switch (words2[0])
                {
                    case "!re" when mine: rows.Add(attrs); break;
                    case "!trap" when mine && !cancelled: trap = attrs.GetValueOrDefault("message", "command failed"); break;
                    case "!done" when mine: scanDone = true; stop.Cancel(); await later; break;
                    case "!done": stopDone = true; break;
                    case "!fatal": throw new VendorException("the router closed the connection");
                }
            }
        }
        finally { stop.Cancel(); }
        if (trap.Length > 0 && rows.Count == 0) throw new VendorException(trap);
        return rows;
    }

    public async Task ConnectAsync(string host, int port, bool tls, bool acceptSelfSigned, CancellationToken ct, bool remote = false)
    {
        _tcp = new TcpClient();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(remote ? 15 : 8));
        try { await _tcp.ConnectAsync(host, port, cts.Token); }
        catch (Exception) when (remote && !ct.IsCancellationRequested) { throw new VendorException($"Could not reach the RouterOS API at {host}:{port} over the internet. On the router: IP → Services ({(tls ? "api-ssl" : "api")} {port}) must be enabled and allow your public address, and the firewall must accept TCP {port} on the WAN from it."); }
        catch (Exception) { throw new VendorException($"Could not reach the RouterOS API at {host}:{port}. Enable it in IP → Services (api {port}) and allow it from this PC's address."); }
        _s = _tcp.GetStream();
        if (tls)
        {
            var ssl = new SslStream(_s, false, (_, _, _, errors) => acceptSelfSigned || errors == SslPolicyErrors.None);
            try { await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, cts.Token); }
            catch (Exception) when (!ct.IsCancellationRequested) { throw new VendorException($"{host}:{port} answered but TLS could not be set up. api-ssl needs a certificate: IP → Services → api-ssl → Certificate."); }
            _s = ssl;
        }
        _s.ReadTimeout = 15000;
    }

    public async Task LoginAsync(string user, string pass, CancellationToken ct)
    {
        var r = await CommandAsync(new[] { "/login", "=name=" + user, "=password=" + pass }, ct, throwOnTrap: false);
        if (r.Any(x => x.type is "!trap" or "!fatal"))
        {
            var trap = r.First(x => x.type is "!trap" or "!fatal");
            throw new VendorException($"MikroTik login failed ({trap.attrs.GetValueOrDefault("message", "wrong username or password")}). Nothing is retried automatically.");
        }
        // RouterOS before 6.43: challenge / response
        var done = r.FirstOrDefault(x => x.type == "!done");
        if (done.attrs is not null && done.attrs.TryGetValue("ret", out var challenge) && challenge.Length > 0)
        {
            var ch = Convert.FromHexString(challenge);
            var buf = new byte[] { 0 }.Concat(Encoding.UTF8.GetBytes(pass)).Concat(ch).ToArray();
            var resp = "00" + Convert.ToHexString(MD5.HashData(buf)).ToLowerInvariant();
            var r2 = await CommandAsync(new[] { "/login", "=name=" + user, "=response=" + resp }, ct, throwOnTrap: false);
            if (r2.Any(x => x.type is "!trap" or "!fatal")) throw new VendorException("MikroTik login failed (wrong username or password). Nothing is retried automatically.");
        }
    }

    public async Task<List<Dictionary<string, string>>> PrintAsync(string cmd, CancellationToken ct, params string[] query) =>
        (await CommandAsync(new[] { cmd }.Concat(query).ToArray(), ct)).Where(x => x.type == "!re").Select(x => x.attrs).ToList();

    private async Task<List<(string type, Dictionary<string, string> attrs)>> CommandAsync(string[] words, CancellationToken ct, bool throwOnTrap = true, int waitSeconds = 20)
    {
        foreach (var w in words) await WriteWord(w, ct);
        await WriteWord("", ct);
        var list = new List<(string, Dictionary<string, string>)>();
        while (true)
        {
            var sentence = new List<string>();
            while (true) { var w = await ReadWord(ct, waitSeconds); if (w.Length == 0) break; sentence.Add(w); }
            if (sentence.Count == 0) continue;
            var attrs = new Dictionary<string, string>();
            foreach (var w in sentence.Skip(1))
            {
                if (!w.StartsWith('=')) continue;
                var i = w.IndexOf('=', 1);
                if (i > 0) attrs[w[1..i]] = w[(i + 1)..];
            }
            var type = sentence[0];
            list.Add((type, attrs));
            if (type == "!trap" && throwOnTrap) { await DrainUntilDone(ct); throw new RouterOsTrapException(attrs.GetValueOrDefault("message", "command failed")); }
            if (type is "!done" or "!fatal") break;
        }
        return list;
    }

    private async Task DrainUntilDone(CancellationToken ct)
    {
        for (int n = 0; n < 1000; n++)
        {
            var sentence = new List<string>();
            while (true) { var w = await ReadWord(ct); if (w.Length == 0) break; sentence.Add(w); }
            if (sentence.Count > 0 && sentence[0] is "!done" or "!fatal") return;
        }
    }

    private async Task WriteWord(string w, CancellationToken ct)
    {
        var b = Encoding.UTF8.GetBytes(w);
        int len = b.Length;
        byte[] head = len switch
        {
            < 0x80 => new[] { (byte)len },
            < 0x4000 => new[] { (byte)((len >> 8) | 0x80), (byte)len },
            < 0x200000 => new[] { (byte)((len >> 16) | 0xC0), (byte)(len >> 8), (byte)len },
            < 0x10000000 => new[] { (byte)((len >> 24) | 0xE0), (byte)(len >> 16), (byte)(len >> 8), (byte)len },
            _ => new[] { (byte)0xF0, (byte)(len >> 24), (byte)(len >> 16), (byte)(len >> 8), (byte)len },
        };
        await _s!.WriteAsync(head, ct);
        await _s.WriteAsync(b, ct);
    }

    private async Task<string> ReadWord(CancellationToken ct, int waitSeconds = 20)
    {
        int b0 = await ReadByte(ct, waitSeconds);
        int len;
        if ((b0 & 0x80) == 0) len = b0;
        else if ((b0 & 0xC0) == 0x80) len = ((b0 & 0x3F) << 8) | await ReadByte(ct);
        else if ((b0 & 0xE0) == 0xC0) len = ((b0 & 0x1F) << 16) | (await ReadByte(ct) << 8) | await ReadByte(ct);
        else if ((b0 & 0xF0) == 0xE0) len = ((b0 & 0x0F) << 24) | (await ReadByte(ct) << 16) | (await ReadByte(ct) << 8) | await ReadByte(ct);
        else len = (await ReadByte(ct) << 24) | (await ReadByte(ct) << 16) | (await ReadByte(ct) << 8) | await ReadByte(ct);
        if (len == 0) return "";
        var buf = new byte[len];
        int got = 0;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(20));
        while (got < len)
        {
            int n = await _s!.ReadAsync(buf.AsMemory(got, len - got), cts.Token);
            if (n == 0) throw new VendorException("The router closed the API connection.");
            got += n;
        }
        return Encoding.UTF8.GetString(buf);
    }

    private readonly byte[] _one = new byte[1];
    private async Task<int> ReadByte(CancellationToken ct, int waitSeconds = 20)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(waitSeconds));
        int n = await _s!.ReadAsync(_one.AsMemory(0, 1), cts.Token);
        if (n == 0) throw new VendorException("The router closed the API connection.");
        return _one[0];
    }

    public async ValueTask DisposeAsync()
    {
        try { if (_s is not null) { await WriteWord("/quit", default); await WriteWord("", default); } } catch { }
        _s?.Dispose();
        _tcp?.Dispose();
    }
}
