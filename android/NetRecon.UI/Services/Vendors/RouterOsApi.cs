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

namespace NetRecon.UI.Services.Vendors;

/// <summary>
/// Minimal MikroTik RouterOS API client (port 8728, or 8729 with TLS). Read-only "print" commands only.
/// Produces the same JSON the engine's /api/mikrotik returns, so RackDevice.ApplyMikrotik can use it unchanged.
/// </summary>
public sealed class RouterOsApi : IAsyncDisposable
{
    private TcpClient? _tcp;
    private Stream? _s;

    public static async Task<VendorPull> PullAsync(VendorAccount a, CancellationToken ct)
    {
        var pass = a.GetSecret();
        if (a.User.Length == 0) throw new VendorException("Enter the MikroTik username.");
        var host = a.Host.Trim();
        int port = a.Port > 0 ? a.Port : 8728;
        if (host.Contains(':') && int.TryParse(host[(host.LastIndexOf(':') + 1)..], out var hp)) { port = hp; host = host[..host.LastIndexOf(':')]; }
        await using var api = new RouterOsApi();
        await api.ConnectAsync(host, port, port == 8729, a.AcceptSelfSigned, ct);
        await api.LoginAsync(a.User, pass, ct);

        var mt = new JsonObject();
        async Task Rows(string key, string cmd, params string[] query)
        {
            try { mt[key] = new JsonArray((await api.PrintAsync(cmd, ct, query)).Select(r => (JsonNode)ToJson(r)).ToArray()); }
            catch (VendorException) { mt[key] = new JsonArray(); }   // command not on this model / version
        }
        var identity = (await api.PrintAsync("/system/identity/print", ct)).FirstOrDefault();
        var res = (await api.PrintAsync("/system/resource/print", ct)).FirstOrDefault();
        Dictionary<string, string>? rb = null;
        try { rb = (await api.PrintAsync("/system/routerboard/print", ct)).FirstOrDefault(); } catch (VendorException) { }
        mt["identity"] = identity?.GetValueOrDefault("name") ?? "";
        mt["board"] = res?.GetValueOrDefault("board-name") ?? "";
        mt["model"] = rb?.GetValueOrDefault("model") ?? "";
        mt["version"] = (res?.GetValueOrDefault("version") ?? "").Split(' ')[0];
        mt["serial"] = rb?.GetValueOrDefault("serial-number") ?? "";
        await Rows("ethernet", "/interface/ethernet/print");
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
        mt["_host"] = host;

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
        pull.Note = $"{mt["identity"]}: {((JsonArray)mt["ethernet"]!).Count} ports, {((JsonArray)mt["addresses"]!).Count} IP addresses, {((JsonArray)mt["dhcp_servers"]!).Count} DHCP servers, {pull.Vlans.Count} VLAN interfaces, {devs} bridge hosts, {((JsonArray)mt["leases"]!).Count} DHCP leases.";
        return pull;
    }

    private static JsonObject ToJson(Dictionary<string, string> r)
    {
        var o = new JsonObject();
        foreach (var kv in r) o[kv.Key.TrimStart('.')] = kv.Value;
        return o;
    }

    public async Task ConnectAsync(string host, int port, bool tls, bool acceptSelfSigned, CancellationToken ct)
    {
        _tcp = new TcpClient();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(8));
        try { await _tcp.ConnectAsync(host, port, cts.Token); }
        catch (Exception) { throw new VendorException($"Could not reach the RouterOS API at {host}:{port}. Enable it in IP → Services (api {port}) and allow it from this PC's address."); }
        _s = _tcp.GetStream();
        if (tls)
        {
            var ssl = new SslStream(_s, false, (_, _, _, errors) => acceptSelfSigned || errors == SslPolicyErrors.None);
            await ssl.AuthenticateAsClientAsync(host);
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

    private async Task<List<(string type, Dictionary<string, string> attrs)>> CommandAsync(string[] words, CancellationToken ct, bool throwOnTrap = true)
    {
        foreach (var w in words) await WriteWord(w, ct);
        await WriteWord("", ct);
        var list = new List<(string, Dictionary<string, string>)>();
        while (true)
        {
            var sentence = new List<string>();
            while (true) { var w = await ReadWord(ct); if (w.Length == 0) break; sentence.Add(w); }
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
            if (type == "!trap" && throwOnTrap) { await DrainUntilDone(ct); throw new VendorException(attrs.GetValueOrDefault("message", "command failed")); }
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

    private async Task<string> ReadWord(CancellationToken ct)
    {
        int b0 = await ReadByte(ct);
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
    private async Task<int> ReadByte(CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(20));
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
