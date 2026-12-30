using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace NetReconDesk.Services.Discovery;

/// <summary>A device on the discovery list: everything heard from it, merged.</summary>
public sealed class DiscoveredDevice
{
    public int Key { get; init; }
    public string Vendor = "", Name = "", Model = "", Version = "", Kind = "", Serial = "", RemotePort = "", Note = "", Id = "", Adapter = "";
    public List<string> Ips = new(), Macs = new(), Protos = new(), Services = new();
    public long UptimeS;
    public int WebPort;
    public DateTime First, Last;
    /// <summary>Another device announces the same address.</summary>
    public string IpClash = "";
    /// <summary>Its addresses are all outside the networks this PC is in.</summary>
    public bool OtherSubnet;
    public string Ip => Ips.Count > 0 ? Ips[0] : "";
    public string Mac => Macs.Count > 0 ? Macs[0] : "";

    internal readonly Dictionary<string, int> Ranks = new();
    public DiscoveredDevice Copy()
    {
        var c = (DiscoveredDevice)MemberwiseClone();
        c.Ips = Ips.ToList(); c.Macs = Macs.ToList(); c.Protos = Protos.ToList(); c.Services = Services.ToList();
        return c;
    }
}

public sealed record DiscoAdapter(string Id, string Name, IPAddress Ip, IPAddress Mask, byte[] Mac)
{
    public IPAddress Broadcast { get { var a = Ip.GetAddressBytes(); var m = Mask.GetAddressBytes(); return new IPAddress(a.Select((x, i) => (byte)(x | ~m[i])).ToArray()); } }
    public bool Contains(IPAddress o) { var a = Ip.GetAddressBytes(); var m = Mask.GetAddressBytes(); var b = o.GetAddressBytes(); return b.Length == 4 && Enumerable.Range(0, 4).All(i => (a[i] & m[i]) == (b[i] & m[i])); }
    public override string ToString() => $"{Name}  ({Ip})";
}

/// <summary>
/// Finds devices the way the vendors' own tools do (WinBox neighbors, Ubiquiti Discovery, SADP, ConfigTool …): asks on every LAN adapter
/// and keeps listening. Works without logins and also for devices whose address is in another subnet. VPN adapters are never used.
/// </summary>
public sealed class DiscoveryService : IDisposable
{
    private const int MaxDevices = 2000;
    private readonly object _lock = new();
    private readonly List<DiscoveredDevice> _devices = new();
    private readonly List<(Socket socket, DiscoAdapter adapter, IPEndPoint[] to, Func<byte[][]> query, string port)> _sockets = new();
    private readonly List<PcapListener> _pcaps = new();
    private readonly HashSet<string> _fetched = new();
    private readonly SemaphoreSlim _fetchSlots = new(6);
    private List<DiscoAdapter> _adapters = new();
    private CancellationTokenSource? _cts;
    private int _nextKey = 1, _probes;
    private ushort _seq = (ushort)Random.Shared.Next(1, 60000);
    private string _adapterKey = "";

    public bool Running => _cts is not null;
    /// <summary>Adapter id to use, or "" for every LAN adapter.</summary>
    public string OnlyAdapter { get; set; } = "";
    /// <summary>Ask only while someone is looking; listening goes on regardless.</summary>
    public bool Asking { get; set; } = true;
    public bool UseNpcap { get; set; } = true;
    public bool Capturing { get { lock (_lock) return _pcaps.Count > 0; } }
    /// <summary>Discovery ports another program holds exclusively.</summary>
    public List<string> BusyPorts { get; private set; } = new();
    public int Probes => _probes;
    public IReadOnlyList<DiscoAdapter> Adapters { get { lock (_lock) return _adapters.ToList(); } }

    // ------------------------------------------------------------------ adapters

    private static readonly Regex VpnName = new(@"radmin|hamachi|tailscale|zerotier|wireguard|wintun|openvpn|tap-windows|nordlynx|anyconnect|fortinet|forticlient|globalprotect|pangp|\bvpn\b|\bppp|warp", RegexOptions.IgnoreCase);

    private static bool Overlay(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return b.Length == 4 && (b[0] is 25 or 26 || b[0] == 100 && b[1] is >= 64 and < 128);   // Hamachi, Radmin, Tailscale
    }

    public static List<DiscoAdapter> LanAdapters()
    {
        var list = new List<DiscoAdapter>();
        NetworkInterface[] all;
        try { all = NetworkInterface.GetAllNetworkInterfaces(); } catch { return list; }
        foreach (var n in all)
        {
            try
            {
                if (n.OperationalStatus != OperationalStatus.Up && n.OperationalStatus != OperationalStatus.Unknown) continue;
                if (n.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp) continue;
                if (VpnName.IsMatch(n.Name + " " + n.Description)) continue;
                var mac = n.GetPhysicalAddress().GetAddressBytes();
                if (mac.Length != 6) continue;
                foreach (var u in n.GetIPProperties().UnicastAddresses)
                    if (u.Address.AddressFamily == AddressFamily.InterNetwork && !Overlay(u.Address) && !IPAddress.IsLoopback(u.Address))
                        list.Add(new DiscoAdapter(n.Id, n.Name, u.Address, u.IPv4Mask, mac));
            }
            catch { }
        }
        return list;
    }

    // ------------------------------------------------------------------ start / stop

    public void Start()
    {
        if (_cts is not null) return;
        var cts = _cts = new CancellationTokenSource();
        _probes = 0;
        _ = Task.Run(() => LoopAsync(cts.Token));
    }

    public void Stop()
    {
        _cts?.Cancel();
        _cts = null;
        Close();
    }

    public void Dispose() => Stop();

    public void Clear() { lock (_lock) { _devices.Clear(); _fetched.Clear(); } }

    private TaskCompletionSource _wake = new(TaskCreationOptions.RunContinuationsAsynchronously);
    /// <summary>Ask again now.</summary>
    public void Refresh() { _probes = 0; _wake.TrySetResult(); }

    private void Close()
    {
        lock (_lock)
        {
            foreach (var s in _sockets) s.socket.Dispose();
            foreach (var p in _pcaps) p.Dispose();
            _sockets.Clear(); _pcaps.Clear();
            _adapterKey = "";
        }
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            _wake = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            try
            {
                Reopen(ct);
                if (Asking) { Ask(); _probes++; }
                Prune();
            }
            catch { /* an adapter vanished in the middle: the next round sees the new list */ }
            // a few quick rounds first (UDP gets lost), then slowly like WinBox does
            var wait = !Asking ? 5 : _probes switch { 1 => 2, 2 => 4, 3 => 10, _ => 30 };
            try { await Task.WhenAny(Task.Delay(TimeSpan.FromSeconds(wait), ct), _wake.Task); } catch { }
        }
    }

    /// <summary>(Re)opens the sockets when the adapters changed: cable moved to another network, Wi-Fi joined, other adapter picked.</summary>
    private void Reopen(CancellationToken ct)
    {
        var adapters = LanAdapters().Where(a => OnlyAdapter.Length == 0 || a.Id == OnlyAdapter).ToList();
        var key = UseNpcap + "|" + string.Join("|", adapters.Select(a => a.Id + a.Ip + a.Mask));
        lock (_lock) if (key == _adapterKey) return;
        Close();
        var busy = new List<string>();
        lock (_lock)
        {
            if (ct.IsCancellationRequested) return;
            _adapterKey = key;
            _adapters = adapters;
            foreach (var a in adapters)
            {
                var all = IPAddress.Broadcast;
                void Open(string proto, int local, string? group, Func<byte[][]> query, params IPEndPoint[] to) => OpenSocket(a, proto, local, group, query, to, busy, ct);
                IPEndPoint[] Bcast(params int[] ports) => ports.SelectMany(p => new[] { new IPEndPoint(all, p), new IPEndPoint(a.Broadcast, p) }).ToArray();
                IPEndPoint Ep(string ip, int port) => new(IPAddress.Parse(ip), port);

                Open("mndp", 5678, null, () => new[] { Protocols.MndpQuery }, Bcast(5678));
                Open("ubnt", 0, null, () => new[] { Protocols.UbntV1, Protocols.UbntV2 }, Bcast(10001).Append(Ep("233.89.188.1", 10001)).ToArray());
                Open("tplink", 29809, null, () => new[] { Protocols.TpLinkQuery(a.Mac, ++_seq) }, Bcast(29808));
                Open("nsdp", 63321, null, () => new[] { Protocols.NetgearQuery(a.Mac, ++_seq) }, Bcast(63322));
                Open("nsdp", 63323, null, () => new[] { Protocols.NetgearQuery(a.Mac, ++_seq) }, Bcast(63324));
                Open("sadp", 37020, "239.255.255.250", () => new[] { Protocols.HikQuery() }, Ep("239.255.255.250", 37020));
                Open("dahua", 37810, "239.255.255.251", () => new[] { Protocols.DahuaQuery() }, Bcast(37810).Append(Ep("239.255.255.251", 37810)).ToArray());
                Open("onvif", 0, null, () => new[] { Protocols.OnvifQuery() }, Ep("239.255.255.250", 3702));
                Open("ssdp", 0, null, () => new[] { Protocols.SsdpQuery("upnp:rootdevice"), Protocols.SsdpQuery("urn:schemas-upnp-org:device:InternetGatewayDevice:1") }, Ep("239.255.255.250", 1900));
                Open("mdns", 0, null, () => new[] { Protocols.MdnsQuery() }, Ep("224.0.0.251", 5353));
            }
            if (UseNpcap)
                foreach (var a in adapters.DistinctBy(a => a.Id))
                    try { _pcaps.Add(new PcapListener(a.Id, f => OnFrame(f, a))); }
                    catch (Exception) { /* no Npcap, or it is limited to administrators: the sockets still work */ }
        }
        BusyPorts = busy.Distinct().ToList();
    }

    private void OpenSocket(DiscoAdapter a, string proto, int local, string? group, Func<byte[][]> query, IPEndPoint[] to, List<string> busy, CancellationToken ct)
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            s.ExclusiveAddressUse = false;                        // WinBox and the vendor tools may be open at the same time
            s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            s.EnableBroadcast = true;
            s.ReceiveBufferSize = 1 << 20;
            // Windows delivers broadcasts to a socket bound to the adapter's address; elsewhere only an unbound one gets them
            s.Bind(new IPEndPoint(OperatingSystem.IsWindows() ? a.Ip : IPAddress.Any, local));
            s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, a.Ip.GetAddressBytes());
            s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 1);
            if (group is not null) s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership, new MulticastOption(IPAddress.Parse(group), a.Ip));
            if (OperatingSystem.IsWindows()) s.IOControl(unchecked((int)0x9800000C), new byte[4], null);   // SIO_UDP_CONNRESET off: ICMP errors must not end the read
        }
        catch (SocketException)
        {
            s.Dispose();
            if (local != 0) busy.Add($"{local} ({ToolOf(local)})");
            return;
        }
        _sockets.Add((s, a, to, query, proto));
        _ = Task.Run(async () =>
        {
            var buf = new byte[65535];
            var any = new IPEndPoint(IPAddress.Any, 0);
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var r = await s.ReceiveFromAsync(buf, SocketFlags.None, any, ct);
                    OnUdp(proto, ((IPEndPoint)r.RemoteEndPoint).Address, buf.AsSpan(0, r.ReceivedBytes).ToArray(), a);
                }
                catch (ObjectDisposedException) { return; }
                catch (OperationCanceledException) { return; }
                catch (SocketException) { try { await Task.Delay(200, ct); } catch { return; } }
                catch { /* one bad packet never ends the listener */ }
            }
        });
    }

    private static string ToolOf(int port) => port switch { 5678 => "MikroTik", 29809 => "TP-Link", 63321 or 63323 => "Netgear", 37020 => "Hikvision", 37810 => "Dahua", _ => "?" };

    private void Ask()
    {
        List<(Socket socket, DiscoAdapter adapter, IPEndPoint[] to, Func<byte[][]> query, string port)> all;
        lock (_lock) all = _sockets.ToList();
        foreach (var s in all)
            foreach (var q in s.query())
                foreach (var to in s.to)
                    try { s.socket.SendTo(q, to); } catch { }
    }

    // ------------------------------------------------------------------ receive

    private void OnFrame(byte[] f, DiscoAdapter a)
    {
        if (f.AsSpan(6, 6).SequenceEqual(a.Mac)) return;          // our own
        if (Protocols.Frame(f) is { } s) { Merge(s, null, a); return; }
        int o = 12;
        while (o + 4 < f.Length && (f[o] << 8 | f[o + 1]) is 0x8100 or 0x88A8) o += 4;
        if ((f[o] << 8 | f[o + 1]) != 0x0800) return;
        o += 2;
        if (o + 28 > f.Length || f[o] >> 4 != 4 || f[o + 9] != 17 || (f[o + 6] & 0x3F) != 0 || f[o + 7] != 0) return;   // whole UDP datagrams only
        int ihl = (f[o] & 15) * 4, u = o + ihl;
        if (ihl < 20 || u + 8 > f.Length) return;
        int dst = f[u + 2] << 8 | f[u + 3], len = (f[u + 4] << 8 | f[u + 5]) - 8;
        if (len <= 0 || u + 8 + len > f.Length) return;
        var proto = dst switch { 5678 => "mndp", 29809 => "tplink", 63321 or 63323 => "nsdp", 37020 => "sadp", 37810 => "dahua", _ => "" };
        if (proto.Length > 0) OnUdp(proto, new IPAddress(f.AsSpan(o + 12, 4)), f.AsSpan(u + 8, len).ToArray(), a);
    }

    internal static Sighting? Decode(string proto, byte[] d) => proto switch
    {
        "mndp" => Protocols.Mndp(d), "ubnt" => Protocols.Ubiquiti(d), "tplink" => Protocols.TpLink(d), "nsdp" => Protocols.Netgear(d), "sadp" => Protocols.Hikvision(d),
        "dahua" => Protocols.Dahua(d), "onvif" => Protocols.Onvif(d), "ssdp" => Protocols.Ssdp(d), "mdns" => Protocols.Mdns(d), _ => null,
    };

    private void OnUdp(string proto, IPAddress from, byte[] d, DiscoAdapter a)
    {
        if (Overlay(from)) return;                                // VPN peers are not part of this
        lock (_lock)
        {
            if (_adapters.Any(x => x.Ip.Equals(from))) return;    // our own question
            // several adapters: file it under the one whose network it came from
            if (!a.Contains(from) && _adapters.FirstOrDefault(x => x.Contains(from)) is { } better) a = better;
        }
        if (Decode(proto, d) is not { Empty: false } s) return;
        Merge(s, from.ToString(), a);
        if (proto == "ssdp" && s.Location.Length > 0) _ = FetchAsync(s.Location, from, a);
    }

    // The description is read only from the device that answered, never from another address it names.
    private static readonly HttpClient Http = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(3) })
    { Timeout = TimeSpan.FromSeconds(5), MaxResponseContentBufferSize = 256 * 1024 };

    private async Task FetchAsync(string url, IPAddress from, DiscoAdapter a)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != "http" || u.Host != from.ToString()) return;
        lock (_lock) { if (_fetched.Count > 1000 || !_fetched.Add(u.AbsoluteUri)) return; }
        await _fetchSlots.WaitAsync();
        try
        {
            var xml = await Http.GetByteArrayAsync(u);
            if (Protocols.UpnpDescription(xml) is { } s) Merge(s, from.ToString(), a);
        }
        catch { lock (_lock) _fetched.Remove(u.AbsoluteUri); }     // busy device: try again on its next answer
        finally { _fetchSlots.Release(); }
    }

    // ------------------------------------------------------------------ merge

    internal void Merge(Sighting s, string? from, DiscoAdapter a)
    {
        // The address it answered from comes first: that one is proven. 0.0.0.0 = device without an address.
        var ips = new List<string>();
        if (from is not null and not "0.0.0.0") ips.Add(from);
        ips.AddRange(s.Ips.Where(i => !ips.Contains(i)));
        lock (_lock)
        {
            var d = Find(s, ips);
            if (d is null)
            {
                if (_devices.Count >= MaxDevices) return;
                _devices.Add(d = new DiscoveredDevice { Key = _nextKey++, First = DateTime.UtcNow });
            }
            d.Last = DateTime.UtcNow;
            d.Adapter = a.Name;
            Set(d, "vendor", s.Vendor, s.Rank, ref d.Vendor);
            Set(d, "name", s.Name, s.Rank, ref d.Name);
            Set(d, "model", s.Model, s.Rank, ref d.Model);
            Set(d, "version", s.Version, s.Rank, ref d.Version);
            Set(d, "kind", s.Kind, s.Rank, ref d.Kind);
            Set(d, "serial", s.Serial, s.Rank, ref d.Serial);
            Set(d, "port", s.RemotePort, s.Rank, ref d.RemotePort);
            if (s.Rank == 3) d.Note = s.Note;
            if (s.Id.Length > 0) d.Id = s.Id;
            if (s.UptimeS > 0) d.UptimeS = s.UptimeS;
            if (s.WebPort > 0) d.WebPort = s.WebPort;
            if (s.Mac.Length > 0 && !d.Macs.Contains(s.Mac) && d.Macs.Count < 64) d.Macs.Add(s.Mac);
            // an address that moved: the vendor protocol's current list replaces the one it reported before
            foreach (var ip in ips) if (!d.Ips.Contains(ip) && d.Ips.Count < 32) d.Ips.Add(ip);
            if (s.Rank == 3 && s.Id.Length == 0 && ips.Count > 0 && d.Protos.All(p => p == s.Proto)) d.Ips = ips;
            if (!d.Protos.Contains(s.Proto)) d.Protos.Add(s.Proto);
            foreach (var x in s.Services) if (!d.Services.Contains(x) && d.Services.Count < 30) d.Services.Add(x);
        }
    }

    private static void Set(DiscoveredDevice d, string field, string value, int rank, ref string target)
    {
        if (value.Length == 0 || (target.Length > 0 && d.Ranks.GetValueOrDefault(field) > rank)) return;
        target = value;
        d.Ranks[field] = rank;
    }

    private DiscoveredDevice? Find(Sighting s, List<string> ips)
    {
        DiscoveredDevice? byMac = null;
        if (s.Id.Length > 0 && _devices.FirstOrDefault(d => d.Id == s.Id) is { } same) byMac = same;
        if (s.Mac.Length > 0) byMac ??= _devices.FirstOrDefault(d => d.Macs.Contains(s.Mac) && (s.Id.Length == 0 || d.Id.Length == 0));
        // what was known by address only (UPnP, mDNS) becomes part of the device once its MAC is known
        var byIp = _devices.Where(d => d != byMac && d.Ips.Any(ips.Contains)).OrderByDescending(d => d.Last).ToList();
        if (s.Mac.Length > 0)
        {
            var loose = byIp.FirstOrDefault(d => d.Macs.Count == 0);
            if (byMac is null) return loose ?? byIp.FirstOrDefault(d => s.Name.Length > 0 && d.Name == s.Name && (s.Id.Length == 0 || d.Id.Length == 0));
            if (loose is not null) { Absorb(byMac, loose); _devices.Remove(loose); }
            return byMac;
        }
        return byMac ?? byIp.FirstOrDefault();
    }

    private static void Absorb(DiscoveredDevice d, DiscoveredDevice o)
    {
        if (d.Name.Length == 0) d.Name = o.Name;
        if (d.Model.Length == 0) d.Model = o.Model;
        if (d.Vendor.Length == 0) d.Vendor = o.Vendor;
        if (d.Kind.Length == 0) d.Kind = o.Kind;
        foreach (var x in o.Ips) if (!d.Ips.Contains(x)) d.Ips.Add(x);
        foreach (var x in o.Protos) if (!d.Protos.Contains(x)) d.Protos.Add(x);
        foreach (var x in o.Services) if (!d.Services.Contains(x)) d.Services.Add(x);
        if (o.First < d.First) d.First = o.First;
    }

    /// <summary>Devices silent for 10 minutes while we were asking leave the list.</summary>
    private void Prune()
    {
        if (!Asking) return;
        lock (_lock) _devices.RemoveAll(d => DateTime.UtcNow - d.Last > TimeSpan.FromMinutes(10));
    }

    public List<DiscoveredDevice> Snapshot()
    {
        lock (_lock)
        {
            var list = _devices.Select(d => d.Copy()).ToList();
            foreach (var d in list)
            {
                d.OtherSubnet = d.Ips.Count > 0 && _adapters.Count > 0 && !d.Ips.Any(ip => IPAddress.TryParse(ip, out var x) && _adapters.Any(a => a.Contains(x)));
                if (d.Ips.Count > 0 && d.Macs.Count > 0 && list.FirstOrDefault(o => o != d && o.Macs.Count > 0 && o.Ip == d.Ip) is { } clash)
                    d.IpClash = $"{clash.Name} ({clash.Mac})".Trim();
            }
            return list;
        }
    }
}
