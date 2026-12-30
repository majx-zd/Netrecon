using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using NetReconDesk.Models;
using NetReconDesk.Services.Discovery;

namespace NetReconDesk.Services.Tools;

public enum WakeMode { Auto, Broadcast, Directed }

/// <summary>What was sent. OnLink = this PC has an address in the device's network. Guessed = the network size was not known, /24 was assumed.</summary>
public sealed record WakeResult(IReadOnlyList<string> Sent, IReadOnlyList<string> Failed, bool OnLink, bool Guessed);

/// <summary>
/// Wake-on-LAN magic packet (FF x6, then the MAC 16 times) over UDP ports 9 and 7.
/// Broadcast = 255.255.255.255 out of every LAN adapter, stays in this PC's own networks.
/// Directed = the broadcast address of the device's network (192.168.1.255), which a router can pass on if it is allowed to.
/// </summary>
public static class WakeOnLan
{
    private static readonly int[] Ports = { 9, 7 };
    private const int Repeats = 3;   // UDP: one lost packet must not matter

    /// <summary>The MAC as 6 bytes, or null when it is not the address of one network card.</summary>
    public static byte[]? ParseMac(string? s)
    {
        var hex = new string((s ?? "").Where(c => c is not (':' or '-' or '.' or ' ')).ToArray());
        if (hex.Length != 12 || !hex.All(Uri.IsHexDigit)) return null;
        var mac = Convert.FromHexString(hex);
        return (mac[0] & 1) != 0 || mac.All(b => b == 0) ? null : mac;
    }

    public static byte[] Packet(byte[] mac)
    {
        var p = new byte[6 + 16 * 6];
        Array.Fill(p, (byte)0xFF, 0, 6);
        for (int i = 0; i < 16; i++) mac.CopyTo(p, 6 + i * 6);
        return p;
    }

    /// <summary>Broadcast address of the network the device is in: this PC's adapter knows the mask best, then the scan, else /24.</summary>
    public static (IPAddress? Address, DiscoAdapter? Via, bool Guessed) DirectedTarget(string ip, IEnumerable<string> subnets, IReadOnlyList<DiscoAdapter> adapters)
    {
        if (!Ip4.TryParse(ip, out var host)) return (null, null, false);
        foreach (var a in adapters)
            if (Ip4.TryParse(a.Mask.ToString(), out var mask) && mask != 0 && ~mask >= 3 && a.Contains(IPAddress.Parse(ip.Trim())))
                return (a.Broadcast, a, false);
        foreach (var s in subnets)
            if (Ip4.TryCidr(s, out var net, out var bits) && Ip4.In(host, net, bits))
                return (IPAddress.Parse(Ip4.Str(net | ~Ip4.Mask(bits))), null, false);
        return (IPAddress.Parse(Ip4.Str(host | 0xFF)), null, true);
    }

    public static async Task<WakeResult> SendAsync(byte[] mac, string ip, IEnumerable<string> subnets, WakeMode mode, CancellationToken ct = default)
    {
        var adapters = DiscoveryService.LanAdapters();
        var (directed, via, guessed) = DirectedTarget(ip, subnets, adapters);
        var packet = Packet(mac);
        var sent = new List<string>();
        var failed = new List<string>();

        async Task Try(string what, IPAddress from, IPAddress to)
        {
            try
            {
                using var udp = new UdpClient(new IPEndPoint(from, 0)) { EnableBroadcast = true };
                for (int i = 0; i < Repeats; i++)
                {
                    if (i > 0) await Task.Delay(100, ct);
                    foreach (var port in Ports) await udp.SendAsync(packet, new IPEndPoint(to, port), ct);
                }
                sent.Add(what);
            }
            catch (SocketException e) { failed.Add($"{what}: {e.Message}"); }
        }

        if (mode != WakeMode.Directed)
            foreach (var a in adapters) await Try($"broadcast on {a.Name}", a.Ip, IPAddress.Broadcast);
        if (mode != WakeMode.Broadcast && directed is not null)
            await Try($"directed to {directed}", via?.Ip ?? IPAddress.Any, directed);
        return new WakeResult(sent, failed, via is not null, guessed && mode != WakeMode.Broadcast);
    }
}
