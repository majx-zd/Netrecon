using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>
/// Is this PC on the network of a site right now? Compared with the site's newest scan made from a PC: one of our adapters
/// must be in its subnets, with the same gateway (address, and MAC when both are known, because many networks use 192.168.1.0/24).
/// </summary>
public static class SiteCheck
{
    public sealed record LocalNet(string Ip, List<string> Gateways);

    /// <summary>Null = yes. Otherwise the reason, for the log.</summary>
    public static string? WhyNotHere(string site)
    {
        ScanData? scan = null;
        foreach (var f in AppState.Sites.ScanFolders(site).Take(30))
            try { if (ScanData.Load(f) is { Remote: false, Subnets.Count: > 0 } s) { scan = s; break; } } catch { }
        if (scan is null) return $"{site} has never been scanned from a PC on its network, so NetRecon can't tell if this is the right one. Run one scan by hand first.";
        return Compare(site, scan, LocalNets(), GatewayMac);
    }

    public static string? Compare(string site, ScanData scan, IEnumerable<LocalNet> nets, Func<string, string> macOf)
    {
        var known = scan.Subnets.Where(n => Ip4.TryCidr(n, out _, out _)).ToList();
        bool In(string ip, string cidr) => Ip4.TryParse(ip, out var v) && Ip4.TryCidr(cidr, out var net, out var bits) && Ip4.In(v, net, bits);
        string? other = null;
        foreach (var n in nets)
        {
            var sub = known.FirstOrDefault(k => In(n.Ip, k));
            if (sub is null) continue;
            if (n.Gateways.Count == 0) return null;
            foreach (var gw in n.Gateways)
            {
                var mac = Norm(scan.Hosts.FirstOrDefault(h => h.Ip == gw)?.Mac ?? "");
                if (mac.Length == 0)
                {
                    // unknown gateway in the very subnet the scan was made from = another network with the same addresses
                    if (In(scan.LocalIp, sub) && scan.Gateways.Count > 0 && !scan.Gateways.Contains(gw)) { other = $"the gateway here is {gw}, at {site} it was {scan.Gateways[0]}"; continue; }
                    return null;
                }
                var now = Norm(macOf(gw));
                if (now.Length == 0 || now == mac) return null;
                other = $"the gateway {gw} here is a different device than at {site}";
            }
        }
        return other is not null
            ? $"This PC is on another network with the same addresses: {other}. If the router was replaced, run one scan by hand."
            : $"This PC is not on the network of {site} ({string.Join(", ", known.Take(3))}).";
    }

    private static string Norm(string mac) => new(mac.Where(Uri.IsHexDigit).Select(char.ToLowerInvariant).ToArray());

    private static List<LocalNet> LocalNets()
    {
        var res = new List<LocalNet>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            try
            {
                var p = ni.GetIPProperties();
                var gws = p.GatewayAddresses.Select(g => g.Address).Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any)).Select(a => a.ToString()).ToList();
                foreach (var u in p.UnicastAddresses.Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork)) res.Add(new(u.Address.ToString(), gws));
            }
            catch { }
        }
        return res;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern int SendARP(uint dest, uint src, byte[] mac, ref int len);

    /// <summary>Asks the network for the gateway's MAC ("" = no answer). Blocks for up to a few seconds.</summary>
    private static string GatewayMac(string ip)
    {
        if (!OperatingSystem.IsWindows()) return "";
        try
        {
            var mac = new byte[6];
            int len = 6;
            return SendARP(BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes()), 0, mac, ref len) == 0 && len == 6 ? Convert.ToHexString(mac) : "";
        }
        catch { return ""; }
    }
}
