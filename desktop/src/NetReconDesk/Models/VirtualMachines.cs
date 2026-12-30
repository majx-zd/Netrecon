using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace NetReconDesk.Models;

/// <summary>
/// Recognises virtual machines and containers. The network card address is the evidence: hypervisors and Docker give their
/// guests addresses from their own ranges. Texts returned here are shown to the user ("Proxmox VM / container").
/// </summary>
public static class VirtualMachines
{
    private static readonly (string Mac, string Text)[] Ranges =
    {
        ("00:50:56", "VMware VM"), ("00:0c:29", "VMware VM"), ("00:05:69", "VMware VM"), ("00:1c:14", "VMware VM"),
        ("00:15:5d", "Hyper-V VM"), ("bc:24:11", "Proxmox VM / container"), ("52:54:00", "KVM / QEMU VM"),
        ("08:00:27", "VirtualBox VM"), ("00:16:3e", "Xen VM or LXC container"), ("00:1c:42", "Parallels VM"),
        ("50:6b:8d", "Nutanix VM"), ("02:11:32", "Synology VM"), ("02:42:", "Docker container"),
    };

    private static readonly Regex ModelRx =
        new(@"\bCHR\b|VMware Virtual|VMware\d+,\d|\bVirtual Machine\b|\bQEMU\b|Standard PC \(|VirtualBox|HVM domU|VirtualDSM", RegexOptions.IgnoreCase);

    /// <summary>What the address says it is, "" = nothing virtual about it.</summary>
    public static string FromMac(string mac)
    {
        var m = (mac ?? "").Trim().Replace('-', ':').ToLowerInvariant();
        return Ranges.FirstOrDefault(r => m.StartsWith(r.Mac, StringComparison.Ordinal)).Text ?? "";
    }

    public static bool IsContainer(string text) => text.StartsWith("Docker", StringComparison.Ordinal);

    public static string Of(HostInfo h)
    {
        if (h.IsScanner || h.IsVpnPeer) return "";
        var byMac = FromMac(h.Mac);
        // ESXi and Hyper-V hosts use the same ranges for their own management interfaces
        if (h.Type == "hypervisor" && (byMac.Length == 0 || byMac.StartsWith("VMware") || byMac.StartsWith("Hyper-V"))) return "";
        if (byMac.Length > 0) return byMac;
        return ModelRx.IsMatch(h.Model + " " + h.SnmpDescr) ? "Virtual machine" : "";
    }

    /// <summary>
    /// Proxmox before 8.1 gave its guests random addresses. A server with a made-up (locally administered) address on a network
    /// that has a hypervisor is taken for one of its guests. Phones use such addresses too, hence the server type and port.
    /// </summary>
    public static void Mark(IReadOnlyCollection<HostInfo> hosts)
    {
        foreach (var h in hosts) h.VirtualKind = Of(h);
        if (!hosts.Any(h => h.Type == "hypervisor")) return;
        foreach (var h in hosts.Where(h => h.VirtualKind.Length == 0 && !h.IsScanner && !h.IsVpnPeer))
            if (h.Type is "linux" or "server" or "windows-server" or "domain-controller" && IsLocalMac(h.Mac) &&
                h.Ports.Any(p => p.Port is 22 or 80 or 443 or 445 or 3389 or 5985))
                h.VirtualKind = "Likely a VM / container";
    }

    private static bool IsLocalMac(string mac) =>
        mac.Length >= 2 && byte.TryParse(mac[..2], System.Globalization.NumberStyles.HexNumber, null, out var b) && (b & 3) == 2;
}
