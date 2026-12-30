using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetRecon.UI.Services.Vendors;

/// <summary>What a vendor login can be: a local controller / device API, a cloud API, an SSH CLI, or an SNMP community.</summary>
public sealed record VendorKind(string Id, string Vendor, string Title, string Method, int DefaultPort, string HostHint, bool NeedsUser, bool NeedsKey, string Help)
{
    public override string ToString() => Title;

    public static readonly VendorKind[] All =
    {
        new("unifi", "Ubiquiti", "Ubiquiti UniFi controller / console", "api", 443, "192.168.1.1 (UDM / Cloud Key) or controller:8443", true, false,
            "Local UniFi Network application (UDM, UDR, UCG, Cloud Key or self-hosted). Use a local admin account (not the ui.com SSO one if it has 2FA). Gives every UniFi switch, gateway and AP with exact ports, link speed, PoE, VLANs, uplinks and the clients on each port."),
        new("unifi-cloud", "Ubiquiti", "Ubiquiti UI account (Site Manager API key)", "cloud", 443, "api.ui.com", false, true,
            "Your ui.com account: create an API key at unifi.ui.com → Settings → API. Lists the consoles and devices of every site with model, firmware and IP (no per-port detail: use the local controller login for that)."),
        new("mikrotik", "MikroTik", "MikroTik RouterOS (API)", "api", 8728, "192.168.88.1", true, false,
            "RouterOS API service (IP → Services → api, port 8728). A read-only group user is enough. Gives the router's real port list, bridge host / switch tables, ARP and DHCP leases. One login per click, never retried."),
        new("omada", "TP-Link", "TP-Link Omada controller", "api", 8043, "omada-controller:8043 or OC200 IP", true, false,
            "Omada Software Controller, OC200/OC300 hardware controller or Omada Cloud-Based controller URL. Gives Omada switches, gateways and EAPs with ports, link state, PoE and the clients behind them."),
        new("aruba", "Aruba", "Aruba / HPE switch (REST API)", "api", 443, "switch IP", true, false,
            "AOS-CX (6000/6100/6200/6300…) and ArubaOS-Switch / ProCurve (2530/2930…) REST API. Enable it on the switch first (AOS-CX: https-server rest access-mode read-only; AOS-S: web-management ssl + rest-interface). Gives ports, link, VLANs and the MAC table."),
        new("meraki", "Cisco", "Cisco Meraki dashboard (API key)", "cloud", 443, "api.meraki.com", false, true,
            "Meraki dashboard → Organization → Settings → Dashboard API access, then My profile → API keys. Gives every MX, MS and MR with model, firmware, IP and switch port status / clients."),
        new("cisco", "Cisco", "Cisco IOS / IOS-XE / CBS (SSH)", "ssh", 22, "switch IP", true, false,
            "SSH login to a Cisco switch or router (Catalyst, CBS, SG, ISR). Runs read-only show commands: version, interfaces status, VLANs, MAC address table, CDP/LLDP neighbours. Nothing is changed on the device."),
        new("dlink", "D-Link", "D-Link managed switch (SSH / Telnet CLI)", "ssh", 22, "switch IP", true, false,
            "D-Link DGS / DES / DXS managed switches with SSH enabled. Runs read-only show commands (switch info, ports, VLANs, FDB). Nuclias cloud has no public API, so use the switch's own login."),
        new("hp", "HPE", "HP / Aruba Instant On / ProCurve (SSH)", "ssh", 22, "switch IP", true, false,
            "SSH to HP ProCurve / ArubaOS-Switch / Comware switches when the REST API is off. Read-only show commands."),
        new("ssh", "Other", "Other vendor (SSH CLI)", "ssh", 22, "device IP", true, false,
            "Any switch or router with a Cisco-like CLI over SSH (Zyxel, Netgear, Ubiquiti EdgeSwitch, Huawei, ZTE, LevelOne, Planet, Edgecore …). NetRecon runs read-only show commands and picks up the model, ports and MAC table where it can read them."),
        new("snmp", "Any", "SNMP community (any vendor)", "snmp", 161, "all devices on the scanned network", false, true,
            "SNMP v2c read community (often \"public\"). It is used by Scan & Populate: every device that answers gives its model, interfaces and MAC table to the scan. Put several communities separated by commas."),
    };

    public static VendorKind Get(string id) => All.FirstOrDefault(k => k.Id == id) ?? All[^2];
}

/// <summary>One saved login. Secrets are encrypted for the current Windows user (DPAPI) before they touch the disk.</summary>
public sealed class VendorAccount
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string Kind { get; set; } = "unifi";
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string User { get; set; } = "";
    /// <summary>Encrypted password / API key / community ("" = not remembered).</summary>
    public string Secret { get; set; } = "";
    public bool Remember { get; set; } = true;
    /// <summary>UniFi site name, Omada site name, Meraki organization id ("" = all / default).</summary>
    public string Site { get; set; } = "";
    /// <summary>Accept the self-signed certificate local controllers and switches use.</summary>
    public bool AcceptSelfSigned { get; set; } = true;
    /// <summary>Pull this login automatically after Scan &amp; Populate.</summary>
    public bool UseInScan { get; set; } = true;
    public string LastStatus { get; set; } = "";
    public DateTime? LastPull { get; set; }
    public bool LastOk { get; set; }

    [JsonIgnore] public VendorKind Info => VendorKind.Get(Kind);
    [JsonIgnore] public string DisplayName => Name.Length > 0 ? Name : $"{Info.Vendor} {Host}".Trim();
    /// <summary>Password typed this session but not remembered.</summary>
    [JsonIgnore] public string SessionSecret { get; set; } = "";

    public string GetSecret() => SessionSecret.Length > 0 ? SessionSecret : SecretBox.Unprotect(Secret);
    public void SetSecret(string plain)
    {
        SessionSecret = plain ?? "";
        Secret = Remember && SessionSecret.Length > 0 ? SecretBox.Protect(SessionSecret) : "";
    }
}

/// <summary>
/// Saved vendor passwords. Android keeps app data private to the app; on top of that the password is
/// encrypted with AES-GCM using a random key stored in the app's private folder (never in backups of the JSON alone).
/// </summary>
public static class SecretBox
{
    private static byte[]? _key;

    private static byte[] Key()
    {
        if (_key is not null) return _key;
        var path = Path.Combine(AppState.Platform.DataDir, ".vendor_key");
        try
        {
            if (File.Exists(path)) { var k = File.ReadAllBytes(path); if (k.Length == 32) return _key = k; }
        }
        catch { }
        var nk = RandomNumberGenerator.GetBytes(32);
        try { Directory.CreateDirectory(Path.GetDirectoryName(path)!); File.WriteAllBytes(path, nk); } catch { }
        return _key = nk;
    }

    public static string Protect(string plain)
    {
        if (string.IsNullOrEmpty(plain)) return "";
        var data = Encoding.UTF8.GetBytes(plain);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var ct = new byte[data.Length];
        using var aes = new AesGcm(Key(), 16);
        aes.Encrypt(nonce, data, ct, tag);
        return "aes:" + Convert.ToBase64String(nonce.Concat(tag).Concat(ct).ToArray());
    }

    public static string Unprotect(string stored)
    {
        try
        {
            if (string.IsNullOrEmpty(stored)) return "";
            if (stored.StartsWith("aes:"))
            {
                var all = Convert.FromBase64String(stored[4..]);
                var pt = new byte[all.Length - 28];
                using var aes = new AesGcm(Key(), 16);
                aes.Decrypt(all.AsSpan(0, 12), all.AsSpan(28), all.AsSpan(12, 16), pt);
                return Encoding.UTF8.GetString(pt);
            }
            if (stored.StartsWith("b64:")) return Encoding.UTF8.GetString(Convert.FromBase64String(stored[4..]));
        }
        catch { }
        return "";
    }
}

/// <summary>%APPDATA%\NetRecon\vendor_logins.json</summary>
public sealed class VendorStore
{
    public List<VendorAccount> Accounts { get; set; } = new();

    private static string FilePath => Path.Combine(AppState.Platform.DataDir, "vendor_logins.json");
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };

    public static VendorStore Load()
    {
        try { if (File.Exists(FilePath)) return JsonSerializer.Deserialize<VendorStore>(File.ReadAllText(FilePath)) ?? new(); }
        catch { }
        return new VendorStore();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Opts));
        }
        catch { }
    }
}

// ---------------------------------------------------------------------------------------------- what a pull returns

public sealed class VendorPull
{
    public string AccountId { get; set; } = "";
    public string Source { get; set; } = "";
    public DateTime Time { get; set; } = DateTime.Now;
    public List<VDevice> Devices { get; set; } = new();
    public List<VVlan> Vlans { get; set; } = new();
    /// <summary>MikroTik: the raw engine JSON (applied with RackDevice.ApplyMikrotik).</summary>
    public string MikrotikJson { get; set; } = "";
    public string Note { get; set; } = "";
}

public sealed class VDevice
{
    public string Name { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Mac { get; set; } = "";
    public string Vendor { get; set; } = "";
    public string Model { get; set; } = "";
    /// <summary>router, switch, ap, firewall, nvr, nas …</summary>
    public string Kind { get; set; } = "switch";
    public string Firmware { get; set; } = "";
    public string Serial { get; set; } = "";
    public string Status { get; set; } = "";
    public string Uptime { get; set; } = "";
    public string Uplink { get; set; } = "";
    /// <summary>MAC of the device this one is uplinked to (UniFi), placed on the uplink port so a cable can be drawn.</summary>
    public string UplinkMac { get; set; } = "";
    public List<VPort> Ports { get; set; } = new();

    public string Summary => string.Join("  ·  ", new[]
    {
        Model, Ip, Firmware.Length > 0 ? "fw " + Firmware : "", Ports.Count > 0 ? $"{Ports.Count} ports" : "",
        Ports.Sum(p => p.Clients.Count) is var n && n > 0 ? $"{n} clients" : "", Status,
    }.Where(s => s.Length > 0));
}

public sealed class VPort
{
    /// <summary>Port number on the faceplate (1-based, 0 = unknown).</summary>
    public int Index { get; set; }
    public string Name { get; set; } = "";
    public string Label { get; set; } = "";
    public bool? Up { get; set; }
    public bool Disabled { get; set; }
    public string Speed { get; set; } = "";
    /// <summary>rj45, sfp, sfp+ … ("" = unknown)</summary>
    public string Media { get; set; } = "";
    public string Poe { get; set; } = "";
    public int Pvid { get; set; }
    public List<int> Tagged { get; set; } = new();
    public bool Trunk { get; set; }
    public bool IsUplink { get; set; }
    /// <summary>LLDP/CDP neighbour seen on the port ("sw2 Gi1/0/1").</summary>
    public string Neighbor { get; set; } = "";
    public string NeighborPort { get; set; } = "";
    public List<VClient> Clients { get; set; } = new();
}

public sealed class VClient
{
    public string Mac { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Name { get; set; } = "";
    public string Vlan { get; set; } = "";
}

public sealed class VVlan
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public string Subnet { get; set; } = "";
    public string Gateway { get; set; } = "";
    public bool Dhcp { get; set; }
}
