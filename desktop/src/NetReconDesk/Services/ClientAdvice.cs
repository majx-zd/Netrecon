using System;
using System.Collections.Generic;
using System.Linq;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>What to do about each finding in one sentence a customer understands. The engine's own fix text is written for
/// the technician (commands, menu paths). Keys are the rule ids of engine/src/audit.cpp; add a line here for a new rule.</summary>
public static class ClientAdvice
{
    private static readonly Dictionary<string, string> Actions = new()
    {
        ["smb1"] = "Turn off the outdated file-sharing protocol SMBv1 on the affected devices.",
        ["smb_signing"] = "Require signed file-sharing connections (SMB signing) on the affected computers and servers.",
        ["smb_signing_dc"] = "Require signed file-sharing connections (SMB signing) on the domain controllers.",
        ["smb_eol"] = "Upgrade or replace computers whose Windows version no longer gets security updates, or isolate them.",
        ["smb_workstation"] = "Block incoming file sharing on normal workstations with the Windows firewall.",
        ["rdp_nla"] = "Require sign-in before a Remote Desktop session opens (Network Level Authentication).",
        ["rdp_legacy"] = "Allow only encrypted (TLS) Remote Desktop connections.",
        ["rdp_open"] = "Limit Remote Desktop to the administrators' computers.",
        ["vnc_noauth"] = "Set a password on the VNC remote control, or remove it.",
        ["vnc_open"] = "Limit VNC remote control to administrators, or replace it with an encrypted tool.",
        ["telnet"] = "Turn off Telnet and use an encrypted connection (SSH or HTTPS) instead.",
        ["telnet_netdev"] = "Turn off Telnet on routers and switches and manage them over SSH only.",
        ["ftp_anon"] = "Turn off FTP access without a password.",
        ["ftp_open"] = "Turn off FTP where it is not needed and use an encrypted file transfer where it is.",
        ["rservices"] = "Turn off the obsolete remote login services (rexec, rlogin, rsh).",
        ["redis_noauth"] = "Protect the Redis database with a password and close it to the network.",
        ["memcached_noauth"] = "Close the Memcached service to the network.",
        ["es_noauth"] = "Turn on sign-in for the Elasticsearch / OpenSearch server and limit who can reach it.",
        ["docker_api"] = "Close the open Docker control port or protect it with certificates.",
        ["kubelet"] = "Turn off anonymous access to the Kubernetes node service and limit who can reach it.",
        ["mongo_open"] = "Check that the MongoDB database requires a sign-in and limit who can reach it.",
        ["db_exposed"] = "Allow only the application servers and administrators to reach the database servers.",
        ["smart_install"] = "Turn off Smart Install on the Cisco switches.",
        ["rpcbind"] = "Limit the RPC / NFS services to the computers that need them.",
        ["snmp_default"] = "Replace the default SNMP password (\"public\" / \"private\") or turn SNMP off.",
        ["http_admin"] = "Use HTTPS for the devices' administration pages and turn plain HTTP off.",
        ["basic_auth_http"] = "Put the web pages that ask for a password behind HTTPS.",
        ["bmc_exposed"] = "Move the servers' remote management ports to a separate management network.",
        ["hypervisor_exposed"] = "Move the management of the virtual machine hosts to a separate management network.",
        ["upnp_igd"] = "Turn off automatic port forwarding (UPnP) on the router.",
        ["tls_legacy"] = "Update the affected devices and allow only current encryption (TLS 1.2 or newer).",
        ["cert_expired"] = "Renew the expired certificates.",
        ["cert_weak"] = "Replace the weak certificates with current ones.",
        ["cert_self_signed"] = "Optional: use certificates from an internal certificate authority for the administration pages.",
        ["ros_winbox_cve"] = "Update the MikroTik router at once, then change all its passwords and check it for unknown changes.",
        ["ros_old"] = "Update the MikroTik routers to a supported RouterOS version.",
        ["ros_v6"] = "Plan the upgrade of the MikroTik devices to RouterOS 7.",
        ["ios_old"] = "Update the Cisco devices to a supported software version, or replace them.",
        ["ssh_old"] = "Update the affected systems, their remote access software is many years old.",
        ["ssh_regresshion"] = "Install the current system updates on the affected servers.",
        ["web_old"] = "Update the web server software on the affected systems.",
        ["web_eol"] = "Move the affected web servers to a supported version.",
        ["camera_vendor"] = "Put the cameras and recorders in their own network without internet access and update their firmware.",
        ["rtsp_open"] = "Require a password for the camera video streams.",
        ["iot_flat"] = "Move smart TVs and other smart devices to a separate network.",
        ["printer_raw"] = "Let the printers accept jobs from the print server only and set an administrator password.",
        ["dhcp_rogue"] = "Find the additional DHCP server and remove it, if it is not intended.",
        ["dtp"] = "Set the switch ports for users to fixed access mode.",
        ["vlan_leak"] = "Correct the switch port settings, so a wall socket carries one network only.",
        ["vlan1"] = "Create separate networks (VLANs) and stop using the default VLAN 1 for users.",
        ["cdp_lldp"] = "Stop the switches from announcing their details on user ports.",
        ["llmnr"] = "Turn off the outdated Windows name lookups by broadcast (LLMNR / NetBIOS), after checking what still needs them.",
        ["routing_hellos"] = "Stop routing protocol messages on user networks.",
        ["flat_network"] = "Divide the network into separate areas (VLANs) for servers, users, cameras and guests.",
        ["mgmt_user_lan"] = "Move the management of switches and access points to a separate management network.",
        ["egress_smb"] = "Block outgoing Windows file sharing to the internet on the firewall.",
        ["egress_smtp"] = "Allow outgoing mail (port 25) only from the mail server.",
        ["egress_any"] = "Allow only the outgoing internet connections the business needs.",
        ["egress_misc"] = "Block the risky outgoing connections on the firewall.",
        ["dns_bypass"] = "Let computers use only the company's own DNS servers.",
        ["axfr"] = "Turn off DNS zone transfers to unknown computers.",
        ["wifi_open"] = "Protect the open Wi-Fi with WPA2 or WPA3, or keep it as a separate guest network.",
        ["wifi_wep"] = "Replace the broken Wi-Fi encryption WEP with WPA2 or WPA3 at once.",
        ["wifi_tkip"] = "Switch the Wi-Fi to WPA2-AES or WPA3.",
        ["wifi_psk"] = "Use a long Wi-Fi password and change it when staff leave.",
        ["ip_conflict"] = "Find out why two devices answer on the same IP address and correct it.",
        ["tr069"] = "Close the provider's remote management port (TR-069) towards the internal network.",
        ["pptp"] = "Replace the outdated PPTP VPN with a current one.",
        ["apipa"] = "Check why some devices get no address from the DHCP server.",
    };

    /// <summary>The scan's general findings carry no rule id and often repeat what the audit says under another title.</summary>
    private static readonly (string Title, string[] Ids)[] Summary =
    {
        ("Multiple DHCP servers", new[] { "dhcp_rogue" }), ("DTP active", new[] { "dtp" }), ("802.1Q tagged", new[] { "vlan_leak" }),
        ("Switch discovery protocols", new[] { "cdp_lldp" }), ("LLMNR", new[] { "llmnr" }), ("Telnet open", new[] { "telnet", "telnet_netdev" }),
        ("FTP open", new[] { "ftp_open", "ftp_anon" }), ("VNC open", new[] { "vnc_open", "vnc_noauth" }), ("RDP open", new[] { "rdp_open", "rdp_nla", "rdp_legacy" }),
        ("TR-069", new[] { "tr069" }), ("PPTP", new[] { "pptp" }), ("SNMP with default", new[] { "snmp_default" }),
        ("IP address conflicts", new[] { "ip_conflict" }), ("Out-of-band", new[] { "bmc_exposed" }), ("Management web UI", new[] { "http_admin" }), ("APIPA", new[] { "apipa" }),
    };

    /// <summary>The rule ids a finding stands for: its own, or the ones that say the same.</summary>
    public static string[] Ids(Finding f)
    {
        if (f.Id.Length > 0) return new[] { f.Id };
        if (f.Title.Contains("routing hellos", StringComparison.OrdinalIgnoreCase)) return new[] { "routing_hellos" };
        return Summary.FirstOrDefault(s => f.Title.StartsWith(s.Title, StringComparison.OrdinalIgnoreCase)).Ids ?? Array.Empty<string>();
    }

    public static string For(Finding f) =>
        Ids(f).Select(i => Actions.GetValueOrDefault(i, "")).FirstOrDefault(a => a.Length > 0) ?? "";
}
