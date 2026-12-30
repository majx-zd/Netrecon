// Security audit: safe unauthenticated probes + rule catalogue (why / how to fix) + scoring
#include "netrecon.h"
#include <cmath>
#include <regex>

const vector<int> AUDIT_PORTS = {111, 512, 513, 514, 2375, 2376, 4786, 6379, 9200, 10250, 11211, 27017};

// ------------------------------------------------------------------ rule catalogue
struct Rule { const char* id; const char* sev; const char* cat; const char* title; const char* why; const char* fix; };

static const Rule RULES[] = {
// ---- Windows / SMB
{"smb1", "high", "Windows / file sharing", "SMBv1 is enabled",
 "SMBv1 is the 1990s file-sharing protocol abused by WannaCry and NotPetya (EternalBlue). It has no protection against tampering or downgrade, and Microsoft has deprecated it since 2014. One unpatched or misconfigured SMBv1 host is enough for ransomware to spread across the LAN.",
 "Windows client: PowerShell (admin) `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` and reboot.\nWindows server: `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force`.\nFleet-wide via GPO / Intune.\nSynology: Control Panel > File Services > SMB > Advanced > Minimum SMB protocol = SMB2. QNAP: Control Panel > Win/Mac/NFS > Advanced > Lowest SMB version = SMB 2.1.\nBefore disabling, check old scanners/MFPs using scan-to-folder - update their firmware or switch them to scan-to-email/FTP."},
{"smb_signing", "medium", "Windows / file sharing", "SMB signing is not required",
 "Without mandatory SMB signing an attacker on the same network can relay a user's NTLM login (e.g. with ntlmrelayx after LLMNR poisoning) to this machine and act as that user. If the victim is an admin, the attacker gets admin on this host. This is one of the most common internal pentest paths to domain compromise.",
 "GPO: Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options > 'Microsoft network server: Digitally sign communications (always)' = Enabled (and the same for 'Microsoft network client').\nPowerShell: `Set-SmbServerConfiguration -RequireSecuritySignature $true -Force`.\nWindows 11 24H2 / Server 2025 require it by default. Synology/Samba: SMB advanced settings > 'Server signing' = Force (or `server signing = mandatory`)."},
{"smb_signing_dc", "high", "Windows / file sharing", "Domain controller does not require SMB signing",
 "Domain controllers must always require SMB signing. Otherwise NTLM relay against the DC can give an attacker control of the whole Active Directory domain.",
 "Default Domain Controllers Policy: 'Microsoft network server: Digitally sign communications (always)' = Enabled. Check with `Get-SmbServerConfiguration | fl RequireSecuritySignature` on each DC."},
{"smb_eol", "high", "Outdated software", "End-of-life Windows version (from SMB dialect)",
 "The highest SMB version this host supports points to Windows 7/8/8.1 or Server 2008/2012/2012 R2. These versions no longer get security updates (unless the customer pays for ESU). Every new vulnerability stays open forever.",
 "Upgrade to a supported Windows version (Windows 11 / Server 2022/2025). If that's impossible (machine/lab software), isolate it in its own VLAN with strict firewall rules and no internet access, and document the exception."},
{"smb_workstation", "low", "Windows / file sharing", "File sharing (SMB) reachable on a workstation",
 "Workstations rarely need to accept SMB connections from other PCs. Ransomware and attackers move laterally PC-to-PC with stolen credentials over SMB (admin$, PsExec, WMI).",
 "Windows Defender Firewall via GPO: block inbound TCP 445/139 on clients, and allow only from admin/backup/management hosts. Don't share folders from workstations - use the file server/NAS."},
// ---- remote access
{"rdp_nla", "high", "Remote access", "RDP accepts connections without Network Level Authentication (NLA)",
 "Without NLA anyone can reach the Windows login screen before authenticating. That exposes the pre-auth attack surface (BlueKeep class bugs) and allows unlimited password guessing and user enumeration.",
 "System Properties > Remote > tick 'Allow connections only from computers running Remote Desktop with Network Level Authentication'.\nGPO: Computer Config > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security > 'Require user authentication for remote connections by using NLA' = Enabled."},
{"rdp_legacy", "medium", "Remote access", "RDP allows legacy (non-TLS) RDP security",
 "Classic RDP security uses weak RC4 encryption and offers no server authentication, so the session can be intercepted (man-in-the-middle).",
 "GPO: ...Remote Desktop Session Host > Security > 'Require use of specific security layer for remote (RDP) connections' = SSL, and 'Set client connection encryption level' = High."},
{"rdp_open", "low", "Remote access", "RDP reachable from this network segment",
 "RDP is a favourite target for password spraying and lateral movement. It should only be reachable from admin workstations or a jump host, never from the internet.",
 "Restrict TCP 3389 in Windows Firewall to the admin subnet/jump host. Enforce an account lockout policy and MFA (e.g. Duo/Entra) for RDP. Make sure there is NO port-forward of 3389 on the router."},
{"vnc_noauth", "critical", "Remote access", "VNC server without any password",
 "Anyone on the network can watch and fully control this screen. No exploit is needed.",
 "Set a VNC password immediately or uninstall/disable the VNC server. Prefer RDP with NLA or a managed remote tool (RustDesk/AnyDesk/TeamViewer with 2FA)."},
{"vnc_open", "medium", "Remote access", "VNC remote control reachable",
 "Classic VNC passwords are limited to 8 characters and the session is usually unencrypted. It's an easy brute-force target.",
 "Restrict TCP 5900 to admin hosts, use a long password, or replace it with RDP+NLA or a remote tool with 2FA."},
{"telnet", "medium", "Cleartext protocols", "Telnet enabled",
 "Telnet sends usernames, passwords and the whole session in cleartext. Anyone sniffing (ARP spoofing, mirrored port) can capture admin credentials.",
 "MikroTik: `/ip service disable telnet` (also ftp, www, api if unused).\nCisco: `line vty 0 15` > `transport input ssh` (generate RSA keys, `ip ssh version 2`).\nHP/Aruba: `no telnet-server`. Printers/UPS/cameras: disable Telnet in the web UI."},
{"telnet_netdev", "high", "Cleartext protocols", "Telnet enabled on a network device",
 "Admin access to a router/switch over Telnet exposes the device's credentials in cleartext. Whoever gets them controls the network: VLANs, firewall, traffic mirroring.",
 "Disable Telnet and use SSH only: MikroTik `/ip service disable telnet`, Cisco `transport input ssh` on vty lines, restrict management to an admin subnet (`/ip service set ssh address=10.x.x.0/24`)."},
{"ftp_anon", "high", "Exposed services", "Anonymous FTP login allowed",
 "Anyone can log in without a password and list, download or possibly upload files.",
 "Disable anonymous FTP in the server/NAS/printer settings. If FTP is needed at all, use SFTP/FTPS with individual accounts."},
{"ftp_open", "low", "Cleartext protocols", "FTP service (cleartext credentials)",
 "FTP sends passwords in cleartext and is often forgotten on NAS boxes and printers.",
 "Disable FTP if unused. Otherwise prefer SFTP or FTPS (explicit TLS) and restrict who can connect."},
{"rservices", "high", "Cleartext protocols", "Legacy r-services (rexec/rlogin/rsh) open",
 "The r-services use host-based trust and cleartext passwords. They are trivial to abuse and obsolete for decades.",
 "Disable rexec/rlogin/rsh (inetd/xinetd) and use SSH."},
// ---- exposed services / databases
{"redis_noauth", "critical", "Exposed services", "Redis without authentication",
 "An open Redis lets anyone read/write all data. It's also a well-known path to remote code execution (writing SSH keys/cron jobs or loading modules).",
 "Bind Redis to localhost or the app network only (`bind 127.0.0.1`), set `requirepass`/ACL users, keep `protected-mode yes`, and firewall TCP 6379."},
{"memcached_noauth", "high", "Exposed services", "Memcached reachable without authentication",
 "Cached application data (sessions, tokens) can be read and changed. UDP memcached is also abused for DDoS amplification.",
 "Bind to localhost (`-l 127.0.0.1`), disable UDP (`-U 0`), firewall TCP/UDP 11211."},
{"es_noauth", "high", "Exposed services", "Elasticsearch/OpenSearch without authentication",
 "All indexed data can be read and deleted by anyone on the network. Open Elasticsearch is one of the most common sources of data leaks.",
 "Enable security (`xpack.security.enabled: true`) with users/TLS, bind to an internal interface, firewall TCP 9200/9300."},
{"docker_api", "critical", "Exposed services", "Docker API open without TLS",
 "The Docker remote API on 2375 gives full root on the host to anyone who can reach it (start a privileged container that mounts the host filesystem).",
 "Disable the TCP socket (remove `-H tcp://0.0.0.0:2375`) or use 2376 with mutual TLS. Manage via SSH (`docker -H ssh://`)."},
{"kubelet", "high", "Exposed services", "Kubernetes kubelet API reachable",
 "A misconfigured kubelet (anonymous auth) allows command execution in any pod on the node.",
 "Make sure `--anonymous-auth=false` and `--authorization-mode=Webhook` are set, and firewall 10250 to the control plane only."},
{"mongo_open", "medium", "Exposed services", "MongoDB reachable from this network",
 "Older or misconfigured MongoDB instances run without authentication. Check that auth is enabled.",
 "Enable `security.authorization: enabled`, bind to internal IPs only, firewall TCP 27017."},
{"db_exposed", "medium", "Exposed services", "Database server reachable from the user network",
 "Databases (MSSQL, MySQL, PostgreSQL, Oracle) should only be reachable from application servers. Direct access from the user LAN invites brute-force attacks and exploitation of unpatched DB engines.",
 "Firewall the DB port to the application servers/admin hosts only. Use strong unique passwords, disable 'sa'/'root' remote login, keep the DB engine patched."},
{"smart_install", "critical", "Outdated software", "Cisco Smart Install (TCP 4786) enabled",
 "Smart Install has no authentication. Anyone can download/replace the switch configuration or firmware (CVE-2018-0171, actively exploited).",
 "On the switch: `no vstack` (and save). Verify with `show vstack config`."},
{"rpcbind", "low", "Exposed services", "RPC portmapper (111) reachable",
 "Portmapper reveals NFS/RPC services and has been used for DDoS reflection. NFS exports may be readable without authentication.",
 "Firewall TCP/UDP 111 and 2049 to the hosts that need NFS. Check `/etc/exports` for overly broad exports (`*` or whole subnets with rw)."},
// ---- SNMP / management
{"snmp_default", "high", "Management", "SNMP answers to a default community (public/private)",
 "Default SNMP communities leak the full device inventory: interfaces, ARP/MAC tables, routes, sometimes configs and usernames. With 'private' (or a write community) the device can be reconfigured.",
 "Change the community to a long random string and restrict SNMP to the monitoring server's IP, or better, use SNMPv3 (authPriv).\nMikroTik: `/snmp community set [find default=yes] name=<random> addresses=<nms-ip>/32`.\nCisco: `snmp-server community <random> RO <acl>`."},
{"http_admin", "medium", "Management", "Admin web interface only over plain HTTP",
 "Logging in over HTTP sends the admin password in cleartext over the LAN.",
 "Enable HTTPS on the device and disable HTTP (or redirect).\nMikroTik: `/ip service disable www`, then use `www-ssl` with a certificate, or Winbox/SSH.\nPrinters/UPS/switches: enable HTTPS in the web UI and update the firmware."},
{"basic_auth_http", "medium", "Management", "HTTP Basic authentication over unencrypted HTTP",
 "Basic auth sends the username:password base64-encoded (= cleartext) with every request.",
 "Use HTTPS for this interface, or put it behind a reverse proxy with TLS."},
{"bmc_exposed", "high", "Management", "Server out-of-band management (iLO/iDRAC/IPMI) on the user network",
 "BMCs give full hardware-level control (power, console, virtual media) and have had critical vulnerabilities (e.g. iLO4 auth bypass, IPMI hash disclosure). They're often left with old firmware and default passwords.",
 "Move BMC ports to a dedicated management VLAN reachable only from admin hosts. Update the BMC firmware, change default credentials, disable IPMI-over-LAN if unused."},
{"hypervisor_exposed", "medium", "Management", "Hypervisor management reachable from the user network",
 "Whoever compromises the Proxmox/ESXi management interface owns every VM on the host. Ransomware groups specifically target ESXi.",
 "Put hypervisor management in a management VLAN, enable 2FA (Proxmox: TOTP/WebAuthn), keep it patched, and never expose 8006/443 to the internet."},
{"upnp_igd", "medium", "Firewall / perimeter", "UPnP port forwarding enabled on the router",
 "With UPnP IGD any device or malware inside can open inbound port forwards from the internet without the admin noticing (used by botnets and compromised IoT).",
 "Disable UPnP on the gateway (MikroTik: `/ip upnp set enabled=no`). Create the few needed port forwards manually."},
// ---- TLS
{"tls_legacy", "medium", "Encryption", "Accepts outdated TLS 1.0 / 1.1",
 "TLS 1.0/1.1 are deprecated (RFC 8996) and have known weaknesses. Supporting them usually also means old firmware.",
 "Update firmware and set the minimum TLS version to 1.2 in the device/web server settings. IIS: use IISCrypto or the registry SCHANNEL keys to disable TLS 1.0/1.1."},
{"cert_expired", "medium", "Encryption", "Expired TLS certificate",
 "An expired certificate trains users to click through browser warnings, and then a real man-in-the-middle won't be noticed.",
 "Renew the certificate (internal CA or Let's Encrypt via DNS challenge) and set a renewal reminder or automation."},
{"cert_weak", "medium", "Encryption", "Weak TLS certificate (RSA < 2048 bit or SHA-1 signature)",
 "Short keys and SHA-1 signatures are considered breakable and are rejected by modern browsers.",
 "Generate a new key (RSA 2048+/ECDSA P-256) and a SHA-256 certificate. Often this needs a firmware update first."},
{"cert_self_signed", "info", "Encryption", "Self-signed certificate on admin interface",
 "Normal for appliances, but every login shows a warning, so users learn to ignore certificate warnings.",
 "Optional: issue certificates from an internal CA (AD CS or a small step-ca) and import the root into the clients via GPO."},
// ---- outdated
{"ros_winbox_cve", "critical", "Outdated software", "MikroTik RouterOS vulnerable to the Winbox credential leak (CVE-2018-14847)",
 "RouterOS before 6.42.1 lets anyone who can reach Winbox (8291) read the user database and passwords. Hundreds of thousands of routers were hijacked this way.",
 "Upgrade RouterOS immediately (System > Packages > Check for updates, channel long-term/stable), then CHANGE ALL router passwords and check `/system scheduler`, `/system script`, `/ip socks`, `/user` for backdoors. Restrict Winbox with `/ip service set winbox address=<admin subnet>`."},
{"ros_old", "high", "Outdated software", "Outdated MikroTik RouterOS 6.x",
 "This RouterOS 6 version misses many years of security fixes.",
 "Upgrade to the latest long-term v6 at minimum, preferably RouterOS 7 stable (test the config: export it first with `/export file=backup`). Also upgrade the RouterBOARD firmware (`/system routerboard upgrade`)."},
{"ros_v6", "medium", "Outdated software", "MikroTik still on RouterOS v6 (maintenance only)",
 "RouterOS v6 only receives critical fixes. New hardening features and most fixes only go into v7.",
 "Plan an upgrade to RouterOS 7 (long-term or stable channel) with a config export/backup first."},
{"ios_old", "high", "Outdated software", "Cisco IOS 12.x (end of life)",
 "IOS 12.x is many years past end-of-support with numerous published vulnerabilities.",
 "Upgrade to a supported IOS/IOS-XE release for that platform or replace the switch. Check Cisco PSIRT for the running version."},
{"ssh_old", "high", "Outdated software", "Very old OpenSSH version",
 "This OpenSSH version is many years old (pre 7.4) and indicates an unmaintained system.",
 "Update the OS/firmware. If it's an appliance, check the vendor for firmware updates or plan a replacement."},
{"ssh_regresshion", "medium", "Outdated software", "OpenSSH version in the regreSSHion range (CVE-2024-6387) - verify patch",
 "OpenSSH 8.5p1-9.7p1 on glibc Linux had a remote unauthenticated code execution bug. Distributions back-ported the fix without changing the version string, so verify it.",
 "Install current OS updates (`apt upgrade` / `dnf update`) and confirm the openssh-server package contains the CVE-2024-6387 fix. As a mitigation: `LoginGraceTime 0` in sshd_config."},
{"web_old", "medium", "Outdated software", "Outdated web server / framework version",
 "The server banner shows an old version with known vulnerabilities, and also tells attackers exactly what to target.",
 "Update the web server/application. Hide version banners (Apache `ServerTokens Prod`, nginx `server_tokens off`, PHP `expose_php = Off`)."},
{"web_eol", "high", "Outdated software", "End-of-life web server / OS (e.g. IIS <= 8.5, Apache 2.2, PHP 5)",
 "This version no longer gets security fixes (IIS 8.5 or older = Windows Server 2012 R2 or older).",
 "Migrate to a supported OS/web stack. Until then, restrict access to the server to the users who need it."},
// ---- device classes
{"camera_vendor", "medium", "Cameras / IoT", "IP camera / NVR on the shared network",
 "Cameras and NVRs (especially Hikvision, Dahua and white-label clones) have a long history of critical remote vulnerabilities and default passwords. They're rarely updated and make ideal footholds.",
 "Put cameras/NVR in a separate VLAN with no internet access (unless the vendor cloud is required) and allow only the NVR/VMS to talk to them. Update the firmware, change default passwords, disable P2P/cloud features you don't use."},
{"rtsp_open", "low", "Cameras / IoT", "Camera video stream (RTSP) reachable",
 "Unless RTSP authentication is enforced, anyone on the network can watch the stream.",
 "Enable RTSP authentication and restrict access to the NVR/VMS."},
{"iot_flat", "low", "Cameras / IoT", "IoT / media device on the shared network",
 "Smart TVs, casting devices, smart plugs, etc. get few updates and often phone home. On the same network as PCs and servers they increase the attack surface.",
 "Move IoT/media devices to a separate IoT/guest VLAN with client isolation; allow only what's needed (e.g. mDNS reflector for casting)."},
{"printer_raw", "low", "Printers", "Raw printing port (9100/JetDirect) open",
 "Anyone can print to the device without authentication, and PJL/PostScript commands over 9100 can read settings or abuse the printer (PRET-style attacks).",
 "Restrict printing to the print server (Windows print server/IP filter on the printer) and update the firmware. Set an admin password on the printer web UI."},
};

static const Rule* rule(const string& id) {
    for (auto& r : RULES) if (id == r.id) return &r;
    return nullptr;
}

static Json issue(const string& id, const string& evidence, const char* sev_override = nullptr) {
    const Rule* r = rule(id);
    Json j = Json::obj();
    if (!r) { j["id"] = id; j["severity"] = "info"; j["title"] = id; j["evidence"] = evidence; return j; }
    j["id"] = id;
    j["severity"] = sev_override ? sev_override : r->sev;
    j["category"] = r->cat;
    j["title"] = r->title;
    j["why"] = r->why;
    j["fix"] = r->fix;
    j["evidence"] = evidence;
    return j;
}

// network-level issues (not tied to one host) - defined inline with their texts
static Json net_issue(const string& id, const string& sev, const string& cat, const string& title, const string& why,
                      const string& fix, const string& evidence) {
    Json j = Json::obj();
    j["id"] = id; j["severity"] = sev; j["category"] = cat; j["title"] = title; j["why"] = why; j["fix"] = fix; j["evidence"] = evidence;
    return j;
}

// ------------------------------------------------------------------ probe helpers (portable)
// connect, optionally read a banner, send data, read the answer. Stops early when a complete
// NetBIOS/TPKT frame or a complete text line-protocol reply has arrived, or the peer closes.
static string tcp_xchg(ip4 ip, int port, const string& data, int timeout_ms, bool read_banner_first = false, size_t want = 4096) {
    SOCKET s = tcp_connect(ipstr(ip), port, 2500);
    if (s == INVALID_SOCKET) return "";
    sock_timeout(s, timeout_ms);
    string out;
    char buf[4096];
    if (read_banner_first) {
        int n = recv(s, buf, sizeof buf, 0);
        if (n > 0) out.append(buf, n);
    }
    if (!data.empty()) send(s, data.data(), (int)data.size(), 0);
    size_t base = out.size();
    while (out.size() < want) {
        int n = recv(s, buf, sizeof buf, 0);
        if (n <= 0) break;
        out.append(buf, n);
        string r = out.substr(base);
        uint8_t f = (uint8_t)r[0];
        if (r.size() >= 4 && f == 0x00) {  // NetBIOS session
            size_t L = ((uint8_t)r[1] << 16) | ((uint8_t)r[2] << 8) | (uint8_t)r[3];
            if (r.size() >= L + 4) break;
        } else if (r.size() >= 4 && f == 0x03 && (uint8_t)r[1] == 0) {  // TPKT
            size_t L = ((uint8_t)r[2] << 8) | (uint8_t)r[3];
            if (r.size() >= L) break;
        } else if ((f == '+' || f == '-') && ends_with(r, "\r\n")) break;  // redis
        else if (ends_with(r, "END\r\n") || starts_with(r, "ERROR")) break;  // memcached
    }
    NR_CLOSE(s);
    return out;
}

static string nbss(const string& smb) {  // NetBIOS session service framing
    string o(4, '\0');
    o[1] = (char)(smb.size() >> 16); o[2] = (char)(smb.size() >> 8); o[3] = (char)smb.size();
    return o + smb;
}
static void le16(string& s, int v) { s += (char)(v & 255); s += (char)((v >> 8) & 255); }
static void le32(string& s, uint32_t v) { for (int i = 0; i < 4; i++) s += (char)((v >> (8 * i)) & 255); }
static int rd16(const string& s, size_t o) { return o + 1 < s.size() ? ((uint8_t)s[o] | ((uint8_t)s[o + 1] << 8)) : -1; }

string smb1_negotiate_bytes() {
    string h = string("\xffSMB", 4);
    h += (char)0x72;                     // negotiate
    h += string(4, '\0');                // status
    h += (char)0x18;                     // flags
    le16(h, 0xC853);                     // flags2
    h += string(2, '\0') + string(8, '\0') + string(2, '\0');
    le16(h, 0xFFFF); le16(h, 0xFEFF); le16(h, 0); le16(h, 0);
    string dialect = string("\x02NT LM 0.12\0", 12);
    h += (char)0;                        // word count
    le16(h, (int)dialect.size());
    h += dialect;
    return nbss(h);
}

string smb2_negotiate_bytes() {
    string h = string("\xfeSMB", 4);
    le16(h, 64); le16(h, 0); le32(h, 0); le16(h, 0); le16(h, 1); le32(h, 0); le32(h, 0);
    h += string(8, '\0') + string(4, '\0') + string(4, '\0') + string(8, '\0') + string(16, '\0');
    string b;
    const int dialects[] = {0x0202, 0x0210, 0x0300, 0x0302, 0x0311};
    le16(b, 36); le16(b, 5); le16(b, 1 /*signing enabled*/); le16(b, 0); le32(b, 0);
    for (int i = 0; i < 16; i++) b += (char)(0x40 + i);  // client guid
    size_t ctx_off_pos = b.size();
    le32(b, 0); le16(b, 1); le16(b, 0);                  // NegotiateContextOffset, Count, Reserved2
    for (int d : dialects) le16(b, d);
    while ((64 + b.size()) % 8) b += '\0';
    uint32_t off = (uint32_t)(64 + b.size());
    for (int i = 0; i < 4; i++) b[ctx_off_pos + i] = (char)((off >> (8 * i)) & 255);
    // SMB2_PREAUTH_INTEGRITY_CAPABILITIES: 1 hash (SHA-512), 32-byte salt
    le16(b, 1); le16(b, 38); le32(b, 0);
    le16(b, 1); le16(b, 32); le16(b, 1);
    for (int i = 0; i < 32; i++) b += (char)(i * 7 + 3);
    return nbss(h + b);
}

// True only when the server really picked our SMB1 dialect "NT LM 0.12". A server with SMB1 off may still answer the
// SMB1 negotiate with STATUS_SUCCESS but WordCount=1 and DialectIndex=0xFFFF ("no dialect acceptable") - Samba and
// Synology DSM with "minimum SMB protocol = SMB2" do exactly that. Counting that as SMB1 was a false positive (1.0.5).
bool smb1_negotiate_accepted(const string& r) {
    // NBSS(4) + SMB header(32) + WordCount(1) + DialectIndex(2)
    if (r.size() < 4 + 32 + 3 || (uint8_t)r[0] != 0x00) return false;
    if (r.compare(4, 4, string("\xffSMB", 4)) != 0 || (uint8_t)r[8] != 0x72) return false;
    if (r[9] != 0 || r[10] != 0 || r[11] != 0 || r[12] != 0) return false;   // NT status must be success
    uint8_t wc = (uint8_t)r[36];
    int idx = rd16(r, 37);
    return wc == 17 && idx == 0;   // NT LM 0.12 response has 17 words and selects our only dialect (index 0)
}

static void probe_smb(ip4 ip, Json& p) {
    string r1 = tcp_xchg(ip, 445, smb1_negotiate_bytes(), 2500);
    p["smb1"] = smb1_negotiate_accepted(r1);
    string r2 = tcp_xchg(ip, 445, smb2_negotiate_bytes(), 2500);
    if (r2.size() >= 4 + 64 + 6 && r2.compare(4, 4, string("\xfeSMB", 4)) == 0) {
        size_t body = 4 + 64;
        int secmode = rd16(r2, body + 2), dialect = rd16(r2, body + 4);
        p["smb2"] = true;
        p["smb_signing_required"] = (secmode & 0x02) != 0;
        p["smb_dialect"] = strfmt("%x.%02x", dialect >> 8, dialect & 0xFF);
        p["smb_dialect_raw"] = dialect;
    }
}

string rdp_request_bytes(uint32_t protocols) {
    string neg;
    neg += (char)0x01; neg += (char)0x00; le16(neg, 8); le32(neg, protocols);
    string x224;
    x224 += (char)(6 + neg.size());       // length indicator
    x224 += (char)0xE0; x224 += string(4, '\0'); x224 += (char)0x00;
    x224 += neg;
    string t;
    t += (char)0x03; t += (char)0x00;
    size_t L = 4 + x224.size();
    t += (char)(L >> 8); t += (char)(L & 255);
    return t + x224;
}

// returns: selected protocol (>=0) or -(failure code) or -100 when no/invalid answer
static int rdp_negotiate(ip4 ip, uint32_t protocols) {
    string r = tcp_xchg(ip, 3389, rdp_request_bytes(protocols), 2500);
    if (r.size() < 11 || (uint8_t)r[0] != 0x03 || ((uint8_t)r[5] & 0xF0) != 0xD0) return -100;
    if (r.size() < 19) return 0;  // no negotiation data: old server, standard RDP security
    uint8_t type = (uint8_t)r[11];
    uint32_t val = (uint8_t)r[15] | ((uint8_t)r[16] << 8) | ((uint8_t)r[17] << 16) | ((uint32_t)(uint8_t)r[18] << 24);
    if (type == 0x02) return (int)val;
    if (type == 0x03) return -(int)val;
    return -100;
}

static void probe_rdp(ip4 ip, Json& p) {
    int ssl_only = rdp_negotiate(ip, 0x01);       // TLS without CredSSP
    int legacy = rdp_negotiate(ip, 0x00);         // classic RDP security
    if (ssl_only == -100 && legacy == -100) return;
    p["rdp_ssl_only_result"] = ssl_only;
    p["rdp_legacy_result"] = legacy;
    p["rdp_nla_required"] = ssl_only == -5 || legacy == -5;
    p["rdp_legacy_allowed"] = legacy == 0;
}

static void probe_vnc(ip4 ip, Json& p) {
    SOCKET s = tcp_connect(ipstr(ip), 5900, 2500);
    if (s == INVALID_SOCKET) return;
    sock_timeout(s, 2500);
    char buf[256];
    int n = recv(s, buf, 12, 0);
    if (n == 12 && strncmp(buf, "RFB ", 4) == 0) {
        string ver(buf, 11);
        p["vnc_version"] = ver;
        int minor = atoi(ver.substr(8, 3).c_str());
        string reply = minor >= 7 ? "RFB 003.008\n" : "RFB 003.003\n";
        send(s, reply.data(), (int)reply.size(), 0);
        if (minor >= 7) {
            uint8_t cnt;
            if (recv(s, (char*)&cnt, 1, 0) == 1 && cnt > 0) {
                n = recv(s, buf, cnt, 0);
                Json types = Json::arr();
                bool none = false;
                for (int i = 0; i < n; i++) { types.push((int)(uint8_t)buf[i]); if (buf[i] == 1) none = true; }
                p["vnc_sec_types"] = types;
                p["vnc_noauth"] = none;
            }
        } else {
            uint8_t t[4];
            if (recv(s, (char*)t, 4, 0) == 4) p["vnc_noauth"] = be32(t) == 1;
        }
    }
    NR_CLOSE(s);
}

static void probe_ftp(ip4 ip, Json& p) {
    SOCKET s = tcp_connect(ipstr(ip), 21, 2500);
    if (s == INVALID_SOCKET) return;
    sock_timeout(s, 3000);
    auto rd = [&]() { char b[1024]; string all; for (int k = 0; k < 4; k++) { int n = recv(s, b, sizeof b, 0); if (n <= 0) break; all.append(b, n); if (all.size() >= 4 && all[all.size() - 1] == '\n') { auto lines = split(trim(all), '\n'); string last = trim(lines.back()); if (last.size() >= 4 && last[3] == ' ') break; } } return all; };
    string banner = rd();
    if (starts_with(banner, "220")) {
        string u = "USER anonymous\r\n";
        send(s, u.data(), (int)u.size(), 0);
        string r = rd();
        if (starts_with(r, "331")) {
            string pw = "PASS netrecon@example.com\r\n";
            send(s, pw.data(), (int)pw.size(), 0);
            r = rd();
        }
        p["ftp_anonymous"] = starts_with(r, "230");
        string q = "QUIT\r\n";
        send(s, q.data(), (int)q.size(), 0);
    }
    NR_CLOSE(s);
}

static void probe_kv(ip4 ip, const set<int>& ports, Json& p) {
    if (ports.count(6379)) {
        string r = tcp_xchg(ip, 6379, "PING\r\n", 2000, false, 64);
        if (!r.empty()) p["redis"] = starts_with(r, "+PONG") ? "noauth" : starts_with(r, "-NOAUTH") ? "auth" : starts_with(r, "-DENIED") ? "protected" : printable(r).substr(0, 40);
    }
    if (ports.count(11211)) {
        string r = tcp_xchg(ip, 11211, "stats\r\n", 2000, false, 256);
        if (!r.empty()) p["memcached_noauth"] = starts_with(r, "STAT ");
    }
    if (ports.count(9200)) {
        string r = tcp_xchg(ip, 9200, "GET / HTTP/1.0\r\nHost: x\r\n\r\n", 2500, false, 8192);
        if (!r.empty()) p["elastic_noauth"] = r.find("\"cluster_name\"") != string::npos;
    }
    if (ports.count(2375)) {
        string r = tcp_xchg(ip, 2375, "GET /version HTTP/1.0\r\nHost: x\r\n\r\n", 2500, false, 8192);
        if (!r.empty()) p["docker_api"] = r.find("ApiVersion") != string::npos;
    }
}

void audit_probe_hosts(Inventory& inv, ip4 my_ip) {
    vector<ip4> targets;
    {
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        for (auto& kv : inv.hosts) if (kv.first != my_ip && !kv.second.ports.empty()) targets.push_back(kv.first);
    }
    std::atomic<int> done{0};
    parallel_for(targets.size(), 48, [&](size_t i) {
        if (g_stop) return;
        ip4 ip = targets[i];
        set<int> ports;
        {
            std::lock_guard<std::recursive_mutex> lk(inv.mu);
            for (auto& p : inv.hosts[ip].ports) ports.insert(p.first);
        }
        Json p = Json::obj();
        if (ports.count(445)) probe_smb(ip, p);
        if (ports.count(3389)) probe_rdp(ip, p);
        if (ports.count(5900)) probe_vnc(ip, p);
        if (ports.count(21)) probe_ftp(ip, p);
        probe_kv(ip, ports, p);
#ifdef _WIN32
        Json legacy = Json::arr();
        for (int port : ports) if (HTTPS_PORTS.count(port) && tls_legacy_ok(ip, port)) legacy.push(port);
        if (legacy.size()) p["tls_legacy_ports"] = legacy;
#endif
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        for (auto& kv : p.o) inv.hosts[ip].probes[kv.first] = kv.second;
        done++;
    });
    logf('+', "audit probes done on %d hosts", (int)done);
}

// ------------------------------------------------------------------ network-level probes
static bool udp_dns_ok(ip4 server, const string& name) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return false;
    sock_timeout(s, 2000);
    string q = dns_query_bytes(0x5151, {{name, 1}}, true);
    sockaddr_in a = {};
    a.sin_family = AF_INET; a.sin_port = htons(53); a.sin_addr.s_addr = htonl(server);
    sendto(s, q.data(), (int)q.size(), 0, (sockaddr*)&a, sizeof a);
    char buf[1500];
    int n = recv(s, buf, sizeof buf, 0);
    NR_CLOSE(s);
    DnsMsg m;
    return n > 12 && dns_parse((const uint8_t*)buf, n, m) && m.id == 0x5151 && !m.rrs.empty();
}

static int axfr_records(const string& server, const string& zone) {
    SOCKET s = tcp_connect(server, 53, 2500);
    if (s == INVALID_SOCKET) return -1;
    sock_timeout(s, 4000);
    string q = dns_query_bytes(0x4158, {{zone, 252}}, false);
    string framed;
    framed += (char)(q.size() >> 8); framed += (char)(q.size() & 255);
    framed += q;
    send(s, framed.data(), (int)framed.size(), 0);
    uint8_t lb[2];
    int got = 0;
    if (recv(s, (char*)lb, 2, MSG_WAITALL) == 2) {
        size_t L = (lb[0] << 8) | lb[1];
        string msg(L, 0);
        size_t off = 0;
        while (off < L) { int n = recv(s, &msg[off], (int)(L - off), 0); if (n <= 0) break; off += n; }
        DnsMsg m;
        if (off == L && dns_parse((const uint8_t*)msg.data(), L, m) && (m.flags & 0x000F) == 0) got = (int)m.rrs.size();
    }
    NR_CLOSE(s);
    return got;
}

void audit_network_probes(Inventory& inv, const Options& opt) {
    Json np = Json::obj();
    if (!opt.no_internet) {
        // outbound (egress) filtering: portquiz.net answers on every TCP port
        static const int EG[] = {80, 443, 21, 22, 23, 25, 110, 135, 139, 445, 1433, 3306, 3389, 5900, 6667, 8080};
        vector<int> ports(std::begin(EG), std::end(EG));
        vector<int> res(ports.size(), 0);
        parallel_for(ports.size(), 16, [&](size_t i) {
            SOCKET s = tcp_connect("portquiz.net", ports[i], 3000);
            if (s != INVALID_SOCKET) { res[i] = 1; NR_CLOSE(s); }
        });
        Json open = Json::arr(), blocked = Json::arr();
        for (size_t i = 0; i < ports.size(); i++) (res[i] ? open : blocked).push(ports[i]);
        np["egress_baseline"] = res[0] == 1 || res[1] == 1;
        np["egress_open"] = open;
        np["egress_blocked"] = blocked;
        // external DNS directly?
        np["dns_bypass_8888"] = udp_dns_ok((8u << 24) | (8u << 16) | (8u << 8) | 8u, "example.com");
        np["dns_bypass_1111"] = udp_dns_ok((1u << 24) | (1u << 16) | (1u << 8) | 1u, "example.com");
        logf('+', "egress test: open %s", Json(open).dump().c_str());
    }
    // AD zone transfer
    Json ax = Json::obj();
    for (auto& d : inv.ad.o) {
        string srv = d.second.at("dns_server").str();
        int n = axfr_records(srv, d.first);
        ax[d.first] = n;
        if (n > 0) logf('!', "zone transfer of %s allowed by %s (%d records)", d.first.c_str(), srv.c_str(), n);
    }
    np["axfr"] = ax;
#ifdef _WIN32
    if (inv.local.has("wifi_ssid")) {
        Json w = Json::obj();
        string guid = inv.local.at("guid").str();
        if (wifi_security(guid, w)) np["wifi"] = w;
    }
#endif
    inv.security["probes"] = np;
}

// ------------------------------------------------------------------ evaluation
static bool ver_lt(const vector<int>& a, const vector<int>& b) {
    for (size_t i = 0; i < std::max(a.size(), b.size()); i++) {
        int x = i < a.size() ? a[i] : 0, y = i < b.size() ? b[i] : 0;
        if (x != y) return x < y;
    }
    return false;
}
static vector<int> parse_ver(const string& s) {
    vector<int> v;
    for (auto& p : split(s, '.')) v.push_back(atoi(p.c_str()));
    return v;
}

static int sev_w(const string& s) { return s == "critical" ? 40 : s == "high" ? 20 : s == "medium" ? 8 : s == "low" ? 3 : 0; }
static int sev_rank(const string& s) { return s == "critical" ? 0 : s == "high" ? 1 : s == "medium" ? 2 : s == "low" ? 3 : 4; }

static string date_today() {
    time_t t = time(nullptr);
    char b[16];
    strftime(b, sizeof b, "%Y-%m-%d", localtime(&t));
    return b;
}
static string date_plus(int days) {
    time_t t = time(nullptr) + (time_t)days * 86400;
    char b[16];
    strftime(b, sizeof b, "%Y-%m-%d", localtime(&t));
    return b;
}

static void eval_host(Host& h, Inventory& inv, const set<string>& gateways) {
    Json& A = h.audit;
    A = Json::arr();
    auto add = [&](const string& id, const string& ev, const char* sev = nullptr) {
        for (auto& x : A.a) if (x.at("id").str() == id) { x["evidence"] = x.at("evidence").str() + "; " + ev; return; }
        A.push(issue(id, ev, sev));
    };
    const Json& P = h.probes;
    auto has = [&](int p) { return h.ports.count(p) > 0; };
    bool netdev = h.type == "router" || h.type == "switch" || h.type == "firewall" || h.type == "access-point";
    bool win = h.type == "windows" || h.type == "windows-server" || h.type == "domain-controller";
    bool dc = h.type == "domain-controller";
    if (h.info.has("this_scanner")) return;

    // SMB
    if (P.at("smb1").truthy()) add("smb1", "server accepted the SMB1 dialect 'NT LM 0.12' on 445 (full SMB1 negotiate response)");
    if (P.has("smb_signing_required") && !P.at("smb_signing_required").truthy())
        add(dc ? "smb_signing_dc" : "smb_signing", "SMB2 negotiate: SecurityMode = signing enabled but NOT required (dialect " + P.at("smb_dialect").str() + ")");
    if (win && P.has("smb_dialect_raw")) {
        int d = (int)P.at("smb_dialect_raw").num();
        const char* os = d == 0x0202 ? "Windows Vista / Server 2008" : d == 0x0210 ? "Windows 7 / Server 2008 R2" : d == 0x0300 ? "Windows 8 / Server 2012" :
                         d == 0x0302 ? "Windows 8.1 / Server 2012 R2" : nullptr;
        if (os) add("smb_eol", strfmt("highest SMB dialect %s => %s", P.at("smb_dialect").str().c_str(), os));
    }
    if (h.type == "windows" && has(445)) add("smb_workstation", "TCP 445 open");
    // RDP
    if (P.has("rdp_nla_required")) {
        if (!P.at("rdp_nla_required").truthy())
            add("rdp_nla", strfmt("RDP negotiation: TLS-only request result %lld, legacy request result %lld (NLA not enforced)",
                                  P.at("rdp_ssl_only_result").num(), P.at("rdp_legacy_result").num()));
        if (P.at("rdp_legacy_allowed").truthy()) add("rdp_legacy", "server accepted PROTOCOL_RDP (no TLS)");
    }
    if (has(3389)) add("rdp_open", "TCP 3389 open");
    // VNC / FTP / telnet / r-services
    if (has(5900)) {
        if (P.at("vnc_noauth").truthy()) add("vnc_noauth", "RFB security type 1 (None) offered - " + P.at("vnc_version").str());
        else add("vnc_open", "TCP 5900 open " + P.at("vnc_version").str());
    }
    if (has(21)) {
        if (P.at("ftp_anonymous").truthy()) add("ftp_anon", "USER anonymous -> 230 login successful");
        else add("ftp_open", "TCP 21 open " + (h.ports[21].count("banner") ? h.ports[21]["banner"] : string()));
    }
    if (has(23)) add(netdev ? "telnet_netdev" : "telnet", "TCP 23 open " + (h.ports[23].count("banner") ? h.ports[23]["banner"].substr(0, 60) : string()));
    // r-services: rlogin (513) and rsh (514) are unmistakable legacy r-services. Port 512 (rexec) alone
    // is NOT enough: Synology's own web-terminal daemon (termd) listens on 512 bound to 127.0.0.1, which
    // is a frequent false positive. Only raise the finding when an actual rlogin/rsh port is open, and
    // list exactly which r-service ports were seen.
    {
        vector<string> rs;
        if (has(512)) rs.push_back("512/exec");
        if (has(513)) rs.push_back("513/login");
        if (has(514)) rs.push_back("514/shell");
        if (has(513) || has(514)) add("rservices", "TCP " + join(rs, ", ") + " open");
    }
    // exposed services
    string redis = P.at("redis").str();
    if (redis == "noauth") add("redis_noauth", "PING -> +PONG without AUTH");
    if (P.at("memcached_noauth").truthy()) add("memcached_noauth", "'stats' answered without auth");
    if (P.at("elastic_noauth").truthy()) add("es_noauth", "GET / on 9200 returned cluster info without auth");
    if (P.at("docker_api").truthy()) add("docker_api", "GET /version on 2375 answered");
    if (has(10250)) add("kubelet", "TCP 10250 open");
    if (has(27017)) add("mongo_open", "TCP 27017 open");
    vector<string> dbs;
    for (int p : {1433, 3306, 5432, 1521}) if (has(p)) dbs.push_back(std::to_string(p) + "/" + port_name(p));
    if (!dbs.empty()) add("db_exposed", "open: " + join(dbs, ", "));
    if (has(4786)) add("smart_install", "TCP 4786 open (Cisco Smart Install)");
    if (has(111)) add("rpcbind", "TCP 111 open");
    // SNMP
    string comm = h.snmp.at("community").str();
    if (comm == "public" || comm == "private") add("snmp_default", "SNMP v2c GET answered with community '" + comm + "'");
    // web / TLS
    bool tls_any = false;
    for (auto& p : h.ports) if (HTTPS_PORTS.count(p.first)) tls_any = true;
    bool admin_dev = netdev || h.type == "nas" || h.type == "printer" || h.type == "ups/pdu" || h.type == "camera/nvr" || h.type == "bmc/oob" || h.type == "voip";
    for (auto& pp : h.ports) {
        int port = pp.first;
        auto& m = pp.second;
        auto get = [&](const char* k) { auto it = m.find(k); return it == m.end() ? string() : it->second; };
        bool http = !HTTPS_PORTS.count(port) && (get("status").size() || get("title").size() || get("server").size());
        string loc = lower(get("location"));
        bool redirects_https = starts_with(loc, "https://");
        if (http && admin_dev && !tls_any && !redirects_https && (port == 80 || port == 8080 || port == 81 || port == 8000 || port == 5000))
            add("http_admin", strfmt("port %d: %s", port, (get("title").empty() ? get("server") : get("title")).c_str()));
        if (http && lower(get("www-authenticate")).find("basic") != string::npos)
            add("basic_auth_http", strfmt("port %d: WWW-Authenticate %s", port, get("www-authenticate").substr(0, 60).c_str()));
        if (HTTPS_PORTS.count(port)) {
            string exp = get("cert_expires");
            if (!exp.empty() && exp < date_today()) add("cert_expired", strfmt("port %d: certificate expired %s (%s)", port, exp.c_str(), get("cert").c_str()));
            int bits = atoi(get("cert_bits").c_str());
            string kalg = get("cert_keyalg"), sig = get("cert_sigalg");
            bool rsa = kalg.empty() || kalg == "1.2.840.113549.1.1.1";
            if ((rsa && bits && bits < 2048) || sig == "1.2.840.113549.1.1.5" || sig == "1.2.840.113549.1.1.4")
                add("cert_weak", strfmt("port %d: %d-bit key, signature %s", port, bits,
                                        sig == "1.2.840.113549.1.1.5" ? "SHA-1" : sig == "1.2.840.113549.1.1.4" ? "MD5" : "ok"));
            if (get("cert_self_signed") == "1" && admin_dev) add("cert_self_signed", strfmt("port %d: %s", port, get("cert").c_str()));
        }
        // versions in banners
        string server = get("server") + " " + get("x-powered-by");
        std::smatch mm;
        static const std::regex iis("Microsoft-IIS/(\\d+)\\.(\\d+)"), ap("Apache/(2\\.[0-4])\\.(\\d+)"), ngx("nginx/1\\.(\\d+)"), php("PHP/(\\d+)\\.(\\d+)");
        if (std::regex_search(server, mm, iis) && (atoi(mm[1].str().c_str()) < 8 || (mm[1] == "8" && atoi(mm[2].str().c_str()) <= 5)))
            add("web_eol", strfmt("port %d: %s", port, mm[0].str().c_str()));
        if (std::regex_search(server, mm, ap)) {
            if (mm[1] == "2.2" || mm[1] == "2.0") add("web_eol", strfmt("port %d: Apache %s.%s", port, mm[1].str().c_str(), mm[2].str().c_str()));
            else if (mm[1] == "2.4" && atoi(mm[2].str().c_str()) < 58) add("web_old", strfmt("port %d: Apache 2.4.%s", port, mm[2].str().c_str()));
        }
        if (std::regex_search(server, mm, ngx) && atoi(mm[1].str().c_str()) < 20) add("web_old", strfmt("port %d: %s", port, mm[0].str().c_str()));
        if (std::regex_search(server, mm, php)) {
            int maj = atoi(mm[1].str().c_str()), mn = atoi(mm[2].str().c_str());
            if (maj < 7) add("web_eol", strfmt("port %d: PHP %d.%d", port, maj, mn));
            else if (maj == 7 || (maj == 8 && mn < 1)) add("web_old", strfmt("port %d: PHP %d.%d (end of life)", port, maj, mn));
        }
        string banner = get("banner");
        static const std::regex ossh("OpenSSH[_-](\\d+)\\.(\\d+)(p\\d+)?");
        if (std::regex_search(banner, mm, ossh)) {
            vector<int> v = {atoi(mm[1].str().c_str()), atoi(mm[2].str().c_str())};
            if (ver_lt(v, {7, 4})) add("ssh_old", banner.substr(0, 60));
            else if (!ver_lt(v, {8, 5}) && ver_lt(v, {9, 8}) && h.os.find("Windows") == string::npos) add("ssh_regresshion", banner.substr(0, 60));
        }
    }
    {
        Json tl = P.at("tls_legacy_ports");
        if (tl.size()) { vector<string> v; for (auto& x : tl.a) v.push_back(x.str()); add("tls_legacy", "TLS 1.0/1.1 handshake accepted on port(s) " + join(v, ", ")); }
    }
    // RouterOS / IOS versions (from LLDP/CDP descriptions or SNMP)
    string desc = h.snmp.at("sysDescr").str();
    for (auto* m : {&inv.lldp, &inv.cdp})
        for (auto& kv : *m)
            for (auto& ip : kv.second.at("mgmt_ip").a)
                if (ip.s == h.ip) desc += " " + kv.second.at("sys_desc").str() + " " + kv.second.at("software").str();
    {
        std::smatch mm;
        static const std::regex ros("RouterOS (\\d+\\.\\d+(?:\\.\\d+)?)"), ios("IOS.*Version (\\d+)\\.(\\d+)");
        if (std::regex_search(desc, mm, ros)) {
            auto v = parse_ver(mm[1].str());
            if (ver_lt(v, {6, 42, 1})) add("ros_winbox_cve", "RouterOS " + mm[1].str());
            else if (v[0] == 6 && ver_lt(v, {6, 49})) add("ros_old", "RouterOS " + mm[1].str());
            else if (v[0] == 6) add("ros_v6", "RouterOS " + mm[1].str());
        }
        if (std::regex_search(desc, mm, ios) && atoi(mm[1].str().c_str()) <= 12) add("ios_old", "IOS " + mm[1].str() + "." + mm[2].str());
    }
    // device classes
    if (h.type == "bmc/oob") add("bmc_exposed", "BMC web UI reachable: " + (h.ports.count(443) && h.ports[443].count("title") ? h.ports[443]["title"] : string("ports open")));
    if (h.type == "hypervisor") add("hypervisor_exposed", has(8006) ? "Proxmox web UI (8006) reachable" : "ESXi/hypervisor management reachable");
    if (h.type == "camera/nvr") {
        add("camera_vendor", (h.vendor.empty() ? string("camera/NVR") : h.vendor) + " on " + (h.vlans.empty() ? string("shared subnet") : "VLAN " + std::to_string(*h.vlans.begin())));
        if (has(554)) add("rtsp_open", "TCP 554 open");
    }
    if (h.type == "media/iot" || h.type == "iot") add("iot_flat", (h.vendor.empty() ? h.type : h.vendor) + (h.model.empty() ? "" : " " + h.model));
    if (h.type == "printer" && has(9100)) add("printer_raw", "TCP 9100 open");
    // UPnP IGD on the gateway
    if (gateways.count(h.ip) && lower(h.ssdp.dump()).find("internetgatewaydevice") != string::npos)
        add("upnp_igd", "SSDP announces urn:schemas-upnp-org:device:InternetGatewayDevice");

    // sort + score
    std::sort(A.a.begin(), A.a.end(), [](const Json& a, const Json& b) { return sev_rank(a.at("severity").str()) < sev_rank(b.at("severity").str()); });
    double pen = 0;
    for (auto& x : A.a) pen += sev_w(x.at("severity").str());
    h.score = (int)std::lround(100.0 * std::exp(-pen / 60.0));   // 1 high -> 72, 1 critical -> 51
}

void audit_evaluate(Inventory& inv, const set<string>& gateways) {
    for (auto& kv : inv.hosts) eval_host(kv.second, inv, gateways);
    Json net = Json::arr();
    const Json& NP = inv.security.at("probes");
    auto N = [&](const string& id, const string& sev, const string& cat, const string& t, const string& why, const string& fix, const string& ev) {
        net.push(net_issue(id, sev, cat, t, why, fix, ev));
    };
    // ---- layer 2 / network design
    map<string, set<string>> dhcp_by_vlan;
    for (auto& kv : inv.dhcp_servers) dhcp_by_vlan[kv.second.at("vlan").str()].insert(kv.second.at("server").str());
    for (auto& kv : dhcp_by_vlan)
        if (kv.second.size() > 1)
            N("dhcp_rogue", "high", "Layer 2", "Multiple DHCP servers answering on the same segment",
              "A second DHCP server (rogue or misconfigured, e.g. a consumer router plugged in backwards) can hand out its own gateway/DNS. That causes outages, or lets an attacker silently route traffic through their device (man-in-the-middle).",
              "Find and remove the unauthorized server (its MAC is in the DHCP table of the report). Enable DHCP snooping on the switches: MikroTik bridge `dhcp-snooping=yes` and mark only uplink ports `trusted=yes`. Cisco: `ip dhcp snooping`, `ip dhcp snooping vlan X`, `ip dhcp snooping trust` on uplinks.",
              "VLAN " + (kv.first.empty() ? string("untagged") : kv.first) + ": " + join(vector<string>(kv.second.begin(), kv.second.end()), ", "));
    if (!inv.dtp.empty())
        N("dtp", "high", "Layer 2", "Switch port negotiates trunking (DTP)",
          "With DTP active, anyone plugging into this wall socket can turn the port into a trunk (tools like Yersinia) and reach every VLAN. That's VLAN hopping, and it defeats the network segmentation.",
          "Cisco, on all access ports: `switchport mode access` + `switchport nonegotiate`. Trunks should be static: `switchport mode trunk` + `switchport nonegotiate`.",
          "DTP frames from " + inv.dtp.begin()->first);
    {
        vector<string> tagged;
        for (auto& kv : inv.vlans) if (kv.first > 0 && kv.second.frames) tagged.push_back(std::to_string(kv.first));
        if (!tagged.empty())
            N("vlan_leak", "medium", "Layer 2", "Tagged VLAN traffic visible on an access port",
              "This socket receives 802.1Q-tagged frames of other VLANs. Either it's a trunk port in a public place, or a VLAN is misconfigured. A connected device could join those VLANs.",
              "Configure wall-socket ports as access ports with exactly one untagged VLAN (MikroTik: bridge port `frame-types=admit-only-untagged-and-priority-tagged` + `ingress-filtering=yes`, VLAN in /interface bridge vlan untagged).",
              "tagged VLANs seen: " + join(tagged, ", "));
    }
    for (auto& kv : inv.lldp) {
        if (kv.second.has("pvid") && kv.second.at("pvid").num() == 1)
            N("vlan1", "low", "Layer 2", "User port in default VLAN 1",
              "VLAN 1 is the default VLAN on every switch and often also carries management and control traffic. Putting users in VLAN 1 usually means there's no real segmentation.",
              "Create dedicated VLANs (users, servers, management, VoIP, IoT, guest) and leave VLAN 1 unused.",
              "LLDP: PVID 1 on " + kv.second.at("sys_name").str() + " " + kv.second.at("port_id").str());
        break;
    }
    if (!inv.lldp.empty() || !inv.cdp.empty())
        N("cdp_lldp", "low", "Layer 2", "Switch discovery protocols (LLDP/CDP) on user ports",
          "LLDP/CDP tell any connected device the switch name, model, firmware version, management IP and VLANs. That's useful for an attacker's reconnaissance (and for this tool).",
          "Disable CDP/LLDP transmit on user-facing ports, keep it on uplinks and phone ports. MikroTik: `/ip neighbor discovery-settings set discover-interface-list=<uplinks>`. Cisco: `no cdp enable` / `no lldp transmit` per interface.",
          strfmt("%zu LLDP + %zu CDP neighbours on this port", inv.lldp.size(), inv.cdp.size()));
    if (inv.bproto.count("LLMNR") || inv.bproto.count("NBNS"))
        N("llmnr", "medium", "Name resolution", "LLMNR / NetBIOS name resolution broadcasts",
          "When DNS fails, Windows asks the whole LAN by broadcast (LLMNR/NBT-NS). Any device can answer 'that's me' (Responder) and capture the user's NTLM hash, then crack it or relay it. This is the #1 finding in internal pentests.",
          "Before you switch these off: anything that finds PCs by bare name without DNS (e.g. \\\\SERVER over a VPN like Radmin, old printers/scanners, workgroup shares) stops resolving. Give those servers a DNS record (MikroTik `/ip dns static add name=SERVER address=x.x.x.x`) or use the IP first.\n"
"Domain: GPO Computer Config > Admin Templates > Network > DNS Client > 'Turn off multicast name resolution' = Enabled. NetBIOS: GPO startup script with the NetBT command below.\n"
"No domain - PowerShell (admin) on each PC:\n"
"1. LLMNR off (same registry value the GPO sets):\n"
"New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Force | Out-Null\n"
"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast -Value 0 -Type DWord\n"
"2. NetBIOS over TCP/IP off on every adapter (2 = disabled, 0 = back to default):\n"
"Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces' | ForEach-Object { Set-ItemProperty -Path $_.PSPath -Name NetbiosOptions -Value 2 }\n"
"3. WPAD: stop the network handing out a proxy auto-config name (MikroTik, RouterOS 7):\n"
"/ip dns static add name=wpad type=NXDOMAIN comment=\"block WPAD\"\n"
"(DHCP option 001/43 for NetBIOS is not recommended on MikroTik: option 43 is also used by APs/phones for controller discovery.)",
          strfmt("LLMNR %d, NBNS %d packets seen", inv.bproto.count("LLMNR") ? inv.bproto["LLMNR"] : 0, inv.bproto.count("NBNS") ? inv.bproto["NBNS"] : 0));
    for (auto& kv : inv.routing) {
        N("routing_hellos", "medium", "Layer 2", kv.second.at("proto").str() + " routing protocol active on a user segment",
          "Routers sending routing protocol hellos into a user VLAN let anyone form an adjacency and inject routes (traffic redirection/blackholing).",
          "Make the interface passive (`passive-interface` / OSPF `passive=yes` on MikroTik v7 interface-template) and use routing authentication.",
          kv.second.at("speaker").str());
        break;
    }
    // flat network: risky device classes mixed with users/servers in one subnet
    {
        map<string, set<string>> classes;
        map<string, string> sub_of;
        for (auto& kv : inv.hosts) {
            const Host& h = kv.second;
            if (h.info.has("vpn_overlay")) continue;  // VPN peers are not part of the LAN - see vpn_overlay below
            string net = Net::make(h.ipn, 24).str();
            for (auto& n : inv.local.at("networks").a) { Net x; if (Net::parse(n.s, x) && x.contains(h.ipn)) net = x.str(); }
            string c = h.type == "windows" || h.type == "apple-mac" || h.type == "linux" ? "workstations" :
                       h.type == "windows-server" || h.type == "domain-controller" || h.type == "hypervisor" || h.type == "nas" ? "servers/storage" :
                       h.type == "camera/nvr" ? "cameras" : h.type == "iot" || h.type == "media/iot" ? "IoT/media" : h.type == "printer" ? "printers" :
                       h.type == "bmc/oob" ? "server management (BMC)" : h.type == "mobile" ? "phones/guests" : "";
            if (!c.empty()) classes[net].insert(c);
        }
        for (auto& kv : classes)
            if (kv.second.size() >= 3 && (kv.second.count("servers/storage") || kv.second.count("cameras") || kv.second.count("IoT/media") || kv.second.count("phones/guests")))
                N("flat_network", "medium", "Network design", "Flat network: servers, workstations and IoT/guest devices share one subnet",
                  "With no segmentation, one compromised PC, phone or cheap camera can directly reach the file server, backups, hypervisor management and every other PC. Ransomware spreads unhindered, and a breach of the weakest device becomes a breach of everything.",
                  "Introduce VLANs with firewall rules between them: Management (switches/APs/BMC/hypervisors), Servers, Users, VoIP, Printers, Cameras/IoT (no internet), Guest (internet only, client isolation).\nOn MikroTik: bridge `vlan-filtering=yes`, VLAN interfaces + DHCP per VLAN, then `/ip firewall filter` rules: allow established/related, allow users -> servers on the needed ports only, drop IoT/guest -> internal.\nStart with the biggest wins: guests/phones and cameras out first.",
                  kv.first + " contains: " + join(vector<string>(kv.second.begin(), kv.second.end()), ", "));
    }
    // VPN overlays (Radmin, Hamachi, Tailscale, ZeroTier, WireGuard...): peers bypass the LAN firewall/segmentation
    {
        map<string, vector<string>> peers;
        for (auto& kv : inv.hosts)
            if (kv.second.info.has("vpn_overlay"))
                peers[kv.second.info.at("vpn_overlay").str()].push_back(kv.second.hostnames.empty() ? kv.second.ip : kv.second.hostnames[0] + " (" + kv.second.ip + ")");
        map<string, string> adapters;
        if (inv.local.has("vpn_overlays"))
            for (auto& o : inv.local.at("vpn_overlays").a) adapters[o.at("kind").str()] = o.at("iface").str() + " " + o.at("net").str();
        for (auto& a : adapters) peers[a.first];
        for (auto& kv : peers) {
            const string& kind = kv.first;
            bool consumer = kind == "Radmin VPN" || kind == "Hamachi";
            string iface = adapters.count(kind) ? adapters[kind] : "";
            string alias = iface.empty() ? kind : iface.substr(0, iface.rfind(' '));
            string fix;
            if (consumer)
                fix = "If staff use it on purpose (e.g. to reach a file server), keep it but lock it down:\n"
                      "1. " + kind + " network list: remove members you don't recognise, use one company network with a strong password, leave any other networks.\n"
                      "2. On the server that shares files to " + kind + " peers, allow SMB only from the LAN and the VPN range instead of Any (or list the peers' IPs). PowerShell (admin), locale-independent:\n"
                      "Get-NetFirewallRule -Group \"@FirewallAPI.dll,-28502\" | Set-NetFirewallRule -RemoteAddress LocalSubnet," + (kind == "Hamachi" ? string("25.0.0.0/8") : string("26.0.0.0/8")) + "\n"
                      "3. On that server: SMBv1 off, SMB signing required, share/NTFS permissions per user or group (not Everyone).\n"
                      "Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -Force\n"
                      "4. Don't install " + kind + " on PCs that don't need it.\n"
                      "If nobody should be using it: leave the network / uninstall it, or treat the adapter as untrusted on that PC:\n"
                      "Get-NetConnectionProfile -InterfaceAlias \"" + alias + "\" | Set-NetConnectionProfile -NetworkCategory Public\n"
                      "Longer term, a managed VPN (WireGuard on the MikroTik with per-user peers) gives the same file access with central control.";
            else if (kind.find("Tailscale") != string::npos)
                fix = "1. Tailscale admin console > Access controls: replace the default allow-all ACL with rules that only let the needed users/tags reach these devices.\n"
                      "2. Machines page: remove devices you don't recognise, disable unused subnet routes and exit nodes.\n"
                      "3. Turn on Tailnet lock / device approval for new devices.\n"
                      "(If 100.64.0.0/10 is your ISP's CGNAT rather than Tailscale, this is expected and can be ignored.)";
            else if (kind == "ZeroTier")
                fix = "1. ZeroTier Central: keep the network Private, deauthorize unknown members.\n2. Add flow rules that only allow the needed ports between members.\n3. Remove ZeroTier from servers that don't need it.";
            else
                fix = "1. Check which routes the tunnel pushes (AllowedIPs / pushed routes) and that only intended peers can connect.\n"
                      "2. Firewall the tunnel interface on this PC and on the VPN server so peers can only reach what they need.\n"
                      "PowerShell (admin), to treat it as untrusted:\nGet-NetConnectionProfile -InterfaceAlias \"" + alias + "\" | Set-NetConnectionProfile -NetworkCategory Public";
            string ev = (iface.empty() ? kind + " range seen" : "adapter " + iface) + "; " + std::to_string(kv.second.size()) + " peer(s)" +
                        (kv.second.empty() ? "" : ": " + join(vector<string>(kv.second.begin(), kv.second.begin() + std::min<size_t>(kv.second.size(), 8)), ", "));
            N("vpn_overlay_" + lower(kind.substr(0, kind.find(' '))), consumer ? "medium" : "info", "Network design",
              kind + " overlay network on this network",
              string("A VPN overlay connects this machine directly to every other member of that VPN network, past the router's firewall and any VLANs. ") +
                  (consumer ? kind + " has no central admin: anyone with the network name and password can join, and members can reach whatever the server shares on that adapter. That's fine for a known group of staff if membership and the firewall scope are kept tight. Its peers are listed for visibility only and were not scanned. They are not a flat-LAN problem, so VLANs don't help here."
                            : "That's fine when it's managed, but its access rules decide who can reach these devices, not the LAN segmentation. Its peers are listed for visibility only and were not scanned."),
              fix, ev);
        }
    }
    {
        vector<string> mg;
        for (auto& kv : inv.hosts) {
            const Host& h = kv.second;
            if ((h.type == "switch" || h.type == "access-point") && !h.ports.empty() && h.ipn) mg.push_back(h.ip + " (" + h.type + ")");
        }
        if (mg.size() >= 1 && inv.hosts.size() > 10)
            N("mgmt_user_lan", "low", "Network design", "Network device management reachable from the user network",
              "Switches and access points answer on their admin interfaces from the normal user subnet, so any infected PC can try to log in or exploit them.",
              "Move management IPs to a management VLAN and restrict admin services by source address (MikroTik: `/ip service set [find] address=<mgmt-subnet>`; Cisco: `access-class` on vty lines + `ip http access-class`).",
              join(mg, ", ").substr(0, 300));
    }
    // ---- firewall / perimeter
    if (NP.at("egress_baseline").truthy()) {
        set<int> open;
        for (auto& x : NP.at("egress_open").a) open.insert((int)x.num());
        if (open.count(445) || open.count(139))
            N("egress_smb", "high", "Firewall / perimeter", "Outbound SMB (TCP 445/139) to the internet is allowed",
              "A link or document that points to \\\\attacker-server\\share makes Windows send the user's NTLM hash to the internet automatically. Outbound SMB is also used for data exfiltration and worms. There's no legitimate reason to allow it.",
              "Firewall: drop outbound TCP 445 and 139 (and UDP 137/138) to the WAN.\nMikroTik: If the router has no WAN interface list yet (custom configs often don't; check with `/interface list print`), create it first and put your internet interface in it (ether1, pppoe-out1, lte1...): `/interface list add name=WAN` + `/interface list member add list=WAN interface=ether1`.\nThen: `/ip firewall filter add chain=forward out-interface-list=WAN protocol=tcp dst-port=139,445 action=drop comment=\"block SMB out\"` and `/ip firewall filter add chain=forward out-interface-list=WAN protocol=udp dst-port=137,138 action=drop comment=\"block NetBIOS out\"`. Move both above any forward accept rules (Winbox: drag; CLI: `/ip firewall filter move [find comment=\"block SMB out\"] destination=0`). Without an interface list you can also use `out-interface=ether1` directly.",
              "connected to portquiz.net:445 from inside");
        if (open.count(25))
            N("egress_smtp", "medium", "Firewall / perimeter", "Outbound SMTP (TCP 25) allowed from all clients",
              "Infected PCs can send spam/phishing directly, which gets the company's public IP blacklisted and mail delivery broken. Only the mail server/relay needs port 25 outbound.",
              "Allow TCP 25 outbound only from the mail server/relay (or none if using M365/Google). MikroTik: If the router has no WAN interface list yet (custom configs often don't; check with `/interface list print`), create it first and put your internet interface in it (ether1, pppoe-out1, lte1...): `/interface list add name=WAN` + `/interface list member add list=WAN interface=ether1`.\nThen: `/ip firewall filter add chain=forward out-interface-list=WAN protocol=tcp dst-port=25 src-address=!<mailserver> action=drop comment=\"block SMTP out\"` (drop `src-address=...` if there is no local mail server), placed above the forward accept rules.",
              "connected to portquiz.net:25 from inside");
        vector<string> risky;
        for (int p : {23, 1433, 3306, 3389, 5900, 6667, 135}) if (open.count(p)) risky.push_back(std::to_string(p) + "/" + (p == 6667 ? string("irc") : port_name(p)));
        if (open.size() >= 14)
            N("egress_any", "medium", "Firewall / perimeter", "No outbound (egress) filtering - all tested ports reach the internet",
              "Malware usually phones home over any port it can. Without egress filtering, command-and-control, tunneling and data exfiltration aren't hindered at all, and a compromised device can freely attack others.",
              "Default-deny outbound and allow only needed services (80/443, DNS from your resolvers only, NTP, mail from the mail server, VPN). On MikroTik, build an allow-list in chain=forward for out-interface-list=WAN, then a final drop (create the WAN interface list first if `/interface list print` doesn't show one: `/interface list add name=WAN` + `/interface list member add list=WAN interface=<internet port>`). Log drops for a week before enforcing.",
              strfmt("%zu/%zu tested ports open outbound", open.size(), NP.at("egress_open").size() + NP.at("egress_blocked").size()));
        else if (!risky.empty())
            N("egress_misc", "low", "Firewall / perimeter", "Risky outbound ports allowed",
              "Outbound RDP/VNC/database/IRC connections are rarely needed and are used by malware and data theft.",
              "Block these ports outbound at the firewall unless a documented business need exists.",
              "open outbound: " + join(risky, ", "));
    }
    if (NP.at("dns_bypass_8888").truthy() || NP.at("dns_bypass_1111").truthy())
        N("dns_bypass", "low", "Firewall / perimeter", "Clients can use external DNS servers directly",
          "Any DNS filtering or logging on the internal resolver/firewall (malware domain blocking, content filter, AD DNS) can be bypassed by using 8.8.8.8/1.1.1.1 directly. Malware also uses DNS for tunneling.",
          "Allow UDP/TCP 53 to the internet only from your DNS servers (DC/router), and redirect or drop all other DNS.\nMikroTik: `/ip firewall nat add chain=dstnat protocol=udp dst-port=53 in-interface-list=LAN dst-address=!<router-ip> action=redirect to-ports=53` (plus the same for tcp).\nAlso consider blocking DoH endpoints via a DNS filter.",
          "direct query to 8.8.8.8 / 1.1.1.1 answered");
    for (auto& kv : NP.at("axfr").o)
        if (kv.second.num() > 0)
            N("axfr", "medium", "Name resolution", "DNS zone transfer (AXFR) allowed for " + kv.first,
              "Anyone on the network can download the complete DNS zone: every server, PC and service name with its IP. That's a full map for an attacker.",
              "DNS Manager > zone " + kv.first + " > Properties > Zone Transfers: untick 'Allow zone transfers' (AD-integrated zones replicate via AD anyway), or allow only to the listed name servers.",
              strfmt("AXFR returned %lld records", kv.second.num()));
    if (NP.has("wifi")) {
        const Json& w = NP.at("wifi");
        string auth = w.at("auth").str(), ciph = w.at("cipher").str();
        string ssid = inv.local.at("wifi_ssid").str();
        if (auth == "open" && !w.at("security_enabled").truthy())
            N("wifi_open", "high", "Wi-Fi", "Open Wi-Fi network (no encryption)",
              "Everyone in range can join and sniff unencrypted traffic. If it's not an isolated guest network, outsiders are directly on the internal LAN.",
              "Use WPA2/WPA3 with a strong passphrase. For guests, use a separate guest SSID/VLAN with client isolation and internet-only access (captive portal optional).",
              "SSID \"" + ssid + "\" auth=" + auth);
        else if (auth == "wep-shared" || ciph.find("wep") != string::npos)
            N("wifi_wep", "critical", "Wi-Fi", "Wi-Fi uses WEP",
              "WEP can be cracked in minutes with freely available tools.",
              "Switch to WPA2-AES (CCMP) or WPA3 immediately. Replace devices that only support WEP.",
              "SSID \"" + ssid + "\" cipher=" + ciph);
        else if (ciph == "tkip" || auth == "wpa-psk" || auth == "wpa-enterprise")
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
    // ---- carry over the rest of the old summary findings that aren't covered above
    vector<string> conf;
    for (auto& kv : inv.hosts) if (!kv.second.mac_conflicts.empty()) conf.push_back(kv.second.ip);
    if (!conf.empty())
        N("ip_conflict", "medium", "Layer 2", "IP address answered by multiple MAC addresses",
          "Either a real IP conflict (misconfiguration, outages) or ARP spoofing (man-in-the-middle) is going on.",
          "Check the listed IPs: find both MACs in the switch MAC table and correct the static IP. If one MAC belongs to an unknown device, investigate it as a possible attack. Consider Dynamic ARP Inspection on managed switches.",
          join(conf, ", "));

    std::sort(net.a.begin(), net.a.end(), [](const Json& a, const Json& b) { return sev_rank(a.at("severity").str()) < sev_rank(b.at("severity").str()); });
    inv.security["network"] = net;

    // ---- summary: counts, overall score, top actions
    map<string, int> counts;
    struct Agg { Json sample; vector<string> hosts; };
    map<string, Agg> agg;
    for (auto& kv : inv.hosts)
        for (auto& x : kv.second.audit.a) {
            counts[x.at("severity").str()]++;
            auto& a = agg[x.at("id").str()];
            if (a.sample.t == Json::Null) a.sample = x;
            string nm = kv.second.hostnames.empty() ? kv.second.ip : split(kv.second.hostnames[0], '.')[0] + " (" + kv.second.ip + ")";
            a.hosts.push_back(nm);
        }
    for (auto& x : net.a) {
        counts[x.at("severity").str()]++;
        auto& a = agg[x.at("id").str()];
        if (a.sample.t == Json::Null) a.sample = x;
        a.hosts.push_back("network");
    }
    double penalty = 0;
    for (auto& kv : agg) {
        string sev = kv.second.sample.at("severity").str();
        double w = sev == "critical" ? 15 : sev == "high" ? 7 : sev == "medium" ? 3 : sev == "low" ? 1 : 0;
        penalty += w * std::min(2.0, 1.0 + 0.2 * (kv.second.hosts.size() - 1));
    }
    int overall = (int)std::lround(100.0 * std::exp(-penalty / 100.0));
    string grade = overall >= 90 ? "A" : overall >= 75 ? "B" : overall >= 60 ? "C" : overall >= 40 ? "D" : "F";
    vector<std::pair<string, Agg*>> order;
    for (auto& kv : agg) if (kv.second.sample.at("severity").str() != "info") order.push_back({kv.first, &kv.second});
    std::sort(order.begin(), order.end(), [](const std::pair<string, Agg*>& a, const std::pair<string, Agg*>& b) {
        int ra = sev_rank(a.second->sample.at("severity").str()), rb = sev_rank(b.second->sample.at("severity").str());
        return ra != rb ? ra < rb : a.second->hosts.size() > b.second->hosts.size();
    });
    Json top = Json::arr();
    for (size_t i = 0; i < order.size() && i < 10; i++) {
        Json t = Json::obj();
        auto& s = order[i].second->sample;
        t["id"] = order[i].first; t["severity"] = s.at("severity"); t["title"] = s.at("title"); t["fix"] = s.at("fix"); t["why"] = s.at("why");
        t["count"] = (long long)order[i].second->hosts.size();
        Json hs = Json::arr();
        for (size_t k = 0; k < order[i].second->hosts.size() && k < 30; k++) hs.push(order[i].second->hosts[k]);
        t["hosts"] = hs;
        top.push(t);
    }
    Json c = Json::obj();
    for (auto s : {"critical", "high", "medium", "low", "info"}) c[s] = counts.count(s) ? counts[s] : 0;
    inv.security["score"] = overall;
    inv.security["grade"] = grade;
    inv.security["counts"] = c;
    inv.security["top"] = top;
    inv.security["date"] = date_today();
    (void)date_plus;
    logf(overall >= 80 ? '+' : '!', "security score %d/100 (grade %s): %d critical, %d high, %d medium, %d low", overall, grade.c_str(),
         (int)c.at("critical").num(), (int)c.at("high").num(), (int)c.at("medium").num(), (int)c.at("low").num());
}
