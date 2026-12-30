// Windows-native discovery: works without Npcap and (mostly) without admin rights
#include "netrecon.h"
#include <winhttp.h>
#include <wlanapi.h>
#include <wincrypt.h>
#include <mstcpip.h>
#include <regex>

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

const vector<int> COMMON_PORTS = {21, 22, 23, 25, 53, 80, 81, 88, 110, 135, 139, 143, 389, 443, 445, 465, 515, 548, 554,
                                  587, 631, 636, 873, 902, 993, 995, 1433, 1521, 1723, 1883, 2000, 2049, 3260, 3306, 3389,
                                  4443, 5000, 5001, 5060, 5357, 5432, 5900, 5985, 5986, 6443, 7547, 8000, 8006, 8008, 8080,
                                  8081, 8088, 8291, 8443, 8554, 8728, 8729, 8880, 8888, 9000, 9100, 9443, 10000, 10443, 34567, 37777, 49152};
const vector<int> QUICK_PORTS = {22, 23, 53, 80, 135, 139, 443, 445, 554, 631, 3389, 5000, 5001, 5060, 8006, 8080, 8291, 8443, 9100, 37777};
const set<int> HTTPS_PORTS = {443, 4443, 5001, 5986, 6443, 8006, 8443, 8729, 9443, 10443};
const set<int> HTTP_PORTS = {80, 81, 5000, 5357, 7547, 8000, 8008, 8080, 8081, 8088, 8880, 8888, 9000, 10000};
const set<int> BANNER_PORTS = {21, 22, 23, 25, 110, 143, 587, 2000, 3306, 5900};

string port_name(int p) {
    static const map<int, string> N = {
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
        {9443, "https-alt"}, {10000, "webmin"}, {10443, "https-alt"}, {8554, "rtsp-alt"}, {34567, "xmeye-dvr"}, {37777, "dahua"}, {49152, "upnp"}};
    auto it = N.find(p);
    return it == N.end() ? "" : it->second;
}

// ------------------------------------------------------------------ adapters
vector<Adapter> list_adapters() {
    vector<Adapter> out;
    ULONG sz = 32 * 1024;
    std::unique_ptr<uint8_t[]> buf;
    ULONG rc;
    for (int tries = 0; tries < 3; tries++) {
        buf.reset(new uint8_t[sz]);
        rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                  nullptr, (PIP_ADAPTER_ADDRESSES)buf.get(), &sz);
        if (rc != ERROR_BUFFER_OVERFLOW) break;
    }
    if (rc != NO_ERROR) return out;
    // DHCP server via legacy API
    map<string, string> dhcpsrv;
    ULONG isz = 0;
    GetAdaptersInfo(nullptr, &isz);
    std::unique_ptr<uint8_t[]> ibuf(new uint8_t[isz + 1]);
    if (isz && GetAdaptersInfo((PIP_ADAPTER_INFO)ibuf.get(), &isz) == NO_ERROR)
        for (auto* a = (PIP_ADAPTER_INFO)ibuf.get(); a; a = a->Next)
            if (a->DhcpEnabled) dhcpsrv[a->AdapterName] = a->DhcpServer.IpAddress.String;

    for (auto* a = (PIP_ADAPTER_ADDRESSES)buf.get(); a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        Adapter ad;
        ad.friendly = narrow(a->FriendlyName ? a->FriendlyName : L"");
        ad.description = narrow(a->Description ? a->Description : L"");
        ad.guid = a->AdapterName ? a->AdapterName : "";
        if (a->PhysicalAddressLength == 6) ad.mac = mac_str(a->PhysicalAddress);
        ad.up = a->OperStatus == IfOperStatusUp;
        ad.wifi = a->IfType == IF_TYPE_IEEE80211;
        ad.iftype = a->IfType;
        // Wintun (Tailscale, WireGuard, NordLynx), PPP/PPTP/L2TP/SSTP, IP-in-IP: layer 3 only, ARP/broadcast never cross
        ad.tunnel = a->IfType == IF_TYPE_TUNNEL || a->IfType == IF_TYPE_PPP || a->PhysicalAddressLength == 0 ||
                    (a->IfType == IF_TYPE_PROP_VIRTUAL && a->PhysicalAddressLength != 6);
        ad.ifindex = a->IfIndex;
        ad.metric = a->Ipv4Metric;
        ad.speed = a->TransmitLinkSpeed;
        ad.dhcp = (a->Flags & IP_ADAPTER_DHCP_ENABLED) != 0;
        ad.dns_suffix = narrow(a->DnsSuffix ? a->DnsSuffix : L"");
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            auto* sa = (sockaddr_in*)u->Address.lpSockaddr;
            if (sa->sin_family != AF_INET) continue;
            ad.ip = ntohl(sa->sin_addr.s_addr);
            ad.prefix = u->OnLinkPrefixLength;
            break;
        }
        for (auto* g = a->FirstGatewayAddress; g; g = g->Next) {
            auto* sa = (sockaddr_in*)g->Address.lpSockaddr;
            if (sa->sin_family == AF_INET && sa->sin_addr.s_addr) ad.gateways.push_back(ntohl(sa->sin_addr.s_addr));
        }
        for (auto* d = a->FirstDnsServerAddress; d; d = d->Next) {
            auto* sa = (sockaddr_in*)d->Address.lpSockaddr;
            if (sa->sin_family == AF_INET) ad.dns.push_back(ntohl(sa->sin_addr.s_addr));
        }
        auto it = dhcpsrv.find(ad.guid);
        if (it != dhcpsrv.end() && it->second != "0.0.0.0" && it->second != "255.255.255.255") ad.dhcp_server = it->second;
        out.push_back(ad);
    }
    return out;
}

bool wifi_info(const string& guid, string& ssid, string& bssid) {
    // wlanapi.dll is loaded at runtime: it does not exist on Windows Server without the Wireless LAN feature
    HMODULE dll = LoadLibraryW(L"wlanapi.dll");
    if (!dll) return false;
    typedef DWORD(WINAPI * fOpen)(DWORD, PVOID, PDWORD, PHANDLE);
    typedef DWORD(WINAPI * fClose)(HANDLE, PVOID);
    typedef DWORD(WINAPI * fEnum)(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST*);
    typedef DWORD(WINAPI * fQuery)(HANDLE, const GUID*, WLAN_INTF_OPCODE, PVOID, PDWORD, PVOID*, PWLAN_OPCODE_VALUE_TYPE);
    typedef VOID(WINAPI * fFree)(PVOID);
    auto pOpen = (fOpen)(void*)GetProcAddress(dll, "WlanOpenHandle");
    auto pClose = (fClose)(void*)GetProcAddress(dll, "WlanCloseHandle");
    auto pEnum = (fEnum)(void*)GetProcAddress(dll, "WlanEnumInterfaces");
    auto pQuery = (fQuery)(void*)GetProcAddress(dll, "WlanQueryInterface");
    auto pFree = (fFree)(void*)GetProcAddress(dll, "WlanFreeMemory");
    bool ok = false;
    HANDLE h = nullptr;
    DWORD ver = 0;
    if (pOpen && pClose && pEnum && pQuery && pFree && pOpen(2, nullptr, &ver, &h) == ERROR_SUCCESS) {
        PWLAN_INTERFACE_INFO_LIST list = nullptr;
        if (pEnum(h, nullptr, &list) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < list->dwNumberOfItems; i++) {
                auto& itf = list->InterfaceInfo[i];
                wchar_t g[64];
                StringFromGUID2(itf.InterfaceGuid, g, 64);
                if (lower(narrow(g)) != lower(guid)) continue;
                PWLAN_CONNECTION_ATTRIBUTES ca = nullptr;
                DWORD sz = 0;
                if (pQuery(h, &itf.InterfaceGuid, wlan_intf_opcode_current_connection, nullptr, &sz, (PVOID*)&ca, nullptr) == ERROR_SUCCESS) {
                    auto& s = ca->wlanAssociationAttributes.dot11Ssid;
                    ssid.assign((const char*)s.ucSSID, s.uSSIDLength);
                    bssid = mac_str(ca->wlanAssociationAttributes.dot11Bssid);
                    ok = true;
                    pFree(ca);
                }
            }
            pFree(list);
        }
        pClose(h, nullptr);
    }
    FreeLibrary(dll);
    return ok;
}

// ------------------------------------------------------------------ ARP
int arp_table(Inventory& inv, unsigned long ifindex, const vector<Net>& nets) {
    PMIB_IPNET_TABLE2 t = nullptr;
    if (GetIpNetTable2(AF_INET, &t) != NO_ERROR) return 0;
    int n = 0;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        auto& r = t->Table[i];
        if (r.InterfaceIndex != ifindex || r.PhysicalAddressLength != 6) continue;
        if (r.State == NlnsUnreachable || r.State == NlnsIncomplete) continue;
        ip4 a = ntohl(r.Address.Ipv4.sin_addr.s_addr);
        bool local = false;
        for (auto& net : nets) if (net.contains(a) && a != (net.net | ~net.mask())) local = true;
        if (!local || !valid_host_ip(a)) continue;
        if (inv.add(a, mac_str(r.PhysicalAddress), "arp-cache")) n++;
    }
    FreeMibTable(t);
    return n;
}

int arp_sweep(Inventory& inv, const vector<ip4>& targets, ip4 src) {
    std::atomic<int> found{0};
    parallel_for(targets.size(), 256, [&](size_t i) {
        if (g_stop) return;
        ULONG mac[2] = {0, 0}, len = 6;
        auto t0 = std::chrono::steady_clock::now();
        DWORD rc = SendARP(htonl(targets[i]), htonl(src), mac, &len);
        if (rc == NO_ERROR && len == 6) {
            Host* h = inv.add(targets[i], mac_str((uint8_t*)mac), "arp");
            if (h) {
                found++;
                std::lock_guard<std::recursive_mutex> lk(inv.mu);
                h->rtt_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            }
        }
    });
    return found;
}

// ------------------------------------------------------------------ ICMP
vector<ip4> icmp_sweep(Inventory& inv, const vector<ip4>& targets, const string& source, int timeout_ms, int workers) {
    std::mutex mu;
    vector<ip4> alive;
    std::atomic<size_t> next{0}, done{0};
    const bool count = progress_counts();
    vector<std::thread> th;
    int w = (int)std::min<size_t>(targets.size(), (size_t)workers);
    for (int k = 0; k < w; k++)
        th.emplace_back([&] {
            HANDLE h = IcmpCreateFile();
            if (h == INVALID_HANDLE_VALUE) return;
            char data[32] = "netrecon-icmp-probe-0123456789";
            char reply[sizeof(ICMP_ECHO_REPLY) + 64 + 8];
            for (;;) {
                size_t i = next++;
                if (i >= targets.size() || g_stop) break;
                DWORD n = IcmpSendEcho(h, htonl(targets[i]), data, sizeof data, nullptr, reply, sizeof reply, timeout_ms);
                auto* r = (PICMP_ECHO_REPLY)reply;
                if (n > 0 && r->Status == IP_SUCCESS && ntohl(r->Address) == targets[i]) {
                    Host* hh = inv.add(targets[i], "", source);
                    if (hh) {
                        std::lock_guard<std::recursive_mutex> lk(inv.mu);
                        hh->ttl = r->Options.Ttl;
                        if (hh->rtt_ms < 0) hh->rtt_ms = r->RoundTripTime;
                    }
                    std::lock_guard<std::mutex> lk(mu);
                    alive.push_back(targets[i]);
                }
                if (count) progress_step((double)++done / targets.size());
            }
            IcmpCloseHandle(h);
        });
    for (auto& t : th) t.join();
    return alive;
}

vector<std::pair<int, string>> traceroute(ip4 target, int max_hops) {
    vector<string> hop(max_hops + 1);
    parallel_for(max_hops, max_hops, [&](size_t k) {
        int ttl = (int)k + 1;
        HANDLE h = IcmpCreateFile();
        if (h == INVALID_HANDLE_VALUE) return;
        char data[32] = {0};
        char reply[sizeof(ICMP_ECHO_REPLY) + 64 + 8];
        IP_OPTION_INFORMATION opt = {};
        opt.Ttl = (UCHAR)ttl;
        for (int attempt = 0; attempt < 2 && hop[ttl].empty(); attempt++) {
            DWORD n = IcmpSendEcho(h, htonl(target), data, sizeof data, &opt, reply, sizeof reply, 1500);
            auto* r = (PICMP_ECHO_REPLY)reply;
            if (n > 0 && (r->Status == IP_SUCCESS || r->Status == IP_TTL_EXPIRED_TRANSIT)) hop[ttl] = ipstr(ntohl(r->Address));
            else if (n == 0 && GetLastError() == IP_TTL_EXPIRED_TRANSIT) hop[ttl] = ipstr(ntohl(r->Address));
        }
        IcmpCloseHandle(h);
    });
    vector<std::pair<int, string>> out;
    string tgt = ipstr(target);
    for (int t = 1; t <= max_hops; t++) {
        if (hop[t].empty()) continue;
        out.push_back({t, hop[t]});
        if (hop[t] == tgt) break;
    }
    return out;
}

// ------------------------------------------------------------------ TCP
static int tcp_try(ip4 ip, int port, int timeout_ms) {  // 1 open, 0 closed/filtered, -1 refused
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = htonl(ip);
    connect(s, (sockaddr*)&a, sizeof a);
    fd_set w, e;
    FD_ZERO(&w); FD_ZERO(&e);
    FD_SET(s, &w); FD_SET(s, &e);
    timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    int r = select(0, nullptr, &w, &e, &tv);
    int res = 0;
    if (r > 0 && FD_ISSET(s, &w)) res = 1;
    else if (r > 0 && FD_ISSET(s, &e)) res = -1;
    closesocket(s);
    return res;
}

set<ip4> tcp_alive(Inventory& inv, const vector<ip4>& targets, int timeout_ms, bool overlay) {
    static const vector<int> LAN = {445, 80, 443, 22, 3389, 135};
    // peers on VPN overlays are mostly PCs/servers with ICMP blocked: try the Windows/remote-access ports first
    static const vector<int> OVL = {445, 3389, 22, 80, 443, 135, 139, 5985, 5900, 8080, 53, 8443};
    const vector<int>& P = overlay ? OVL : LAN;
    std::mutex mu;
    set<ip4> alive;
    parallel_for(targets.size(), 256, [&](size_t i) {
        for (int p : P) {
            if (g_stop) return;
            auto t0 = std::chrono::steady_clock::now();
            if (tcp_try(targets[i], p, timeout_ms) != 0) {  // open or RST: the host is there
                Host* h = inv.add(targets[i], "", "tcp-ping");
                std::lock_guard<std::mutex> lk(mu);
                alive.insert(targets[i]);
                if (h) {
                    std::lock_guard<std::recursive_mutex> lk2(inv.mu);
                    if (h->rtt_ms < 0) h->rtt_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
                }
                return;
            }
        }
    });
    return alive;
}

set<ip4> overlay_alive(Inventory& inv, const vector<ip4>& targets, const string& source, bool sweep) {
    // relayed paths (Tailscale DERP, Radmin relay, ZeroTier root) add 50-400 ms and the first packet may wait
    // for path setup, so: ICMP with 2.5 s, a second ICMP round for the silent ones, then TCP with 2.5 s
    set<ip4> alive;
    for (int round = 0; round < 2 && !g_stop; round++) {
        vector<ip4> todo;
        for (ip4 x : targets) if (!alive.count(x)) todo.push_back(x);
        if (todo.empty()) break;
        for (ip4 x : icmp_sweep(inv, todo, source, 2500, 256)) alive.insert(x);
    }
    vector<ip4> rest;
    for (ip4 x : targets) if (!alive.count(x)) rest.push_back(x);
    if (!rest.empty() && !g_stop)
        for (ip4 x : tcp_alive(inv, rest, sweep ? 2000 : 2500, !sweep)) alive.insert(x);
    for (ip4 x : alive) {
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        auto it = inv.hosts.find(x);
        if (it != inv.hosts.end()) it->second.info["vpn_reachable"] = true;
    }
    return alive;
}

int overlay_neighbors(Inventory& inv, unsigned long ifindex, const Net& net) {
    PMIB_IPNET_TABLE2 t = nullptr;
    if (GetIpNetTable2(AF_INET, &t) != NO_ERROR) return 0;
    int n = 0;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        auto& r = t->Table[i];
        if (r.InterfaceIndex != ifindex) continue;
        if (r.State == NlnsUnreachable || r.State == NlnsIncomplete) continue;
        ip4 a = ntohl(r.Address.Ipv4.sin_addr.s_addr);
        if (!net.contains(a) || !valid_host_ip(a) || a == (net.net | ~net.mask())) continue;
        string mac = r.PhysicalAddressLength == 6 ? mac_str(r.PhysicalAddress) : "";
        if (inv.add(a, mac, "vpn-neighbor")) n++;
    }
    FreeMibTable(t);
    return n;
}

vector<Net> overlay_routes(unsigned long ifindex, vector<ip4>& host_routes) {
    vector<Net> out;
    PMIB_IPFORWARD_TABLE2 t = nullptr;
    if (GetIpForwardTable2(AF_INET, &t) != NO_ERROR) return out;
    set<Net> seen;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        auto& r = t->Table[i];
        if (r.InterfaceIndex != ifindex) continue;
        ip4 a = ntohl(r.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr);
        int pl = r.DestinationPrefix.PrefixLength;
        if (pl == 0 || (a >> 24) >= 224 || (a >> 24) == 127 || (a >> 24) == 0) continue;
        if (pl == 32) { if (valid_host_ip(a)) host_routes.push_back(a); continue; }
        Net n = Net::make(a, pl);
        if (seen.insert(n).second) out.push_back(n);
    }
    FreeMibTable(t);
    return out;
}

bool run_capture(const std::wstring& cmdline, string& out, unsigned long timeout_ms) {
    SECURITY_ATTRIBUTES sa = {sizeof sa, nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = {};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi = {};
    std::wstring cl = cmdline;
    BOOL ok = CreateProcessW(nullptr, &cl[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return false; }
    std::atomic<bool> done{false};
    std::thread reader([&] {
        char buf[8192];
        DWORD n;
        while (ReadFile(rd, buf, sizeof buf, &n, nullptr) && n > 0) {
            out.append(buf, n);
            if (out.size() > (16u << 20)) break;
        }
        done = true;
    });
    if (WaitForSingleObject(pi.hProcess, timeout_ms) == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
    reader.join();
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    return code == 0;
}

static std::wstring find_tailscale_exe() {
    vector<std::wstring> c;
    wchar_t buf[MAX_PATH];
    for (const wchar_t* env : {L"ProgramFiles", L"ProgramW6432", L"ProgramFiles(x86)"}) {
        DWORD n = GetEnvironmentVariableW(env, buf, MAX_PATH);
        if (n && n < MAX_PATH) c.push_back(std::wstring(buf) + L"\\Tailscale\\tailscale.exe");
    }
    for (auto& p : c) if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) return p;
    wchar_t* part = nullptr;
    if (SearchPathW(nullptr, L"tailscale.exe", nullptr, MAX_PATH, buf, &part)) return buf;
    return L"";
}

bool tailscale_status(Json& st, string& err) {
    std::wstring exe = find_tailscale_exe();
    if (exe.empty()) { err = "tailscale.exe not found"; return false; }
    string out;
    run_capture(L"\"" + exe + L"\" status --json", out, 8000);
    size_t b = out.find('{');
    if (b == string::npos) { err = "no JSON from tailscale status: " + trim(out.substr(0, 200)); return false; }
    if (!Json::parse(out.substr(b), st)) { err = "could not parse tailscale status --json"; return false; }
    return true;
}

int port_scan(Inventory& inv, const vector<ip4>& ips, const vector<int>& ports, int timeout_ms, int workers) {
    vector<std::pair<ip4, int>> jobs;
    for (ip4 ip : ips) for (int p : ports) jobs.push_back({ip, p});
    std::atomic<int> open{0};
    parallel_for(jobs.size(), workers, [&](size_t i) {
        if (g_stop) return;
        if (tcp_try(jobs[i].first, jobs[i].second, timeout_ms) == 1) {
            open++;
            Host* h = inv.add(jobs[i].first, "", "tcp");
            if (h) {
                std::lock_guard<std::recursive_mutex> lk(inv.mu);
                h->ports[jobs[i].second]["name"] = port_name(jobs[i].second);
            }
        }
    });
    return open;
}

// ------------------------------------------------------------------ WinHTTP
static HINTERNET g_http_direct = nullptr, g_http_proxy = nullptr;
static std::once_flag g_http_once;

static void http_init() {
    std::call_once(g_http_once, [] {
        g_http_direct = WinHttpOpen(L"Mozilla/5.0 netrecon", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        g_http_proxy = WinHttpOpen(L"Mozilla/5.0 netrecon", 4 /*WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY*/, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!g_http_proxy)
            g_http_proxy = WinHttpOpen(L"Mozilla/5.0 netrecon", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        DWORD protos = 0x00000008 | 0x00000020 | 0x00000080 | 0x00000200 | 0x00002000;  // SSL3..TLS1.3
        for (HINTERNET s : {g_http_direct, g_http_proxy})
            if (s && !WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &protos, sizeof protos)) {
                DWORD p2 = 0x00000080 | 0x00000200 | 0x00000800;  // TLS1.0-1.2
                WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &p2, sizeof p2);
            }
    });
}

static string query_header(HINTERNET req, DWORD what) {
    DWORD sz = 0;
    WinHttpQueryHeaders(req, what, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &sz, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || sz == 0) return "";
    std::wstring w(sz / sizeof(wchar_t) + 1, 0);
    if (!WinHttpQueryHeaders(req, what, WINHTTP_HEADER_NAME_BY_INDEX, &w[0], &sz, WINHTTP_NO_HEADER_INDEX)) return "";
    w.resize(sz / sizeof(wchar_t));
    return narrow(w);
}

static string cert_names(HINTERNET req, map<string, string>* meta = nullptr) {
    PCCERT_CONTEXT c = nullptr;
    DWORD sz = sizeof c;
    if (!WinHttpQueryOption(req, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &c, &sz) || !c) return "";
    wchar_t sub[256] = {0}, iss[256] = {0};
    CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, sub, 256);
    CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, nullptr, iss, 256);
    if (meta) {
        SYSTEMTIME st;
        if (FileTimeToSystemTime(&c->pCertInfo->NotAfter, &st)) (*meta)["cert_expires"] = strfmt("%04d-%02d-%02d", st.wYear, st.wMonth, st.wDay);
        bool self = CertCompareCertificateName(X509_ASN_ENCODING, &c->pCertInfo->Subject, &c->pCertInfo->Issuer) != FALSE;
        (*meta)["cert_self_signed"] = self ? "1" : "0";
        DWORD bits = CertGetPublicKeyLength(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &c->pCertInfo->SubjectPublicKeyInfo);
        if (bits) (*meta)["cert_bits"] = std::to_string(bits);
        const char* alg = c->pCertInfo->SignatureAlgorithm.pszObjId;
        if (alg) (*meta)["cert_sigalg"] = alg;
        const char* kalg = c->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
        if (kalg) (*meta)["cert_keyalg"] = kalg;
    }
    CertFreeCertificateContext(c);
    string s = "CN=" + narrow(sub);
    string i = narrow(iss);
    if (!i.empty() && i != narrow(sub)) s += ", issuer=" + i;
    return s;
}

// generic request; returns false on transport failure
static bool http_request(HINTERNET session, const std::wstring& host, int port, const std::wstring& path, bool https,
                         int timeout_ms, size_t maxbytes, bool follow, map<string, string>& meta, string& body) {
    HINTERNET con = WinHttpConnect(session, host.c_str(), (INTERNET_PORT)port, 0);
    if (!con) return false;
    HINTERNET req = WinHttpOpenRequest(con, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       https ? WINHTTP_FLAG_SECURE : 0);
    bool ok = false;
    if (req) {
        WinHttpSetTimeouts(req, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
        if (https) {
            DWORD f = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                      SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
            WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &f, sizeof f);
        }
        if (!follow) {
            DWORD d = WINHTTP_DISABLE_REDIRECTS;
            WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &d, sizeof d);
        }
        if (WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(req, nullptr)) {
            ok = true;
            meta["status"] = query_header(req, WINHTTP_QUERY_STATUS_CODE);
            meta["server"] = query_header(req, WINHTTP_QUERY_SERVER);
            meta["location"] = query_header(req, WINHTTP_QUERY_LOCATION);
            meta["www-authenticate"] = query_header(req, WINHTTP_QUERY_WWW_AUTHENTICATE);
            if (https) meta["cert"] = cert_names(req, &meta);
            DWORD avail = 0;
            while (body.size() < maxbytes && WinHttpQueryDataAvailable(req, &avail) && avail) {
                string chunk(std::min<size_t>(avail, maxbytes - body.size()), 0);
                DWORD rd = 0;
                if (!WinHttpReadData(req, &chunk[0], (DWORD)chunk.size(), &rd) || !rd) break;
                body.append(chunk.data(), rd);
            }
        } else if (https) {
            meta["cert"] = cert_names(req, &meta);
        }
        WinHttpCloseHandle(req);
    }
    WinHttpCloseHandle(con);
    return ok;
}

bool http_get(const string& url, string& body, int* status, size_t maxbytes, int timeout_ms, bool use_proxy) {
    http_init();
    std::wstring w = widen(url);
    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof uc;
    wchar_t host[256], path[2048];
    uc.lpszHostName = host; uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 2048;
    wchar_t extra[1024];
    uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = 1024;
    if (!WinHttpCrackUrl(w.c_str(), 0, 0, &uc)) return false;
    map<string, string> meta;
    bool ok = http_request(use_proxy ? g_http_proxy : g_http_direct, host, uc.nPort, std::wstring(path) + extra,
                           uc.nScheme == INTERNET_SCHEME_HTTPS, timeout_ms, maxbytes, true, meta, body);
    if (status) *status = atoi(meta["status"].c_str());
    return ok;
}

static string html_title(const string& body) {
    static const std::regex rx("<title[^>]*>([\\s\\S]*?)</title>", std::regex::icase);
    std::smatch m;
    string head = body.substr(0, 16384);
    if (!std::regex_search(head, m, rx)) return "";
    string t = std::regex_replace(m[1].str(), std::regex("\\s+"), " ");
    t = trim(printable(t));
    return t.substr(0, 160);
}

static map<string, string> grab_http(ip4 ip, int port, bool https) {
    map<string, string> meta;
    string body;
    http_request(g_http_direct, widen(ipstr(ip)), port, L"/", https, 3000, 16384, false, meta, body);
    string t = html_title(body);
    if (!t.empty()) meta["title"] = t;
    for (auto it = meta.begin(); it != meta.end();) {
        if (it->second.empty()) it = meta.erase(it);
        else { if (it->second.size() > 160) it->second.resize(160); ++it; }
    }
    return meta;
}

static string grab_raw(ip4 ip, int port, const string& ask = "") {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return "";
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = htonl(ip);
    connect(s, (sockaddr*)&a, sizeof a);
    fd_set w;
    FD_ZERO(&w); FD_SET(s, &w);
    timeval tv = {2, 500000};
    string out;
    if (select(0, nullptr, &w, nullptr, &tv) > 0) {
        if (!ask.empty()) send(s, ask.data(), (int)ask.size(), 0);
        fd_set r;
        FD_ZERO(&r); FD_SET(s, &r);
        timeval tv2 = {2, 500000};
        if (select(0, &r, nullptr, nullptr, &tv2) > 0) {
            char buf[512];
            int n = recv(s, buf, sizeof buf, 0);
            if (n > 0) {
                string b(buf, n);
                std::replace(b.begin(), b.end(), '\r', ' ');
                std::replace(b.begin(), b.end(), '\n', ' ');
                out = printable(b).substr(0, ask.empty() ? 200 : 500);
            }
        }
    }
    closesocket(s);
    return out;
}

static bool is_rtsp(int port) { return port == 554 || port == 8554; }

// "Server:" of an RTSP service names the camera maker more often than the web page does. No stream is opened.
static string rtsp_server(ip4 ip, int port) {
    string b = grab_raw(ip, port, "OPTIONS rtsp://" + ipstr(ip) + ":" + std::to_string(port) + "/ RTSP/1.0\r\nCSeq: 1\r\n\r\n");
    if (!starts_with(b, "RTSP/")) return "";
    static const std::regex rx("server: *([^ ].*?)(  |$)", std::regex::icase);
    std::smatch m;
    return std::regex_search(b, m, rx) ? trim(m[1].str()).substr(0, 80) : "";
}

void banners(Inventory& inv, int workers) {
    http_init();
    vector<std::pair<ip4, int>> jobs;
    {
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        for (auto& kv : inv.hosts)
            for (auto& p : kv.second.ports)
                if (HTTPS_PORTS.count(p.first) || HTTP_PORTS.count(p.first) || BANNER_PORTS.count(p.first) || is_rtsp(p.first))
                    jobs.push_back({kv.first, p.first});
    }
    parallel_for(jobs.size(), workers, [&](size_t i) {
        if (g_stop) return;
        ip4 ip = jobs[i].first;
        int port = jobs[i].second;
        map<string, string> r;
        if (HTTPS_PORTS.count(port)) r = grab_http(ip, port, true);
        else if (HTTP_PORTS.count(port)) r = grab_http(ip, port, false);
        else if (is_rtsp(port)) {
            string b = rtsp_server(ip, port);
            if (!b.empty()) r["server"] = b;
        } else {
            string b = grab_raw(ip, port);
            if (!b.empty()) r["banner"] = b;
        }
        if (r.empty()) return;
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        auto& pm = inv.hosts[ip].ports[port];
        for (auto& kv : r) pm[kv.first] = kv.second;
    });
}

// does the server still accept TLS 1.0 / 1.1 ? (a session limited to those versions)
bool tls_legacy_ok(ip4 ip, int port) {
    static HINTERNET legacy = nullptr;
    static std::once_flag once;
    std::call_once(once, [] {
        legacy = WinHttpOpen(L"Mozilla/5.0 netrecon", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        DWORD p = 0x00000080 | 0x00000200;  // TLS1.0 | TLS1.1
        if (legacy) WinHttpSetOption(legacy, WINHTTP_OPTION_SECURE_PROTOCOLS, &p, sizeof p);
    });
    if (!legacy) return false;
    map<string, string> meta;
    string body;
    http_request(legacy, widen(ipstr(ip)), port, L"/", true, 3000, 256, false, meta, body);
    return !meta["cert"].empty() || !meta["status"].empty();
}

bool wifi_security(const string& guid, Json& out) {
    HMODULE dll = LoadLibraryW(L"wlanapi.dll");
    if (!dll) return false;
    typedef DWORD(WINAPI * fOpen)(DWORD, PVOID, PDWORD, PHANDLE);
    typedef DWORD(WINAPI * fClose)(HANDLE, PVOID);
    typedef DWORD(WINAPI * fEnum)(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST*);
    typedef DWORD(WINAPI * fQuery)(HANDLE, const GUID*, WLAN_INTF_OPCODE, PVOID, PDWORD, PVOID*, PWLAN_OPCODE_VALUE_TYPE);
    typedef VOID(WINAPI * fFree)(PVOID);
    auto pOpen = (fOpen)(void*)GetProcAddress(dll, "WlanOpenHandle");
    auto pClose = (fClose)(void*)GetProcAddress(dll, "WlanCloseHandle");
    auto pEnum = (fEnum)(void*)GetProcAddress(dll, "WlanEnumInterfaces");
    auto pQuery = (fQuery)(void*)GetProcAddress(dll, "WlanQueryInterface");
    auto pFree = (fFree)(void*)GetProcAddress(dll, "WlanFreeMemory");
    bool ok = false;
    HANDLE h = nullptr;
    DWORD ver = 0;
    if (pOpen && pClose && pEnum && pQuery && pFree && pOpen(2, nullptr, &ver, &h) == ERROR_SUCCESS) {
        PWLAN_INTERFACE_INFO_LIST list = nullptr;
        if (pEnum(h, nullptr, &list) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < list->dwNumberOfItems; i++) {
                auto& itf = list->InterfaceInfo[i];
                wchar_t g[64];
                StringFromGUID2(itf.InterfaceGuid, g, 64);
                if (lower(narrow(g)) != lower(guid)) continue;
                PWLAN_CONNECTION_ATTRIBUTES ca = nullptr;
                DWORD sz = 0;
                if (pQuery(h, &itf.InterfaceGuid, wlan_intf_opcode_current_connection, nullptr, &sz, (PVOID*)&ca, nullptr) == ERROR_SUCCESS) {
                    auto& sa = ca->wlanSecurityAttributes;
                    static const map<int, const char*> AUTH = {{1, "open"}, {2, "wep-shared"}, {3, "wpa-enterprise"}, {4, "wpa-psk"},
                        {5, "wpa-none"}, {6, "wpa2-enterprise"}, {7, "wpa2-psk"}, {8, "wpa3-enterprise-192"}, {9, "wpa3-sae"}, {10, "owe"}, {11, "wpa3-enterprise"}};
                    static const map<int, const char*> CIPH = {{0, "none"}, {1, "wep40"}, {2, "tkip"}, {4, "ccmp"}, {5, "wep104"}, {6, "bip"},
                        {8, "gcmp"}, {9, "gcmp-256"}, {10, "ccmp-256"}, {0x100, "wpa-use-group"}, {0x101, "wep"}};
                    auto a = AUTH.find((int)sa.dot11AuthAlgorithm);
                    auto c = CIPH.find((int)sa.dot11CipherAlgorithm);
                    out["security_enabled"] = (bool)sa.bSecurityEnabled;
                    out["auth"] = a == AUTH.end() ? std::to_string((int)sa.dot11AuthAlgorithm) : a->second;
                    out["cipher"] = c == CIPH.end() ? std::to_string((int)sa.dot11CipherAlgorithm) : c->second;
                    ok = true;
                    pFree(ca);
                }
            }
            pFree(list);
        }
        pClose(h, nullptr);
    }
    FreeLibrary(dll);
    return ok;
}

// ------------------------------------------------------------------ UDP helpers
static SOCKET udp_socket(ip4 bind_ip = 0, uint16_t port = 0) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return s;
    BOOL f = FALSE;
    DWORD br = 0;
    WSAIoctl(s, SIO_UDP_CONNRESET, &f, sizeof f, nullptr, 0, &br, nullptr, nullptr);
    DWORD to = 200;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof to);
    int rb = 1 << 20;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&rb, sizeof rb);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(bind_ip);
    a.sin_port = htons(port);
    bind(s, (sockaddr*)&a, sizeof a);
    return s;
}

static void udp_send(SOCKET s, ip4 ip, uint16_t port, const string& data) {
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(ip);
    sendto(s, data.data(), (int)data.size(), 0, (sockaddr*)&a, sizeof a);
}

static void udp_collect(SOCKET s, int wait_ms, const std::function<void(const uint8_t*, int, ip4)>& fn) {
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
    vector<char> buf(65536);
    while (std::chrono::steady_clock::now() < end && !g_stop) {
        sockaddr_in from = {};
        int fl = sizeof from;
        int n = recvfrom(s, buf.data(), (int)buf.size(), 0, (sockaddr*)&from, &fl);
        if (n <= 0) continue;
        fn((const uint8_t*)buf.data(), n, ntohl(from.sin_addr.s_addr));
    }
}

static void set_mcast(SOCKET s, ip4 my_ip) {
    in_addr a;
    a.s_addr = htonl(my_ip);
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, (const char*)&a, sizeof a);
    DWORD ttl = 255;
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, (const char*)&ttl, sizeof ttl);
}

// ------------------------------------------------------------------ NetBIOS
int netbios_scan(Inventory& inv, const vector<ip4>& ips) {
    SOCKET s = udp_socket();
    if (s == INVALID_SOCKET) return 0;
    string q;
    uint16_t tid = (uint16_t)GetTickCount();
    q += (char)(tid >> 8); q += (char)tid;
    q += string("\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00", 10);
    q += "\x20" "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    q += string("\x00\x00\x21\x00\x01", 5);
    for (ip4 ip : ips) { udp_send(s, ip, 137, q); Sleep(1); }
    int n = 0;
    udp_collect(s, 2500, [&](const uint8_t* d, int len, ip4 src) {
        if (len < 57) return;
        int num = d[56];
        if (57 + num * 18 > len) return;
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        Host* h = inv.add(src, "", "netbios");
        if (!h) return;
        n++;
        Json nb = Json::obj();
        Json names = Json::arr();
        for (int k = 0; k < num; k++) {
            const uint8_t* e = d + 57 + k * 18;
            string nm = printable(e, 15);
            uint8_t suf = e[15];
            bool grp = (be16(e + 16) & 0x8000) != 0;
            names.push(strfmt("%s<%02X>%s", nm.c_str(), suf, grp ? " (group)" : ""));
            if (suf == 0x00 && !grp) { nb["computer"] = nm; Inventory::add_name(*h, nm); }
            else if (suf == 0x00 && grp) nb["workgroup"] = nm;
            else if (suf == 0x20) nb["file_server"] = true;
            else if (suf == 0x1C && grp) { nb["domain_controller"] = true; nb["domain"] = nm; }
        }
        nb["names"] = names;
        if (57 + num * 18 + 6 <= len) {
            string mac = mac_str(d + 57 + num * 18);
            if (mac != "00:00:00:00:00:00") nb["mac"] = mac;
        }
        h->netbios = nb;
    });
    closesocket(s);
    return n;
}

// ------------------------------------------------------------------ reverse DNS
int reverse_dns(Inventory& inv, const vector<ip4>& ips) {
    std::atomic<int> n{0};
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(25);
    parallel_for(ips.size(), 64, [&](size_t i) {
        if (g_stop || std::chrono::steady_clock::now() > deadline) return;
        sockaddr_in a = {};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(ips[i]);
        char host[NI_MAXHOST];
        if (getnameinfo((sockaddr*)&a, sizeof a, host, sizeof host, nullptr, 0, NI_NAMEREQD) == 0) {
            inv.add(ips[i], "", "rdns", host);
            n++;
        }
    });
    return n;
}

// ------------------------------------------------------------------ mDNS / SSDP
static const char* MDNS_TYPES[] = {
    "_services._dns-sd._udp.local", "_workstation._tcp.local", "_ipp._tcp.local", "_ipps._tcp.local",
    "_printer._tcp.local", "_pdl-datastream._tcp.local", "_scanner._tcp.local", "_uscan._tcp.local", "_smb._tcp.local",
    "_afpovertcp._tcp.local", "_googlecast._tcp.local", "_airplay._tcp.local", "_raop._tcp.local", "_http._tcp.local",
    "_https._tcp.local", "_ssh._tcp.local", "_sftp-ssh._tcp.local", "_device-info._tcp.local", "_hap._tcp.local",
    "_sonos._tcp.local", "_spotify-connect._tcp.local", "_companion-link._tcp.local", "_rdlink._tcp.local",
    "_matter._tcp.local", "_home-assistant._tcp.local", "_esphomelib._tcp.local", "_axis-video._tcp.local", "_rtsp._tcp.local"};

void mdns_discover(Inventory& inv, ip4 my_ip, int wait_ms) {
    // legacy-unicast queries (source port != 5353) => responders answer unicast to us, no sniffer needed
    SOCKET s = udp_socket(my_ip, 0);
    if (s == INVALID_SOCKET) return;
    set_mcast(s, my_ip);
    const ip4 MC = (224u << 24) | 251;
    auto local_of = [&](ip4 src) { return src != 0; };
    auto handler = [&](const uint8_t* d, int n, ip4 src) {
        DnsMsg m;
        if (dns_parse(d, n, m)) mdns_ingest(inv, m, src, local_of(src));
    };
    uint16_t id = 0x4e52;
    for (auto t : MDNS_TYPES) udp_send(s, MC, 5353, dns_query_bytes(id++, {{t, 12}}, false));
    udp_collect(s, wait_ms, handler);
    vector<string> more;
    {
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        for (auto& t : inv.mdns_types) {
            bool known = false;
            for (auto k : MDNS_TYPES) if (t == k) known = true;
            if (!known && ends_with(t, ".local")) more.push_back(t);
        }
    }
    if (!more.empty()) {
        for (auto& t : more) udp_send(s, MC, 5353, dns_query_bytes(id++, {{t, 12}}, false));
        udp_collect(s, 2000, handler);
    }
    closesocket(s);
}

static map<string, string> parse_http_headers(const string& txt) {
    map<string, string> h;
    auto lines = split(txt, '\n');
    for (size_t i = 1; i < lines.size(); i++) {
        size_t c = lines[i].find(':');
        if (c == string::npos) continue;
        h[lower(trim(lines[i].substr(0, c)))] = trim(lines[i].substr(c + 1));
    }
    return h;
}

static string xml_tag(const string& xml, const string& tag) {
    size_t a = xml.find("<" + tag + ">");
    if (a == string::npos) return "";
    a += tag.size() + 2;
    size_t b = xml.find("</" + tag + ">", a);
    if (b == string::npos) return "";
    return printable(xml.substr(a, b - a)).substr(0, 120);
}

int ssdp_search(Inventory& inv, ip4 my_ip, int wait_ms) {
    SOCKET s = udp_socket(my_ip, 0);
    if (s == INVALID_SOCKET) return 0;
    set_mcast(s, my_ip);
    const ip4 MC = (239u << 24) | (255u << 16) | (255u << 8) | 250;
    string msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    udp_send(s, MC, 1900, msg);
    udp_send(s, MC, 1900, msg);
    map<string, ip4> locations;
    udp_collect(s, wait_ms, [&](const uint8_t* d, int n, ip4 src) {
        auto h = parse_http_headers(string((const char*)d, n));
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        Host* hh = inv.add(src, "", "ssdp");
        if (!hh) return;
        if (h.count("server")) hh->ssdp["server"] = h["server"];
        if (h.count("location") && is_private(src)) locations[h["location"]] = src;
    });
    closesocket(s);
    vector<std::pair<string, ip4>> locs(locations.begin(), locations.end());
    parallel_for(locs.size(), 16, [&](size_t i) {
        string xml;
        if (!http_get(locs[i].first, xml, nullptr, 65536, 3000, false) || xml.empty()) return;
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        Host* h = inv.add(locs[i].second);
        if (!h) return;
        for (auto tag : {"friendlyName", "manufacturer", "modelName", "modelNumber", "deviceType"}) {
            string v = xml_tag(xml, tag);
            if (!v.empty() && !h->ssdp.has(tag)) h->ssdp[tag] = v;
        }
        if (h->model.empty() && h->ssdp.has("modelName")) {
            vector<string> parts;
            for (auto k : {"manufacturer", "modelName", "modelNumber"}) if (h->ssdp.has(k)) parts.push_back(h->ssdp.at(k).str());
            h->model = join(parts, " ");
        }
    });
    return (int)locations.size();
}

// ------------------------------------------------------------------ DNS / AD
static bool dns_ask(ip4 server, const string& name, uint16_t type, DnsMsg& out) {
    SOCKET s = udp_socket();
    if (s == INVALID_SOCKET) return false;
    uint16_t id = (uint16_t)(GetTickCount() ^ type);
    udp_send(s, server, 53, dns_query_bytes(id, {{name, type}}, true));
    bool ok = false;
    udp_collect(s, 2000, [&](const uint8_t* d, int n, ip4 src) {
        if (ok || src != server) return;
        DnsMsg m;
        if (dns_parse(d, n, m) && m.id == id) { out = m; ok = true; }
    });
    closesocket(s);
    return ok;
}

Json ad_discovery(Inventory& inv, const vector<string>& dns_servers, const vector<string>& domains) {
    Json out = Json::obj();
    for (auto& dom : domains) {
        for (auto& srv : dns_servers) {
            ip4 sip;
            if (!parse_ip(srv, sip)) continue;
            DnsMsg m;
            if (!dns_ask(sip, "_ldap._tcp.dc._msdcs." + dom, 33, m)) continue;
            Json dcs = Json::arr();
            for (auto& rr : m.rrs) {
                if (rr.type != 33 || rr.a.empty()) continue;
                Json dc = Json::obj();
                dc["name"] = rr.a;
                Json ips = Json::arr();
                DnsMsg am;
                if (dns_ask(sip, rr.a, 1, am))
                    for (auto& ar : am.rrs)
                        if (ar.type == 1 && !ar.a.empty()) {
                            ips.push(ar.a);
                            std::lock_guard<std::recursive_mutex> lk(inv.mu);
                            Host* h = inv.add(ar.a, "", "ad-srv", rr.a);
                            if (h) h->info["domain_controller"] = dom;
                        }
                dc["ips"] = ips;
                dcs.push(dc);
            }
            if (dcs.size()) {
                Json d = Json::obj();
                d["dns_server"] = srv;
                d["domain_controllers"] = dcs;
                out[dom] = d;
                vector<string> names;
                for (auto& x : dcs.a) names.push_back(x.at("name").str());
                logf('+', "AD domain %s: DCs %s", dom.c_str(), join(names, ", ").c_str());
                break;
            }
        }
    }
    return out;
}

// ------------------------------------------------------------------ SNMP (v2c and v3, hand-rolled BER; v3 security in snmp3.cpp)
static string ber_len(size_t n) {
    if (n < 128) return string(1, (char)n);
    string b;
    while (n) { b.insert(b.begin(), (char)(n & 255)); n >>= 8; }
    return string(1, (char)(0x80 | b.size())) + b;
}
string ber_tlv(uint8_t tag, const string& v) { return string(1, (char)tag) + ber_len(v.size()) + v; }
string ber_int(long long v) {
    string b;
    do { b.insert(b.begin(), (char)(v & 255)); v >>= 8; } while (v != 0 && v != -1);
    if ((v == 0 && (b[0] & 0x80)) || (v == -1 && !(b[0] & 0x80))) b.insert(b.begin(), (char)(v & 255));
    return ber_tlv(0x02, b);
}
static string ber_oid(const string& oid) {
    auto p = split(oid, '.');
    if (p.size() < 2) return ber_tlv(0x06, "");
    string b(1, (char)(atoi(p[0].c_str()) * 40 + atoi(p[1].c_str())));
    for (size_t i = 2; i < p.size(); i++) {
        unsigned long v = strtoul(p[i].c_str(), nullptr, 10);
        string enc(1, (char)(v & 0x7F));
        v >>= 7;
        while (v) { enc.insert(enc.begin(), (char)(0x80 | (v & 0x7F))); v >>= 7; }
        b += enc;
    }
    return ber_tlv(0x06, b);
}
static string snmp_pdu(uint8_t pdu, int reqid, int a, int b, const vector<string>& oids) {
    string vbl;
    for (auto& o : oids) vbl += ber_tlv(0x30, ber_oid(o) + string("\x05\x00", 2));
    return ber_tlv(pdu, ber_int(reqid) + ber_int(a) + ber_int(b) + ber_tlv(0x30, vbl));
}
static string snmp_msg(const string& comm, uint8_t pdu, int reqid, int a, int b, const vector<string>& oids) {
    return ber_tlv(0x30, ber_int(1) + ber_tlv(0x04, comm) + snmp_pdu(pdu, reqid, a, b, oids));
}

struct SnmpVal { string oid; Json val; bool end = false; string raw; };  // raw: octet string as received

static string oid_decode(const uint8_t* v, size_t n) {
    if (!n) return "";
    string s = std::to_string(v[0] / 40) + "." + std::to_string(v[0] % 40);
    unsigned long cur = 0;
    for (size_t i = 1; i < n; i++) {
        cur = (cur << 7) | (v[i] & 0x7F);
        if (!(v[i] & 0x80)) { s += "." + std::to_string(cur); cur = 0; }
    }
    return s;
}

// response or report PDU
static bool snmp_parse_pdu(Ber msg, int& reqid, vector<SnmpVal>& vbs) {
    uint8_t t; const uint8_t* v; size_t l;
    if (!msg.next(t, v, l) || (t != 0xA2 && t != 0xA8)) return false;
    Ber pdu{v, l};
    if (!pdu.next(t, v, l)) return false;
    reqid = 0;
    for (size_t i = 0; i < l; i++) reqid = (reqid << 8) | v[i];
    if (!pdu.next(t, v, l) || !pdu.next(t, v, l)) return false;  // error status, index
    if (!pdu.next(t, v, l) || t != 0x30) return false;
    Ber list{v, l};
    while (list.next(t, v, l)) {
        if (t != 0x30) continue;
        Ber vb{v, l};
        uint8_t ot, vt; const uint8_t *ov, *vv; size_t ol, vl;
        if (!vb.next(ot, ov, ol) || ot != 0x06 || !vb.next(vt, vv, vl)) continue;
        SnmpVal sv;
        sv.oid = oid_decode(ov, ol);
        switch (vt) {
            case 0x02: case 0x41: case 0x42: case 0x43: case 0x46: {
                long long x = (vt == 0x02 && vl && (vv[0] & 0x80)) ? -1 : 0;
                for (size_t i = 0; i < vl && i < 8; i++) x = (x << 8) | vv[i];
                sv.val = x;
                break;
            }
            case 0x04: {
                bool pr = vl > 0;
                sv.raw.assign((const char*)vv, vl);
                for (size_t i = 0; i < vl; i++) if (vv[i] < 0x20 && vv[i] != '\r' && vv[i] != '\n' && vv[i] != '\t' && !(i == vl - 1 && vv[i] == 0)) pr = false;
                sv.val = pr ? printable(vv, vl) : (vl == 6 ? mac_str(vv) : to_hex(vv, vl));
                break;
            }
            case 0x06: sv.val = oid_decode(vv, vl); break;
            case 0x40: if (vl == 4) sv.val = ipstr(be32(vv)); break;
            case 0x05: case 0x80: case 0x81: case 0x82: sv.end = true; break;
            default: sv.val = to_hex(vv, vl);
        }
        vbs.push_back(sv);
    }
    return true;
}

static bool snmp_parse(const uint8_t* d, size_t n, string& comm, int& reqid, vector<SnmpVal>& vbs) {
    Ber top{d, n};
    uint8_t t; const uint8_t* v; size_t l;
    if (!top.next(t, v, l) || t != 0x30) return false;
    Ber msg{v, l};
    if (!msg.next(t, v, l)) return false;           // version
    if (!msg.next(t, v, l) || t != 0x04) return false;
    comm.assign((const char*)v, l);
    return snmp_parse_pdu(msg, reqid, vbs);
}

// One v3 question. Follows the device's clock and engine ID when it corrects them; why = its reason for refusing
static bool snmp3_request(SOCKET s, ip4 ip, SnmpV3& v3, uint8_t pdu, int rid, int a, int b, const vector<string>& oids, const string& context,
                          vector<SnmpVal>& vbs, string& why) {
    vector<char> buf(65536);
    int corrections = 0;
    why = "no answer to the user (often a wrong privacy password or protocol)";
    for (int attempt = 0; attempt < 2; attempt++) {
        string m = v3.build(rid, snmp_pdu(pdu, rid, a, b, oids), context);
        if (m.empty()) { why = "Windows refused the encryption (FIPS mode blocks MD5 and DES)"; return false; }
        udp_send(s, ip, 161, m);
        for (;;) {
            sockaddr_in from = {};
            int fl = sizeof from;
            int n = recvfrom(s, buf.data(), (int)buf.size(), 0, (sockaddr*)&from, &fl);
            if (n <= 0) break;
            Snmp3Msg r;
            if (ntohl(from.sin_addr.s_addr) != ip || !snmp3_open((const uint8_t*)buf.data(), n, &v3, r) || r.msgid != rid) continue;
            vbs.clear();
            int id;
            if (!snmp_parse_pdu(Ber{(const uint8_t*)r.pdu.data(), r.pdu.size()}, id, vbs)) continue;
            if (!r.report) { if (id == rid) return true; continue; }
            string oid = vbs.empty() ? "" : vbs[0].oid;
            why = snmp3_report_text(oid);
            bool fix = starts_with(oid, "1.3.6.1.6.3.15.1.1.2.") || starts_with(oid, "1.3.6.1.6.3.15.1.1.4.");
            if (!fix || ++corrections > 2) return false;
            v3.set_engine(r.engine);
            attempt--;
            break;
        }
    }
    return false;
}

static const vector<std::pair<string, string>> SYS_OIDS = {
    {"1.3.6.1.2.1.1.1.0", "sysDescr"}, {"1.3.6.1.2.1.1.2.0", "sysObjectID"}, {"1.3.6.1.2.1.1.5.0", "sysName"},
    {"1.3.6.1.2.1.1.6.0", "sysLocation"}, {"1.3.6.1.2.1.1.4.0", "sysContact"}, {"1.3.6.1.2.1.1.3.0", "sysUpTime"}};

// Firmware version. Asked in a second request, only from hosts that answered the first: an agent that refuses a whole request
// because of one unknown OID must still be identified by its sysDescr.
static const vector<std::pair<string, string>> FW_OIDS = {
    {"1.3.6.1.4.1.14988.1.1.4.4.0", "rosVersion"},                                                       // MIKROTIK-MIB mtxrLicVersion
    {"1.3.6.1.2.1.47.1.1.1.1.10.1", "swRevision"}, {"1.3.6.1.2.1.47.1.1.1.1.9.1", "fwRevision"}};        // ENTITY-MIB, first unit

// What the device does in the network. A separate question for the same reason as the firmware one.
static const vector<std::pair<string, string>> ROLE_OIDS = {
    {"1.3.6.1.2.1.1.7.0", "sysServices"}, {"1.3.6.1.2.1.17.1.2.0", "bridgePorts"},          // OSI layers it works on, ports of its bridge
    {"1.3.6.1.2.1.17.2.15.0", "stpForwardDelay"}, {"1.0.8802.1.1.2.1.3.6.0", "ownCaps"}};     // spanning tree, its own LLDP capabilities

static Json cap_list(const string& raw) {  // LLDP capability bits
    Json a = Json::arr();
    static const char* names[] = {"other", "repeater", "bridge", "wlan-ap", "router", "telephone", "docsis", "station"};
    if (!raw.empty()) for (int i = 0; i < 8; i++) if ((uint8_t)raw[0] & (0x80 >> i)) a.push(names[i]);
    return a;
}

static void store_role(Host& h, const vector<SnmpVal>& vbs) {
    for (auto& vb : vbs)
        for (auto& o : ROLE_OIDS)
            if (vb.oid == o.first && !vb.end) { if (o.second == "ownCaps") h.snmp[o.second] = cap_list(vb.raw); else h.snmp[o.second] = vb.val; }
}

static void snmp_roles(SOCKET s, Inventory& inv, const map<string, string>& found) {
    vector<string> oids;
    for (auto& o : ROLE_OIDS) oids.push_back(o.first);
    for (auto& kv : found) {
        ip4 ip;
        if (!parse_ip(kv.first, ip)) continue;
        udp_send(s, ip, 161, snmp_msg(kv.second, 0xA0, 0x4e56, 0, 0, oids));
        Sleep(1);
    }
    udp_collect(s, 1500, [&](const uint8_t* d, int n, ip4 src) {
        string comm; int rid; vector<SnmpVal> vbs;
        if (!snmp_parse(d, n, comm, rid, vbs) || rid != 0x4e56) return;
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        if (Host* h = inv.find(ipstr(src))) store_role(*h, vbs);
    });
}

static void snmp_firmware(SOCKET s, Inventory& inv, const map<string, string>& found) {
    vector<string> oids;
    for (auto& o : FW_OIDS) oids.push_back(o.first);
    for (auto& kv : found) {
        ip4 ip;
        if (!parse_ip(kv.first, ip)) continue;
        udp_send(s, ip, 161, snmp_msg(kv.second, 0xA0, 0x4e53, 0, 0, oids));
        Sleep(1);
    }
    udp_collect(s, 1500, [&](const uint8_t* d, int n, ip4 src) {
        string comm; int rid; vector<SnmpVal> vbs;
        if (!snmp_parse(d, n, comm, rid, vbs) || rid != 0x4e53) return;
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        Host* h = inv.find(ipstr(src));
        if (!h) return;
        for (auto& vb : vbs)
            for (auto& o : FW_OIDS)
                if (vb.oid == o.first && !vb.end && !vb.val.str().empty()) h->snmp[o.second] = vb.val.str().substr(0, 80);
    });
}

map<string, string> snmp_sweep(Inventory& inv, const vector<ip4>& ips, const vector<string>& comms) {
    SOCKET s = udp_socket();
    map<string, string> found;
    if (s == INVALID_SOCKET) return found;
    vector<string> oids;
    for (auto& o : SYS_OIDS) oids.push_back(o.first);
    for (auto& c : comms) {
        string m = snmp_msg(c, 0xA0, 0x4e52, 0, 0, oids);
        for (ip4 ip : ips) { udp_send(s, ip, 161, m); Sleep(1); }
    }
    udp_collect(s, 2500, [&](const uint8_t* d, int n, ip4 src) {
        string comm; int rid; vector<SnmpVal> vbs;
        if (!snmp_parse(d, n, comm, rid, vbs)) return;
        Json vals = Json::obj();
        for (auto& vb : vbs)
            for (auto& o : SYS_OIDS)
                if (vb.oid == o.first && !vb.end) vals[o.second] = vb.val;
        if (!vals.size()) return;
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        Host* h = inv.add(src, "", "snmp");
        if (!h || h->snmp.has("community")) return;
        vals["community"] = comm;
        h->snmp = vals;
        if (vals.has("sysName")) Inventory::add_name(*h, vals.at("sysName").str());
        found[ipstr(src)] = comm;
    });
    if (!found.empty() && !g_stop) snmp_firmware(s, inv, found);
    if (!found.empty() && !g_stop) snmp_roles(s, inv, found);
    closesocket(s);
    return found;
}

map<string, SnmpV3> snmp3_sweep(Inventory& inv, const vector<ip4>& ips, const vector<SnmpV3User>& users) {
    map<string, SnmpV3> found;
    SOCKET s = udp_socket();
    if (s == INVALID_SOCKET || users.empty()) return found;
    // the discovery question carries no username and no secret; only devices that speak v3 are asked with a login
    string q = snmp3_discovery(0x4e53);
    for (ip4 ip : ips) { udp_send(s, ip, 161, q); Sleep(1); }
    map<ip4, Snmp3Engine> agents;
    udp_collect(s, 2500, [&](const uint8_t* d, int n, ip4 src) {
        Snmp3Msg r;
        if (snmp3_open(d, n, nullptr, r) && r.msgid == 0x4e53 && !r.engine.id.empty()) agents[src] = r.engine;
    });
    closesocket(s);
    vector<std::pair<ip4, Snmp3Engine>> list(agents.begin(), agents.end());
    vector<string> oids;
    for (auto& o : SYS_OIDS) oids.push_back(o.first);
    std::mutex mu;
    int refused = 0;
    parallel_for(list.size(), 32, [&](size_t i) {
        ip4 ip = list[i].first;
        string whys;
        SOCKET c = udp_socket();
        if (c == INVALID_SOCKET) return;
        DWORD to = 1500;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof to);
        for (auto& u : users) {
            if (g_stop) break;
            SnmpV3 v3(u, list[i].second);
            vector<SnmpVal> vbs;
            string why;
            if (!snmp3_request(c, ip, v3, 0xA0, 0x4e54, 0, 0, oids, "", vbs, why)) {
                whys += (whys.empty() ? "" : "; ") + u.user + ": " + why;
                continue;
            }
            if (std::all_of(vbs.begin(), vbs.end(), [](const SnmpVal& v) { return v.end; })) {
                whys += (whys.empty() ? "" : "; ") + u.user + ": accepted, but the user may not read anything" +
                        (u.priv.empty() ? " (it may need a privacy password, or a view on the device)" : " (give it a read view on the device)");
                continue;
            }
            vector<string> fw_oids;
            for (auto& o : FW_OIDS) fw_oids.push_back(o.first);
            vector<SnmpVal> fw;
            if (!snmp3_request(c, ip, v3, 0xA0, 0x4e55, 0, 0, fw_oids, "", fw, why)) fw.clear();
            vector<string> role_oids;
            for (auto& o : ROLE_OIDS) role_oids.push_back(o.first);
            vector<SnmpVal> role;
            if (!snmp3_request(c, ip, v3, 0xA0, 0x4e56, 0, 0, role_oids, "", role, why)) role.clear();
            std::lock_guard<std::recursive_mutex> lk(inv.mu);
            Host* h = inv.add(ip, "", "snmp");
            if (!h) break;
            if (h->snmp.t != Json::Obj) h->snmp = Json::obj();
            for (auto& vb : vbs)
                for (auto& o : SYS_OIDS)
                    if (vb.oid == o.first && !vb.end) h->snmp[o.second] = vb.val;
            for (auto& vb : fw)
                for (auto& o : FW_OIDS)
                    if (vb.oid == o.first && !vb.end && !vb.val.str().empty()) h->snmp[o.second] = vb.val.str().substr(0, 80);
            store_role(*h, role);
            h->snmp["v3"] = u.priv.empty() ? u.auth.empty() ? "noAuthNoPriv" : "authNoPriv" : "authPriv";
            if (h->snmp.has("sysName")) Inventory::add_name(*h, h->snmp.at("sysName").str());
            std::lock_guard<std::mutex> lk2(mu);
            found.emplace(ipstr(ip), v3);
            whys.clear();
            break;
        }
        closesocket(c);
        if (whys.empty()) return;
        std::lock_guard<std::mutex> lk(mu);
        if (++refused <= 20) logf('!', "  SNMP v3 on %s: %s", ipstr(ip).c_str(), whys.c_str());
    });
    logf(found.empty() ? '*' : '+', "SNMP v3: %zu devices speak it, %zu accepted a login", list.size(), found.size());
    return found;
}

// base table over v2c (comm), or over v3 when there is a session; context = v3 context name (Cisco "vlan-10")
static map<string, Json> snmp_walk(const string& ip, const string& comm, SnmpV3* v3, const string& base, const string& context = "", size_t max_rows = 20000, bool raw = false) {
    map<string, Json> out;
    ip4 a;
    if (!parse_ip(ip, a)) return out;
    SOCKET s = udp_socket();
    if (s == INVALID_SOCKET) return out;
    DWORD to = 1500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof to);
    string cur = base;
    int rid = 1000;
    vector<char> buf(65536);
    while (out.size() < max_rows && !g_stop) {
        rid++;
        string m = v3 ? "" : snmp_msg(comm, 0xA5, rid, 0, 30, {cur}), why;
        vector<SnmpVal> vbs;
        bool got = v3 && snmp3_request(s, a, *v3, 0xA5, rid, 0, 30, {cur}, context, vbs, why);
        for (int attempt = 0; attempt < 2 && !got && !v3; attempt++) {
            udp_send(s, a, 161, m);
            for (;;) {
                int n = recv(s, buf.data(), (int)buf.size(), 0);
                if (n <= 0) break;
                string c; int r; vbs.clear();
                if (snmp_parse((const uint8_t*)buf.data(), n, c, r, vbs) && r == rid) { got = true; break; }
            }
        }
        if (!got || vbs.empty()) break;
        bool done = false;
        for (auto& vb : vbs) {
            if (!starts_with(vb.oid, base + ".") || vb.oid == cur || vb.end) { done = true; break; }
            out[vb.oid.substr(base.size() + 1)] = raw ? Json(vb.raw) : vb.val;
            cur = vb.oid;
        }
        if (done) break;
    }
    closesocket(s);
    return out;
}

static string mac_from_oid(const vector<string>& p, size_t from) {
    char b[24];
    snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", atoi(p[from].c_str()), atoi(p[from + 1].c_str()),
             atoi(p[from + 2].c_str()), atoi(p[from + 3].c_str()), atoi(p[from + 4].c_str()), atoi(p[from + 5].c_str()));
    return b;
}

Json snmp_switch(const string& ip, const string& comm, SnmpV3* v3) {
    auto ifname = snmp_walk(ip, comm, v3, "1.3.6.1.2.1.31.1.1.1.1");
    if (ifname.empty()) ifname = snmp_walk(ip, comm, v3, "1.3.6.1.2.1.2.2.1.2");
    auto bp2if = snmp_walk(ip, comm, v3, "1.3.6.1.2.1.17.1.4.1.2");
    Json vlan_names = Json::obj();
    for (auto& kv : snmp_walk(ip, comm, v3, "1.3.6.1.2.1.17.7.1.4.3.1.1"))
        if (kv.first.find('.') == string::npos) vlan_names[kv.first] = kv.second.str();
    struct E { string mac; int vlan; long long port; };
    vector<E> entries;
    for (auto& kv : snmp_walk(ip, comm, v3, "1.3.6.1.2.1.17.7.1.2.2.1.2")) {  // dot1qTpFdbPort
        auto p = split(kv.first, '.');
        if (p.size() == 7) entries.push_back({mac_from_oid(p, 1), atoi(p[0].c_str()), kv.second.num()});
    }
    if (entries.empty())
        for (auto& kv : snmp_walk(ip, comm, v3, "1.3.6.1.2.1.17.4.3.1.2")) {  // dot1dTpFdbPort
            auto p = split(kv.first, '.');
            if (p.size() == 6) entries.push_back({mac_from_oid(p, 0), 0, kv.second.num()});
        }
    if (entries.empty()) {  // Cisco: community@vlan, in v3 the context vlan-N
        auto vtp = snmp_walk(ip, comm, v3, "1.3.6.1.4.1.9.9.46.1.3.1.1.2");
        int cnt = 0;
        for (auto& kv : vtp) {
            int vid = atoi(split(kv.first, '.').back().c_str());
            if (vid >= 1002 && vid <= 1005) continue;
            if (++cnt > 200) break;
            string c = comm + "@" + std::to_string(vid), ctx = "vlan-" + std::to_string(vid);
            for (auto& b : snmp_walk(ip, c, v3, "1.3.6.1.2.1.17.1.4.1.2", ctx)) bp2if[b.first] = b.second;
            for (auto& f : snmp_walk(ip, c, v3, "1.3.6.1.2.1.17.4.3.1.2", ctx)) {
                auto p = split(f.first, '.');
                if (p.size() == 6) entries.push_back({mac_from_oid(p, 0), vid, f.second.num()});
            }
        }
    }
    Json ports = Json::obj();
    for (auto& e : entries) {
        string bp = std::to_string(e.port);
        string pname = "bridgeport" + bp;
        if (bp2if.count(bp)) {
            string ifidx = bp2if[bp].str();
            if (ifname.count(ifidx)) pname = ifname[ifidx].str();
        }
        Json m = Json::obj();
        m["mac"] = e.mac;
        m["vlan"] = e.vlan ? Json(e.vlan) : Json();
        ports[pname].push(m);
    }
    auto rem = snmp_walk(ip, comm, v3, "1.0.8802.1.1.2.1.4.1.1.9");
    auto loc = snmp_walk(ip, comm, v3, "1.0.8802.1.1.2.1.3.7.1.4");
    if (loc.empty()) loc = snmp_walk(ip, comm, v3, "1.0.8802.1.1.2.1.3.7.1.3");
    // what the neighbours say they are: LLDP capabilities (bits) and description, their MAC or IP
    map<string, Json> rcap, rdesc, rchassis, rport, rptype;
    if (!rem.empty()) {
        rcap = snmp_walk(ip, comm, v3, "1.0.8802.1.1.2.1.4.1.1.12", "", 20000, true);
        rdesc = snmp_walk(ip, comm, v3, "1.0.8802.1.1.2.1.4.1.1.10");
        rchassis = snmp_walk(ip, comm, v3, "1.0.8802.1.1.2.1.4.1.1.5", "", 20000, true);
        rptype = snmp_walk(ip, comm, v3, "1.0.8802.1.1.2.1.4.1.1.6");
        rport = snmp_walk(ip, comm, v3, "1.0.8802.1.1.2.1.4.1.1.7", "", 20000, true);
    }
    auto mac_or_ip = [](Json& n, const string& r) {
        if (r.size() == 6) n["mac"] = mac_str((const uint8_t*)r.data());
        else if (r.size() == 5 && r[0] == 1) n["ip"] = ipstr(be32((const uint8_t*)r.data() + 1));
    };
    Json lldp = Json::arr();
    for (auto& kv : rem) {
        auto p = split(kv.first, '.');
        if (p.size() < 3) continue;
        Json n = Json::obj();
        n["local_port"] = loc.count(p[1]) ? loc[p[1]].str() : p[1];
        n["remote"] = kv.second.str();
        if (rcap.count(kv.first)) n["caps"] = cap_list(rcap[kv.first].s);
        if (rdesc.count(kv.first)) n["desc"] = rdesc[kv.first].str().substr(0, 200);
        if (rport.count(kv.first) && rptype.count(kv.first) && rptype[kv.first].num() == 3) mac_or_ip(n, rport[kv.first].s);
        if (rchassis.count(kv.first)) mac_or_ip(n, rchassis[kv.first].s);
        lldp.push(n);
    }
    // the same from Cisco's CDP table
    Json cdp = Json::arr();
    auto ccap = snmp_walk(ip, comm, v3, "1.3.6.1.4.1.9.9.23.1.2.1.1.9", "", 20000, true);
    if (!ccap.empty()) {
        auto caddr = snmp_walk(ip, comm, v3, "1.3.6.1.4.1.9.9.23.1.2.1.1.4", "", 20000, true);
        auto cplat = snmp_walk(ip, comm, v3, "1.3.6.1.4.1.9.9.23.1.2.1.1.8");
        for (auto& kv : ccap) {
            string a = caddr.count(kv.first) ? caddr[kv.first].s : "", c = kv.second.s;
            if (a.size() != 4 || c.size() != 4) continue;
            uint32_t bits = be32((const uint8_t*)c.data());
            Json n = Json::obj(), caps = Json::arr();
            if (bits & 0x01) caps.push("router");
            if (bits & 0x0A) caps.push("bridge");
            if (bits & 0x80) caps.push("telephone");
            n["ip"] = ipstr(be32((const uint8_t*)a.data()));
            n["caps"] = caps;
            n["desc"] = cplat.count(kv.first) ? cplat[kv.first].str().substr(0, 200) : "";
            cdp.push(n);
        }
    }
    Json out = Json::obj();
    out["ports"] = ports;
    out["vlan_names"] = vlan_names;
    out["lldp"] = lldp;
    if (cdp.size()) out["cdp"] = cdp;
    out["mac_count"] = (long long)entries.size();
    return out;
}

// ------------------------------------------------------------------ what is it: cameras and phones
// Asks the hosts themselves: ONVIF (WS-Discovery, UDP 3702) and Hikvision SADP (UDP 37020) for cameras, SIP OPTIONS (UDP 5060, does not
// ring) for phones. Questions only, no login. Answers go to Host::info, classify() weighs them.
int role_probe(Inventory& inv, const vector<ip4>& ips, ip4 my_ip, bool multicast) {
    SOCKET s = udp_socket(multicast ? my_ip : 0);
    if (s == INVALID_SOCKET) return 0;
    const string id = "4e52-" + std::to_string(GetTickCount());
    const string onvif =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" "
        "xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" "
        "xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\"><e:Header><w:MessageID>uuid:84ede3de-7dec-11d0-c360-" + strfmt("%012x", (unsigned)GetTickCount()) +
        "</w:MessageID><w:To e:mustUnderstand=\"true\">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"
        "<w:Action e:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>"
        "<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>";
    const string sadp = "<?xml version=\"1.0\" encoding=\"utf-8\"?><Probe><Uuid>84EDE3DE-7DEC-11D0-C360-F01234567890</Uuid><Types>inquiry</Types></Probe>";
    if (multicast) {
        set_mcast(s, my_ip);
        const ip4 MC = (239u << 24) | (255u << 16) | (255u << 8) | 250;
        udp_send(s, MC, 3702, onvif);
        udp_send(s, MC, 37020, sadp);
    }
    sockaddr_in me = {};
    int ml = sizeof me;
    getsockname(s, (sockaddr*)&me, &ml);
    const int lport = ntohs(me.sin_port);
    set<ip4> asked(ips.begin(), ips.end()), known;
    auto collect = [&](int ms) {
        udp_collect(s, ms, [&](const uint8_t* d, int n, ip4 src) {
            string a((const char*)d, n), key, val;
            if (starts_with(a, "SIP/2.0 ")) {
                auto h = parse_http_headers(a);
                key = "sip";
                val = h.count("user-agent") ? h["user-agent"] : h.count("server") ? h["server"] : "";
            } else if (a.find("NetworkVideoTransmitter") != string::npos || a.find("onvif://www.onvif.org") != string::npos) {
                key = "onvif";
                for (auto k : {"onvif://www.onvif.org/name/", "onvif://www.onvif.org/hardware/"}) {
                    size_t p = a.find(k);
                    if (p == string::npos) continue;
                    p += strlen(k);
                    val += (val.empty() ? "" : " ") + a.substr(p, a.find_first_of(" <\r\n\t", p) - p);
                }
                for (size_t p; (p = val.find("%20")) != string::npos;) val.replace(p, 3, " ");
            } else if (a.find("ProbeMatch") != string::npos && a.find("DeviceSN") != string::npos) {
                key = "sadp";
                val = "Hikvision " + xml_tag(a, "DeviceDescription");
            } else return;
            std::lock_guard<std::recursive_mutex> lk(inv.mu);
            Host* h = inv.find(ipstr(src));
            if (!h) return;   // only hosts the sweep knows
            val = trim(printable(val)).substr(0, 120);
            if (!h->info.has(key) || h->info.at(key).str().empty()) h->info[key] = val.empty() ? "yes" : val;
            if (h->model.empty() && !val.empty() && key != "sip") h->model = val;
            known.insert(src);
        });
    };
    int sent = 0;
    for (ip4 ip : ips) {
        if (g_stop) break;
        udp_send(s, ip, 3702, onvif);
        string t = ipstr(ip), from = my_ip ? ipstr(my_ip) : "0.0.0.0";
        udp_send(s, ip, 5060, "OPTIONS sip:" + t + " SIP/2.0\r\nVia: SIP/2.0/UDP " + from + ":" + std::to_string(lport) + ";branch=z9hG4bK" + id + ";rport\r\nMax-Forwards: 70\r\n"
                 "From: <sip:netrecon@" + from + ">;tag=" + id + "\r\nTo: <sip:" + t + ">\r\nCall-ID: " + id + t + "\r\nCSeq: 1 OPTIONS\r\n"
                 "Contact: <sip:netrecon@" + from + ":" + std::to_string(lport) + ">\r\nAccept: application/sdp\r\nContent-Length: 0\r\n\r\n");
        Sleep(1);
        if (++sent % 64 == 0) collect(50);   // keep the receive buffer from filling up on large networks
    }
    collect(2500);
    closesocket(s);
    return (int)known.size();
}

// ------------------------------------------------------------------ public IP
static string json_field(const string& body, const string& key) {
    std::smatch m;
    std::regex rx("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
    return std::regex_search(body, m, rx) ? m[1].str() : "";
}

Json public_info() {
    Json out = Json::obj();
    for (auto url : {"https://ipinfo.io/json", "https://api.ipify.org?format=json"}) {
        string body;
        int st = 0;
        if (!http_get(url, body, &st, 8192, 5000, true) || st != 200) continue;
        for (auto k : {"ip", "org", "city", "country", "hostname"}) {
            string v = json_field(body, k);
            if (!v.empty()) out[k] = v;
        }
        if (out.has("ip")) break;
    }
    return out;
}
