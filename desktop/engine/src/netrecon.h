// NetRecon for Windows - native C++ port
// Shared declarations: utilities, JSON, inventory, module interfaces.
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
typedef int nr_socklen;
#define NR_CLOSE closesocket
#else  // POSIX build: only used for unit tests of the portable parts
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
typedef int SOCKET;
#define INVALID_SOCKET (-1)
#define NR_CLOSE close
typedef socklen_t nr_socklen;
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#define NETRECON_VERSION "1.0.18-win"

using std::map;
using std::set;
using std::string;
using std::vector;
typedef uint32_t ip4;  // host byte order

// ------------------------------------------------------------------ JSON
struct Json {
    enum Type { Null, Bool, Int, Num, Str, Arr, Obj } t = Null;
    bool b = false;
    long long i = 0;
    double d = 0;
    string s;
    vector<Json> a;
    map<string, Json> o;

    Json() {}
    Json(std::nullptr_t) {}
    Json(bool v) : t(Bool), b(v) {}
    template <class I, typename std::enable_if<std::is_integral<I>::value && !std::is_same<I, bool>::value, int>::type = 0>
    Json(I v) : t(Int), i((long long)v) {}
    Json(double v) : t(Num), d(v) {}
    Json(const char* v) : t(Str), s(v ? v : "") {}
    Json(const string& v) : t(Str), s(v) {}
    static Json arr() { Json j; j.t = Arr; return j; }
    static Json obj() { Json j; j.t = Obj; return j; }

    Json& operator[](const string& k) { if (t != Obj) { t = Obj; o.clear(); } return o[k]; }
    void push(const Json& v) { if (t != Arr) { t = Arr; a.clear(); } a.push_back(v); }
    bool has(const string& k) const { return t == Obj && o.count(k) && o.at(k).t != Null; }
    const Json& at(const string& k) const { static Json nul; auto it = o.find(k); return (t == Obj && it != o.end()) ? it->second : nul; }
    string str() const;
    long long num() const { return t == Int ? i : t == Num ? (long long)d : t == Bool ? b : 0; }
    bool truthy() const { return t == Bool ? b : t == Int ? i != 0 : t == Str ? !s.empty() : t == Arr ? !a.empty() : t == Obj ? !o.empty() : t == Num ? d != 0 : false; }
    size_t size() const { return t == Arr ? a.size() : t == Obj ? o.size() : 0; }
    void dump(string& out) const;
    string dump() const { string s_; dump(s_); return s_; }
    static bool parse(const string& text, Json& out);  // strict-enough RFC 8259 reader (for tailscale status --json)
};

// ------------------------------------------------------------------ utils
extern std::chrono::steady_clock::time_point g_t0;
extern std::atomic<bool> g_stop;
double elapsed();
void logf(char lvl, const char* fmt, ...);

// How far a scan is, for a program that runs this one: "@progress 42" lines on stdout, only with NETRECON_PROGRESS=1.
// A phase owns a part (0..1) of the whole scan; parallel_for and the ICMP sweep fill it by the work they have done.
void progress_begin();                        // the calling thread becomes the one whose loops are counted
void progress_phase(double from, double to);
void progress_step(double done);              // 0..1 of the current phase
bool progress_counts();                       // on, and called from the scan's own thread

string ipstr(ip4 h);
bool parse_ip(const string& s, ip4& out);
bool valid_host_ip(ip4 h);
bool is_private(ip4 h);
string vpn_range_kind(ip4 h);                                         // 26/8 Radmin, 25/8 Hamachi, 100.64/10 Tailscale/CGNAT
string vpn_adapter_kind(const string& friendly, const string& description);  // adapter name/driver -> VPN product, "" if not a VPN
string mac_str(const uint8_t* b);
string printable(const string& s);
string printable(const uint8_t* p, size_t n);
string lower(string s);
string trim(const string& s);
vector<string> split(const string& s, char d);
string join(const vector<string>& v, const string& sep);
bool starts_with(const string& s, const string& p);
bool ends_with(const string& s, const string& p);
string to_hex(const uint8_t* p, size_t n);
std::wstring widen(const string& s);
string narrow(const std::wstring& w);
string strfmt(const char* fmt, ...);
vector<int> parse_ports(const string& spec);
void parallel_for(size_t n, int workers, const std::function<void(size_t)>& fn);
inline uint16_t be16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
inline uint32_t be32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
string exe_dir();

struct Net {
    ip4 net = 0;
    int prefix = 24;
    ip4 mask() const { return prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - prefix)); }
    bool contains(ip4 a) const { return (a & mask()) == (net & mask()); }
    uint64_t count() const { return 1ull << (32 - prefix); }
    string str() const { return ipstr(net) + "/" + std::to_string(prefix); }
    bool operator<(const Net& o) const { return net != o.net ? net < o.net : prefix < o.prefix; }
    bool operator==(const Net& o) const { return net == o.net && prefix == o.prefix; }
    static Net make(ip4 a, int p) { Net n; n.prefix = p; n.net = a & n.mask(); return n; }
    static bool parse(const string& s, Net& out);
    vector<ip4> hosts() const;
};

// ------------------------------------------------------------------ inventory
struct Host {
    string ip;
    ip4 ipn = 0;
    string mac, vendor, model, os, type = "unknown", virt, switch_port;
    vector<string> hostnames;
    set<string> sources, mdns_services, mac_conflicts;
    map<int, map<string, string>> ports;
    int ttl = 0, ttl_passive = 0;
    double rtt_ms = -1, first_seen = 0;
    vector<string> type_reasons;
    set<int> vlans;
    Json netbios = Json::obj(), info = Json::obj(), ssdp = Json::obj(), snmp = Json::obj(), dhcp = Json::obj();
    Json audit = Json::arr();   // security findings
    Json probes = Json::obj();  // raw audit probe results
    int score = -1;
};

struct VlanInfo {
    set<string> macs;
    int frames = 0;
    vector<Json> dhcp;
    set<string> names;
};

struct Inventory {
    std::recursive_mutex mu;
    map<ip4, Host> hosts;
    map<string, set<string>> mac_names;
    map<string, Json> mac_hints;
    map<string, set<int>> mac_vlans;
    map<int, VlanInfo> vlans;
    map<string, Json> lldp, cdp, stp, dtp, vtp, fhrp, routing, dhcp_servers, switches;
    set<string> mdns_types;
    map<string, int> bproto;
    map<string, vector<std::pair<int, string>>> traceroutes;
    set<Net> extra_subnets;
    std::set<Net> foreign;        // the internet provider's private networks (deep scan): nothing in them is added
    vector<std::pair<Net, string>> overlays;   // VPN overlay networks (Radmin/Hamachi/Tailscale/ZeroTier/WireGuard...) seen on this laptop
    string overlay_of(ip4 ip) const;           // overlay kind for an address, "" if none
    Json ad = Json::obj(), pub = Json::obj(), local = Json::obj();
    vector<Json> findings;
    Json security = Json::obj();  // audit summary + network findings
    std::atomic<long> packets{0};
    string started, oui_source;
    bool admin = false, npcap = false;

    Host* add(const string& ip, const string& mac = "", const string& source = "", const string& name = "", int vlan = -1);
    Host* add(ip4 ip, const string& mac = "", const string& source = "", const string& name = "", int vlan = -1) {
        return add(ipstr(ip), mac, source, name, vlan);
    }
    Host* find(const string& ip);
    static void add_name(Host& h, const string& name);
    void vlan_seen(int vid, const string& mac);
};

void tag_overlay(const Inventory& inv, Host& h);  // mark VPN overlay peers (info.vpn_overlay, virtual, type reason)
// Tailscale: `tailscale status --json` -> peers added as hosts (source "tailscale", info.tailscale = online/direct/relay...).
// Returns the number of peers; summary gets tailnet/self/peer counts; routes gets the subnet routes peers advertise.
int tailscale_apply(Inventory& inv, const Json& st, Json& summary, vector<Net>& routes);
string tailscale_os_name(const string& ts_os);  // "windows" -> "Windows" ...
// SMB probe helpers (audit.cpp): request bytes + strict check that the server really chose SMB1 "NT LM 0.12"
string smb1_negotiate_bytes();
bool smb1_negotiate_accepted(const string& resp);

// ------------------------------------------------------------------ OUI
struct OuiDb {
    map<string, string> db;
    string source = "built-in (small)";
    void load();
    string lookup(const string& mac) const;
};
bool update_oui();

// ------------------------------------------------------------------ local adapter info
struct Adapter {
    string friendly, description, guid, mac;
    ip4 ip = 0;
    int prefix = 0;
    unsigned long iftype = 0;
    bool tunnel = false;  // layer-3 only (Wintun/WireGuard/Tailscale, PPP, tunnel): no ARP, no broadcast
    vector<ip4> gateways, dns;
    string dns_suffix, dhcp_server;
    bool dhcp = false, wifi = false, up = false;
    unsigned long ifindex = 0, metric = 0;
    uint64_t speed = 0;
};
vector<Adapter> list_adapters();
bool wifi_info(const string& guid, string& ssid, string& bssid);

// ------------------------------------------------------------------ probes (winnet.cpp)
extern const vector<int> COMMON_PORTS, QUICK_PORTS;
extern const set<int> HTTPS_PORTS, HTTP_PORTS, BANNER_PORTS;
string port_name(int p);
int arp_table(Inventory& inv, unsigned long ifindex, const vector<Net>& nets);
int arp_sweep(Inventory& inv, const vector<ip4>& targets, ip4 src);
vector<ip4> icmp_sweep(Inventory& inv, const vector<ip4>& targets, const string& source, int timeout_ms = 1000, int workers = 256);
set<ip4> tcp_alive(Inventory& inv, const vector<ip4>& targets, int timeout_ms = 1200, bool overlay = false);
// VPN overlays (Tailscale, WireGuard, Radmin, ZeroTier, relayed paths): unicast only, long timeouts, retries
set<ip4> overlay_alive(Inventory& inv, const vector<ip4>& targets, const string& source, bool sweep = false);  // sweep: whole subnet, fewer TCP ports
int overlay_neighbors(Inventory& inv, unsigned long ifindex, const Net& net);         // ARP/ND cache entries on an overlay adapter
vector<Net> overlay_routes(unsigned long ifindex, vector<ip4>& host_routes);         // routes via an overlay adapter (/32s = peers)
bool run_capture(const std::wstring& cmdline, string& out, unsigned long timeout_ms);  // hidden child process, stdout
bool tailscale_status(Json& st, string& err);                                       // runs tailscale.exe status --json
vector<std::pair<int, string>> traceroute(ip4 target, int max_hops = 20);
int port_scan(Inventory& inv, const vector<ip4>& ips, const vector<int>& ports, int timeout_ms, int workers);
void banners(Inventory& inv, int workers = 48);
int role_probe(Inventory& inv, const vector<ip4>& ips, ip4 my_ip, bool multicast);  // cameras (ONVIF, SADP) and phones (SIP) that say what they are
int netbios_scan(Inventory& inv, const vector<ip4>& ips);
int reverse_dns(Inventory& inv, const vector<ip4>& ips);
void mdns_discover(Inventory& inv, ip4 my_ip, int wait_ms);
int ssdp_search(Inventory& inv, ip4 my_ip, int wait_ms);
Json ad_discovery(Inventory& inv, const vector<string>& dns_servers, const vector<string>& domains);
map<string, string> snmp_sweep(Inventory& inv, const vector<ip4>& ips, const vector<string>& comms);
// BER helpers shared by winnet.cpp and snmp3.cpp
string ber_tlv(uint8_t tag, const string& v);
string ber_int(long long v);
struct Ber {
    const uint8_t* p;
    size_t n, off = 0;
    bool next(uint8_t& tag, const uint8_t*& v, size_t& len) {
        if (off + 2 > n) return false;
        tag = p[off++];
        size_t l = p[off++];
        if (l & 0x80) {
            int k = l & 0x7F;
            if (k > 4 || off + k > n) return false;
            l = 0;
            while (k--) l = (l << 8) | p[off++];
        }
        if (off + l > n) return false;
        v = p + off;
        len = l;
        off += l;
        return true;
    }
};
// SNMP v3 (snmp3.cpp)
struct SnmpV3User {
    string user, auth, auth_pass, priv, priv_pass;  // auth: "", md5, sha, sha256, sha512; priv: "", des, aes
    string auth_ku, priv_ku;                        // password keys, not yet bound to a device
    bool valid(string& why) const;
};
struct Snmp3Engine { string id; long long boots = 0, time = 0; };
struct Snmp3Msg { int msgid = 0; Snmp3Engine engine; string pdu; bool authed = false, report = false; };
struct SnmpV3 {  // one user on one device
    SnmpV3User u;
    Snmp3Engine eng;
    string akey, pkey;
    uint64_t salt = 0;
    std::chrono::steady_clock::time_point at;
    SnmpV3(const SnmpV3User& usr, const Snmp3Engine& e);
    void set_engine(const Snmp3Engine& e);
    string build(int msgid, const string& pdu, const string& context);  // "" when Windows refuses the cipher
};
vector<SnmpV3User> snmp3_users_from_env();  // NETRECON_SNMPV3 = JSON list; not on the command line, which every user of the PC can read
string snmp3_discovery(int msgid);
bool snmp3_open(const uint8_t* d, size_t n, const SnmpV3* s, Snmp3Msg& out);  // checks the digest, decrypts
string snmp3_report_text(const string& oid);
map<string, SnmpV3> snmp3_sweep(Inventory& inv, const vector<ip4>& ips, const vector<SnmpV3User>& users);
Json snmp_switch(const string& ip, const string& comm, SnmpV3* v3 = nullptr);
Json public_info();
bool http_get(const string& url, string& body, int* status = nullptr, size_t maxbytes = 1 << 20, int timeout_ms = 5000, bool use_proxy = false);

// ------------------------------------------------------------------ DNS message (dns.cpp)
struct DnsRR {
    string name;
    uint16_t type = 0;
    string a;               // A: ip / PTR,CNAME: name / SRV: target
    vector<string> txt;
    uint16_t port = 0;
};
struct DnsMsg {
    uint16_t id = 0, flags = 0;
    bool qr() const { return flags & 0x8000; }
    vector<string> questions;
    vector<DnsRR> rrs;  // answers + authority + additional
};
string dns_query_bytes(uint16_t id, const vector<std::pair<string, uint16_t>>& qs, bool rd);
bool dns_parse(const uint8_t* p, size_t n, DnsMsg& out);
void mdns_ingest(Inventory& inv, const DnsMsg& m, ip4 src, bool src_local);

// ------------------------------------------------------------------ passive / npcap (passive.cpp)
struct PassiveCtx {
    Inventory* inv;
    string my_mac;
    vector<Net> local_nets;
};
bool npcap_available();
bool passive_start(PassiveCtx* ctx, const string& guid, const string& pcap_file);
void passive_stop();
bool send_dhcp_discover(const string& my_mac, int vlan = -1);
bool send_lldp_med(const string& my_mac, const string& hostname);

// ------------------------------------------------------------------ analysis / report
extern const map<string, string> TYPE_LABEL;
string vendor_virtual(const string& mac);
std::pair<string, vector<string>> classify(Host& h, Inventory& inv, const set<string>& gateways);
string os_hint(const Host& h);
void merge_vlans(Inventory& inv);
vector<Json> make_findings(Inventory& inv);
Json build_topology(Inventory& inv, const vector<Net>& local_nets, const set<string>& gateways, map<string, string>& subnet_of);

struct Options {
    vector<SnmpV3User> snmp3;
    string site = "site", iface, profile = "standard", out, pcap, ports, snmp, vlan_probe;
    vector<string> subnets, ranges, hosts;  // hosts: --host = audit only these devices
    int listen = -1, max_hosts = 4096, max_sweep = 16, timeout_ms = 600, workers = 300;
    bool passive_only = false, force = false, no_internet = false, csv_semicolon = false, open = false,
         snmp_tables = false, list_ifaces = false, update_oui = false, no_npcap = false,
         port_mode = false, port_loop = false, no_trigger = false, ui = false, no_audit = false, force_audit = false,
         no_browser = false, include_vpn = false;  // --no-browser: rack app started by NetRecon Desk (no browser tab)
    string label, scan_path;
};
// ------------------------------------------------------------------ security audit (audit.cpp)
extern const vector<int> AUDIT_PORTS;
void audit_probe_hosts(Inventory& inv, ip4 my_ip);                     // active per-host probes
void audit_network_probes(Inventory& inv, const Options& opt);        // egress / DNS bypass / AXFR / Wi-Fi
void audit_evaluate(Inventory& inv, const set<string>& gateways);     // rules -> findings, scores
#ifdef _WIN32
bool tls_legacy_ok(ip4 ip, int port);
bool wifi_security(const string& guid, Json& out);
#endif

// ------------------------------------------------------------------ rack app (mikrotik.cpp / webui.cpp)
void sock_timeout(SOCKET s, int ms);
SOCKET tcp_connect(const string& host, int port, int timeout_ms);
string md5_hex(const string& data);
bool mikrotik_query(const string& host, int port, const string& user, const string& pass, Json& out, string& msg);  // ports, bridge hosts, ARP, DHCP leases
bool mikrotik_blink(const string& host, int port, const string& user, const string& pass, const string& iface, int seconds, string& msg);
bool activity_blink(const string& guid, const string& my_mac, int seconds, string& err);
struct WebHooks {
    std::function<Json(int)> identify;          // listen seconds -> result
    std::function<Json(int)> activity;          // seconds
    std::function<Json(int)> flap;              // cycles
    std::function<Json(const string&)> label;   // socket label for last identify
    std::function<Json()> caps;                 // {npcap, admin, adapter...}
};
int webui_run(const string& site, const string& scan_path, WebHooks& hooks, std::function<void(const string&)> on_ready);

string export_all(Inventory& inv, const Json& topo, const map<string, string>& subnet_of, const string& outdir, const Options& opt, double duration);
void print_summary(Inventory& inv);
