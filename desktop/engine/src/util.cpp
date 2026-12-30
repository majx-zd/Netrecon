// utilities, JSON serialisation, inventory, OUI database
#include "netrecon.h"
#include <fstream>
#include <sstream>
#include <filesystem>

std::chrono::steady_clock::time_point g_t0 = std::chrono::steady_clock::now();
std::atomic<bool> g_stop{false};
static std::mutex g_logmu;

double elapsed() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - g_t0).count();
}

void logf(char lvl, const char* fmt, ...) {
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    const char* col = lvl == '+' ? "32" : lvl == '!' ? "33" : lvl == '-' ? "31" : "36";
    std::lock_guard<std::mutex> lk(g_logmu);
    printf("\x1b[%sm[%c]\x1b[0m %6.1fs  %s\n", col, lvl, elapsed(), buf);
    fflush(stdout);
}

static bool g_prog_on = false;
static double g_prog_from = 0, g_prog_to = 0;
static int g_prog_last = -1;
static std::thread::id g_prog_thread;

void progress_begin() {
    const char* e = getenv("NETRECON_PROGRESS");
    g_prog_on = e && string(e) == "1";
    g_prog_thread = std::this_thread::get_id();
    progress_phase(0, 0);
}

bool progress_counts() { return g_prog_on && std::this_thread::get_id() == g_prog_thread; }

void progress_step(double done) {
    if (!g_prog_on) return;
    int p = (int)((g_prog_from + (g_prog_to - g_prog_from) * std::min(1.0, std::max(0.0, done))) * 100 + 1e-6);
    std::lock_guard<std::mutex> lk(g_logmu);
    if (p <= g_prog_last) return;  // never backwards
    g_prog_last = p;
    printf("@progress %d\n", p);
    fflush(stdout);
}

void progress_phase(double from, double to) {
    g_prog_from = from;
    g_prog_to = to;
    progress_step(0);
}

string strfmt(const char* fmt, ...) {
    char buf[8192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    return buf;
}

// ------------------------------------------------------------------ JSON
string Json::str() const {
    switch (t) {
        case Str: return s;
        case Int: return std::to_string(i);
        case Num: { char b[64]; snprintf(b, sizeof b, "%g", d); return b; }
        case Bool: return b ? "true" : "false";
        default: return "";
    }
}

static void json_esc(const string& s, string& out) {
    out += '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); out += b; }
                else out += (char)c;
        }
    }
    out += '"';
}

void Json::dump(string& out) const {
    switch (t) {
        case Null: out += "null"; break;
        case Bool: out += b ? "true" : "false"; break;
        case Int: out += std::to_string(i); break;
        case Num: { char buf[64]; snprintf(buf, sizeof buf, "%.3f", d); out += buf; break; }
        case Str: json_esc(s, out); break;
        case Arr: {
            out += '[';
            for (size_t k = 0; k < a.size(); k++) { if (k) out += ','; a[k].dump(out); }
            out += ']';
            break;
        }
        case Obj: {
            out += '{';
            bool first = true;
            for (auto& kv : o) {
                if (!first) out += ',';
                first = false;
                json_esc(kv.first, out);
                out += ':';
                kv.second.dump(out);
            }
            out += '}';
            break;
        }
    }
}

// ------------------------------------------------------------------ strings / ip
string ipstr(ip4 h) {
    char b[20];
    snprintf(b, sizeof b, "%u.%u.%u.%u", (h >> 24) & 255, (h >> 16) & 255, (h >> 8) & 255, h & 255);
    return b;
}

bool parse_ip(const string& s, ip4& out) {
    unsigned a, b, c, d;
    char tail;
    if (sscanf(s.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    out = (a << 24) | (b << 16) | (c << 8) | d;
    return true;
}

bool valid_host_ip(ip4 h) {
    uint8_t a = h >> 24;
    if (h == 0 || h == 0xFFFFFFFF) return false;
    if (a == 127 || a == 0) return false;
    if (a >= 224) return false;  // multicast + reserved
    return true;
}

bool is_private(ip4 h) {
    uint8_t a = h >> 24, b = (h >> 16) & 255;
    return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 169 && b == 254) ||
           (a == 100 && b >= 64 && b <= 127);
}

string vpn_range_kind(ip4 h) {
    uint8_t a = h >> 24, b = (h >> 16) & 255;
    if (a == 26) return "Radmin VPN";
    if (a == 25) return "Hamachi";
    if (a == 100 && b >= 64 && b <= 127) return "Tailscale / CGNAT";
    return "";
}

string vpn_adapter_kind(const string& friendly, const string& description) {
    string s = lower(friendly + " | " + description);
    static const std::pair<const char*, const char*> K[] = {
        {"radmin", "Radmin VPN"}, {"hamachi", "Hamachi"}, {"tailscale", "Tailscale"}, {"zerotier", "ZeroTier"},
        {"wireguard", "WireGuard"}, {"nordlynx", "NordVPN"}, {"netbird", "NetBird"}, {"openvpn", "OpenVPN"},
        {"tap-windows", "OpenVPN (TAP)"}, {"wintun", "WireGuard/Wintun"}, {"softether", "SoftEther"},
        {"fortinet", "FortiClient"}, {"forticlient", "FortiClient"}, {"anyconnect", "Cisco AnyConnect"},
        {"cisco secure client", "Cisco Secure Client"}, {"pangp", "GlobalProtect"}, {"globalprotect", "GlobalProtect"},
        {"juniper", "Pulse/Juniper"}, {"pulse secure", "Pulse Secure"}, {"sophos", "Sophos VPN"}, {"wan miniport", ""},
    };
    for (auto& k : K) if (s.find(k.first) != string::npos) return k.second;
    return "";
}

string Inventory::overlay_of(ip4 ip) const {
    for (auto& o : overlays) if (o.first.contains(ip)) return o.second;
    return vpn_range_kind(ip);
}

void tag_overlay(const Inventory& inv, Host& h) {
    if (h.info.has("this_scanner")) return;
    string ov = inv.overlay_of(h.ipn);
    if (ov.empty()) return;
    h.info["vpn_overlay"] = ov;
    if (h.virt.empty()) h.virt = ov + " peer";
    h.type_reasons.insert(h.type_reasons.begin(), "on " + ov + " overlay, not the customer LAN");
    if (h.info.has("tailscale")) {
        const Json& t = h.info.at("tailscale");
        string c = "Tailscale peer " + t.at("hostname").str() + ": " + t.at("connection").str();
        if (t.has("endpoint")) c += " " + t.at("endpoint").str();
        h.type_reasons.insert(h.type_reasons.begin() + 1, c);
    }
}

string mac_str(const uint8_t* b) {
    char s[20];
    snprintf(s, sizeof s, "%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]);
    return s;
}

string printable(const uint8_t* p, size_t n) {
    string out;
    out.reserve(n);
    for (size_t k = 0; k < n; k++) {
        unsigned char c = p[k];
        if (c == 0) continue;
        if (c >= 0x20 && c != 0x7f) out += (char)c;  // keeps UTF-8 multibyte sequences
        else if (c == '\t') out += ' ';
    }
    return trim(out);
}
string printable(const string& s) { return printable((const uint8_t*)s.data(), s.size()); }

string lower(string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}
string trim(const string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}
vector<string> split(const string& s, char d) {
    vector<string> v;
    string cur;
    for (char c : s) {
        if (c == d) { v.push_back(cur); cur.clear(); }
        else cur += c;
    }
    v.push_back(cur);
    return v;
}
string join(const vector<string>& v, const string& sep) {
    string o;
    for (size_t i = 0; i < v.size(); i++) { if (i) o += sep; o += v[i]; }
    return o;
}
bool starts_with(const string& s, const string& p) { return s.size() >= p.size() && s.compare(0, p.size(), p) == 0; }
bool ends_with(const string& s, const string& p) { return s.size() >= p.size() && s.compare(s.size() - p.size(), p.size(), p) == 0; }
string to_hex(const uint8_t* p, size_t n) {
    static const char* h = "0123456789abcdef";
    string o;
    for (size_t i = 0; i < n; i++) { o += h[p[i] >> 4]; o += h[p[i] & 15]; }
    return o;
}

#ifdef _WIN32
std::wstring widen(const string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}
string narrow(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
#else
std::wstring widen(const string& s) { return std::wstring(s.begin(), s.end()); }
string narrow(const std::wstring& w) { return string(w.begin(), w.end()); }
#endif

vector<int> parse_ports(const string& spec) {
    set<int> out;
    for (auto& part : split(spec, ',')) {
        string p = trim(part);
        if (p.empty()) continue;
        size_t dash = p.find('-');
        if (dash != string::npos) {
            int a = atoi(p.substr(0, dash).c_str()), b = atoi(p.substr(dash + 1).c_str());
            for (int x = a; x <= b && x < 65536; x++) if (x > 0) out.insert(x);
        } else {
            int x = atoi(p.c_str());
            if (x > 0 && x < 65536) out.insert(x);
        }
    }
    return vector<int>(out.begin(), out.end());
}

void parallel_for(size_t n, int workers, const std::function<void(size_t)>& fn) {
    if (n == 0) return;
    std::atomic<size_t> next{0}, done{0};
    const bool count = progress_counts();
    int w = (int)std::min<size_t>(n, (size_t)std::max(1, workers));
    vector<std::thread> th;
    th.reserve(w);
    for (int k = 0; k < w; k++)
        th.emplace_back([&] {
            for (;;) {
                size_t i = next++;
                if (i >= n) break;
                fn(i);
                if (count) progress_step((double)++done / n);
            }
        });
    for (auto& t : th) t.join();
}

#ifdef _WIN32
string exe_dir() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring w(buf, n);
    size_t p = w.find_last_of(L"\\/");
    return narrow(p == std::wstring::npos ? L"." : w.substr(0, p));
}
#else
string exe_dir() { return "."; }
#endif

bool Net::parse(const string& s, Net& out) {
    size_t sl = s.find('/');
    ip4 a;
    if (!parse_ip(s.substr(0, sl), a)) return false;
    int p = sl == string::npos ? 32 : atoi(s.substr(sl + 1).c_str());
    if (p < 0 || p > 32) return false;
    out = Net::make(a, p);
    return true;
}

vector<ip4> Net::hosts() const {
    vector<ip4> v;
    if (prefix >= 31) { for (uint64_t k = 0; k < count(); k++) v.push_back(net + (ip4)k); return v; }
    for (uint64_t k = 1; k + 1 < count(); k++) v.push_back(net + (ip4)k);
    return v;
}

// ------------------------------------------------------------------ inventory
Host* Inventory::add(const string& ip, const string& mac_in, const string& source, const string& name, int vlan) {
    ip4 n;
    if (!parse_ip(ip, n) || !valid_host_ip(n)) return nullptr;
    std::lock_guard<std::recursive_mutex> lk(mu);
    auto it = hosts.find(n);
    if (it == hosts.end()) {
        if (mac_in.empty()) for (auto& f : foreign) if (f.contains(n)) return nullptr;
        Host h;
        h.ip = ipstr(n);
        h.ipn = n;
        h.first_seen = ((int)(elapsed() * 10)) / 10.0;
        it = hosts.emplace(n, std::move(h)).first;
    }
    Host& h = it->second;
    string mac = lower(mac_in);
    if (!mac.empty() && mac != "ff:ff:ff:ff:ff:ff" && mac != "00:00:00:00:00:00") {
        if (h.mac.empty()) h.mac = mac;
        else if (h.mac != mac) h.mac_conflicts.insert(mac);
    }
    if (!source.empty()) h.sources.insert(source);
    if (!name.empty()) add_name(h, name);
    if (vlan > 0) h.vlans.insert(vlan);
    return &h;
}

Host* Inventory::find(const string& ip) {
    ip4 n;
    if (!parse_ip(ip, n)) return nullptr;
    std::lock_guard<std::recursive_mutex> lk(mu);
    auto it = hosts.find(n);
    return it == hosts.end() ? nullptr : &it->second;
}

void Inventory::add_name(Host& h, const string& raw) {
    string name = printable(raw);
    while (!name.empty() && name.back() == '.') name.pop_back();
    if (name.empty() || name == "localhost") return;
    if (name.find_first_not_of("0123456789.") == string::npos) return;
    string l = lower(name);
    for (auto& x : h.hostnames) if (lower(x) == l) return;
    h.hostnames.push_back(name);
}

void Inventory::vlan_seen(int vid, const string& mac) {
    std::lock_guard<std::recursive_mutex> lk(mu);
    auto& v = vlans[vid];
    v.frames++;
    v.macs.insert(mac);
    mac_vlans[mac].insert(vid);
}

// ------------------------------------------------------------------ OUI
static const char* BUILTIN_OUI[][2] = {
    {"00:50:56", "VMware"}, {"00:0c:29", "VMware"}, {"00:05:69", "VMware"}, {"00:1c:14", "VMware"},
    {"00:15:5d", "Microsoft Hyper-V"}, {"52:54:00", "QEMU/KVM"}, {"bc:24:11", "Proxmox VE"}, {"08:00:27", "VirtualBox"},
    {"00:16:3e", "Xen"}, {"00:11:32", "Synology"}, {"90:09:d0", "Synology"}, {"00:08:9b", "QNAP"}, {"24:5e:be", "QNAP"},
    {"4c:5e:0c", "MikroTik"}, {"64:d1:54", "MikroTik"}, {"d4:ca:6d", "MikroTik"}, {"cc:2d:e0", "MikroTik"},
    {"2c:c8:1b", "MikroTik"}, {"48:8f:5a", "MikroTik"}, {"e4:8d:8c", "MikroTik"}, {"6c:3b:6b", "MikroTik"},
    {"74:4d:28", "MikroTik"}, {"18:fd:74", "MikroTik"}, {"dc:2c:6e", "MikroTik"}, {"b8:69:f4", "MikroTik"},
    {"c4:ad:34", "MikroTik"}, {"08:55:31", "MikroTik"}, {"24:a4:3c", "Ubiquiti"}, {"44:d9:e7", "Ubiquiti"},
    {"78:8a:20", "Ubiquiti"}, {"f0:9f:c2", "Ubiquiti"}, {"fc:ec:da", "Ubiquiti"}, {"68:d7:9a", "Ubiquiti"},
    {"74:83:c2", "Ubiquiti"}, {"e0:63:da", "Ubiquiti"}, {"00:1b:21", "Intel"}, {"3c:fd:fe", "Intel"},
    {"00:00:0c", "Cisco"}, {"00:1b:54", "Cisco"}, {"00:09:0f", "Fortinet"}, {"70:4c:a5", "Fortinet"},
    {"90:6c:ac", "Fortinet"}, {"00:1a:8c", "Sophos"}, {"7c:5a:1c", "Sophos"}, {"00:90:7f", "WatchGuard"},
    {"b0:4e:26", "TP-Link"}, {"50:c7:bf", "TP-Link"}, {"f4:f2:6d", "TP-Link"}, {"60:32:b1", "TP-Link"},
    {"ac:84:c6", "TP-Link"}, {"98:da:c4", "TP-Link"}, {"00:80:77", "Brother"}, {"00:1b:a9", "Brother"},
    {"30:05:5c", "Brother"}, {"00:00:48", "Seiko Epson"}, {"64:eb:8c", "Seiko Epson"}, {"00:00:85", "Canon"},
    {"00:1e:8f", "Canon"}, {"d8:49:2f", "Canon"}, {"00:17:c8", "Kyocera"}, {"00:26:73", "Ricoh"}, {"00:00:aa", "Xerox"},
    {"00:21:b7", "Lexmark"}, {"28:57:be", "Hikvision"}, {"44:19:b6", "Hikvision"}, {"c0:56:e3", "Hikvision"},
    {"bc:ad:28", "Hikvision"}, {"3c:ef:8c", "Dahua"}, {"e0:50:8b", "Dahua"}, {"00:40:8c", "Axis"}, {"ac:cc:8e", "Axis"},
    {"80:5e:c0", "Yealink"}, {"00:15:65", "Yealink"}, {"00:04:f2", "Polycom"}, {"00:0b:82", "Grandstream"},
    {"00:c0:b7", "APC"}, {"28:29:86", "APC"}, {"00:20:85", "Eaton"}, {"b8:27:eb", "Raspberry Pi"},
    {"dc:a6:32", "Raspberry Pi"}, {"e4:5f:01", "Raspberry Pi"}, {"d8:3a:dd", "Raspberry Pi"}, {"24:0a:c4", "Espressif"},
    {"30:ae:a4", "Espressif"}, {"a4:cf:12", "Espressif"}, {"ec:fa:bc", "Espressif"}, {"00:17:88", "Philips Hue"},
    {"b8:e9:37", "Sonos"}, {"5c:aa:fd", "Sonos"}, {"3c:d9:2b", "Hewlett Packard"}, {"9c:8e:99", "Hewlett Packard"},
    {"a0:8c:fd", "Hewlett Packard"}, {"94:57:a5", "Hewlett Packard"}, {"ec:b1:d7", "Hewlett Packard"},
    {"00:1e:0b", "Hewlett Packard"}, {"f4:39:09", "Hewlett Packard"}, {"f0:1f:af", "Dell"}, {"18:66:da", "Dell"},
    {"d4:ae:52", "Dell"}, {"b8:2a:72", "Dell"}, {"00:25:90", "Supermicro"}, {"ac:1f:6b", "Supermicro"},
    {"3c:ec:ef", "Supermicro"}, {"00:1f:c6", "ASUSTek"}, {"04:d9:f5", "ASUSTek"}, {"e8:9c:25", "ASUSTek"},
    {"00:e0:4c", "Realtek"}, {"00:1d:aa", "DrayTek"}, {"00:50:7f", "DrayTek"}, {"00:a0:c5", "Zyxel"},
    {"bc:cf:4f", "Zyxel"}, {"00:13:10", "Linksys"}, {"a4:91:b1", "Technicolor"}, {"34:57:60", "ZTE"},
    {"2c:95:7f", "ZTE"}, {"f8:df:a8", "ZTE"}, {"00:e0:fc", "Huawei"},
};

void OuiDb::load() {
    namespace fs = std::filesystem;
    vector<fs::path> cands = {fs::u8path(exe_dir() + "\\oui.txt"), fs::u8path(exe_dir() + "\\manuf"),
                              fs::path(L"C:\\Program Files\\Wireshark\\manuf"),
                              fs::path(L"C:\\Program Files\\Wireshark\\manuf.txt")};
    for (auto& p : cands) {
        std::ifstream f(p);
        if (!f) continue;
        string line;
        size_t before = db.size();
        while (std::getline(f, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            // IEEE: "00-00-0C   (hex)\t\tCisco Systems, Inc"
            if (line.size() > 18 && line[2] == '-' && line[5] == '-' && line.find("(hex)") != string::npos) {
                string pre = lower(line.substr(0, 8));
                std::replace(pre.begin(), pre.end(), '-', ':');
                db[pre] = trim(line.substr(line.find("(hex)") + 5));
                continue;
            }
            // Wireshark manuf: "00:00:0C\tCisco\tCisco Systems, Inc"
            if (line.size() > 9 && line[2] == ':' && line[5] == ':' && (line[8] == '\t' || line[8] == ' ')) {
                auto parts = split(line, '\t');
                string name = parts.size() >= 3 && !trim(parts[2]).empty() ? trim(parts[2]) : parts.size() >= 2 ? trim(parts[1]) : "";
                if (!name.empty()) db[lower(line.substr(0, 8))] = name;
            }
        }
        if (db.size() > before) {
            source = p.filename().u8string() + " (" + std::to_string(db.size()) + " vendors)";
            break;
        }
    }
#ifdef _WIN32
    if (db.empty()) {  // vendor list built in from res/oui_embedded.txt, if there was one (resource 102)
        HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(102), (LPCWSTR)RT_RCDATA);
        HGLOBAL g = r ? LoadResource(nullptr, r) : nullptr;
        DWORD sz = r ? SizeofResource(nullptr, r) : 0;
        if (g && sz) {
            const char* p = (const char*)LockResource(g);
            const char* end = p + sz;
            while (p < end) {
                const char* nl = (const char*)memchr(p, '\n', end - p);
                if (!nl) nl = end;
                if (nl - p > 9 && p[8] == '\t') db[string(p, 8)] = string(p + 9, nl - p - 9);
                p = nl + 1;
            }
            if (!db.empty()) source = "embedded vendor list (" + std::to_string(db.size()) + " vendors)";
        }
    }
#endif
    for (auto& e : BUILTIN_OUI) if (!db.count(e[0])) db[e[0]] = e[1];
}

string OuiDb::lookup(const string& mac) const {
    if (mac.size() < 8) return "";
    auto it = db.find(mac.substr(0, 8));
    if (it != db.end()) return it->second;
    int first = (int)strtol(mac.substr(0, 2).c_str(), nullptr, 16);
    if (first & 0x02) return "(randomized / private MAC)";
    return "";
}

#ifdef _WIN32
bool update_oui() {
    string body;
    int st = 0;
    logf('*', "downloading https://standards-oui.ieee.org/oui/oui.txt ...");
    if (!http_get("https://standards-oui.ieee.org/oui/oui.txt", body, &st, 64u << 20, 60000, true) || st != 200 || body.size() < 100000) {
        logf('-', "download failed (HTTP %d, %zu bytes)", st, body.size());
        return false;
    }
    std::ofstream f(std::filesystem::u8path(exe_dir() + "\\oui.txt"), std::ios::binary);
    f.write(body.data(), body.size());
    logf('+', "saved %s\\oui.txt (%zu KB)", exe_dir().c_str(), body.size() / 1024);
    return true;
}
#endif

// ------------------------------------------------------------------ JSON reader
namespace {
struct JsonReader {
    const string& s;
    size_t p = 0;
    int depth = 0;
    explicit JsonReader(const string& t) : s(t) {}
    void ws() { while (p < s.size() && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) p++; }
    bool lit(const char* w) { size_t n = strlen(w); if (s.compare(p, n, w) != 0) return false; p += n; return true; }
    static void utf8(uint32_t c, string& o) {
        if (c < 0x80) o += (char)c;
        else if (c < 0x800) { o += (char)(0xC0 | (c >> 6)); o += (char)(0x80 | (c & 63)); }
        else if (c < 0x10000) { o += (char)(0xE0 | (c >> 12)); o += (char)(0x80 | ((c >> 6) & 63)); o += (char)(0x80 | (c & 63)); }
        else { o += (char)(0xF0 | (c >> 18)); o += (char)(0x80 | ((c >> 12) & 63)); o += (char)(0x80 | ((c >> 6) & 63)); o += (char)(0x80 | (c & 63)); }
    }
    bool hex4(uint32_t& v) {
        if (p + 4 > s.size()) return false;
        v = 0;
        for (int k = 0; k < 4; k++) {
            char c = s[p++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= c - '0';
            else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
            else return false;
        }
        return true;
    }
    bool str(string& o) {
        if (p >= s.size() || s[p] != '"') return false;
        p++;
        while (p < s.size()) {
            char c = s[p++];
            if (c == '"') return true;
            if (c != '\\') { o += c; continue; }
            if (p >= s.size()) return false;
            char e = s[p++];
            switch (e) {
                case '"': o += '"'; break;
                case '\\': o += '\\'; break;
                case '/': o += '/'; break;
                case 'b': o += '\b'; break;
                case 'f': o += '\f'; break;
                case 'n': o += '\n'; break;
                case 'r': o += '\r'; break;
                case 't': o += '\t'; break;
                case 'u': {
                    uint32_t v;
                    if (!hex4(v)) return false;
                    if (v >= 0xD800 && v < 0xDC00 && p + 6 <= s.size() && s[p] == '\\' && s[p + 1] == 'u') {
                        p += 2;
                        uint32_t lo;
                        if (!hex4(lo)) return false;
                        v = 0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00);
                    }
                    utf8(v, o);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }
    bool val(Json& out) {
        if (++depth > 64) return false;
        ws();
        if (p >= s.size()) return false;
        char c = s[p];
        bool ok = true;
        if (c == '{') {
            out = Json::obj();
            p++; ws();
            if (p < s.size() && s[p] == '}') { p++; }
            else for (;;) {
                ws();
                string k;
                if (!str(k)) { ok = false; break; }
                ws();
                if (p >= s.size() || s[p] != ':') { ok = false; break; }
                p++;
                Json v;
                if (!val(v)) { ok = false; break; }
                out.o[k] = std::move(v);
                ws();
                if (p < s.size() && s[p] == ',') { p++; continue; }
                if (p < s.size() && s[p] == '}') { p++; break; }
                ok = false; break;
            }
        } else if (c == '[') {
            out = Json::arr();
            p++; ws();
            if (p < s.size() && s[p] == ']') { p++; }
            else for (;;) {
                Json v;
                if (!val(v)) { ok = false; break; }
                out.a.push_back(std::move(v));
                ws();
                if (p < s.size() && s[p] == ',') { p++; continue; }
                if (p < s.size() && s[p] == ']') { p++; break; }
                ok = false; break;
            }
        } else if (c == '"') {
            string v;
            ok = str(v);
            out = Json(v);
        } else if (lit("true")) out = Json(true);
        else if (lit("false")) out = Json(false);
        else if (lit("null")) out = Json();
        else if (c == '-' || (c >= '0' && c <= '9')) {
            size_t b = p;
            bool flt = false;
            if (s[p] == '-') p++;
            while (p < s.size() && ((s[p] >= '0' && s[p] <= '9') || s[p] == '.' || s[p] == 'e' || s[p] == 'E' || s[p] == '+' || s[p] == '-')) {
                if (s[p] == '.' || s[p] == 'e' || s[p] == 'E') flt = true;
                p++;
            }
            string num = s.substr(b, p - b);
            if (flt) out = Json(strtod(num.c_str(), nullptr));
            else out = Json((long long)strtoll(num.c_str(), nullptr, 10));
        } else ok = false;
        depth--;
        return ok;
    }
};
}  // namespace

bool Json::parse(const string& text, Json& out) {
    JsonReader r(text);
    size_t start = 0;
    if (text.size() >= 3 && (uint8_t)text[0] == 0xEF && (uint8_t)text[1] == 0xBB && (uint8_t)text[2] == 0xBF) start = 3;  // BOM
    r.p = start;
    Json v;
    if (!r.val(v)) return false;
    r.ws();
    if (r.p != text.size()) return false;
    out = std::move(v);
    return true;
}

// ------------------------------------------------------------------ Tailscale
string tailscale_os_name(const string& o) {
    string l = lower(o);
    if (l == "windows") return "Windows";
    if (l == "linux") return "Linux";
    if (l == "macos" || l == "darwin") return "macOS";
    if (l == "ios") return "iOS";
    if (l == "android") return "Android";
    if (l == "freebsd") return "FreeBSD";
    if (l == "openbsd") return "OpenBSD";
    if (l == "tvos") return "tvOS";
    return o;
}

static string ts_short_dns(const string& dns) {  // "nas.tail1234.ts.net." -> "nas"
    string d = dns;
    if (!d.empty() && d.back() == '.') d.pop_back();
    size_t k = d.find('.');
    return k == string::npos ? d : d.substr(0, k);
}

int tailscale_apply(Inventory& inv, const Json& st, Json& summary, vector<Net>& routes) {
    summary = Json::obj();
    summary["backend_state"] = st.at("BackendState").str();
    if (st.has("CurrentTailnet")) summary["tailnet"] = st.at("CurrentTailnet").at("Name").str();
    if (st.has("MagicDNSSuffix")) summary["magicdns_suffix"] = st.at("MagicDNSSuffix").str();
    const Json& self = st.at("Self");
    if (self.has("HostName")) summary["self"] = self.at("HostName").str();
    int n = 0, online = 0, direct = 0, relayed = 0;
    set<Net> rset;
    for (auto& kv : st.at("Peer").o) {
        const Json& p = kv.second;
        ip4 ip = 0;
        for (auto& a : p.at("TailscaleIPs").a) { ip4 x; if (parse_ip(a.str(), x)) { ip = x; break; } }
        if (!ip) continue;
        string name = ts_short_dns(p.at("DNSName").str());
        if (name.empty()) name = p.at("HostName").str();
        Host* h = inv.add(ip, "", "tailscale", name);
        if (!h) continue;
        n++;
        bool on = p.at("Online").truthy();
        string cur = p.at("CurAddr").str(), relay = p.at("Relay").str();
        Json t = Json::obj();
        t["hostname"] = p.at("HostName").str();
        if (p.has("DNSName")) t["dns_name"] = p.at("DNSName").str();
        t["os"] = tailscale_os_name(p.at("OS").str());
        t["online"] = on;
        if (!cur.empty()) { t["connection"] = "direct"; t["endpoint"] = cur; }
        else if (on && !relay.empty()) t["connection"] = "relay (DERP " + relay + ")";
        else t["connection"] = on ? "idle" : "offline";
        if (!relay.empty()) t["derp_region"] = relay;
        if (p.has("LastSeen")) t["last_seen"] = p.at("LastSeen").str();
        if (p.at("ExitNode").truthy()) t["exit_node"] = true;
        if (p.at("ExitNodeOption").truthy()) t["exit_node_option"] = true;
        Json pr = Json::arr();
        for (auto& r : p.at("PrimaryRoutes").a) {
            Net nn;
            if (!Net::parse(r.str(), nn) || nn.prefix == 0) continue;  // 0.0.0.0/0 = exit node, not a subnet
            pr.push(nn.str());
            rset.insert(nn);
        }
        if (pr.size()) t["subnet_routes"] = pr;
        if (p.has("Tags")) t["tags"] = p.at("Tags");
        if (on) online++;
        if (on && !cur.empty()) direct++;
        else if (on && !relay.empty()) relayed++;
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        h->info["tailscale"] = t;
        h->info["vpn_online"] = on;
    }
    summary["peers"] = n; summary["online"] = online; summary["direct"] = direct; summary["relayed"] = relayed;
    Json ra = Json::arr();
    for (auto& r : rset) { ra.push(r.str()); routes.push_back(r); }
    summary["subnet_routes"] = ra;
    return n;
}
