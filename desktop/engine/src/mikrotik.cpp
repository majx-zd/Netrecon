// MikroTik RouterOS API client (TCP 8728) + MD5 + small portable socket helpers
#include "netrecon.h"
#include <cmath>

void sock_timeout(SOCKET s, int ms) {
#ifdef _WIN32
    DWORD t = (DWORD)ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&t, sizeof t);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&t, sizeof t);
#else
    timeval tv = {ms / 1000, (ms % 1000) * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
}

static void set_nonblock(SOCKET s, bool on) {
#ifdef _WIN32
    u_long nb = on ? 1 : 0;
    ioctlsocket(s, FIONBIO, &nb);
#else
    int fl = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
#endif
}

SOCKET tcp_connect(const string& host, int port, int timeout_ms) {
    addrinfo hints = {}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || !res) return INVALID_SOCKET;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { freeaddrinfo(res); return s; }
    set_nonblock(s, true);
    connect(s, res->ai_addr, (nr_socklen)res->ai_addrlen);
    freeaddrinfo(res);
    fd_set w, e;
    FD_ZERO(&w); FD_ZERO(&e);
    FD_SET(s, &w); FD_SET(s, &e);
    timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    int r = select((int)s + 1, nullptr, &w, &e, &tv);
    int err = 0;
    nr_socklen el = sizeof err;
    getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &el);
    if (r <= 0 || !FD_ISSET(s, &w) || err) { NR_CLOSE(s); return INVALID_SOCKET; }
    set_nonblock(s, false);
    return s;
}

// ------------------------------------------------------------------ MD5 (RFC 1321)
static string md5_raw(const string& msg) {
    static uint32_t K[64];
    static const int R[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
                              5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21,
                              6, 10, 15, 21, 6, 10, 15, 21};
    static bool init = false;
    if (!init) { for (int i = 0; i < 64; i++) K[i] = (uint32_t)(std::fabs(std::sin(i + 1.0)) * 4294967296.0); init = true; }
    uint32_t h[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    string m = msg;
    uint64_t bits = (uint64_t)msg.size() * 8;
    m += (char)0x80;
    while (m.size() % 64 != 56) m += '\0';
    for (int i = 0; i < 8; i++) m += (char)(bits >> (8 * i));
    for (size_t off = 0; off < m.size(); off += 64) {
        uint32_t w[16];
        for (int i = 0; i < 16; i++) {
            const uint8_t* p = (const uint8_t*)m.data() + off + i * 4;
            w[i] = p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        for (int i = 0; i < 64; i++) {
            uint32_t f; int g;
            if (i < 16) { f = (b & c) | (~b & d); g = i; }
            else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
            else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
            else { f = c ^ (b | ~d); g = (7 * i) % 16; }
            uint32_t t = d, x = a + f + K[i] + w[g];
            d = c; c = b;
            b = b + ((x << R[i]) | (x >> (32 - R[i])));
            a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    }
    string out;
    for (int i = 0; i < 4; i++) for (int k = 0; k < 4; k++) out += (char)(h[i] >> (8 * k));
    return out;
}
string md5_hex(const string& data) { string r = md5_raw(data); return to_hex((const uint8_t*)r.data(), r.size()); }

// ------------------------------------------------------------------ RouterOS API protocol
static bool send_all(SOCKET s, const string& d) {
    size_t off = 0;
    while (off < d.size()) {
        int n = send(s, d.data() + off, (int)(d.size() - off), 0);
        if (n <= 0) return false;
        off += n;
    }
    return true;
}
static bool recv_exact(SOCKET s, uint8_t* buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        int r = recv(s, (char*)buf + off, (int)(n - off), 0);
        if (r <= 0) return false;
        off += r;
    }
    return true;
}
static void enc_len(string& o, size_t n) {
    if (n < 0x80) o += (char)n;
    else if (n < 0x4000) { n |= 0x8000; o += (char)(n >> 8); o += (char)n; }
    else if (n < 0x200000) { n |= 0xC00000; o += (char)(n >> 16); o += (char)(n >> 8); o += (char)n; }
    else if (n < 0x10000000) { n |= 0xE0000000; o += (char)(n >> 24); o += (char)(n >> 16); o += (char)(n >> 8); o += (char)n; }
    else { o += (char)0xF0; o += (char)(n >> 24); o += (char)(n >> 16); o += (char)(n >> 8); o += (char)n; }
}
static bool mt_send(SOCKET s, const vector<string>& words) {
    string o;
    for (auto& w : words) { enc_len(o, w.size()); o += w; }
    o += '\0';
    return send_all(s, o);
}
static bool mt_word(SOCKET s, string& w) {
    uint8_t b[5];
    if (!recv_exact(s, b, 1)) return false;
    size_t len;
    if (!(b[0] & 0x80)) len = b[0];
    else if ((b[0] & 0xC0) == 0x80) { if (!recv_exact(s, b + 1, 1)) return false; len = ((b[0] & 0x3F) << 8) | b[1]; }
    else if ((b[0] & 0xE0) == 0xC0) { if (!recv_exact(s, b + 1, 2)) return false; len = ((b[0] & 0x1F) << 16) | (b[1] << 8) | b[2]; }
    else if ((b[0] & 0xF0) == 0xE0) { if (!recv_exact(s, b + 1, 3)) return false; len = ((size_t)(b[0] & 0x0F) << 24) | (b[1] << 16) | (b[2] << 8) | b[3]; }
    else if (b[0] == 0xF0) { if (!recv_exact(s, b + 1, 4)) return false; len = ((size_t)b[1] << 24) | (b[2] << 16) | (b[3] << 8) | b[4]; }
    else return false;
    if (len > (1u << 24)) return false;
    w.assign(len, 0);
    return len == 0 || recv_exact(s, (uint8_t*)&w[0], len);
}
struct MtReply { string type, tag; map<string, string> attr; };
static bool mt_read(SOCKET s, MtReply& r) {
    r = MtReply();
    string w;
    bool first = true;
    for (;;) {
        if (!mt_word(s, w)) return false;
        if (w.empty()) return !first;
        if (first) { r.type = w; first = false; continue; }
        if (starts_with(w, ".tag=")) r.tag = w.substr(5);
        else if (w.size() > 1 && w[0] == '=') {
            size_t eq = w.find('=', 1);
            if (eq != string::npos) r.attr[w.substr(1, eq - 1)] = w.substr(eq + 1);
        }
    }
}
// read until a !done / !trap / !fatal (optionally for a given tag)
static bool mt_wait(SOCKET s, const string& tag, MtReply& last) {
    for (;;) {
        if (!mt_read(s, last)) return false;
        if (last.type == "!fatal") return true;
        if (!tag.empty() && last.tag != tag) continue;
        if (last.type == "!done" || last.type == "!trap") {
            if (last.type == "!trap") {  // a trap is followed by !done for the same command; consume it
                MtReply d;
                sock_timeout(s, 1500);
                mt_read(s, d);
            }
            return true;
        }
    }
}

static bool mt_login(SOCKET s, const string& user, const string& pass, string& msg) {
    MtReply r;
    bool ok = mt_send(s, {"/login", "=name=" + user, "=password=" + pass}) && mt_wait(s, "", r);
    if (ok && r.type == "!done" && r.attr.count("ret")) {  // RouterOS < 6.43: MD5 challenge
        string chal;
        const string& hx = r.attr["ret"];
        for (size_t i = 0; i + 1 < hx.size(); i += 2) chal += (char)strtol(hx.substr(i, 2).c_str(), nullptr, 16);
        string resp = "00" + md5_hex(string(1, '\0') + pass + chal);
        ok = mt_send(s, {"/login", "=name=" + user, "=response=" + resp}) && mt_wait(s, "", r);
    }
    if (!ok || r.type != "!done") {
        msg = "login failed" + (r.attr.count("message") ? ": " + r.attr["message"] : string(" (no answer)"));
        return false;
    }
    return true;
}

// run one print command, collect all !re rows
static bool mt_rows(SOCKET s, const vector<string>& cmd, const string& tag, Json& rows) {
    vector<string> w = cmd;
    w.push_back(".tag=" + tag);
    if (!mt_send(s, w)) return false;
    rows = Json::arr();
    for (;;) {
        MtReply r;
        if (!mt_read(s, r)) return false;
        if (r.type == "!fatal") return false;
        if (r.tag != tag) continue;
        if (r.type == "!re") {
            Json o = Json::obj();
            for (auto& kv : r.attr) o[kv.first] = kv.second;
            rows.push(o);
        } else if (r.type == "!trap") {
            MtReply d;
            sock_timeout(s, 1500);
            mt_read(s, d);
            return false;
        } else if (r.type == "!done") return true;
    }
}

bool mikrotik_query(const string& host, int port, const string& user, const string& pass, Json& out, string& msg) {
    SOCKET s = tcp_connect(host, port, 4000);
    if (s == INVALID_SOCKET) {
        msg = "cannot connect to " + host + ":" + std::to_string(port) + " - is the API service enabled? (/ip service enable api)";
        return false;
    }
    sock_timeout(s, 10000);
    if (!mt_login(s, user, pass, msg)) { NR_CLOSE(s); return false; }
    out = Json::obj();
    Json rows;
    if (mt_rows(s, {"/system/identity/print"}, "id", rows) && rows.size()) out["identity"] = rows.a[0].at("name");
    if (mt_rows(s, {"/system/routerboard/print"}, "rb", rows) && rows.size()) out["model"] = rows.a[0].at("model");
    if (mt_rows(s, {"/system/resource/print"}, "res", rows) && rows.size()) { out["version"] = rows.a[0].at("version"); out["board"] = rows.a[0].at("board-name"); }
    const struct { const char* key; vector<string> cmd; } Q[] = {
        {"ethernet", {"/interface/ethernet/print", "=.proplist=name,default-name,running,disabled,comment,mac-address"}},
        {"bridge_ports", {"/interface/bridge/port/print", "=.proplist=interface,bridge,pvid"}},
        {"bridge_hosts", {"/interface/bridge/host/print", "=.proplist=mac-address,on-interface,interface,vid,local,dynamic,external"}},
        {"arp", {"/ip/arp/print", "=.proplist=address,mac-address,interface,dynamic,complete"}},
        {"leases", {"/ip/dhcp-server/lease/print", "=.proplist=address,mac-address,host-name,comment,status"}},
    };
    int n = 0;
    for (auto& q : Q) {
        if (mt_rows(s, q.cmd, q.key, rows)) { out[q.key] = rows; n++; }
        else out[q.key] = Json::arr();
    }
    // Switch-chip host table: try multiple paths. RouterOS versions differ on where the switch FDB lives.
    // On devices with a switch chip (RB3011, hEX, CRS, ...) this gives the true PHYSICAL port a MAC was
    // learned on, even with hardware offload where the bridge host table reports the bridge.
    // "ports" (plural) in RouterOS 7, "port" in older builds - we ask for both.
    bool got_switch = false;
    // Path 1: /interface/ethernet/switch/host (RouterOS 6.x, some 7.x)
    if (mt_rows(s, {"/interface/ethernet/switch/host/print", "=.proplist=mac-address,ports,port,switch,vlan-id"}, "swh1", rows) && rows.size()) {
        out["switch_hosts"] = rows; got_switch = true;
    }
    // Path 2: /interface/ethernet/switch/unicast-fdb (RouterOS 7.x on some chips)
    if (!got_switch && mt_rows(s, {"/interface/ethernet/switch/unicast-fdb/print", "=.proplist=mac-address,port,svl,vlan-id"}, "swh2", rows) && rows.size()) {
        // normalize field names to match switch_hosts format: "port" -> "ports"
        for (size_t i = 0; i < rows.size(); i++) {
            if (rows.a[i].has("port") && !rows.a[i].has("ports")) rows.a[i]["ports"] = rows.a[i].at("port");
        }
        out["switch_hosts"] = rows; got_switch = true;
    }
    // Path 3: /interface/ethernet/switch/fdb (some CRS switches)
    if (!got_switch && mt_rows(s, {"/interface/ethernet/switch/fdb/print", "=.proplist=mac-address,port,vlan-id"}, "swh3", rows) && rows.size()) {
        for (size_t i = 0; i < rows.size(); i++) {
            if (rows.a[i].has("port") && !rows.a[i].has("ports")) rows.a[i]["ports"] = rows.a[i].at("port");
        }
        out["switch_hosts"] = rows; got_switch = true;
    }
    if (!got_switch) out["switch_hosts"] = Json::arr();
    NR_CLOSE(s);
    // Diagnostic: count bridge-hosts that report the bridge name as on-interface (hardware offload)
    int bh_on_bridge = 0;
    // Build set of bridge names from bridge_ports
    std::set<string> bridge_names;
    for (size_t i = 0; i < out.at("bridge_ports").size(); i++) {
        string br = out.at("bridge_ports").a[i].at("bridge").s;
        if (!br.empty()) bridge_names.insert(lower(br));
    }
    for (size_t i = 0; i < out.at("bridge_hosts").size(); i++) {
        const Json& bh = out.at("bridge_hosts").a[i];
        if (bh.at("local").s == "true") continue;
        string oi = bh.at("on-interface").s;
        string iface = !oi.empty() ? oi : bh.at("interface").s;
        if (bridge_names.count(lower(iface))) bh_on_bridge++;
    }
    msg = strfmt("read %zu ports, %zu bridge hosts (%d on bridge), %zu switch hosts, %zu ARP, %zu leases",
                 out.at("ethernet").size(), out.at("bridge_hosts").size(), bh_on_bridge,
                 out.at("switch_hosts").size(), out.at("arp").size(), out.at("leases").size());
    return n > 0;
}

bool mikrotik_blink(const string& host, int port, const string& user, const string& pass, const string& iface_in, int seconds, string& msg) {
    SOCKET s = tcp_connect(host, port, 4000);
    if (s == INVALID_SOCKET) {
        msg = "cannot connect to " + host + ":" + std::to_string(port) + " - is the API service enabled? (/ip service enable api)";
        return false;
    }
    sock_timeout(s, 8000);
    MtReply r;
    if (!mt_login(s, user, pass, msg)) { NR_CLOSE(s); return false; }
    bool ok = true;
    string ifc = iface_in;
    size_t sl = ifc.find_last_of('/');
    if (sl != string::npos) ifc = ifc.substr(sl + 1);  // CDP reports "<bridge>/ether5"
    sock_timeout(s, (seconds + 10) * 1000);
    ok = mt_send(s, {"/interface/ethernet/blink", "=numbers=" + ifc, "=duration=" + std::to_string(seconds) + "s", ".tag=b1"}) &&
         mt_wait(s, "b1", r);
    if (ok && r.type == "!trap" && (lower(r.attr["message"]).find("unknown parameter") != string::npos ||
                                    lower(r.attr["message"]).find("duration") != string::npos)) {
        // older RouterOS: no duration parameter -> start blinking, wait, cancel
        mt_send(s, {"/interface/ethernet/blink", "=numbers=" + ifc, ".tag=b2"});
        sock_timeout(s, seconds * 1000);
        MtReply early;
        bool got = mt_read(s, early);
        if (got && early.type == "!trap") { r = early; ok = true; }
        else {
            sock_timeout(s, 5000);
            mt_send(s, {"/cancel", "=tag=b2", ".tag=c1"});
            mt_wait(s, "c1", r);
            r.type = "!done";
        }
    }
    NR_CLOSE(s);
    if (!ok) { msg = "no answer from router"; return false; }
    if (r.type == "!trap" || r.type == "!fatal") {
        msg = "router: " + (r.attr.count("message") ? r.attr["message"] : r.type);
        return false;
    }
    msg = "blinked " + ifc + " on " + host + " for " + std::to_string(seconds) + "s";
    return true;
}
