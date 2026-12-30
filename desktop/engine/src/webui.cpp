// Local rack app: tiny HTTP server on 127.0.0.1 serving the rack UI + JSON API
#include "netrecon.h"
#include <filesystem>
#include <fstream>
#include <random>

namespace fs = std::filesystem;
#define IDR_RACKUI 103

static string g_token, g_site, g_scan_path;
// never hammer a router: after a failed API login, refuse the same host/user/password for 30 s (RouterOS logs every failure as critical)
static std::mutex g_mtmu;
static string g_mt_fail_key;
static std::chrono::steady_clock::time_point g_mt_fail_at;
static bool mt_recent_fail(const string& key) {
    std::lock_guard<std::mutex> lk(g_mtmu);
    return key == g_mt_fail_key && std::chrono::steady_clock::now() - g_mt_fail_at < std::chrono::seconds(30);
}
static void mt_note(const string& key, bool ok, const string& msg) {
    std::lock_guard<std::mutex> lk(g_mtmu);
    if (!ok && starts_with(msg, "login failed")) { g_mt_fail_key = key; g_mt_fail_at = std::chrono::steady_clock::now(); }
    else if (ok) g_mt_fail_key.clear();
}
static WebHooks* g_hooks = nullptr;
static std::mutex g_busy;  // one identify / blink at a time

static string load_rack_html() {
#ifdef _WIN32
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_RACKUI), (LPCWSTR)RT_RCDATA);
    if (r) {
        HGLOBAL g = LoadResource(nullptr, r);
        DWORD sz = SizeofResource(nullptr, r);
        if (g && sz) return string((const char*)LockResource(g), sz);
    }
    std::ifstream f(fs::u8path(exe_dir() + "\\rack_ui.html"), std::ios::binary);
#else
    std::ifstream f("res/rack_ui.html", std::ios::binary);
#endif
    return string(std::istreambuf_iterator<char>(f), {});
}

static string read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return "";
    return string(std::istreambuf_iterator<char>(f), {});
}

static string safe_site(const string& s) {
    string o;
    for (unsigned char c : s) o += (isalnum(c) || c == '-' || c == '.' || c >= 0x80) ? (char)c : '_';
    return o.empty() ? "site" : o;
}

static fs::path rack_file(const string& site) { return fs::current_path() / fs::u8path("netrecon_rack_" + safe_site(site) + ".json"); }

// newest scan.json: explicit path, else netrecon_<site>_*, else any netrecon_*
static fs::path find_scan(const string& site) {
    if (!g_scan_path.empty()) {
        fs::path p = fs::u8path(g_scan_path);
        if (fs::is_directory(p)) p /= "scan.json";
        if (fs::exists(p)) return p;
    }
    fs::path best_site, best_any;
    fs::file_time_type ts_site{}, ts_any{};
    string pre = "netrecon_" + safe_site(site) + "_";
    std::error_code ec;
    for (auto& e : fs::directory_iterator(fs::current_path(), ec)) {
        if (!e.is_directory()) continue;
        string name = e.path().filename().u8string();
        if (!starts_with(name, "netrecon_") || starts_with(name, "netrecon_rack_")) continue;
        fs::path sj = e.path() / "scan.json";
        if (!fs::exists(sj)) continue;
        auto t = fs::last_write_time(sj, ec);
        if (starts_with(name, pre) && (best_site.empty() || t > ts_site)) { best_site = sj; ts_site = t; }
        if (best_any.empty() || t > ts_any) { best_any = sj; ts_any = t; }
    }
    return best_site.empty() ? best_any : best_site;
}

static string url_decode(const string& s) {
    string o;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '+') o += ' ';
        else if (s[i] == '%' && i + 2 < s.size()) { o += (char)strtol(s.substr(i + 1, 2).c_str(), nullptr, 16); i += 2; }
        else o += s[i];
    }
    return o;
}

static map<string, string> parse_qs(const string& q) {
    map<string, string> m;
    for (auto& kv : split(q, '&')) {
        if (kv.empty()) continue;
        size_t eq = kv.find('=');
        m[url_decode(kv.substr(0, eq))] = eq == string::npos ? "" : url_decode(kv.substr(eq + 1));
    }
    return m;
}

static void respond(SOCKET c, int code, const string& ctype, const string& body) {
    const char* st = code == 200 ? "OK" : code == 403 ? "Forbidden" : code == 404 ? "Not Found" : code == 409 ? "Conflict" : "Bad Request";
    string h = strfmt("HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n"
                      "X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n", code, st, ctype.c_str(), body.size());
    string all = h + body;
    size_t off = 0;
    while (off < all.size()) {
        int n = send(c, all.data() + off, (int)(all.size() - off), 0);
        if (n <= 0) break;
        off += n;
    }
}
static void json_reply(SOCKET c, const Json& j, int code = 200) { respond(c, code, "application/json; charset=utf-8", j.dump()); }
static Json err_json(const string& m) { Json j = Json::obj(); j["ok"] = false; j["error"] = m; return j; }

static void handle(SOCKET c) {
    sock_timeout(c, 15000);
    string req;
    char buf[8192];
    size_t hdr_end = string::npos;
    while (req.size() < 65536) {
        int n = recv(c, buf, sizeof buf, 0);
        if (n <= 0) break;
        req.append(buf, n);
        if ((hdr_end = req.find("\r\n\r\n")) != string::npos) break;
    }
    if (hdr_end == string::npos) { NR_CLOSE(c); return; }
    string head = req.substr(0, hdr_end);
    string body = req.substr(hdr_end + 4);
    auto lines = split(head, '\n');
    auto rl = split(trim(lines[0]), ' ');
    if (rl.size() < 2) { NR_CLOSE(c); return; }
    string method = rl[0], target = rl[1];
    size_t clen = 0;
    string host;
    for (size_t i = 1; i < lines.size(); i++) {
        string l = lower(trim(lines[i]));
        if (starts_with(l, "content-length:")) clen = (size_t)atoll(l.substr(15).c_str());
        if (starts_with(l, "host:")) host = trim(l.substr(5));
    }
    if (clen > (16u << 20)) { respond(c, 400, "text/plain", "too large"); NR_CLOSE(c); return; }
    while (body.size() < clen) {
        int n = recv(c, buf, sizeof buf, 0);
        if (n <= 0) break;
        body.append(buf, n);
    }
    // DNS-rebinding guard: only accept localhost Host headers
    if (!starts_with(host, "127.0.0.1") && !starts_with(host, "localhost")) { respond(c, 403, "text/plain", "forbidden host"); NR_CLOSE(c); return; }
    size_t qm = target.find('?');
    string path = target.substr(0, qm);
    auto q = parse_qs(qm == string::npos ? "" : target.substr(qm + 1));
    if (path == "/" || path == "/index.html") {
        if (q["t"] != g_token) { respond(c, 403, "text/plain", "missing or wrong token - use the link printed in the console"); NR_CLOSE(c); return; }
        string html = load_rack_html();
        size_t p;
        while ((p = html.find("__TOKEN__")) != string::npos) html.replace(p, 9, g_token);
        string site_js;
        for (char ch : g_site) { if (ch == '\'' || ch == '\\' || ch == '<') site_js += '\\'; site_js += ch; }
        while ((p = html.find("__SITE__")) != string::npos) html.replace(p, 8, site_js);
        respond(c, 200, "text/html; charset=utf-8", html);
        NR_CLOSE(c);
        return;
    }
    if (!starts_with(path, "/api/")) { respond(c, 404, "text/plain", "not found"); NR_CLOSE(c); return; }
    if (q["t"] != g_token) { json_reply(c, err_json("bad token"), 403); NR_CLOSE(c); return; }
    auto form = parse_qs(body);
    string site = q.count("site") && !q["site"].empty() ? q["site"] : g_site;

    if (path == "/api/state") {
        // raw JSON pieces are spliced in (files were written by us / the scanner)
        string rack = read_file(rack_file(site));
        fs::path sp = find_scan(site);
        string scan = sp.empty() ? "" : read_file(sp);
        Json caps = g_hooks->caps ? g_hooks->caps() : Json::obj();
        string out = "{\"ok\":true,\"site\":" + Json(site).dump() + ",\"caps\":" + caps.dump() +
                     ",\"rack_file\":" + Json(rack_file(site).u8string()).dump() +
                     ",\"scan_file\":" + (sp.empty() ? string("null") : Json(sp.u8string()).dump()) +
                     ",\"rack\":" + (rack.empty() ? "null" : rack) + ",\"scan\":" + (scan.empty() ? "null" : scan) + "}";
        respond(c, 200, "application/json; charset=utf-8", out);
    } else if (path == "/api/rack" && method == "POST") {
        if (body.empty() || body[0] != '{') { json_reply(c, err_json("rack must be a JSON object"), 400); }
        else {
            std::ofstream f(rack_file(site), std::ios::binary);
            f.write(body.data(), body.size());
            Json j = Json::obj(); j["ok"] = (bool)f; j["file"] = rack_file(site).u8string();
            json_reply(c, j);
        }
    } else if (path == "/api/identify" && method == "POST") {
        std::unique_lock<std::mutex> lk(g_busy, std::try_to_lock);
        if (!lk.owns_lock()) json_reply(c, err_json("busy - another identify/blink is running"), 409);
        else {
            int listen = atoi(form["listen"].c_str());
            json_reply(c, g_hooks->identify(listen > 0 ? std::min(listen, 300) : 60));
        }
    } else if (path == "/api/label" && method == "POST") {
        json_reply(c, g_hooks->label ? g_hooks->label(form["label"]) : err_json("not available"));
    } else if (path == "/api/blink" && method == "POST") {
        std::unique_lock<std::mutex> lk(g_busy, std::try_to_lock);
        int secs = std::max(3, std::min(120, atoi(form["seconds"].c_str()) ? atoi(form["seconds"].c_str()) : 15));
        string m = form["method"];
        if (!lk.owns_lock()) json_reply(c, err_json("busy - another identify/blink is running"), 409);
        else if (m == "activity") json_reply(c, g_hooks->activity(secs));
        else if (m == "flap") json_reply(c, g_hooks->flap(std::max(1, std::min(10, atoi(form["cycles"].c_str()) ? atoi(form["cycles"].c_str()) : 3))));
        else if (m == "mikrotik") {
            string key = form["host"] + "|" + form["user"] + "|" + md5_hex(form["pass"]);
            if (mt_recent_fail(key)) {
                Json j = Json::obj(); j["ok"] = false; j["error"] = "login failed a moment ago with these credentials - check user/password (not retrying)";
                json_reply(c, j); NR_CLOSE(c); return;
            }
            string msg;
            int port = atoi(form["apiport"].c_str());
            bool ok = mikrotik_blink(form["host"], port ? port : 8728, form["user"], form["pass"], form["iface"], secs, msg);
            logf(ok ? '+' : '!', "MikroTik blink: %s", msg.c_str());
            mt_note(key, ok, msg);
            Json j = Json::obj(); j["ok"] = ok; j[ok ? "message" : "error"] = msg;
            json_reply(c, j);
        } else json_reply(c, err_json("unknown method"), 400);
    } else if (path == "/api/mikrotik" && method == "POST") {
        // read ports / bridge hosts / ARP / DHCP leases for "Populate" (one login per click, same 30 s guard as blink)
        std::unique_lock<std::mutex> lk(g_busy, std::try_to_lock);
        string key = form["host"] + "|" + form["user"] + "|" + md5_hex(form["pass"]);
        if (!lk.owns_lock()) json_reply(c, err_json("busy - another identify/blink is running"), 409);
        else if (mt_recent_fail(key)) json_reply(c, err_json("login failed a moment ago with these credentials - check user/password (not retrying)"));
        else {
            Json data; string msg;
            int port = atoi(form["apiport"].c_str());
            bool ok = mikrotik_query(form["host"], port ? port : 8728, form["user"], form["pass"], data, msg);
            logf(ok ? '+' : '!', "MikroTik read %s: %s", form["host"].c_str(), msg.c_str());
            mt_note(key, ok, msg);
            Json j = ok ? data : Json::obj();
            j["ok"] = ok; j[ok ? "message" : "error"] = msg;
            json_reply(c, j);
        }
    } else if (path == "/api/quit" && method == "POST") {
        Json j = Json::obj(); j["ok"] = true;
        json_reply(c, j);
        g_stop = true;
    } else {
        json_reply(c, err_json("unknown api"), 404);
    }
    NR_CLOSE(c);
}

int webui_run(const string& site, const string& scan_path, WebHooks& hooks, std::function<void(const string&)> on_ready) {
    g_site = site;
    g_scan_path = scan_path;
    g_hooks = &hooks;
    std::random_device rd;
    std::mt19937_64 rng(((uint64_t)rd() << 32) ^ rd() ^ (uint64_t)std::chrono::steady_clock::now().time_since_epoch().count());
    g_token = strfmt("%016llx", (unsigned long long)rng());
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) { logf('-', "cannot create socket"); return 1; }
#ifdef _WIN32
    BOOL ex = TRUE;
    setsockopt(ls, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&ex, sizeof ex);
#else
    int ra = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &ra, sizeof ra);
#endif
    int port = 0;
    for (int p = 8765; p < 8800 && !port; p++) {
        sockaddr_in a = {};
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)p);
        a.sin_addr.s_addr = htonl(0x7F000001);
        if (bind(ls, (sockaddr*)&a, sizeof a) == 0) port = p;
    }
    if (!port || listen(ls, 16) != 0) { logf('-', "cannot listen on 127.0.0.1:8765-8799"); NR_CLOSE(ls); return 1; }
    string url = strfmt("http://127.0.0.1:%d/?t=%s", port, g_token.c_str());
    logf('+', "rack app running at %s", url.c_str());
    logf('*', "(only reachable from this PC; close with Ctrl+C or the Quit button)");
    if (on_ready) on_ready(url);
    while (!g_stop) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(ls, &r);
        timeval tv = {0, 300000};
        if (select((int)ls + 1, &r, nullptr, nullptr, &tv) <= 0) continue;
        sockaddr_in from = {};
        nr_socklen fl = sizeof from;
        SOCKET c = accept(ls, (sockaddr*)&from, &fl);
        if (c == INVALID_SOCKET) continue;
        std::thread([c] { try { handle(c); } catch (...) { NR_CLOSE(c); } }).detach();
    }
    NR_CLOSE(ls);
    return 0;
}
