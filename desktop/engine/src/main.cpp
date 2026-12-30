// NetRecon for Windows - entry point, CLI and scan workflow
#include "netrecon.h"
#include <shellapi.h>
#include <filesystem>
#include <ctime>

static void usage() {
    printf(
        "NetRecon %s - onsite network discovery & documentation (Windows native)\n\n"
        "usage: netrecon.exe [options]          (double-click: asks for site name, standard scan, opens report)\n\n"
        "  --site NAME           customer/site name (report title + folder name)\n"
        "  -i, --iface NAME      adapter (friendly name, part of description, index or GUID)\n"
        "  --list-ifaces         list adapters and exit\n"
        "  --quick | --deep      profile (default: standard). deep = hunt other RFC1918 subnets + traceroutes\n"
        "  --passive-only        send nothing, only listen (needs Npcap)\n"
        "  --listen SEC          minimum passive listening time (default 30/75/120)\n"
        "  --subnet CIDR         override local subnet to sweep (repeatable)\n"
        "  --range CIDR          extra routed range to sweep (repeatable)\n"
        "  --ports SPEC          e.g. 22,80,443,8000-8100 (default ~65 common)\n"
        "  --snmp [COMMS]        SNMP v2c, comma separated communities (default public)\n"
        "                        SNMP v3 logins: environment variable NETRECON_SNMPV3 (not an option, other users can see those), e.g.\n"
        "                        [{\"user\":\"u\",\"auth\":\"sha\",\"auth_pass\":\"...\",\"priv\":\"aes\",\"priv_pass\":\"...\"}]\n"
        "                        auth: md5 sha sha256 sha512, priv: des aes (128)\n"
        "  --snmp-tables         read MAC/VLAN tables from every SNMP host, not only switches\n"
        "  --vlan-probe VLANS    tagged DHCP discovers on a trunk port, e.g. 1-200 (needs Npcap)\n"
        "  --pcap FILE           save passive capture (needs Npcap)\n"
        "  --no-npcap            don't use Npcap even if installed\n"
        "  --max-hosts N         max addresses swept per local subnet (default 4096)\n"
        "  --max-sweep N         max discovered subnets swept in --deep (default 16)\n"
        "  --force               sweep large subnets completely\n"
        "  --timeout MS          TCP connect timeout (default 600)\n"
        "  --workers N           parallel TCP connects (default 300)\n"
        "  --no-internet         skip public IP lookup / traceroute to 8.8.8.8\n"
        "  --csv-semicolon       ; separated CSV (Excel with HR/EU locale)\n"
        "  -o, --out DIR         output folder\n"
        "  --open                open the HTML report when done\n"
        "  --update-oui          download the IEEE vendor database next to the exe and exit\n"
        "  --no-audit            skip the security audit (on by default for standard/deep scans)\n"
        "  --audit               also run the security audit in a --quick scan\n"
        "  --host IP             audit only this device (repeatable): port scan + banners + security audit, no sweeps\n"
        "  --include-vpn         also probe/port-scan/audit peers on VPN overlays (Radmin 26/8, Hamachi, Tailscale 100.64/10, ZeroTier...)\n"
        "                        and sweep subnets reached through them (Tailscale subnet routers, WireGuard AllowedIPs)\n"
        "                        Tailscale peers are always listed from `tailscale status`; relayed (DERP) peers get long timeouts\n\n"
        "switch-port identify (needs Npcap):\n"
        "  --port                which switch / port / VLAN is this cable plugged into? (LLDP + CDP), then exit\n"
        "  --port-loop           socket-walk: identify socket after socket, label each, log all to netrecon_ports.csv\n"
        "  --label TEXT          label for --port (e.g. wall socket number), saved in the CSV\n"
        "  --no-trigger          don't send the LLDP-MED announcement that makes switches answer immediately\n"
        "  (--listen SEC = max wait, default 90; -o FILE = CSV path)\n\n"
        "rack app (local web UI in your browser):\n"
        "  --ui                  rack view of the site, identify socket -> port blinks in the rack, label sockets,\n"
        "                        blink the REAL port LED (activity pattern / link flap / MikroTik API)\n"
        "  --scan PATH           scan folder or scan.json to build the rack from (default: newest netrecon_<site>_*)\n"
        "  --no-browser          don't open the browser (used by NetRecon Desk, which talks to the API itself)\n\n"
        "Only scan networks you are authorised to assess.\n",
        NETRECON_VERSION);
}

static bool is_admin() {
    BOOL member = FALSE;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID grp = nullptr;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &grp)) {
        CheckTokenMembership(nullptr, grp, &member);
        FreeSid(grp);
    }
    return member != FALSE;
}

static string windows_version() {
    typedef LONG(WINAPI * RtlGetVersion_t)(PRTL_OSVERSIONINFOW);
    auto f = (RtlGetVersion_t)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    RTL_OSVERSIONINFOW v = {};
    v.dwOSVersionInfoSize = sizeof v;
    if (f && f(&v) == 0) return strfmt("Windows %s build %lu", v.dwBuildNumber >= 22000 ? "11" : std::to_string(v.dwMajorVersion).c_str(), v.dwBuildNumber);
    return "Windows";
}

static string computer_name() {
    wchar_t b[256];
    DWORD n = 256;
    if (GetComputerNameExW(ComputerNameDnsHostname, b, &n)) return narrow(b);
    return "";
}

static BOOL WINAPI ctrl_handler(DWORD ev) {
    if (ev == CTRL_C_EVENT || ev == CTRL_BREAK_EVENT) {
        if (g_stop) return FALSE;  // second Ctrl+C kills
        g_stop = true;
        printf("\n[!] stopping - finishing report (Ctrl+C again to abort)\n");
        return TRUE;
    }
    return FALSE;
}

static string read_console_line(const char* prompt) {
    printf("%s", prompt);
    fflush(stdout);
    wchar_t buf[512];
    DWORD n = 0;
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    if (ReadConsoleW(in, buf, 511, &n, nullptr)) {
        std::wstring w(buf, n);
        while (!w.empty() && (w.back() == L'\r' || w.back() == L'\n')) w.pop_back();
        return trim(narrow(w));
    }
    char cb[512];
    if (fgets(cb, sizeof cb, stdin)) return trim(cb);
    return "";
}

static bool parse_args(int argc, vector<string>& a, Options& o) {
    for (int i = 1; i < argc; i++) {
        string k = a[i];
        auto need = [&](string& dst) { if (i + 1 >= argc) { printf("missing value for %s\n", k.c_str()); exit(2); } dst = a[++i]; };
        auto needi = [&](int& dst) { string v; need(v); dst = atoi(v.c_str()); };
        if (k == "-h" || k == "--help" || k == "/?") { usage(); exit(0); }
        else if (k == "--site") need(o.site);
        else if (k == "-i" || k == "--iface") need(o.iface);
        else if (k == "--list-ifaces") o.list_ifaces = true;
        else if (k == "--quick") o.profile = "quick";
        else if (k == "--deep") o.profile = "deep";
        else if (k == "--passive-only") o.passive_only = true;
        else if (k == "--listen") needi(o.listen);
        else if (k == "--subnet") { string v; need(v); o.subnets.push_back(v); }
        else if (k == "--range") { string v; need(v); o.ranges.push_back(v); }
        else if (k == "--ports") need(o.ports);
        else if (k == "--snmp") { if (i + 1 < argc && a[i + 1][0] != '-') o.snmp = a[++i]; else o.snmp = "public"; }
        else if (k == "--snmp-tables") o.snmp_tables = true;
        else if (k == "--vlan-probe") need(o.vlan_probe);
        else if (k == "--pcap") need(o.pcap);
        else if (k == "--no-npcap") o.no_npcap = true;
        else if (k == "--max-hosts") needi(o.max_hosts);
        else if (k == "--max-sweep") needi(o.max_sweep);
        else if (k == "--force") o.force = true;
        else if (k == "--timeout") needi(o.timeout_ms);
        else if (k == "--workers") needi(o.workers);
        else if (k == "--no-internet") o.no_internet = true;
        else if (k == "--csv-semicolon") o.csv_semicolon = true;
        else if (k == "-o" || k == "--out") need(o.out);
        else if (k == "--open") o.open = true;
        else if (k == "--update-oui") o.update_oui = true;
        else if (k == "--port" || k == "--whereami") o.port_mode = true;
        else if (k == "--port-loop" || k == "--walk") { o.port_mode = true; o.port_loop = true; }
        else if (k == "--label") need(o.label);
        else if (k == "--no-trigger") o.no_trigger = true;
        else if (k == "--ui" || k == "--rack") o.ui = true;
        else if (k == "--scan") need(o.scan_path);
        else if (k == "--no-audit") o.no_audit = true;
        else if (k == "--audit") o.force_audit = true;
        else if (k == "--no-browser") o.no_browser = true;
        else if (k == "--include-vpn") o.include_vpn = true;
        else if (k == "--host") { string v; need(v); o.hosts.push_back(v); }
        else { printf("unknown option: %s  (see --help)\n", k.c_str()); return false; }
    }
    return true;
}

// The first private hop after a public one is already inside somebody else's network (the provider's, with other customers in it).
static size_t hops_at_home(const vector<std::pair<int, string>>& hops) {
    for (size_t k = 0; k < hops.size(); k++) {
        ip4 a;
        if (parse_ip(hops[k].second, a) && !is_private(a)) return k;
    }
    return hops.size();
}

static void add_home_hops(Inventory& inv, const vector<std::pair<int, string>>& hops) {
    const size_t n = hops_at_home(hops);
    for (size_t k = 0; k < n; k++) { ip4 a; if (parse_ip(hops[k].second, a) && is_private(a)) inv.add(a, "", "traceroute"); }
}

// Private networks reached over a public address belong to the internet provider: other people's devices, not to be scanned.
// Takes them out of `nets` and out of the inventory, and keeps them out. Ranges typed by the user are never touched.
static void drop_foreign(Inventory& inv, const Options& opt, set<Net>& nets, const vector<ip4>& alive) {
    vector<Net> asked;
    for (auto* l : {&opt.ranges, &opt.subnets}) for (auto& r : *l) { Net n; if (Net::parse(r, n)) asked.push_back(n); }
    vector<Net> check;
    for (auto& n : nets) {
        bool typed = false;
        for (auto& a : asked) if (a.contains(n.net + 1) || n.contains(a.net)) typed = true;
        if (!typed) check.push_back(n);
    }
    vector<char> outside(check.size(), 0);
    parallel_for(check.size(), 8, [&](size_t i) {
        if (g_stop) return;
        ip4 at = check[i].net + 1;
        for (ip4 a : alive) if (check[i].contains(a)) { at = a; break; }
        auto hops = traceroute(at, 20);
        outside[i] = hops_at_home(hops) < hops.size();
    });
    vector<string> names;
    std::lock_guard<std::recursive_mutex> lk(inv.mu);
    for (size_t i = 0; i < check.size(); i++) {
        if (!outside[i]) continue;
        names.push_back(check[i].str());
        inv.foreign.insert(check[i]);
        nets.erase(check[i]);
        for (auto it = inv.hosts.begin(); it != inv.hosts.end();) it = check[i].contains(it->first) && it->second.mac.empty() ? inv.hosts.erase(it) : std::next(it);
    }
    if (!names.empty()) logf('*', "left out, they belong to the internet provider (reached over a public address): %s", join(names, ", ").substr(0, 300).c_str());
}

static vector<ip4> hunt_targets() {
    vector<ip4> t;
    set<ip4> seen;
    auto add = [&](unsigned a, unsigned b, unsigned c, unsigned d) {
        ip4 x = (a << 24) | (b << 16) | (c << 8) | d;
        if (seen.insert(x).second) t.push_back(x);
    };
    for (unsigned b = 0; b < 256; b++) { add(192, 168, b, 1); add(192, 168, b, 254); }
    for (unsigned a = 16; a < 32; a++) for (unsigned b = 0; b < 256; b++) add(172, a, b, 1);
    for (unsigned a = 0; a < 256; a++) { add(10, a, 0, 1); add(10, a, 1, 1); }
    for (unsigned a = 0; a < 11; a++) for (unsigned b = 2; b < 256; b++) add(10, a, b, 1);
    return t;
}

// A VPN overlay / L3 tunnel adapter (Radmin, Tailscale, WireGuard, ...). Such an adapter must not be
// chosen as the primary LAN interface, or its overlay range gets swept instead of the real office LAN.
static bool adapter_is_overlay(const Adapter& a) {
    if (a.tunnel) return true;
    string k = vpn_adapter_kind(a.friendly, a.description);
    if (k.empty()) k = vpn_range_kind(a.ip);
    return !k.empty();
}

static const Adapter* pick_adapter(const vector<Adapter>& ads, const string& iface, bool prefer_wired) {
    const Adapter* ad = nullptr;
    if (!iface.empty()) {
        string q = lower(iface);
        for (auto& a : ads)
            if (lower(a.friendly) == q || lower(a.guid) == q || std::to_string(a.ifindex) == q) ad = &a;
        if (!ad) for (auto& a : ads) if (lower(a.description).find(q) != string::npos || lower(a.friendly).find(q) != string::npos) ad = &a;
        return ad;
    }
    if (prefer_wired) {  // port mode: a cabled NIC with link, IP not required (port may be in a VLAN without DHCP)
        for (auto& a : ads)
            if (a.up && !a.wifi && !a.mac.empty() && lower(a.description).find("virtual") == string::npos &&
                lower(a.description).find("vpn") == string::npos && lower(a.description).find("tap") == string::npos &&
                (!ad || (a.ip && !ad->ip) || (!a.gateways.empty() && ad->gateways.empty())))
                ad = &a;
        if (ad) return ad;
    }
    // Prefer a real (non-overlay) adapter with a gateway; a VPN overlay is only used if nothing else qualifies,
    // so scanning a laptop with Radmin/Tailscale up still sweeps the office LAN, not the VPN range.
    for (auto& a : ads) {
        if (!a.up || !a.ip || a.gateways.empty()) continue;
        if (!ad) { ad = &a; continue; }
        bool ao = adapter_is_overlay(a), curo = adapter_is_overlay(*ad);
        if (curo != ao) { if (curo) ad = &a; continue; }   // non-overlay always beats overlay
        if (a.metric < ad->metric) ad = &a;                // same class -> lowest route metric
    }
    if (!ad) for (auto& a : ads) if (a.up && a.ip && !adapter_is_overlay(a)) { ad = &a; break; }
    if (!ad) for (auto& a : ads) if (a.up && a.ip) { ad = &a; break; }
    return ad;
}

static string speed_str(uint64_t bps) {
    if (!bps || bps == ~0ull) return "?";
    if (bps >= 1000000000ull) return strfmt("%g Gbit/s", bps / 1e9);
    return strfmt("%g Mbit/s", bps / 1e6);
}

// ------------------------------------------------------------------ switch-port identify mode
struct PortResult {
    string proto, sw, model, port, port_desc, vlan, voice, mgmt, chassis, caps, extra;
};

static vector<PortResult> collect_port_results(Inventory& inv) {
    vector<PortResult> out;
    std::lock_guard<std::recursive_mutex> lk(inv.mu);
    auto list = [](const Json& a) { vector<string> v; for (auto& x : a.a) v.push_back(x.str()); return join(v, ", "); };
    for (auto& kv : inv.lldp) {
        auto& d = kv.second;
        PortResult r;
        r.proto = "LLDP";
        r.sw = d.has("sys_name") ? d.at("sys_name").str() : d.at("chassis_id").str();
        r.model = d.at("med").has("model") ? d.at("med").at("model").str() : d.at("sys_desc").str().substr(0, 90);
        r.port = d.at("port_id").str();
        r.port_desc = d.at("port_desc").str();
        r.vlan = d.has("pvid") ? d.at("pvid").str() : "";
        r.voice = d.at("med").has("voice_vlan") ? d.at("med").at("voice_vlan").str() : "";
        r.mgmt = list(d.at("mgmt_ip"));
        r.chassis = d.at("chassis_id").str();
        r.caps = list(d.at("caps"));
        vector<string> vl;
        for (auto& v : d.at("vlans").o) vl.push_back(v.first + (v.second.str().empty() ? "" : " " + v.second.str()));
        if (!vl.empty()) r.extra = "VLANs on port: " + join(vl, ", ");
        out.push_back(r);
    }
    for (auto& kv : inv.cdp) {
        auto& d = kv.second;
        PortResult r;
        r.proto = "CDP";
        r.sw = d.at("device_id").str();
        r.model = d.at("platform").str();
        r.port = d.at("port_id").str();
        r.vlan = d.has("native_vlan") ? d.at("native_vlan").str() : "";
        r.voice = d.has("voice_vlan") ? d.at("voice_vlan").str() : "";
        r.mgmt = list(d.at("mgmt_ip"));
        r.chassis = d.at("src_mac").str();
        r.caps = list(d.at("caps"));
        string sw = d.at("software").str();
        if (!sw.empty()) r.extra = sw.substr(0, 110);
        if (d.has("vtp_domain")) r.extra += (r.extra.empty() ? "" : " | ") + string("VTP ") + d.at("vtp_domain").str();
        out.push_back(r);
    }
    return out;
}

static void append_port_csv(const Options& opt, const string& label, const Adapter& ad, const vector<PortResult>& res) {
    namespace fs = std::filesystem;
    fs::path p = opt.out.empty() ? fs::current_path() / "netrecon_ports.csv" : fs::u8path(opt.out);
    bool fresh = !fs::exists(p);
    FILE* f = _wfopen(p.wstring().c_str(), L"ab");
    if (!f) { logf('-', "could not write %s", p.u8string().c_str()); return; }
    char sep = opt.csv_semicolon ? ';' : ',';
    auto q = [&](const string& s) {
        if (s.find_first_of(string("\"\r\n") + sep) == string::npos) return s;
        string o = "\"";
        for (char c : s) { if (c == '"') o += '"'; o += c; }
        return o + "\"";
    };
    if (fresh) {
        fputs("\xEF\xBB\xBF", f);
        vector<string> h = {"Time", "Site", "Label / socket", "Protocol", "Switch", "Model / platform", "Port", "Port description",
                            "VLAN (PVID/native)", "Voice VLAN", "Switch mgmt IP", "Switch MAC", "Link", "Our IP", "Gateway", "Extra"};
        for (size_t i = 0; i < h.size(); i++) { if (i) fputc(sep, f); fputs(h[i].c_str(), f); }
        fputs("\r\n", f);
    }
    time_t now = time(nullptr);
    char ts[32];
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", localtime(&now));
    vector<PortResult> rows = res;
    if (rows.empty()) { PortResult r; r.proto = "none"; r.extra = "no LLDP/CDP received"; rows.push_back(r); }
    vector<string> gws;
    for (auto g : ad.gateways) gws.push_back(ipstr(g));
    for (auto& r : rows) {
        vector<string> v = {ts, opt.site, label, r.proto, r.sw, r.model, r.port, r.port_desc, r.vlan, r.voice, r.mgmt, r.chassis,
                            speed_str(ad.speed), ad.ip ? ipstr(ad.ip) + "/" + std::to_string(ad.prefix) : "", join(gws, ","), r.extra};
        for (size_t i = 0; i < v.size(); i++) { if (i) fputc(sep, f); fputs(q(v[i]).c_str(), f); }
        fputs("\r\n", f);
    }
    fclose(f);
    logf('+', "saved to %s", p.u8string().c_str());
}

// listen until LLDP/CDP arrives (or timeout). quiet=true for the web UI (no progress line)
static bool identify_core(Options& opt, int limit, Adapter& ad_out, vector<PortResult>& res, double& first, double& total,
                          string& err, bool quiet) {
    auto ads = list_adapters();
    const Adapter* ad = pick_adapter(ads, opt.iface, true);
    if (!ad) { err = "no connected wired adapter found - is the cable plugged in?"; return false; }
    ad_out = *ad;
    if (!npcap_available()) { err = "needs Npcap (free): https://npcap.com - install with default options"; return false; }
    if (ad->wifi) logf('!', "\"%s\" is Wi-Fi - switches don't send LLDP/CDP over Wi-Fi. Plug in a cable.", ad->friendly.c_str());
    logf('*', "identify on \"%s\"  link %s  mac %s  ip %s", ad->friendly.c_str(), speed_str(ad->speed).c_str(), ad->mac.c_str(),
         ad->ip ? (ipstr(ad->ip) + "/" + std::to_string(ad->prefix)).c_str() : "none");
    Inventory inv;
    PassiveCtx ctx{&inv, ad->mac, {}};
    if (ad->ip) ctx.local_nets.push_back(Net::make(ad->ip, ad->prefix ? ad->prefix : 24));
    if (!passive_start(&ctx, ad->guid, "")) { err = "could not open the adapter with Npcap"; return false; }
    auto t0 = std::chrono::steady_clock::now();
    auto secs = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); };
    double last_trigger = -100;
    first = -1;
    size_t seen = 0;
    if (!quiet) printf("    waiting for LLDP / CDP from the switch (max %ds, Ctrl+C to stop)\n", limit);
    while (!g_stop && secs() < limit) {
        if (!opt.no_trigger && secs() - last_trigger >= 10) { send_lldp_med(ad->mac, computer_name()); last_trigger = secs(); }
        size_t n;
        { std::lock_guard<std::recursive_mutex> lk(inv.mu); n = inv.lldp.size() + inv.cdp.size(); }
        if (n > seen) { seen = n; if (first < 0) first = secs(); }
        if (first >= 0 && secs() - first > 4) break;  // got one; wait a few s for the other protocol
        if (!quiet) { printf("\r    %3.0fs ", secs()); fflush(stdout); }
        Sleep(250);
    }
    if (!quiet) printf("\r              \r");
    total = secs();
    passive_stop();
    res = collect_port_results(inv);
    return true;
}

static int port_round(Options& opt, const string& label) {
    Adapter adc;
    vector<PortResult> res;
    double first = -1, total = 0;
    string err;
    if (!identify_core(opt, opt.listen > 0 ? opt.listen : 90, adc, res, first, total, err, false)) { logf('-', "%s", err.c_str()); return -1; }
    const Adapter* ad = &adc;
    const char* bar = "  ==================================================================";
    if (res.empty()) {
        printf("\n%s\n  \x1b[33mNo LLDP or CDP received in %.0fs.\x1b[0m\n", bar, total);
        printf("  - unmanaged switch, LLDP/CDP disabled on the switch/port, or port is down\n");
        printf("  - MikroTik: /ip neighbor discovery-settings set discover-interface-list=all protocol=cdp,lldp\n");
        printf("  - some switches only send every 30-60s: try --listen 120\n%s\n\n", bar);
    }
    for (auto& r : res) {
        printf("\n%s\n", bar);
        printf("  \x1b[1;32m%-6s\x1b[0m  SWITCH : \x1b[1m%s\x1b[0m\n", r.proto.c_str(), r.sw.c_str());
        printf("          PORT   : \x1b[1;36m%s\x1b[0m%s\n", r.port.c_str(), r.port_desc.empty() || r.port_desc == r.port ? "" : ("   (" + r.port_desc + ")").c_str());
        if (!r.vlan.empty()) printf("          VLAN   : \x1b[1m%s\x1b[0m%s\n", r.vlan.c_str(), r.proto == "CDP" ? "  (native)" : "  (PVID / untagged)");
        if (!r.voice.empty()) printf("          VOICE  : VLAN %s\n", r.voice.c_str());
        if (!r.model.empty()) printf("          MODEL  : %s\n", r.model.c_str());
        if (!r.mgmt.empty()) printf("          MGMT IP: %s\n", r.mgmt.c_str());
        if (!r.chassis.empty()) printf("          MAC    : %s\n", r.chassis.c_str());
        if (!r.caps.empty()) printf("          CAPS   : %s\n", r.caps.c_str());
        if (!r.extra.empty()) printf("          INFO   : %s\n", r.extra.c_str());
    }
    if (!res.empty()) {
        vector<string> gws;
        for (auto g : ad->gateways) gws.push_back(ipstr(g));
        printf("%s\n  link %s  |  our ip %s  |  gw %s  |  answered after %.0fs\n%s\n\n", bar, speed_str(ad->speed).c_str(),
               ad->ip ? (ipstr(ad->ip) + "/" + std::to_string(ad->prefix)).c_str() : "none", join(gws, ",").c_str(), first, bar);
    }
    append_port_csv(opt, label, *ad, res);
    return (int)res.size();
}

static int port_mode(Options& opt, bool interactive) {
    if (!opt.port_loop) {
        string label = opt.label;
        if (interactive && label.empty()) label = read_console_line("Label for this socket (e.g. 'Ured 3 - uticnica A', Enter to skip): ");
        return port_round(opt, label) < 0 ? 1 : 0;
    }
    printf("Socket-walk mode: plug into a socket, enter a label, read the result, move to the next one.\n"
           "Every result is appended to netrecon_ports.csv. Type q to quit.\n\n");
    for (int n = 1;; n++) {
        string label = read_console_line(strfmt("[%d] Plug cable into the next socket, type its label and press Enter (q = quit): ", n).c_str());
        if (label == "q" || label == "Q") break;
        for (int w = 0; w < 20; w++) {  // wait up to 10s for link after re-plugging
            bool up = false;
            for (auto& a : list_adapters()) if (a.up && !a.wifi && (opt.iface.empty() || lower(a.friendly) == lower(opt.iface))) up = true;
            if (up) break;
            if (w == 0) printf("    waiting for link...\n");
            Sleep(500);
        }
        g_stop = false;
        port_round(opt, label);
    }
    return 0;
}

// ------------------------------------------------------------------ rack app (local web UI)
static Json port_result_json(const PortResult& r) {
    Json j = Json::obj();
    j["proto"] = r.proto; j["sw"] = r.sw; j["model"] = r.model; j["port"] = r.port; j["port_desc"] = r.port_desc;
    j["vlan"] = r.vlan; j["voice"] = r.voice; j["mgmt"] = r.mgmt; j["chassis"] = r.chassis; j["caps"] = r.caps; j["extra"] = r.extra;
    return j;
}

static Json adapter_json(const Adapter& a) {
    Json j = Json::obj();
    j["name"] = a.friendly; j["description"] = a.description; j["mac"] = a.mac; j["speed"] = speed_str(a.speed);
    j["ip"] = a.ip ? ipstr(a.ip) + "/" + std::to_string(a.prefix) : "";
    j["wifi"] = a.wifi;
    Json g = Json::arr();
    for (auto x : a.gateways) g.push(ipstr(x));
    j["gateways"] = g;
    return j;
}

// ------------------------------------------------------------------ VPN overlay discovery (Tailscale, WireGuard, Radmin, ZeroTier...)
struct OvlAd { const Adapter* a; Net net; string kind; };

// Overlays are layer 3 (or emulated L2 spread over the internet, often relayed): ARP sweeps and broadcasts find nothing and
// the address ranges are far too big to sweep. Peers come from the VPN itself instead:
//   - Tailscale: `tailscale status --json` (every peer, online/offline, direct or relayed via DERP, subnet routes)
//   - every overlay adapter: its neighbour cache (Radmin/ZeroTier/Hamachi are emulated Ethernet) and its /32 routes (WireGuard peers)
// Peers are always listed. With --include-vpn (or when scanning from the overlay adapter) they are also probed with long timeouts,
// small overlays (<= /22, ZeroTier/WireGuard) are swept, and subnets routed through the VPN are swept too.
static void overlay_discovery(Inventory& inv, Options& opt, const vector<OvlAd>& ovl, const Adapter* ad, bool probe) {
    set<Net> routed;
    bool have_ts = false;
    for (auto& o : ovl) {
        if (g_stop) return;
        int nb = overlay_neighbors(inv, o.a->ifindex, o.net);
        vector<ip4> hr;
        auto rts = overlay_routes(o.a->ifindex, hr);
        int hp = 0;
        ip4 bc = o.net.net | ~o.net.mask();
        for (ip4 h : hr) {
            if (h == o.a->ip || h == bc || h == 0x64646464u /* 100.100.100.100 Tailscale DNS */ || (!is_private(h) && !o.net.contains(h))) continue;
            if (inv.add(h, "", "vpn-route")) hp++;
        }
        for (auto& r : rts) {
            if (r == o.net || r.contains(o.a->ip) || r.prefix < 8) continue;  // its own on-link range / default-ish routes
            if (!is_private(r.net)) continue;  // full-tunnel VPNs route public space - not a site
            routed.insert(r);
        }
        if (nb || hp) logf('+', "%s \"%s\": %d peers from the neighbour cache, %d from host routes", o.kind.c_str(), o.a->friendly.c_str(), nb, hp);
        if (lower(o.kind).find("tailscale") != string::npos || lower(o.a->description).find("tailscale") != string::npos) have_ts = true;
        if (probe && o.a != ad && o.net.count() <= 1024 && !g_stop) {  // ZeroTier/WireGuard/OpenVPN /24s: cheap enough to sweep
            vector<ip4> tg;
            for (ip4 x : o.net.hosts()) if (x != o.a->ip) tg.push_back(x);
            logf('*', "unicast sweep of %s overlay %s ...", o.kind.c_str(), o.net.str().c_str());
            auto a = overlay_alive(inv, tg, "vpn-sweep", true);
            logf('+', "  %zu peers answered", a.size());
        }
    }
    if (have_ts && !g_stop) {
        Json st;
        string err;
        if (tailscale_status(st, err)) {
            Json sum;
            vector<Net> trs;
            int n = tailscale_apply(inv, st, sum, trs);
            for (auto& r : trs) if (is_private(r.net)) routed.insert(r);
            inv.local["tailscale"] = sum;
            if (sum.at("backend_state").str() != "Running")
                logf('!', "Tailscale is %s on this PC - peers can't be reached until it is connected", sum.at("backend_state").str().c_str());
            logf('+', "Tailscale %s: %d peers, %lld online (%lld direct, %lld relayed via DERP)", sum.at("tailnet").str().c_str(), n,
                 sum.at("online").num(), sum.at("direct").num(), sum.at("relayed").num());
        } else {
            logf('!', "Tailscale adapter found but no peer list (%s) - peers are only found from the neighbour cache/routes", err.c_str());
        }
    }
    if (g_stop) return;
    // probe known peers (unicast, 2.5 s ICMP x2, then TCP on Windows/remote-access ports - Windows firewall drops ping by default)
    vector<ip4> peers;
    {
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        for (auto& kv : inv.hosts) {
            if (kv.first == ad->ip || inv.overlay_of(kv.first).empty() || kv.second.info.has("this_scanner")) continue;
            if (kv.second.info.has("vpn_online") && !kv.second.info.at("vpn_online").truthy()) continue;  // Tailscale says offline
            bool mine = false;
            for (auto& o : ovl) if (o.a->ip == kv.first) mine = true;
            for (auto& r : opt.ranges) { Net rn; if (Net::parse(r, rn) && rn.contains(kv.first)) mine = true; }  // typed: swept already, always scanned
            if (!mine) peers.push_back(kv.first);
        }
    }
    if (probe && !peers.empty()) {
        logf('*', "probing %zu VPN peers (unicast, long timeouts for relayed paths) ...", peers.size());
        auto a = overlay_alive(inv, peers, "vpn-ping");
        logf('+', "%zu of %zu VPN peers answered (the rest are listed from the VPN itself; ICMP/ports may be firewalled)", a.size(), peers.size());
    } else if (!peers.empty()) {
        logf('*', "%zu VPN peers listed, not probed (--include-vpn / \"Also scan VPN peers\" to probe and port-scan them)", peers.size());
    }
    if (routed.empty()) return;
    vector<string> rs;
    for (auto& r : routed) rs.push_back(r.str());
    Json rj = Json::arr();
    for (auto& r : rs) rj.push(r);
    inv.local["vpn_routed_subnets"] = rj;
    if (!probe) {
        logf('*', "subnets reachable through the VPN: %s - not swept (--include-vpn or --range to sweep)", join(rs, ", ").substr(0, 300).c_str());
        return;
    }
    for (auto& r : routed) {
        if (g_stop) break;
        bool local = false;
        for (auto& n : inv.extra_subnets) if (n == r) local = true;
        for (auto& ln : inv.local.at("networks").a) { Net n; if (Net::parse(ln.str(), n) && (n.contains(r.net) || r.contains(n.net))) local = true; }
        if (local) continue;
        if (r.count() > 1024 && !opt.force) {
            logf('!', "%s (through VPN) is large - skipped; add it with --range to sweep it", r.str().c_str());
            continue;
        }
        inv.extra_subnets.insert(r);
        logf('*', "sweeping %s through the VPN ...", r.str().c_str());
        auto a = overlay_alive(inv, r.hosts(), "vpn-subnet", true);
        logf('+', "  %zu hosts alive in %s", a.size(), r.str().c_str());
    }
}

static bool run_hidden(const std::wstring& cmdline, DWORD timeout_ms) {
    STARTUPINFOW si = {};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    std::wstring cl = cmdline;
    if (!CreateProcessW(nullptr, &cl[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code == 0;
}

static int ui_mode(Options& opt) {
    std::mutex last_mu;
    Adapter last_ad;
    vector<PortResult> last_res;
    bool have_last = false;
    WebHooks hooks;
    hooks.caps = [&] {
        Json j = Json::obj();
        j["npcap"] = npcap_available();
        j["admin"] = is_admin();
        j["version"] = NETRECON_VERSION;
        auto ads = list_adapters();
        const Adapter* a = pick_adapter(ads, opt.iface, true);
        j["adapter"] = a ? adapter_json(*a) : Json();
        return j;
    };
    hooks.identify = [&](int listen) {
        Adapter ad;
        vector<PortResult> res;
        double first = -1, total = 0;
        string err;
        Json j = Json::obj();
        bool ok = identify_core(opt, listen, ad, res, first, total, err, true);
        j["ok"] = ok;
        if (!ok) { j["error"] = err; return j; }
        Json n = Json::arr();
        for (auto& r : res) {
            n.push(port_result_json(r));
            logf('+', "%s: %s port %s VLAN %s", r.proto.c_str(), r.sw.c_str(), r.port.c_str(), r.vlan.c_str());
        }
        j["neighbors"] = n;
        j["adapter"] = adapter_json(ad);
        j["answered_after"] = first;
        j["listened"] = total;
        std::lock_guard<std::mutex> lk(last_mu);
        last_ad = ad; last_res = res; have_last = true;
        return j;
    };
    hooks.label = [&](const string& label) {
        Json j = Json::obj();
        std::lock_guard<std::mutex> lk(last_mu);
        if (!have_last) { j["ok"] = false; j["error"] = "identify a socket first"; return j; }
        append_port_csv(opt, label, last_ad, last_res);
        j["ok"] = true;
        return j;
    };
    hooks.activity = [&](int secs) {
        Json j = Json::obj();
        auto ads = list_adapters();
        const Adapter* a = pick_adapter(ads, opt.iface, true);
        string err;
        if (!a) { j["ok"] = false; j["error"] = "no wired adapter"; return j; }
        logf('*', "activity-pattern blink on \"%s\" for %ds", a->friendly.c_str(), secs);
        bool ok = activity_blink(a->guid, a->mac, secs, err);
        j["ok"] = ok;
        if (!ok) j["error"] = err; else j["message"] = strfmt("your switch port LED flickered in a 3-burst pattern for %ds", secs);
        return j;
    };
    hooks.flap = [&](int cycles) {
        Json j = Json::obj();
        if (!is_admin()) { j["ok"] = false; j["error"] = "link flap needs Administrator - restart netrecon.exe with 'Run as administrator'"; return j; }
        auto ads = list_adapters();
        const Adapter* a = pick_adapter(ads, opt.iface, true);
        if (!a) { j["ok"] = false; j["error"] = "no wired adapter"; return j; }
        string name = a->friendly;
        logf('*', "link flap x%d on \"%s\" (laptop goes offline briefly)", cycles, name.c_str());
        bool ok = true;
        for (int i = 0; i < cycles; i++) {
            ok &= run_hidden(L"netsh interface set interface name=\"" + widen(name) + L"\" admin=disabled", 15000);
            Sleep(2500);
            ok &= run_hidden(L"netsh interface set interface name=\"" + widen(name) + L"\" admin=enabled", 15000);
            Sleep(i + 1 < cycles ? 4000 : 1000);
        }
        j["ok"] = ok;
        if (ok) j["message"] = strfmt("port LED went dark %d times (link down 2.5s, up 4s)", cycles);
        else j["error"] = "netsh failed (adapter name changed?)";
        return j;
    };
    return webui_run(opt.site, opt.scan_path, hooks, [&](const string& url) {
        if (opt.no_browser) return;
        ShellExecuteW(nullptr, L"open", widen(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    });
}

static int run(Options& opt) {
    progress_begin();
    Inventory inv;
    {
        time_t now = time(nullptr);
        char b[32];
        strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%S", localtime(&now));
        inv.started = b;
    }
    inv.admin = is_admin();
    OuiDb oui;
    oui.load();
    inv.oui_source = oui.source;

    // ---- pick adapter
    auto ads = list_adapters();
    const Adapter* ad = pick_adapter(ads, opt.iface, false);
    if (!ad || !ad->ip) {
        logf('-', "no usable network adapter found (connected, with an IPv4 address). Use --list-ifaces / -i.");
        return 1;
    }
    vector<Net> local_nets;
    if (!opt.subnets.empty()) {
        for (auto& s : opt.subnets) { Net n; if (Net::parse(s, n)) local_nets.push_back(n); }
    } else {
        // sweep EVERY connected non-overlay adapter's subnet, not just the primary one. A laptop on the
        // office LAN with Radmin/Tailscale up is multi-homed; without this only the picked adapter's subnet
        // was swept, so the local 192.168.x LAN was missed when a VPN adapter was picked. Overlays are
        // discovered separately (overlay_discovery), so they are excluded here.
        for (auto& a : ads) {
            if (!a.up || !a.ip || adapter_is_overlay(a)) continue;
            Net n = Net::make(a.ip, a.prefix ? a.prefix : 24);
            if (std::none_of(local_nets.begin(), local_nets.end(), [&](const Net& x) { return x.net == n.net && x.prefix == n.prefix; }))
                local_nets.push_back(n);
        }
        if (local_nets.empty()) local_nets.push_back(Net::make(ad->ip, ad->prefix ? ad->prefix : 24));
    }
    Json& L = inv.local;
    L["iface"] = ad->friendly;
    L["guid"] = ad->guid;
    L["description"] = ad->description;
    L["ip"] = ipstr(ad->ip);
    L["mac"] = ad->mac;
    L["hostname"] = computer_name();
    L["os"] = windows_version();
    Json nets = Json::arr(), gws = Json::arr(), dns = Json::arr(), sfx = Json::arr();
    for (auto& n : local_nets) nets.push(n.str());
    for (auto g : ad->gateways) gws.push(ipstr(g));
    for (auto d : ad->dns) dns.push(ipstr(d));
    if (!ad->dns_suffix.empty()) sfx.push(ad->dns_suffix);
    L["networks"] = nets; L["gateways"] = gws; L["dns"] = dns; L["dns_suffix"] = sfx;
    if (!ad->dhcp_server.empty()) L["dhcp_server"] = ad->dhcp_server;
    vector<OvlAd> ovl_ads;
    // overlay peers are enumerated only with --include-vpn, or when the scanner itself sits on an overlay (no LAN).
    const bool list_ovl = opt.include_vpn || !inv.overlay_of(ad->ip).empty() || ad->tunnel;
    {   // VPN overlays on this laptop: their peers are not part of the customer LAN
        Json ov = Json::arr();
        for (auto& a : ads) {
            if (!a.up || !a.ip) continue;
            string kind = vpn_adapter_kind(a.friendly, a.description);
            if (kind.empty()) kind = vpn_range_kind(a.ip);
            if (kind.empty()) continue;
            Net n = Net::make(a.ip, a.prefix ? a.prefix : 24);
            inv.overlays.push_back({n, kind});
            ovl_ads.push_back({&a, n, kind});
            Json o = Json::obj();
            o["kind"] = kind; o["iface"] = a.friendly; o["description"] = a.description; o["net"] = n.str(); o["ip"] = ipstr(a.ip);
            o["scanning_adapter"] = (&a == ad);
            o["layer3_tunnel"] = a.tunnel;
            ov.push(o);
            logf('!', "VPN overlay: \"%s\" (%s) %s - %s", a.friendly.c_str(), kind.c_str(), n.str().c_str(),
                 !list_ovl ? "peers not enumerated (tick \"Also scan VPN peers\" / --include-vpn to include them)"
                 : opt.include_vpn ? "peers listed and probed (--include-vpn)" : "peers listed, not probed");
        }
        L["vpn_overlays"] = ov;
        if (!inv.overlay_of(ad->ip).empty())
            logf('!', "the scanning adapter \"%s\" is a VPN overlay - pick the LAN adapter with -i", ad->friendly.c_str());
    }
    if (ad->wifi) {
        string ssid, bssid;
        if (wifi_info(ad->guid, ssid, bssid)) { L["wifi_ssid"] = ssid; L["wifi_bssid"] = bssid; }
    }
    vector<string> gwv, dnsv;
    for (auto& g : gws.a) gwv.push_back(g.s);
    for (auto& d : dns.a) dnsv.push_back(d.s);
    logf('*', "adapter \"%s\" (%s)  ip %s/%d  mac %s  gw %s  dns %s", ad->friendly.c_str(), ad->description.c_str(),
         ipstr(ad->ip).c_str(), ad->prefix, ad->mac.c_str(), join(gwv, ",").c_str(), join(dnsv, ",").c_str());
    if (L.has("wifi_ssid")) logf('!', "Wi-Fi \"%s\" - on Wi-Fi you won't see LLDP/CDP/STP/VLAN tags; a cable gives much more", L.at("wifi_ssid").str().c_str());
    logf('*', "vendor DB: %s%s", oui.source.c_str(), oui.source.find("embedded") != string::npos ? "  (--update-oui gets the latest IEEE list)" : "");
    if (!inv.admin) logf('!', "not running as Administrator - fine for most probes; Npcap may need admin rights");

    const bool hm = !opt.hosts.empty();  // single-device audit
    set<ip4> host_set;
    if (hm) {
        for (auto& s : opt.hosts) { ip4 x; if (parse_ip(s, x) && valid_host_ip(x)) host_set.insert(x); else logf('!', "--host %s: not an IPv4 address", s.c_str()); }
        if (host_set.empty()) { logf('-', "no valid --host"); return 2; }
        opt.no_npcap = true;
        opt.listen = 0;
        logf('*', "device audit: %s (no network sweep, no passive listening)", join(opt.hosts, ", ").c_str());
    }
    Host* me = inv.add(ad->ip, ad->mac, "self", L.at("hostname").str());
    if (me) me->info["this_scanner"] = true;
    if (!ad->dhcp_server.empty() && !hm) {
        Host* h = inv.add(ad->dhcp_server, "", "dhcp-server");
        if (h) h->info["dhcp_server"] = true;
    }

    // ---- passive (Npcap)
    PassiveCtx pctx{&inv, ad->mac, local_nets};
    if (opt.listen < 0) opt.listen = opt.profile == "quick" ? 30 : opt.profile == "deep" ? 120 : 75;
    if (opt.passive_only) opt.listen = std::max(opt.listen, 60);
    if (!opt.no_npcap && npcap_available()) {
        if (passive_start(&pctx, ad->guid, opt.pcap)) {
            inv.npcap = true;
            logf('*', "Npcap: passive listener running (LLDP/CDP/STP/VLAN/DHCP/mDNS/SSDP/NBNS...) for >= %ds", opt.listen);
        }
    } else if (!opt.no_npcap) {
        logf('!', "Npcap not installed - LLDP/CDP/VLAN/STP/DHCP-discover disabled. Install from https://npcap.com for the full picture.");
    }
    if (opt.passive_only && !inv.npcap) { logf('-', "--passive-only needs Npcap"); return 1; }
    auto listen_end = std::chrono::steady_clock::now() + std::chrono::seconds(opt.listen);

    // share of the bar for the active part; the rest is the passive listening that goes on after it
    const double act = opt.passive_only ? 0.02 : inv.npcap && opt.listen > 0 ? 0.75 : 0.97;
    auto phase = [&](double from, double to) { progress_phase(act * from, act * to); };

    int cached = hm ? 0 : arp_table(inv, ad->ifindex, local_nets);
    if (cached) logf('+', "ARP cache: %d neighbours", cached);

    vector<string> big_nets;
    bool audit_on = !opt.no_audit && !opt.passive_only && (opt.profile != "quick" || opt.force_audit || hm);
    if (audit_on && opt.snmp.empty()) opt.snmp = "public,private";  // default-community check is part of the audit
    if (audit_on) logf('*', "security audit enabled (SMB/RDP/TLS/VNC/FTP/DB checks, default SNMP communities, egress test) - use --no-audit to skip");
    if (!opt.passive_only) {
        if (inv.npcap && !hm && send_dhcp_discover(ad->mac)) logf('*', "sent DHCP DISCOVER (finds every DHCP server incl. rogue; no lease is taken)");
        std::thread mdns_th, ssdp_th;
        if (!hm) {
            mdns_th = std::thread([&] { mdns_discover(inv, ad->ip, 3500); });
            ssdp_th = std::thread([&] { ssdp_search(inv, ad->ip, 4000); });
        } else {
            vector<ip4> loc;
            for (ip4 x : host_set) {
                inv.add(x, "", "target");
                for (auto& n : local_nets) if (n.contains(x)) loc.push_back(x);
            }
            if (!loc.empty()) arp_sweep(inv, loc, ad->ip);  // MAC + vendor for targets on the local subnet
        }

        const bool scan_on_overlay = !inv.overlay_of(ad->ip).empty() || ad->tunnel;
        const bool probe_ovl = opt.include_vpn || scan_on_overlay;
        const double sweep_part = 0.22 / std::max<size_t>(1, local_nets.size() + opt.ranges.size());  // each network gets an equal part
        int sweep_no = 0;
        for (auto n : local_nets) {
            if (hm) break;
            if (g_stop) break;
            phase(0.01 + sweep_part * sweep_no, 0.01 + sweep_part * (sweep_no + 1));
            sweep_no++;
            if (ad->tunnel || !inv.overlay_of(n.net).empty()) {
                // L3 tunnel / VPN overlay: ARP and broadcasts don't cross it, and peers sit anywhere in a huge range
                // (Tailscale 100.64/10, Radmin 26/8) - small ones get a unicast sweep, big ones rely on the peer list below
                if (n.count() > 1024 && !opt.force) {
                    logf('*', "%s is a VPN overlay (%llu addrs) - not swept; peers come from the VPN's peer list, neighbour cache and routes",
                         n.str().c_str(), (unsigned long long)n.count());
                    continue;
                }
                logf('*', "unicast sweep %s (VPN/tunnel: ICMP + TCP, long timeouts for relayed paths) ...", n.str().c_str());
                vector<ip4> tg;
                for (ip4 x : n.hosts()) if (x != ad->ip) tg.push_back(x);
                auto a = overlay_alive(inv, tg, "vpn-sweep", true);
                logf('+', "%zu hosts answered in %s", a.size(), n.str().c_str());
                continue;
            }
            if (n.count() > (uint64_t)opt.max_hosts && !opt.force) {
                int p = 32;
                while ((1ull << (32 - p)) < (uint64_t)opt.max_hosts) p--;
                Net cap = Net::make(ad->ip, p);
                logf('!', "%s is large (%llu addrs) - sweeping %s only (use --force for all)", n.str().c_str(), (unsigned long long)n.count(), cap.str().c_str());
                big_nets.push_back(n.str());
                n = cap;
            }
            logf('*', "ARP sweep %s ...", n.str().c_str());
            vector<ip4> tg;
            for (ip4 x : n.hosts()) if (x != ad->ip) tg.push_back(x);
            int c = arp_sweep(inv, tg, ad->ip);
            logf('+', "ARP: %d hosts answered in %s", c, n.str().c_str());
        }
        for (auto& r : opt.ranges) {
            Net n;
            if (hm || !Net::parse(r, n) || g_stop) continue;
            inv.extra_subnets.insert(n);
            const double part_from = 0.01 + sweep_part * sweep_no++;
            const bool two_steps = opt.profile != "quick";
            phase(part_from, part_from + sweep_part * (two_steps ? 0.3 : 1));
            logf('*', "sweeping extra range %s ...", n.str().c_str());
            auto tg = n.hosts();
            bool via_vpn = !inv.overlay_of(n.net).empty();
            if (!via_vpn) {
                for (auto& o : ovl_ads) {
                    vector<ip4> hr;
                    for (auto& r : overlay_routes(o.a->ifindex, hr)) if (r.contains(n.net)) via_vpn = true;
                    for (ip4 h : hr) if (n.contains(h)) via_vpn = true;
                }
            }
            if (via_vpn) {  // routed through a VPN (e.g. Tailscale subnet router, possibly relayed): long timeouts, retries
                auto a = overlay_alive(inv, tg, "icmp", tg.size() > 16);
                logf('+', "%zu hosts alive in %s (through VPN)", a.size(), n.str().c_str());
                continue;
            }
            auto alive = icmp_sweep(inv, tg, "icmp");
            set<ip4> all(alive.begin(), alive.end());
            if (two_steps) {
                phase(part_from + sweep_part * 0.3, part_from + sweep_part);
                vector<ip4> rest;
                for (ip4 x : tg) if (!all.count(x)) rest.push_back(x);
                auto t = tcp_alive(inv, rest);
                all.insert(t.begin(), t.end());
            }
            logf('+', "%zu hosts alive in %s", all.size(), n.str().c_str());
        }
        // VPN overlay peers are only enumerated/listed when "Also scan VPN peers" (--include-vpn) is on, or when
        // the scanner has no LAN and is itself on an overlay. Otherwise the device list stays limited to the real
        // LAN(s) and typed ranges - no 26.x/100.x peers at all.
        if (!hm && !g_stop && !ovl_ads.empty() && probe_ovl) overlay_discovery(inv, opt, ovl_ads, ad, probe_ovl);
        if (hm) {
        } else if (opt.profile == "deep" && !g_stop) {
            auto tg = hunt_targets();
            logf('*', "hunting for other internal subnets (%zu probes to x.x.x.1 / .254) ...", tg.size());
            phase(0.23, 0.30);
            auto alive = icmp_sweep(inv, tg, "hunt", 1000, 512);
            set<Net> found;
            for (ip4 a : alive) {
                bool local = false;
                for (auto& n : local_nets) if (n.contains(a)) local = true;
                if (!local) found.insert(Net::make(a, 24));
            }
            vector<string> fs;
            for (auto& n : found) fs.push_back(n.str());
            logf('+', "found %zu other subnets responding: %s", found.size(), join(fs, ", ").substr(0, 300).c_str());
            drop_foreign(inv, opt, found, alive);
            int k = 0;
            vector<ip4> trt;
            for (auto& n : found) {
                if (k++ >= opt.max_sweep || g_stop) break;
                inv.extra_subnets.insert(n);
                const double nf = std::min<size_t>(found.size(), std::max(1, opt.max_sweep));
                phase(0.30 + 0.04 * (k - 1) / nf, 0.30 + 0.04 * k / nf);
                auto a = icmp_sweep(inv, n.hosts(), "icmp");
                logf('+', "  %s: %zu hosts", n.str().c_str(), a.size());
                trt.push_back(n.net + 1);
            }
            if (!opt.no_internet) trt.insert(trt.begin(), (8u << 24) | (8u << 16) | (8u << 8) | 8u);
            for (ip4 t : trt) {
                if (g_stop) break;
                auto hops = traceroute(t, 20);
                inv.traceroutes[ipstr(t)] = hops;
                vector<string> hs;
                for (auto& h : hops) hs.push_back(h.second);
                add_home_hops(inv, hops);
                logf('+', "traceroute %s: %s", ipstr(t).c_str(), join(hs, " > ").c_str());
            }
        } else if (!opt.no_internet && !g_stop) {
            auto hops = traceroute((8u << 24) | (8u << 16) | (8u << 8) | 8u, 12);
            inv.traceroutes["8.8.8.8"] = hops;
            add_home_hops(inv, hops);
        }
        if (!opt.vlan_probe.empty() && inv.npcap && !g_stop && !hm) {
            auto vids = parse_ports(opt.vlan_probe);
            logf('*', "probing %zu VLANs with tagged DHCP DISCOVER (only works on a trunk port + NIC that passes tags) ...", vids.size());
            for (int v : vids) if (v >= 1 && v <= 4094) { send_dhcp_discover(ad->mac, v); Sleep(20); }
            Sleep(4000);
        }
        if (mdns_th.joinable()) mdns_th.join();
        if (!hm && opt.profile == "deep" && !g_stop) {
            // answers to the hunt that came late, or that only the listener saw
            set<Net> rest;
            vector<ip4> seen;
            {
                std::lock_guard<std::recursive_mutex> lk(inv.mu);
                for (auto& kv : inv.hosts) {
                    if (!kv.second.mac.empty() || !is_private(kv.first) || !inv.overlay_of(kv.first).empty()) continue;
                    bool heard = !kv.second.sources.empty(), local = false;
                    for (auto& s : kv.second.sources) if (s != "hunt" && s != "icmp" && s != "traffic(routed)") heard = false;
                    for (auto& n : local_nets) if (n.contains(kv.first)) local = true;
                    if (heard && !local) { rest.insert(Net::make(kv.first, 24)); seen.push_back(kv.first); }
                }
            }
            drop_foreign(inv, opt, rest, seen);
        }
        // TTL / OS hint
        vector<ip4> tg;
        {
            std::lock_guard<std::recursive_mutex> lk(inv.mu);
            for (auto& kv : inv.hosts)
                if (kv.first != ad->ip && !kv.second.ttl && (!hm || host_set.count(kv.first)) && (hm || probe_ovl || inv.overlay_of(kv.first).empty())) tg.push_back(kv.first);
        }
        phase(hm ? 0.02 : 0.34, hm ? 0.05 : 0.36);
        if (!g_stop) icmp_sweep(inv, tg, "icmp");
        vector<ip4> targets, vpn_targets;  // VPN peers get longer timeouts (relayed paths)
        {
            vector<Net> asked;  // ranges/subnets typed by the user are always scanned, VPN or not
            for (auto& r : opt.ranges) { Net n; if (Net::parse(r, n)) asked.push_back(n); }
            for (auto& r : opt.subnets) { Net n; if (Net::parse(r, n)) asked.push_back(n); }
            std::lock_guard<std::recursive_mutex> lk(inv.mu);
            size_t skipped = 0, offline = 0;
            for (auto& kv : inv.hosts) {
                if (kv.first == ad->ip) continue;
                bool ovl = !inv.overlay_of(kv.first).empty() || kv.second.sources.count("vpn-subnet") || kv.second.sources.count("vpn-route");
                bool typed = false;
                for (auto& n : asked) if (n.contains(kv.first)) typed = true;
                if (hm) { if (host_set.count(kv.first)) (ovl ? vpn_targets : targets).push_back(kv.first); continue; }  // explicit targets, VPN peers included
                if (ovl && !typed && !probe_ovl) { skipped++; continue; }
                if (ovl && !typed && kv.second.info.has("vpn_online") && !kv.second.info.at("vpn_online").truthy() && !kv.second.info.has("vpn_reachable")) { offline++; continue; }
                (ovl ? vpn_targets : targets).push_back(kv.first);
            }
            if (skipped) logf('*', "%zu VPN overlay peers not port-scanned (they are not on the customer LAN; --include-vpn to scan them)", skipped);
            if (offline) logf('*', "%zu Tailscale peers are offline - listed, not port-scanned", offline);
        }
        vector<int> ports = !opt.ports.empty() ? parse_ports(opt.ports) : opt.profile == "quick" ? QUICK_PORTS : COMMON_PORTS;
        if (audit_on) for (int p : AUDIT_PORTS) if (std::find(ports.begin(), ports.end(), p) == ports.end()) ports.push_back(p);
        if (!g_stop) {
            logf('*', "port scan: %zu hosts x %zu ports ...", targets.size(), ports.size());
            const double ps_from = hm ? 0.05 : 0.36, ps_to = 0.62;
            const double lan_part = targets.empty() && vpn_targets.empty() ? 1 : (double)targets.size() / (targets.size() + vpn_targets.size());
            phase(ps_from, ps_from + (ps_to - ps_from) * lan_part);
            int open = port_scan(inv, targets, ports, opt.timeout_ms, opt.workers);
            if (!vpn_targets.empty() && !g_stop) {
                int vt = std::max(opt.timeout_ms, 2500);
                phase(ps_from + (ps_to - ps_from) * lan_part, ps_to);
                logf('*', "port scan of %zu VPN peers (timeout %d ms for relayed paths) ...", vpn_targets.size(), vt);
                open += port_scan(inv, vpn_targets, ports, vt, std::min(opt.workers, 200));
            }
            targets.insert(targets.end(), vpn_targets.begin(), vpn_targets.end());
            logf('+', "%d open ports", open);
        }
        if (opt.profile != "quick" && !g_stop) {
            logf('*', "grabbing banners / web titles / TLS certs ...");
            phase(0.62, 0.74);
            banners(inv);
        }
        if (!g_stop) {
            phase(0.74, 0.77);
            logf('*', "asking for cameras (ONVIF, SADP) and phones (SIP) ...");
            logf('+', "%d devices answered as camera or phone", role_probe(inv, targets, ad->ip, !hm));
        }
        if (!g_stop) {
            phase(0.77, 0.80);
            logf('*', "NetBIOS / reverse DNS ...");
            int nb = netbios_scan(inv, targets);
            int rd = reverse_dns(inv, targets);
            logf('+', "NetBIOS answers %d, rDNS names %d", nb, rd);
        }
        if (audit_on && !g_stop) {
            logf('*', "security audit: probing SMB / RDP / VNC / FTP / databases / TLS ...");
            phase(0.80, 0.87);
            audit_probe_hosts(inv, ad->ip);
        }
        if ((!opt.snmp.empty() || !opt.snmp3.empty()) && !g_stop) {
            phase(0.87, 0.90);
            vector<string> comms;
            for (auto& c : split(opt.snmp, ',')) if (!trim(c).empty()) comms.push_back(trim(c));
            map<string, string> found;
            if (!comms.empty()) {
                logf('*', "SNMP sweep (communities: %s) ...", join(comms, ", ").c_str());
                found = snmp_sweep(inv, targets, comms);
                logf('+', "SNMP answered by %zu hosts", found.size());
            }
            map<string, SnmpV3> v3;
            if (!opt.snmp3.empty() && !g_stop) {
                logf('*', "SNMP v3 sweep (%zu login%s) ...", opt.snmp3.size(), opt.snmp3.size() > 1 ? "s" : "");
                v3 = snmp3_sweep(inv, targets, opt.snmp3);
                for (auto& kv : v3) found.emplace(kv.first, "");
            }
            static const char* swrx[] = {"switch", "catalyst", "procurve", "aruba", "routeros", "cisco", "juniper", "edgeswitch",
                                         "unifi", "netgear", "zyxel", "tp-link", "d-link", "hpe", "comware", "dell", "fs.com", "mikrotik"};
            size_t table_no = 0;
            for (auto& kv : found) {
                phase(0.90 + 0.05 * table_no / found.size(), 0.95);
                table_no++;
                Host* h = inv.find(kv.first);
                string d = h ? lower(h->snmp.at("sysDescr").str()) : "";
                bool sw = opt.snmp_tables;
                for (auto k : swrx) if (d.find(k) != string::npos) sw = true;
                if (!sw || g_stop) continue;
                logf('*', "  reading MAC/VLAN/LLDP tables from %s ...", kv.first.c_str());
                auto sv = v3.find(kv.first);
                Json t = snmp_switch(kv.first, kv.second, sv == v3.end() ? nullptr : &sv->second);  // v3 when the device took it
                if (t.at("mac_count").num() || t.at("lldp").size() || t.at("cdp").size()) {
                    inv.switches[kv.first] = t;
                    logf('+', "  %s: %lld MACs on %zu ports, %zu VLAN names, %zu LLDP neighbours", kv.first.c_str(), t.at("mac_count").num(),
                         t.at("ports").size(), t.at("vlan_names").size(), t.at("lldp").size());
                }
            }
        }
        // AD
        phase(0.95, 0.99);
        set<string> doms;
        for (auto& s : L.at("dns_suffix").a) doms.insert(s.s);
        for (auto& kv : inv.dhcp_servers) if (kv.second.has("domain")) doms.insert(kv.second.at("domain").str());
        vector<string> dsv = dnsv;
        for (auto& kv : inv.dhcp_servers)
            for (auto& d : kv.second.at("dns").a)
                if (std::find(dsv.begin(), dsv.end(), d.s) == dsv.end()) dsv.push_back(d.s);
        if (!doms.empty() && !dsv.empty() && !g_stop && !hm) inv.ad = ad_discovery(inv, dsv, vector<string>(doms.begin(), doms.end()));
        if (audit_on && !g_stop && !hm) {
            logf('*', "security audit: firewall egress / DNS bypass / zone transfer / Wi-Fi checks ...");
            audit_network_probes(inv, opt);
        }
        if (!opt.no_internet && !g_stop && !hm) {
            inv.pub = public_info();
            if (inv.pub.has("ip")) logf('+', "public IP %s (%s)", inv.pub.at("ip").str().c_str(), inv.pub.at("org").str().c_str());
        }
        if (ssdp_th.joinable()) ssdp_th.join();
    }

    if (inv.npcap) {
        auto now = std::chrono::steady_clock::now();
        if (now < listen_end && !g_stop) {
            logf('*', "listening passively for another %llds (switches send LLDP/CDP every 30-60s) ... Ctrl+C to finish early",
                 (long long)std::chrono::duration_cast<std::chrono::seconds>(listen_end - now).count());
            const double wait = std::chrono::duration<double>(listen_end - now).count();
            progress_phase(act, 0.97);
            while (std::chrono::steady_clock::now() < listen_end && !g_stop) {
                Sleep(250);
                progress_step(std::chrono::duration<double>(std::chrono::steady_clock::now() - now).count() / wait);
            }
        }
        passive_stop();
        logf('+', "passive capture: %ld packets", (long)inv.packets);
    }

    // ---- analysis
    progress_phase(0.97, 0.99);
    if (hm) {  // keep only the audited device(s)
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        for (auto it = inv.hosts.begin(); it != inv.hosts.end();) it = host_set.count(it->first) ? std::next(it) : inv.hosts.erase(it);
        L["device_audit"] = true;
    }
    // what the switches report about the devices plugged into them, by IP or MAC
    for (auto& sw : inv.switches)
        for (auto k : {"lldp", "cdp"})
            for (auto& n : sw.second.at(k).a) {
                string ip = n.at("ip").str(), mac = n.at("mac").str();
                if (ip.empty() && mac.empty()) continue;
                for (auto& kv : inv.hosts) {
                    Host& h = kv.second;
                    if (ip.empty() ? h.mac != mac : h.ip != ip) continue;
                    if (n.at("caps").size()) h.info["l2_caps"] = n.at("caps");
                    if (!n.at("desc").str().empty()) h.info["l2_desc"] = n.at("desc");
                }
            }
    set<string> gateways(gwv.begin(), gwv.end());
    for (auto& kv : inv.dhcp_servers) for (auto& r : kv.second.at("router").a) gateways.insert(r.s);
    for (auto& kv : inv.hosts) {
        Host& h = kv.second;
        if (!h.mac.empty()) {
            h.vendor = oui.lookup(h.mac);
            for (auto& n : inv.mac_names[h.mac]) Inventory::add_name(h, n);
            if (inv.mac_hints.count(h.mac)) for (auto& x : inv.mac_hints[h.mac].o) h.dhcp[x.first] = x.second;
            for (int v : inv.mac_vlans[h.mac]) h.vlans.insert(v);
            h.virt = vendor_virtual(h.mac);
        }
        if (h.info.has("this_scanner")) { h.type = "this-scanner"; h.type_reasons = {"this machine"}; }
        else { auto c = classify(h, inv, gateways); h.type = c.first; h.type_reasons = c.second; }
        h.os = os_hint(h);
        if (h.os.empty() && h.type == "this-scanner") h.os = "Windows";
        if (h.info.has("tailscale")) {  // the tailnet knows the OS for sure; TTL guesses don't survive relays
            string tos = h.info.at("tailscale").at("os").str();
            if (!tos.empty() && (h.os.empty() || ends_with(h.os, "(TTL)"))) h.os = tos;
        }
        tag_overlay(inv, h);
    }
    merge_vlans(inv);
    inv.findings = make_findings(inv);
    if (audit_on) audit_evaluate(inv, gateways);
    if (!big_nets.empty()) {
        Json f = Json::obj();
        f["severity"] = "info"; f["title"] = "Large subnet only partially swept";
        f["detail"] = join(big_nets, ", ") + " - rerun with --force to sweep it entirely";
        inv.findings.push_back(f);
    }
    if (!inv.npcap) {
        Json f = Json::obj();
        f["severity"] = "info"; f["title"] = "Layer-2 discovery skipped (no Npcap)";
        f["detail"] = "Install Npcap (npcap.com) to also get LLDP/CDP switch+port, VLANs, STP, all DHCP servers and broadcast-protocol findings.";
        inv.findings.push_back(f);
    }
    map<string, string> subnet_of;
    Json topo = build_topology(inv, local_nets, gateways, subnet_of);

    string outdir = opt.out;
    if (outdir.empty()) {
        time_t now = time(nullptr);
        char ts[32];
        strftime(ts, sizeof ts, "%Y%m%d-%H%M", localtime(&now));
        string site;
        for (unsigned char c : opt.site) site += (isalnum(c) || c == '-' || c == '.' || c >= 0x80) ? (char)c : '_';
        outdir = narrow(std::filesystem::current_path().wstring()) + "\\netrecon_" + site + "_" + ts;
    }
    string report = export_all(inv, topo, subnet_of, outdir, opt, elapsed());
    progress_phase(1, 1);
    print_summary(inv);
    logf('+', "report: %s", report.c_str());
    if (opt.open) ShellExecuteW(nullptr, L"open", widen(report).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return 0;
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(out, &mode)) SetConsoleMode(out, mode | 0x0004 /*ENABLE_VIRTUAL_TERMINAL_PROCESSING*/);
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);

    int argc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &argc);
    vector<string> args;
    for (int i = 0; i < argc; i++) args.push_back(narrow(wargv[i]));
    LocalFree(wargv);

    Options opt;
    opt.snmp3 = snmp3_users_from_env();
    bool interactive = argc == 1;
    if (!parse_args(argc, args, opt)) return 2;
    printf("NetRecon %s - only scan networks you are authorised to assess.\n\n", NETRECON_VERSION);

    int rc = 0;
    if (opt.update_oui) rc = update_oui() ? 0 : 1;
    else if (opt.list_ifaces) {
        for (auto& a : list_adapters())
            printf("%-4lu %-28.28s %-6s %-18s %-15s/%-2d %s%s\n", a.ifindex, a.friendly.c_str(), a.up ? "up" : "down", a.mac.c_str(),
                   a.ip ? ipstr(a.ip).c_str() : "-", a.prefix, a.description.c_str(), a.wifi ? " [Wi-Fi]" : "");
        printf("\nNpcap: %s\n", npcap_available() ? "installed" : "NOT installed (https://npcap.com)");
    } else {
        if (interactive) {
            printf("  1) Full network scan (report)\n  2) Which switch port is this cable on?  (LLDP/CDP)\n"
                   "  3) Socket walk - identify many sockets in a row, log to CSV\n"
                   "  4) Rack app - rack view, identify socket -> port blinks, blink real switch LEDs\n\n");
            string c = read_console_line("Choose [1]: ");
            if (c == "2") opt.port_mode = true;
            else if (c == "3") { opt.port_mode = true; opt.port_loop = true; }
            else if (c == "4") opt.ui = true;
            string s = read_console_line("Customer / site name: ");
            if (!s.empty()) opt.site = s;
            opt.open = true;
        }
        rc = opt.ui ? ui_mode(opt) : opt.port_mode ? port_mode(opt, interactive) : run(opt);
    }
    if (interactive) read_console_line("\nPress Enter to exit...");
    WSACleanup();
    return rc;
}
