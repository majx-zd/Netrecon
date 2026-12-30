// JSON / CSV / HTML export + console summary
#include "netrecon.h"
#include <filesystem>
#include <fstream>

#define IDR_TEMPLATE 101

static Json set_to_json(const set<string>& s) { Json a = Json::arr(); for (auto& x : s) a.push(x); return a; }

static Json host_json(const Host& h, const map<string, string>& subnet_of) {
    Json j = Json::obj();
    j["ip"] = h.ip;
    j["mac"] = h.mac.empty() ? Json() : Json(h.mac);
    j["vendor"] = h.vendor.empty() ? Json() : Json(h.vendor);
    Json hn = Json::arr();
    for (auto& n : h.hostnames) hn.push(n);
    j["hostnames"] = hn;
    j["sources"] = set_to_json(h.sources);
    Json ports = Json::obj();
    for (auto& p : h.ports) {
        Json pj = Json::obj();
        for (auto& kv : p.second) pj[kv.first] = kv.second;
        if (!pj.has("name")) pj["name"] = "";
        ports[std::to_string(p.first)] = pj;
    }
    j["ports"] = ports;
    j["ttl"] = h.ttl ? Json(h.ttl) : Json();
    j["ttl_passive"] = h.ttl_passive ? Json(h.ttl_passive) : Json();
    j["os"] = h.os.empty() ? Json() : Json(h.os);
    j["type"] = h.type;
    auto it = TYPE_LABEL.find(h.type);
    j["type_label"] = it == TYPE_LABEL.end() ? h.type : it->second;
    Json tr = Json::arr();
    for (auto& r : h.type_reasons) tr.push(r);
    j["type_reasons"] = tr;
    j["virtual"] = h.virt.empty() ? Json() : Json(h.virt);
    Json vl = Json::arr();
    for (int v : h.vlans) vl.push(v);
    j["vlans"] = vl;
    j["netbios"] = h.netbios;
    j["mdns_services"] = set_to_json(h.mdns_services);
    j["model"] = h.model.empty() ? Json() : Json(h.model);
    j["info"] = h.info;
    j["ssdp"] = h.ssdp;
    j["snmp"] = h.snmp;
    j["dhcp"] = h.dhcp;
    j["switch_port"] = h.switch_port.empty() ? Json() : Json(h.switch_port);
    j["mac_conflicts"] = set_to_json(h.mac_conflicts);
    j["first_seen"] = h.first_seen;
    j["rtt_ms"] = h.rtt_ms >= 0 ? Json(h.rtt_ms) : Json();
    j["audit"] = h.audit;
    j["probes"] = h.probes;
    j["score"] = h.score >= 0 ? Json(h.score) : Json();
    auto s = subnet_of.find(h.ip);
    j["subnet"] = s == subnet_of.end() ? Json() : Json(s->second);
    return j;
}

static string load_template() {
#ifdef _WIN32
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_TEMPLATE), (LPCWSTR)RT_RCDATA);
    if (r) {
        HGLOBAL g = LoadResource(nullptr, r);
        DWORD sz = SizeofResource(nullptr, r);
        if (g && sz) return string((const char*)LockResource(g), sz);
    }
#endif
    std::ifstream f(std::filesystem::u8path(exe_dir() + (exe_dir() == "." ? "/res/report_template.html" : "\\report_template.html")), std::ios::binary);
    return string(std::istreambuf_iterator<char>(f), {});
}

static string csv_field(const string& s, char sep) {
    if (s.find_first_of(string("\"\r\n") + sep) == string::npos) return s;
    string o = "\"";
    for (char c : s) { if (c == '"') o += '"'; o += c; }
    return o + "\"";
}

static void write_file(const std::filesystem::path& p, const string& data) {
    std::ofstream f(p, std::ios::binary);
    f.write(data.data(), data.size());
}

string export_all(Inventory& inv, const Json& topo, const map<string, string>& subnet_of, const string& outdir,
                  const Options& opt, double duration) {
    namespace fs = std::filesystem;
    fs::path dir = fs::u8path(outdir);
    std::error_code ec;
    fs::create_directories(dir, ec);

    Json hosts = Json::arr();
    for (auto& kv : inv.hosts) hosts.push(host_json(kv.second, subnet_of));

    Json meta = Json::obj();
    meta["tool"] = "NetRecon (Windows native)";
    meta["version"] = NETRECON_VERSION;
    meta["site"] = opt.site;
    meta["started"] = inv.started;
    meta["duration_s"] = ((int)(duration * 10)) / 10.0;
    meta["profile"] = opt.profile;
    meta["packets_seen"] = (long long)inv.packets;
    meta["oui_source"] = inv.oui_source;
    meta["admin"] = inv.admin;
    meta["npcap"] = inv.npcap;

    Json dhcp = Json::arr();
    for (auto& kv : inv.dhcp_servers) dhcp.push(kv.second);
    auto vals = [](const map<string, Json>& m) { Json a = Json::arr(); for (auto& kv : m) a.push(kv.second); return a; };
    auto obj = [](const map<string, Json>& m) { Json o = Json::obj(); for (auto& kv : m) o[kv.first] = kv.second; return o; };
    Json l2 = Json::obj();
    l2["lldp"] = vals(inv.lldp);
    l2["cdp"] = vals(inv.cdp);
    l2["stp"] = vals(inv.stp);
    l2["dtp"] = obj(inv.dtp);
    l2["vtp"] = obj(inv.vtp);
    l2["fhrp"] = vals(inv.fhrp);
    l2["routing"] = vals(inv.routing);
    Json vlans = Json::obj();
    for (auto& kv : inv.vlans) {
        Json v = Json::obj();
        v["frames"] = kv.second.frames;
        v["macs"] = (long long)kv.second.macs.size();
        Json d = Json::arr();
        for (size_t i = 0; i < kv.second.dhcp.size() && i < 3; i++) d.push(kv.second.dhcp[i]);
        v["dhcp"] = d;
        v["names"] = set_to_json(kv.second.names);
        vlans[std::to_string(kv.first)] = v;
    }
    l2["vlans"] = vlans;

    Json bp = Json::obj();
    for (auto& kv : inv.bproto) bp[kv.first] = kv.second;
    Json tr = Json::obj();
    for (auto& kv : inv.traceroutes) {
        Json a = Json::arr();
        for (auto& h : kv.second) { Json x = Json::obj(); x["ttl"] = h.first; x["ip"] = h.second; a.push(x); }
        tr[kv.first] = a;
    }
    set<string> subnets_set;
    for (auto& kv : subnet_of) subnets_set.insert(kv.second);
    for (auto& n : inv.local.at("networks").a) subnets_set.insert(n.s);
    vector<string> subnets(subnets_set.begin(), subnets_set.end());
    std::sort(subnets.begin(), subnets.end(), [](const string& a, const string& b) {
        Net x, y; Net::parse(a, x); Net::parse(b, y); return x < y;
    });
    Json sn = Json::arr();
    for (auto& s : subnets) sn.push(s);
    Json fnd = Json::arr();
    for (auto& f : inv.findings) fnd.push(f);

    Json data = Json::obj();
    data["meta"] = meta;
    data["local"] = inv.local;
    data["public"] = inv.pub;
    data["hosts"] = hosts;
    data["dhcp_servers"] = dhcp;
    data["l2"] = l2;
    data["broadcast_protocols"] = bp;
    data["mdns_types"] = set_to_json(inv.mdns_types);
    data["traceroutes"] = tr;
    data["switches"] = obj(inv.switches);
    data["ad"] = inv.ad;
    data["subnets"] = sn;
    data["findings"] = fnd;
    data["topology"] = topo;
    data["security"] = inv.security;

    string js = data.dump();
    write_file(dir / "scan.json", js);

    // CSV
    char sep = opt.csv_semicolon ? ';' : ',';
    string csv = "\xEF\xBB\xBF";
    vector<string> head = {"IP", "Subnet", "MAC", "Vendor", "Hostnames", "Type", "OS hint", "Model", "Open ports", "Web titles",
                           "Switch port", "VLANs", "Virtual", "NetBIOS", "SNMP sysDescr", "Sources"};
    for (size_t i = 0; i < head.size(); i++) { if (i) csv += sep; csv += head[i]; }
    csv += "\r\n";
    for (auto& hj : hosts.a) {
        vector<string> ports, titles, vl, nb, src;
        for (auto& p : hj.at("ports").o) {
            ports.push_back(p.first);
            string t = p.second.has("title") ? p.second.at("title").str() : p.second.has("server") ? p.second.at("server").str() : p.second.at("banner").str();
            if (!t.empty()) titles.push_back(p.first + ": " + t);
        }
        std::sort(ports.begin(), ports.end(), [](const string& a, const string& b) { return atoi(a.c_str()) < atoi(b.c_str()); });
        for (auto& v : hj.at("vlans").a) vl.push_back(v.str());
        for (auto& n : hj.at("netbios").at("names").a) nb.push_back(n.str());
        for (auto& s : hj.at("sources").a) src.push_back(s.str());
        vector<string> hn;
        for (auto& n : hj.at("hostnames").a) hn.push_back(n.str());
        vector<string> row = {hj.at("ip").str(), hj.at("subnet").str(), hj.at("mac").str(), hj.at("vendor").str(), join(hn, " | "),
                              hj.at("type_label").str(), hj.at("os").str(), hj.at("model").str(), join(ports, " "), join(titles, "; "),
                              hj.at("switch_port").str(), join(vl, " "), hj.at("virtual").str(), join(nb, " "),
                              hj.at("snmp").at("sysDescr").str().substr(0, 200), join(src, ",")};
        for (size_t i = 0; i < row.size(); i++) { if (i) csv += sep; csv += csv_field(row[i], sep); }
        csv += "\r\n";
    }
    write_file(dir / "hosts.csv", csv);

    // security findings CSV (one row per finding)
    if (inv.security.has("score")) {
        string sc = "\xEF\xBB\xBF";
        vector<string> sh = {"Severity", "Scope", "Host", "Type", "Finding", "Evidence", "Why it matters", "How to fix"};
        for (size_t i = 0; i < sh.size(); i++) { if (i) sc += sep; sc += sh[i]; }
        sc += "\r\n";
        auto row = [&](const string& scope, const string& host, const string& type, const Json& f) {
            vector<string> v = {f.at("severity").str(), scope, host, type, f.at("title").str(), f.at("evidence").str(), f.at("why").str(), f.at("fix").str()};
            for (size_t i = 0; i < v.size(); i++) { if (i) sc += sep; sc += csv_field(v[i], sep); }
            sc += "\r\n";
        };
        for (auto& f : inv.security.at("network").a) row("network", "", "", f);
        for (auto& kv : inv.hosts) {
            string name = kv.second.hostnames.empty() ? kv.second.ip : kv.second.hostnames[0] + " (" + kv.second.ip + ")";
            for (auto& f : kv.second.audit.a) row("device", name, kv.second.type, f);
        }
        write_file(dir / "security_findings.csv", sc);
    }

    // HTML
    string tpl = load_template();
    string blob;
    blob.reserve(js.size() + 64);
    for (size_t i = 0; i < js.size(); i++) {
        if (js[i] == '<' && i + 1 < js.size() && js[i + 1] == '/') { blob += "<\\/"; i++; }
        else blob += js[i];
    }
    const string marker = "/*__DATA__*/null";
    size_t pos = tpl.find(marker);
    if (pos == string::npos) logf('-', "report template missing data marker");
    else tpl.replace(pos, marker.size(), blob);
    write_file(dir / "report.html", tpl);
    return (dir / "report.html").u8string();
}

void print_summary(Inventory& inv) {
    printf("\n%-16s%-19s%-22s%-18s%-28s%s\n", "IP", "MAC", "Vendor", "Type", "Name", "Ports");
    printf("%s\n", string(120, '-').c_str());
    map<string, int> types;
    for (auto& kv : inv.hosts) {
        auto& h = kv.second;
        types[h.type]++;
        string name = h.hostnames.empty() ? "" : h.hostnames[0];
        vector<string> p;
        for (auto& x : h.ports) p.push_back(std::to_string(x.first));
        string ports = join(p, " ");
        printf("%-16s%-19s%-22.21s%-18.17s%-28.27s%.40s\n", h.ip.c_str(), h.mac.c_str(), h.vendor.c_str(), h.type.c_str(),
               name.c_str(), ports.c_str());
    }
    printf("%s\n%zu hosts |", string(120, '-').c_str(), inv.hosts.size());
    vector<std::pair<int, string>> tv;
    for (auto& kv : types) tv.push_back({-kv.second, kv.first});
    std::sort(tv.begin(), tv.end());
    for (auto& t : tv) printf(" %s: %d", t.second.c_str(), -t.first);
    printf("\n");
    for (auto& f : inv.findings) {
        string s = f.at("severity").str();
        if (s == "high" || s == "medium") printf("  [%s] %s\n", s == "high" ? "HIGH" : "MEDIUM", f.at("title").str().c_str());
    }
    printf("\n");
}
