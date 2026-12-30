// Npcap (loaded at runtime) passive sniffer + L2/L3 protocol parsers + DHCP discover
#include "netrecon.h"

#ifndef _WIN32
typedef void* HMODULE;
#endif
// ---- minimal libpcap ABI (no SDK needed) ------------------------------------------------
struct pcap_t;
struct pcap_dumper_t;
struct pcap_pkthdr { struct timeval ts; uint32_t caplen; uint32_t len; };
struct pcap_if_t { pcap_if_t* next; char* name; char* description; void* addresses; uint32_t flags; };
typedef pcap_t* (*p_open_live)(const char*, int, int, int, char*);
typedef int (*p_next_ex)(pcap_t*, pcap_pkthdr**, const uint8_t**);
typedef int (*p_sendpacket)(pcap_t*, const uint8_t*, int);
typedef void (*p_close)(pcap_t*);
typedef pcap_dumper_t* (*p_dump_open)(pcap_t*, const char*);
typedef void (*p_dump)(uint8_t*, const pcap_pkthdr*, const uint8_t*);
typedef void (*p_dump_close)(pcap_dumper_t*);
typedef int (*p_dump_flush)(pcap_dumper_t*);

static struct {
    HMODULE dll = nullptr;
    p_open_live open_live;
    p_next_ex next_ex;
    p_sendpacket sendpacket;
    p_close close;
    p_dump_open dump_open;
    p_dump dump;
    p_dump_close dump_close;
    p_dump_flush dump_flush;
} P;

static pcap_t* g_cap = nullptr;
static pcap_t* g_tx = nullptr;
static pcap_dumper_t* g_dumper = nullptr;
static std::thread g_thread;
static std::atomic<bool> g_run{false};
static PassiveCtx* g_ctx = nullptr;
static string g_dev;

#ifndef _WIN32
static uint32_t GetTickCount() { return (uint32_t)(elapsed() * 1000); }
bool npcap_available() { return false; }
#else
bool npcap_available() {
    if (P.dll) return true;
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring dir = std::wstring(sys) + L"\\Npcap";
    SetDllDirectoryW(dir.c_str());
    P.dll = LoadLibraryW(L"wpcap.dll");
    SetDllDirectoryW(nullptr);
    if (!P.dll) return false;
#define LOAD(field, name) P.field = (decltype(P.field))(void*)GetProcAddress(P.dll, name)
    LOAD(open_live, "pcap_open_live");
    LOAD(next_ex, "pcap_next_ex");
    LOAD(sendpacket, "pcap_sendpacket");
    LOAD(close, "pcap_close");
    LOAD(dump_open, "pcap_dump_open");
    LOAD(dump, "pcap_dump");
    LOAD(dump_close, "pcap_dump_close");
    LOAD(dump_flush, "pcap_dump_flush");
#undef LOAD
    if (!P.open_live || !P.next_ex || !P.sendpacket || !P.close) {
        FreeLibrary(P.dll);
        P.dll = nullptr;
        return false;
    }
    return true;
}
#endif

// ---- helpers --------------------------------------------------------------------------
static bool is_local(ip4 a) {
    if ((a >> 16) == 0xA9FE) return true;  // 169.254/16
    for (auto& n : g_ctx->local_nets) if (n.contains(a)) return true;
    return false;
}

static const char* LLDP_CAPS[] = {"other", "repeater", "bridge", "wlan-ap", "router", "telephone", "docsis", "station",
                                  "c-vlan", "s-vlan", "tpmr"};

static Json parse_lldp(const uint8_t* d, size_t n) {
    Json o = Json::obj();
    Json mgmt = Json::arr(), caps = Json::arr(), vlans = Json::obj(), med = Json::obj();
    size_t i = 0;
    while (i + 2 <= n) {
        uint16_t hdr = be16(d + i);
        int t = hdr >> 9;
        size_t ln = hdr & 0x1FF;
        if (i + 2 + ln > n) break;
        const uint8_t* v = d + i + 2;
        i += 2 + ln;
        if (t == 0) break;
        if (t == 1 && ln >= 2) o["chassis_id"] = (v[0] == 4 && ln == 7) ? mac_str(v + 1) : printable(v + 1, ln - 1);
        else if (t == 2 && ln >= 2) o["port_id"] = (v[0] == 3 && ln == 7) ? mac_str(v + 1) : printable(v + 1, ln - 1);
        else if (t == 3 && ln >= 2) o["ttl"] = (int)be16(v);
        else if (t == 4) o["port_desc"] = printable(v, ln);
        else if (t == 5) o["sys_name"] = printable(v, ln);
        else if (t == 6) o["sys_desc"] = printable(v, ln);
        else if (t == 7 && ln >= 4) {
            uint16_t en = be16(v + 2);
            for (int b = 0; b < 11; b++) if (en & (1 << b)) caps.push(LLDP_CAPS[b]);
        } else if (t == 8 && ln >= 6) {
            if (v[1] == 1 && v[0] == 5) mgmt.push(ipstr(be32(v + 2)));
        } else if (t == 127 && ln >= 4) {
            const uint8_t* body = v + 4;
            size_t bl = ln - 4;
            int sub = v[3];
            if (v[0] == 0x00 && v[1] == 0x80 && v[2] == 0xC2) {
                if (sub == 1 && bl >= 2) o["pvid"] = (int)be16(body);
                else if (sub == 3 && bl >= 3) {
                    int vid = be16(body);
                    size_t nl = std::min<size_t>(body[2], bl - 3);
                    vlans[std::to_string(vid)] = printable(body + 3, nl);
                }
            } else if (v[0] == 0x00 && v[1] == 0x12 && v[2] == 0xBB) {
                if (sub == 2 && bl >= 4) {
                    uint32_t val = ((uint32_t)body[1] << 16) | (body[2] << 8) | body[3];
                    med[body[0] == 1 ? "voice_vlan" : strfmt("policy_app%d", body[0])] = (int)((val >> 9) & 0xFFF);
                }
                static const map<int, const char*> names = {{5, "hw_rev"}, {6, "fw_rev"}, {7, "sw_rev"}, {8, "serial"},
                                                             {9, "manufacturer"}, {10, "model"}, {11, "asset_id"}};
                auto it = names.find(sub);
                if (it != names.end()) med[it->second] = printable(body, bl);
            }
        }
    }
    o["mgmt_ip"] = mgmt;
    o["caps"] = caps;
    o["vlans"] = vlans;
    o["med"] = med;
    return o;
}

static void cdp_addrs(const uint8_t* v, size_t n, Json& out) {
    if (n < 4) return;
    uint32_t cnt = be32(v);
    size_t j = 4;
    for (uint32_t k = 0; k < cnt && k < 16; k++) {
        if (j + 2 > n) return;
        uint8_t ptype = v[j], plen = v[j + 1];
        if (j + 2 + plen + 2 > n) return;
        const uint8_t* proto = v + j + 2;
        j += 2 + plen;
        uint16_t alen = be16(v + j);
        if (j + 2 + alen > n) return;
        if (ptype == 1 && plen == 1 && proto[0] == 0xCC && alen == 4) {
            string ip = ipstr(be32(v + j + 2));
            bool dup = false;
            for (auto& x : out.a) if (x.s == ip) dup = true;
            if (!dup) out.push(ip);
        }
        j += 2 + alen;
    }
}

static Json parse_cdp(const uint8_t* p, size_t n) {
    Json o = Json::obj(), mgmt = Json::arr(), caps = Json::arr();
    size_t i = 4;
    while (i + 4 <= n) {
        uint16_t t = be16(p + i), ln = be16(p + i + 2);
        if (ln < 4 || i + ln > n) break;
        const uint8_t* v = p + i + 4;
        size_t vl = ln - 4;
        i += ln;
        switch (t) {
            case 0x01: o["device_id"] = printable(v, vl); break;
            case 0x02: case 0x16: cdp_addrs(v, vl, mgmt); break;
            case 0x03: o["port_id"] = printable(v, vl); break;
            case 0x04: if (vl >= 4) {
                uint32_t c = be32(v);
                static const std::pair<uint32_t, const char*> C[] = {{0x01, "router"}, {0x02, "bridge"}, {0x04, "source-route-bridge"},
                    {0x08, "switch"}, {0x10, "host"}, {0x20, "igmp"}, {0x40, "repeater"}, {0x80, "phone"}, {0x100, "remote"}};
                for (auto& x : C) if (c & x.first) caps.push(x.second);
            } break;
            case 0x05: o["software"] = printable(v, std::min<size_t>(vl, 400)); break;
            case 0x06: o["platform"] = printable(v, vl); break;
            case 0x09: o["vtp_domain"] = printable(v, vl); break;
            case 0x0A: if (vl >= 2) o["native_vlan"] = (int)be16(v); break;
            case 0x0B: o["duplex"] = (vl && v[0] == 1) ? "full" : "half"; break;
            case 0x0E: if (vl >= 3) o["voice_vlan"] = (int)be16(v + 1); break;
            case 0x14: o["sys_name"] = printable(v, vl); break;
        }
    }
    o["mgmt_ip"] = mgmt;
    o["caps"] = caps;
    return o;
}

static Json parse_bpdu(const uint8_t* p, size_t n) {
    if (n < 35) return Json();
    Json o = Json::obj();
    int ver = p[2];
    o["version"] = ver == 0 ? "STP" : ver == 2 ? "RSTP" : ver == 3 ? "MSTP" : std::to_string(ver);
    uint16_t rp = be16(p + 5), bp = be16(p + 17);
    o["root_priority"] = (int)(rp & 0xF000);
    o["root_vlan_ext"] = (int)(rp & 0x0FFF);
    o["root_mac"] = mac_str(p + 7);
    o["root_cost"] = (long long)be32(p + 13);
    o["bridge_priority"] = (int)(bp & 0xF000);
    o["bridge_mac"] = mac_str(p + 19);
    o["port_id"] = strfmt("0x%04x", be16(p + 25));
    o["type"] = (int)p[3];
    return o;
}

static void nb_decode(const uint8_t* enc, string& name, int& suffix) {
    uint8_t raw[16];
    for (int i = 0; i < 16; i++) raw[i] = (uint8_t)(((enc[2 * i] - 'A') << 4) | ((enc[2 * i + 1] - 'A') & 15));
    name = printable(raw, 15);
    suffix = raw[15];
}

static Json ip_list(const uint8_t* v, size_t n) {
    Json a = Json::arr();
    for (size_t k = 0; k + 4 <= n; k += 4) a.push(ipstr(be32(v + k)));
    return a;
}

// ---- DHCP -----------------------------------------------------------------------------
static void handle_dhcp(Inventory& inv, const uint8_t* b, size_t n, ip4 src_ip, const string& src_mac, int vlan) {
    if (n < 240 || be32(b + 236) != 0x63825363) return;
    int op = b[0];
    ip4 ciaddr = be32(b + 12), yiaddr = be32(b + 16), giaddr = be32(b + 24);
    string cmac = mac_str(b + 28);
    int mtype = 0;
    ip4 server_id = 0, mask = 0, req = 0;
    Json router, dns;
    string domain, hostname, vclass, prl;
    long long lease = 0;
    size_t i = 240;
    while (i < n) {
        uint8_t code = b[i];
        if (code == 0) { i++; continue; }
        if (code == 255 || i + 1 >= n) break;
        uint8_t len = b[i + 1];
        if (i + 2 + len > n) break;
        const uint8_t* v = b + i + 2;
        switch (code) {
            case 53: if (len) mtype = v[0]; break;
            case 54: if (len == 4) server_id = be32(v); break;
            case 1: if (len == 4) mask = be32(v); break;
            case 3: router = ip_list(v, len); break;
            case 6: dns = ip_list(v, len); break;
            case 15: domain = printable(v, len); break;
            case 51: if (len == 4) lease = be32(v); break;
            case 12: hostname = printable(v, len); break;
            case 60: vclass = printable(v, len); break;
            case 50: if (len == 4) req = be32(v); break;
            case 55: { vector<string> x; for (int k = 0; k < len; k++) x.push_back(std::to_string(v[k])); prl = join(x, ","); break; }
        }
        i += 2 + len;
    }
    std::lock_guard<std::recursive_mutex> lk(inv.mu);
    if (op == 2) {
        string sid = ipstr(server_id ? server_id : src_ip);
        string subnet;
        if (mask && yiaddr) {
            int pfx = 0;
            for (ip4 m = mask; m & 0x80000000u; m <<= 1) pfx++;
            subnet = Net::make(yiaddr, pfx).str();
        }
        Json rec = Json::obj();
        rec["server"] = sid;
        rec["server_mac"] = src_mac;
        rec["relay"] = giaddr ? Json(ipstr(giaddr)) : Json();
        rec["offered"] = ipstr(yiaddr);
        rec["subnet"] = subnet.empty() ? Json() : Json(subnet);
        rec["router"] = router;
        rec["dns"] = dns;
        rec["domain"] = domain.empty() ? Json() : Json(domain);
        rec["lease"] = lease ? Json(lease) : Json();
        rec["vlan"] = vlan > 0 ? Json(vlan) : Json();
        rec["type"] = mtype == 2 ? "OFFER" : mtype == 5 ? "ACK" : mtype == 6 ? "NAK" : std::to_string(mtype);
        string key = sid + "|" + std::to_string(vlan);
        if (!inv.dhcp_servers.count(key)) {
            vector<string> rt, dn;
            for (auto& x : router.a) rt.push_back(x.s);
            for (auto& x : dns.a) dn.push_back(x.s);
            logf('+', "DHCP server %s (%s) subnet %s gw %s dns %s domain %s vlan %s", sid.c_str(), src_mac.c_str(),
                 subnet.c_str(), join(rt, ",").c_str(), join(dn, ",").c_str(), domain.c_str(),
                 vlan > 0 ? std::to_string(vlan).c_str() : "untagged");
        }
        inv.dhcp_servers[key] = rec;
        if (vlan > 0) { inv.vlan_seen(vlan, src_mac); inv.vlans[vlan].dhcp.push_back(rec); }
        Host* h = inv.add(sid, "", "dhcp-server");
        if (h) h->info["dhcp_server"] = true;
        if (!giaddr && is_local(src_ip)) inv.add(src_ip, src_mac, "dhcp-server");
    } else if (op == 1 && cmac != g_ctx->my_mac) {
        if (!hostname.empty()) inv.mac_names[cmac].insert(hostname);
        if (!vclass.empty()) inv.mac_hints[cmac]["dhcp_vendor_class"] = vclass;
        if (!prl.empty()) inv.mac_hints[cmac]["dhcp_prl"] = prl;
        ip4 ci = ciaddr ? ciaddr : req;
        if (ci && valid_host_ip(ci)) inv.add(ci, cmac, "dhcp-client", hostname, vlan);
    }
}

// ---- L3 -------------------------------------------------------------------------------
static void handle_ipv4(Inventory& inv, const uint8_t* ip, size_t n, const string& src_mac, int vlan) {
    if (n < 20 || (ip[0] >> 4) != 4) return;
    size_t ihl = (ip[0] & 15) * 4;
    if (ihl < 20 || ihl > n) return;
    size_t tot = std::min<size_t>(be16(ip + 2), n);
    int ttl = ip[8], proto = ip[9];
    ip4 src = be32(ip + 12);
    const uint8_t* pl = ip + ihl;
    size_t pn = tot > ihl ? tot - ihl : 0;
    bool mine = src_mac == g_ctx->my_mac;
    bool virt = starts_with(src_mac, "00:00:5e:00:01") || starts_with(src_mac, "00:00:5e:00:02") ||
                starts_with(src_mac, "00:00:0c:07:ac") || starts_with(src_mac, "00:00:0c:9f:f");
    if (!mine && valid_host_ip(src)) {
        if (is_local(src) && !virt) {
            Host* h = inv.add(src, src_mac, "traffic", "", vlan);
            if (h && !h->ttl_passive) h->ttl_passive = ttl;
        } else if (is_private(src) && !is_local(src)) {
            inv.add(src, "", "traffic(routed)");
        }
    }
    std::lock_guard<std::recursive_mutex> lk(inv.mu);
    if (proto == 112 && pn >= 8) {  // VRRP
        Json r = Json::obj(), vips = Json::arr();
        int cnt = pl[3];
        for (int k = 0; k < cnt && 8 + 4 * k + 4 <= (int)pn; k++) vips.push(ipstr(be32(pl + 8 + 4 * k)));
        r["proto"] = "VRRP"; r["group"] = (int)pl[1]; r["priority"] = (int)pl[2]; r["router"] = ipstr(src);
        r["virtual_ips"] = vips; r["vlan"] = vlan > 0 ? Json(vlan) : Json();
        inv.fhrp[strfmt("vrrp-%d-%s", pl[1], ipstr(src).c_str())] = r;
        return;
    }
    if (proto == 89 && pn >= 12) {
        Json r = Json::obj();
        r["proto"] = "OSPF"; r["speaker"] = ipstr(src); r["router_id"] = ipstr(be32(pl + 4)); r["area"] = ipstr(be32(pl + 8));
        inv.routing["ospf-" + ipstr(src)] = r;
        return;
    }
    if (proto == 88 && pn >= 20) {
        Json r = Json::obj();
        r["proto"] = "EIGRP"; r["speaker"] = ipstr(src); r["as"] = (int)be16(pl + 18);
        inv.routing["eigrp-" + ipstr(src)] = r;
        return;
    }
    if (proto != 17 || pn < 8) return;
    uint16_t sp = be16(pl), dp = be16(pl + 2);
    const uint8_t* u = pl + 8;
    size_t un = pn - 8;
    if ((sp == 67 || sp == 68) && (dp == 67 || dp == 68)) { handle_dhcp(inv, u, un, src, src_mac, vlan); return; }
    if (mine) return;
    if (sp == 5353 || dp == 5353) {
        inv.bproto["mDNS"]++;
        DnsMsg m;
        if (dns_parse(u, un, m)) mdns_ingest(inv, m, src, is_local(src));
    } else if (sp == 137 || dp == 137) {
        inv.bproto["NBNS"]++;
        if (un >= 12 + 34 && is_local(src)) {
            uint16_t flags = be16(u + 2);
            int opcode = (flags >> 11) & 15;
            if ((opcode == 5 || opcode == 8) && !(flags & 0x8000) && u[12] == 0x20) {
                string name; int suf;
                nb_decode(u + 13, name, suf);
                if (!name.empty() && (suf == 0 || suf == 0x20)) inv.add(src, "", "nbns", name);
            }
        }
    } else if (dp == 5355) {
        inv.bproto["LLMNR"]++;
    } else if (sp == 1900 || dp == 1900) {
        inv.bproto["SSDP"]++;
        string txt((const char*)u, un);
        if (starts_with(txt, "NOTIFY") || starts_with(txt, "HTTP/1.1 200")) {
            Host* h = inv.add(src, "", "ssdp");
            if (h)
                for (auto& line : split(txt, '\n')) {
                    string l = lower(line);
                    if (starts_with(l, "server:")) h->ssdp["server"] = trim(line.substr(7));
                    if (starts_with(l, "location:")) h->ssdp["location"] = trim(line.substr(9));
                }
        }
    } else if (dp == 1985 && un >= 20) {
        Json r = Json::obj(), vips = Json::arr();
        vips.push(ipstr(be32(u + 16)));
        r["proto"] = "HSRP"; r["group"] = (int)u[6]; r["priority"] = (int)u[5];
        r["state"] = u[2] == 16 ? "active" : u[2] == 8 ? "standby" : u[2] == 4 ? "speak" : std::to_string(u[2]);
        r["router"] = ipstr(src); r["virtual_ips"] = vips; r["vlan"] = vlan > 0 ? Json(vlan) : Json();
        inv.fhrp[strfmt("hsrp-%d-%s", u[6], ipstr(src).c_str())] = r;
    } else if (dp == 520) {
        Json r = Json::obj();
        r["proto"] = "RIP"; r["speaker"] = ipstr(src);
        inv.routing["rip-" + ipstr(src)] = r;
    }
}

// ---- frame dispatcher -----------------------------------------------------------------
static void handle_frame(const uint8_t* raw, size_t n) {
    Inventory& inv = *g_ctx->inv;
    if (n < 14) return;
    string src = mac_str(raw + 6);
    uint16_t et = be16(raw + 12);
    size_t off = 14;
    int vlan = -1;
    while ((et == 0x8100 || et == 0x88A8 || et == 0x9100) && n >= off + 4) {
        vlan = be16(raw + off) & 0xFFF;
        et = be16(raw + off + 2);
        off += 4;
    }
    if (vlan > 0) inv.vlan_seen(vlan, src);
    const uint8_t* p = raw + off;
    size_t pn = n - off;

    if (et == 0x88CC) {
        if (src == g_ctx->my_mac) return;  // our own LLDP-MED trigger, looped back by Npcap
        Json d = parse_lldp(p, pn);
        if (!d.has("chassis_id") && !d.has("sys_name")) return;  // malformed / empty
        d["src_mac"] = src;
        d["seen_vlan"] = vlan > 0 ? Json(vlan) : Json();
        d["last_seen"] = ((int)(elapsed() * 10)) / 10.0;
        string key = d.at("chassis_id").str() + "|" + d.at("port_id").str();
        std::lock_guard<std::recursive_mutex> lk(inv.mu);
        if (!inv.lldp.count(key))
            logf('+', "LLDP neighbour: %s port %s (%s) PVID %s", (d.has("sys_name") ? d.at("sys_name") : d.at("chassis_id")).str().c_str(),
                 d.at("port_id").str().c_str(), d.at("port_desc").str().c_str(), d.has("pvid") ? d.at("pvid").str().c_str() : "-");
        inv.lldp[key] = d;
        for (auto& ip : d.at("mgmt_ip").a) inv.add(ip.s, "", "lldp", d.at("sys_name").str());
        return;
    }
    if (et <= 1500 && pn >= 8) {
        if (p[0] == 0xAA && p[1] == 0xAA && p[2] == 0x03) {
            bool cisco = p[3] == 0 && p[4] == 0 && p[5] == 0x0C;
            if (src == g_ctx->my_mac) return;
            uint16_t pid = be16(p + 6);
            const uint8_t* body = p + 8;
            size_t bl = pn - 8;
            if (!cisco) return;
            std::lock_guard<std::recursive_mutex> lk(inv.mu);
            if (pid == 0x2000) {
                Json d = parse_cdp(body, bl);
                if (!d.has("device_id")) return;
                d["src_mac"] = src;
                d["seen_vlan"] = vlan > 0 ? Json(vlan) : Json();
                d["last_seen"] = ((int)(elapsed() * 10)) / 10.0;
                string key = d.at("device_id").str() + "|" + d.at("port_id").str();
                if (!inv.cdp.count(key))
                    logf('+', "CDP neighbour: %s (%s) port %s native VLAN %s", d.at("device_id").str().c_str(),
                         d.at("platform").str().c_str(), d.at("port_id").str().c_str(),
                         d.has("native_vlan") ? d.at("native_vlan").str().c_str() : "-");
                inv.cdp[key] = d;
                for (auto& ip : d.at("mgmt_ip").a) inv.add(ip.s, "", "cdp", d.at("device_id").str());
            } else if (pid == 0x2004) {
                int st = -1;
                size_t j = 1;
                while (j + 4 <= bl) {
                    uint16_t t = be16(body + j), ln = be16(body + j + 2);
                    if (ln < 4) break;
                    if (t == 2 && j + 4 < bl) st = body[j + 4];
                    j += ln;
                }
                if (!inv.dtp.count(src)) logf('!', "DTP frames from %s - port may negotiate a trunk!", src.c_str());
                Json d = Json::obj();
                d["status"] = st >= 0 ? Json(strfmt("0x%02x", st)) : Json();
                d["vlan"] = vlan > 0 ? Json(vlan) : Json();
                inv.dtp[src] = d;
            } else if (pid == 0x2003 && bl >= 36) {
                Json d = Json::obj();
                d["domain"] = printable(body + 4, std::min<size_t>(body[3], 32));
                d["version"] = (int)body[0];
                inv.vtp[src] = d;
            } else if (pid == 0x010B) {
                Json b = parse_bpdu(body, bl);
                if (b.t == Json::Obj) {
                    b["kind"] = "PVST+"; b["src_mac"] = src; b["vlan"] = vlan > 0 ? Json(vlan) : Json();
                    inv.stp["pvst-" + std::to_string(vlan) + "-" + b.at("bridge_mac").str()] = b;
                }
            }
            return;
        }
        if (p[0] == 0x42 && p[1] == 0x42 && p[2] == 0x03) {
            Json b = parse_bpdu(p + 3, pn - 3);
            if (b.t != Json::Obj) return;
            b["kind"] = "IEEE"; b["src_mac"] = src; b["vlan"] = vlan > 0 ? Json(vlan) : Json();
            std::lock_guard<std::recursive_mutex> lk(inv.mu);
            string key = "stp-" + b.at("bridge_mac").str();
            if (!inv.stp.count(key))
                logf('+', "STP %s: root bridge %s prio %s, switch %s", b.at("version").str().c_str(), b.at("root_mac").str().c_str(),
                     b.at("root_priority").str().c_str(), b.at("bridge_mac").str().c_str());
            inv.stp[key] = b;
        }
        return;
    }
    if (et == 0x0806 && pn >= 28) {
        ip4 psrc = be32(p + 14);
        if (psrc && src != g_ctx->my_mac) inv.add(psrc, mac_str(p + 8), "arp(passive)", "", vlan);
        return;
    }
    if (et == 0x0800) handle_ipv4(inv, p, pn, src, vlan);
}

// test hook (used by the POSIX unit-test build)
void passive_test_frame(PassiveCtx* ctx, const uint8_t* d, size_t n) { g_ctx = ctx; handle_frame(d, n); }

// ---- capture thread -------------------------------------------------------------------
bool passive_start(PassiveCtx* ctx, const string& guid, const string& pcap_file) {
    if (!npcap_available()) return false;
    g_ctx = ctx;
    g_dev = "\\Device\\NPF_" + guid;
    char err[512] = {0};
    g_cap = P.open_live(g_dev.c_str(), 65535, 1, 100, err);
    if (!g_cap) {
        logf('-', "Npcap open failed on %s: %s", g_dev.c_str(), err);
        return false;
    }
    g_tx = P.open_live(g_dev.c_str(), 65535, 0, 100, err);
    if (!pcap_file.empty() && P.dump_open) {
        g_dumper = P.dump_open(g_cap, pcap_file.c_str());
        if (!g_dumper) logf('!', "could not create pcap file %s", pcap_file.c_str());
    }
    g_run = true;
    g_thread = std::thread([] {
        while (g_run) {
            pcap_pkthdr* hdr;
            const uint8_t* data;
            int r = P.next_ex(g_cap, &hdr, &data);
            if (r == 1) {
                g_ctx->inv->packets++;
                if (g_dumper) P.dump((uint8_t*)g_dumper, hdr, data);
                try { handle_frame(data, hdr->caplen); } catch (...) {}
            } else if (r < 0) break;
        }
    });
    return true;
}

void passive_stop() {
    if (!g_run) return;
    g_run = false;
    if (g_thread.joinable()) g_thread.join();
    if (g_dumper) { if (P.dump_flush) P.dump_flush(g_dumper); P.dump_close(g_dumper); g_dumper = nullptr; }
    if (g_cap) { P.close(g_cap); g_cap = nullptr; }
    if (g_tx) { P.close(g_tx); g_tx = nullptr; }
}

static uint16_t ip_checksum(const uint8_t* p, size_t n) {
    uint32_t s = 0;
    for (size_t i = 0; i + 1 < n; i += 2) s += be16(p + i);
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

// LLDP-MED endpoint announcement. Switches with LLDP-MED "fast start" answer with their own LLDPDUs
// within ~1 s instead of the normal 30 s interval. Harmless: identifies us as a plain endpoint (class I).
vector<uint8_t> build_lldp_med(const string& my_mac, const string& hostname) {
    unsigned m[6];
    if (sscanf(my_mac.c_str(), "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) return {};
    vector<uint8_t> f = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E};
    for (int i = 0; i < 6; i++) f.push_back((uint8_t)m[i]);
    f.push_back(0x88); f.push_back(0xCC);
    auto tlv = [&](int t, const vector<uint8_t>& v) {
        f.push_back((uint8_t)((t << 1) | (v.size() >> 8)));
        f.push_back((uint8_t)(v.size() & 0xFF));
        f.insert(f.end(), v.begin(), v.end());
    };
    vector<uint8_t> mac;
    for (int i = 0; i < 6; i++) mac.push_back((uint8_t)m[i]);
    vector<uint8_t> chassis = {4}; chassis.insert(chassis.end(), mac.begin(), mac.end());
    vector<uint8_t> port = {3}; port.insert(port.end(), mac.begin(), mac.end());
    tlv(1, chassis);
    tlv(2, port);
    tlv(3, {0x00, 0x78});
    string pd = "netrecon";
    tlv(4, vector<uint8_t>(pd.begin(), pd.end()));
    string hn = hostname.empty() ? "netrecon" : hostname.substr(0, 64);
    tlv(5, vector<uint8_t>(hn.begin(), hn.end()));
    tlv(7, {0x00, 0x80, 0x00, 0x80});                                // station
    tlv(127, {0x00, 0x12, 0xBB, 0x01, 0x00, 0x01, 0x01});            // LLDP-MED capabilities, endpoint class I
    tlv(0, {});
    while (f.size() < 60) f.push_back(0);
    return f;
}

bool send_lldp_med(const string& my_mac, const string& hostname) {
    if (!g_tx) return false;
    auto f = build_lldp_med(my_mac, hostname);
    return !f.empty() && P.sendpacket(g_tx, f.data(), (int)f.size()) == 0;
}

// "Activity pattern" port locator: frames addressed to OUR OWN MAC. The switch has learned that MAC on our
// port, so it drops them right there - only our port's activity LED flickers, nothing is flooded.
// Pattern: 3 short bursts, pause, repeat -> easy to spot among other blinking ports.
vector<uint8_t> build_blink_frame(const string& my_mac) {
    unsigned m[6];
    if (sscanf(my_mac.c_str(), "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) return {};
    vector<uint8_t> f;
    for (int r = 0; r < 2; r++) for (int i = 0; i < 6; i++) f.push_back((uint8_t)m[i]);
    f.push_back(0x88); f.push_back(0xB5);  // IEEE local experimental ethertype
    const char* tag = "NetRecon port locate";
    f.insert(f.end(), tag, tag + strlen(tag));
    while (f.size() < 60) f.push_back(0);
    return f;
}

bool activity_blink(const string& guid, const string& my_mac, int seconds, string& err) {
#ifndef _WIN32
    (void)guid; (void)my_mac; (void)seconds;
    err = "not supported on this platform";
    return false;
#else
    if (!npcap_available()) { err = "Npcap not installed"; return false; }
    auto f = build_blink_frame(my_mac);
    if (f.empty()) { err = "bad MAC"; return false; }
    char e[512] = {0};
    string dev = "\\Device\\NPF_" + guid;
    pcap_t* tx = P.open_live(dev.c_str(), 128, 0, 100, e);
    if (!tx) { err = string("Npcap open failed: ") + e; return false; }
    auto t0 = std::chrono::steady_clock::now();
    auto ms = [&] { return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count(); };
    long long sent = 0;
    while (ms() < seconds * 1000LL && !g_stop) {
        for (int b = 0; b < 3; b++) {
            long long until = ms() + 250;
            while (ms() < until) {
                for (int k = 0; k < 20; k++) if (P.sendpacket(tx, f.data(), (int)f.size()) == 0) sent++;
                Sleep(1);
            }
            Sleep(250);
        }
        Sleep(900);
    }
    P.close(tx);
    logf('+', "activity blink: %lld frames in %llds", sent, ms() / 1000);
    if (!sent) { err = "no frames could be sent"; return false; }
    return true;
#endif
}

bool send_dhcp_discover(const string& my_mac, int vlan) {
    if (!g_tx) return false;
    uint8_t mac[6];
    unsigned m[6];
    if (sscanf(my_mac.c_str(), "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) return false;
    for (int i = 0; i < 6; i++) mac[i] = (uint8_t)m[i];
    vector<uint8_t> f;
    auto put = [&](std::initializer_list<int> b) { for (int x : b) f.push_back((uint8_t)x); };
    auto put16 = [&](int v) { f.push_back((uint8_t)(v >> 8)); f.push_back((uint8_t)v); };
    for (int i = 0; i < 6; i++) f.push_back(0xFF);
    for (int i = 0; i < 6; i++) f.push_back(mac[i]);
    if (vlan > 0) { put16(0x8100); put16(vlan & 0xFFF); }
    put16(0x0800);
    size_t ip_off = f.size();
    // BOOTP payload
    vector<uint8_t> b(240, 0);
    b[0] = 1; b[1] = 1; b[2] = 6;
    uint32_t xid = (uint32_t)GetTickCount() ^ 0x4E520000u;
    b[4] = xid >> 24; b[5] = xid >> 16; b[6] = xid >> 8; b[7] = xid;
    b[10] = 0x80;  // broadcast flag
    memcpy(&b[28], mac, 6);
    b[236] = 0x63; b[237] = 0x82; b[238] = 0x53; b[239] = 0x63;
    uint8_t opts[] = {53, 1, 1, 12, 8, 'n', 'e', 't', 'r', 'e', 'c', 'o', 'n',
                      55, 11, 1, 3, 6, 15, 42, 44, 66, 67, 119, 121, 252, 255};
    b.insert(b.end(), opts, opts + sizeof opts);
    while (b.size() < 300) b.push_back(0);
    size_t udp_len = 8 + b.size(), ip_len = 20 + udp_len;
    put({0x45, 0}); put16((int)ip_len); put16(0); put16(0); put({64, 17}); put16(0);
    put({0, 0, 0, 0, 255, 255, 255, 255});
    uint16_t cs = ip_checksum(&f[ip_off], 20);
    f[ip_off + 10] = cs >> 8; f[ip_off + 11] = cs & 255;
    put16(68); put16(67); put16((int)udp_len); put16(0);
    f.insert(f.end(), b.begin(), b.end());
    return P.sendpacket(g_tx, f.data(), (int)f.size()) == 0;
}
