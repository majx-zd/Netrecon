// POSIX unit test for the portable parts: frame parsers, DNS, classification, findings, topology, export.
// build: g++ -std=c++17 -Isrc test/test_posix.cpp src/util.cpp src/dns.cpp src/passive.cpp src/analyze.cpp src/report.cpp -lpthread
#include "netrecon.h"
#include <cassert>
#include <arpa/inet.h>

const set<int> HTTPS_PORTS = {443, 4443, 5001, 5986, 6443, 8006, 8443, 8729, 9443, 10443};
string port_name(int p) { return p == 22 ? "ssh" : p == 80 ? "http" : p == 445 ? "smb" : ""; }
void passive_test_frame(PassiveCtx* ctx, const uint8_t* d, size_t n);
vector<uint8_t> build_lldp_med(const string& my_mac, const string& hostname);

typedef vector<uint8_t> B;
static void p16(B& b, int v) { b.push_back(v >> 8); b.push_back(v & 255); }
static void p32(B& b, uint32_t v) { p16(b, v >> 16); p16(b, v & 0xFFFF); }
static void pmac(B& b, const char* m) { unsigned x[6]; sscanf(m, "%x:%x:%x:%x:%x:%x", &x[0], &x[1], &x[2], &x[3], &x[4], &x[5]); for (auto v : x) b.push_back(v); }
static void pip(B& b, const char* ip) { ip4 a; parse_ip(ip, a); p32(b, a); }
static void pstr(B& b, const string& s) { b.insert(b.end(), s.begin(), s.end()); }
static B eth(const char* dst, const char* src, int et) { B b; pmac(b, dst); pmac(b, src); p16(b, et); return b; }
static B lldp_tlv(int t, const B& v) { B b; p16(b, (t << 9) | (int)v.size()); b.insert(b.end(), v.begin(), v.end()); return b; }
static B S(const string& s) { return B(s.begin(), s.end()); }
static void cat(B& a, const B& b) { a.insert(a.end(), b.begin(), b.end()); }

static B ipv4_udp(const char* sip, const char* dip, int sp, int dp, const B& payload, int proto = 17) {
    B ip;
    size_t l4 = proto == 17 ? 8 + payload.size() : payload.size();
    ip.push_back(0x45); ip.push_back(0); p16(ip, 20 + (int)l4); p16(ip, 0); p16(ip, 0); ip.push_back(64); ip.push_back(proto); p16(ip, 0);
    pip(ip, sip); pip(ip, dip);
    if (proto == 17) { p16(ip, sp); p16(ip, dp); p16(ip, 8 + (int)payload.size()); p16(ip, 0); }
    cat(ip, payload);
    return ip;
}

static B dhcp_payload(int op, const char* chaddr, vector<B> opts, const char* yiaddr = "0.0.0.0") {
    B b(240, 0);
    b[0] = op; b[1] = 1; b[2] = 6;
    ip4 y; parse_ip(yiaddr, y);
    b[16] = y >> 24; b[17] = y >> 16; b[18] = y >> 8; b[19] = y;
    unsigned x[6]; sscanf(chaddr, "%x:%x:%x:%x:%x:%x", &x[0], &x[1], &x[2], &x[3], &x[4], &x[5]);
    for (int i = 0; i < 6; i++) b[28 + i] = x[i];
    b[236] = 0x63; b[237] = 0x82; b[238] = 0x53; b[239] = 0x63;
    for (auto& o : opts) cat(b, o);
    b.push_back(255);
    return b;
}
static B opt(int code, const B& v) { B b = {(uint8_t)code, (uint8_t)v.size()}; cat(b, v); return b; }
static B ipb(const char* ip) { B b; pip(b, ip); return b; }

static void dns_name(B& b, const string& n) { for (auto& l : split(n, '.')) if (!l.empty()) { b.push_back(l.size()); pstr(b, l); } b.push_back(0); }
static void rr(B& b, const string& name, int type, const B& rdata) { dns_name(b, name); p16(b, type); p16(b, 0x8001); p32(b, 120); p16(b, (int)rdata.size()); cat(b, rdata); }

int main() {
    Inventory inv;
    inv.started = "2026-12-02T14:00:00"; inv.admin = true; inv.npcap = true; inv.oui_source = "test";
    string my_mac = "a4:bb:6d:11:22:33";
    Net ln; Net::parse("192.168.10.0/24", ln);
    PassiveCtx ctx{&inv, my_mac, {ln}};
    auto feed = [&](const B& f) { passive_test_frame(&ctx, f.data(), f.size()); };

    // LLDP
    B l;
    B chassis = {4}; pmac(chassis, "48:8f:5a:01:02:03");
    cat(l, lldp_tlv(1, chassis)); cat(l, lldp_tlv(2, S("\x05" "ether7"))); cat(l, lldp_tlv(3, {0, 120}));
    cat(l, lldp_tlv(4, S("office-pc port"))); cat(l, lldp_tlv(5, S("SW-CORE-RB3011")));
    cat(l, lldp_tlv(6, S("MikroTik RouterOS 7.16.1 (stable) RB3011UiAS")));
    cat(l, lldp_tlv(7, {0, 0x14, 0, 0x14}));
    B mg = {5, 1}; pip(mg, "192.168.10.2"); cat(mg, {2, 0, 0, 0, 1, 0}); cat(l, lldp_tlv(8, mg));
    cat(l, lldp_tlv(127, {0x00, 0x80, 0xC2, 1, 0, 10}));
    cat(l, lldp_tlv(127, {0x00, 0x80, 0xC2, 3, 0, 20, 5, 'V', 'O', 'I', 'C', 'E'}));
    cat(l, lldp_tlv(127, {0x00, 0x12, 0xBB, 2, 1, 0x00, 0x28, 0x00}));
    cat(l, lldp_tlv(0, {}));
    B f = eth("01:80:c2:00:00:0e", "48:8f:5a:01:02:03", 0x88cc); cat(f, l); feed(f);

    // CDP (802.3 + SNAP)
    auto ctlv = [](int t, const B& v) { B b; p16(b, t); p16(b, (int)v.size() + 4); cat(b, v); return b; };
    B addr; p32(addr, 1); cat(addr, {1, 1, 0xCC}); p16(addr, 4); pip(addr, "192.168.10.3");
    B cdp = {2, 180, 0, 0};
    cat(cdp, ctlv(1, S("SW-FLOOR2"))); cat(cdp, ctlv(2, addr)); cat(cdp, ctlv(3, S("GigabitEthernet1/0/14")));
    cat(cdp, ctlv(4, {0, 0, 0, 0x28})); cat(cdp, ctlv(5, S("Cisco IOS Software, C2960X Software Version 15.2(7)E8")));
    cat(cdp, ctlv(6, S("cisco WS-C2960X-48FPD-L"))); cat(cdp, ctlv(10, {0, 10})); cat(cdp, ctlv(9, S("ZARA")));
    B snap = {0xAA, 0xAA, 0x03, 0, 0, 0x0C, 0x20, 0x00}; cat(snap, cdp);
    f = eth("01:00:0c:cc:cc:cc", "00:00:0c:11:22:33", (int)snap.size()); cat(f, snap); feed(f);
    // DTP
    B dtp = {0xAA, 0xAA, 0x03, 0, 0, 0x0C, 0x20, 0x04, 0x01, 0, 2, 0, 5, 0x03};
    f = eth("01:00:0c:cc:cc:cc", "00:00:0c:11:22:33", (int)dtp.size()); cat(f, dtp); feed(f);
    // STP
    B bpdu = {0x42, 0x42, 0x03, 0, 0, 2, 2, 0x3c}; p16(bpdu, 0x1000); pmac(bpdu, "48:8f:5a:01:02:03"); p32(bpdu, 4);
    p16(bpdu, 0x8000); pmac(bpdu, "00:00:0c:11:22:33"); cat(bpdu, {0x80, 0x0e}); cat(bpdu, B(8, 0));
    f = eth("01:80:c2:00:00:00", "00:00:0c:11:22:33", (int)bpdu.size()); cat(f, bpdu); feed(f);
    // tagged ARP, VLAN 30
    f = eth("ff:ff:ff:ff:ff:ff", "00:11:32:aa:bb:cc", 0x8100); p16(f, 30); p16(f, 0x0806);
    B arp = {0, 1, 8, 0, 6, 4, 0, 1}; pmac(arp, "00:11:32:aa:bb:cc"); pip(arp, "192.168.30.5"); pmac(arp, "00:00:00:00:00:00"); pip(arp, "192.168.30.1");
    cat(f, arp); feed(f);
    // DHCP offers from two servers
    for (auto sv : {std::make_pair("192.168.10.1", "48:8f:5a:01:02:00"), std::make_pair("192.168.10.77", "b0:4e:26:99:88:77")}) {
        B dns = ipb("192.168.10.10"); cat(dns, ipb("1.1.1.1"));
        B p = dhcp_payload(2, my_mac.c_str(), {opt(53, {2}), opt(54, ipb(sv.first)), opt(1, ipb("255.255.255.0")), opt(3, ipb(sv.first)),
                                               opt(6, dns), opt(15, S("zara.local")), opt(51, {0, 1, 0x51, 0x80})}, "192.168.10.120");
        f = eth("ff:ff:ff:ff:ff:ff", sv.second, 0x0800); cat(f, ipv4_udp(sv.first, "255.255.255.255", 67, 68, p)); feed(f);
    }
    // DHCP request (Windows client)
    {
        B p = dhcp_payload(1, "3c:fd:fe:aa:00:01", {opt(53, {3}), opt(50, ipb("192.168.10.101")), opt(12, S("RECEPCIJA-PC")), opt(60, S("MSFT 5.0"))});
        f = eth("ff:ff:ff:ff:ff:ff", "3c:fd:fe:aa:00:01", 0x0800); cat(f, ipv4_udp("0.0.0.0", "255.255.255.255", 68, 67, p)); feed(f);
    }
    // mDNS printer response
    {
        B d; p16(d, 0); p16(d, 0x8400); p16(d, 0); p16(d, 3); p16(d, 0); p16(d, 0);
        B ptr; dns_name(ptr, "HP LaserJet M404._ipp._tcp.local"); rr(d, "_ipp._tcp.local", 12, ptr);
        rr(d, "NPI8A1B2C.local", 1, ipb("192.168.10.60"));
        B txt = {25}; pstr(txt, "ty=HP LaserJet Pro M404dn"); rr(d, "HP LaserJet M404._ipp._tcp.local", 16, txt);
        f = eth("01:00:5e:00:00:fb", "3c:d9:2b:00:00:60", 0x0800); cat(f, ipv4_udp("192.168.10.60", "224.0.0.251", 5353, 5353, d)); feed(f);
    }
    // VRRP from virtual MAC (must NOT create IP conflict)
    {
        B v = {0x21, 1, 200, 1, 0, 1, 0, 0}; cat(v, ipb("192.168.10.1"));
        f = eth("01:00:5e:00:00:12", "00:00:5e:00:01:01", 0x0800); cat(f, ipv4_udp("192.168.10.2", "224.0.0.18", 0, 0, v, 112)); feed(f);
    }
    // LLMNR from another host
    f = eth("01:00:5e:00:00:fc", "3c:fd:fe:aa:00:01", 0x0800); cat(f, ipv4_udp("192.168.10.101", "224.0.0.252", 50000, 5355, B(20, 0))); feed(f);
    // garbage / truncated frames must not crash
    for (size_t n = 0; n < 60; n++) { B g(n, 0xAA); feed(g); }
    B junk = eth("01:80:c2:00:00:0e", "11:22:33:44:55:66", 0x88cc); cat(junk, {0xFE, 0xFF, 1, 2}); feed(junk);

    // ---- assertions on parsers
    assert(inv.lldp.size() == 1);
    auto& L = inv.lldp.begin()->second;
    assert(L.at("sys_name").str() == "SW-CORE-RB3011" && L.at("port_id").str() == "ether7" && L.at("pvid").num() == 10);
    assert(L.at("vlans").at("20").str() == "VOICE" && L.at("mgmt_ip").a[0].s == "192.168.10.2");
    assert(L.at("med").at("voice_vlan").num() == 20);
    auto& C = inv.cdp.begin()->second;
    assert(C.at("device_id").str() == "SW-FLOOR2" && C.at("native_vlan").num() == 10 && C.at("mgmt_ip").a[0].s == "192.168.10.3");
    assert(inv.dtp.size() == 1 && inv.stp.size() == 1 && inv.stp.begin()->second.at("root_priority").num() == 4096);
    assert(inv.vlans.count(30) && inv.vlans[30].frames == 1);
    assert(inv.dhcp_servers.size() == 2);
    assert(inv.dhcp_servers.begin()->second.at("domain").str() == "zara.local");
    assert(inv.fhrp.size() == 1);
    assert(inv.find("192.168.10.2") && inv.find("192.168.10.2")->mac.empty());  // virtual MAC ignored
    assert(inv.find("192.168.10.60") && inv.find("192.168.10.60")->model == "HP LaserJet Pro M404dn");
    assert(inv.mac_names["3c:fd:fe:aa:00:01"].count("RECEPCIJA-PC"));
    assert(inv.bproto["LLMNR"] == 1);
    {   // our own LLDP-MED trigger frame must be valid LLDP
        Inventory i2;
        PassiveCtx c2{&i2, "00:00:00:00:00:01", {ln}};
        auto fr = build_lldp_med("a4:bb:6d:11:22:33", "ADMIN-LAPTOP");
        assert(fr.size() >= 60 && fr[12] == 0x88 && fr[13] == 0xCC);
        passive_test_frame(&c2, fr.data(), fr.size());
        assert(i2.lldp.size() == 1);
        auto& d = i2.lldp.begin()->second;
        assert(d.at("sys_name").str() == "ADMIN-LAPTOP" && d.at("chassis_id").str() == "a4:bb:6d:11:22:33");
        assert(d.at("caps").a.size() == 1 && d.at("caps").a[0].s == "station");
        PassiveCtx c3{&i2, "a4:bb:6d:11:22:33", {ln}};
        i2.lldp.clear();
        passive_test_frame(&c3, fr.data(), fr.size());
        assert(i2.lldp.empty());  // own frame ignored
        printf("lldp-med trigger frame OK (%zu bytes), own frames ignored\n", fr.size());
    }
    printf("parsers OK\n");

    // ---- fake active results
    auto H = [&](const char* ip, const char* mac, map<int, map<string, string>> ports, vector<string> names, int ttl) {
        Host* h = inv.add(ip, mac, "arp");
        for (auto& n : names) Inventory::add_name(*h, n);
        for (auto& p : ports) { h->ports[p.first] = p.second; h->ports[p.first]["name"] = port_name(p.first); }
        h->ttl = ttl;
        return h;
    };
    H("192.168.10.1", "48:8f:5a:01:02:00", {{22, {{"banner", "SSH-2.0-ROSSSH"}}}, {80, {{"title", "RouterOS router configuration page"}}}, {8291, {}}}, {"gw.zara.local"}, 64);
    H("192.168.10.2", "48:8f:5a:01:02:03", {{80, {{"title", "RouterOS"}}}, {8291, {}}}, {"SW-CORE-RB3011"}, 64);
    Host* sw = H("192.168.10.3", "00:00:0c:11:22:33", {{22, {{"banner", "SSH-2.0-Cisco-1.25"}}}, {23, {}}, {443, {{"cert", "CN=SW-FLOOR2"}}}}, {"SW-FLOOR2"}, 255);
    sw->snmp["sysDescr"] = "Cisco IOS Software, C2960X"; sw->snmp["community"] = "public";
    Host* dc = H("192.168.10.10", "00:15:5d:01:02:03", {{53, {}}, {88, {}}, {135, {}}, {389, {}}, {445, {}}, {3389, {}}}, {"DC01.zara.local"}, 128);
    dc->netbios["domain_controller"] = true;
    H("192.168.10.20", "bc:24:11:00:00:01", {{22, {{"banner", "SSH-2.0-OpenSSH_9.2p1 Debian"}}}, {8006, {{"title", "pve1 - Proxmox Virtual Environment"}}}}, {"pve1"}, 64);
    H("192.168.10.21", "00:11:32:aa:bb:01", {{5000, {{"title", "Synology DiskStation"}}}, {445, {}}}, {"NAS01"}, 64);
    H("192.168.10.22", "d4:ae:52:00:00:01", {{443, {{"title", "iDRAC9"}}}}, {}, 64);
    H("192.168.10.70", "28:57:be:00:00:01", {{80, {{"server", "App-webs/"}}}, {554, {}}}, {"NVR"}, 64);
    H("192.168.10.90", "24:a4:3c:00:00:01", {{22, {}}, {443, {{"title", "UniFi"}}}}, {"U6-LR-HALL"}, 64);
    for (int i = 0; i < 20; i++) H(strfmt("192.168.10.%d", 101 + i).c_str(), strfmt("3c:fd:fe:aa:00:%02x", i + 1).c_str(), {{135, {}}, {445, {}}}, {strfmt("PC-%02d", i + 1)}, 128);
    H("192.168.10.150", "0a:12:34:56:78:00", {}, {}, 64);
    Host* me = inv.add("192.168.10.50", my_mac, "self", "ADMIN-LAPTOP"); me->info["this_scanner"] = true;
    Json sws = Json::obj(), ports = Json::obj();
    for (int i = 1; i <= 2; i++) { Json m = Json::obj(); m["mac"] = strfmt("3c:fd:fe:aa:00:%02x", i); m["vlan"] = 10; ports[strfmt("Gi1/0/%d", i)].push(m); }
    for (int i = 3; i < 20; i++) { Json m = Json::obj(); m["mac"] = strfmt("3c:fd:fe:aa:00:%02x", i); ports["Gi1/0/48"].push(m); }
    sws["ports"] = ports; sws["vlan_names"] = Json::obj(); sws["vlan_names"]["10"] = "LAN"; sws["lldp"] = Json::arr(); sws["mac_count"] = 19;
    inv.switches["192.168.10.3"] = sws;
    inv.extra_subnets.insert(Net::make((10u << 24) | (20u << 16), 24));
    for (int i : {1, 5}) { Host* h = inv.add(strfmt("10.20.0.%d", i), "", "icmp"); h->ttl = 127; }
    // VPN overlays: Radmin adapter on the laptop with peers (one looks like a server), plus a Tailscale peer
    inv.overlays.push_back({Net::make((26u << 24) | (25u << 16) | (191u << 8) | 10, 8), "Radmin VPN"});
    inv.local["vpn_overlays"] = Json::arr();
    { Json o = Json::obj(); o["kind"] = "Radmin VPN"; o["iface"] = "Radmin VPN"; o["net"] = "26.0.0.0/8"; inv.local["vpn_overlays"].push(o); }
    { Host* h = inv.add("26.10.0.50", "", "netbios", "FILESERVER01"); h->ttl = 128; h->ports[445]["name"] = "smb"; h->ports[3389]["name"] = "rdp"; }
    { Host* h = inv.add("26.11.4.20", "", "mdns", "GAMING-PC"); h->ttl = 128; }
    { Host* h = inv.add("100.101.7.3", "", "mdns", "nas-ts"); h->ttl = 64; }
    inv.traceroutes["8.8.8.8"] = {{1, "192.168.10.1"}, {2, "100.64.0.1"}, {3, "8.8.8.8"}};
    inv.traceroutes["10.20.0.1"] = {{1, "192.168.10.1"}, {2, "10.20.0.1"}};
    inv.pub["ip"] = "203.0.113.5"; inv.pub["org"] = "AS64500 Example ISP";
    inv.local["iface"] = "Ethernet"; inv.local["ip"] = "192.168.10.50"; inv.local["mac"] = my_mac;
    inv.local["networks"] = Json::arr(); inv.local["networks"].push("192.168.10.0/24");
    inv.local["gateways"] = Json::arr(); inv.local["gateways"].push("192.168.10.1");
    inv.local["hostname"] = "ADMIN-LAPTOP"; inv.local["os"] = "Windows 11 build 26100";

    OuiDb oui; oui.load();
    set<string> gws = {"192.168.10.1"};
    for (auto& kv : inv.hosts) {
        Host& h = kv.second;
        if (!h.mac.empty()) {
            h.vendor = oui.lookup(h.mac);
            for (auto& n : inv.mac_names[h.mac]) Inventory::add_name(h, n);
            if (inv.mac_hints.count(h.mac)) for (auto& x : inv.mac_hints[h.mac].o) h.dhcp[x.first] = x.second;
            for (int v : inv.mac_vlans[h.mac]) h.vlans.insert(v);
            h.virt = vendor_virtual(h.mac);
        }
        if (h.info.has("this_scanner")) h.type = "this-scanner";
        else { auto c = classify(h, inv, gws); h.type = c.first; h.type_reasons = c.second; }
        h.os = os_hint(h);
        tag_overlay(inv, h);
    }
    merge_vlans(inv);
    inv.findings = make_findings(inv);
    {   // audit fixtures (probe results as the Windows exe would record them)
        auto F = [&](const char* ip) -> Host& { return *inv.find(ip); };
        F("192.168.10.10").probes["smb_signing_required"] = true; F("192.168.10.10").probes["smb_dialect"] = "3.11"; F("192.168.10.10").probes["smb_dialect_raw"] = 0x311;
        F("192.168.10.10").probes["rdp_nla_required"] = true; F("192.168.10.10").probes["rdp_legacy_allowed"] = false;
        F("192.168.10.10").probes["rdp_ssl_only_result"] = -5; F("192.168.10.10").probes["rdp_legacy_result"] = -5;
        F("192.168.10.101").probes["smb1"] = true; F("192.168.10.101").probes["smb_signing_required"] = false;
        F("192.168.10.101").probes["smb_dialect"] = "2.10"; F("192.168.10.101").probes["smb_dialect_raw"] = 0x210;
        for (int i = 102; i <= 120; i++) { auto& h = F(strfmt("192.168.10.%d", i).c_str()); h.probes["smb_signing_required"] = false; h.probes["smb_dialect"] = "3.11"; h.probes["smb_dialect_raw"] = 0x311; }
        F("192.168.10.3").ports[4786]["name"] = "smart-install";
        F("192.168.10.21").ports[5000]["status"] = "200"; F("192.168.10.21").ports[21]["banner"] = "220 NAS01 FTP server ready";
        F("192.168.10.22").ports[443]["cert_expires"] = "2023-05-01"; F("192.168.10.22").ports[443]["cert_bits"] = "1024"; F("192.168.10.22").ports[443]["cert_self_signed"] = "1";
        F("192.168.10.22").probes["tls_legacy_ports"] = Json::arr(); F("192.168.10.22").probes["tls_legacy_ports"].push(443);
        F("192.168.10.1").ssdp["deviceType"] = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
        F("192.168.10.70").ports[80]["status"] = "200"; F("192.168.10.70").ports[80]["www-authenticate"] = "Basic realm=\"NVR\"";
        Json np = Json::obj(), eo = Json::arr(), eb = Json::arr();
        for (int p : {80, 443, 21, 22, 23, 25, 110, 135, 139, 445, 1433, 3306, 3389, 5900, 6667, 8080}) eo.push(p);
        np["egress_baseline"] = true; np["egress_open"] = eo; np["egress_blocked"] = eb; np["dns_bypass_8888"] = true;
        np["axfr"] = Json::obj(); np["axfr"]["zara.local"] = 57;
        inv.security["probes"] = np;
        audit_evaluate(inv, gws);
    }
    map<string, string> subnet_of;
    Json topo = build_topology(inv, {ln}, gws, subnet_of);
    Options opt; opt.site = "Demo-Zara-Cpp"; opt.csv_semicolon = true;
    string rep = export_all(inv, topo, subnet_of, "/tmp/nr_cpp", opt, 42.0);
    print_summary(inv);

    auto T = [&](const char* ip) { return inv.find(ip)->type; };
    printf("types: gw=%s sw=%s dc=%s pve=%s nas=%s idrac=%s nvr=%s ap=%s pc=%s rand=%s remote=%s\n", T("192.168.10.1").c_str(),
           T("192.168.10.3").c_str(), T("192.168.10.10").c_str(), T("192.168.10.20").c_str(), T("192.168.10.21").c_str(),
           T("192.168.10.22").c_str(), T("192.168.10.70").c_str(), T("192.168.10.90").c_str(), T("192.168.10.101").c_str(),
           T("192.168.10.150").c_str(), T("10.20.0.5").c_str());
    assert(T("192.168.10.1") == "router" && T("192.168.10.3") == "switch" && T("192.168.10.10") == "domain-controller");
    assert(T("192.168.10.20") == "hypervisor" && T("192.168.10.21") == "nas" && T("192.168.10.22") == "bmc/oob");
    assert(T("192.168.10.70") == "camera/nvr" && T("192.168.10.90") == "access-point" && T("192.168.10.101") == "windows");
    assert(T("192.168.10.150") == "mobile" && T("192.168.10.60") == "printer");
    assert(inv.find("192.168.10.101")->switch_port == "SW-FLOOR2 Gi1/0/1");
    bool rogue = false, dtpf = false, conflict = false;
    for (auto& fj : inv.findings) {
        string t = fj.at("title").str();
        if (t.find("Multiple DHCP") != string::npos) rogue = true;
        if (t.find("DTP") != string::npos) dtpf = true;
        if (t.find("conflict") != string::npos) conflict = true;
    }
    assert(rogue && dtpf && !conflict);
    printf("analysis OK  (%zu hosts, %zu findings, %zu topo nodes, %zu edges)\nreport: %s\n", inv.hosts.size(), inv.findings.size(),
           topo.at("nodes").size(), topo.at("edges").size(), rep.c_str());
    return 0;
}
