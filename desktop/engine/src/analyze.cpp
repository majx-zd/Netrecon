// classification, OS hints, findings, topology
#include "netrecon.h"
#include <regex>

const map<string, string> TYPE_LABEL = {
    {"router", "Router / gateway"}, {"firewall", "Firewall"}, {"switch", "Switch"}, {"access-point", "Wi-Fi AP"},
    {"nas", "NAS / storage"}, {"hypervisor", "Hypervisor"}, {"bmc/oob", "Out-of-band mgmt (iLO/iDRAC/IPMI)"},
    {"printer", "Printer / MFP"}, {"camera/nvr", "Camera / NVR"}, {"voip", "VoIP phone/PBX"}, {"ups/pdu", "UPS / PDU"},
    {"media/iot", "Media device"}, {"iot", "IoT / smart device"}, {"domain-controller", "Domain controller"},
    {"windows-server", "Windows server"}, {"windows", "Windows PC"}, {"linux", "Linux / Unix host"},
    {"apple-mac", "Apple Mac"}, {"mobile", "Phone / tablet"}, {"this-scanner", "This PC"}, {"unknown", "Unknown"}};

string vendor_virtual(const string& mac) {
    static const map<string, string> V = {{"00:50:56", "VMware"}, {"00:0c:29", "VMware"}, {"00:05:69", "VMware"},
                                          {"00:15:5d", "Hyper-V"}, {"52:54:00", "KVM/QEMU"}, {"bc:24:11", "Proxmox"},
                                          {"08:00:27", "VirtualBox"}, {"00:16:3e", "Xen"}};
    auto it = V.find(mac.substr(0, 8));
    return it == V.end() ? "" : it->second;
}

struct KwRule { std::regex rx; string type; int w; };
static const vector<KwRule>& keywords() {
    static vector<KwRule> K;
    if (!K.empty()) return K;
    auto R = [](const char* r) { return std::regex(r, std::regex::icase | std::regex::optimize); };
    K = {
        // what a device says about itself in so many words
        {R("\\bsep[0-9a-f]{12}\\b|\\bsip[0-9a-f]{12}\\b|\\bata[0-9a-f]{12}\\b|cisco (unified )?ip ?phone|\\bcp-[0-9]{4}|\\bspa[35][0-9]{2}g?\\b|cisco.{0,20}\\bata ?1[0-9]{2}|poly(com)? (vvx|ccx|edge|soundpoint|soundstation)|\\bvvx ?[0-9]{3}"), "voip", 12},
        {R("civs-|cisco video surveillance|ip ?camera|network camera|\\bnetcam\\b|hikvision-webs|dnvrs-webs|dvrdvs-webs|app-webs|\\bdh-?i?-?(ipc|nvr|xvr|sd)|\\bipc-[a-z]|\\bds-2[cd][a-z0-9]|\\bds-[789][0-9]{3}|meraki mv|mobotix|foscam|amcrest|avigilon|milesight|tiandy|pelco|geovision|_rtsp\\._tcp"), "camera/nvr", 8},
        {R("aironet|\\bair-[a-z]{0,3}ap|k9w[78]\\b|cisco ap software|\\bap[0-9a-f]{4}\\.[0-9a-f]{4}\\.[0-9a-f]{4}\\b|instantos|\\biap-[0-9]|\\bzoneflex|cnpilot|meraki mr[0-9]|fortiap|arubaos \\(model: [0-9]{3}|\\beap[0-9]{3}|\\buap\\b|\\bu[67]-(pro|lite|lr|mesh|enterprise|iw)"), "access-point", 10},
        {R("\\bpfs[0-9]{4}|\\bds-3[et][0-9]"), "switch", 30},   // Dahua and Hikvision make switches too
        {R("\\bws-c[0-9]{4}|\\bc9[2-6][0-9]{2}\\b|\\bc9[2-6][0-9]{2}l|\\bs[gf][235][0-9]{2}\\b|\\bcbs[0-9]{3}|\\btl-s[gfx][0-9]|\\bd[gx]s-[0-9]{4}|\\bgs[0-9]{3,4}[a-z]|\\bx?gs1[0-9]{3}\\b|\\bus-[0-9]{1,2}\\b"), "switch", 8},
        {R("routeros|mikrotik|routerboard|winbox"), "router", 6},
        {R("fortigate|fortinet|sophos|watchguard|sonicwall|palo ?alto|pfsense|opnsense|check ?point|netgate|draytek|untangle|meraki mx"), "firewall", 8},
        {R("cisco ios|ios-xe|nx-os|catalyst|procurve|aruba ?os|arubaos|comware|junos|edgeswitch|unifi switch|usw-|netgear.*switch|switch"), "switch", 4},
        {R("unifi|uap|u6-|u7-|access ?point|aironet|ruckus|aruba.{0,12}\\bap\\b|eap[0-9]{3}|omada|airos"), "access-point", 5},
        {R("synology|diskstation|qnap|asustor|readynas|truenas|freenas|terramaster|unraid"), "nas", 8},
        {R("proxmox|pve-|esxi|vmware esx|vcenter|hyper-v server|xcp-ng|xenserver|ovirt"), "hypervisor", 8},
        {R("idrac|integrated lights-out|\\bilo\\b|ipmi|supermicro bmc|megarac|\\bimm\\b|xclarity|cimc"), "bmc/oob", 9},
        {R("laserjet|officejet|deskjet|jetdirect|printer|kyocera|ricoh|brother|xerox|lexmark|konica|bizhub|epson|canon|imagerunner|_ipp|_pdl-datastream|_printer"), "printer", 6},
        {R("hikvision|dahua|\\baxis\\b|uniview|reolink|hanwha|vivotek|nvr|dvr|ipcam|network camera|_axis-video"), "camera/nvr", 6},
        {R("yealink|polycom|grandstream|snom|fanvil|avaya|mitel|gigaset|cisco ip phone"), "voip", 6},
        {R("\\bapc\\b|smart-ups|network management card|eaton|cyberpower|schneider|\\bups\\b|\\bpdu\\b"), "ups/pdu", 6},
        {R("chromecast|googlecast|sonos|roku|apple ?tv|airplay|_raop|smart ?tv|webos|tizen|bravia|fire ?tv|shield"), "media/iot", 5},
        {R("espressif|tuya|shelly|esphome|tasmota|philips hue|_hap|homekit|home assistant|_matter|nest"), "iot", 5},
        {R("windows server|microsoft-iis|exchange|sharepoint"), "windows-server", 6},
        {R("msft 5\\.0|windows|microsoft-httpapi"), "windows", 3},
        {R("android-dhcp|android|iphone|ipad|galaxy|pixel|oneplus|redmi"), "mobile", 5},
        {R("macbook|imac|mac ?mini|mac ?pro|_companion-link|_afpovertcp"), "apple-mac", 5},
        {R("ubuntu|debian|centos|red ?hat|rocky|alma|fedora|openssh|linux|raspbian|raspberry"), "linux", 2},
        {R("zte|huawei|technicolor|sagemcom|fritz|speedport|zyxel|tp-link.*router|archer|gpon|\\bont\\b"), "router", 3},
    };
    return K;
}

static string host_blob(const Host& h) {
    // a virtual NIC's vendor names the hypervisor the VM runs on, not the machine itself:
    // "Proxmox VE" (bc:24:11) used to turn every VM, Windows ones included, into a hypervisor
    string b = (vendor_virtual(h.mac).empty() ? h.vendor : string()) + " " + h.model + " " + join(h.hostnames, " ") + " ";
    for (auto& s : h.mdns_services) b += s + " ";
    b += h.ssdp.dump() + " " + h.dhcp.dump() + " " + h.snmp.at("sysDescr").str() + " " + h.info.at("mdns_name").str() + " " +
         h.info.at("onvif").str() + " " + h.info.at("sadp").str() + " " + h.info.at("sip").str() + " " + h.info.at("l2_desc").str() + " ";
    for (auto& p : h.ports)
        for (auto& kv : p.second)
            if (kv.first != "name" && kv.first != "status") b += kv.second + " ";
    return lower(b);
}

std::pair<string, vector<string>> classify(Host& h, Inventory& inv, const set<string>& gateways) {
    map<string, int> score;
    map<string, vector<string>> why;
    auto vote = [&](const string& t, int w, const string& r) { score[t] += w; why[t].push_back(r); };
    set<int> ports;
    for (auto& p : h.ports) ports.insert(p.first);
    auto has = [&](int p) { return ports.count(p) > 0; };
    string blob = host_blob(h);
    int ttl = h.ttl ? h.ttl : h.ttl_passive;

    if (gateways.count(h.ip)) vote("router", 12, "default gateway");
    if (h.info.has("dhcp_server")) vote("router", 2, "DHCP server");
    for (auto& k : keywords()) {
        std::smatch m;
        if (std::regex_search(blob, m, k.rx)) vote(k.type, k.w, "'" + m.str(0) + "'");
    }
    // what it announces over LLDP / CDP, heard here, read from a switch it is plugged into, or its own LLDP settings
    set<string> caps;
    for (auto& c : h.info.at("l2_caps").a) caps.insert(c.s);
    for (auto& c : h.snmp.at("ownCaps").a) caps.insert(c.s);
    vector<const Json*> l2;
    for (auto& kv : inv.lldp) l2.push_back(&kv.second);
    for (auto& kv : inv.cdp) l2.push_back(&kv.second);
    for (auto* d : l2) {
        bool match = false;
        for (auto& ip : d->at("mgmt_ip").a) if (ip.s == h.ip) match = true;
        if (match) for (auto& c : d->at("caps").a) caps.insert(c.s);
    }
    // phones and access points bridge too (PC port, Wi-Fi to cable): that does not make them switches
    bool cap_phone = caps.count("telephone") || caps.count("phone"), cap_ap = caps.count("wlan-ap") > 0;
    if (cap_phone) vote("voip", 14, "LLDP/CDP cap phone");
    else if (cap_ap && !caps.count("router")) vote("access-point", 14, "LLDP cap WLAN AP");
    else {
        if (cap_ap) vote("access-point", 5, "LLDP cap WLAN AP");
        if (caps.count("router")) vote("router", 6, "LLDP/CDP cap router");
        if (caps.count("bridge") || caps.count("switch")) vote("switch", 8, "LLDP/CDP cap bridge/switch");
        // a router with a built-in switch has all of the following too, and stays a router
        bool routes = gateways.count(h.ip) || caps.count("router") || has(8291) || has(8728) || has(8729) || blob.find("routeros") != string::npos;
        int bp = routes ? 0 : (int)h.snmp.at("bridgePorts").num(), sv = routes ? 0 : (int)h.snmp.at("sysServices").num();
        if (bp >= 4) vote("switch", 6, "SNMP: bridge with " + std::to_string(bp) + " ports");
        if (bp >= 4 && h.snmp.has("stpForwardDelay")) vote("switch", 2, "SNMP: spanning tree");
        if ((sv & 2) && !(sv & 64)) vote("switch", 3, "SNMP: works on layer 2");
        auto t = inv.switches.find(h.ip);
        if (!routes && t != inv.switches.end() && t->second.at("ports").size() >= 3) vote("switch", 4, "SNMP: MAC addresses on " + std::to_string(t->second.at("ports").size()) + " ports");
    }
    if (h.info.has("domain_controller") || h.netbios.has("domain_controller")) vote("domain-controller", 15, "AD SRV / NetBIOS <1C>");
    if (has(88) && has(389) && has(445) && (has(53) || has(636))) vote("domain-controller", 12, "kerberos+ldap+smb");
    if (has(8291) || has(8728) || has(8729)) vote("router", 7, "winbox/api port");
    if (has(8006)) vote("hypervisor", 8, "port 8006");
    if (has(902) && has(443)) vote("hypervisor", 6, "ports 902+443");
    if ((has(5000) || has(5001)) && !has(3389)) vote("nas", 2, "port 5000/5001");
    if (has(9100) || has(515) || has(631)) vote("printer", 6, "print ports");
    if (has(554) || has(8554)) vote("camera/nvr", has(135) || has(445) ? 2 : 6, "video stream (RTSP)");
    if (has(37777)) vote("camera/nvr", 8, "Dahua port 37777");
    if (has(34567)) vote("camera/nvr", 6, "DVR port 34567");
    if (h.info.has("onvif")) vote("camera/nvr", 10, "answers as ONVIF camera");
    if (h.info.has("sadp")) vote("camera/nvr", 10, "answers to Hikvision SADP");
    if (has(5060) || has(5061) || h.info.has("sip")) vote("voip", 5, "sip");
    static const std::regex rx_winname("^((desktop|laptop)-[a-z0-9]{7}|win-[a-z0-9]{11})(\\..*)?$", std::regex::icase);
    for (auto& n : h.hostnames)
        if (std::regex_match(n, rx_winname)) { vote("windows", 3, "default Windows computer name"); break; }
    if (has(3389) && has(445)) vote("windows", 4, "rdp+smb");
    else if ((has(135) || has(445)) && !has(22)) vote("windows", 3, "msrpc/smb");
    if (score.count("windows") && (has(1433) || has(80) || has(443) || has(5985) || (h.netbios.has("file_server") && ports.size() > 5)))
        vote("windows-server", 3, "server services");
    if (has(22) && !has(135) && !has(445)) vote("linux", 2, "ssh");
    if (has(23) && !has(135) && !has(445) && !has(3389)) vote("switch", 1, "telnet");
    if (ttl) {
        if (ttl > 128) { vote("switch", 1, "ttl " + std::to_string(ttl)); vote("router", 1, "ttl " + std::to_string(ttl)); }
        else if (ttl > 64) vote("windows", 1, "ttl " + std::to_string(ttl));
        else vote("linux", 1, "ttl " + std::to_string(ttl));
    }
    string vc = lower(h.dhcp.at("dhcp_vendor_class").str());
    if (starts_with(vc, "msft")) vote("windows", 4, "DHCP class MSFT");
    if (vc.find("android") != string::npos) vote("mobile", 6, "DHCP class android");
    if (starts_with(h.vendor, "(randomized")) vote("mobile", 4, "randomized MAC");
    string v = lower(h.vendor);
    static const std::regex rx_phone("samsung|xiaomi|oneplus|oppo|vivo|motorola|huawei device|honor|realme");
    static const std::regex rx_net("cisco|juniper|aruba|hewlett packard enterprise|extreme|ubiquiti|mikrotik|routerboard|netgear|zyxel|d-link|tp-link|allied|edgecore|ruckus");
    static const std::regex rx_pc("intel|realtek|dell|lenovo|hewlett|hp inc|asustek|micro-star|gigabyte|liteon|azurewave|chicony");
    if (v.find("apple") != string::npos) vote((has(22) || has(445) || has(548) || has(5900)) ? "apple-mac" : "mobile", 3, "Apple OUI");
    if (std::regex_search(v, rx_phone) && ports.empty()) vote("mobile", 3, "phone vendor OUI");
    // These makers also build cameras, phones, access points and more. The network card backs up other signs of a switch, it is none by itself.
    bool net_oui = std::regex_search(v, rx_net);
    if (net_oui && score.count("switch")) vote("switch", 2, "network vendor OUI");
    if (std::regex_search(v, rx_pc) && !score.count("windows") && ports.empty()) vote("windows", 1, "PC vendor OUI");
    if (score.empty()) return {"unknown", {}};
    string best;
    int bs = -1;
    // deterministic tie-break: first by score, then by order of insertion into why (map order)
    for (auto& kv : score) if (kv.second > bs) { bs = kv.second; best = kv.first; }
    if (net_oui && std::all_of(why[best].begin(), why[best].end(), [](const string& r) { return starts_with(r, "ttl "); }))
        return {"unknown", {"only the maker of the network card is known"}};
    if (best == "windows" && score["windows-server"] >= 3) best = "windows-server";
    return {best, why[best]};
}

string os_hint(const Host& h) {
    string blob = host_blob(h);
    static const vector<std::pair<std::regex, string>> R = {
        {std::regex("routeros"), "MikroTik RouterOS"}, {std::regex("windows server"), "Windows Server"},
        {std::regex("msft 5\\.0|windows|microsoft"), "Windows"}, {std::regex("ubuntu"), "Ubuntu Linux"},
        {std::regex("debian"), "Debian Linux"}, {std::regex("proxmox"), "Proxmox VE"}, {std::regex("esxi"), "VMware ESXi"},
        {std::regex("synology|dsm"), "Synology DSM"}, {std::regex("qnap|qts"), "QNAP QTS"}, {std::regex("cisco ios"), "Cisco IOS"},
        {std::regex("fortios|fortigate"), "FortiOS"}, {std::regex("android"), "Android"},
        {std::regex("freebsd|pfsense|opnsense"), "FreeBSD"}, {std::regex("linux|openssh"), "Linux/Unix"}};
    for (auto& r : R) if (std::regex_search(blob, r.first)) return r.second;
    int ttl = h.ttl ? h.ttl : h.ttl_passive;
    if (ttl) return ttl > 128 ? "Network OS (TTL)" : ttl > 64 ? "Windows (TTL)" : "Linux/Unix (TTL)";
    return "";
}

void merge_vlans(Inventory& inv) {
    auto V = [&](int vid) -> VlanInfo& { return inv.vlans[vid]; };
    for (auto& kv : inv.lldp) {
        auto& d = kv.second;
        for (auto& v : d.at("vlans").o) V(atoi(v.first.c_str())).names.insert(v.second.str().empty() ? "(LLDP)" : v.second.str() + " (LLDP)");
        if (d.has("pvid")) V((int)d.at("pvid").num()).names.insert("PVID of your port on " + (d.has("sys_name") ? d.at("sys_name") : d.at("chassis_id")).str());
        if (d.at("med").has("voice_vlan")) V((int)d.at("med").at("voice_vlan").num()).names.insert("voice VLAN (LLDP-MED)");
    }
    for (auto& kv : inv.cdp) {
        auto& d = kv.second;
        if (d.has("native_vlan")) V((int)d.at("native_vlan").num()).names.insert("native VLAN of your port on " + d.at("device_id").str());
        if (d.has("voice_vlan")) V((int)d.at("voice_vlan").num()).names.insert("voice VLAN (CDP)");
    }
    for (auto& kv : inv.switches)
        for (auto& v : kv.second.at("vlan_names").o) V(atoi(v.first.c_str())).names.insert(v.second.str());
}

vector<Json> make_findings(Inventory& inv) {
    vector<Json> F;
    auto add = [&](const string& sev, const string& title, const string& detail) {
        Json f = Json::obj();
        f["severity"] = sev; f["title"] = title; f["detail"] = detail;
        F.push_back(f);
    };
    map<string, set<string>> servers;
    for (auto& kv : inv.dhcp_servers) servers[kv.second.at("vlan").str()].insert(kv.second.at("server").str());
    for (auto& kv : servers)
        if (kv.second.size() > 1)
            add("high", "Multiple DHCP servers on the same segment",
                "VLAN " + (kv.first.empty() ? string("untagged") : kv.first) + ": " + join(vector<string>(kv.second.begin(), kv.second.end()), ", ") + " - possible rogue DHCP");
    if (!inv.dtp.empty())
        add("high", "DTP active on access port", "Switch sends Dynamic Trunking Protocol frames - port may be negotiable into a trunk (VLAN hopping). Set 'switchport mode access' + 'switchport nonegotiate'.");
    vector<string> tagged;
    for (auto& kv : inv.vlans) if (kv.first > 0 && kv.second.frames) tagged.push_back(std::to_string(kv.first));
    if (!tagged.empty()) add("medium", "802.1Q tagged frames visible", "Tagged traffic for VLAN(s) " + join(tagged, ", ") + " reached this port - trunk or misconfigured port.");
    if (!inv.lldp.empty() || !inv.cdp.empty())
        add("info", "Switch discovery protocols exposed", "CDP/LLDP reveal switch model, firmware and VLANs to any connected device. Consider disabling on user ports.");
    for (auto& kv : inv.fhrp) {
        vector<string> v;
        for (auto& x : kv.second.at("virtual_ips").a) v.push_back(x.s);
        add("info", kv.second.at("proto").str() + " gateway redundancy",
            "group " + kv.second.at("group").str() + " router " + kv.second.at("router").str() + " VIP " + join(v, ", "));
    }
    for (auto& kv : inv.routing)
        add("medium", kv.second.at("proto").str() + " routing hellos on user segment",
            kv.second.at("speaker").str() + " speaks " + kv.second.at("proto").str() + " on this segment - use passive interfaces / authentication.");
    if (inv.bproto["LLMNR"] || inv.bproto["NBNS"])
        add("medium", "LLMNR / NBT-NS broadcast name resolution in use",
            strfmt("LLMNR %d / NBNS %d packets seen - spoofable (Responder). Disable via GPO where possible.", inv.bproto["LLMNR"], inv.bproto["NBNS"]));
    struct R { int port; const char* sev; const char* title; };
    static const R risky[] = {{23, "medium", "Telnet open"}, {21, "low", "FTP open"}, {5900, "medium", "VNC open"},
                              {3389, "info", "RDP open"}, {7547, "medium", "TR-069 open on LAN"}, {1723, "low", "PPTP VPN"}};
    for (auto& r : risky) {
        vector<string> hs;
        for (auto& kv : inv.hosts) if (kv.second.ports.count(r.port)) hs.push_back(kv.second.ip);
        if (hs.empty()) continue;
        if (hs.size() > 40) hs.resize(40);
        add(r.sev, strfmt("%s (%zu host%s)", r.title, hs.size(), hs.size() > 1 ? "s" : ""), join(hs, ", "));
    }
    vector<string> weak, conf, oob, httponly, apipa;
    for (auto& kv : inv.hosts) {
        auto& h = kv.second;
        string c = h.snmp.at("community").str();
        if (c == "public" || c == "private") weak.push_back(h.ip + " (" + c + ")");
        if (!h.mac_conflicts.empty()) conf.push_back(h.ip + ": " + h.mac + " / " + join(vector<string>(h.mac_conflicts.begin(), h.mac_conflicts.end()), ", "));
        if (h.type == "bmc/oob") oob.push_back(h.ip);
        static const set<string> mgmt = {"router", "switch", "firewall", "access-point", "nas", "printer"};
        if (mgmt.count(h.type) && h.ports.count(80)) {
            bool tls = false;
            for (auto& p : h.ports) if (HTTPS_PORTS.count(p.first)) tls = true;
            if (!tls) httponly.push_back(h.ip);
        }
        if (starts_with(h.ip, "169.254.")) apipa.push_back(h.ip);
    }
    if (!weak.empty()) add("high", "SNMP with default community", join(weak, ", "));
    if (!conf.empty()) add("medium", "IP address conflicts / proxy-ARP", join(conf, "; "));
    if (!oob.empty()) add("medium", "Out-of-band management reachable from this segment", join(oob, ", "));
    if (!httponly.empty()) add("low", "Management web UI over plain HTTP only", join(httponly, ", "));
    if (!apipa.empty()) add("low", "APIPA (169.254.x.x) hosts - DHCP failures", join(apipa, ", "));
    static const map<string, int> order = {{"high", 0}, {"medium", 1}, {"low", 2}, {"info", 3}};
    std::stable_sort(F.begin(), F.end(), [](const Json& a, const Json& b) {
        return order.at(a.at("severity").str()) < order.at(b.at("severity").str());
    });
    return F;
}

// ------------------------------------------------------------------ topology
Json build_topology(Inventory& inv, const vector<Net>& local_nets, const set<string>& gateways, map<string, string>& subnet_of) {
    map<string, Json> nodes;
    vector<Json> edges;
    set<std::pair<string, string>> seen_edges;
    auto node = [&](const string& id, const string& label, const string& kind) -> Json& {
        if (!nodes.count(id)) {
            Json n = Json::obj();
            n["id"] = id; n["label"] = label; n["kind"] = kind;
            nodes[id] = n;
        }
        return nodes[id];
    };
    auto edge = [&](const string& a, const string& b, const string& kind, const string& label = "") {
        if (a == b || seen_edges.count({a, b}) || seen_edges.count({b, a})) return;
        seen_edges.insert({a, b});
        Json e = Json::obj();
        e["source"] = a; e["target"] = b; e["kind"] = kind; e["label"] = label;
        edges.push_back(e);
    };
    string me = inv.local.at("ip").str();
    if (inv.pub.has("ip")) {
        Json& n = node("internet", "Internet\n" + inv.pub.at("ip").str(), "internet");
        n["detail"] = inv.pub;
    }
    vector<Net> all = local_nets;
    auto add_net = [&](const Net& n) { if (std::find(all.begin(), all.end(), n) == all.end()) all.push_back(n); };
    map<string, int> vlan_of_net;
    for (auto& kv : inv.dhcp_servers) {
        Net n;
        if (Net::parse(kv.second.at("subnet").str(), n)) {
            add_net(n);
            if (kv.second.has("vlan")) vlan_of_net[n.str()] = (int)kv.second.at("vlan").num();
        }
    }
    for (auto& n : inv.extra_subnets) add_net(n);
    for (auto& o : inv.overlays) add_net(o.first);
    for (auto& kv : inv.hosts) {  // overlay ranges without a local adapter (e.g. 26.x seen via mDNS/NetBIOS)
        string k = vpn_range_kind(kv.first);
        if (k == "Radmin VPN" || k == "Hamachi") add_net(Net::make(kv.first, 8));
        else if (!k.empty()) add_net(Net::make((100u << 24) | (64u << 16), 10));
    }
    for (auto& kv : inv.hosts) {
        const Net* best = nullptr;
        for (auto& n : all) if (n.contains(kv.first) && (!best || n.prefix > best->prefix)) best = &n;
        Net chosen = best ? *best : Net::make(kv.first, 24);
        if (!best) add_net(chosen);
        subnet_of[kv.second.ip] = chosen.str();
    }
    map<string, int> cnt;
    for (auto& kv : subnet_of) cnt[kv.second]++;
    for (auto& n : all) {
        string s = n.str();
        bool local = std::find(local_nets.begin(), local_nets.end(), n) != local_nets.end();
        if (!cnt.count(s) && !local) continue;
        string label = s + (vlan_of_net.count(s) ? "\nVLAN " + std::to_string(vlan_of_net[s]) : "") + "\n" + std::to_string(cnt[s]) + " hosts";
        Json& nd = node("net:" + s, label, "subnet");
        nd["local"] = local;
    }
    vector<string> gw_nodes;
    for (auto& g : gateways) if (inv.find(g)) gw_nodes.push_back(g);
    for (auto& g : gw_nodes) if (nodes.count("internet")) edge("internet", g, "wan");
    set<string> hop_ips;
    map<string, string> hop_for_net;
    for (auto& kv : inv.traceroutes) {
        string prev;
        for (auto& hop : kv.second) {
            hop_ips.insert(hop.second);
            ip4 a;
            if (parse_ip(hop.second, a) && is_private(a) && inv.find(hop.second)) {
                if (!prev.empty()) edge(prev, hop.second, "routed");
                prev = hop.second;
            }
        }
        if (!prev.empty() && subnet_of.count(kv.first)) hop_for_net[subnet_of[kv.first]] = prev;
    }
    // switch port map from SNMP FDB
    struct SP { string sw, port; size_t count; };
    map<string, SP> sw_of_mac;
    for (auto& kv : inv.switches)
        for (auto& p : kv.second.at("ports").o) {
            size_t c = p.second.a.size();
            for (auto& m : p.second.a) {
                string mac = m.at("mac").str();
                auto it = sw_of_mac.find(mac);
                if (it == sw_of_mac.end() || c < it->second.count) sw_of_mac[mac] = {kv.first, p.first, c};
            }
        }
    for (auto& kv : inv.hosts) {
        Host& h = kv.second;
        string label = h.ip;
        if (!h.hostnames.empty()) {
            string shortest = *std::min_element(h.hostnames.begin(), h.hostnames.end(), [](const string& a, const string& b) { return a.size() < b.size(); });
            label = split(shortest, '.')[0];
        }
        Json& n = node(h.ip, label, "host");
        n["type"] = h.type;
        n["ip"] = h.ip;
        auto sp = h.mac.empty() ? sw_of_mac.end() : sw_of_mac.find(h.mac);
        if (sp != sw_of_mac.end() && sp->second.count <= 4 && sp->second.sw != h.ip) {
            edge(sp->second.sw, h.ip, "switchport", sp->second.port);
            Host* sw = inv.find(sp->second.sw);
            string swname = sw && !sw->hostnames.empty() ? sw->hostnames[0] : sp->second.sw;
            h.switch_port = swname + " " + sp->second.port;
        } else if (std::find(gw_nodes.begin(), gw_nodes.end(), h.ip) != gw_nodes.end() || hop_ips.count(h.ip)) {
            edge(h.ip, "net:" + subnet_of[h.ip], "gateway");
        } else {
            edge("net:" + subnet_of[h.ip], h.ip, "member");
        }
    }
    for (auto& n : all) {
        string s = n.str(), id = "net:" + s;
        if (!nodes.count(id)) continue;
        bool linked = false;
        for (auto& g : gw_nodes) { ip4 a; parse_ip(g, a); if (n.contains(a)) { edge(g, id, "gateway"); linked = true; } }
        if (linked) continue;
        if (hop_for_net.count(s)) { edge(hop_for_net[s], id, "routed"); continue; }
        for (auto& kv : inv.dhcp_servers)
            if (kv.second.at("subnet").str() == s && kv.second.at("router").size() && nodes.count(kv.second.at("router").a[0].s)) {
                edge(kv.second.at("router").a[0].s, id, "gateway");
                linked = true;
                break;
            }
        if (!linked && !gw_nodes.empty()) edge(gw_nodes[0], id, "routed?");
    }
    vector<const Json*> l2;
    for (auto& kv : inv.lldp) l2.push_back(&kv.second);
    for (auto& kv : inv.cdp) l2.push_back(&kv.second);
    for (auto* d : l2) {
        string name = d->has("sys_name") ? d->at("sys_name").str() : d->has("device_id") ? d->at("device_id").str() : d->at("chassis_id").str();
        string ip;
        for (auto& x : d->at("mgmt_ip").a) if (inv.find(x.s)) { ip = x.s; break; }
        string id = ip.empty() ? "l2:" + name : ip;
        if (ip.empty()) { Json& nd = node(id, name, "l2device"); nd["detail"] = *d; }
        if (!me.empty() && nodes.count(me)) edge(id, me, "direct", d->at("port_id").str());
    }
    for (auto& kv : inv.switches)
        for (auto& n : kv.second.at("lldp").a) {
            string remote = lower(split(n.at("remote").str(), '.')[0]);
            for (auto& hk : inv.hosts)
                for (auto& hn : hk.second.hostnames)
                    if (lower(split(hn, '.')[0]) == remote) edge(kv.first, hk.second.ip, "lldp", n.at("local_port").str());
        }
    Json out = Json::obj();
    Json na = Json::arr(), ea = Json::arr();
    for (auto& kv : nodes) na.push(kv.second);
    for (auto& e : edges) ea.push(e);
    out["nodes"] = na;
    out["edges"] = ea;
    return out;
}
