// audit probes against local mock services + rule evaluation
#include "netrecon.h"
#include <cassert>
const set<int> HTTPS_PORTS = {443, 4443, 5001, 5986, 6443, 8006, 8443, 8729, 9443, 10443};
string port_name(int p) { return p == 445 ? "smb" : p == 3389 ? "rdp" : p == 1433 ? "mssql" : p == 3306 ? "mysql" : ""; }
static Host& mk(Inventory& inv, const char* ip, const char* type, vector<int> ports) {
    ip4 a; parse_ip(ip, a);
    Host h; h.ip = ip; h.ipn = a; h.type = type; h.hostnames = {string("host-") + ip};
    for (int p : ports) h.ports[p]["name"] = port_name(p);
    inv.hosts[a] = h;
    return inv.hosts[a];
}
int main() {
    Inventory inv;
    inv.local["networks"] = Json::arr(); inv.local["networks"].push("127.0.0.0/24");
    mk(inv, "127.0.0.2", "windows", {21, 445, 3389, 5900});
    mk(inv, "127.0.0.3", "windows-server", {21, 445, 3389, 5900, 6379});
    mk(inv, "127.0.0.4", "linux", {6379, 11211, 9200, 2375});
    audit_probe_hosts(inv, 0);
    for (auto& kv : inv.hosts) printf("%s probes: %s\n", kv.second.ip.c_str(), kv.second.probes.dump().c_str());
    auto P = [&](const char* ip) -> Json& { ip4 a; parse_ip(ip, a); return inv.hosts[a].probes; };
    assert(P("127.0.0.2").at("smb1").truthy() && !P("127.0.0.2").at("smb_signing_required").truthy() && P("127.0.0.2").at("smb_dialect").str() == "2.10");
    assert(!P("127.0.0.2").at("rdp_nla_required").truthy() && P("127.0.0.2").at("rdp_legacy_allowed").truthy());
    assert(P("127.0.0.2").at("vnc_noauth").truthy() && P("127.0.0.2").at("ftp_anonymous").truthy());
    assert(!P("127.0.0.3").at("smb1").truthy() && P("127.0.0.3").at("smb_signing_required").truthy() && P("127.0.0.3").at("smb_dialect").str() == "3.11");
    assert(P("127.0.0.3").at("rdp_nla_required").truthy() && !P("127.0.0.3").at("rdp_legacy_allowed").truthy());
    assert(!P("127.0.0.3").at("vnc_noauth").truthy() && !P("127.0.0.3").at("ftp_anonymous").truthy() && P("127.0.0.3").at("redis").str() == "auth");
    assert(P("127.0.0.4").at("redis").str() == "noauth" && P("127.0.0.4").at("memcached_noauth").truthy());
    assert(P("127.0.0.4").at("elastic_noauth").truthy() && P("127.0.0.4").at("docker_api").truthy());
    printf("probes OK\n");
    audit_evaluate(inv, {});
    for (auto& kv : inv.hosts) {
        printf("%s score %d:", kv.second.ip.c_str(), kv.second.score);
        for (auto& f : kv.second.audit.a) printf(" [%s %s]", f.at("severity").str().c_str(), f.at("id").str().c_str());
        printf("\n");
    }
    auto ids = [&](const char* ip) { set<string> s; ip4 a; parse_ip(ip, a); for (auto& f : inv.hosts[a].audit.a) s.insert(f.at("id").str()); return s; };
    auto A = ids("127.0.0.2"), B = ids("127.0.0.3"), C = ids("127.0.0.4");
    assert(A.count("smb1") && A.count("smb_signing") && A.count("smb_eol") && A.count("rdp_nla") && A.count("rdp_legacy") && A.count("vnc_noauth") && A.count("ftp_anon"));
    assert(!B.count("smb1") && !B.count("smb_signing") && !B.count("rdp_nla") && !B.count("vnc_noauth") && B.count("vnc_open") && !B.count("redis_noauth"));
    assert(C.count("redis_noauth") && C.count("memcached_noauth") && C.count("es_noauth") && C.count("docker_api"));
    printf("overall %lld grade %s counts %s\n", inv.security.at("score").num(), inv.security.at("grade").str().c_str(), inv.security.at("counts").dump().c_str());
    printf("top: "); for (auto& t : inv.security.at("top").a) printf("%s(%lld) ", t.at("id").str().c_str(), t.at("count").num()); printf("\nrules OK\n");
}
