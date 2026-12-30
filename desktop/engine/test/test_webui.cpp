// Linux test server for the rack UI: real webui.cpp + mikrotik.cpp, mocked identify/blink hooks
#include "netrecon.h"
#include <fstream>
int main(int argc, char** argv) {
    WebHooks h;
    int calls = 0;
    h.caps = [] { Json j = Json::obj(); j["npcap"] = true; j["admin"] = false; Json a = Json::obj(); a["name"] = "Ethernet"; a["speed"] = "1 Gbit/s"; a["ip"] = "192.168.10.50/24"; j["adapter"] = a; return j; };
    h.identify = [&](int) {
        usleep(1500 * 1000);
        Json j = Json::obj(); j["ok"] = true; j["answered_after"] = 1.4; j["listened"] = 5.4;
        Json n = Json::arr();
        Json a = Json::obj();
        calls++;
        a["proto"] = "LLDP"; a["sw"] = "SW-CORE-RB3011"; a["port"] = calls == 1 ? "ether7" : "ether3"; a["port_desc"] = "office";
        a["vlan"] = "10"; a["voice"] = "20"; a["mgmt"] = "192.168.10.2"; a["chassis"] = "48:8f:5a:01:02:03"; a["caps"] = "bridge, router"; a["model"] = "RB3011UiAS";
        n.push(a);
        if (calls == 1) {
            Json c = Json::obj();
            c["proto"] = "CDP"; c["sw"] = "SW-FLOOR2"; c["port"] = "GigabitEthernet1/0/14"; c["vlan"] = "10"; c["mgmt"] = "192.168.10.3";
            c["chassis"] = "00:00:0c:11:22:33"; c["caps"] = "switch, igmp"; c["model"] = "cisco WS-C2960X-48FPD-L";
            n.push(c);
        }
        j["neighbors"] = n;
        return j;
    };
    h.label = [](const string& l) { printf("LABEL %s\n", l.c_str()); fflush(stdout); Json j = Json::obj(); j["ok"] = true; return j; };
    h.activity = [](int s) { Json j = Json::obj(); j["ok"] = true; j["message"] = strfmt("mock activity %ds", s); return j; };
    h.flap = [](int) { Json j = Json::obj(); j["ok"] = false; j["error"] = "link flap needs Administrator"; return j; };
    return webui_run(argc > 1 ? argv[1] : "Demo", "", h, [](const string& url) { std::ofstream("/tmp/nr_url.txt") << url; });
}
