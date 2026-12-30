// minimal DNS / mDNS message builder + parser
#include "netrecon.h"

string dns_query_bytes(uint16_t id, const vector<std::pair<string, uint16_t>>& qs, bool rd) {
    string m;
    auto put16 = [&](uint16_t v) { m += (char)(v >> 8); m += (char)(v & 255); };
    put16(id);
    put16(rd ? 0x0100 : 0);
    put16((uint16_t)qs.size());
    put16(0); put16(0); put16(0);
    for (auto& q : qs) {
        for (auto& label : split(q.first, '.')) {
            if (label.empty()) continue;
            m += (char)std::min<size_t>(label.size(), 63);
            m += label.substr(0, 63);
        }
        m += '\0';
        put16(q.second);
        put16(1);
    }
    return m;
}

static bool read_name(const uint8_t* p, size_t n, size_t& off, string& out, int depth = 0) {
    if (depth > 10) return false;
    out.clear();
    bool jumped = false;
    size_t pos = off;
    int guard = 0;
    while (pos < n && guard++ < 128) {
        uint8_t len = p[pos];
        if (len == 0) { pos++; break; }
        if ((len & 0xC0) == 0xC0) {
            if (pos + 1 >= n) return false;
            size_t ptr = ((len & 0x3F) << 8) | p[pos + 1];
            if (!jumped) off = pos + 2;
            jumped = true;
            if (ptr >= n) return false;
            string rest;
            size_t tmp = ptr;
            if (!read_name(p, n, tmp, rest, depth + 1)) return false;
            if (!out.empty() && !rest.empty()) out += '.';
            out += rest;
            return true;
        }
        if (pos + 1 + len > n) return false;
        if (!out.empty()) out += '.';
        out.append((const char*)p + pos + 1, len);
        pos += 1 + len;
    }
    if (!jumped) off = pos;
    return true;
}

bool dns_parse(const uint8_t* p, size_t n, DnsMsg& m) {
    if (n < 12) return false;
    m.id = be16(p);
    m.flags = be16(p + 2);
    int qd = be16(p + 4), an = be16(p + 6), ns = be16(p + 8), ar = be16(p + 10);
    size_t off = 12;
    for (int k = 0; k < qd; k++) {
        string name;
        if (!read_name(p, n, off, name)) return false;
        if (off + 4 > n) return false;
        off += 4;
        m.questions.push_back(name);
    }
    int total = an + ns + ar;
    for (int k = 0; k < total && k < 400; k++) {
        DnsRR rr;
        if (!read_name(p, n, off, rr.name)) return false;
        if (off + 10 > n) return false;
        rr.type = be16(p + off);
        uint16_t rdlen = be16(p + off + 8);
        off += 10;
        if (off + rdlen > n) return false;
        const uint8_t* rd = p + off;
        size_t rdoff = off;
        switch (rr.type) {
            case 1:
                if (rdlen == 4) rr.a = ipstr(be32(rd));
                break;
            case 5: case 12: case 2:
                read_name(p, n, rdoff, rr.a);
                break;
            case 33:
                if (rdlen >= 6) {
                    rr.port = be16(rd + 4);
                    size_t t = off + 6;
                    read_name(p, n, t, rr.a);
                }
                break;
            case 16: {
                size_t j = 0;
                while (j < rdlen) {
                    uint8_t l = rd[j];
                    if (j + 1 + l > rdlen) break;
                    rr.txt.push_back(string((const char*)rd + j + 1, l));
                    j += 1 + l;
                }
                break;
            }
        }
        off += rdlen;
        m.rrs.push_back(std::move(rr));
    }
    return true;
}

// feed an mDNS response into the inventory (used by active query + passive sniffer)
void mdns_ingest(Inventory& inv, const DnsMsg& m, ip4 src, bool src_local) {
    if (!m.qr()) return;
    std::lock_guard<std::recursive_mutex> lk(inv.mu);
    for (auto& rr : m.rrs) {
        string name = printable(rr.name);
        while (!name.empty() && name.back() == '.') name.pop_back();
        if (rr.type == 1 && !rr.a.empty()) {
            inv.add(rr.a, "", "mdns", name);
        } else if (rr.type == 12) {
            string target = printable(rr.a);
            if (ends_with(name, "in-addr.arpa")) {
                auto p = split(name, '.');
                if (p.size() >= 4) inv.add(p[3] + "." + p[2] + "." + p[1] + "." + p[0], "", "mdns", target);
            } else if (name == "_services._dns-sd._udp.local") {
                inv.mdns_types.insert(target);
            } else if (src_local) {
                Host* h = inv.add(src, "", "mdns");
                if (h) {
                    string svc = name;
                    if (ends_with(svc, ".local")) svc = svc.substr(0, svc.size() - 6);
                    h->mdns_services.insert(svc);
                    if (ends_with(target, "." + name)) {
                        string friendly = target.substr(0, target.size() - name.size() - 1);
                        if (!friendly.empty() && !h->info.has("mdns_name")) h->info["mdns_name"] = friendly;
                    }
                }
            }
        } else if (rr.type == 33 && src_local) {
            Host* h = inv.add(src, "", "mdns");
            if (h && !rr.a.empty()) {
                Inventory::add_name(*h, rr.a);
                vector<string> svc;
                for (auto& part : split(name, '.')) if (starts_with(part, "_")) svc.push_back(part);
                if (!svc.empty()) h->mdns_services.insert(join(svc, "."));
            }
        } else if (rr.type == 16 && src_local) {
            Host* h = inv.add(src, "", "mdns");
            if (!h) continue;
            for (auto& t : rr.txt) {
                string s = printable(t);
                size_t eq = s.find('=');
                if (eq == string::npos) continue;
                string k = lower(s.substr(0, eq)), v = s.substr(eq + 1);
                if (v.empty()) continue;
                if ((k == "md" || k == "model" || k == "ty" || k == "usb_mdl" || k == "product" || k == "am") && h->model.empty()) {
                    if (v.size() > 1 && v.front() == '(' && v.back() == ')') v = v.substr(1, v.size() - 2);
                    h->model = v;
                }
                if ((k == "fn" || k == "n") && !h->info.has("mdns_name")) h->info["mdns_name"] = v;
            }
        }
    }
}
