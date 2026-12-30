// SNMP v3 (RFC 3412/3414 USM, RFC 3826 AES, RFC 7860 SHA-2): read-only client side, crypto from Windows CNG
#include "netrecon.h"
#include <bcrypt.h>

// ------------------------------------------------------------------ crypto
static LPCWSTR auth_alg(const string& a) {
    return a == "md5" ? BCRYPT_MD5_ALGORITHM : a == "sha" ? BCRYPT_SHA1_ALGORITHM : a == "sha256" ? BCRYPT_SHA256_ALGORITHM
         : a == "sha512" ? BCRYPT_SHA512_ALGORITHM : nullptr;
}
static size_t mac_len(const string& a) { return a == "sha256" ? 24 : a == "sha512" ? 48 : 12; }

static string digest(const string& alg, const string& data, const string* key = nullptr) {
    BCRYPT_ALG_HANDLE h = nullptr;
    BCRYPT_HASH_HANDLE hh = nullptr;
    DWORD len = 0, got = 0;
    string out;
    if (BCryptOpenAlgorithmProvider(&h, auth_alg(alg), nullptr, key ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0) < 0) return out;
    if (BCryptGetProperty(h, BCRYPT_HASH_LENGTH, (PUCHAR)&len, sizeof len, &got, 0) >= 0 &&
        BCryptCreateHash(h, &hh, nullptr, 0, key ? (PUCHAR)key->data() : nullptr, key ? (ULONG)key->size() : 0, 0) >= 0) {
        out.resize(len);
        if (BCryptHashData(hh, (PUCHAR)data.data(), (ULONG)data.size(), 0) < 0 || BCryptFinishHash(hh, (PUCHAR)&out[0], len, 0) < 0) out.clear();
        BCryptDestroyHash(hh);
    }
    BCryptCloseAlgorithmProvider(h, 0);
    return out;
}

// password -> Ku (1 MB of the repeated password); the slow part, so the caller keeps it per user
static string password_key(const string& alg, const string& pass) {
    if (pass.empty()) return "";
    string mb;
    mb.reserve(1048576 + pass.size());
    while (mb.size() < 1048576) mb += pass;
    mb.resize(1048576);
    return digest(alg, mb);
}

// block cipher on whole blocks. ECB is only the building block of the CFB below; DES runs as CBC
static bool cipher(LPCWSTR alg, LPCWSTR mode, const string& key, string iv, const string& in, string& out, bool enc) {
    BCRYPT_ALG_HANDLE h = nullptr;
    BCRYPT_KEY_HANDLE k = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&h, alg, nullptr, 0) < 0) return false;
    if (BCryptSetProperty(h, BCRYPT_CHAINING_MODE, (PUCHAR)mode, (ULONG)((wcslen(mode) + 1) * sizeof(wchar_t)), 0) >= 0 &&
        BCryptGenerateSymmetricKey(h, &k, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0) >= 0) {
        ULONG n = 0;
        out.resize(in.size());
        auto fn = enc ? BCryptEncrypt : BCryptDecrypt;
        ok = fn(k, (PUCHAR)in.data(), (ULONG)in.size(), nullptr, iv.empty() ? nullptr : (PUCHAR)&iv[0], (ULONG)iv.size(),
                (PUCHAR)&out[0], (ULONG)out.size(), &n, 0) >= 0 && n == in.size();
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(h, 0);
    return ok;
}

static bool des_cbc(const string& key, const string& iv, const string& in, string& out, bool enc) {
    return cipher(BCRYPT_DES_ALGORITHM, BCRYPT_CHAIN_MODE_CBC, key, iv, in, out, enc) ||
           cipher(BCRYPT_3DES_ALGORITHM, BCRYPT_CHAIN_MODE_CBC, key + key + key, iv, in, out, enc);  // same result, for a system without single DES
}

// AES-128-CFB128. Decryption: keystream block i = E(cipher block i-1), so one ECB call does the whole message
static bool aes_cfb(const string& key, const string& iv, const string& in, string& out, bool enc) {
    if (in.empty()) { out.clear(); return true; }
    if (!enc) {
        string feed = iv + in, ks;
        feed.resize((in.size() + 15) / 16 * 16);
        if (!cipher(BCRYPT_AES_ALGORITHM, BCRYPT_CHAIN_MODE_ECB, key, "", feed, ks, true)) return false;
        out = in;
        for (size_t i = 0; i < in.size(); i++) out[i] ^= ks[i];
        return true;
    }
    string prev = iv, ks;
    out.clear();
    for (size_t p = 0; p < in.size(); p += 16) {
        if (!cipher(BCRYPT_AES_ALGORITHM, BCRYPT_CHAIN_MODE_ECB, key, "", prev, ks, true)) return false;
        string c = in.substr(p, 16);
        for (size_t i = 0; i < c.size(); i++) c[i] ^= ks[i];
        out += c;
        prev = c;
    }
    return true;
}

static string be32s(uint32_t v) { return string{(char)(v >> 24), (char)(v >> 16), (char)(v >> 8), (char)v}; }

// ------------------------------------------------------------------ users
bool SnmpV3User::valid(string& why) const {
    if (user.empty()) { why = "no username"; return false; }
    if (!auth.empty() && !auth_alg(auth)) { why = "unknown auth protocol " + auth; return false; }
    if (!priv.empty() && priv != "aes" && priv != "des") { why = "unknown privacy protocol " + priv; return false; }
    if (!priv.empty() && auth.empty()) { why = "privacy needs an auth protocol"; return false; }
    if ((!auth.empty() && auth_pass.empty()) || (!priv.empty() && priv_pass.empty())) { why = "a password is missing"; return false; }
    return true;
}

vector<SnmpV3User> snmp3_users_from_env() {
    vector<SnmpV3User> out;
    static const char* VAR = "NETRECON_SNMPV3";
    DWORD n = GetEnvironmentVariableA(VAR, nullptr, 0);
    if (!n) return out;
    string s(n, '\0');
    s.resize(GetEnvironmentVariableA(VAR, &s[0], n));
    SetEnvironmentVariableA(VAR, nullptr);  // not for the helper programs the scan starts
    Json j;
    if (!Json::parse(s, j)) { logf('!', "SNMP v3: %s is not valid JSON, ignored", VAR); return out; }
    for (auto& e : j.a) {
        SnmpV3User u;
        u.user = e.at("user").str();
        u.auth = lower(e.at("auth").str());
        u.auth_pass = e.at("auth_pass").str();
        u.priv = lower(e.at("priv").str());
        u.priv_pass = e.at("priv_pass").str();
        string why;
        if (!u.valid(why)) { logf('!', "SNMP v3 user '%s' skipped: %s", u.user.c_str(), why.c_str()); continue; }
        u.auth_ku = u.auth.empty() ? "" : password_key(u.auth, u.auth_pass);
        u.priv_ku = u.priv.empty() ? "" : password_key(u.auth, u.priv_pass);
        out.push_back(u);
    }
    return out;
}

// ------------------------------------------------------------------ session
SnmpV3::SnmpV3(const SnmpV3User& usr, const Snmp3Engine& e) : u(usr) {
    BCryptGenRandom(nullptr, (PUCHAR)&salt, sizeof salt, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    set_engine(e);
}

void SnmpV3::set_engine(const Snmp3Engine& e) {
    if (e.id != eng.id) {
        akey = u.auth.empty() ? "" : digest(u.auth, u.auth_ku + e.id + u.auth_ku);
        pkey = u.priv.empty() ? "" : digest(u.auth, u.priv_ku + e.id + u.priv_ku);
    }
    eng = e;
    at = std::chrono::steady_clock::now();
}

static string v3_message(int msgid, uint8_t flags, const string& usm, const string& data) {
    return ber_tlv(0x30, ber_int(3) + ber_tlv(0x30, ber_int(msgid) + ber_int(65507) + ber_tlv(0x04, string(1, (char)flags)) + ber_int(3)) +
                             ber_tlv(0x04, usm) + data);
}

string snmp3_discovery(int msgid) {
    string usm = ber_tlv(0x30, ber_tlv(0x04, "") + ber_int(0) + ber_int(0) + ber_tlv(0x04, "") + ber_tlv(0x04, "") + ber_tlv(0x04, ""));
    string pdu = ber_tlv(0xA0, ber_int(msgid) + ber_int(0) + ber_int(0) + ber_tlv(0x30, ""));
    return v3_message(msgid, 4, usm, ber_tlv(0x30, ber_tlv(0x04, "") + ber_tlv(0x04, "") + pdu));
}

string SnmpV3::build(int msgid, const string& pdu, const string& context) {
    long long now = eng.time + std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - at).count();
    string data = ber_tlv(0x30, ber_tlv(0x04, eng.id) + ber_tlv(0x04, context) + pdu), pparams;
    if (!u.priv.empty()) {
        salt++;
        string enc;
        bool ok;
        if (u.priv == "aes") {
            pparams = be32s((uint32_t)(salt >> 32)) + be32s((uint32_t)salt);
            ok = aes_cfb(pkey.substr(0, 16), be32s((uint32_t)eng.boots) + be32s((uint32_t)now) + pparams, data, enc, true);
        } else {
            pparams = be32s((uint32_t)eng.boots) + be32s((uint32_t)salt);
            string iv = pkey.substr(8, 8);
            for (int i = 0; i < 8; i++) iv[i] ^= pparams[i];
            data.resize((data.size() + 7) / 8 * 8);
            ok = des_cbc(pkey.substr(0, 8), iv, data, enc, true);
        }
        if (!ok) return "";  // never fall back to sending it in the clear
        data = ber_tlv(0x04, enc);
    }
    size_t ml = u.auth.empty() ? 0 : mac_len(u.auth);
    string tail = ber_tlv(0x04, pparams);
    string usm = ber_tlv(0x30, ber_tlv(0x04, eng.id) + ber_int(eng.boots) + ber_int(now) + ber_tlv(0x04, u.user) + ber_tlv(0x04, string(ml, '\0')) + tail);
    string m = v3_message(msgid, (uint8_t)(4 | (ml ? 1 : 0) | (u.priv.empty() ? 0 : 2)), usm, data);
    if (ml) {
        string mac = digest(u.auth, m, &akey);
        if (mac.size() < ml) return "";
        m.replace(m.size() - data.size() - tail.size() - ml, ml, mac, 0, ml);  // the digest field sits just before the privacy parameters
    }
    return m;
}

static bool ber_num(Ber& b, long long& out) {
    uint8_t t; const uint8_t* v; size_t l;
    if (!b.next(t, v, l) || t != 0x02 || l > 8) return false;
    out = 0;
    for (size_t i = 0; i < l; i++) out = (out << 8) | v[i];
    return true;
}
static bool ber_str(Ber& b, string& out, const uint8_t** at = nullptr) {
    uint8_t t; const uint8_t* v; size_t l;
    if (!b.next(t, v, l) || t != 0x04) return false;
    out.assign((const char*)v, l);
    if (at) *at = v;
    return true;
}

bool snmp3_open(const uint8_t* d, size_t n, const SnmpV3* s, Snmp3Msg& out) {
    uint8_t t; const uint8_t* v; size_t l;
    Ber top{d, n};
    if (!top.next(t, v, l) || t != 0x30) return false;
    size_t total = top.off;
    Ber msg{v, l};
    long long ver, id, maxs, model;
    string flags, usm, mac, pparams, user;
    if (!ber_num(msg, ver) || ver != 3 || !msg.next(t, v, l) || t != 0x30) return false;
    Ber hd{v, l};
    if (!ber_num(hd, id) || !ber_num(hd, maxs) || !ber_str(hd, flags) || flags.empty() || !ber_num(hd, model) || model != 3) return false;
    out.msgid = (int)id;
    const uint8_t *usm_at, *mac_at;
    if (!ber_str(msg, usm, &usm_at)) return false;
    Ber ub0{usm_at, usm.size()};
    if (!ub0.next(t, v, l) || t != 0x30) return false;
    Ber ub{v, l};
    if (!ber_str(ub, out.engine.id) || !ber_num(ub, out.engine.boots) || !ber_num(ub, out.engine.time) || !ber_str(ub, user) ||
        !ber_str(ub, mac, &mac_at) || !ber_str(ub, pparams)) return false;
    out.authed = false;
    if (flags[0] & 1) {
        if (!s || s->u.auth.empty() || mac.size() != mac_len(s->u.auth) || out.engine.id != s->eng.id) return false;
        string whole((const char*)d, total);
        whole.replace(mac_at - d, mac.size(), string(mac.size(), '\0'));
        if (digest(s->u.auth, whole, &s->akey).compare(0, mac.size(), mac) != 0) return false;
        out.authed = true;
    }
    string scoped;
    if (flags[0] & 2) {
        string enc;
        if (!out.authed || s->u.priv.empty() || pparams.size() != 8 || !ber_str(msg, enc)) return false;
        if (s->u.priv == "aes") {
            if (!aes_cfb(s->pkey.substr(0, 16), be32s((uint32_t)out.engine.boots) + be32s((uint32_t)out.engine.time) + pparams, enc, scoped, false)) return false;
        } else {
            string iv = s->pkey.substr(8, 8);
            for (int i = 0; i < 8; i++) iv[i] ^= pparams[i];
            if (enc.size() % 8 || !des_cbc(s->pkey.substr(0, 8), iv, enc, scoped, false)) return false;
        }
        Ber sb{(const uint8_t*)scoped.data(), scoped.size()};
        if (!sb.next(t, v, l) || t != 0x30) return false;
    } else if (!msg.next(t, v, l) || t != 0x30) return false;
    Ber sp{v, l};
    string ce, cn;
    if (!ber_str(sp, ce) || !ber_str(sp, cn)) return false;
    out.pdu.assign((const char*)v + sp.off, l - sp.off);
    out.report = !out.pdu.empty() && (uint8_t)out.pdu[0] == 0xA8;
    // an answer must be protected like the question was; only error reports may come in the clear
    bool priv = (flags[0] & 2) != 0;
    if (s && !out.report && ((!s->u.auth.empty() && !out.authed) || (!s->u.priv.empty() && !priv))) return false;
    return true;
}

string snmp3_report_text(const string& oid) {
    if (!starts_with(oid, "1.3.6.1.6.3.15.1.1.")) return "refused";
    switch (atoi(oid.c_str() + 19)) {
        case 1: return "this device does not allow that security level or protocol for the user";
        case 2: return "clock out of step";
        case 3: return "unknown username";
        case 4: return "unknown engine ID";
        case 5: return "wrong auth password or auth protocol";
        case 6: return "wrong privacy password or privacy protocol";
    }
    return "refused";
}
