// Regression test for the SMBv1 false positive (field report 2026-12-02: Synology with "minimum SMB = SMB2" flagged).
//   g++ -std=c++17 -Isrc test/test_smb1.cpp src/util.cpp src/dns.cpp src/passive.cpp src/analyze.cpp src/report.cpp src/audit.cpp src/mikrotik.cpp -lpthread -o /tmp/test_smb1
//   /tmp/test_smb1                      canned responses only
//   /tmp/test_smb1 <smb2-only port> <smb1 port>   also probe live Samba servers on 127.0.0.1
//      (server min protocol = SMB2  vs  server min protocol = NT1), see test/samba_smb1_test.sh
#include "netrecon.h"
#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

// normally from scan.cpp (Windows-only)
const set<int> HTTPS_PORTS = {443};
string port_name(int) { return ""; }

static string unhex(const char* h) {
    string o;
    for (; h[0] && h[1]; h += 2) o += (char)std::stoi(string(h, 2), nullptr, 16);
    return o;
}

static string live(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(0x7f000001);
    if (connect(s, (sockaddr*)&a, sizeof a) != 0) { close(s); return ""; }
    timeval tv{3, 0}; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    string q = smb1_negotiate_bytes();
    send(s, q.data(), q.size(), 0);
    char buf[4096]; string r;
    int n = recv(s, buf, sizeof buf, 0);
    if (n > 0) r.assign(buf, n);
    close(s);
    return r;
}

int main(int argc, char** argv) {
    // Samba 4.x, server min protocol = SMB2: STATUS_SUCCESS, WordCount 1, DialectIndex 0xFFFF  -> NOT SMB1
    string rejected = unhex("00000025ff534d4272000000008813c0000000000000000000000000fffffffe0000000001ffff0000");
    // Samba 4.x, server min protocol = NT1: WordCount 17, DialectIndex 0 -> SMB1 enabled
    string accepted = unhex("0000009fff534d4272000000008853c8000000000000000000000000fffffffe00000000110000033200010004410000");
    accepted.resize(4 + 0x9f, '\0');
    assert(!smb1_negotiate_accepted(rejected));
    assert(smb1_negotiate_accepted(accepted));
    assert(!smb1_negotiate_accepted(""));                                   // Windows with SMB1 off: connection reset
    string err = accepted; err[9] = (char)0x02;                             // error status
    assert(!smb1_negotiate_accepted(err));
    string smb2 = accepted; smb2[4] = (char)0xfe;                           // SMB2 reply to an SMB1 negotiate
    assert(!smb1_negotiate_accepted(smb2));
    printf("canned SMB1 responses OK\n");
    if (argc == 3) {
        string r2 = live(atoi(argv[1])), r1 = live(atoi(argv[2]));
        printf("live: SMB2-only server -> %s (%zu bytes), SMB1 server -> %s (%zu bytes)\n",
               smb1_negotiate_accepted(r2) ? "SMB1" : "no SMB1", r2.size(), smb1_negotiate_accepted(r1) ? "SMB1" : "no SMB1", r1.size());
        assert(r2.size() > 0 && !smb1_negotiate_accepted(r2));
        assert(r1.size() > 0 && smb1_negotiate_accepted(r1));
        printf("live Samba SMB1 check OK\n");
    }
    return 0;
}
