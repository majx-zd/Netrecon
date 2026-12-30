#!/bin/bash
# Throw-away test LAN on loopback aliases 10.99.0.1-6 (cloud container: no dummy interfaces, but lo aliases work).
#  .1 = the "phone" (scanner)        .2 = Samba SMB1 enabled + anonymous FTP     .3 = Samba min protocol SMB2 (Synology case, must NOT be flagged SMB1)
#  .4 = Redis without auth + HTTP "Apache/2.2" + TLS 1.1 / 1024-bit SHA-1 self-signed cert on 443
#  .5 = SNMP community public        .6 = "router" with HTTP admin page only
set -e
T=/tmp/nrlab; rm -rf $T; mkdir -p $T
for i in 1 2 3 4 5 6; do ip addr add 10.99.0.$i/32 dev lo 2>/dev/null || true; done
ip route add blackhole 10.99.0.0/24 2>/dev/null || true
for v in 2 3; do
  if [ $v = 2 ]; then MIN=NT1; else MIN=SMB2; fi
  mkdir -p $T/s$v/{share,lock,state,cache,priv,run,log}
  cat > $T/s$v/smb.conf <<CONF
[global]
 server min protocol = $MIN
 smb ports = 445
 interfaces = 10.99.0.$v
 bind interfaces only = yes
 lock directory = $T/s$v/lock
 state directory = $T/s$v/state
 cache directory = $T/s$v/cache
 private dir = $T/s$v/priv
 pid directory = $T/s$v/run
 log file = $T/s$v/log/log.%m
 disable netbios = yes
 server role = standalone
 server signing = auto
[share]
 path = $T/s$v/share
 guest ok = yes
CONF
  smbd -D -s $T/s$v/smb.conf --option="ncalrpc dir=$T/s$v/run"
done
# anonymous FTP on .2
mkdir -p $T/ftp/empty
cat > $T/vsftpd.conf <<CONF
listen=YES
listen_address=10.99.0.2
anonymous_enable=YES
no_anon_password=YES
anon_root=$T/ftp
secure_chroot_dir=$T/ftp/empty
local_enable=NO
background=YES
CONF
vsftpd $T/vsftpd.conf || true
# redis without auth on .4
redis-server --bind 10.99.0.4 --protected-mode no --port 6379 --daemonize yes --dir $T >/dev/null
# old web server on .4:80 and .6:80
cat > $T/web.py <<'PY'
import http.server, sys
title, server = sys.argv[2], sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Server", server); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(f"<html><head><title>{title}</title></head><body>hi</body></html>".encode())
    def version_string(self): return server
    def log_message(self, *a): pass
http.server.HTTPServer((sys.argv[1], 80), H).serve_forever()
PY
nohup python3 $T/web.py 10.99.0.4 "Intranet" "Apache/2.2.15 (CentOS) PHP/5.4.16" >/dev/null 2>&1 &
nohup python3 $T/web.py 10.99.0.6 "RouterOS router configuration page" "mikrotik routeros" >/dev/null 2>&1 &
# TLS 1.1 with a 1024-bit SHA-1 self-signed cert on .4:443
openssl req -x509 -newkey rsa:1024 -sha1 -nodes -days 1 -subj "/CN=intranet.lab" -keyout $T/k.pem -out $T/c.pem 2>/dev/null
nohup openssl s_server -accept 10.99.0.4:443 -cert $T/c.pem -key $T/k.pem -cipher 'ALL:@SECLEVEL=0' -no_tls1_3 -www -quiet >/dev/null 2>&1 &
# SNMP public on .5
cat > $T/snmpd.conf <<CONF
agentAddress udp:10.99.0.5:161
rocommunity public
sysDescr RouterOS 6.40.1 on RB3011
sysName lab-switch
CONF
snmpd -c $T/snmpd.conf -C -Lf $T/snmpd.log -p $T/snmpd.pid
sleep 2
echo lab up
