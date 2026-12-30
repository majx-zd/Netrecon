#!/bin/sh
# Starts two throw-away Samba servers on 127.0.0.1 (4451: min protocol SMB2, 4452: min protocol NT1) and runs test_smb1.
set -e
T=$(mktemp -d)
for v in a b; do
  if [ $v = a ]; then MIN=SMB2; PORT=4451; else MIN=NT1; PORT=4452; fi
  mkdir -p $T/$v/share $T/$v/lock $T/$v/state $T/$v/cache $T/$v/priv $T/$v/run $T/$v/log
  cat > $T/$v/smb.conf <<CONF
[global]
 server min protocol = $MIN
 smb ports = $PORT
 interfaces = 127.0.0.1
 bind interfaces only = yes
 lock directory = $T/$v/lock
 state directory = $T/$v/state
 cache directory = $T/$v/cache
 private dir = $T/$v/priv
 pid directory = $T/$v/run
 log file = $T/$v/log/log.%m
 disable netbios = yes
 server role = standalone
[share]
 path = $T/$v/share
 guest ok = yes
CONF
  smbd -D -s $T/$v/smb.conf --option="ncalrpc dir=$T/$v/run"
done
sleep 3
g++ -std=c++17 -Isrc test/test_smb1.cpp src/util.cpp src/dns.cpp src/passive.cpp src/analyze.cpp src/report.cpp src/audit.cpp src/mikrotik.cpp -lpthread -o $T/test_smb1
$T/test_smb1 4451 4452
pkill -f "$T/" || true
