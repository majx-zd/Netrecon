#!/bin/sh
# Cross-compile from Linux (or MSYS2 on Windows) -> fully static netrecon.exe
set -e
CXX=${CXX:-x86_64-w64-mingw32-g++-posix}
WINDRES=${WINDRES:-x86_64-w64-mingw32-windres}
mkdir -p build
OUI=""; [ -f res/oui_embedded.txt ] && OUI="-DHAVE_OUI"   # optional, see tools/fetch_oui.py
$WINDRES $OUI -I res res/netrecon.rc -O coff -o build/res.o
$CXX -std=c++17 -O2 -s -static -static-libgcc -static-libstdc++ -D_WIN32_WINNT=0x0A00 -DUNICODE -D_UNICODE \
  -Wall -Wno-unused-function -Wno-missing-field-initializers \
  src/main.cpp src/util.cpp src/dns.cpp src/winnet.cpp src/passive.cpp src/analyze.cpp src/report.cpp src/mikrotik.cpp src/webui.cpp src/audit.cpp src/snmp3.cpp build/res.o \
  -o build/netrecon.exe -lws2_32 -liphlpapi -lwinhttp -lcrypt32 -lole32 -lshell32 -ladvapi32 -lbcrypt
ls -la build/netrecon.exe
