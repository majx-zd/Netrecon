# NetRecon for Windows (native C++)

A single standalone **`netrecon.exe`** (~2.8 MB). It needs no Python, no runtime and no installer. Copy it to a USB stick, plug the laptop into the customer network, and run it.

## Quick start
- **Double-click `netrecon.exe`.** It asks for the customer/site name, runs a standard scan (2–3 min), and opens the report in your browser.
- Or run it from a terminal: `netrecon.exe --site "Main-Office" --open`

Output goes to `netrecon_<site>_<date>\` in the current folder:
`report.html` (offline, interactive), `hosts.csv`, `scan.json`. Optionally also a `.pcap`.

## Which switch port is this cable on? (LLDP / CDP)
```
netrecon.exe --port                       one socket: switch, port, VLAN, voice VLAN, model, mgmt IP
netrecon.exe --port --label "Ured 3 - A"   same, with a label saved to the CSV
netrecon.exe --port-loop --site Main-Office    socket walk: plug in, type label, read result, next socket...
```
Or double-click the exe and choose **2** (one socket) or **3** (socket walk).

- It listens for **LLDP** (MikroTik, HP/Aruba, Ubiquiti, Juniper, most managed switches) and **CDP** (Cisco, also MikroTik if enabled), and shows both if the switch sends both.
- It sends one small **LLDP-MED** announcement every 10 s. Most managed switches answer within 1–2 s (LLDP-MED fast start) instead of waiting up to 30–60 s for the normal interval. Use `--no-trigger` to stay completely silent.
- Every result is appended to **`netrecon_ports.csv`**: time, site, label, switch, model, port, port description, VLAN (PVID/native), voice VLAN, switch management IP and MAC, link speed, our IP and gateway. With `--csv-semicolon` it opens directly in Excel with HR regional settings. That gives you a patch-panel ↔ switch-port map after a walk through the building.
- The port box needs Npcap and a **cable**, because switches never send LLDP/CDP over Wi-Fi. An IP address is not needed, so it also works on ports in VLANs without DHCP.
- If nothing arrives, the switch is unmanaged or has discovery disabled. On MikroTik: `/ip neighbor discovery-settings set discover-interface-list=all protocol=cdp,lldp`.
- The full scan also shows this, in a new **"You are plugged into"** box at the top of the report.

## Security audit (per device, with explanations and fixes)
It's on by default in standard and `--deep` scans (`--no-audit` to skip, `--quick --audit` to force it). The report gets a **Security** tab with:
- an **overall score (0–100) and grade A–F**, counts by severity, and the **top 10 actions** with the first fix step for each
- **Network, firewall & Wi-Fi** findings
- **every device** (grouped: network devices, servers & storage, workstations, printers/cameras/IoT) with its own score. Each finding has **evidence**, **why it matters** and **what to do**, with concrete MikroTik / Windows GPO / PowerShell / Cisco commands, plus a manual checklist per device class for the things a network scan can't see (patching, EDR, backups, LAPS, BitLocker…)
- filters (severity, search, hide clean devices) and **Print / PDF security report** for the customer

Also written to `security_findings.csv` (one row per finding, with why/fix).

| Area | Checks (all unauthenticated, non-destructive) |
|---|---|
| Windows / SMB | SMBv1 enabled · SMB signing not required (stricter on DCs) · end-of-life Windows from max SMB dialect · SMB open on workstations |
| Remote access | RDP without NLA · legacy RDP security · RDP exposure · VNC **without password** · VNC exposure |
| Cleartext | Telnet (stricter on routers/switches) · FTP + **anonymous FTP login** · rexec/rlogin/rsh |
| Exposed services | Redis/Memcached/Elasticsearch **without auth** · **Docker API 2375** · kubelet · MongoDB · databases on the user LAN · Cisco **Smart Install 4786** · rpcbind |
| Management | SNMP **public/private** (it tries these two read-only communities) · admin web UI over plain HTTP · Basic auth over HTTP · iLO/iDRAC/IPMI on the user LAN · Proxmox/ESXi management reachable · UPnP IGD on the gateway |
| Encryption | expired / weak (RSA<2048, SHA-1) / self-signed certs · TLS 1.0/1.1 still accepted |
| Outdated software | RouterOS < 6.42.1 (Winbox CVE-2018-14847) / old v6 · Cisco IOS 12.x · old OpenSSH / regreSSHion range · IIS ≤ 8.5, Apache 2.2/old 2.4, old nginx, PHP 5/7 |
| Firewall / perimeter | **egress test**: tries 16 ports outbound to portquiz.net (SMB 445, SMTP 25, RDP, DB…) · direct external DNS (filter bypass) |
| Network design / L2 | flat network (servers + PCs + cameras/IoT/guests in one subnet) · management on the user LAN · rogue DHCP · DTP · VLAN leakage · VLAN 1 · LLDP/CDP exposure · LLMNR/NBT-NS · routing hellos · IP conflicts |
| Name resolution | AD DNS **zone transfer (AXFR)** allowed |
| Wi-Fi (when scanning over Wi-Fi) | open / WEP / WPA-TKIP / WPA2-PSK advice |
| Cameras / IoT / printers | camera vendor risk + isolation · RTSP · IoT on the shared LAN · raw printing 9100 |

The audit doesn't try passwords (apart from anonymous FTP and the SNMP public/private read check) and doesn't exploit anything. The egress test opens TCP connections to portquiz.net; skip it with `--no-internet`.

## Rack app (rack view, socket identify, blink real port LEDs)
```
netrecon.exe --ui --site Main-Office        (or double-click > 4)
```
It opens a local page in your browser, served only on 127.0.0.1 with a random access token:
- **Rack view**, auto-filled from the newest scan of that site: routers/switches with realistic port layouts (RB3011, CRS, CCR, hEX, Catalyst/C9200/C1000, UniFi, Aruba, Zyxel/TP-Link… otherwise guessed from the model number), a patch panel per switch, servers/NAS (2U) and UPS. Drag devices to their real U position, edit port counts/naming with ⚙, add racks/patch panels/devices. Saved to `netrecon_rack_<site>.json`.
- Ports with devices known from the SNMP MAC table get a green dot; hover to see which devices.
- **⚡ Identify socket**: plug the laptop into a wall socket and click it. LLDP/CDP is read, the switch (auto-added if new) glows and **the port blinks in the rack**. Then the app asks **"Which socket is this?"** plus the patch-panel port, and saves it. "Save & identify next" walks you through a whole floor. Every row also goes to `netrecon_ports.csv`.
- Socket map table (click a row → the port blinks), CSV export. Hover a switch port to highlight its patch-panel port.
- **Blink the real LED** on the switch:
  - **Activity pattern** (any switch, no login): the laptop sends bursts of frames addressed to itself. The switch drops them on that port, so only *that* port's LED flickers in a 3-burst pattern. Nothing is flooded to other ports.
  - **Link flap ×3** (needs Administrator): the laptop NIC is disabled and re-enabled 3×, so the port LED goes dark 3 times. The laptop is offline ~20 s.
  - **MikroTik API**: runs `/interface ethernet blink` on the exact port via the RouterOS API (TCP 8728, `/ip service enable api`), works for any port including ones you clicked in the rack. Supports new and pre-6.43 logins and RouterOS versions without the `duration` parameter. The password is only kept in the open page.
  - Cisco/HP/UniFi have no per-port blink command over their CLIs. Use the activity pattern or link flap there.

## Npcap: optional but recommended
The exe runs without anything installed. It uses only built-in Windows APIs:

| Without Npcap (built-in Windows APIs) | With Npcap installed (https://npcap.com) |
|---|---|
| ARP sweep via `SendARP` (MACs + vendors, no admin needed) | + **LLDP/CDP**: switch name, **port**, PVID / native / voice VLAN, model, firmware |
| ARP cache, ICMP sweep + TTL, traceroute | + 802.1Q tags, STP root, DTP, VTP, HSRP/VRRP, OSPF/EIGRP |
| TCP port scan, HTTP/HTTPS titles, TLS cert names, banners | + **DHCP DISCOVER**: lists every DHCP server (rogue detection) |
| NetBIOS, reverse DNS, mDNS/Bonjour, SSDP/UPnP (+ device XML) | + passive DHCP hostnames / vendor classes, mDNS, NBNS, LLMNR findings |
| SNMP v2c + switch MAC tables (which PC is on which port) | + `--vlan-probe` on trunk ports, `--pcap` capture |
| AD domain + DCs, Wi-Fi SSID/BSSID, public IP / ISP | |

Npcap is loaded at runtime (`System32\Npcap\wpcap.dll`), so nothing is linked against it. Installing it with defaults is fine.

## Options
```
netrecon.exe --site X --quick                 fast overview
netrecon.exe --site X --deep --snmp public    hunt other RFC1918 subnets, traceroute, read switch MAC tables
netrecon.exe --site X --snmp "public,my-community"
netrecon.exe --site X --range 10.10.20.0/24 --range 10.10.30.0/24
netrecon.exe --passive-only --listen 300      only listen (Npcap)
netrecon.exe --site X --vlan-probe 1-200      trunk port: find VLANs with DHCP + their subnets (Npcap)
netrecon.exe --list-ifaces                    then -i "Ethernet 2"
netrecon.exe --update-oui                     download latest IEEE vendor list next to the exe
netrecon.exe --csv-semicolon                  CSV for Excel with HR/EU regional settings
netrecon.exe --help                           all options
```
Press Ctrl+C during a scan to stop early. The report is still written.

## Notes
- **Admin rights aren't required.** All built-in probes work as a normal user. Npcap only needs admin if it was installed with "restrict to administrators".
- **First run:** Windows Firewall may ask about network access. Allow it on private networks, or mDNS/SSDP replies may be dropped.
- **SmartScreen / Defender:** the exe is unsigned and does network-scanner things, so SmartScreen will show "Unknown publisher" (click *More info → Run anyway*). Some AV products may flag it as a "hacktool". Add an exclusion or sign it with your code-signing cert if you have one.
- **Vendor database:** a build contains the IEEE vendor list if you ran `tools/fetch_oui.py` first, else only a short built-in list. `--update-oui` downloads the current IEEE list next to the exe (`oui.txt`), which takes priority.
- **Wi-Fi:** works for IP-level discovery, but you won't see LLDP/CDP/VLANs. Use a cable.
- **Report:** the same HTML report as the Python version. `scan.json` has the same format, so both versions' results can be compared.

## Building from source
- **Visual Studio 2022:** open the "x64 Native Tools Command Prompt" and run `build_msvc.bat` (CMake, static CRT).
- **MinGW-w64** (Linux cross-compile or MSYS2): `./build_mingw.sh` produces `build/netrecon.exe` (fully static). This is how the included exe was built.
- **Tests** (Linux): `test/test_posix.cpp` (parsers, analysis, report, audit rules), `test/test_audit.cpp` + `test/mock_audit_services.py` (SMB/RDP/VNC/FTP/Redis/... probes against mock servers on 127.0.0.2-4), `test/test_webui.cpp` + `test/ui_rack_test.py` (rack app in headless Chrome), `test/mock_mikrotik.py` (RouterOS API).
  `g++ -std=c++17 -Isrc test/test_posix.cpp src/util.cpp src/dns.cpp src/passive.cpp src/analyze.cpp src/report.cpp src/audit.cpp src/mikrotik.cpp -lpthread && ./a.out`

Source layout: `audit.cpp` (security probes + rule catalogue + scoring) · `webui.cpp` (local rack app server) · `mikrotik.cpp` (RouterOS API) · `main.cpp` (CLI/workflow) · `winnet.cpp` (Windows-native probes, WinHTTP, SNMP BER) · `passive.cpp` (Npcap loader + LLDP/CDP/STP/DHCP/... parsers) · `dns.cpp` · `analyze.cpp` (classification, findings, topology) · `report.cpp` · `res/` (embedded report template, vendor DB, manifest).

Only scan networks you are authorised to assess.
