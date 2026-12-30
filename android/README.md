# NetRecon for Android 1.3.0

A network discovery and security audit app for Android phones and tablets. It does not need root. It is the
same tool as NetRecon on Windows: the same audit rules and fix texts, the same report, and the same
`scan.json` format (you can open phone scans in the desktop app).

## Install

1. Copy `NetRecon-1.3.0.apk` to the phone (or download it there) and tap it.
2. Allow "Install unknown apps" for the app you opened it with (Files, Chrome, ...).
3. Play Protect may warn about an unknown developer. Tap "More details", then "Install anyway".
   The APK is debug-signed. It is not on the Play Store.
4. Updating from 1.0.7 or newer (1.1.x too): just install over it; scans and settings stay.
   Updating from 1.0.6: uninstall 1.0.6 first. 1.0.7 is signed with a new key, so Android refuses to install it over
   the old one ("App not installed" / "package conflicts"). Export any scans you want to keep before uninstalling.

Needs Android 7.0 or newer, on a 64-bit or 32-bit ARM phone.

With USB debugging, you can install it from a PC instead:

    adb install -r NetRecon-1.3.0.apk

## Use

1. Connect the phone to the Wi-Fi of the network you want to check. Mobile data can't be scanned.
2. On Scan, enter the customer or site name, pick Quick, Standard or Deep, and tap Start scan.
   The screen stays on while it runs.
3. Overview, Devices, Security and Map fill in when the scan finishes.
   Use Open report, Share (email, Drive, WhatsApp, ...) or Downloads (saves to Download/NetRecon/...).
4. The "Wi-Fi name" button asks for the location permission. Android needs it to show the SSID.
   Scanning works without it.

Only scan networks you are authorised to assess.

## New in 1.3.0 (same as the desktop 0.23.0)
- In the rack, a device set to DHCP that gets no lease in the simulation now shows **"static"** instead of "DHCP: no lease". Installs over 1.2.0 (same signing key).

## New in 1.2.0 (same features as the desktop 0.22.0)

Everything from the desktop's rack and network planner is on the phone, under **More**:

- **More > Rack / Ports**: racks with real device faceplates (541 models: MikroTik, Ubiquiti, Cisco, Linksys, TP-Link,
  Aruba, Planet, Dahua, Hikvision, ZTE, Huawei, ...), cables, several racks side by side, 12-48U.
  - **Touch controls.** A finger pans the rack. Tap a port, cable or device to select it and see its info card
    (IP, VLAN, subnet, what's on the other end). Long-press opens the menu the desktop has on right-click
    (set model, VLANs on ports, PoE, rename, remove, cable colour, ...). Double-tap a device for its config,
    double-tap a port for the port sheet. Turn on **Edit** to drag devices, draw cables port to port, drag a plug
    to re-plug (drop on empty space to unplug) and bend cables; empty space still pans.
  - **Zoom** with − / Fit / + (Fit shows the whole rack width). ▲ / ▼ give the panels below more or less room.
  - **Scan & Populate**: the phone scans the Wi-Fi it is on (no audit, SNMP switch tables on), reads your saved
    vendor logins, and puts routers, switches, APs, NAS and NVRs in the rack with the cables the scan can prove.
    The ▾ menu picks what goes in, or uses the last scan instead.
  - **Network plan** tabs: VLANs and subnets, device IPs, device config (WAN / LAN / mgmt interfaces, DHCP servers
    and pools per VLAN, "Add a VLAN with its own subnet and DHCP pool", internet connections DSL / fibre / 5G / coax),
    Check & test (simulated ping and internet test with the path drawn in the rack), Hosts & DHCP, and the
    RouterOS / IOS config to paste. The plan check (red / yellow counter in the toolbar) lists every problem with
    "How to fix"; tap one to highlight its ports and cables.
  - **PoE off** per port, chained routers (e.g. ONT → ZTE H298A → RB3011), and unconfigured switches that take the
    VLAN of the port they're plugged into, as in desktop 0.22.0.
  - **Router login** tab: MikroTik API "Read config & build rack" (interfaces, bridge VLANs, addresses, DHCP, PPPoE,
    NAT, default route, neighbours). Logs in once, never retried; the password stays in memory only.
  - **⋯ More**: Save as site (.netsite) / plan (.netplan) and Print layout to PDF open the share sheet (Drive, e-mail,
    Files, ...). "Load a site or plan" opens files saved by the phone or the desktop. A copy stays in the site's
    `exports` folder.
- **More > Sites**: add a customer / site, tap one to make it active (every page follows it), open, re-open or delete
  its scans, or plan its rack before you go on site.
- **More > Vendor logins**: UniFi (local and UI Site Manager), MikroTik, TP-Link Omada, Aruba, Meraki, Cisco /
  D-Link / HP / any switch over SSH, and SNMP communities. Passwords you choose to remember are encrypted in the
  app's private storage (AES-GCM, key kept in the app's private folder).
- **Devices**: Group by Type / Connection / Subnet (tap a header to collapse it), **Open in browser** (best guess:
  https, http, Synology DSM 5001, Proxmox 8006) and **SSH**, which hands `ssh://ip` to your SSH app
  (Termius, JuiceSSH, ConnectBot). Without an SSH app installed the button says so.

Not on the phone: the desktop's "port tools" (LLDP/CDP socket identify, LED blink, link flap, socket labels).
They need a wired laptop sending raw frames, which Android doesn't allow. The rest of the rack works the same,
and sites, plans and scans move between phone and desktop as files.

## New in 1.1.1 (engine 1.0.12, same as the desktop)

- **VPN peers are left out unless you ask for them.** With "Also probe VPN overlay peers" off, peers of a VPN app
  (Tailscale, WireGuard, Radmin, ...) are no longer listed at all, and subnets routed through the VPN are not swept.
  The device list shows only the Wi-Fi LAN and the Extra ranges you typed. Turn the switch on to list and scan them.
  Extra ranges are always scanned, VPN or not.
- **r-services false positive fixed.** Port 512 alone (Synology's web terminal, termd) no longer raises the
  "r-services" finding. It needs rlogin (513) or rsh (514), and the evidence lists which ports were seen.

## New in 1.1.0 (same features as the desktop 0.5.0)

- **Ping** on a device's page: 10 pings with a latency bar per reply, loss and min/avg/max.
- **More > Wi-Fi analyzer**: nearby networks with signal (dBm), band, channel, Wi-Fi standard and security,
  plus how crowded each 2.4 GHz and 5 GHz channel is. Your own network is outlined.
  Android needs the location permission (and Location switched on) to show nearby networks, and it allows
  only 4 fresh Wi-Fi scans every 2 minutes, so a quick rescan can show the previous list.
- **More > Wi-Fi security**: tick "I'm authorized" and tap "Check nearby Wi-Fi". It flags open and WEP/TKIP networks,
  an SSID that is advertised both secured and open (evil twin), access points not on your list of BSSIDs,
  WPS switched on, and hidden SSIDs. It's passive only: no deauth, handshake capture or cracking. The desktop's
  saved-passwords check is not possible on Android.
- **More > Monitoring**: re-scans a site every N minutes and lists what changed: new or vanished devices, newly
  opened or closed ports, new or fixed findings, and score changes. A badge on "More" counts unseen changes, and
  a notification appears when something new shows up. While monitoring is on, Android shows a "NetRecon monitoring"
  notification so the app keeps running in the background. Allow notifications when asked.
  The phone has to stay on the site's Wi-Fi; a run is skipped when it isn't. The change history is kept per site in
  `monitor_changes.json`, the same file the desktop uses. Devices are matched by MAC where the phone knows it
  (NetBIOS), otherwise by IP, so a DHCP device that changes IP can show as "gone" plus "new".

## What works on Android

- ICMP and TCP sweep of the local subnet (up to /22), extra ranges, and Deep hunting for other internal subnets.
- Port scan (Quick 18 ports, Standard 65 ports plus audit ports, or custom), service banners, web titles and server headers.
- TLS certificates: expiry, self-signed, key size and signature. Also checks whether TLS 1.0/1.1 are still accepted,
  using a hand-built ClientHello because Android itself refuses old TLS.
- NetBIOS names (and the MAC from the NetBIOS reply), reverse DNS, mDNS/Bonjour, SSDP/UPnP and LLMNR (passive).
- SNMP (public/private or your communities), the MikroTik/RouterOS version, and switch MAC tables over SNMP.
- The full security audit with the same rules as the desktop:
  - SMB1 (the corrected negotiate check), SMB signing, RDP NLA, VNC/Redis/Memcached/Elasticsearch without auth,
    anonymous FTP, and Telnet.
  - EOL web servers, weak and expired certificates, default SNMP communities, and the MikroTik CVEs and services.
  - VPN overlay detection (Radmin 26/8, Hamachi 25/8, Tailscale 100.64/10), with fix texts that don't tell you to remove Radmin.
  - Hosts over Tailscale and other VPNs (1.0.7): Android doesn't let other apps read the Tailscale peer list, so type the
    peer IPs (100.x.y.z, shown in the Tailscale app) or the remote subnets in **Extra ranges**. Typed IPs are always scanned,
    with long timeouts for relayed (DERP) links. With **Also probe VPN overlay peers** on, subnets the VPN routes
    (Tailscale subnet routers) are swept as well.
  - Firewall egress tests, DNS bypass, AXFR, and Wi-Fi security (open/WEP/WPA-TKIP/WPA2-PSK).
- Score, grade, top-10 actions, and per-device findings with copyable fixes.
- Report: report.html (opens in the phone browser), scan.json, hosts.csv and security_findings.csv.
- Single-device audit from the Devices page.

## What can't work without root

Android doesn't give normal apps raw sockets or the ARP table, so the phone can't do these:

- **MAC addresses and vendors** come only from NetBIOS replies (Windows PCs, NAS boxes, ...).
  Phones, printers and IoT devices show without a MAC or vendor.
- **No LLDP/CDP, VLAN, STP or rogue-DHCP detection**, and no packet sniffing. These need raw capture.
  The report says "Layer-2 discovery not available on Android".
- **Ping can be slower and less reliable**, because Android rate-limits ICMP for apps. The TCP sweep covers
  most hosts that drop ping.
- **IP-conflict / ARP-spoof detection** is not possible.
- **NetBIOS name listening (NBNS poisoning-risk check)** is not possible. LLMNR is still heard.
- **Scanning while the app is in the background** stops, because Android pauses it. Keep the screen on.
  The app does this itself during a scan. Monitoring is the exception: it keeps running with its notification.
  Some phones (Xiaomi, Huawei, Samsung "deep sleep") still kill background apps. If monitoring stops, set
  NetRecon's battery usage to "Unrestricted" in Android settings.

## Files on the phone

Scans are kept in `Android/data/io.github.majxzd.netrecon/files/NetRecon/<site>/scans/<date>/`.
That's the same layout as the desktop app. The History page (More > Scan history, or the building icon at the top right) lists, opens, shares, exports and deletes them.
