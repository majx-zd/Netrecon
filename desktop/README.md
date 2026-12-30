# NetRecon

Desktop GUI for NetRecon. It uses Avalonia 11.3.23 + Fluent (dark and light), CommunityToolkit.Mvvm 8.4.0 and .NET 8, and the palette from HomelabDesk / ProxmoxDesk (accent `#FF8A1E`).
The native C++ `netrecon.exe` does the scanning. It is **embedded** in `NetRecon.exe`, extracted to `%LOCALAPPDATA%\NetRecon\engine\` on first use, and run as a hidden child process.

## Build
```
cd src\NetReconDesk
dotnet publish -c Release -r win-x64        # -> bin\Release\net8.0\win-x64\publish\NetRecon.exe (one file, ~47 MB)
dotnet run                                   # debug
```
The csproj switches to self-contained single-file automatically when a RID is given.
The engine exe is not in git: build it from `engine/` with `build_mingw.sh` or `build_msvc.bat` and copy it to `src/NetReconDesk/engine/netrecon.exe` before publishing. Without it the app builds, but cannot scan.

## Pages
| Page | What it does |
|---|---|
| **Dashboard** | start page: all sites on one screen from their saved scans. Devices online / offline, security findings per severity, ports up, new and missing devices, links to each site. See 0.37.0 |
| **Scan** | site list next to Start scan, profile quick/standard/deep/passive-only, adapter (from `--list-ifaces`), SNMP communities (v3 users: Vendor logins), extra ranges, ports, VLAN probe, audit / no-internet / pcap. Live colour log (One Dark), timer, current stage. **Stop** sends Ctrl+C to the engine, which still writes the report. A second click aborts. When the scan finishes, the result loads into the other pages. |
| **Discover** | live list of devices that announce themselves, like WinBox neighbors but for MikroTik, Ubiquiti, TP-Link, Netgear, Hikvision, Dahua, ONVIF, UPnP, mDNS and (with Npcap) LLDP / CDP. No logins. See 0.30.0 |
| **Overview** | KPI tiles (devices, subnets, open ports, findings, scan time, security gauge), device-type bars, subnets + VLANs, network info, "You are plugged into" (LLDP/CDP), DHCP servers (rogue), network findings |
| **Devices** | star key devices to keep them on top and on the Dashboard (see 0.46.0), searchable/filterable device table + detail panel (ports with ↗ open-in-browser, names, sources, type reasons, per-device audit findings). **Ping** button sends 10 ICMP echoes and shows live latency / packet loss / up-down. **SSH** button and right-click **"SSH to `<ip>`"** open a terminal on this PC (Windows Terminal, else cmd) and run `ssh` to the device; SSH user / port are remembered in Settings. **Wake** sends a Wake-on-LAN packet. **Uptime** over 7 / 30 / 90 days per device, and the devices that are offline now. See 0.50.0 |
| **Wi-Fi** | scans nearby Wi-Fi networks (SSID, BSSID, channel, band, signal, encryption) via `netsh wlan`; shows the adapter it is using. Hidden / disabled with a clear message when the machine has no Wi-Fi adapter |
| **Wi-Fi security** | passive security review of visible Wi-Fi, gated behind an authorization acknowledgement: flags open / WEP / WPA-TKIP networks, possible rogue / evil-twin APs (same SSID secured + open, BSSIDs outside your authorized list), hidden SSIDs, and this PC's own saved profiles (weak / open / auto-connect, stored keys on request). Passive only — no deauth, handshake capture or cracking |
| **Security** | score/grade gauge, counts per severity, egress result, top 10 actions + network findings, per-device findings with filters. Each finding expands to show *why* and *fix*, and the fix can be copied. Links to the HTML report (Print/PDF) and the findings CSV |
| **Topology** | interactive network map with device icons, port names and link speed. Force-directed or tree arrangement, drag devices (saved per site), zoom / pan buttons, VLAN / subnet highlight, export as PNG or SVG. "Cables & ports view" off = logical map (internet → gateways → subnets → devices). See 0.43.0 |
| **Rack / Ports** | runs `netrecon.exe --ui --no-browser` in the background and uses its local JSON API (127.0.0.1 + token). **Identify socket** (LLDP/CDP), label + "Save & identify next" (socket walk), **blink** (activity pattern / link flap / MikroTik API). Shows switch faceplates from the SNMP MAC tables: green LED = device learned, orange tag = socket labelled, the identified port blinks. Click a port to see its MACs/hosts. Socket map from `netrecon_ports.csv`. **Cable schedule** lists all cables with label, type, colour, length, patch panel port and notes, see 0.49.0. "Rack editor in browser" opens the full HTML rack editor. Undo / redo with Ctrl+Z / Ctrl+Y, see 0.47.0 |
| **IP addresses** | map of every subnet with used, held and free addresses, IP conflicts, DHCP ranges and a note per address. See 0.48.0 |
| **Config backup** | save the full config of MikroTik, Cisco, HP / Aruba, D-Link and other SSH devices into the site folder, history per device, compare any two. See 0.44.0 |
| **Monitoring** | re-scans a site on a schedule and diffs each scan against the previous one. Flags new / vanished devices, newly-open / closed ports, new / resolved findings, and security-score changes, newest first. Configurable site, profile and interval; start / stop, "Re-scan now", or "Compare last two scans" without scanning. The left-menu Monitoring item shows a badge with the number of unseen changes. Scans run only while NetRecon is open (Windows); the compare works on any OS |
| **Alerts** | device offline, new device and security level alerts of the site, with acknowledge / dismiss. The bell in the top bar shows the unread count of all sites. See 0.39.0 |
| **Syslog** | receives the log messages of routers and switches (UDP 514), live list with device, severity and word filters, one log file per site and day. See 0.57.0 |

| **Changes** | timeline of what changed at the site from scan to scan: new / offline / returned devices, IP changes, port link up / down, service ports, configs, security findings. Filter by device, type and date. See 0.55.0 |
| **Schedule** | scans sites at set times, saves a report, emails it, and lists every past run. See 0.41.0 |
| **Tools** | **Port traffic**: live In / Out per port, totals, packets, errors and a bandwidth chart. **Bandwidth history**: records chosen devices in the background and shows a day, week or month per port (see 0.49.0). **Ping & traceroute** with live results. See 0.34.0 |
| **Reports** | **Client Report**: branded PDF for the customer (see 0.53.0). Technical reports: export network state, security status, vulnerabilities, before/after fix verification, device re-audits, Wi-Fi review and remediation notes to PDF / Excel / Word / TXT (see 0.26.0) |
| **Sites** | all customers/sites with scan history, a score sparkline per site, and open / report / folder / delete. **+ Add site** creates a new site; **clicking a site makes it the active site** (green ACTIVE tag) and every page switches to it. **Export site** / **Import site** hand a whole site to a colleague as one `.nrsite` file, see 0.52.0. Imports `netrecon_<site>_<date>` folders from the stand-alone exe or the Python version |
| **Settings** | company details and logo for client reports, theme (dark / light / same as Windows), Npcap status + download, OUI update (`--update-oui`), data folder, CSV `;`, identify timeout, custom engine path, list adapters, engine `--help`, restart as admin |

## New in GUI 0.65.0: switch site from anywhere, with a question first

- **Site bar at the top of every page and window**: the name of the open site, and **Switch site ▾** with the list of all sites. Also in the rack, cable schedule, device, port and cable windows. The title of the main window starts with the site name too.
- **"You are switching sites. Save changes and switch?"** appears for every click that changes the site: the site bar, the lists on the Scan and Rack pages, Sites, Dashboard, search, alerts, syslog, scheduled scans, a new site and an imported site. **Cancel** or Esc stays; a new site is then not created.
- Racks, plans and most fields were already saved with every change. What is still being typed (report notes, a note at an IP address) is saved to the site you leave. Report notes were lost before when the site changed while they were open. If saving fails, the question says why and offers **Try again** or **Switch without saving**.
- A half-filled form for a vendor login or a schedule is not saved by the switch: it stays open with its own site.
- A scan that finishes after you moved to another site no longer pulls the app back: it is saved in its own site and the status line says so.
- Device, port and cable windows close when the site changes, they belong to the site you left.
- For new code: clicks use `AppState.SwitchSiteAsync(site)` or `OpenScanAsync(scan)`, never `SelectSite`; text that is saved with a delay handles `AppState.SavingEdits`; new windows get `<v:SiteSwitcher />`. Tested headless on Linux with made-up sites, not on real Windows.

## New in GUI 0.64.0: click a tile or number to open its page

- **Dashboard**: every tile, number and line opens the page it is about. Offline opens Devices with the offline list, a severity bar opens Security with only that level, new / went offline open Changes with that filter, a site card opens that site, an alert opens its device (an offline one is marked in the offline list).
- The tiles add up all sites, the pages show one. A click opens the active site if it has a part in the number, else the site with the largest part. The tooltip lists the sites and names the one that opens.
- **Overview**: same for its tiles. A device type opens Devices with that filter, a subnet opens IP addresses, a VLAN opens Topology with that VLAN highlighted.
- For new UI: `c:Click.Command` makes a tile or card clickable (Controls/Click.cs), `Button.hit` is one line in it, `AppState.Show(page, what, value)` opens a page on one thing.

## New in GUI 0.63.0 / engine 1.0.18: what every device is

- **Device types are worked out again whenever a scan is opened**, so old scans profit too. Evidence, strongest first: what you said, the model, how the device asks for its address (DHCP class such as `android-dhcp-14`, `MSFT 5.0`, `HP LaserJet`), its name, your comment at its DHCP lease on the router, open ports, the maker of the network card. Details show it under **Identified by**. A type with a **?** is a guess.
- **Finer types**: Outdoor AP / antenna, Wi-Fi AP, Camera, Recorder (NVR), Smart TV, TV box, Game console, VPN peer. MikroTik, Ubiquiti and Cambium models are told apart (outdoor, indoor, switch, router). A MikroTik Wi-Fi router whose cable is in its own LAN bridge is shown as an AP.
- **Set the type yourself**: right-click a device, **This is a…**, or **Not right? Set the type** in the details. Kept per site in `device_types.json` (by MAC address), for old and new scans, the rack and site exports. "Let NetRecon decide again" removes it.
- **Sites read through their router**: the router now scans each network only on its own interface (`/tool/ip-scan interface=`). Before, the provider's router could answer for every free address (proxy ARP) and hundreds of devices appeared that don't exist. In old scans these addresses are left out (20 or more addresses with one MAC and no other sign of a device), and the page says how many. They also leave the rack (a backup is kept), alerts, uptime and changes without raising alerts.
- **Deep scan** no longer goes into private networks of the internet provider, recognised by a route over a public address. If you do need such a network (another office behind a public address), type its range on the Scan page. In old scans these devices are left out.
- In a small window the type gets a line of its own under the address.
- About 9,500 newer network card makers added in the app.
- Code: `Models/DeviceIdentity.cs`, `Models/RouterFacts.cs`, `Services/DeviceTypeStore.cs`; engine `drop_foreign()` in main.cpp. Tested headless on Linux and the engine under wine, not on real Windows.

## New in GUI 0.62.0: Snap to rack, Fit view, unrecognised devices

- **Racks no longer overlap.** With several racks side by side each one got too narrow, and devices and ports ran into the next rack. A rack now never gets narrower than its faceplates need; the view scrolls sideways instead.
- **Snap to rack** lines the devices up from the top without gaps, fills the racks one after the other, closes empty ones and turns on Fit view. The order and the cables stay, and patch panels stay above their switch. Racks with a name of your own keep their devices. Ctrl+Z puts everything back. The ▾ menu has **Snap after every add and remove** (off at first) and **Close gaps only**.
- **Fit view** resizes racks and devices to the visible area, from the first unit to the last. Low units show name and address on one line. When the text would get too small to read (many racks, 42U in a small window), the view scrolls.
- **Scan & Populate** aligns the devices when it added any (can be switched off in its ▾ menu).
- **Unrecognised devices stay out of the rack.** Unrecognised = kind Unknown, or a "switch" of which only an address and the maker of the network card are known, also when it is left over from an old scan. **Show unrecognised (n)** puts them in racks of their own, **Hide unrecognised** takes them out again. Always shown: devices with a cable, a set model, live data, dragged in by hand, or marked "I know this device, keep it" (right-click).
- In a narrow window the rack keeps at least 220 px of height; the right column scrolls.
- Code: `Controls/RackZoom.cs`, `RackSnapViewModel.cs`, `RackUnknownViewModel.cs`; `_hidden` (was `_hiddenVirtual`) holds VMs and unrecognised devices. Tested headless with sample sites (up to 473 devices), not on real Windows.

## New in GUI 0.61.0 / engine 1.0.17: loading bar with percentage

- The moving bar is now a **loading bar with a percentage** on Rack / Ports (Read config, Identify socket, Scan & Populate), Scan, Security rescan, Vendor logins, device audit, Monitoring and Schedule.
- **MikroTik login**: counts the tables read from the router. On a remote site the router then scans its own networks; the bar follows them by time (each has a fixed length) and names the network, for example "network 2 of 3".
- **Scan from this PC**: the engine reports the addresses, ports and devices it has done per phase. The share of each phase is an estimate, so some parts go faster than others. The bar never runs backwards.
- Several logins share the bar equally. UniFi, Omada, Aruba and Meraki give no steps: with one such login the bar only moves, without a number. The same goes for a custom engine older than 1.0.17.
- Engine: `NETRECON_PROGRESS=1` prints `@progress <0-100>` lines. Without it the output is unchanged.
- Code: `Services/ProgressState.cs` (ScanStep, ProgressState), `Views/ScanProgress.axaml`. A new long read takes an `Action<ScanStep>?` and calls it.

## New in GUI 0.60.0 / engine 1.0.16: device types

- **The maker of the network card no longer makes a device a switch.** Cisco, HP, Ubiquiti and others also build cameras, phones and access points. With no other sign the type is now **Unknown**.
- **Cameras**: RTSP (554, 8554), Dahua port 37777, DVR port 34567, ONVIF (UDP 3702), Hikvision SADP (UDP 37020), model names in SNMP, web and RTSP answers.
- **IP phones**: SIP (5060 / 5061 and a SIP OPTIONS question, which does not ring), Cisco phone names and descriptions, the LLDP / CDP phone capability.
- **Access points**: model names and descriptions, the LLDP access point capability. CAPWAP is not probed: access points don't answer on it, only their controllers do.
- **Switches**: bridge with 4 or more ports, spanning tree and layer 2 in SNMP, MAC addresses on several ports, LLDP / CDP bridge capability, switch models. LLDP and CDP tables read from a switch also type the devices plugged into it.
- **Remote sites** (read through the router) have no port, web or SNMP data. There the type comes from names, models, LLDP / CDP and the name of the network ("bridge_104_videonadzor" = cameras).
- **Saved scans** are corrected when they are opened. Devices that got into a rack as guessed switches are listed in a box above the rack: take them out (backup + undo) or keep them. Hand-picked models and cabled devices are left alone.
- When 5 or more addresses answer with the same MAC address, the device's type reasons and that box say so: it is probably one device answering for all of them.
- Rack devices has **Camera**, **Phone** and **Unknown** filters. Unknown devices are not put in the rack by Scan & Populate; drag them in, or Set model.
- Code: `engine/src/analyze.cpp`, `role_probe` in `winnet.cpp`, `Models/DeviceTyping.cs`, `RackGuessedViewModel.cs`. Tested under wine and headless with simulated devices, not on real Windows or real cameras.

## New in GUI 0.59.0: Fix Issues

- **Fix Issues** next to the plan check (and on Network plan > Check & test) applies the "How to fix" of the problems that have one clear answer, then shows what was fixed and what is left.
- It changes the rack and the plan in NetRecon only. **No real switch or router is changed.** Check the result before you use the exported configuration.
- **Untagged / native VLAN mismatch**: the end that is configured counts, the other end gets the same VLAN. If its management address came in over that cable, it moves to the VLAN too. With both ends configured, the direction that leaves fewer problems is used.
- **WAN port without a cable**: goes to a free LAN port of an internet box that fits, or to a new box set up like the WAN (DHCP, PPPoE or static). The type of a new box is a guess. The "no internet" errors of the VLANs go away with it. A router whose WAN address is in another router's VLAN, or whose WAN port has a suggested cable, is left to you.
- Also: VLAN tagged on one end only, VLAN used by a port but missing in the list, NAT off on the WAN.
- **Devices without a cable** are connected only where the scan is sure: a switch port on which that device was the only one seen. All others are counted under "Left for you".
- Every fix is tried first and taken back if it causes another error. All fixes together are one undo step (Ctrl+Z or **Undo fixes**).
- Code: `Models/PlanFixer.cs`, `RackPlanFixViewModel.cs`; `PlanIssue.Code` marks what can be fixed. Engine unchanged (1.0.15). Tested headless with made-up racks up to 504 devices, not on real Windows.

## New in GUI 0.58.0: Search everything (Ctrl+K)

- **Search box** in the top bar. **Ctrl+K** jumps to it from any page, and from the rack, device and port windows. Results drop down in groups, best match first. Arrow keys choose, **Enter** opens, **Esc** closes. With nothing typed it lists the pages.
- **Devices**: name, IP, MAC in any style (`48:a9:8a…`, `48-a9-8a…`, `48a9.8a…`), vendor, model, firmware version, CVE number. Also the devices of the other sites, from their newest scan; opening one switches to that site.
- **Ports**: switch and router ports by name, wall socket, cable label, comment or connected device (opens Rack / Ports and blinks the port), and open TCP ports (`443` lists the devices that have it open).
- **Configs**: saved backups by device, date or file name, and the text of the newest backup of each device. A line opens the file at that line. Only the open site. Passwords, keys and SNMP communities are shown as ••• and can't be searched; this knows the usual RouterOS and Cisco-style commands, so an unusual one could still show.
- **Alerts** of every site (dismissed ones too), **Settings** and scan options, **Pages** and **Sites**. Notes on the IP addresses page are not searched yet, use Find there.
- Several words all have to match, in any order: `core-sw ether5`. Accents don't matter: `skladiste` finds `skladište`.
- Devices page: `port:443` in its search box lists only devices with exactly that port open.
- Nothing is scanned or contacted by a search.
- Code: `Models/GlobalSearch.cs` (matching, masking), `Services/SearchIndex.cs` (files, list of settings: add new options there), `SearchViewModel`, `MainWindow`, `Controls/Spotlight.cs`. Tested headless with made-up sites up to 3,000 devices, not on a real Windows PC.

## New in GUI 0.57.0: Syslog receiver

- New page **Syslog**. **Start** listens on UDP 514 (or another port) for messages from routers, switches, access points and servers. It is off until you start it, runs only while NetRecon is open, and then comes back on by itself at the next start of the app.
- **Live list**, newest first, with filters for device, severity ("Errors and worse" ...) and search. Every word must occur; `"two words"` keeps a phrase together, `-word` leaves messages out. The list waits while you scroll down or press Pause; receiving goes on. Click a message to read it in full.
- **Saved per site** in `<site>\syslog\2026-12-26.log`, tab separated, opens in Notepad or Excel. The day list on the page searches those files. Live view: newest 20,000 messages of the site; 5,000 matches are shown.
- **Which site**: the one picked under "Save to site". A sender whose address is only in the networks (newest scan or saved login) of exactly one other site is saved there. If the picked site was never scanned, everything goes to it.
- **Keep logs**: 90 days by default. Older day files of all sites are deleted when the receiver starts and at midnight; "Forever" turns that off. One day of one site stops at 200 MB, and the page says so.
- **Set up devices** shows the commands for MikroTik, Cisco, HP / Aruba, Aruba CX and UniFi with this PC's address filled in, and a button that adds the Windows Firewall rule (asks for administrator rights). If NetRecon was blocked when Windows asked about it earlier, that block wins: delete the NetRecon entry under Windows Defender Firewall > Inbound Rules.
- Reads RFC 3164, RFC 5424, Cisco (`%LINK-3-UPDOWN`), MikroTik (default and syslog format; without a priority the level comes from the topics) and CEF. Times are this PC's; the device's own clock is kept in its column.
- Not part of **Export site**: logs are large and name users and addresses. Copy the `syslog` folder if you need them.
- Syslog over UDP is neither encrypted nor signed: anybody on the network can send a false message. IPv4 and UDP only, no TCP / TLS.
- Code: `Models/SyslogMessage.cs` (parser, filter), `Services/SyslogService.cs`, `SyslogViewModel`, `SyslogView`. Tested headless on Linux with simulated devices, including 40,000 messages in under a second. Not tested with a real router or the Windows Firewall button.

## New in GUI 0.56.0: Cable documentation and cable schedule

- Every cable in the rack can carry a **label**, **type** (Cat5e to Cat8, fiber OS2 / OM3 / OM4, DAC, AOC, coax, ...), **colour**, **length**, **patch panel port** and **notes**. Right-click a cable, or a port with a cable, and pick **Cable details**. The hover card and the port window show them too.
- **Cable schedule**: a new tab on Rack / Ports and a button above the rack that opens it in its own window. All cables in a table with filter and totals. Click a row to edit it (the cable and its ports light up in the rack), or tick several to set type, colour, length or notes for all of them.
- **Number unlabelled** gives cables without a label the next free number (C-001, C-002, ...). A label used twice gives a warning.
- **Patch panel port** fills itself in when an end of the cable is on a patch panel in the rack. Type your own when the panel is not in the rack.
- Length is in metres; `50 cm` and `10 ft` are converted.
- **Print / PDF** (A4 landscape, with totals per type), **Excel** and **CSV** write the listed cables to `<site>\reports\<site>_cables_<time>`. The filter applies to the export. The rack's own Print / PDF has a cable details table.
- "Cable colour: my picks" is now **Cable colour: real cable**: the documented colour, else the colour picked before.
- Suggested (dashed) cables are not listed until they are kept. Cables of hidden VMs are not listed.
- The details are saved with the cable in `netrecon_rack_layout.json` and in saved site / plan files. Deleting or unplugging a cable deletes them. Clear cables and Empty rack keep a backup of the rack first (`netrecon_rack_layout.before-clear-*.json`).
- An older NetRecon opens these files, but drops the cable details when it saves the rack.
- Every edit of the cable details can be undone with Ctrl+Z (0.47.0).
- Engine unchanged (1.0.15). Tested on a headless build with a made-up rack, not on real Windows.

## New in GUI 0.55.0: Changes (timeline)

- New page **Changes**: everything that changed at the site, newest first, grouped by the scan, device login or config backup that showed it. It is filled from the scans that are already saved.
- **What it lists**: new device, went offline, back online, IP changed, port up / down (link), service ports opened / closed, config changed, security finding new / gone / different level, security score (3 points or more).
- **Filters**: device, type of change, date range (presets or own from / to dates), and a search over names, IPs, MACs and text.
- Every line says since when: the change happened between the two readings that were compared.
- **Port up / down** comes from device logins (MikroTik, UniFi, Omada, Cisco ...), because a scan does not see link state. It starts with the first login read after this version (the last saved read is the starting point). SNMP-only switches have no link state.
- **Config changed** compares each config backup with the one before it and names the parts that changed, never the lines, because those can hold passwords. **Show the difference** opens the comparison on Config backup.
- **Not counted as a change**: a network that was not scanned, a stopped scan, passive scans, scans without audit, VPN peers, this PC. Service ports and findings are only compared between scans of the same depth, findings also only with the same engine version. Scans stopped before this version are not marked, so devices missing in them show as offline.
- Files per site: `change_log.json` (each scan is compared once, so the history stays when old scans are deleted) and `port_links.json`.
- Code: `Models/ChangeLog.cs`, `Models/PortLinks.cs`, `Services/ChangeLogService.cs`, `ChangesViewModel`. Tested headless with made-up scans, not on real Windows or real devices.

## New in GUI 0.53.0: Client Report

- **Reports > Client Report (PDF)** makes a report to hand to the customer: cover with your logo, client name and date, executive summary with score and issue counts, network overview, network map, device inventory, security findings, recommendations in order of urgency, and your contact details. A4, saved in the site's `reports` folder like the other reports.
- **Settings > Company details for client reports**: logo (PNG or JPG, copied to `%APPDATA%\NetRecon\brand_logo.png`), company name, contact person, email, phone, website, address and a color. Empty fields are left out. A white logo gets a dark background.
- It uses the scan, the earlier scan and the lowest level picked on the left of the Reports page. The client name starts as the site name and can be changed for the cover.
- The same finding on several devices is one numbered issue with the list of devices, so the counts are lower than on the Security page. What to do is one plain sentence per issue; tick **Add the technical steps** for the commands and menu paths.
- **The PC that made the scan and its VPN peers are left out** (inventory, map and findings), because they are usually the technician's. Tick **Include this PC and its VPN peers** to list them. The score is the one of the scan and still counts them.
- Progress since the earlier scan is only mentioned when both scans have the same depth and a security check.
- **Map**: drawn as vectors, arranged as on the Topology page. If the device names would be too small to read, it shows the network equipment only, with the number of devices on each.
- Remediation notes go in only when ticked ("Work already done"). The Wi-Fi review, device re-audits and the firmware vulnerability list are not part of it. Scheduled scans don't send it.
- Fixed in the technical PDF: some lines ran a little over the right margin.
- Code: `Services/ClientReportBuilder.cs` (content), `ClientReportPdf.cs` (pages), `ClientAdvice.cs` (one sentence per engine rule: add new rules there), `Branding.cs`, `Controls/SkiaMapCanvas.cs`.
- Tested on a headless build with made-up sites of 14 to 441 devices, not on real Windows.

## New in GUI 0.52.0: Export and import a site

- **Sites > Export site** saves one site as a single `.nrsite` file: rack and network plan, map, scans, device audits, config backups, alerts, favorites, IP address notes, monitoring history, bandwidth history, uptime, socket map, saved device data, notes, reports, rack images and extra ranges. **Import site** opens it on another PC.
- **Without passwords by default.** Vendor logins go along without user name and password. SNMP communities other than `public` / `private`, PPPoE passwords and similar fields are blanked in scans and device data. Config backups: only MikroTik ones made without passwords, with SNMP communities and `password=` values in scripts replaced by `REMOVED`. All others (Cisco, HP, D-Link, files added by hand, MikroTik with passwords) are left out and counted.
- **Include logins and passwords** adds the site's own logins and all config backups in original form, encrypted with a password you choose (AES-256-GCM, PBKDF2 with 600,000 rounds). The colleague can also import such a file without the password and gets the rest. Logins shared by all sites never go out with their password.
- Not checked for passwords: notes, reports, device names and comments typed by hand. The file describes the customer's network, so treat it as confidential.
- **Import** shows what is in the file first. The name can be changed. If the site exists, missing scans, configs and reports are added and your rack, map, notes, alerts and favorites stay; with the tick box those of the file are used and yours are kept in `<site>\before-import-<time>`.
- Never exported: packet captures, schedules, email settings, other files put into the site folder. `.nrsite` is not the rack's `.netsite` file (Save as on the Rack page), which holds only the rack and plan.
- Imported files are treated as untrusted: only file names NetRecon itself uses are written, only inside the site folder.
- The notes on the Reports page are now saved when you leave the page. Before, they were only saved when a report was made.
- **For new features:** a new file in the site folder must be added to `StateFiles` / `PartOf` in `Services/SiteArchive.cs`, or it is not exported. A field with a password in it must match `SecretKey`.
- Code: `Services/SiteArchive.cs`, `ViewModels/SitesShareViewModel.cs`. Tested headless on Linux with made-up sites (export, import, merge, wrong password, tampered file), not on a real Windows PC.

## New in GUI 0.50.0: Uptime per device

- **Devices** has an **UPTIME** column. The list above it on the right picks the period: 7, 30 or 90 days, today included. The device details show all three, one bar per day (hover a bar for the day), and since when the device has answered every scan.
- **Offline since an earlier scan** below the list opens the devices of the last 90 days that the newest scan did not find, with last seen and uptime.
- **How it is counted**: NetRecon only knows what a scan saw. Each scan counts for the time half way to the scan before and after it, at most 12 hours each way. Time without scans is left out, and the details say how much of the period is known. One scan a day covers everything; with Monitoring every hour an outage is known to about half an hour either way. An outage between two scans is not seen.
- 100% means the device never missed a scan; numbers are rounded down. Below 99% is yellow and below 95% red, only for gear that should always run (routers, switches, APs, servers, NAS, cameras, printers ...). A PC or phone that sleeps counts as offline.
- **Not counted as offline**: stopped scans, passive-only scans, a failed router login, networks the scan did not cover, a scan in which nobody in the network answered. Remote reads and scans from this PC never mark each other's devices offline. This PC and VPN peers have no uptime.
- Devices are followed by MAC address. A phone with a random address per network is a new device when it changes it.
- Saved per site in `<site>\uptime.json`, 90 days. The first time, it is worked out from the scans of the last 90 days already on disk; if one of those was stopped early, the devices missing in it count as offline at that time. Deleting the file works it out again.
- In a small window the Devices list drops the vendor and ports columns, so the names stay readable. Both are in the details and the hover card.
- Tested headless with simulated scans, not on real Windows or a real network.

## New in GUI 0.49.0: bandwidth history and trends

- **Tools > Bandwidth history**. Pick this PC, a MikroTik login or an SNMP device and press **Record** (or **Record history** on the Port traffic tab). NetRecon then reads the port counters about once a minute (every 20 seconds with old 32-bit counters) in the background, for every site that has recorded devices, not only the one selected.
- Records only while NetRecon is open and the PC is awake. Time in between is a gap in the chart, never a zero or a peak.
- **Day / Week / Month**: the last 24 hours, 7 days or 30 days, with arrows to go back. The chart has one point per 5 minutes, 30 minutes or 2 hours, as average or as the highest minute. Per port: total in / out, peak, average, the rate that 95% of the time was not exceeded, and how much of the period was recorded.
- **Trend** compares the average rate with the period before. It stays empty until at least half of both periods was recorded.
- **Right network check**: a device with a private address is only read while this PC is on the site's network (same check as Schedule), so logins and communities are not sent to another customer's device with the same address. The site needs one scan first. **Record anyway** turns the check off for a site reached over a VPN.
- A refused router login is not tried again until that login is changed. A device that does not answer is tried again after 1, 2, 4 and 8 minutes, then every 10.
- Pause with the switch (keeps the history). **Delete** removes the recording and its files. With two NetRecon windows open only one records.
- Files: `<site>\traffic\<device>\yyyy-MM.nrt`, one per month, append-only binary with checksums (format described in `Services/Tools/TrafficHistory.cs`). A 48-port switch with 20 busy ports needs about 3.5 MB per month; an idle port costs one byte per 5 minutes. Kept for 13 months, older files are deleted.
- Ports are recognised by name, so an SNMP switch that renumbers its interfaces after a reboot keeps its history. A renamed port starts a new one.
- UniFi, Omada, Aruba and Meraki logins are not read for this: use SNMP on those devices. Engine unchanged (1.0.15).
- Tested on a headless build with simulated counters, a local SNMP agent and this PC's own network card. Not on real Windows, a real router or over days.

## New in GUI 0.48.0: IP addresses

- New page **IP addresses**: all subnets of the site, each with a bar of its address space, and a map with one cell per address. Large subnets are shown 256 addresses at a time.
- **Used** = answered in the scan on screen, or an address of a router you have a login for. **Held** = no answer, but leased or reserved on the MikroTik, in its ARP table, or used by a device in the last 30 days. **Free** = nothing known. A switched-off device that was never seen counts as free.
- Free addresses are counted only when the scan asked the whole subnet. For passive scans, subnets known only from a router login, VPN ranges and subnets over 4,096 addresses the page says why it can't tell.
- **Conflicts** (red): one IP answered by two MAC addresses. **Check** (yellow): the answer looks like proxy-ARP or one device with several ports, a device uses an address leased or reserved for another one, a fixed address inside the DHCP range, two DHCP servers in one subnet. Each comes with a fix. VRRP / HSRP / CARP addresses are ignored.
- The lease checks need a MikroTik login. Leases are compared only when the router was read within 30 minutes of the scan, static reservations always.
- **DHCP ranges** come from the MikroTik (pools including next-pool), UniFi and Omada logins; read UniFi and Omada once more after the update. For other routers type the range on the page. It only marks the map, nothing is changed on the router.
- **Notes** per address, saved while you type in `<site>\ip_notes.json` together with typed ranges. They follow the address, not the device. An address with a note is not offered as **Next free outside DHCP**.
- **Find** searches IP, name, MAC, vendor, type and notes in all subnets; Enter jumps to the next hit.
- Code: `Models/Ipam.cs` (logic), `Services/IpamService.cs`, `Services/IpNotes.cs`, `Controls/IpMap.cs`, `IpamViewModel`. Tested headless with made-up scans and a made-up router read, not on real Windows, a real router, or a real UniFi / Omada controller.

## New in GUI 0.47.0: Undo and redo in the rack

- **Ctrl+Z** takes back the last change of the rack, **Ctrl+Y** or **Ctrl+Shift+Z** does it again. The two arrows left of **+ Add model** do the same; hover one to see what it will take back, for example "Undo: connect RB3011 ether2 to SW-1 Port 1". The pop-out rack has them too, and the keys also work in the device and port windows.
- Covers everything saved with the rack: devices (add, remove, move, rename, model, height, port count), cables (draw, re-plug, unplug, colour, shape, clear all), racks and rack size, showing VMs, and the network plan (VLANs, port VLANs, IPs, hosts, PoE, WAN and internet settings). **Load…**, **Scan & Populate**, **Read config** and **Empty rack** can be undone too. Read config for several logins is one step per login.
- Up to 100 steps per site, until another site is opened or the program closes. A new scan, or going to another page and back, keeps them. Typing in one field is one step.
- Not steps: the Suggested tick, the cable colour mode, filters, and "Keep all" for devices that don't belong to the site. Undo changes only the rack in NetRecon, never a real device.
- In a text box Ctrl+Z undoes the typing there; click the rack first to undo the rack.
- Code: `Models/RackHistory.cs`, `ViewModels/RackUndoViewModel.cs`. Every rack change that ends in `Save()` is recorded by itself. Tested headless with simulated mouse and key input on made-up sites and a made-up login result, not on real Windows.

## New in GUI 0.46.0: Favorites

- **Star** in front of every device on the **Devices** page (also in the right-click menu and in the details). Starred devices form a **Favorites** group at the top of the list, whatever the grouping. The type list has a **Favorites** entry that shows only them.
- The **Dashboard** gets a Favorites tile with the starred devices of all sites and their state at the site's last scan, offline ones first with the time they were last seen. Click one to open it in its site, click its star to remove it. The tile is hidden while nothing is starred.
- Saved per site in `<site>\favorites.json`. A device is recognised by its MAC, so it stays a favorite when its IP changes. Without a MAC (VPN peers, routed networks) the IP decides.
- Offline here means "not in the newest scan"; nothing is pinged. A favorite that the shown scan doesn't have is named under the device list.
- Code: `Services/FavoriteService.cs`, `DashboardService.ReadFavorites`, `DevicesViewModel`. Tested headless with made-up sites, not on a real Windows PC.

## New in GUI 0.45.0: Wake-on-LAN

- **Devices**: a **Wake** button in the details and **Wake (Wake-on-LAN)** in the right-click menu send a magic packet to the device's MAC address. The details then say when it was sent and where to.
- **Broadcast**: 255.255.255.255 out of every LAN adapter of this PC (VPN adapters are left out). Reaches devices in the same network.
- **Directed**: the broadcast address of the device's own network, for example 192.168.1.255. The network size comes from this PC's adapter, else from the scan, else /24 is assumed and the app says so. It can cross a router, but only if that router allows directed broadcasts; most block them. The app warns when this PC is not in the device's network.
- **Wake** sends both kinds, the menu also has each one alone. Each goes to UDP ports 9 and 7, three times.
- Devices don't answer a wake packet: use Ping after a minute. Wake-on-LAN must be on in the device's BIOS and network card settings.
- Greyed out for this PC and for devices without a known MAC. Not sent for a site set to Remote site.
- Tested headless on Linux with the packets captured on a second network namespace, not on real Windows and not with a real sleeping PC.

## New in GUI 0.44.0: Config backup and compare

- New page **Config backup**: every saved login of the site that leads to a device with a text config. **Back up config** logs in once and saves the whole config; **Back up all** does the site. The same button is on Vendor logins and in the Devices details (when the device has a saved login).
- Files: `<site>\configs\<device>_2026-12-26_104500.rsc` (MikroTik) or `.cfg` (others), plus `index.json`, which remembers the login each file came from. Files copied in by hand are listed too. Nothing is deleted automatically.
- **MikroTik** is read with `/export` over SSH: IP > Services > ssh must be on and the user needs the `ssh` and `read` policies. The SSH port can be set per login. Passwords and keys are left out unless **Include passwords and keys** is ticked; then they are readable text in the file. RouterOS never exports its user accounts and certificates.
- **Read through the API instead of SSH** is for routers with SSH off. The API can't return an export, so the router writes a temporary file, which is read and deleted right after. The user needs `write`, `ftp` and `sensitive`. It is off by default because it writes to the router.
- **Cisco, HP / Aruba, D-Link, other SSH**: `show running-config` or the vendor's own command. On Cisco the user needs privilege 15. These configs usually hold password hashes and SNMP communities.
- Only a complete answer is saved. If the connection drops or the router interrupts the export, you get an error and no file.
- **History**: date, file and what changed since the backup before it. Click one to see that change.
- **Compare** any two backups side by side or unified, with the changed words marked. Moved time stamps are ignored and wrapped RouterOS lines are joined. **Only changes** hides the rest; **Copy as text** gives a diff for a ticket.
- UniFi, Omada and Meraki have no text config per device: use the controller's own backup.
- Fixed: reading a Cisco / D-Link / HP / other SSH login could hang forever at the end, when the device closed the session at the same moment.
- New library: DiffPlex 1.9.0.
- Tested with a simulated MikroTik (SSH and API) and a simulated Cisco switch on a headless build, not on a real device or real Windows.

## New in GUI 0.43.0: Better network map

- **Force-directed layout**, now also for "Cables & ports view": every switch with its devices around it, same VLAN side by side, the internet at the top. The same scan always gives the same picture. The old arrangement is still there as **Tree (top-down)**.
- **Drag** a device to move it, hold **Shift** to take along everything behind it. Positions are saved per site in `<site>\netrecon_topology_layout.json`, separately for each view and arrangement. After a new scan everything stays where you put it: a device with a new IP is found by its MAC, a switched-off one keeps its place, a new one gets a free spot next to its switch. **Auto-layout** starts over, **Undo** (Ctrl+Z) takes back moves and auto-layouts.
- **Zoom and pan**: buttons on the map (+, −, 100%, fit all, centre on the selected device), mouse wheel, drag the background, keys + − 0 and arrows. Refreshing keeps the view.
- **Icons** for firewall, hypervisor, Mac, IP phone, NVR, TV / media, smart device, UPS and subnet are new, next to router, switch, AP, server, NAS, PC, phone, printer and camera. The legend below the map counts them.
- **Port and speed on each cable**: `ether5 · 1G` is the speed the device reported for that link (MikroTik, UniFi, Omada, Aruba, Meraki, Cisco logins; for MikroTik press Read / Refresh once with this version). `ether5 · ≤1G` is only the most the port can do, from the model or the port name. No speed means it is not known. Labels without room are hidden until you zoom in.
- The map now also uses the saved data of the vendor logins, and names ports from cables drawn on the Rack page.
- **Export**: whole map as PNG (at least 3840 pixels wide unless the map is huge) or SVG, on a light or dark background, with title and legend. It keeps the VLAN highlight and the Port names / Speed switches.
- Tested with simulated networks of 35 to 1,035 devices on a headless build, not on real Windows or a real router.

## New in GUI 0.42.0 / engine 1.0.15: SNMP v3

- **Vendor logins > SNMP v3** saves a user with auth protocol (SHA, MD5, SHA-256, SHA-512 or none), auth password, privacy protocol (AES-128, DES or none) and privacy password. Both passwords are stored like the other ones (encrypted for your Windows user). A new login belongs to the current site; pick All sites if every customer uses the same user.
- **Save & test** with a device address logs in to that one device and says what is wrong: unknown username, wrong auth password, or no answer (usually the privacy password).
- **Every scan** of the site uses it: Scan, Scan & Populate, Monitoring, scheduled scans, the security rescan and the single-device audit. The first question carries no login, so only devices that speak v3 see the username. A device that takes the v3 login has its MAC / VLAN / LLDP tables and its firmware version read over v3. The v2c communities are still asked, because an open "public" is an audit finding.
- **Tools > Port traffic** tries the v3 logins first, then the communities. The status line says which one was used and whether it was encrypted. A community typed by hand is used alone.
- The scan engine gets the passwords through its environment (`NETRECON_SNMPV3`, see `--help`), not the command line, so they are not in the log or the process list. A custom engine older than 1.0.15 ignores them.
- Cisco MAC tables per VLAN are asked with the context `vlan-N`; the switch must allow it (`snmp-server group ... context vlan- match prefix`).
- Fixed: Port traffic over SNMP did not recover after a device stopped answering for a moment, although it said it was trying again.
- Not supported: AES-192 / AES-256 privacy, and v3 for remote sites (those are read through the router).
- Tested with a real SNMP agent (net-snmp) in all protocol combinations, the engine under Wine. Not on a real switch or Windows.

## New in GUI 0.41.0: scheduled scans with email reports

- New page **Schedule**. Each schedule has a site, a depth (quick / standard / deep), and a time: every N hours, every day, or on chosen weekdays. A site can have several. Switch on / off, **Run now**, edit, delete.
- Runs only while NetRecon is open and the PC is awake. A missed run starts about a minute after NetRecon or the PC is back (can be turned off per schedule). One scan at a time: a due run waits, and the other scan buttons say so while one is running. With two NetRecon windows open only one runs the schedules.
- **Right network check**: a run is skipped when this PC is not on the site's network (subnet, gateway address and gateway MAC of the newest scan made from a PC), so a laptop at customer B never saves B's devices under A. A site needs one scan by hand first. Turn the check off only for a site reached over a VPN.
- Remote sites are read through their router login as usual, never by a local scan. A refused router login turns the schedule off.
- **Report** after each scan, summary or full, as PDF / Excel / Word / text in `<site>\reports\`. It is compared with the newest earlier scan of the same depth. Remediation notes and the Wi-Fi review are left out, because these reports leave without anyone reading them first.
- A scheduled scan raises alerts (0.39.0) like any other new scan.
- **Email** (Settings, *Email reports (SMTP)*): server, port, STARTTLS / SSL / none, login, sender, default recipients, test email. Each schedule can have its own recipients and send always or only when something changed. The password is encrypted for the Windows user. If STARTTLS is chosen and not offered, nothing is sent. A refused login is not tried again until the settings are saved.
- **Past runs**: result, score, changes, email status, links to the report and scan, **Send again** when the email failed. The left menu shows a badge for runs with a problem. Failed scans are only shown there, no email is sent about them. The last 500 are kept in `%APPDATA%\NetRecon\schedule_runs.json`.
- Old scans and reports are not deleted automatically.
- Microsoft 365 mailboxes stop accepting password logins over SMTP from the end of January 2027 (sign-in with OAuth is not built in).
- New library: MailKit 5.2.0. Engine unchanged (1.0.14).
- Tested on a headless build with a simulated engine and local test mail servers; the exe was started under Wine, where it ran a missed schedule. Not tested on real Windows or with a real mail provider.

## New in GUI 0.40.0: Firmware versions and known vulnerabilities

- **Devices** has a **Firmware** column. A coloured version with a warning sign has known vulnerabilities; the details panel lists them with the CVE number, what is affected and the version that fixes it, and which version to update to. Search for `vulnerable firmware`, a version or a CVE number to list the devices.
- **Device config window** in the rack: new rows Firmware and Vulnerable.
- Where the version comes from: vendor logins (MikroTik `/system/resource`, UniFi, Omada, Aruba, Meraki, SSH switches), SNMP, LLDP / CDP, the MikroTik FTP and Telnet greeting, the neighbour list of a MikroTik that was read, and the Discover page. The newest reading wins; source and time are shown. After an update, scan or read the login again.
- Engine 1.0.14: RouterOS does not put its version in the SNMP description, so devices that answer SNMP get a second question for it (RouterOS version, or the software revision of the first unit). About 1.5 s more per scan.
- SSH greetings: RouterOS and most switches send no version there. For other devices the version of the SSH server program or the Debian release is shown in grey, when nothing better is known. It is never checked for vulnerabilities.
- The list (`Models/Firmware.cs`, 26.12.2026) covers **RouterOS only**, from MikroTik's advisories, branch by branch: not flagged are 6.49.24, 7.24.8 (long-term), 7.25.3 (stable) and newer. It is built in and does not update itself. It judges by version number, not by which services are on.
- Left out: CVE-2026-67280 (the router's own SSH client does not check host keys, fixed in 7.25 only), because it would flag fully updated v6 and 7.24 long-term routers forever.
- The TYPE column is hidden when the window is small.
- The security score, the Security page and the reports do not use the list.
- Tested on a headless build with a sample site; the engine under Wine against simulated SNMP agents. Not tested on a real router, switch or Windows.

## New in GUI 0.39.0: Alerts

- **Bell** in the top bar with the number of unread alerts, coloured by the worst one. It counts every site; hover for the split. A click opens the new **Alerts** page.
- **Alerts page**: newest first, with severity, time and details. **Acknowledge** marks an alert as read, **Dismiss** takes it off the list (still there under the filter Dismissed, with Restore). Filters by state, kind and severity.
- Alerts are raised when a new scan finishes: Scan page, Security rescan, Scan & Populate, Monitoring and remote reads. NetRecon does not watch between scans, so turn on Monitoring for regular checks. Opening an old scan raises nothing.
- **Offline**: high for routers, switches, access points, firewalls, servers, NAS and UPS; medium for printers, cameras, VoIP, IoT and Linux hosts; low for PCs, phones and the rest. More than 3 of the low ones in one scan become one alert, and so does a network that is mostly gone. The alert then shows when the device came back.
- **New device**: never seen at the site before. A laptop that returns is not new. A network scanned for the first time gives one alert with the list.
- **Security**: a finding appears or changes its level, or the worst level of a device or of the network goes down (green, IMPROVED). The engine gives most findings a fixed level, so in practice the level of a device changes because findings come and go. Quick, standard and deep scans are each compared with the last one of the same depth. The first audit after an engine update is only learned.
- No offline alerts from scans that were stopped, passive-only, or did not cover that network. A routed network that is almost completely missing is taken as "not scanned", so its outage is not reported. VPN peers and the scanning PC never raise alerts.
- Saved per site in `<site>\alerts.json` (up to 500 alerts, plus the known devices). The first scan after the update is compared with the up to 10 newest scans already on disk.
- Tested with simulated scans on a headless build, not on real Windows.

## New in GUI 0.38.0: Light theme and a switch

- The app was dark only. It now has a light theme too. The **sun / moon button** at the top right switches at once, on the page you are on. **Settings > Appearance** has Dark, Light and **Same as Windows**, which follows Windows when it changes. The choice is remembered; dark stays the default and looks as before.
- Every page and window follows the theme, including charts, both topology maps, score gauge, log and device icons. In the light theme the accent colours are darker so they can be read as text on white.
- The rack itself (cabinet, faceplates, cables, its hover cards) is drawn dark in both, like the real hardware, so Print / PDF and Export as Image give the same picture in either theme.
- For developers: XAML colours live in `Styles/Theme.axaml`, one set per theme, and must be used with `DynamicResource`. C# colours live in `Models/Palette.cs`; bind brushes from `Palette.Brush(...)`, they change with the theme.
- Tested on a headless build with a sample scan, every page in both themes. Not tested on real Windows.

## New in GUI 0.37.0: Dashboard start page

- The app opens on **Dashboard**, the first item in the left menu. It sums up every site from the saved scans; nothing is scanned or contacted, and each site shows the date of its last scan.
- **Devices**: online = in the site's newest scan, offline = in one of the 5 scans before it but not in the newest. Tailscale peers reported offline count as offline.
- **Security**: average score, and critical / high / medium / low findings of all sites. Each site counts with its newest scan that has a security audit (Scan & Populate and remote reads have none).
- **Ports up**: from the last MikroTik read, the vendor logins, and switches read with SNMP tables. SNMP tables have no link state, so there a port is up when a device was seen on it. Sites without such data are left out and counted below the number.
- **Alerts**: devices that are new or went offline between the last two scans of a site. A scan from this PC is only compared with another one from this PC, a remote read with a remote read.
- **Links** on each site card switch the app to that site and open Overview, Devices, Security, Rack / Ports or Scan. A click on an alert opens the site's devices.
- Refreshes when you open the page, when a scan finishes and with **Refresh**.
- Tested with made-up sites on a headless build, not on real Windows.

## New in GUI 0.36.0: Export the rack as an image

- **Export as Image** above the rack saves the whole rack as a PNG (double resolution) and an SVG (vector, sharp at any size, text stays text). Both go to `<site>\rack-images\` and the folder opens. Every export gets its own time in the name, so earlier ones stay. With no site selected it asks for a folder.
- The picture shows what the rack shows now: all racks, cable colours, VLAN colours, network filter, and cables or VMs only when they are switched on. Suggested (dashed) cables are left out, as in Print / PDF. The space around the racks is transparent.
- The SVG names the font Inter. Without it installed, another font is used at the same positions.
- Tested on a headless build with a sample rack; the SVG was checked in Chrome. Not tested on real Windows.

## New in GUI 0.34.1: SSH library update

- SSH.NET 2025.0.0 → 2026.0.1, which has no known vulnerabilities (the old one had two high-severity advisories). It is used only by the SSH logins (Cisco, D-Link, HP, other).
- Older switches still work: every key exchange, cipher and MAC the old version offered is still offered. Tested against an OpenSSH server with modern and legacy settings, not on a real switch.

## New in GUI 0.34.0: Tools page (port traffic, ping, traceroute)

- **Port traffic**: pick a device, press Start. Every port shows link speed, In / Out right now, a 2-minute line, total bytes and packets since the device started, and errors. Click a port for its bandwidth chart (2 minutes, 10 minutes or 1 hour; hover for values), peak, load in % of the link and the amount since Start. **Busiest first** sorts by the last 30 seconds, **Virtual ports** adds VLANs, bridges and tunnels.
- Devices: **This PC**, every **MikroTik login** of the site (RouterOS API, one login, read-only), devices that answered **SNMP** in the scan, or any address typed in (SNMP v2c, 64-bit counters with a 32-bit fallback).
- MikroTik ports switched in hardware are read from the port's own counters, because that traffic never reaches the router's CPU.
- It keeps running while you use other pages and stops when you switch site or close the app. Nothing is saved to disk. After a dropped connection it tries again 5 times; a wrong password is never retried. An interruption or a restarted device shows as a hole in the chart.
- **Ping**: once a second until stopped, or 4 / 10 / 100 times, with chart, loss, average, range and jitter. **Traceroute**: hop by hop with three tries and names. Right-click a device, **Traceroute to this device**.
- **Sent from** can be a MikroTik login: the router pings, so you see the path from the site itself. Its user needs the `test` policy. At a Remote site, private addresses are refused from this PC and SNMP is not offered for them.
- Tested with a simulated MikroTik, a real SNMP agent and a small routed test network; Windows traceroute under Wine. Not on a real router, switch or Windows.

## New in GUI 0.33.0: VMs and containers stay out of the rack

- VMs and containers are recognised by their network card address (Proxmox, VMware, Hyper-V, KVM/QEMU, VirtualBox, Xen/LXC, Parallels, Nutanix, Synology VMM, Docker) or by a virtual model name such as MikroTik CHR. Existing scans are recognised too, no new scan needed.
- The rack and its device list show only real hardware. Tick **VMs & containers (n)** above the rack to show them. Those without a slot go into a rack of their own, which disappears again when the box is unticked. The setting is kept per site.
- Nothing is deleted by hiding: slot, cables and plan stay in the rack file. If the slot was used for something else meanwhile, the VM gets another one.
- Wrong guess: right-click the device, **This is a physical device** or **This is a VM / container**. Your choice wins over the scan.
- A virtual router that is the gateway, serves a planned VLAN or was read with a login always stays visible, because the network plan depends on it.
- Devices page: new filter **VMs & containers**.
- Limits: a VM and an LXC container on Proxmox use the same address range, so both show as VM. Containers behind the host's own address (Docker's default bridge) have no address of their own on the network and can't be listed. On a network with a hypervisor, a server with a made-up (locally administered) address is taken for a guest.
- Tested with simulated scans on a headless build, not on real Windows.

## New in GUI 0.32.0: Security rescan and issue lists per level

- **Rescan** button on the Security page. It scans the current site again at the same depth as the scan being shown (quick / standard / deep), always with the security audit, and stays on the page. Progress, time and Stop are shown next to it, then the score before and after. The other scan options (SNMP, extra ranges, adapter, VPN peers) come from the Scan page.
- If the rescan fails or is aborted, the previous result stays. It is not available for a site set to Remote site, or while Monitoring is scanning.
- **Click Critical, High, Medium or Low** to see every issue of that level in one list: all devices, this PC and the network, the same set the tile counts. Ctrl+click adds another level. Click the tile again or "Back to overview" to return. The list has its own search and stays open during a rescan.
- Tested with simulated scans on a headless build, not on real Windows.

## New in GUI 0.31.0: Remote site (login over the public IP)

- **"Remote site (public IP)" switch** on the Vendor logins form and in the rack's MikroTik API box. It turns on by itself when the address is public; set it by hand for a host name.
- While it is on, the site is read **only through that login**. Scan & Populate, Start scan, Read config and Monitoring never scan the network this PC is on. If the login fails, nothing is scanned.
- MikroTik: after reading the configuration the router sweeps its own LANs (`/tool/ip-scan`, about 10 s per network, up to /22). ARP, DHCP leases and neighbours fill in names and types. WAN side, provider neighbours and VPN tunnels are left out. The API user needs the `test` policy for the sweep; without it only the tables are used.
- The result is saved as a normal scan of the site (`"remote": true` in scan.json), so Devices, Topology, Rack and Reports show it. No open ports and no security audit: those need this PC on site or on a VPN.
- For a remote site Ping, SSH, browser, Audit, Identify socket, Activity pattern and Link flap are refused, because the same private address here is another device. Logins with a private address are not tried either.
- Monitoring and reports never compare ports or findings of a remote read with a scan made on site.
- Port 8728 is not encrypted. Over the internet use api-ssl (8729, needs a certificate on the router) or a VPN, and allow the service only from your own addresses.
- Tested with a simulated MikroTik on a public address, not on a real router or real Windows.

## New in GUI 0.30.0: Discover (auto-discovery like WinBox)

- New page **Discover**. While it is open it asks every 30 s on every LAN adapter and listens all the time (`Services/Discovery/`). Read-only, no logins, nothing on a device is changed. VPN adapters (Radmin, Hamachi, Tailscale, ZeroTier, WireGuard…) are never used.
- Protocols: MikroTik MNDP (UDP 5678), Ubiquiti v1/v2 (10001), TP-Link Easy Smart (29808/29809), Netgear NSDP (63321-63324), Hikvision SADP (37020), Dahua DHDiscover (37810), ONVIF WS-Discovery (3702), SSDP/UPnP (1900, plus the description XML from the answering device only), mDNS (5353). With Npcap also LLDP and CDP (Cisco, Aruba, HP, …).
- Everything heard from one device is merged into one row (by MAC, RouterOS software id, or IP when there is no MAC). Tags: NEW = not in the last scan of the site, OTHER NET = its IP is outside this PC's networks, SAME IP = two devices announce the same address. Also warns about factory-default UniFi gear and Hikvision units without a password.
- Actions: Open in WinBox (asks once for winbox.exe; uses the MAC when the IP can't be reached), web page, SSH, Log in & read config (fills the Vendor logins form), Add to rack (real faceplate when the model is in the catalog), copy.
- Windows Firewall: MikroTik, TP-Link, Netgear, Hikvision and Dahua answer in a way the firewall may drop. "Allow in firewall" adds one inbound rule "NetRecon discovery" for NetRecon.exe on UDP 5678, 29809, 37020, 37810, 63321, 63323 (administrator prompt) and replaces older inbound UDP rules of NetRecon.exe.
- Tested against simulated devices on a virtual network (Linux build: all protocols; Windows build under Wine: MNDP, Ubiquiti, Dahua, SADP, SSDP, mDNS) and with 15 s of random packets against every parser. Not yet run on real hardware, and the firewall button and Npcap capture not on real Windows.

## New in GUI 0.29.0 (engine 1.0.13)
Includes everything from 0.28.0 plus:
- **Site list next to the scan buttons.** Scan & Populate (Rack / Ports) and Start scan (Scan page) have a site list beside them, with **+** to add a site. The scan goes into the site shown there, and picking another site switches every page to it. A scan no longer starts without a site.
- **Vendor logins belong to a site.** Before, every saved login was read into whatever site was open, so one customer's router and its neighbours ended up in another customer's rack. Each login now has "SITE IN NETRECON" and is only read and shown for that site. Logins saved earlier are assigned when their address is clearly in one site's newest scan; the others stay "no site set" and are not used once there are two or more sites, until you pick one.
- **Clean-up of mixed racks.** When a rack holds devices whose address is outside the site's networks, a box above the rack lists them with "Remove ticked from this rack" / "Keep all". The rack is backed up first (`netrecon_rack_layout.before-clean-up-*.json`).
- **Extra routed ranges are kept per site**, and the MikroTik API box is emptied when the site changes. A router that belongs to another site is refused with an explanation.
- A scan or login that finishes after you switched site stays in its own site.

## New in GUI 0.28.0 (engine 1.0.13)
Includes everything from 0.27.0 plus:
- **Devices: "Windows OS" filter.** Shows every Windows machine found: this PC, Windows PCs, Windows servers and domain controllers. The separate Windows server / Domain controller filters are still there.
- **Group by Type:** the PC running NetRecon has its own **This PC** group (was "This laptop"), and all other Windows machines are together in **Windows OS**. The TYPE column still says PC, server or domain controller.
- **Windows VMs on Proxmox are no longer listed as "Hypervisor".** The Proxmox network-card vendor was taken as proof of a Proxmox host. VMs are now typed by their ports, name and TTL. Saved scans are corrected when opened; run a new scan to refresh their security findings too.

## New in GUI 0.27.0
Includes everything from 0.26.0 plus:
- **Scroll bars are always visible.** Every page, panel, list and text box now shows a real scroll bar on the right (grey thumb, orange while you hover or drag it, arrow buttons at both ends). Before, they were hidden until the mouse was over them, so pages looked like they could not scroll.
- **Whole page scrolls on short windows.** When the window is shorter than about 860 px of page, the page itself gets a scroll bar on the far right and keeps its full layout (rack, Selected port and the Rack devices / Network plan tabs with the Add to rack buttons) instead of squeezing or cutting off the bottom panels. On a taller window the page fills the window as before.
- **Rack / Ports: the "Selected port" panel** stops at 170 px and scrolls, so a long port description no longer pushes the device list off the screen.

## New in GUI 0.26.0
Includes everything from 0.25.0 plus:
- **Reports page (new left-menu item).** Export the current site's scan as **PDF**, **Excel (.xlsx)**, **Word (.docx)** or **Text (.txt)**, or all four at once. Files go to `<site>\reports\` and open right away, ready to print. Same content in every format.
- **Sections you can tick:** Network state (gateways, DNS, public IP, subnets, VLANs, DHCP servers, LLDP/CDP, every device with MAC/OS/ports/score), Security status (score, grade, severity counts, egress/DNS test, top actions, worst devices), Vulnerabilities (every finding with what was seen, why it matters and how to fix), Before / after, Device re-audits, Wi-Fi security review, and your own remediation notes. Minimum severity selectable.
- **After fixing: before / after report.** Pick the new scan and an earlier one ("Compare with"). The report shows score and counts before vs after, findings **fixed**, **still open** and **new**, plus devices and ports that appeared, vanished, opened or closed. Quick pick "After fixing (before / after)" sets it up.
- **Device re-audits count too.** If you fixed one device and re-ran Devices → Audit security instead of a full scan, the report compares that audit with the scan (fixed / still open / new per device).
- **Remediation notes** box ("what was changed / fixed"), saved per site in `<site>\reports\remediation_notes.txt`, with a "+ add dated line" button. Printed in the report.
- Excel: one sheet per section; Devices, Findings, Fixed, Still open and New findings are filterable tables with a frozen header row. Word: headings (navigation pane works), coloured severity tables, page numbers. PDF: A4 portrait with severity tiles and finding cards.
- Security page: "Export report (PDF / Excel / Word / TXT)" link opens the Reports page. The Wi-Fi security review result is kept for the session so it can go into the report (saved Wi-Fi keys are never included).

## New in GUI 0.25.0
Includes everything from 0.24.0 plus:
- **Read config: a second bridge is its own network.** A port in a separate bridge without VLAN filtering (e.g. ether10 in `home-bridge` 192.168.10.1/24 while the rest is `office-local-bridge` 192.168.1.1/24) used to be shown as VLAN 1 of the office LAN, so the AP on it got a 192.168.1.x lease in the simulation. Each extra bridge now gets a plan VLAN of its own (taken from its subnet: 192.168.10.0/24 → VLAN 10) with its real gateway and DHCP pool. The bridge you log in through stays VLAN 1.
- **Read config: switch-chip VLANs** (`/interface ethernet switch port` default-vlan-id + `/interface ethernet switch vlan`, the older RB3011 way) are now read: such a port becomes an access port of that VLAN (or a trunk when the header isn't stripped).
- **IP and VLAN on every port.** Port hover, cable hover and the port window now show, under the port's VLAN, the address of what is plugged in: "AP-Home ether1: WAN DHCP client → 192.168.10.5 (VLAN 10 home-bridge)", "Switch-2 itself: DHCP 192.168.1.61 (VLAN 1)", or "static 192.168.1.5". When the scan saw a different real IP that doesn't fit the port's VLAN, a red line says so and names the VLAN it does fit. Trunks list each tagged VLAN with its subnet, gateway and DHCP pool.

## New in GUI 0.24.0
Includes everything from 0.23.0 plus:
- **Port speed in the port window.** Double-click a port: a new **Speed** line shows its line rate ("100M (Fast Ethernet) max", "1G (Gigabit) max") and, when cabled, the speed the link really runs at ("link to RB3011UiAS ether2 runs at 100M (ether2 can do 1G, this port 100M)"), plus which faster ports of the device to move the cable to. Green = gigabit or better, yellow = slower than the far end.
- The "links at 100M" plan check now has a **How to fix**: which end is the slow one and which of its ports are faster.
- Catalog: added **Dahua PFS3218-16GT-135** (16 x gigabit PoE+ and 2 SFP uplinks). PFS3218-16ET-135 stays 16 x 100M + 2 gigabit combo uplinks (per Dahua's datasheet), now PoE+ (802.3af/at). A switch labelled -16GT- is now recognised as the gigabit model; to change one already in the rack, right-click it → Set model → Dahua → PFS3218-16GT-135.

## New in GUI 0.23.0
Includes everything from 0.22.0 plus:
- A device set to DHCP that gets no lease in the simulation now shows **"static"** on its faceplate instead of "DHCP: no lease" (it still has its scanned IP, e.g. "static · 192.168.10.2").

## New in GUI 0.22.0
Includes everything from 0.21.0 plus:
- **PoE on / off per port.** Every PoE-out port (switches, RB3011 ether10, PoE injectors …) can be switched off: right-click the port → **PoE off** / **PoE on**, tick **PoE out** in the Selected port panel or the port window, right-click a device → **PoE** (all PoE ports on / off, or off on PoE ports without a cable), or drag-select ports → PoE on / off. A port with PoE off shows a grey corner with a red slash and "PoE turned OFF" on hover. An AP, radio or camera that runs only on PoE from that port loses power in the simulation (no IP, "has no power" in the plan check). The generated config gets `/interface ethernet poe set etherX poe-out=off` (MikroTik) or `power inline never` (Cisco).
- **Router in front of your router (double NAT).** A WAN cabled to a LAN port of another router (e.g. RB3011 ether1 → ZTE ZXHN H298A LAN1, ZTE WAN → fiber ONT) is no longer an error: the RB3011 gets its WAN address from the ZTE's LAN and the internet goes RB3011 → ZTE → fiber. The ZTE hands out the VLAN it routes, else what Read config saw on the WAN, else a home-gateway LAN that doesn't clash (192.168.0.0/24 when the ONT uses 192.168.1.0/24). Read config now keeps such a router as a router when it has its own uplink in the rack. Each router on the same internet box gets its own WAN address.
- **Routers show their own address** instead of "DHCP: no lease": the gateway of the VLAN they route (or of their LAN).
- **Switches / APs with no VLAN plan get an IP from the router port they're cabled to**: a factory-default or unmanaged switch takes the VLAN that arrives untagged (also through other unplanned switches) and gets an address from that VLAN's DHCP pool; hosts on it too. The plan check only notes it ("runs in VLAN 2, the untagged VLAN of RB3011 sfp1") instead of a native-VLAN mismatch error.
- "Powered by PoE but the far end gives no PoE" now only warns for devices that run on PoE alone (APs, radios, cameras, phones), not for routers with their own power jack (RB3011 ether1).

## New in GUI 0.21.0
Includes everything from 0.20.0 plus **Read config & build rack**: log in to the router and the rack shows the network as it really runs.
- Where: the orange **Read config & build rack** button in the MikroTik API box (Rack / Ports, left panel: router IP, port 8728, user, password) reads that router; the same button in the **Vendor logins** tile reads every saved login. "Save, log in & read" on the Vendor logins page does the same for one login. Each login is tried once and never retried. A read-only RouterOS user is enough.
- MikroTik: besides ports, bridge hosts, ARP and leases it now reads `/interface`, `/interface bridge` (VLAN filtering, pvid), bridge ports and bridge VLANs, VLAN interfaces, IP addresses, DHCP servers, IP pools and DHCP networks, DHCP and PPPoE clients, NAT, interface lists and the default route.
- Rack: the real router takes the place of the planned RB model (same slot, same cables, port plans moved over; renamed ports like ether1-wan are matched by their factory name). Any scanned or neighbour device with the same catalog model as a planned one does the same. Switches / routers / APs the router sees as neighbours (MNDP / CDP / LLDP) go into the rack and get a cable where both ports are free.
- Network plan, from the running config (it replaces what was planned for that router): one VLAN per routed subnet (address on the bridge = its pvid / VLAN 1, VLAN interfaces = their VLAN id) with the real gateway, DHCP server on/off, pool, lease time and DNS; every bridge port access / trunk with its pvid and tagged VLANs (with or without VLAN filtering); disabled ports off; routed ports and ports outside the bridge kept out of the switch; the WAN as DHCP client / PPPoE (also over a VLAN) / static with NAT; the router's LAN gateway as its management IP.
- A router in front of yours (the ISP's home gateway, e.g. ZTE ZXHN H298A) becomes the internet connection for the plan with the subnet and gateway your router really gets from it. An unmanaged switch behind an access port (e.g. a Dahua PoE switch on a VLAN 30 port) is put in that VLAN.
- The rack file before each read is saved as `netrecon_rack_layout.before-read-config-<time>.json` in the site folder (last 5 kept). Switch-chip VLANs (`/interface ethernet switch vlan`) are not mapped yet: the status line says when a router has them.

## New in GUI 0.20.0
Includes everything from 0.19.0 plus a much bigger rack model catalog: **541 models** (was 290), in the Add model menu, right-click → Set model and the Model catalog tab.
- **Linksys** is a new vendor (55 models, black faceplate with the LINKSYS wordmark, white for Velop): LRT224 / LRT214 VPN routers; WRT3200ACM, WRT32X, WRT1900ACS, WRT54GL; E5600, E7350, E8450, E9450; EA6350, EA7500, EA8300, EA9500; MR7350, MR9600; Velop MX4200, MX5300, MX6200, MBE7000, WHW0303; LGS105/108/108P/116/116P/124/124P unmanaged; LGS308/308P/308MP/318/318P/326/326P/326MP/352 smart; LGS528/528P/552/552P managed; LGS310C/310MPC/328C/328PC/328MPC/352C/352MPC cloud; LAPAC1200, LAPAC1750PRO, LAPAC2600, LAPAC1300C, LAPAC2600C, LAPN300, LAPN600 APs. Scanned Linksys names auto-match.
- More models for the other vendors: MikroTik (RB2011, RB1100AHx4, RB5009UPr, hEX lite/PoE, hAP ac2/ac3, CCR1009/1036/2216, CRS304/309/312/320/504/510/518, CSS106 …), Ubiquiti (UDM-Pro-Max, UDR, UCG-Max, UXG-Pro/Max, USG, USW-Pro-8-PoE, Enterprise-8-PoE, Pro-Max-16/48-PoE, Pro-Aggregation, U6+, U7-Lite/Pro-XG/Outdoor, U6-IW, legacy UAP-AC, EdgeRouter X/4/12), Cisco (Catalyst 9200L/9300/2960X/2960/C1200/C1300, CBS250/350 PoE, ISR 4331/1111, Meraki MX67/68/85, MS120/MS225, MR36/MR46, 9120AXI), TP-Link (ER8411, ER707-M2, SG2218/2428P/2452P, SG3428XMP, SG3210XHP-M2, SX3016F, EAP610/653/660 HD/773/225, Archer, Deco), Netgear, D-Link, Zyxel (GS1920, XGS1930, USG FLEX 500, ATP200/500, NWA/WAX APs), Aruba (CX 6200F/6300M, 2930F PoE, 2540, Instant On 1830/1960, AP-505/515/635, 9004), HPE (1950, 2530 PoE, 5130, 2610, DL20/360/380 Gen11), Dell (N2024, N2048P, N1548P, R350/660/760), Fortinet (FortiGate 40F/70F/80F/200F, FortiSwitch 108F/124F/148F, FortiAP), Synology (DS224+/923+/1522+/1821+, RS1619xs+, RS2423+, RT6600ax), Planet, LevelOne, Hikvision, Dahua, and generic 12/16-port and fiber patch panels, 1U UPS / PDU.
- Port layouts marked "check the datasheet" in the model note are approximate.

## New in GUI 0.19.0
Includes everything from 0.18.0 (multiple sites) plus:
- **Scan & Populate** (orange button at the left of the rack toolbar). Scans the network this PC is on with no router or switch login (ARP sweep, ports, services, SNMP MAC tables), then puts every router, firewall, switch, access point / wireless bridge, NAS / server / UPS and NVR into the rack with its catalog faceplate, opening more racks when one is full. PCs, phones, printers and IP cameras stay out. The ▾ menu chooses what goes in, can plan a 24/48-port patch panel per switch (passive gear can't be scanned), draws the cables the scan can prove, reads the saved vendor logins, or reuses the last scan. Running it again never adds a device twice. Click again while it scans to stop.
- **Vendor logins** (new left-menu page + a tile in Rack / Ports). Ubiquiti UniFi controller/console, UI account (Site Manager API key), MikroTik RouterOS API (built in, no engine needed), TP-Link Omada, Aruba AOS-CX / ArubaOS-Switch REST, Cisco Meraki (API key), Cisco IOS / CBS, D-Link, HP / ProCurve and any Cisco-like CLI over SSH (read-only show commands). A login fills the rack with exact ports, link state, speed, PoE, VLANs (imported into the network plan where it is empty), firmware, serial and the clients on each port, plus uplink / LLDP / CDP cables. Passwords and keys are DPAPI-encrypted for the Windows user in %APPDATA%\NetRecon\vendor_logins.json; results are cached per site in <site>\vendor\. Every login is tried once per click and never retried.
- Catalog matching fixed for scanned names like "USW-Pro-48 192.168.88.100" and "GES-2128 28-Port"; SNMP port numbers ("5") now land on the faceplate's "Port 5".

## New in GUI 0.18.0
- **Multiple sites.** Sites page has a **+ Add site** button: type a name, press Enter (or "Create and open"), and the site's folder is created and it becomes the active site.
- **Click a site to switch.** The active site is shown with a green ACTIVE tag and in the header chip. Overview, Devices, Security, Topology and Rack / Ports load that site's newest scan and rack layout; the Scan page puts new scans into it; Monitoring shows its change history (a running scheduled monitor keeps its own site until you stop it).
- A new site with no scans shows "Scan this site" and "Plan its rack", so you can plan a rack and VLANs before you go on site. The active site is remembered after restart, even with no scans.
- Opening an older scan of another site with "Open" also switches to that site. Wi-Fi pages are live (this PC's adapter), so they don't change per site.

## New in GUI 0.17.0
- Rack toolbar **Save as ▾** (Save as site… → `.netsite`, Save as plan… → `.netplan`): one JSON file with racks, devices and U positions, cables, VLANs / subnets / DHCP pools, port VLAN plans, device IPs and interfaces, internet connections and simulated hosts. Scanned devices keep their port names so a plan loads on any site.
- **Load…** opens a `.netsite` / `.netplan` (or a bare `netrecon_rack_layout.json`) and replaces the rack and plan. The rack that was there is saved as `netrecon_rack_layout.before-load-<time>.json` in the site folder, so Load that to go back.
- **Print / PDF…**: A4 landscape print layout (SkiaSharp PDF): rack picture, device list, cable schedule with VLANs, VLANs / subnets / DHCP pools with their access ports, interfaces, management IPs, internet connections, hosts and the plan check with how-to-fix. Opens the PDF when done.
- Router Device config: **Add a VLAN with its own subnet and DHCP pool** (VLAN, name, subnet, pool like `100-199`, ports like `ether4-8`, Tagged, Switches behind too). Untagged = access ports, so devices plugged in get an address from that pool; unconfigured switches behind those ports (also through patch panels) join the VLAN on every port, management included. New PORTS (UNTAGGED) column on each gateway VLAN row, applied when you leave the box. A LAN interface row with a VLAN number that has no pool yet fills the form in.

## New in GUI 0.16.8

- Plan-check problems are clickable (whole row): the conflicting ports, their cables and, for "no DHCP answer" problems, the path traffic takes up to where it stops are highlighted in the rack; the status box repeats the problem, the fix and the path. Click again to clear.
- Fix: a device like an NVR now takes its management IP through its LAN / uplink port, not through a PoE camera port. A device plugged into an NVR's PoE port gets a clear message (an NVR's PoE ports are its own camera network, not a switch).

## New in GUI 0.16.7

- A router cabled to an internet box gets a WAN interface on that port automatically (DHCP client + NAT, or PPPoE/static to match the box), so it picks up its IP from the ISP router; it is removed again if you unplug the cable. Edit it in Device config.
- After every change (VLAN, port, cable, bridge/trunk, IPs) the plan is re-checked and the status box says what your change broke ("✖ Your change caused 1 new problem: … How to fix: …") or how many problems it fixed.
- New conflict check: the internet box plugged into your switched LAN instead of the router WAN (second DHCP server / gateway in that VLAN).

## New in GUI 0.16.6

- With no VLANs planned, the simulator now runs a default LAN: VLAN 1 untagged everywhere, the first router as gateway and DHCP server (192.168.88.0/24 on MikroTik, 192.168.10.0/24 otherwise, never the internet box's range). Every switch, AP, NVR, NAS and camera gets a simulated DHCP address, shown on the faceplate, on hover and in the port/device windows. Edit or replace it in Network plan → VLANs & subnets; deleting all VLANs turns the default off.

## New in GUI 0.16.5

- Double-click any port (except on patch panels) to open its window: device and its IP, port type, network on the port (access/trunk, VLAN, subnet, gateway, DHCP pool), cable and far end, the host on it or behind the patch panel (IP, DHCP result, internet), learned devices, problems with how to fix. Below that are the port's VLAN plan and Host on port settings, and a button to the device config. The window follows the port you click.

## New in GUI 0.16.4

- "⧉ Pop out rack" opens the rack in its own window (maximise it or move it to a second screen). It stays in sync with the main window; double-click a device there for its config.
- Dragging (devices, cables, box selection, drops from the lists) now scrolls the rack gently, only when the pointer is near the top or bottom edge, faster the closer to the edge.

## New in GUI 0.16.3

- Port hover card shows the network on the port: access/trunk, VLAN, subnet, gateway, DHCP pool, tagged VLANs, the device's management IP, WAN address and status on routed ports. Patch-panel sockets show what arrives through them ("via USW-Pro-48 Port 5: ACCESS VLAN 20 …"). Unplanned switch ports show the switch default (VLAN 1).
- Cable hover card shows both ends with their IP and VLAN details.
- "Cables" checkbox in the rack toolbar hides all cables for an uncluttered view; the cable of the port you click stays visible.

## New in GUI 0.16.2

- Every plan-check "How to fix" now says why it is wrong and exactly where to click (e.g. "This port is your WAN uplink, so click CCR ether1 and set Host on port to No host in the Selected port panel").
- Switches, APs, NAS etc. that have no management address get one automatically: DHCP in the management VLAN (routers take the VLAN gateway). The IP (or "DHCP 192.168.99.100", plus the WAN address on routers) is shown on each faceplate in the rack.
- DHCP server settings: routers show "DHCP server and gateway, per VLAN" (pool, lease, DNS); the internet box has DHCP server on/off, pool and lease; switches/APs explain which router hands out their addresses.
- "Auto-assign IPs" switches devices to static addresses.

## New in GUI 0.16.1

- Double-click a device in the rack (or right-click → Configure IPs, DHCP, WAN…) to open its config in its own window. The top of the window shows the device info: model, type, rack position, management IP, ports, cables and neighbours, VLANs, gateway role, interfaces and its problems. The window follows the device you click in the rack. The Device config tab also has an "Open in a window" button.

## New in GUI 0.16.0

- Multiple racks side by side: "+ Rack" in the toolbar; right-click above a rack to rename or remove it. Drag devices and run cables between racks.
- Internet connections in the catalog (Add model → Internet): fiber ONT, VDSL/ADSL modem, cable modem (coax), 5G/LTE, Starlink, fixed wireless, leased line. Set what the provider gives (DHCP, static public block, PPPoE), gateway, DNS, public IP, speed, and untick "Line is up" to simulate an outage.
- Device config (right-click a device → Configure IPs, DHCP, WAN): management IP static or DHCP, WAN / LAN / mgmt interfaces (DHCP client, static, PPPoE, NAT, DNS, ISP VLAN), and the VLANs the router serves with DHCP pool, lease time and DNS.
- Internet simulation: every host shows whether it reaches the internet (Hosts & DHCP → INTERNET column), "Internet test" traces VLAN → gateway → NAT → WAN → provider. Faults (no cable, line down, wrong WAN type, PPPoE user, NAT off, static address outside the block…) get red rings on the affected ports and a how-to-fix line.
- Config export now includes WAN, DHCP client, PPPoE, NAT and DNS (RouterOS and Cisco IOS).

## New in GUI 0.15.1

- Click the red or yellow "N errors, M warnings" counter in the rack toolbar to open the plan check under the toolbar. Each problem says what is wrong and how to fix it. "Show" selects that port in the rack, scrolls to it and rings it. Every check now has a fix hint.

## New in GUI 0.15.0

- **Select ports with a box**: turn on "Select ports" (or Shift+drag, or drag from empty rack space) and drag a box over ports. Ctrl adds to the selection, Esc clears it. Right-click a selected port to set the VLAN on all of them, plug in hosts, connect them to another device's free ports (or to free ports in a chosen VLAN), or disconnect them.
- **Auto-connect** (toggle): box ports on one device, then box ports on another (or box both at once), and they are cabled 1:1 in port order. Ports that already have a cable are skipped.
- **Hosts and simulated DHCP**: plug a simulated PC, phone or camera into any port. It gets an address from the DHCP pool of its VLAN's router (pools are editable, and leases are sticky), or it uses a static IP. The "Hosts & DHCP" tab lists who got what.
- **Mistake checks**: problem ports get a red or yellow ring, and the tooltip says why. Examples: a host that must be in VLAN 10 is plugged into a VLAN 20 port, a jack is not patched, a static IP is outside its subnet, inside the pool, or a duplicate, no DHCP server is reachable, the pool is full, a radio port is cabled to copper, or a GPON port goes to a non-PON port.
- **Catalog has 283 models**. New vendors: Huawei, ZTE, Cambium, Hikvision, Dahua and DVC. New types: PoE switches, wireless links and antennas (airFiber, UISP, MikroTik 60 GHz, Cambium PtP; cable the two "air" ports of a pair to draw the radio link), GPON OLT/ONT, NVRs and IP cameras. The ZTE, Huawei and DVC layouts are approximate.

## New in GUI 0.14.0

- **Network plan** (Rack / Ports, bottom tab): define VLANs with name, subnet, gateway, routing device and DHCP. Set ports to access, trunk or off from the selected-port editor or by right-clicking a port or device. Give devices IPs (Auto IPs fills them in).
- **Simulation**: "Check & test" lists problems (VLAN not reaching its gateway, native VLAN mismatch, tagged VLANs dropped on a link, loops, duplicate or out-of-subnet IPs, SFP to RJ45, PoE). The simulated ping test traces a path between two ports, shows whether it is switched or routed, and highlights the path in the rack.
- **Config export**: MikroTik RouterOS and Cisco IOS commands for the selected device.
- **Cable colours**: cables are coloured by VLAN (trunks grey). Other modes are by device pair or manual. The filter shows only one VLAN or one IP range.

## New in GUI 0.13.0
- **Realistic faceplates per manufacturer** (Controls/FaceStyle.cs): finish, trim and wordmark in each vendor's colours. MikroTik is dark graphite, with white desktop boxes and RB4011 and a silver RB5009. UniFi is silver with a blue display; Cisco is dark with a blue logo and band; TP-Link shows the omada wordmark; Netgear, D-Link, Zyxel (light), Aruba (Instant On light, CX dark), HPE (green), Dell, Planet, LevelOne, Fortinet, Synology and patch panels each have their own look. Scanned devices get the style from their model or vendor string. The wordmark is only drawn when the ports still have room.
- **Bigger on wide windows:** 1U grows from 44 to 84 px with the window width. The rack keeps roughly real 19" proportions and is centred, and ports, labels and text scale with it.
- **Right-click an empty slot** in the rack → Manufacturer → Type → Model. The model is placed at that unit.
- All model menus (+ Add model, right-click, Set model) are now **Manufacturer → Type (Routers, Firewalls, Switches, Access points, NAS, Servers, Patch panels, UPS) → Model**. The Model catalog tab has a type filter.
- **128 models.** New: Netgear (GS308/316/324, GS724T, GS728TP, GS752TP, XS508M, M4250), D-Link (DGS-1100-08V2, DGS-1016D, DGS-1210-28/28P/52, DGS-1510-28X, DXS-1210-12TC, DAP-2610), Zyxel (GS1900-8/24/24HP, XGS1930-28, XS1930-10, USG FLEX 100/200, NWA210AX), Aruba (Instant On 1930 24G/24G PoE/48G, CX 6100 24G/48G PoE, 2930F, AP22/AP25), HPE (OfficeConnect 1820 24G/48G, 1920S, 2530-24G/48G, ProLiant DL360/DL380), Dell (X1026, N1524/N1524P/N1548, S3048-ON, PowerEdge R250/R650/R750), LevelOne (GSW-1657/2457, GES-2128/2452), more TP-Link (SG108, SG1016D, SG1024D, SG2210P, SX3008F, EAP650/670). New media code COMBO+ (10G RJ45/SFP+ combo).

## New in GUI 0.12.1
Dragging a device in the rack onto another device now swaps their places, and dragging it further re-orders the devices in between, which slide into the space it left. Before, a drop onto an occupied slot snapped back (always on a full rack). This works with mixed heights (1U/2U). The drop ghost is no longer red over occupied slots.

## New in GUI 0.12.0
**Device model catalog for network planning (Rack / Ports).**
- **+ Add model** button above the rack: menu Manufacturer → Model. The device goes into the first free slot with its real front panel: correct number and type of ports, PoE marks and rack height.
- **Model catalog** tab under the rack: manufacturer chips, search (e.g. "SFP+", "PoE", "48"), drag a model into the rack or press "Add to rack".
- Right-click a device in the rack → **Set model…** gives a scanned device (e.g. a switch whose ports are unknown) the exact faceplate of a model. Learned devices stay on ports with the same name. "From the scan (no model)" undoes it. Not offered for MikroTiks read via the API (their port list is already exact).
- Planned devices are marked "plan" and can be renamed (right-click → Rename…). Several of the same model get "#2", "#3".
- Scanned devices whose model string clearly matches a catalog model (e.g. "MikroTik RB3011UiAS") get its faceplate automatically.
- Faceplate drawing: RJ45 ports vs. SFP cages (metal frame), coloured top stripe for speed (teal 2.5G, blue 10G/SFP+, purple 25G SFP28, orange 40G QSFP+), yellow corner = PoE out (orange = PoE++), yellow outline = PoE in, dashed = combo RJ45/SFP. Port blocks are drawn apart (e.g. RB3011 ether1-5 | ether6-10 | sfp1). Over 16 ports are drawn in two rows (odd on top). Hover a port to see its type.
- 70 models: MikroTik (RB3011, RB4011, RB5009, L009, hEX S, hEX, hAP ax3, cAP ax, CRS305/310/112/326/328/317/354, CSS610, CCR2004/2116), Ubiquiti (UDM-Pro, UDM-SE, UCG-Ultra, USW-Pro-24/48(-PoE), USW-Enterprise-48-PoE, USW-24/48-PoE, USW-Lite-8/16-PoE, Flex Mini, Aggregation, U6-Pro, U7-Pro), Planet GS-4210 (8P2S/24T2S/24P2S/48T4S), TP-Link (SG3428/MP/X, SG3452/P, ER605, ER7206), Cisco (C1000 24T/24P/48T/24T-4X, C9200L-24T-4G, SG350-28/28P, CBS350-24T/48T), Fortinet 60F/100F, Synology RS822+/RS1221+/DS920+, generic patch panels 24/48, switches, servers, UPS.
- The catalog lives in `Models/DeviceCatalog.cs`; one line per model, e.g. `"ether1:GE:in, ether2..5:GE | ether6..9:GE, ether10:GE:out | sfp1:SFP"`.
- Rack layout file: each item now has `CatalogId`; planned devices use the key `plan:<id>`. A rack you changed is never auto-filled again, even on a site without devices.

## New in GUI 0.11.2
- Fix: devices without a hostname (named by IP) were all treated as the same device (RackDevice.Matches compared the first dot-part, "192"), so adding one moved/replaced the one already in the rack and the list showed wrong "In rack" ticks. IPs are no longer prefix-matched.
- Fix: list drag hands its key to the rack directly (Windows OLE could return the custom drag format as bytes); drop lands at the slot under the pointer. "Add to rack" uses the first free slot from the top.

## New in GUI 0.11.1
- Rack toolbar no longer squeezes the hint text into a tall column on narrower windows (toolbar wraps, hint is one trimmed line). Drag the splitter under the rack to give it more room.

## New in GUI 0.11.0
- **Interactive rack** (Rack page, Controls/RackCanvas.cs): a real cabinet with numbered U slots (6–48U, size box above the rack). Devices snap to slots; drag a faceplate to move it, right-click for height (1–4U), port count (hand-added devices) and "Remove from rack".
- **Cables by hand**: drag from one port to another to plug a cable. Drag a cable's belly to re-route it (double-click straightens), drag a plug to re-plug it, drop a plug on empty space to unplug. Right-click a cable for colour / delete. Scan-derived links show as dashed "suggested" cables (right-click: keep / hide, or "Keep suggested" for all).
- **Rack devices list** (new first tab, replaces "Devices on ports" as default): only routers, firewalls, switches, APs, NAS, servers/hypervisors and other rack gear (UPS/PDU, NVR, BMC). PCs, phones, printers and IoT are left out. Filter chips with counts (All / Router / Switch / AP / Firewall / NAS / Server / Other) plus search. Drag a row into the rack, or use "Add to rack".
- **LAN only**: both lists hide WAN-side hosts (ports named/commented WAN, or IPs outside the scanned LAN subnets, e.g. the ISP's 192.168.100.x). "Devices on ports" has a "LAN only" checkbox.
- Layout saved per site in `netrecon_rack_layout.json` (v2: units, placed items with U/height, cables with colour + bend, hidden suggestions). First open auto-places the routers/switches Populate found.

## New in GUI 0.10.0

- **Reason-style cable visualization**: the graphical rack view now draws Bezier cables between connected ports, inspired by Propellerhead Reason's rack view. Each cable gets a distinct color (8-color cycle: blue, green, red, orange, purple, yellow, teal, pink), with shadow rendering and round plug circles at the endpoints. Cables are derived automatically from port-device data — when a device on one port matches another rack device by IP or hostname, a cable is drawn between them.
- **Cable hover tooltips**: hovering a cable highlights both connected ports (orange glow) and shows a tooltip with the from/to device names, IPs, models, and the devices on the from-port.
- **Port click highlighting**: clicking a port on one device highlights/blinks the corresponding connected port on the other device it's cabled to.
- **Drag-and-drop rack reordering**: each device in the graphical rack has a grip handle on its header. Drag a device up or down to reorder the rack layout. The order is saved per site as `netrecon_rack_layout.json` and restored on next load.
- **Cable hit testing**: cables are interactive — the hit test samples 30 points along each Bezier curve to detect mouse proximity within 8px.

## New in GUI 0.9.0

- **Credential-free rack population**: "Populate list" now works without MikroTik or SNMP credentials. It builds the rack from scan data: infrastructure hosts (routers, switches, APs, firewalls) become rack devices, and all other discovered hosts are placed on their subnet's gateway/router. Sources are marked as "scan (inferred)" for auto-placed hosts vs "SNMP MAC table" or "MikroTik bridge/switch host table" for confirmed placements. MikroTik API credentials are now an optional enrichment for port-level accuracy, not a requirement.
- **MikroTik port mapping fix (v2)**: resolved the hardware-offload issue where bridge host table reports the bridge name as `on-interface` instead of the physical port. Now detects bridge-name on-interface via bridge_ports mapping and places devices on a "LAN" virtual port when the physical port can't be determined. The switch-chip FDB table (when available) overrides this with the true physical port.
- **Diagnostic info**: the status line after a MikroTik populate shows bridge/switch-host counts so you can see what the router returned.

## New in engine 1.0.12

- **Multiple switch-chip FDB paths**: tries three paths for the switch-chip host table (`/interface/ethernet/switch/host`, `/interface/ethernet/switch/unicast-fdb`, `/interface/ethernet/switch/fdb`) to cover different RouterOS versions and switch chips. On RB3011/hEX/CRS this table gives the true physical port even with hardware offload.
- **Diagnostic logging**: the MikroTik query message now reports how many bridge hosts point at the bridge (hardware offload), making it easy to diagnose port-mapping issues.

## New in GUI 0.8.0

- **Open in browser** from the Devices right-click menu. "Open `<host>` in browser" opens a best-guess URL in your default browser (https on 443, else http on 80, else a detected web port, else bare http). Uses the hostname when it's known and safe, otherwise the IP (same host validation as the SSH launch).
- **Open web UI** submenu lists every detected web port on the device so you can pick — including the right scheme and known admin UIs (80/8080/8000 http, 443/8443/9443 https, Synology DSM 5000/5001, Proxmox 8006). Hidden when the device has no web port.

## New in GUI 0.7.0

- **Inline Ping and SSH buttons on every device row** — act on a device without opening it. Ping selects the row and runs the 10-echo ICMP ping (results in the detail panel); SSH opens a terminal and connects (same launch as 0.6.0). Both are also in the right-click menu.
- **Group the device list** with a new "Group by" selector: **Type**, **Connection** (LAN vs each VPN overlay), or **Subnet** (uses the detected subnet, else a /24 from the IP). "No grouping" keeps the flat list.
- **Collapsible groups**: each group has a header with a chevron and a device count; click to expand/collapse. Collapsed groups are remembered while you search and filter.

## New in GUI 0.6.0

- **SSH to a device** from the Devices page: a right-click **"SSH to `<ip>`"** item in the device context menu, and an **SSH** button in the detail header. It opens a terminal on the machine running NetRecon — Windows Terminal (`wt.exe`) if present, otherwise a `cmd` console window kept open on exit — and runs `ssh [-p <port>] [<user>@]<ip>`.
- **SSH user / port** are remembered in Settings (blank user = connect as the current Windows user, default port 22). The target host is validated before launch, so nothing from a scan can be injected into the shell command.

## New in GUI 0.5.1

- Monitoring now also diffs **security-audit findings**, not just the network-wide analysis list. Per-device audit results (e.g. "Redis reachable without authentication") show up as `New finding on <host>: …` when they appear and `Fixed on <host>: …` when they clear, alongside the network-wide `Resolved: …` entries. Brings the desktop change list in line with the Android 1.1.0 port.

## New in GUI 0.5.0

- **Change-detection monitoring** (new nav): re-scan a site on a schedule and see what changed since last time. Each run diffs the new scan against the previous one and records new / vanished devices (matched by MAC, falling back to IP), ports that opened or closed on devices present in both scans, findings that appeared or cleared, and the security-score change — colour-coded (bad changes in orange/red, good ones in green) and grouped per run, newest first.
- Configurable **site, profile and interval**; **Start / Stop** the schedule, **Re-scan now**, or **Compare last two scans** to diff existing scans without running a new one. History is persisted per site (`<site>\monitor_changes.json`) so it survives restarts.
- The left-menu **Monitoring** item carries a **badge** with the number of unseen changes; opening the page clears it. Scheduled scans run only while NetRecon is open (and only on Windows, where the engine runs); the compare works on any machine.

## New in GUI 0.4.0

- **Per-device Ping** (Devices page): with a device selected, the Ping button sends 10 ICMP echoes (System.Net, no admin needed) and shows each reply with a latency bar, plus a min/avg/max + packet-loss summary and an up/down verdict.
- **Wi-Fi analyzer** (new nav): `netsh wlan show networks mode=bssid` parsed into a list — SSID, security tag (OPEN / WEP-WEAK / WPA2 / WPA3), signal %, band + channel, APs per SSID. Shows the adapter and what it is connected to. Parsing keys off never-translated tokens (SSID, BSSID, WPA2, CCMP, …) so it works on non-English Windows. Degrades with a clear message when there is no Wi-Fi adapter.
- **Wi-Fi security** (new nav): a passive, authorized-use-only review. An authorization checkbox gates the active buttons. It flags open and WEP/WPA-TKIP networks, possible evil-twin APs (same SSID advertised secured and open), access points not in an authorized BSSID list you paste, and hidden SSIDs; and it reviews this PC's own saved Wi-Fi profiles (weak/open/auto-connect, stored keys shown only on request for this machine). It does **not** deauth, capture handshakes or crack keys — Windows and this tool do passive assessment only.

## New in GUI 0.3.0

- Topology "Cables & ports" view (Packet-Tracer style, own icons): internet → gateway → switches → devices, every cable with the port name at each end and a marker (green = learned on that port, orange = inferred). WAN drawn as a red zig-zag, VPN overlays as purple clouds, crowded ports without a managed switch get an "Unmanaged switch" node.
- Built from switch MAC tables (SNMP), the MikroTik "Populate" result, LLDP/CDP and the socket walk; works better the more of those you have.
- VLAN / subnet selector highlights the devices in that VLAN and the route their traffic takes to the internet; endpoints get a VLAN-coloured halo, trunks are thicker.
- Click a device: right panel shows its icon, copyable IP/MAC, the cable ("PC-02 → SW-FLOOR2 port Gi1/0/2"), the faceplate of the switch/router it's plugged into with that port lit, its own faceplate for switches (click a port to jump to the device on it) and all connections. Right-click on the map copies IP/MAC/name/port. The old subnet map is still there (toggle off "Cables & ports view").

## New in GUI 0.2.0

- Renamed to **NetRecon** (exe `NetRecon.exe`, settings and engine folders `NetRecon`).
- Devices: **Audit security** button runs `netrecon.exe --host <ip>` for the selected device and shows score + findings (saved under `<site>\device-audits\<ip>_<time>\`, the newest is shown again when you select the device). VPN peers ask for confirmation first. Hover a row for details, right-click to copy IP / MAC / name / vendor.
- Rack / Ports: **Populate list** fills every port with the devices behind it, from the scan's switch MAC tables and, with a MikroTik login, from the router's own port list, bridge host table, ARP and DHCP leases (cached in `<site>\netrecon_mikrotik.json`). Hover a port for a detail card, right-click a port to copy, "Devices on ports" tab with filter, copy and CSV export (`netrecon_port_devices.csv`).
- LLDP + CDP results for the same port are merged; CDP "bridge/ether5" names are shown as ether5; known models (RB3011 = 10 ports etc.) get the right faceplate size; empty socket labels are refused.

## Data layout
```
Documents\NetRecon\<Site>\scans\yyyy-MM-dd_HHmmss\   scan.json, report.html, hosts.csv, security_findings.csv (+ capture.pcap)
Documents\NetRecon\<Site>\netrecon_ports.csv          socket walk
Documents\NetRecon\<Site>\syslog\yyyy-MM-dd.log     received syslog messages, one file per day
Documents\NetRecon\<Site>\netrecon_rack_<site>.json   rack layout (written by the engine's rack API)
%APPDATA%\NetRecon\settings.json   (copied once from %APPDATA%\NetReconDesk\ if present)
```

## Engine changes
- 1.0.11: Rack "Populate list" now maps LAN devices to their real switch ports. On a MikroTik with a switch chip (RB3011, hEX, CRS) the bridge host table can report the bridge instead of the physical port under hardware offload, so LAN hosts landed nowhere and only the WAN-side ARP hosts showed. The engine now also reads the **switch-chip host table** (`/interface/ethernet/switch/host`), which gives the true physical port, and the port map joins MAC→port from switch table → bridge host table → ARP (in that order). Devices whose interface doesn't resolve to a listed ethernet port are no longer dropped — they're shown under that interface instead. (`src/mikrotik.cpp`, desktop `RackModels.cs`.)
- 1.0.10: VPN overlay peers are now fully gated by "Also scan VPN peers" (`--include-vpn`). Before, Tailscale/Radmin/ZeroTier peers were always enumerated and listed (from the VPN's peer list, neighbour cache and host routes) and the flag only decided whether they were probed/port-scanned. Now, with the box unticked, overlay peers are not enumerated at all — the device list shows only the real LAN(s) and typed ranges, no 26.x/100.x entries. Ticking it restores the full listing-plus-probe behaviour. (The one exception: if the scanner has no LAN and is itself on an overlay, peers are still listed so the scan isn't empty.) `src/main.cpp`.
- 1.0.9: local LAN was missed when a VPN adapter was up. On a laptop with Radmin VPN (26/8) or Tailscale (100.64/10) connected, the scanner could pick the VPN adapter as its primary interface and then sweep only that overlay range — so the office `192.168.1.0/24` LAN never got an ARP sweep and only VPN peers were listed. Two fixes: (1) adapter auto-selection now treats VPN overlay / L3-tunnel adapters as a last resort, so a real LAN NIC with a gateway is always preferred (`-i` still forces a specific one); (2) the scan now sweeps **every** connected non-overlay adapter's subnet, not just the primary's, so a multi-homed laptop (Ethernet + Wi-Fi) gets all its local subnets discovered alongside the VPN peers (`src/main.cpp`).
- 1.0.8: r-services audit false positive fixed. The "Legacy r-services (rexec/rlogin/rsh) open" HIGH finding used to fire on TCP **512** alone, but 512 (rexec) is also the port Synology's own web-terminal daemon (`termd`) listens on — bound to 127.0.0.1 and not network-reachable. The check now requires an actual **rlogin (513)** or **rsh (514)** port to be open, and the evidence lists exactly which r-service ports were seen; port 512 by itself no longer raises the finding (`src/audit.cpp`).
- 1.0.1: `--no-browser` for `--ui`, so the rack API runs without opening a browser tab (`src/main.cpp`, `src/netrecon.h`).
- 1.0.2: the MikroTik egress fix texts now create the `WAN` interface list first if it's missing (fixes `input does not match any value of interface-list`). After a failed MikroTik API login, the same host/user/password is refused for 30 s, so the router is never hammered (`src/audit.cpp`, `src/webui.cpp`). The GUI also clears the password after a failed login and never retries on its own.
- 1.0.3: VPN overlays. Radmin VPN (26/8), Hamachi (25/8), Tailscale/CGNAT (100.64/10), and ZeroTier/WireGuard/OpenVPN/FortiClient/AnyConnect/GlobalProtect adapters are detected. Their peers are labelled (`info.vpn_overlay`, "Virtual: Radmin VPN peer"), grouped under the overlay subnet, left out of the flat-network check, and not port-scanned unless you pass `--include-vpn`. A new `vpn_overlay_*` finding (medium for Radmin/Hamachi, info otherwise) gives fixes specific to each VPN.
- 1.0.7: hosts over Tailscale and relayed VPN links are found. Before, VPN peers were never discovered at all (only the LAN got an ARP sweep, which can't cross a layer-3 tunnel, and a Tailscale adapter picked with `-i` swept a slice of 100.64/10 around its own address). Now: Tailscale peers are always listed from `tailscale status --json` with hostname, OS, online/offline and direct vs relayed (DERP region); every overlay adapter's neighbour cache and /32 routes add peers (Radmin, ZeroTier, WireGuard). With `--include-vpn` (GUI: "Also scan VPN peers"), or when scanning from the VPN adapter, peers are probed unicast with long timeouts for relayed paths (ICMP 2.5 s twice, then TCP on 445/3389/22/80/443/135/139/5985/5900/8080/53/8443, since Windows drops ping by default), port-scanned with a 2.5 s timeout, offline Tailscale peers are skipped, small overlays (up to /22) are swept, and subnets behind Tailscale subnet routers are swept. Ranges or IPs typed with `--range` are always scanned, VPN or not, and get the long timeouts when they route through a VPN. Tests: `test/test_tailscale.cpp` (JSON reader + peer parsing, sample in `test/data/`).
- 1.0.6: SMBv1 false positive fixed. A server with SMB1 off (Samba/Synology "minimum SMB2") still answers the SMB1 negotiate with success + "no dialect acceptable" (DialectIndex 0xFFFF); only a full NT LM 0.12 response (WordCount 17, dialect 0) counts now. Regression test: `test/test_smb1.cpp`, live against two Samba servers with `test/samba_smb1_test.sh`.
- 1.0.5: `--host IP` (repeatable) audits only that device: no sweeps, no DHCP/mDNS/SSDP, no AD or public lookups; VPN peers are allowed when named explicitly. `/api/mikrotik` in `--ui` reads ethernet ports, bridge hosts, ARP and DHCP leases with one login (same 30 s refusal after a failed login, never retried). LLMNR/NetBIOS/WPAD fix text now gives exact commands. Blink accepts CDP-style "bridge/ether5" names.
- 1.0.4: the Radmin/Hamachi fix assumes legitimate use (staff reaching a file server). It restricts SMB scope to LAN + VPN range, cleans up members, sets a strong password and hardens SMB. Removal or a Public profile is only the fallback when nobody should be using it.

## Code map
- `Services/EngineService.cs`: finds/extracts the engine, runs it, strips ANSI, parses `[+]/[*]/[!]/[-]` log lines, and sends Ctrl+C via AttachConsole/GenerateConsoleCtrlEvent
- `Services/RackService.cs`: rack app process + `/api/identify|label|blink|state|quit`
- `Models/ScanData.cs`: tolerant `scan.json` parser (same format as the Python version)
- `Controls/`: `TilePanel`, `LineIcon`, `SparkChart`, `ScoreGauge`, `HBar`, `TopologyView`, `RackView`
- `Styles/Theme.axaml`: palette (WindowBg/Panel/PanelBorder/Muted/Accent/AccentDim, chart colours, terminal One Dark)

## Status
Builds and publishes cleanly. All pages were rendered headlessly against a sample scan from the engine's test suite.
**Not yet run on real Windows**: the first field test should check adapter listing, a full scan with stop, and identify/blink with Npcap.
