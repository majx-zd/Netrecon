# NetRecon

Network discovery, documentation and security audit for small and mid-size networks. NetRecon scans a site, shows what every device is, draws the rack and the topology map, checks for security problems and explains how to fix them, and writes the reports.

> **Only scan networks you own or are authorised to assess.**

| Folder | What it is |
|---|---|
| [`desktop/`](desktop/) | Windows app 0.65.0: Avalonia GUI on .NET 8 |
| [`desktop/engine/`](desktop/engine/) | The scan engine 1.0.18: native C++, one exe with no dependencies |
| [`android/`](android/) | Android app 1.3.0: Avalonia on .NET 9, with the engine ported to C# |

## Features

**Discover**
- Scan profiles from quick to deep, several sites (customers) kept apart, scheduled scans
- Finds devices with ARP, ICMP, TCP, mDNS, SSDP, NetBIOS, SNMP v2c / v3 and, with [Npcap](https://npcap.com), LLDP / CDP
- Tells routers, switches, access points, cameras, phones, NAS, servers and virtual machines apart
- Live Discover page for devices that announce themselves (MikroTik, Ubiquiti, TP-Link, Hikvision, Dahua, ONVIF and others)

**Document**
- Rack view with real faceplates and ports, drag-and-drop cables, cable schedule, undo / redo
- Network planner: VLANs, DHCP, PoE and routing simulated before you build, with a check that can fix the problems it finds
- Interactive topology map, IP address management, device notes and favorites
- Reads MikroTik, UniFi, Omada, Aruba, Meraki, and Cisco / HP / D-Link over SSH, with your own logins

**Secure**
- Security audit without passwords or exploits: each finding has evidence, why it matters and how to fix it
- RouterOS firmware versions checked against known vulnerabilities
- Passive Wi-Fi review: open and weak networks, possible rogue access points

**Monitor**
- Alerts, change timeline, uptime, bandwidth history, syslog receiver
- Config backup with history and compare
- Ping, traceroute, port traffic, Wake-on-LAN

**Report**
- Branded client report as PDF, technical reports as PDF, Excel, Word and TXT
- Email reports, export of the rack and map as PNG / SVG, export and import of a whole site

The full list per version is in [`desktop/README.md`](desktop/README.md) and [`android/README.md`](android/README.md).

## Build the Windows app

You need the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) and, for the engine, Visual Studio 2022 with C++ and CMake (or MinGW-w64).

Get the source:

```powershell
git clone https://github.com/majx-zd/Netrecon.git
```

```powershell
cd Netrecon
```

Optional: download the IEEE list of MAC address vendors, so devices show their manufacturer. It needs Python 3 and is not part of this repository. Without it only a short built-in list is used.

```powershell
python tools\fetch_oui.py
```

Build the engine in the "x64 Native Tools Command Prompt for VS 2022":

```bat
cd desktop\engine
```

```bat
build_msvc.bat
```

```bat
copy build\Release\netrecon.exe ..\src\NetReconDesk\engine\netrecon.exe
```

Or build the engine on Linux or WSL with MinGW-w64, from the repository folder:

```bash
sudo apt install mingw-w64
```

```bash
cd desktop/engine && ./build_mingw.sh && cp build/netrecon.exe ../src/NetReconDesk/engine/
```

Then build the app, from the repository folder. The engine is embedded in it; without `netrecon.exe` the app builds but cannot scan.

```powershell
dotnet publish desktop\src\NetReconDesk -c Release -r win-x64
```

The result is one file: `desktop\src\NetReconDesk\bin\Release\net8.0\win-x64\publish\NetRecon.exe`.

## Build the Android app

You need the .NET 9 SDK, the Android SDK and a JDK. More in [`android/BUILD.md`](android/BUILD.md).

```powershell
dotnet workload install android
```

```powershell
dotnet build android\NetRecon.Android -c Release
```

## Screenshots

There are no images in the repository yet. Screenshots exist for the dashboard, devices, rack view, network planner, topology map, security page and client report, and will be added here.

## Good to know

- The audit does not guess passwords, apart from trying anonymous FTP and the SNMP communities `public` and `private`, and does not exploit anything.
- Most features were tested against simulated devices. Reports from real networks are welcome; please remove customer data before you post them.
- The exe is not signed, so Windows SmartScreen and some antivirus programs may warn about it.

## License

[MIT](LICENSE). The libraries used and their licenses are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

MikroTik, Ubiquiti, Cisco and all other product names and trademarks belong to their owners. They are used only to identify devices. NetRecon is not affiliated with or endorsed by any of them.
