using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace NetReconDesk.Services.Vendors;

/// <summary>
/// Read-only SSH CLI pull (Cisco IOS / IOS-XE / CBS, D-Link, HP / Aruba, other Cisco-like CLIs).
/// Opens one interactive shell, turns paging off, runs "show" commands and parses what it understands.
/// </summary>
public static class SshCliConnector
{
    public static string[] Commands(string kind) => kind switch
    {
        "cisco" => new[] { "show version", "show inventory", "show interfaces status", "show vlan brief", "show interfaces trunk", "show mac address-table", "show ip arp", "show cdp neighbors detail", "show lldp neighbors detail" },
        "dlink" => new[] { "show switch", "show ports", "show vlan", "show fdb", "show arpentry", "show lldp remote_ports" },
        "hp" => new[] { "show system", "show modules", "show version", "show interfaces brief", "show vlans", "show mac-address", "show arp", "show lldp info remote-device" },
        _ => new[] { "show version", "show system", "show interfaces status", "show interfaces brief", "show vlan", "show mac address-table", "show mac-address", "show fdb", "show arp", "show lldp neighbors" },
    };

    internal static readonly string[] PagerOff = { "terminal length 0", "terminal datadump", "no page", "disable clipaging", "screen-length 0 temporary", "terminal pager 0" };

    public static async Task<VendorPull> PullAsync(VendorAccount a, CancellationToken ct, Action<ScanStep>? step = null)
    {
        var pass = a.GetSecret();
        if (a.User.Length == 0) throw new VendorException("Enter the SSH username.");
        var host = a.Host.Trim();
        int port = a.Port > 0 ? a.Port : 22;
        if (host.Contains(':') && int.TryParse(host[(host.LastIndexOf(':') + 1)..], out var hp)) { port = hp; host = host[..host.LastIndexOf(':')]; }
        var outputs = await Task.Run(() => RunCommands(host, port, a.User, pass, Commands(a.Kind), ct, step), ct);
        var dev = Parse(a.Kind, host, outputs);
        var pull = new VendorPull { Source = $"SSH {host}" };
        pull.Devices.Add(dev.device);
        pull.Vlans.AddRange(dev.vlans);
        pull.Note = $"{dev.device.Name}: {dev.device.Model}, {dev.device.Ports.Count} ports, {dev.device.Ports.Sum(p => p.Clients.Count)} MACs learned, {dev.vlans.Count} VLANs.";
        return pull;
    }

    /// <summary>A client that offers the password both ways devices ask for it. Not connected yet.</summary>
    internal static SshClient Client(string host, int port, string user, string pass)
    {
        var auth = new List<AuthenticationMethod> { new PasswordAuthenticationMethod(user, pass) };
        var kbd = new KeyboardInteractiveAuthenticationMethod(user);
        kbd.AuthenticationPrompt += (_, e) => { foreach (var p in e.Prompts) p.Response = pass; };
        auth.Add(kbd);
        return new SshClient(new ConnectionInfo(host, port, user, auth.ToArray()) { Timeout = TimeSpan.FromSeconds(10) });
    }

    internal static void Connect(SshClient client, string host, int port)
    {
        try { client.Connect(); }
        catch (SshAuthenticationException) { throw new VendorException($"SSH login to {host} failed (wrong username or password). Nothing is retried automatically."); }
        catch (Exception e) { throw new VendorException($"Could not open SSH to {host}:{port} ({e.Message}). Check that SSH is enabled on the device."); }
    }

    public static Dictionary<string, string> RunCommands(string host, int port, string user, string pass, string[] commands, CancellationToken ct, Action<ScanStep>? step = null)
    {
        using var client = Client(host, port, user, pass);
        Connect(client, host, port);

        var result = new Dictionary<string, string>();
        using var shell = client.CreateShellStream("vt100", 200, 48, 1600, 1200, 1 << 16);
        var banner = ReadUntilQuiet(shell, TimeSpan.FromSeconds(6), null, ct);
        // some switches (D-Link, HP) show a "press any key" splash first
        if (Regex.IsMatch(banner, @"press any key|continue", RegexOptions.IgnoreCase)) { shell.Write(" "); banner += ReadUntilQuiet(shell, TimeSpan.FromSeconds(4), null, ct); }
        var prompt = LastLine(banner);
        result["_banner"] = banner;
        result["_prompt"] = prompt;
        int n = 0, total = PagerOff.Length + commands.Length;
        foreach (var cmd in PagerOff.Concat(commands))
        {
            step?.Invoke(new((double)n / total, $"Command {n + 1} of {total}"));
            n++;
            ct.ThrowIfCancellationRequested();
            shell.WriteLine(cmd);
            var outText = ReadUntilQuiet(shell, TimeSpan.FromSeconds(25), prompt, ct, shell);
            result[cmd] = Clean(outText, cmd, prompt);
        }
        // no "exit": when the device closes the shell while SSH.NET 2026.0.1 disposes it, the two can wait for each other forever
        return result;
    }

    private static readonly Regex More = new(@"(--\s*more\s*--|<--- more --->|-- more --, next page|press any key to continue|more: <space>|\bq quit\b.*space|next page)", RegexOptions.IgnoreCase);

    private static string ReadUntilQuiet(ShellStream s, TimeSpan max, string? prompt, CancellationToken ct, ShellStream? pager = null)
    {
        var sb = new StringBuilder();
        var end = DateTime.UtcNow + max;
        var lastData = DateTime.UtcNow;
        while (DateTime.UtcNow < end && !ct.IsCancellationRequested)
        {
            var chunk = s.Read();
            if (chunk.Length > 0)
            {
                sb.Append(chunk);
                lastData = DateTime.UtcNow;
                var tail = sb.Length > 200 ? sb.ToString(sb.Length - 200, 200) : sb.ToString();
                if (pager is not null && More.IsMatch(LastLine(tail))) { pager.Write(" "); continue; }
                if (prompt is { Length: > 0 } && LastLine(tail).Trim().EndsWith(prompt.Trim()) ) { Thread.Sleep(150); if (s.DataAvailable) continue; break; }
            }
            else
            {
                if (prompt is null && sb.Length > 0 && DateTime.UtcNow - lastData > TimeSpan.FromMilliseconds(900)) break;
                if (prompt is not null && DateTime.UtcNow - lastData > TimeSpan.FromSeconds(4) && Regex.IsMatch(LastLine(sb.ToString()), @"[#>$\]]\s*$")) break;
                Thread.Sleep(60);
            }
        }
        return sb.ToString();
    }

    private static string LastLine(string s)
    {
        s = StripAnsi(s).Replace("\r", "");
        var lines = s.Split('\n');
        for (int i = lines.Length - 1; i >= 0; i--) if (lines[i].Trim().Length > 0) return lines[i].TrimEnd();
        return "";
    }

    private static string StripAnsi(string s) => Regex.Replace(s, @"\x1B\[[0-9;?]*[A-Za-z]|\x1B[()][A-Z0-9]|\x08", "");

    private static string Clean(string raw, string cmd, string prompt)
    {
        var lines = StripAnsi(raw).Replace("\r", "").Split('\n').ToList();
        if (lines.Count > 0 && lines[0].Contains(cmd)) lines.RemoveAt(0);
        if (lines.Count > 0 && prompt.Length > 0 && lines[^1].Trim().EndsWith(prompt.Trim())) lines.RemoveAt(lines.Count - 1);
        var text = string.Join("\n", lines.Where(l => !More.IsMatch(l)));
        // "Invalid input" / "Unrecognized command": treat as empty
        return Regex.IsMatch(text, @"(invalid input|unrecognized command|unknown command|incomplete command|% ?invalid|command not found|available commands|next possible)", RegexOptions.IgnoreCase) && text.Length < 600 ? "" : text;
    }

    // ------------------------------------------------------------------ parsing (pure, unit-tested in the harness)

    private static readonly Regex MacRx = new(@"\b([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|[0-9a-f]{2}([:-])[0-9a-f]{2}(\2[0-9a-f]{2}){4}|[0-9a-f]{6}-[0-9a-f]{6})\b", RegexOptions.IgnoreCase);
    private static readonly Regex IfRx = new(@"^(Gi|Fa|Te|Tw|Fo|Hu|Twe|Eth|Ethernet|GigabitEthernet|FastEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|xe|ge|et|Po|port|Port|eth|lan)?[\-]?\d+([/:]\d+){0,3}$", RegexOptions.IgnoreCase);

    public static (VDevice device, List<VVlan> vlans) Parse(string kind, string host, Dictionary<string, string> o)
    {
        string Out(string k) => o.TryGetValue(k, out var v) ? v : "";
        var all = string.Join("\n", o.Where(kv => !kv.Key.StartsWith("_")).Select(kv => kv.Value));
        var dev = new VDevice { Ip = host, Kind = "switch" };
        var prompt = Out("_prompt");
        var hostname = Regex.Match(prompt, @"^([A-Za-z0-9_.\-]+)").Groups[1].Value;

        // ---- identity
        string Field(string text, string rx) { var m = Regex.Match(text, rx, RegexOptions.IgnoreCase | RegexOptions.Multiline); return m.Success ? m.Groups[1].Value.Trim() : ""; }
        var model = Field(Out("show inventory"), @"PID:\s*([A-Z0-9][\w\-+/]+)");
        if (model.Length == 0) model = Field(all, @"^\s*Model number\s*:\s*(\S+)");
        if (model.Length == 0) model = Field(all, @"^\s*Device Type\s*:\s*(\S+)");                    // D-Link
        if (model.Length == 0) model = Field(all, @"Chassis:\s*([\w\-+]+(?:\s+[A-Z]{1,2}\d{3,}[A-Z]?)?)");   // HP modules
        if (model.Length == 0) model = Field(all, @"^cisco\s+(\S+)\s+\(");
        if (model.Length == 0) model = Field(all, @"^\s*(?:Product|Model|Machine Type|System Type)(?: Name| Number)?\s*:\s*(.+)$");
        var fw = Field(all, @"Version\s+([0-9][\w.()\-]+)");
        if (fw.Length == 0) fw = Field(all, @"(?:Firmware Version|Software revision|Software Version|Runtime Version)\s*:\s*(\S+)");
        var name = Field(all, @"^\s*System Name\s*:\s*(\S+)");
        if (name.Length == 0) name = Field(all, @"^(\S+) uptime is");
        if (name.Length == 0) name = hostname;
        dev.Name = name.Length > 0 ? name : host;
        dev.Serial = Field(all, @"(?:SN:|System serial number\s*:|Serial Number\s*:)\s*(\S+)");
        dev.Firmware = fw;
        var vendor = kind switch { "cisco" => "Cisco", "dlink" => "D-Link", "hp" => "HPE", _ => "" };
        if (vendor.Length == 0)
            vendor = Regex.IsMatch(all, "cisco", RegexOptions.IgnoreCase) ? "Cisco" : Regex.IsMatch(all, @"zyxel", RegexOptions.IgnoreCase) ? "Zyxel" :
                     Regex.IsMatch(all, "netgear", RegexOptions.IgnoreCase) ? "Netgear" : Regex.IsMatch(all, @"huawei|vrp", RegexOptions.IgnoreCase) ? "Huawei" :
                     Regex.IsMatch(all, @"edgeswitch|ubiquiti", RegexOptions.IgnoreCase) ? "Ubiquiti" : Regex.IsMatch(all, @"aruba|procurve|hewlett", RegexOptions.IgnoreCase) ? "HPE" : "";
        dev.Vendor = vendor;
        dev.Model = (vendor + " " + model).Trim();
        if (Regex.IsMatch(model, @"^(ISR|C8\d{2}|C11\d{2}|CISCO\d{4}|RV\d{3})", RegexOptions.IgnoreCase) || Regex.IsMatch(all, @"Cisco IOS XE Software.*(ISR|C8[0-9]{3})", RegexOptions.IgnoreCase)) dev.Kind = "router";

        // ---- ports from "show interfaces status" (Cisco: header-positioned columns)
        var ports = new Dictionary<string, VPort>(StringComparer.OrdinalIgnoreCase);
        VPort Port(string n)
        {
            n = ShortIf(n);
            if (!ports.TryGetValue(n, out var p)) { p = new VPort { Name = n, Index = PortNumber(n), Pvid = 1 }; ports[n] = p; }
            return p;
        }
        ParseColumns(Out("show interfaces status"), new[] { "Port", "Name", "Status", "Vlan", "Duplex", "Speed", "Type" }, row =>
        {
            if (!IfRx.IsMatch(row["Port"])) return;
            var p = Port(row["Port"]);
            p.Label = row.GetValueOrDefault("Name", "");
            var st = row.GetValueOrDefault("Status", "").ToLowerInvariant();
            p.Up = st is "connected" or "up" ? true : st.Length > 0 ? false : null;
            p.Disabled = st is "disabled" or "err-disabled";
            var vl = row.GetValueOrDefault("Vlan", "");
            if (vl == "trunk") p.Trunk = true; else if (int.TryParse(vl, out var v)) p.Pvid = v;
            p.Speed = CiscoSpeed(row.GetValueOrDefault("Speed", ""));
            var type = row.GetValueOrDefault("Type", "");
            p.Media = type.Contains("SFP", StringComparison.OrdinalIgnoreCase) || type.Contains("SFP+", StringComparison.OrdinalIgnoreCase) ? (type.Contains("10G", StringComparison.OrdinalIgnoreCase) ? "sfp+" : "sfp") : type.Contains("Base", StringComparison.OrdinalIgnoreCase) ? "rj45" : "";
        });
        // HP "show interfaces brief":  "  1     100/1000T  | No        Yes     Up     1000FDx   MDIX off  0"
        foreach (Match m in Regex.Matches(Out("show interfaces brief"), @"^\s*([A-Z]?\d+(?:/\d+)*)\s+(\S+)\s*\|\s*\S+\s+(Yes|No)\s+(Up|Down)\s+(\S+)", RegexOptions.Multiline | RegexOptions.IgnoreCase))
        {
            var p = Port(m.Groups[1].Value);
            p.Up = m.Groups[4].Value.Equals("Up", StringComparison.OrdinalIgnoreCase);
            p.Disabled = m.Groups[3].Value.Equals("No", StringComparison.OrdinalIgnoreCase);
            p.Speed = CiscoSpeed(Regex.Match(m.Groups[5].Value, @"\d+").Value);
            p.Media = m.Groups[2].Value.Contains("SFP", StringComparison.OrdinalIgnoreCase) ? "sfp" : "rj45";
        }
        // D-Link "show ports":  " 1     Enabled   Auto/Disabled      1000M/Full/None   Enabled  ..."  or "Link Down"
        foreach (Match m in Regex.Matches(Out("show ports"), @"^\s*(?:\d+:)?(\d+)(?:\s*\((C|F)\))?\s+(Enabled|Disabled)\s+\S+\s+(Link Down|\d+M/\S+)", RegexOptions.Multiline | RegexOptions.IgnoreCase))
        {
            var p = Port(m.Groups[1].Value);
            p.Disabled = m.Groups[3].Value.Equals("Disabled", StringComparison.OrdinalIgnoreCase);
            p.Up = !m.Groups[4].Value.StartsWith("Link Down", StringComparison.OrdinalIgnoreCase);
            if (p.Up == true) p.Speed = CiscoSpeed(Regex.Match(m.Groups[4].Value, @"\d+").Value);
            if (m.Groups[2].Value == "F") p.Media = "sfp";
        }

        // ---- VLANs ("show vlan brief" Cisco, "show vlan" D-Link / "show vlans" HP)
        var vlans = new List<VVlan>();
        foreach (Match m in Regex.Matches(Out("show vlan brief") is { Length: > 0 } vb ? vb : Out("show vlan"), @"^(\d{1,4})\s+(\S+)\s+(active|act/unsup|suspended)\s*(.*)$", RegexOptions.Multiline))
        {
            int id = int.Parse(m.Groups[1].Value);
            if (id is >= 1002 and <= 1005) continue;
            vlans.Add(new VVlan { Id = id, Name = m.Groups[2].Value });
        }
        foreach (Match m in Regex.Matches(Out("show vlan"), @"VID\s*:\s*(\d+)\s+VLAN Name\s*:\s*(\S+)", RegexOptions.IgnoreCase))   // D-Link
            if (vlans.All(v => v.Id != int.Parse(m.Groups[1].Value))) vlans.Add(new VVlan { Id = int.Parse(m.Groups[1].Value), Name = m.Groups[2].Value });
        foreach (Match m in Regex.Matches(Out("show vlans"), @"^\s*(\d{1,4})\s+(\S+)\s+\|\s", RegexOptions.Multiline))   // HP
            vlans.Add(new VVlan { Id = int.Parse(m.Groups[1].Value), Name = m.Groups[2].Value });
        // trunks: "Gi1/0/48    1-4094" (allowed) in "show interfaces trunk"
        var trunkSec = Out("show interfaces trunk");
        var allowedPart = Regex.Match(trunkSec, @"Vlans allowed on trunk\s*\n(.*?)(\n\s*\n|$)", RegexOptions.Singleline | RegexOptions.IgnoreCase);
        if (allowedPart.Success)
            foreach (Match m in Regex.Matches(allowedPart.Groups[1].Value, @"^(\S+)\s+([\d,\-]+)\s*$", RegexOptions.Multiline))
            {
                var p = Port(m.Groups[1].Value);
                p.Trunk = true;
                var list = MerakiConnector.ExpandList(m.Groups[2].Value);
                p.Tagged = list.Count > 200 ? vlans.Select(v => v.Id).Where(v => v != 1).ToList() : list.Where(v => v != p.Pvid && v != 1).ToList();
            }
        foreach (Match m in Regex.Matches(trunkSec, @"^(\S+)\s+on\s+\S+\s+\S+\s+(\d+)\s*$", RegexOptions.Multiline))   // native VLAN
            Port(m.Groups[1].Value).Pvid = int.Parse(m.Groups[2].Value);

        // ---- ARP (MAC → IP)
        var arp = new Dictionary<string, string>();
        foreach (var line in (Out("show ip arp") + "\n" + Out("show arp") + "\n" + Out("show arpentry")).Split('\n'))
        {
            var mm = MacRx.Match(line);
            var im = Regex.Match(line, @"\b(\d{1,3}(?:\.\d{1,3}){3})\b");
            if (mm.Success && im.Success) arp[VendorHttp.NormMac(mm.Value)] = im.Groups[1].Value;
        }

        // ---- MAC table (generic: a MAC, a VLAN number and a port token on one line)
        var macText = new[] { "show mac address-table", "show mac-address", "show fdb" }.Select(Out).FirstOrDefault(t => MacRx.IsMatch(t)) ?? "";
        bool portBeforeVlan = false;
        foreach (var raw in macText.Split('\n'))
        {
            var line = raw.Trim();
            if (Regex.IsMatch(line, @"\bport", RegexOptions.IgnoreCase) && Regex.IsMatch(line, @"vlan|vid", RegexOptions.IgnoreCase) && !MacRx.IsMatch(line))
                portBeforeVlan = Regex.Match(line, @"\bport", RegexOptions.IgnoreCase).Index < Regex.Match(line, @"vlan|vid", RegexOptions.IgnoreCase).Index;
            var mm = MacRx.Match(line);
            if (!mm.Success) continue;
            if (Regex.IsMatch(line, @"\b(CPU|Self|static.*CPU|Router|Switch)\s*$", RegexOptions.IgnoreCase)) continue;
            var toks = line.Remove(mm.Index, mm.Length).Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).ToList();
            string port = "", vlan = "";
            var ifTok = toks.LastOrDefault(t => IfRx.IsMatch(t) && !Regex.IsMatch(t, @"^\d+$"));
            var nums = toks.Where(t => Regex.IsMatch(t, @"^\d{1,4}$")).ToList();
            if (ifTok is not null) { port = ifTok; vlan = nums.FirstOrDefault() ?? ""; }
            else if (nums.Count >= 2) { if (portBeforeVlan) { port = nums[0]; vlan = nums[1]; } else { vlan = nums[0]; port = nums[^1]; } }
            else if (nums.Count == 1) port = nums[0];
            if (port.Length == 0 || port.StartsWith("Po", StringComparison.OrdinalIgnoreCase) && false) continue;
            if (Regex.IsMatch(port, @"^(Vl|Vlan)\d", RegexOptions.IgnoreCase)) continue;
            var mac = VendorHttp.NormMac(mm.Value);
            var p = Port(port.Contains(':') && kind == "dlink" ? port.Split(':')[1] : port);
            if (p.Clients.Any(c => c.Mac == mac)) continue;
            p.Clients.Add(new VClient { Mac = mac, Vlan = vlan, Ip = arp.GetValueOrDefault(mac, "") });
        }

        // ---- CDP / LLDP neighbours (Cisco detail format)
        foreach (var block in Regex.Split(Out("show cdp neighbors detail") + "\n" + Out("show lldp neighbors detail"), @"\n-{5,}\n"))
        {
            var did = Field(block, @"(?:Device ID|System Name)\s*:\s*(\S+)");
            var local = Field(block, @"(?:Interface|Local Intf)\s*:\s*([^,\s]+)");
            var rport = Field(block, @"Port ID(?: \(outgoing port\))?\s*:\s*(\S+)");
            if (did.Length == 0 || local.Length == 0) continue;
            var p = Port(local);
            p.Neighbor = $"{did} {rport}".Trim();
            p.NeighborPort = rport;
            p.IsUplink = true;
        }

        dev.Ports = ports.Values.OrderBy(p => Regex.Replace(p.Name, @"\d+", x => x.Value.PadLeft(6, '0'))).ToList();
        return (dev, vlans);
    }

    /// <summary>Parses fixed-width tables by the positions of their header words.</summary>
    public static void ParseColumns(string text, string[] headers, Action<Dictionary<string, string>> row)
    {
        var lines = text.Replace("\r", "").Split('\n');
        int[]? pos = null;
        string[]? names = null;
        foreach (var line in lines)
        {
            if (pos is null)
            {
                var found = headers.Select(h => (h, i: Regex.Match(line, $@"(?<![A-Za-z]){Regex.Escape(h)}(?![A-Za-z])").Index, ok: Regex.IsMatch(line, $@"(?<![A-Za-z]){Regex.Escape(h)}(?![A-Za-z])"))).Where(x => x.ok).ToList();
                if (found.Count >= 3 && found.Any(f => f.h == headers[0]))
                {
                    found = found.OrderBy(f => f.i).ToList();
                    pos = found.Select(f => f.i).ToArray();
                    names = found.Select(f => f.h).ToArray();
                }
                continue;
            }
            if (line.Trim().Length == 0 || line.TrimStart().StartsWith("---")) continue;
            var d = new Dictionary<string, string>();
            for (int i = 0; i < pos.Length; i++)
            {
                int a = pos[i], b = i + 1 < pos.Length ? pos[i + 1] : line.Length;
                // values can start a little left of their header (right-aligned numbers): widen to the previous gap
                if (a >= line.Length) { d[names![i]] = ""; continue; }
                while (a > 0 && line[a - 1] != ' ') a--;
                if (b < line.Length) while (b > a && b < line.Length && line[b - 1] != ' ' && line[b] != ' ') b--;
                d[names![i]] = line[a..Math.Min(b, line.Length)].Trim();
            }
            if (d.TryGetValue(headers[0], out var first) && first.Length > 0) row(d);
        }
    }

    public static string ShortIf(string n)
    {
        n = n.Trim();
        foreach (var (longName, shortName) in new[] { ("TwentyFiveGigE", "Twe"), ("FortyGigabitEthernet", "Fo"), ("TenGigabitEthernet", "Te"), ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"), ("HundredGigE", "Hu") })
            if (n.StartsWith(longName, StringComparison.OrdinalIgnoreCase)) return shortName + n[longName.Length..];
        return n;
    }

    public static int PortNumber(string n) { var m = Regex.Match(n, @"(\d+)$"); return m.Success ? int.Parse(m.Groups[1].Value) : 0; }

    private static string CiscoSpeed(string s)
    {
        var m = Regex.Match(s ?? "", @"(\d+(?:\.\d+)?)\s*(G)?", RegexOptions.IgnoreCase);
        if (!m.Success) return "";
        var v = double.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        if (m.Groups[2].Success) v *= 1000;
        return VendorHttp.SpeedText(v);
    }
}
