using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace NetReconDesk.Services.Vendors;

/// <summary>A complete config as the device printed it.</summary>
public sealed record DeviceConfig(string Device, string Text, string Source, string Warning = "");

/// <summary>
/// Reads the whole configuration of a device: RouterOS "/export", or "show running-config" and its relatives over SSH.
/// One login, never retried. An answer that stops half way is an error, never a backup.
/// </summary>
public static class ConfigReader
{
    /// <summary>Logins that lead to a device with a text config. Controllers and cloud accounts have none.</summary>
    public static bool Supports(VendorAccount a) => a.Kind is "mikrotik" or "aruba" || a.Info.Method == "ssh";

    /// <summary>Address without scheme and port.</summary>
    public static string HostOnly(VendorAccount a) => Regex.Replace(a.Host.Trim(), @"^https?://", "").Split(':', '/')[0];

    /// <summary>The port in the login is the API port for MikroTik and Aruba REST logins, so those have their own SSH port.</summary>
    public static int SshPort(VendorAccount a)
    {
        if (a.Info.Method != "ssh") return a.SshPort > 0 ? a.SshPort : 22;
        var m = Regex.Match(a.Host.Trim(), @":(\d+)$");
        return m.Success ? int.Parse(m.Groups[1].Value) : a.Port > 0 ? a.Port : 22;
    }

    /// <summary>The login of the device with this address: same address, or a MikroTik that has it on one of its interfaces.</summary>
    public static VendorAccount? LoginFor(string site, string ip)
    {
        if (ip.Length == 0) return null;
        var list = VendorService.Store.Accounts.Where(a => Supports(a) && VendorService.ForSite(a, site) && VendorService.UsableNow(a, site)).ToList();
        if (list.FirstOrDefault(a => HostOnly(a) == ip) is { } same) return same;
        if (list.All(a => a.Kind != "mikrotik")) return null;
        foreach (var p in VendorService.LoadCache(site).Where(p => p.MikrotikJson.Length > 0))
            try
            {
                if (JsonNode.Parse(p.MikrotikJson)?["addresses"] is JsonArray ads && ads.Any(x => x?["address"]?.ToString().Split('/')[0] == ip) && list.FirstOrDefault(a => a.Id == p.AccountId) is { } a) return a;
            }
            catch (System.Text.Json.JsonException) { }
        return null;
    }

    public static async Task<DeviceConfig> ReadAsync(VendorAccount a, string site, CancellationToken ct)
    {
        if (!Supports(a)) throw new VendorException($"{a.Info.Title} has no text config to back up. Use the controller's own backup.");
        // the same private address usually exists on the network this PC is on: never send this site's password there
        if (!VendorService.UsableNow(a, site))
            throw new VendorException($"{site} is set to Remote site, so {a.Host} is not reachable from here. When you are on site or connected by VPN, turn Remote site off on the login with the public address.");
        if (HostOnly(a).Length == 0) throw new VendorException("This login has no address.");
        if (a.User.Length == 0) throw new VendorException("This login has no username.");
        if (a.GetSecret().Length == 0) throw new VendorException("The password of this login is not saved. Type it again on the Vendor logins page.");
        try
        {
            if (a.Kind == "mikrotik") return a.ConfigViaApi ? await RouterOsApi.ExportAsync(a, ct) : await Task.Run(() => MikrotikSsh(a, ct), ct);
            return await Task.Run(() => CliSsh(a, ct), ct);
        }
        catch (Exception e) when (ct.IsCancellationRequested && e is SshException or ObjectDisposedException or VendorException && !e.Message.Contains("netrecon-tmp-")) { ct.ThrowIfCancellationRequested(); throw; }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (VendorException) { throw; }
        catch (Exception e) when (e is OperationCanceledException or SshOperationTimeoutException) { throw new VendorException($"{HostOnly(a)} stopped answering. Nothing was saved."); }
        catch (Exception e) when (e is SshException or IOException or SocketException or ObjectDisposedException) { throw new VendorException($"The connection to {HostOnly(a)} was lost ({e.Message}). Nothing was saved."); }
    }

    // ------------------------------------------------------------------ MikroTik over SSH (nothing is written on the router)

    private static DeviceConfig MikrotikSsh(VendorAccount a, CancellationToken ct)
    {
        var host = HostOnly(a);
        int port = SshPort(a);
        using var client = SshCliConnector.Client(host, port, a.User, a.GetSecret());
        using var stop = ct.Register(() => { try { client.Disconnect(); } catch { } });
        try { client.Connect(); }
        catch (SshAuthenticationException) { throw new VendorException($"{host} refused the SSH login of {a.User}. Check the password, and that the user's group has the ssh policy (System → Users → Groups). Nothing is retried automatically."); }
        catch (Exception e) when (!ct.IsCancellationRequested) { throw new VendorException($"Could not open SSH to {host}:{port} ({e.Message}). Turn SSH on in IP → Services and allow this PC, set the right SSH port, or tick \"Read through the API\"."); }
        ct.ThrowIfCancellationRequested();

        string Run(string cmd, int seconds)
        {
            using var c = client.CreateCommand(cmd);
            c.CommandTimeout = TimeSpan.FromSeconds(seconds);
            try { return c.Execute().Replace("\r", ""); }
            catch (Exception) when (ct.IsCancellationRequested) { throw new OperationCanceledException(ct); }
        }
        var version = Run(":put [/system resource get version]", 20).Trim();
        var name = Run(":put [/system identity get name]", 20).Trim();
        var text = Run(ExportCommand(version, a.ConfigSecrets), 240);
        return CheckExport(name.Length is > 0 and < 100 && !name.Contains('\n') ? name : a.DisplayName, text, $"SSH {host}");
    }

    /// <summary>RouterOS 7 leaves passwords out unless asked; RouterOS 6 includes them unless told not to.</summary>
    public static string ExportCommand(string version, bool secrets) =>
        version.StartsWith("6.") ? (secrets ? "/export" : "/export hide-sensitive") : (secrets ? "/export show-sensitive" : "/export");

    public static DeviceConfig CheckExport(string device, string text, string source)
    {
        text = text.Replace("\r", "").Trim('\n');
        if (!Regex.IsMatch(text, @"\A# .*\bby RouterOS ", RegexOptions.None))
            throw new VendorException($"The router did not return an export: \"{Short(text)}\". The user needs the read policy (and sensitive, to include passwords). Nothing was saved.");
        if (Regex.IsMatch(text, @"^#\s*interrupted", RegexOptions.Multiline | RegexOptions.IgnoreCase)) throw new VendorException("The router interrupted the export. Nothing was saved, try again.");
        if (!text.Split('\n').Any(l => l.StartsWith('/'))) throw new VendorException("The export has no configuration in it. Nothing was saved, try again.");
        var failed = Regex.Matches(text, @"^#\s*error exporting\s+(.+)$", RegexOptions.Multiline | RegexOptions.IgnoreCase).Select(m => m.Groups[1].Value.Trim()).ToList();
        return new DeviceConfig(device, text, source, failed.Count > 0 ? $"The router could not export: {string.Join(", ", failed)}." : "");
    }

    private static string Short(string s) { s = Regex.Replace(s.Trim(), @"\s+", " "); return s.Length == 0 ? "empty answer" : s.Length > 160 ? s[..160] + "…" : s; }

    // ------------------------------------------------------------------ switches and routers with a CLI

    public static string[] Commands(string kind) => kind switch
    {
        "cisco" or "aruba" => new[] { "show running-config" },
        "dlink" => new[] { "show config current_config", "show running-config" },
        "hp" => new[] { "show running-config", "display current-configuration" },
        _ => new[] { "show running-config", "display current-configuration", "show configuration" },
    };

    private static DeviceConfig CliSsh(VendorAccount a, CancellationToken ct)
    {
        var host = HostOnly(a);
        using var client = SshCliConnector.Client(host, SshPort(a), a.User, a.GetSecret());
        using var stop = ct.Register(() => { try { client.Disconnect(); } catch { } });
        SshCliConnector.Connect(client, host, SshPort(a));
        using var shell = client.CreateShellStream("vt100", 250, 48, 1600, 1200, 1 << 16);
        bool closed = false;
        shell.Closed += (_, _) => closed = true;
        (string text, bool done) ReadText(ShellStream sh, string? pr, double max, double quiet, CancellationToken c) => ReadShell(sh, pr, max, quiet, () => closed || !client.IsConnected, c);
        var banner = ReadText(shell, null, 8, 1.2, ct).text;
        if (Regex.IsMatch(banner, @"press any key|continue", RegexOptions.IgnoreCase)) { shell.Write(" "); banner = ReadText(shell, null, 5, 1.2, ct).text; }
        var prompt = LastLine(banner);
        if (!Regex.IsMatch(prompt, @"[#>$%\]]$")) throw new VendorException($"{host} did not show a command prompt after the login (\"{Short(prompt)}\"). Nothing was saved.");
        foreach (var off in SshCliConnector.PagerOff.Append("screen-length disable")) { shell.WriteLine(off); ReadText(shell, prompt, 10, 4, ct); }

        var answers = new List<string>();
        foreach (var cmd in Commands(a.Kind))
        {
            shell.WriteLine(cmd);
            // "Building configuration..." can take a while on a slow switch, so silence alone is not the end: only the prompt is
            var (raw, done) = ReadText(shell, prompt, 300, 45, ct);
            var lines = raw.Split('\n').ToList();
            if (lines.Count > 0 && lines[0].Contains(cmd)) lines.RemoveAt(0);
            if (done) lines.RemoveAt(lines.Count - 1);
            var text = string.Join("\n", lines.Select(l => l.TrimEnd())).Trim('\n');
            if (Refused(text)) { answers.Add(text); continue; }
            if (!done) throw new VendorException($"{host} stopped in the middle of \"{cmd}\". An incomplete config is not saved, try again.");
            // no "exit" here: see SshCliConnector.RunCommands
            var name = Regex.Match(prompt, @"[A-Za-z0-9][A-Za-z0-9_.\-]*(?=[^A-Za-z0-9]*$|\()").Value;
            var host2 = Regex.Match(text, @"^\s*(?:hostname|sysname)\s+""?([^""\s]+)", RegexOptions.Multiline | RegexOptions.IgnoreCase).Groups[1].Value;
            return new DeviceConfig(host2.Length > 0 ? host2 : name.Length > 0 ? name : a.DisplayName, text, $"SSH {host}, {cmd}");
        }
        throw new VendorException($"{host} did not give its config (\"{Short(answers.LastOrDefault(x => x.Length > 0) ?? "")}\"). " +
            (prompt.EndsWith('>') ? "This user lands in the limited mode (prompt \">\"): use one with full rights, on Cisco privilege 15." : "The user may not be allowed to read the configuration.") + " Nothing was saved.");
    }

    /// <summary>An error message instead of a config.</summary>
    public static bool Refused(string text)
    {
        int lines = text.Split('\n').Count(l => l.Trim().Length > 0);
        return lines < 4 || lines < 12 && Regex.IsMatch(text, @"invalid input|unrecogni[sz]ed command|unknown command|incomplete command|ambiguous command|command not found|available commands|next possible|not authorized|authorization failed|permission denied|access denied|% ?invalid|insufficient privilege", RegexOptions.IgnoreCase);
    }

    private static readonly Regex More = new(@"(<?-{2,}\s*\(?more\)?\b.*|\bmore: <space>.*|press any key to continue.*|(CTRL\+C|\bq) .*\b(quit|next page)\b.*)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Reads until the prompt is back (done = true), until it was quiet for a while, or until the time is up. Pages through "--More--".</summary>
    private static (string text, bool done) ReadShell(ShellStream s, string? prompt, double maxSeconds, double quietSeconds, Func<bool> gone, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var end = DateTime.UtcNow.AddSeconds(maxSeconds);
        var last = DateTime.UtcNow;
        while (DateTime.UtcNow < end)
        {
            ct.ThrowIfCancellationRequested();
            var chunk = s.Read();
            if (chunk.Length > 0) { sb.Append(chunk); last = DateTime.UtcNow; continue; }
            var idle = DateTime.UtcNow - last;
            if (sb.Length > 0 && idle > TimeSpan.FromMilliseconds(150))
            {
                var tail = Screen(sb.ToString(Math.Max(0, sb.Length - 600), Math.Min(600, sb.Length)));
                if (prompt is not null && LastLine(tail) == prompt && tail.Contains('\n')) return (Screen(sb.ToString()), true);
                if (prompt is not null && More.IsMatch(LastLine(tail))) { s.Write(" "); sb.Append(PageMark); last = DateTime.UtcNow; continue; }
            }
            if (gone() && idle > TimeSpan.FromSeconds(1)) break;
            if (idle > TimeSpan.FromSeconds(quietSeconds) && (sb.Length > 0 || prompt is not null)) break;
            Thread.Sleep(40);
        }
        return (Screen(sb.ToString()), false);
    }

    /// <summary>Marks where a page was turned: the pager's own text is wiped there, whatever the device does to erase it.</summary>
    private const char PageMark = '\uE000';

    private static string LastLine(string s) => s.Split('\n').LastOrDefault(l => l.Trim().Length > 0)?.Trim() ?? "";

    /// <summary>What a terminal would show: carriage returns, backspaces and erase codes are applied, colours dropped.</summary>
    public static string Screen(string s)
    {
        var done = new StringBuilder(s.Length);
        var line = new StringBuilder();
        int col = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            switch (c)
            {
                case '\n': done.Append(line).Append('\n'); line.Clear(); col = 0; break;
                case '\r': col = 0; break;
                case '\b': if (col > 0) col--; break;
                case PageMark:
                    var m = More.Match(line.ToString());
                    if (m.Success) line.Length = m.Index;
                    // some devices blank the pager text with spaces, others just go on
                    col = Math.Min(col, line.Length);
                    break;
                case '\x1B':
                    var e = Regex.Match(s.Substring(i, Math.Min(24, s.Length - i)), @"^\x1B(?:\[([0-9;?]*)([A-Za-z])|[()][A-Z0-9]|[=>78EDM])");
                    if (!e.Success) break;
                    i += e.Length - 1;
                    if (e.Value == "\x1BE") { done.Append(line).Append('\n'); line.Clear(); col = 0; }   // HP: next line
                    else if (e.Groups[2].Value == "K") { if (e.Groups[1].Value is "2") line.Clear(); else if (e.Groups[1].Value is "" or "0" && col < line.Length) line.Length = col; if (col > line.Length) line.Append(' ', col - line.Length); }
                    else if (e.Groups[2].Value is "H" or "G") col = 0;
                    else if (e.Groups[2].Value == "D") col = Math.Max(0, col - (int.TryParse(e.Groups[1].Value, out var n) ? n : 1));
                    break;
                default:
                    if (c < ' ' && c != '\t') break;
                    if (col < line.Length) line[col] = c; else line.Append(c);
                    col++;
                    break;
            }
        }
        return done.Append(line).ToString();
    }
}
