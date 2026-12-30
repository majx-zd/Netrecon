using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;

namespace NetReconDesk.Services.Discovery;

/// <summary>Windows helpers of the Discover page: the firewall rule for the answers, and starting WinBox.</summary>
public static class DiscoveryTools
{
    private const string RuleName = "NetRecon discovery";
    private const string RulePorts = "5678,29809,37020,37810,63321,63323";

    private static string Netsh => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");

    /// <summary>True when our inbound rule exists (needs no admin; the exit code is the same in every Windows language).</summary>
    public static async Task<bool> FirewallRuleExistsAsync()
    {
        if (!OperatingSystem.IsWindows()) return true;
        try
        {
            using var p = Process.Start(new ProcessStartInfo(Netsh, $"advfirewall firewall show rule name=\"{RuleName}\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true });
            if (p is null) return true;
            await p.StandardOutput.ReadToEndAsync();
            await p.WaitForExitAsync();
            return p.ExitCode == 0;
        }
        catch { return true; }
    }

    /// <summary>
    /// Adds the inbound rule (Windows asks for administrator rights). It is limited to this exe and the six UDP ports vendor devices answer on.
    /// Rules of this exe that block UDP (left behind by "Cancel" in the Windows firewall question) win over any allow rule, so its old UDP rules go first.
    /// </summary>
    public static async Task<string> AddFirewallRuleAsync()
    {
        var exe = Environment.ProcessPath ?? "";
        if (!OperatingSystem.IsWindows() || exe.Length == 0) return "Only needed on Windows.";
        if (exe.IndexOfAny(new[] { '"', '%', '&', '^', '!' }) >= 0) return "The folder name of NetRecon.exe has a special character. Move it to a plain folder and try again.";
        var cmd = $"\"{Netsh}\" advfirewall firewall delete rule name=all dir=in program=\"{exe}\" protocol=udp & " +
                  $"\"{Netsh}\" advfirewall firewall add rule name=\"{RuleName}\" dir=in action=allow program=\"{exe}\" protocol=udp localport={RulePorts} profile=any";
        try
        {
            using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"), $"/s /c \"{cmd}\"")
            { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden });
            if (p is null) return "Windows did not start the command.";
            await p.WaitForExitAsync();
            return p.ExitCode == 0 ? "" : "Windows refused the firewall rule (it may be managed by your organisation).";
        }
        catch (Exception) { return "Cancelled: the firewall was not changed."; }
    }

    /// <summary>Starts WinBox with the address filled in. A MAC address works too, also when the router's IP is in another subnet.</summary>
    public static bool StartWinbox(string path, string address)
    {
        if (!File.Exists(path) || !ShellService.ValidHost(address)) return false;
        try
        {
            var i = new ProcessStartInfo(path) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(path) ?? "" };
            i.ArgumentList.Add(address);
            Process.Start(i);
            return true;
        }
        catch { return false; }
    }
}
