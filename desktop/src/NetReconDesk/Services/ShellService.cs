using System;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace NetReconDesk.Services;

/// <summary>
/// Opens a terminal on the local (Windows) machine and starts an SSH session to a device.
/// Prefers Windows Terminal (wt.exe) when present, falls back to a cmd.exe console window.
/// The window is kept open after ssh exits (cmd /k) so connection errors stay visible.
/// </summary>
public static class ShellService
{
    // conservative: a host must look like an IPv4/IPv6 address or a DNS name, nothing a shell could abuse.
    private static readonly Regex HostOk = new(@"^[A-Za-z0-9._:\-]+$", RegexOptions.Compiled);
    private static readonly Regex UserOk = new(@"^[A-Za-z0-9._\-\\]+$", RegexOptions.Compiled);

    /// <summary>True if the host string is safe to pass to a shell.</summary>
    public static bool ValidHost(string host) => host.Length > 0 && host.Length <= 255 && HostOk.IsMatch(host);

    /// <summary>
    /// Build the ssh command line (without the terminal wrapper). Returns "" if the host is invalid.
    /// user and port come from settings; port 22 is left implicit.
    /// </summary>
    public static string SshCommand(string host, string user, int port)
    {
        if (!ValidHost(host)) return "";
        user = (user ?? "").Trim();
        if (user.Length > 0 && !UserOk.IsMatch(user)) user = "";          // ignore a malformed remembered user
        var target = user.Length > 0 ? user + "@" + host : host;
        var p = port is >= 1 and <= 65535 && port != 22 ? $" -p {port}" : "";
        return $"ssh{p} {target}";
    }

    /// <summary>
    /// Open a terminal and SSH to <paramref name="host"/>. Uses the remembered SSH user / port from settings.
    /// No-op (returns false) off Windows or when the host is invalid.
    /// </summary>
    public static bool OpenSsh(string host)
    {
        var s = AppState.Settings;
        return OpenSsh(host, s.SshUser, s.SshPort);
    }

    public static bool OpenSsh(string host, string user, int port)
    {
        var ssh = SshCommand(host, user, port);
        if (ssh.Length == 0) return false;
        if (!OperatingSystem.IsWindows()) return false;                   // the GUI ships for Windows; nothing to open elsewhere

        var title = $"NetRecon SSH {host}";
        // 1) Windows Terminal, if installed
        try
        {
            Process.Start(new ProcessStartInfo("wt.exe")
            {
                UseShellExecute = true,
                Arguments = $"new-tab --title \"{title}\" cmd /k {ssh}",
            });
            return true;
        }
        catch (Exception) { /* wt not present — fall through */ }

        // 2) plain cmd.exe console window; /k keeps it open so errors are visible
        try
        {
            Process.Start(new ProcessStartInfo("cmd.exe")
            {
                UseShellExecute = true,
                Arguments = $"/k {ssh}",
            });
            return true;
        }
        catch (Exception) { return false; }
    }
}
