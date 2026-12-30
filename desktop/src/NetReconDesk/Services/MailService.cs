using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>A mail was not sent; the message is meant for the user.</summary>
public sealed class MailException : Exception
{
    public MailException(string message, bool loginRefused = false, bool partly = false) : base(message) { LoginRefused = loginRefused; Partly = partly; }
    public bool LoginRefused { get; }
    /// <summary>Some recipients did get the mail.</summary>
    public bool Partly { get; }
}

/// <summary>Sends reports over SMTP. One attempt per call, nothing is retried.</summary>
public static class MailService
{
    private const long MaxAttachments = 20 * 1024 * 1024;   // most servers refuse mails over 25 MB (attachments grow by a third)

    /// <summary>Splits "a@x.com; b@y.com" and checks every address.</summary>
    public static List<string> ParseRecipients(string text, out string error)
    {
        error = "";
        var list = new List<string>();
        foreach (var p in (text ?? "").Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (!IsAddress(p)) { error = $"\"{p}\" is not an email address."; return new(); }
            if (!list.Contains(p, StringComparer.OrdinalIgnoreCase)) list.Add(p);
        }
        return list;
    }

    private static bool IsAddress(string s) =>
        MailboxAddress.TryParse(s, out var a) && a.Address == s && s.IndexOf('@') is > 0 and var at && at < s.Length - 1;

    /// <summary>Why these settings can't send yet ("" = fine).</summary>
    public static string Problem(MailSettings m)
    {
        if (m.Host.Length == 0) return "Enter the mail server.";
        if (!IsAddress(m.From)) return "Enter the address the reports are sent from.";
        return "";
    }

    public static async Task SendAsync(MailSettings m, IReadOnlyCollection<string> to, string subject, string body, IEnumerable<string>? files = null, CancellationToken ct = default)
    {
        if (Problem(m) is { Length: > 0 } p) throw new MailException(p);
        if (to.Count == 0) throw new MailException("There is no recipient.");
        var password = m.User.Length > 0 ? Vendors.SecretBox.Unprotect(m.Secret) : "";
        if (m.User.Length > 0 && password.Length == 0) throw new MailException("No password is saved for the mail server. Enter it in Settings.");

        var msg = new MimeMessage();
        msg.From.Add(new MailboxAddress("NetRecon", m.From));
        foreach (var t in to) msg.To.Add(MailboxAddress.Parse(t));
        msg.Subject = subject;

        var attach = (files ?? Array.Empty<string>()).Where(File.Exists).ToList();
        var bb = new BodyBuilder { TextBody = body };
        if (attach.Sum(f => new FileInfo(f).Length) > MaxAttachments)
            bb.TextBody += "\n\nThe report is too large to attach. It is saved on the NetRecon PC:\n" + string.Join("\n", attach);
        else
            foreach (var f in attach) await bb.Attachments.AddAsync(f, ct);
        msg.Body = bb.ToMessageBody();

        var refused = new List<string>();
        using var c = new SmtpClient { Timeout = 30000 };
        // many mail server certificates have no reachable revocation list; the certificate itself is still checked
        c.CheckCertificateRevocation = false;
        if (m.AcceptSelfSigned) c.ServerCertificateValidationCallback = (_, _, _, _) => true;
        try
        {
            // StartTls (not StartTlsWhenAvailable): without encryption the password is not sent
            await c.ConnectAsync(m.Host, m.Port, m.Security switch { "ssl" => SecureSocketOptions.SslOnConnect, "none" => SecureSocketOptions.None, _ => SecureSocketOptions.StartTls }, ct);
            if (m.User.Length > 0) await c.AuthenticateAsync(m.User, password, ct);
            var req = new Request(msg);
            await c.SendAsync(req, ct);
            refused = req.Refused;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (AuthenticationException e) { throw new MailException($"{m.Host} refused the user name or password: {e.Message}", loginRefused: true); }
        catch (SslHandshakeException) when (m.Security == "ssl" && m.Port is 587 or 25) { throw new MailException($"{m.Host}:{m.Port} does not speak SSL/TLS from the start. Use STARTTLS for port {m.Port}."); }
        catch (SslHandshakeException) { throw new MailException($"No secure connection to {m.Host}:{m.Port}: its certificate is not trusted, or the encryption setting does not fit the port (587 = STARTTLS, 465 = SSL/TLS)."); }
        catch (NotSupportedException) when (c.IsConnected && m.User.Length > 0 && c.IsSecure) { throw new MailException($"{m.Host} does not accept a user name and password login."); }
        catch (NotSupportedException) when (m.Security == "none") { throw new MailException($"{m.Host}:{m.Port} does not accept a login without encryption. Use STARTTLS or SSL/TLS, or clear the user name."); }
        catch (NotSupportedException) { throw new MailException($"{m.Host}:{m.Port} does not offer STARTTLS. Nothing was sent, so the password did not go out unencrypted."); }
        catch (SmtpCommandException e) { throw new MailException($"{m.Host} refused the mail: {e.Message}" + (e.Mailbox is null ? "" : $" ({e.Mailbox.Address})")); }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException) { throw new MailException($"{m.Host}:{m.Port} did not answer in time."); }
        catch (Exception e) when (e is not MailException) { throw new MailException($"Could not send through {m.Host}:{m.Port}: {e.Message}"); }
        // the server has the mail now: a failed goodbye must not be reported as "not sent"
        try { await c.DisconnectAsync(true, CancellationToken.None); } catch { }
        if (refused.Count > 0) throw new MailException($"{m.Host} refused {string.Join(", ", refused)}. The other recipients got the mail.", partly: true);
    }

    /// <summary>Remembers the recipients the server refused, so that a partly delivered mail is not reported as fully sent.</summary>
    private sealed class Request : SmtpSendRequest
    {
        public Request(MimeMessage m) : base(m) { }
        public List<string> Refused { get; } = new();
        public override void OnRecipientNotAccepted(MailboxAddress mailbox, SmtpResponse response) => Refused.Add($"{mailbox.Address} ({response.ResponseText.Trim()})");
    }
}
