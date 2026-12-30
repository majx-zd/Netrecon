using System;
using System.Linq;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>Settings page, "Email reports": the SMTP server the scheduled scans send through.</summary>
public partial class MailSettingsViewModel : ViewModelBase
{
    public Choice[] Securities { get; } = { new("starttls", "STARTTLS (usually port 587)"), new("ssl", "SSL/TLS (usually port 465)"), new("none", "No encryption (port 25)") };

    [ObservableProperty] private string _host = "";
    [ObservableProperty] private decimal? _port = 587;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(Unencrypted))] private Choice? _security;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(Unencrypted))] private string _user = "";
    [ObservableProperty] private string _password = "";
    [ObservableProperty] private string _passwordHint = "";
    [ObservableProperty] private string _from = "";
    [ObservableProperty] private string _to = "";
    [ObservableProperty] private bool _acceptSelfSigned;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private bool _ok;
    [ObservableProperty] private bool _busy;

    public bool Unencrypted => Security?.Key == "none" && !string.IsNullOrWhiteSpace(User);

    public MailSettingsViewModel()
    {
        var m = AppState.Settings.Mail;
        _host = m.Host; _user = m.User; _from = m.From; _to = m.To; _acceptSelfSigned = m.AcceptSelfSigned; _port = m.Port;
        _security = Securities.FirstOrDefault(s => s.Key == m.Security) ?? Securities[0];
        Hint();
    }

    private void Hint() => PasswordHint = AppState.Settings.Mail.Secret.Length > 0 ? "saved, type to replace" : "";

    partial void OnSecurityChanged(Choice? value)
    {
        if (Port is 25 or 465 or 587) Port = value?.Key switch { "ssl" => 465, "none" => 25, _ => 587 };
    }

    [RelayCommand]
    private void Save() => TrySave();

    private bool TrySave()
    {
        Ok = false;
        var to = MailService.ParseRecipients(To ?? "", out var bad);
        var old = AppState.Settings.Mail;
        var user = (User ?? "").Trim();
        var m = new MailSettings
        {
            Host = (Host ?? "").Trim(), Port = (int)(Port ?? 587), Security = Security?.Key ?? "starttls", User = user,
            From = (From ?? "").Trim(), To = string.Join(", ", to), AcceptSelfSigned = AcceptSelfSigned,
            Secret = user.Length == 0 ? "" : !string.IsNullOrEmpty(Password) ? SecretBox.Protect(Password) : old.Secret,
        };
        // an emptied form turns email off
        bool off = m.Host.Length == 0 && m.From.Length == 0;
        Status = bad.Length > 0 ? bad : off ? "" : MailService.Problem(m);
        if (Status.Length == 0 && !off && user.Length > 0 && m.Secret.Length == 0) Status = "Enter the password.";
        if (Status.Length > 0) return false;
        AppState.Settings.Mail = m;
        AppState.Settings.Save();
        Password = "";
        Hint();
        Status = off ? "Email is off." : "Saved.";
        Ok = true;
        return true;
    }

    [RelayCommand]
    private async Task TestAsync()
    {
        if (Busy || !TrySave()) return;
        Ok = false;
        var m = AppState.Settings.Mail;
        var to = MailService.ParseRecipients(m.To, out _);
        if (!m.IsSet) { Status = "Enter the mail server and sender first."; return; }
        if (to.Count == 0) { Status = "Enter at least one recipient for the test."; return; }
        Busy = true;
        Status = "Sending a test email…";
        try
        {
            await Task.Run(() => MailService.SendAsync(m, to, "NetRecon test email", "Email from NetRecon works. Reports of scheduled scans will be sent through this server."));
            Ok = true;
            Status = $"Saved. The server accepted the test email for {string.Join(", ", to)}.";
        }
        catch (MailException e)
        {
            Status = "Saved, but the test failed. " + e.Message;
            if (e.LoginRefused) { m.LoginRefused = true; AppState.Settings.Save(); }
        }
        catch (Exception e) { Status = "Saved, but the test failed. " + e.Message; }
        finally { Busy = false; }
    }
}
