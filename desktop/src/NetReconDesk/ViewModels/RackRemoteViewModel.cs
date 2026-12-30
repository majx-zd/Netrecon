using System;
using System.Linq;
using System.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using NetReconDesk.Services;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>"Remote site" switch of the MikroTik API box: the router is reached on its public address and this PC is not at the site.</summary>
public partial class RackViewModel
{
    [ObservableProperty] private bool _mtRemote;
    private bool _showingRemote;
    private CancellationTokenSource? _remoteCts;

    /// <summary>Shown next to the scan button while the site is read only through its router.</summary>
    public string RemoteText => VendorService.RemoteText(Site);
    /// <summary>The site is remote, or the box says so and is about to be used.</summary>
    private bool RemoteNow => VendorService.IsRemote(Site) || (MtRemote && MtHost.Trim().Length > 0);

    /// <summary>This site's saved login for the address in the box, else one that has no site yet.</summary>
    private VendorAccount? BoxAccount(string host, string site)
    {
        var same = VendorService.Store.Accounts.Where(a => a.Kind == "mikrotik" && a.Host.Equals(host, StringComparison.OrdinalIgnoreCase)).ToList();
        return same.FirstOrDefault(a => a.NetSite.Length > 0 && VendorService.ForSite(a, site)) ?? same.FirstOrDefault(a => a.NetSite.Length == 0);
    }

    partial void OnMtHostChanged(string value) => ShowRemote();

    /// <summary>The switch follows the address: the saved login's setting, on for a public address typed in for the first time.</summary>
    private void ShowRemote(bool loginsChanged = false)
    {
        var host = (MtHost ?? "").Trim();
        if (loginsChanged && BoxAccount(host, Site) is null) { OnPropertyChanged(nameof(RemoteText)); return; }   // keep what was set by hand
        _showingRemote = true;
        MtRemote = host.Length > 0 && (BoxAccount(host, Site)?.IsRemote ?? VendorAccount.IsPublicHost(host));
        _showingRemote = false;
        OnPropertyChanged(nameof(RemoteText));
    }

    partial void OnMtRemoteChanged(bool value)
    {
        if (_showingRemote) return;
        if (BoxAccount(MtHost.Trim(), Site) is { } acc)
        {
            acc.Remote = value;
            if (acc.NetSite.Length == 0) acc.NetSite = Site;
            VendorService.NotifyChanged();
        }
        OnPropertyChanged(nameof(RemoteText));
        Status = value ? "Remote site on: this site is read only through the router, the network this PC is on is not scanned."
               : VendorService.IsRemote(Site) ? RemoteText
               : "Remote site off: scans of this site use the network this PC is on. Turn it off only when you are on site or on its VPN.";
    }

    /// <summary>A remote site opens with its router's public address in the box.</summary>
    private void FillRemoteBox()
    {
        if (MtHost.Length == 0 && VendorService.RemoteLogins(Site).FirstOrDefault(a => a.Kind == "mikrotik") is { } a)
        {
            MtHost = a.Host;
            if (a.User.Length > 0) MtUser = a.User;
            if (a.Port > 0) MtPort = a.Port;
        }
        ShowRemote();
    }

    /// <summary>The login typed in the box, saved for the site (password in memory only). Null with a message in Status when something is missing.</summary>
    private VendorAccount? CommitBox(string host, string site)
    {
        if (OtherSiteOf(host) is { } owner) { Status = OtherSiteText(host, owner); return null; }
        var acc = BoxAccount(host, site);
        if (MtPass.Length == 0 && (acc is null || acc.GetSecret().Length == 0))
        { Status = $"Type the password of {(MtUser.Length > 0 ? MtUser : "the router user")} for {host} first. A read-only RouterOS user is enough."; return null; }
        bool remote = MtRemote;   // adding the login below must not change what the switch says now
        if (acc is null)
        {
            acc = new VendorAccount { Kind = "mikrotik", Host = host, Remember = false, UseInScan = true, NetSite = site };
            VendorService.Store.Accounts.Add(acc);
        }
        if (acc.NetSite.Length == 0) acc.NetSite = site;
        acc.Remote = remote;
        acc.Port = (int)MtPort;
        if (MtUser.Trim().Length > 0) acc.User = MtUser.Trim();
        if (MtPass.Length > 0) acc.SessionSecret = MtPass;   // this box keeps the password in memory only
        AppState.Settings.MikrotikUser = acc.User;
        AppState.Settings.MikrotikApiPort = acc.Port;
        VendorService.NotifyChanged();
        OnPropertyChanged(nameof(RemoteText));
        return acc;
    }
}
