using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>Left-menu page: saved logins for vendor controllers, cloud accounts and device CLIs.</summary>
public partial class VendorLoginsViewModel : ViewModelBase
{
    private readonly RackViewModel _rack;

    public ObservableCollection<VendorRow> Accounts { get; } = new();
    public ObservableCollection<VendorTile> Tiles { get; } = new();
    public ObservableCollection<VDevice> PulledDevices { get; } = new();
    public ObservableCollection<VVlan> PulledVlans { get; } = new();
    public VendorKind[] Kinds { get; } = VendorKind.All;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanBackupConfig))] private VendorRow? _selected;
    [ObservableProperty] private bool _editing;
    [ObservableProperty] private VendorKind _kind = VendorKind.All[0];
    [ObservableProperty] private string _name = "";
    [ObservableProperty] private string _host = "";
    [ObservableProperty] private decimal _port;
    [ObservableProperty] private string _user = "";
    [ObservableProperty] private string _password = "";
    [ObservableProperty] private bool _remember = true;
    public string[] SnmpAuths { get; } = { "SHA", "MD5", "SHA-256", "SHA-512", NoProtocol };
    public string[] SnmpPrivs { get; } = { "AES", "DES", NoProtocol };
    private const string NoProtocol = "None";
    [ObservableProperty] private string? _snmpAuth = "SHA";
    [ObservableProperty] private string? _snmpPriv = "AES";
    [ObservableProperty] private string _privPassword = "";
    public bool IsV3 => Kind.Id == "snmp3";
    public string UseInScanText => IsV3 ? "Use it in scans and Port traffic" : "Read it automatically in Scan & Populate";
    public bool ShowSecret => !IsV3 || SnmpAuth != NoProtocol;
    public bool CanPriv => SnmpAuth != NoProtocol;
    public bool ShowPriv => IsV3 && CanPriv && SnmpPriv != NoProtocol;
    partial void OnSnmpAuthChanged(string? value)
    {
        if (value == NoProtocol) SnmpPriv = NoProtocol;   // the standard has no encryption without a signature
        foreach (var n in new[] { nameof(ShowSecret), nameof(CanPriv), nameof(ShowPriv) }) OnPropertyChanged(n);
    }
    partial void OnSnmpPrivChanged(string? value) => OnPropertyChanged(nameof(ShowPriv));
    private static string ProtocolId(string? shown) => shown is null or NoProtocol ? "" : shown.Replace("-", "").ToLowerInvariant();
    [ObservableProperty] private string _siteFilter = "";
    /// <summary>NetRecon site the login belongs to, as shown in the list.</summary>
    [ObservableProperty] private string? _netSite;
    public ObservableCollection<string> NetSites { get; } = new();
    private const string EverySite = "All sites", NoSite = "Not assigned (not used)";
    [ObservableProperty] private bool _acceptSelfSigned = true;
    [ObservableProperty] private bool _useInScan = true;
    /// <summary>The device is at a site this PC is not at. Follows the address until the switch is used.</summary>
    [ObservableProperty] private bool _remote;
    private bool _remoteByHand, _settingRemote;
    public bool ShowRemote => Kind.Method is "api" or "ssh";
    partial void OnRemoteChanged(bool value) { if (!_settingRemote) _remoteByHand = true; OnPropertyChanged(nameof(RemoteHint)); }
    partial void OnHostChanged(string value) { if (!_remoteByHand) SetRemote(VendorAccount.IsPublicHost(value), false); }
    partial void OnPortChanged(decimal value) => OnPropertyChanged(nameof(RemoteHint));
    private void SetRemote(bool value, bool byHand) { _settingRemote = true; Remote = value; _settingRemote = false; _remoteByHand = byHand; }
    public string RemoteHint => Remote
        ? "Scans of this site read only this login. The network this PC is on is not scanned. Turn it off when you are on site or on its VPN." +
          (Kind.Id == "mikrotik" && Port != 8729 ? " Port 8728 sends the password over the internet unencrypted: api-ssl (8729) or a VPN is safer." : "")
        : "Turn it on when you log in from outside through the public IP.";
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _pullTitle = "";
    [ObservableProperty] private bool _hasPull;

    public bool HasAccounts => Accounts.Count > 0;
    public string SecretLabel => Kind.Method switch { "snmp" => IsV3 ? "AUTH PASSWORD" : "COMMUNITIES", "cloud" => "API KEY", _ => "PASSWORD" };
    public string HostLabel => Kind.Method == "cloud" ? "API ADDRESS (optional)" : IsV3 ? "TEST ON THIS DEVICE (optional)" : "ADDRESS";
    public bool ShowUser => Kind.NeedsUser;
    public bool ShowHost => Kind.Id != "snmp";
    public bool ShowPort => Kind.Method != "snmp";
    public bool ShowSite => Kind.Id is "unifi" or "omada" or "meraki";
    public string SiteLabel => Kind.Id == "meraki" ? "ORGANIZATION (name or id, empty = all)" : "SITE (empty = all sites)";
    public bool ShowCert => Kind.Method is "api";
    public string CanPullText => IsV3 ? "Save & test" : Kind.Method == "snmp" ? "Save" : "Save, log in & read";
    public string RackSite => _rack.Site.Length > 0 ? $"The rack now shows site \"{_rack.Site}\". A login only fills the rack of its own site." : "Open or run a scan first: live data is kept per site.";

    public VendorLoginsViewModel(RackViewModel rack)
    {
        _rack = rack;
        foreach (var (vendor, kind, color) in new[]
        {
            ("Ubiquiti", "unifi", "#1F7AE0"), ("UI account", "unifi-cloud", "#1F7AE0"), ("MikroTik", "mikrotik", "#E5484D"), ("Cisco", "cisco", "#049FD9"),
            ("Meraki", "meraki", "#67B346"), ("Aruba", "aruba", "#FF8300"), ("TP-Link", "omada", "#4ACBD6"), ("D-Link", "dlink", "#0E7FC0"),
            ("HP / ProCurve", "hp", "#01A982"), ("Other (SSH)", "ssh", "#90A4AE"), ("SNMP v2c", "snmp", "#B39DDB"), ("SNMP v3", "snmp3", "#B39DDB"),
        })
            Tiles.Add(new VendorTile(vendor, VendorKind.Get(kind), color, this));
        Reload();
        VendorService.Changed += () => Avalonia.Threading.Dispatcher.UIThread.Post(RefreshRows);
    }

    public override void OnActivated() { RefreshRows(); OnPropertyChanged(nameof(RackSite)); }

    private void SetNetSite(string value)
    {
        NetSites.Clear();
        foreach (var n in AppState.Sites.SiteNames()) NetSites.Add(n);
        if (_rack.Site.Length > 0 && !NetSites.Any(n => AppState.SameSite(n, _rack.Site))) NetSites.Add(_rack.Site);
        NetSites.Add(EverySite);
        NetSites.Add(NoSite);
        NetSite = value == VendorService.AllSites ? EverySite : value.Length == 0 ? NoSite : NetSites.FirstOrDefault(n => AppState.SameSite(n, value)) ?? NoSite;
    }

    private void Reload()
    {
        Accounts.Clear();
        foreach (var a in VendorService.Store.Accounts) Accounts.Add(new VendorRow(a));
        OnPropertyChanged(nameof(HasAccounts));
    }

    private void RefreshRows()
    {
        // logins typed in the rack's MikroTik box are saved too: list them without losing the selection
        foreach (var a in VendorService.Store.Accounts.Where(a => Accounts.All(r => r.Account != a)).ToList()) Accounts.Add(new VendorRow(a));
        foreach (var r in Accounts) r.Refresh();
        OnPropertyChanged(nameof(HasAccounts));
    }

    partial void OnKindChanged(VendorKind value)
    {
        foreach (var n in new[] { nameof(SecretLabel), nameof(HostLabel), nameof(ShowUser), nameof(ShowHost), nameof(ShowPort), nameof(IsV3), nameof(UseInScanText), nameof(ShowSecret), nameof(ShowPriv), nameof(ShowSite), nameof(SiteLabel), nameof(ShowCert), nameof(ShowRemote), nameof(RemoteHint), nameof(CanPullText) })
            OnPropertyChanged(n);
        if (Selected is null || Selected.Account.Kind != value.Id)
        {
            Port = value.DefaultPort;
            if (value.Id is "unifi-cloud" or "meraki") { AcceptSelfSigned = false; Host = value.Id == "meraki" ? "api.meraki.com" : "api.ui.com"; }
            else if (Host is "api.meraki.com" or "api.ui.com") Host = "";
            if (value.Id == "mikrotik" && User.Length == 0) User = AppState.Settings.MikrotikUser;
        }
    }

    public void StartNew(VendorKind k)
    {
        Selected = null;
        _remoteByHand = false;
        SetRemote(false, false);
        Name = ""; Host = ""; User = ""; Password = ""; PrivPassword = ""; SnmpAuth = "SHA"; SnmpPriv = "AES"; SiteFilter = ""; Remember = true; UseInScan = true; AcceptSelfSigned = true;
        SetNetSite(k.Id == "snmp" ? VendorService.AllSites : _rack.Site);
        Kind = k;
        OnKindChanged(k);
        Editing = true;
        HasPull = false;
        Status = k.Help;
        // the MikroTik the scan found is the likely target
        if (k.Id == "mikrotik" && _rack.Devices.FirstOrDefault(d => RackDevice.IsMikrotik(d.Model + " " + d.Name) && d.Ip.Length > 0) is { } mt) Host = mt.Ip;
        if (k.Id == "unifi" && _rack.Devices.FirstOrDefault(d => d.Model.Contains("UDM", StringComparison.OrdinalIgnoreCase) || d.Model.Contains("Ubiquiti", StringComparison.OrdinalIgnoreCase) && d.Kind == "router") is { } u) Host = u.Ip;
    }

    partial void OnSelectedChanged(VendorRow? value)
    {
        if (value is null || _selectedSilently) return;
        var a = value.Account;
        Kind = a.Info;
        Name = a.Name; Host = a.Host; Port = a.Port > 0 ? a.Port : a.Info.DefaultPort; User = a.User; Remember = a.Remember;
        SetRemote(a.IsRemote, a.Remote.HasValue);
        SetNetSite(a.NetSite);
        SiteFilter = a.Site; AcceptSelfSigned = a.AcceptSelfSigned; UseInScan = a.UseInScan;
        Password = a.GetSecret().Length > 0 ? "••••••••" : "";
        PrivPassword = a.GetPrivSecret().Length > 0 ? "••••••••" : "";
        SnmpAuth = a.Kind != "snmp3" ? "SHA" : SnmpAuths.FirstOrDefault(p => ProtocolId(p) == a.SnmpAuth) ?? NoProtocol;
        SnmpPriv = a.Kind != "snmp3" ? "AES" : SnmpPrivs.FirstOrDefault(p => ProtocolId(p) == a.SnmpPriv) ?? NoProtocol;
        OnKindChanged(Kind);
        Editing = true;
        Status = a.LastStatus.Length > 0 ? a.LastStatus : a.Info.Help;
        ShowPull(VendorService.LoadCache(_rack.Site).FirstOrDefault(p => p.AccountId == a.Id));
    }

    private VendorAccount Commit()
    {
        var a = Selected?.Account;
        bool isNew = a is null;
        a ??= new VendorAccount();
        a.Kind = Kind.Id;
        a.Name = Name.Trim(); a.Host = Host.Trim(); a.Port = (int)Port; a.User = User.Trim();
        a.NetSite = NetSite switch { EverySite => VendorService.AllSites, null or NoSite => "", _ => NetSite };
        a.Remote = ShowRemote ? Remote : null;
        a.Site = SiteFilter.Trim(); a.AcceptSelfSigned = AcceptSelfSigned; a.UseInScan = UseInScan; a.Remember = Remember;
        if (Password != "••••••••") a.SetSecret(Password);
        else if (!Remember) { a.SessionSecret = a.GetSecret(); a.Secret = ""; }
        else if (a.Secret.Length == 0 && a.SessionSecret.Length > 0) a.Secret = SecretBox.Protect(a.SessionSecret);
        a.SnmpAuth = IsV3 ? ProtocolId(SnmpAuth) : "";
        a.SnmpPriv = IsV3 ? ProtocolId(SnmpPriv) : "";
        if (IsV3 && a.SnmpAuth.Length == 0) a.SetSecret("");
        if (a.SnmpPriv.Length == 0) a.SetPrivSecret("");
        else if (PrivPassword != "••••••••") a.SetPrivSecret(PrivPassword);
        else a.SetPrivSecret(a.GetPrivSecret());   // Remember may have changed
        if (isNew)
        {
            VendorService.Store.Accounts.Add(a);
            var row = new VendorRow(a);
            Accounts.Add(row);
            _selectedSilently = true;
            Selected = row;
            _selectedSilently = false;
            OnPropertyChanged(nameof(HasAccounts));
        }
        VendorService.NotifyChanged();
        Selected?.Refresh();
        _rack.ReloadSite();   // the login may have moved to or away from the shown site
        return a;
    }
    private bool _selectedSilently;

    private bool RemoteNeedsSite()
    {
        if (!ShowRemote || !Remote || NetSite is not (null or NoSite or EverySite)) return false;
        Status = "Pick the site this login belongs to (SITE IN NETRECON): a remote device is at one site.";
        return true;
    }

    private bool V3Incomplete()
    {
        if (!IsV3) return false;
        var missing = User.Trim().Length == 0 ? "username" : ShowSecret && Password.Length == 0 ? "auth password" : ShowPriv && PrivPassword.Length == 0 ? "privacy password" : "";
        if (missing.Length > 0) Status = $"Enter the {missing} first.";
        return missing.Length > 0;
    }

    [RelayCommand]
    private void Save()
    {
        if (V3Incomplete()) return;
        if (Kind.Method != "snmp" && Kind.Method != "cloud" && Host.Trim().Length == 0) { Status = "Enter the address of the controller or device."; return; }
        if (RemoteNeedsSite()) return;
        Commit();
        Status = "Saved." + (Remember ? " The password is encrypted for your Windows user." : " The password is kept only until NetRecon closes.");
    }

    public ProgressState Progress { get; } = new();

    [RelayCommand]
    private async Task PullAsync()
    {
        if (Busy || V3Incomplete()) return;
        if (Kind.Method != "snmp" && Kind.Method != "cloud" && Host.Trim().Length == 0) { Status = "Enter the address of the controller or device."; return; }
        if (RemoteNeedsSite()) return;
        var a = Commit();
        if (IsV3 && a.Host.Length == 0) { Status = "Saved. Scans and Port traffic of " + (NetSite == EverySite ? "every site" : NetSite == NoSite ? "no site yet (pick one above)" : NetSite) + " use it. To test it, enter the address of a device."; return; }
        if (Kind.Id == "snmp") { Status = $"Saved. Scan & Populate in the rack asks every device with: {a.GetSecret()}"; return; }
        if (!a.HasSecrets) { Status = $"Enter the {SecretLabel.ToLowerInvariant()} first."; return; }
        var site = a.NetSite.Length == 0 || a.NetSite == VendorService.AllSites ? _rack.Site : a.NetSite;
        if (a.NetSite.Length == 0 && !VendorService.ForSite(a, site)) { Status = "Pick the site this login belongs to first (SITE IN NETRECON), so its devices go to the right rack."; return; }
        Busy = true;
        var step = Progress.Begin();
        Status = $"Logging in to {a.DisplayName} (once, never retried)" + (a.IsRemote && a.Kind == "mikrotik" ? ", then the router scans its own networks (about 10 seconds each)…" : "…");
        try
        {
            var pull = await VendorService.PullAsync(a, step: step);
            if (Password.Length > 0 && Remember) Password = "••••••••";
            if (PrivPassword.Length > 0 && Remember) PrivPassword = "••••••••";
            ShowPull(pull);
            if (IsV3) { Status = pull.Note; return; }
            _rack.OnVendorPulled(pull, site);
            Status = pull.Note + " " + (site.Length == 0 ? "" : AppState.SameSite(site, _rack.Site) ? $"The rack of \"{site}\" is updated."
                     : $"Saved for site \"{site}\". Switch to it and press Read config & build rack to update its rack.");
        }
        catch (VendorException e)
        {
            Status = e.Message;
            if (e.Message.Contains("login failed")) Password = "";
        }
        finally { Busy = false; Progress.End(); Selected?.Refresh(); }
    }

    [RelayCommand]
    private async Task PullAllAsync()
    {
        if (Busy) return;
        Busy = true;
        var step = Progress.Begin();
        int ok = 0, n = 0;
        var errors = new System.Collections.Generic.List<string>();
        try
        {
            var site = _rack.Site;
            var list = VendorService.Store.Accounts.Where(a => !a.IsSnmp && VendorService.ForSite(a, site) && VendorService.UsableNow(a, site)).ToList();
            foreach (var a in list)
            {
                var part = ScanStep.Part(step, (double)n / list.Count, (n + 1.0) / list.Count);
                n++;
                if (list.Count > 1) part?.Invoke(new(0, $"Login {n} of {list.Count}"));
                if (a.GetSecret().Length == 0) { errors.Add($"{a.DisplayName}: no saved password"); continue; }
                Status = $"Reading {a.DisplayName}…";
                try { var p = await VendorService.PullAsync(a, step: part); _rack.OnVendorPulled(p, site); ok++; }
                catch (VendorException e) { errors.Add($"{a.DisplayName}: {e.Message}"); }
            }
            Status = $"Read {ok} login{(ok == 1 ? "" : "s")} of {site}." + (errors.Count > 0 ? " Not read: " + string.Join("; ", errors) : "");
        }
        finally { Busy = false; Progress.End(); RefreshRows(); }
    }

    [RelayCommand]
    private void Remove()
    {
        if (Selected is null) { Editing = false; return; }
        var a = Selected.Account;
        VendorService.Store.Accounts.Remove(a);
        VendorService.DeleteCache(a.Id);
        Accounts.Remove(Selected);
        Selected = null;
        Editing = false;
        HasPull = false;
        VendorService.NotifyChanged();
        OnPropertyChanged(nameof(HasAccounts));
        Status = $"Removed {a.DisplayName} and its saved data.";
    }

    /// <summary>A saved login of a device that has a text config (not a controller or a cloud account).</summary>
    public bool CanBackupConfig => Selected is { } r && ConfigReader.Supports(r.Account);

    [RelayCommand]
    private void BackupConfig()
    {
        if (Selected?.Account is not { } a) return;
        if (!VendorService.ForSite(a, AppState.CurrentSite)) { Status = a.NetSite.Length > 0 ? $"This login belongs to {a.NetSite}. Switch to that site to back up its config." : "Pick the site this login belongs to first (SITE IN NETRECON), and save it."; return; }
        AppState.BackupConfig(a);
    }

    [RelayCommand] private void Cancel() { Editing = false; Selected = null; }

    [RelayCommand] private void OpenRack() => AppState.Navigate("rack");

    private void ShowPull(VendorPull? p)
    {
        PulledDevices.Clear(); PulledVlans.Clear();
        HasPull = p is not null && (p.Devices.Count > 0 || p.MikrotikJson.Length > 0);
        if (p is null) return;
        foreach (var d in p.Devices) PulledDevices.Add(d);
        foreach (var v in p.Vlans.OrderBy(v => v.Id)) PulledVlans.Add(v);
        if (p.MikrotikJson.Length > 0 && System.Text.Json.Nodes.JsonNode.Parse(p.MikrotikJson) is System.Text.Json.Nodes.JsonObject mt)
            PulledDevices.Add(new VDevice
            {
                Name = mt["identity"]?.ToString() ?? "", Ip = mt["_host"]?.ToString() ?? "", Model = $"MikroTik {mt["model"]}", Firmware = mt["version"]?.ToString() ?? "",
                Status = $"{(mt["bridge_hosts"] as System.Text.Json.Nodes.JsonArray)?.Count ?? 0} bridge hosts, {(mt["leases"] as System.Text.Json.Nodes.JsonArray)?.Count ?? 0} leases",
                Ports = ((mt["ethernet"] as System.Text.Json.Nodes.JsonArray) ?? new()).Select(e => new VPort { Name = e?["name"]?.ToString() ?? "" }).ToList(),
            });
        PullTitle = $"{p.Source}  ·  read {p.Time:dd.MM.yyyy HH:mm}  ·  {p.Devices.Count + (p.MikrotikJson.Length > 0 ? 1 : 0)} devices, {p.Vlans.Count} VLANs";
    }
}

public sealed partial class VendorRow : ObservableObject
{
    public VendorRow(VendorAccount a) { Account = a; }
    public VendorAccount Account { get; }
    public string Title => Account.DisplayName;
    public string Sub => $"{Account.Info.Title}" + (Account.Host.Length > 0 && !Account.IsSnmp ? $"  ·  {Account.Host}" : "");
    public string SiteText => Account.NetSite switch { VendorService.AllSites => "all sites", "" => Account.Kind == "snmp" ? "all sites" : "no site set", var s => s } + (Account.IsRemote ? "  ·  remote" : "");
    public string LastText => Account.LastPull is { } t ? (Account.LastOk ? $"{(Account.IsSnmp ? "tested" : "read")} {t:dd.MM. HH:mm}" : "last try failed") : !Account.HasSecrets && Account.Kind != "snmp" ? "no password saved" : Account.IsSnmp ? "" : "not read yet";
    public IBrush Dot => Palette.Brush(Account.LastPull is null ? Palette.Idle : Account.LastOk ? Palette.Green : Palette.Red);
    public string Initial => Account.Info.Vendor.Length > 0 ? Account.Info.Vendor[..1] : "?";
    public IBrush VendorBrush => Palette.Brush(Color.Parse(Account.Info.Vendor switch
    {
        "Ubiquiti" => "#1F7AE0", "MikroTik" => "#E5484D", "Cisco" => "#049FD9", "Aruba" => "#FF8300", "TP-Link" => "#4ACBD6", "D-Link" => "#0E7FC0", "HPE" => "#01A982", "Any" => "#B39DDB", _ => "#90A4AE",
    }));
    public bool InScan => Account.UseInScan;
    public void Refresh() { foreach (var n in new[] { nameof(Title), nameof(Sub), nameof(SiteText), nameof(LastText), nameof(Dot), nameof(InScan) }) OnPropertyChanged(n); }
}

public sealed partial class VendorTile
{
    private readonly VendorLoginsViewModel _vm;
    public VendorTile(string name, VendorKind kind, string color, VendorLoginsViewModel vm) { Name = name; Kind = kind; Brush = Palette.Brush(Color.Parse(color)); _vm = vm; }
    public string Name { get; }
    public VendorKind Kind { get; }
    public IBrush Brush { get; }
    public string Tip => Kind.Title + "\n\n" + Kind.Help;
    [RelayCommand] private void Add() => _vm.StartNew(Kind);
}
