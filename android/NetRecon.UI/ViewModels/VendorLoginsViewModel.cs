using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetRecon.UI.Models;
using NetRecon.UI.Services;
using NetRecon.UI.Services.Vendors;

namespace NetRecon.UI.ViewModels;

/// <summary>Left-menu page: saved logins for vendor controllers, cloud accounts and device CLIs.</summary>
public partial class VendorLoginsViewModel : ViewModelBase
{
    private readonly RackViewModel _rack;

    public ObservableCollection<VendorRow> Accounts { get; } = new();
    public ObservableCollection<VendorTile> Tiles { get; } = new();
    public ObservableCollection<VDevice> PulledDevices { get; } = new();
    public ObservableCollection<VVlan> PulledVlans { get; } = new();
    public VendorKind[] Kinds { get; } = VendorKind.All;

    [ObservableProperty] private VendorRow? _selected;
    [ObservableProperty] private bool _editing;
    [ObservableProperty] private VendorKind _kind = VendorKind.All[0];
    [ObservableProperty] private string _name = "";
    [ObservableProperty] private string _host = "";
    [ObservableProperty] private decimal _port;
    [ObservableProperty] private string _user = "";
    [ObservableProperty] private string _password = "";
    [ObservableProperty] private bool _remember = true;
    [ObservableProperty] private string _siteFilter = "";
    [ObservableProperty] private bool _acceptSelfSigned = true;
    [ObservableProperty] private bool _useInScan = true;
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _pullTitle = "";
    [ObservableProperty] private bool _hasPull;

    public bool HasAccounts => Accounts.Count > 0;
    public string SecretLabel => Kind.Method switch { "snmp" => "COMMUNITIES", "cloud" => "API KEY", _ => "PASSWORD" };
    public string HostLabel => Kind.Method == "cloud" ? "API ADDRESS (optional)" : Kind.Method == "snmp" ? "WHERE" : "ADDRESS";
    public bool ShowUser => Kind.NeedsUser;
    public bool ShowHost => Kind.Method != "snmp";
    public bool ShowSite => Kind.Id is "unifi" or "omada" or "meraki";
    public string SiteLabel => Kind.Id == "meraki" ? "ORGANIZATION (name or id, empty = all)" : "SITE (empty = all sites)";
    public bool ShowCert => Kind.Method is "api";
    public string CanPullText => Kind.Method == "snmp" ? "Save" : "Save, log in & read";
    public string RackSite => _rack.Site.Length > 0 ? $"Live data goes into the rack of site \"{_rack.Site}\"." : "Open or run a scan first: live data is kept per site.";

    public VendorLoginsViewModel(RackViewModel rack)
    {
        _rack = rack;
        foreach (var (vendor, kind, color) in new[]
        {
            ("Ubiquiti", "unifi", "#1F7AE0"), ("UI account", "unifi-cloud", "#1F7AE0"), ("MikroTik", "mikrotik", "#E5484D"), ("Cisco", "cisco", "#049FD9"),
            ("Meraki", "meraki", "#67B346"), ("Aruba", "aruba", "#FF8300"), ("TP-Link", "omada", "#4ACBD6"), ("D-Link", "dlink", "#0E7FC0"),
            ("HP / ProCurve", "hp", "#01A982"), ("Other (SSH)", "ssh", "#90A4AE"), ("SNMP", "snmp", "#B39DDB"),
        })
            Tiles.Add(new VendorTile(vendor, VendorKind.Get(kind), color, this));
        Reload();
        VendorService.Changed += () => Avalonia.Threading.Dispatcher.UIThread.Post(RefreshRows);
    }

    public override void OnActivated() { RefreshRows(); OnPropertyChanged(nameof(RackSite)); }

    private void Reload()
    {
        Accounts.Clear();
        foreach (var a in VendorService.Store.Accounts) Accounts.Add(new VendorRow(a));
        OnPropertyChanged(nameof(HasAccounts));
    }

    private void RefreshRows() { foreach (var r in Accounts) r.Refresh(); }

    partial void OnKindChanged(VendorKind value)
    {
        foreach (var n in new[] { nameof(SecretLabel), nameof(HostLabel), nameof(ShowUser), nameof(ShowHost), nameof(ShowSite), nameof(SiteLabel), nameof(ShowCert), nameof(CanPullText) })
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
        Name = ""; Host = ""; User = ""; Password = ""; SiteFilter = ""; Remember = true; UseInScan = true; AcceptSelfSigned = true;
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
        SiteFilter = a.Site; AcceptSelfSigned = a.AcceptSelfSigned; UseInScan = a.UseInScan;
        Password = a.GetSecret().Length > 0 ? "••••••••" : "";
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
        a.Site = SiteFilter.Trim(); a.AcceptSelfSigned = AcceptSelfSigned; a.UseInScan = UseInScan; a.Remember = Remember;
        if (Password != "••••••••") a.SetSecret(Password);
        else if (!Remember) { a.SessionSecret = a.GetSecret(); a.Secret = ""; }
        else if (a.Secret.Length == 0 && a.SessionSecret.Length > 0) a.Secret = SecretBox.Protect(a.SessionSecret);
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
        return a;
    }
    private bool _selectedSilently;

    [RelayCommand]
    private void Save()
    {
        if (Kind.Method != "snmp" && Kind.Method != "cloud" && Host.Trim().Length == 0) { Status = "Enter the address of the controller or device."; return; }
        Commit();
        Status = "Saved." + (Remember ? " The password is encrypted for your Windows user." : " The password is kept only until NetRecon closes.");
    }

    [RelayCommand]
    private async Task PullAsync()
    {
        if (Busy) return;
        if (Kind.Method != "snmp" && Kind.Method != "cloud" && Host.Trim().Length == 0) { Status = "Enter the address of the controller or device."; return; }
        var a = Commit();
        if (Kind.Method == "snmp") { Status = $"Saved. Scan & Populate in the rack asks every device with: {a.GetSecret()}"; return; }
        if (a.GetSecret().Length == 0) { Status = $"Enter the {SecretLabel.ToLowerInvariant()} first."; return; }
        Busy = true;
        Status = $"Logging in to {a.DisplayName} (once, never retried)…";
        try
        {
            var pull = await VendorService.PullAsync(a);
            if (Password != "••••••••" && Remember) Password = "••••••••";
            ShowPull(pull);
            _rack.OnVendorPulled(pull);
            Status = pull.Note + " " + (_rack.Site.Length > 0 ? $"The rack of \"{_rack.Site}\" is updated." : "");
        }
        catch (VendorException e)
        {
            Status = e.Message;
            if (e.Message.Contains("login failed")) Password = "";
        }
        finally { Busy = false; Selected?.Refresh(); }
    }

    [RelayCommand]
    private async Task PullAllAsync()
    {
        if (Busy) return;
        Busy = true;
        int ok = 0;
        var errors = new System.Collections.Generic.List<string>();
        try
        {
            foreach (var a in VendorService.Store.Accounts.Where(a => a.Kind != "snmp").ToList())
            {
                if (a.GetSecret().Length == 0) { errors.Add($"{a.DisplayName}: no saved password"); continue; }
                Status = $"Reading {a.DisplayName}…";
                try { var p = await VendorService.PullAsync(a); _rack.OnVendorPulled(p); ok++; }
                catch (VendorException e) { errors.Add($"{a.DisplayName}: {e.Message}"); }
            }
            Status = $"Read {ok} login{(ok == 1 ? "" : "s")}." + (errors.Count > 0 ? " Not read: " + string.Join("; ", errors) : "");
        }
        finally { Busy = false; RefreshRows(); }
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
    public string Sub => $"{Account.Info.Title}" + (Account.Host.Length > 0 && Account.Kind != "snmp" ? $"  ·  {Account.Host}" : "");
    public string LastText => Account.LastPull is { } t ? (Account.LastOk ? $"read {t:dd.MM. HH:mm}" : "last try failed") : Account.GetSecret().Length == 0 && Account.Kind != "snmp" ? "no password saved" : "not read yet";
    public IBrush Dot => new SolidColorBrush(Account.LastPull is null ? Color.Parse("#5A6270") : Account.LastOk ? Color.Parse("#81C784") : Color.Parse("#EF5350"));
    public string Initial => Account.Info.Vendor.Length > 0 ? Account.Info.Vendor[..1] : "?";
    public IBrush VendorBrush => new SolidColorBrush(Color.Parse(Account.Info.Vendor switch
    {
        "Ubiquiti" => "#1F7AE0", "MikroTik" => "#E5484D", "Cisco" => "#049FD9", "Aruba" => "#FF8300", "TP-Link" => "#4ACBD6", "D-Link" => "#0E7FC0", "HPE" => "#01A982", "Any" => "#B39DDB", _ => "#90A4AE",
    }));
    public bool InScan => Account.UseInScan;
    public void Refresh() { foreach (var n in new[] { nameof(Title), nameof(Sub), nameof(LastText), nameof(Dot), nameof(InScan) }) OnPropertyChanged(n); }
}

public sealed partial class VendorTile
{
    private readonly VendorLoginsViewModel _vm;
    public VendorTile(string name, VendorKind kind, string color, VendorLoginsViewModel vm) { Name = name; Kind = kind; Brush = new SolidColorBrush(Color.Parse(color)); _vm = vm; }
    public string Name { get; }
    public VendorKind Kind { get; }
    public IBrush Brush { get; }
    public string Tip => Kind.Title + "\n\n" + Kind.Help;
    [RelayCommand] private void Add() => _vm.StartNew(Kind);
}
