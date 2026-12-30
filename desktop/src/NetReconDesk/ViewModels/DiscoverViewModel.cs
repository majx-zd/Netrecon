using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Discovery;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>"Discover" page: live list of routers, switches, access points and cameras that announce themselves, like WinBox neighbors but for every vendor.</summary>
public partial class DiscoverViewModel : ViewModelBase
{
    private const string AllAdapters = "All network adapters";
    private readonly DiscoveryService _svc;
    private readonly RackViewModel _rack;
    private readonly VendorLoginsViewModel _logins;
    private readonly Dictionary<int, DiscoRow> _rows = new();
    private readonly DispatcherTimer _timer;
    private bool _visible, _firewallChecked;

    public ObservableCollection<DiscoRow> Rows { get; } = new();
    public ObservableCollection<string> AdapterNames { get; } = new() { AllAdapters };
    public string[] Filters { get; } = { "All devices", "Network devices", "Cameras & recorders", "Other", "Not in the last scan", "In another subnet" };

    [ObservableProperty] private DiscoRow? _selected;
    [ObservableProperty] private bool _live = true;
    [ObservableProperty] private string _search = "";
    [ObservableProperty] private string _filter = "All devices";
    [ObservableProperty] private string? _adapter = AllAdapters;
    [ObservableProperty] private string _countText = "";
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _message = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(ShowFirewall))] private bool _needFirewall;
    /// <summary>Npcap reads the answers before the firewall drops them, so then there is nothing to ask for.</summary>
    public bool ShowFirewall => NeedFirewall && !_svc.Capturing;
    [ObservableProperty] private bool _showNpcapHint;
    /// <summary>Room for the SEEN column (set by the view).</summary>
    [ObservableProperty] private bool _wide = true;
    [ObservableProperty] private bool _isEmpty = true;
    [ObservableProperty] private string _emptyText = "";

    public DiscoverViewModel(RackViewModel rack, VendorLoginsViewModel logins, DiscoveryService? svc = null)
    {
        _rack = rack; _logins = logins; _svc = svc ?? AppState.Discovery;
        _timer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => Tick());
        _timer.Stop();
    }

    public override void OnActivated()
    {
        _visible = true;
        _svc.UseNpcap = !AppState.Settings.NoNpcap;
        LoadAdapters();
        if (Live) StartLive();
        _timer.Start();
        Tick();
        if (!_firewallChecked) { _firewallChecked = true; _ = CheckFirewallAsync(); }
    }

    public override void OnDeactivated() { _visible = false; _svc.Asking = false; _timer.Stop(); }

    private void StartLive()
    {
        _svc.Asking = _visible;
        if (_svc.Running) _svc.Refresh(); else _svc.Start();
    }

    partial void OnLiveChanged(bool value) { if (value) StartLive(); else _svc.Stop(); Tick(); }
    partial void OnWideChanged(bool value) => Tick();
    partial void OnSearchChanged(string value) => Tick();
    partial void OnFilterChanged(string value) => Tick();
    private List<DiscoAdapter> _adapters = new();
    private bool _loadingAdapters;

    private void LoadAdapters()
    {
        _loadingAdapters = true;
        var keep = Adapter;
        _adapters = DiscoveryService.LanAdapters();
        AdapterNames.Clear();
        AdapterNames.Add(AllAdapters);
        foreach (var a in _adapters.DistinctBy(a => a.Id)) AdapterNames.Add(a.ToString());
        Adapter = keep is not null && AdapterNames.Contains(keep) ? keep : AllAdapters;
        _loadingAdapters = false;
        ApplyAdapter();
    }

    partial void OnAdapterChanged(string? value) { if (!_loadingAdapters && value is not null) ApplyAdapter(); }

    private void ApplyAdapter()
    {
        var id = _adapters.FirstOrDefault(a => a.ToString() == Adapter)?.Id ?? "";
        if (id == _svc.OnlyAdapter) return;
        _svc.OnlyAdapter = id;
        _svc.Clear();
        if (_svc.Running) _svc.Refresh();
    }

    [RelayCommand] private void Refresh() { Message = ""; LoadAdapters(); if (!Live) Live = true; else _svc.Refresh(); }

    [RelayCommand] private void Clear() { Selected = null; _svc.Clear(); if (_svc.Running) _svc.Refresh(); Tick(); }

    private async Task CheckFirewallAsync() => NeedFirewall = !await DiscoveryTools.FirewallRuleExistsAsync();

    [RelayCommand]
    private async Task AllowFirewallAsync()
    {
        var err = await DiscoveryTools.AddFirewallRuleAsync();
        await CheckFirewallAsync();
        Message = err.Length > 0 ? err : "Windows Firewall now lets the answers through.";
        _svc.Refresh();
    }

    // ------------------------------------------------------------------ list

    internal void Tick()
    {
        var scan = AppState.CurrentScan;
        var snap = _svc.Snapshot();
        var seen = new HashSet<int>();
        foreach (var d in snap)
        {
            seen.Add(d.Key);
            if (!_rows.TryGetValue(d.Key, out var r)) _rows[d.Key] = r = new DiscoRow(this);
            r.Update(d, FindHost(scan, d), scan is not null);
        }
        foreach (var k in _rows.Keys.Where(k => !seen.Contains(k)).ToList()) _rows.Remove(k);

        var q = Search.Trim().ToLowerInvariant();
        var want = _rows.Values.Where(r => Pass(r) && (q.Length == 0 || r.SearchText.Contains(q)))
            .OrderBy(r => r.Group == "net" ? 0 : r.Group == "cam" ? 1 : 2).ThenBy(r => r.VendorText.Length == 0).ThenBy(r => r.VendorText).ThenBy(r => ScanData.IpKey(r.D.Ip)).ThenBy(r => r.D.Key).ToList();
        // move rows instead of refilling, so the selection and the scroll position stay
        for (int i = Rows.Count - 1; i >= 0; i--) if (!want.Contains(Rows[i])) Rows.RemoveAt(i);
        for (int i = 0; i < want.Count; i++)
        {
            int at = Rows.IndexOf(want[i]);
            if (at < 0) Rows.Insert(i, want[i]); else if (at != i) Rows.Move(at, i);
        }
        if (Selected is { } s && !_rows.ContainsValue(s)) Selected = null;

        int net = _rows.Values.Count(r => r.Group == "net"), cam = _rows.Values.Count(r => r.Group == "cam");
        CountText = _rows.Count == 0 ? "" : $"{net} network  ·  {cam} camera  ·  {_rows.Count - net - cam} other" + (Rows.Count < _rows.Count ? $"  ·  {Rows.Count} shown" : "");
        var on = _svc.Adapters;
        Status = !Live ? "Stopped. The list is kept."
               : on.Count == 0 && _svc.Probes > 0 ? "No LAN adapter is connected (VPN adapters are not used)."
               : $"Listening on {string.Join(", ", on.Select(a => a.Name).Distinct())}" + (_svc.Capturing ? ", with LLDP / CDP" : "") +
                 (_svc.BusyPorts.Count > 0 ? $". Another program holds port {string.Join(", ", _svc.BusyPorts)}: close it to find those devices." : "");
        ShowNpcapHint = Live && OperatingSystem.IsWindows() && !EngineService.NpcapInstalled;
        OnPropertyChanged(nameof(ShowFirewall));
        IsEmpty = Rows.Count == 0;
        EmptyText = _rows.Count > 0 ? "Nothing matches the filter." : Live ? "Listening… devices appear here as they answer." : "Turn Live on to look for devices.";
    }

    private bool Pass(DiscoRow r) => Filter switch
    {
        "Network devices" => r.Group == "net", "Cameras & recorders" => r.Group == "cam", "Other" => r.Group == "other",
        "Not in the last scan" => r.IsNew, "In another subnet" => r.D.OtherSubnet, _ => true,
    };

    private static HostInfo? FindHost(ScanData? scan, DiscoveredDevice d)
    {
        if (scan is null) return null;
        return scan.Hosts.FirstOrDefault(h => h.Mac.Length > 0 && d.Macs.Contains(DiscoText.Mac(h.Mac)))
            ?? scan.Hosts.FirstOrDefault(h => !h.IsVpnPeer && d.Ips.Contains(h.Ip) && (h.Mac.Length == 0 || d.Macs.Count == 0 || d.Protos.All(p => p is "LLDP" or "CDP")));
    }

    // ------------------------------------------------------------------ actions

    /// <summary>Set by the view: asks for winbox.exe.</summary>
    public Func<Task<string?>>? PickWinbox { get; set; }

    internal async Task WinboxAsync(DiscoRow r)
    {
        var s = AppState.Settings;
        if (!System.IO.File.Exists(s.WinboxPath))
        {
            var p = PickWinbox is null ? null : await PickWinbox();
            if (string.IsNullOrEmpty(p)) { Message = "Choose winbox.exe once (free from mikrotik.com/download), then this button opens it for you."; return; }
            s.WinboxPath = p;
            s.Save();
        }
        var addr = r.WinboxAddress;
        Message = DiscoveryTools.StartWinbox(s.WinboxPath, addr) ? $"Opened WinBox for {addr}." : $"WinBox did not start ({s.WinboxPath}).";
        if (Message.StartsWith("WinBox did not")) { s.WinboxPath = ""; s.Save(); }
    }

    internal void Login(DiscoRow r)
    {
        if (r.LoginKind.Length == 0) return;
        _logins.StartNew(VendorKind.Get(r.LoginKind));
        _logins.Host = r.D.Ip;
        _logins.Name = r.D.Name;
        AppState.Navigate("vendors");
    }

    internal void AddToRack(DiscoRow r)
    {
        if (r.RackKind.Length == 0) return;
        Message = _rack.AddDiscovered(r.D, r.RackKind, r.NameText);
    }

    internal void Default(DiscoRow r) { if (r.IsMikrotik) _ = WinboxAsync(r); else if (r.CanWeb) r.WebCommand.Execute(null); }
}

public sealed partial class DiscoRow : ObservableObject
{
    private readonly DiscoverViewModel _vm;
    private HostInfo? _host;
    public DiscoRow(DiscoverViewModel vm) { _vm = vm; }
    public DiscoveredDevice D { get; private set; } = new();

    public void Update(DiscoveredDevice d, HostInfo? host, bool haveScan)
    {
        D = d; _host = host;
        IsNew = haveScan && host is null;
        SearchText = $"{string.Join(' ', d.Ips)} {string.Join(' ', d.Macs)} {NameText} {VendorText} {d.Model} {d.Version} {TypeText} {d.Serial} {ProtoText}".ToLowerInvariant();
        OnPropertyChanged(string.Empty);
    }

    public bool IsNew { get; private set; }
    public string SearchText { get; private set; } = "";
    public string Kind => D.Kind.Length > 0 ? D.Kind : _host is null ? "" : RackDevice.RackKindOrNull(_host) switch { null or "unknown" => "", var k => k };
    public string Group => DiscoText.Group(Kind);
    public bool Wide => _vm.Wide;
    public string TypeText => Kind.Length > 0 ? DiscoText.KindLabel(Kind) : _host is { TypeLabel.Length: > 0, Type: not "unknown" } h ? h.TypeLabel : "Device";
    public string VendorText => D.Vendor.Length > 0 ? D.Vendor : _host?.Vendor ?? "";
    public string NameText => D.Name.Length > 0 ? D.Name : _host?.Name is { Length: > 0 } n ? n : D.Model.Length > 0 ? D.Model : D.Ip.Length > 0 ? D.Ip : D.Mac;
    public string VendorType => VendorText.Length > 0 ? $"{VendorText}  ·  {TypeText}" : TypeText;
    public string ModelText => string.Join("  ·  ", new[] { D.Model, D.Version }.Where(x => x.Length > 0));
    public string IpText => D.Ip.Length > 0 ? D.Ip : "no IP address";
    public string MoreIps => D.Ips.Count > 1 ? $"+{D.Ips.Count - 1}" : "";
    public string ProtoText => string.Join(", ", D.Protos);
    private TimeSpan Ago => DateTime.UtcNow - D.Last;
    public string SeenText => Ago.TotalSeconds < 5 ? "now" : Ago.TotalSeconds < 90 ? $"{Ago.TotalSeconds:0} s ago" : $"{Ago.TotalMinutes:0} min ago";
    public double RowOpacity => Ago.TotalSeconds > 95 ? 0.45 : 1;
    public string UptimeText => D.UptimeS <= 0 ? "" : D.UptimeS >= 86400 ? $"{D.UptimeS / 86400} d {D.UptimeS % 86400 / 3600} h" : $"{D.UptimeS / 3600} h {D.UptimeS % 3600 / 60} min";
    public IBrush Dot => Palette.Brush(Group switch { "net" => Palette.Blue, "cam" => Palette.Purple, _ => Palette.Muted });

    public bool OtherSubnet => D.OtherSubnet;
    public string MacText => D.Mac;
    public bool HasClash => D.IpClash.Length > 0;
    public string Warning => string.Join("\n", new[]
    {
        HasClash ? $"{D.IpClash} announces the same address {D.Ip}. Give one of them another IP." : "",
        D.OtherSubnet ? $"{D.Ip} is outside this PC's networks, so web and SSH will not open. " + (IsMikrotik ? "WinBox still works: it connects by MAC address." : "Give this PC an extra address in that subnet first.") : "",
        D.Ip.Length == 0 ? "The device announces itself without an IP address." : "",
        D.Note,
    }.Where(x => x.Length > 0));
    public bool HasWarning => Warning.Length > 0;
    public string ScanText => _host is not null ? "In the last scan of this site" : IsNew ? "Not in the last scan of this site" : "No scan of this site to compare with";

    /// <summary>Label / value lines of the details panel.</summary>
    public List<KeyValuePair<string, string>> Facts => new (string k, string v)[]
    {
        ("Type", TypeText), ("Vendor", VendorText), ("Model", D.Model), ("Version", D.Version), ("Addresses", string.Join("\n", D.Ips)), ("MAC", string.Join("\n", D.Macs.Take(12))),
        ("Serial", D.Serial), ("Its port to us", D.RemotePort), ("Uptime", UptimeText), ("Services", string.Join(", ", D.Services)), ("Last heard", SeenText), ("Heard on", D.Adapter), ("Found by", ProtoText), ("Last scan", ScanText),
    }.Where(x => x.v.Length > 0).Select(x => new KeyValuePair<string, string>(x.k, x.v)).ToList();

    public bool IsMikrotik => VendorText == "MikroTik" && (D.Ip.Length > 0 || D.Mac.Length > 0);
    public string WinboxAddress => D.Ip.Length == 0 || D.OtherSubnet || HasClash ? (D.Mac.Length > 0 ? D.Mac.ToUpperInvariant() : D.Ip) : D.Ip;
    private bool ValidIp => System.Net.IPAddress.TryParse(D.Ip, out _);
    public bool CanWeb => ValidIp;
    public bool CanSsh => ValidIp && Group == "net" || ValidIp && Kind is "nas" or "server";
    public string LoginKind => !ValidIp ? "" : VendorText switch
    {
        "MikroTik" => "mikrotik", "Ubiquiti" => Kind == "router" || D.Model.Contains("Cloud Key", StringComparison.OrdinalIgnoreCase) || D.Model.StartsWith("UCK") ? "unifi" : "", "Cisco" => "cisco", "D-Link" => "dlink", "Aruba" => "aruba",
        "HP" when Kind == "switch" => "hp", "Zyxel" or "Netgear" or "Huawei" or "ZTE" or "Planet" or "LevelOne" when Kind == "switch" && !D.Protos.Contains("NSDP") => "ssh", _ => "",
    };
    public bool CanLogin => LoginKind.Length > 0;
    public string RackKind => Kind switch { "router" or "switch" or "ap" or "ptp" or "firewall" or "nvr" or "nas" or "server" => Kind, _ => "" };
    public bool CanRack => RackKind.Length > 0 && ValidIp;

    [RelayCommand] private void Web() { if (ValidIp) ViewModelBase.OpenPath($"http://{D.Ip}" + (D.WebPort is > 0 and not 80 ? $":{D.WebPort}" : "")); }
    [RelayCommand] private void Ssh() => ShellService.OpenSsh(D.Ip);
    [RelayCommand] private Task Winbox() => _vm.WinboxAsync(this);
    [RelayCommand] private void Login() => _vm.Login(this);
    [RelayCommand] private void Rack() => _vm.AddToRack(this);
    [RelayCommand] private void CopyIp() => Clip.Set(D.Ip);
    [RelayCommand] private void CopyMac() => Clip.Set(D.Mac);
    [RelayCommand] private void CopyAll() => Clip.Set(NameText + "\n" + string.Join("\n", Facts.Select(f => $"{f.Key}: {f.Value.Replace("\n", ", ")}")));
}
