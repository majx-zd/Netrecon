using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Collections;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Discovery;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

public sealed class SyslogRow
{
    public SyslogRow(SyslogMessage m, string name) { M = m; Name = name.Length > 0 ? name : m.Host; }
    public SyslogMessage M { get; }
    public string Name { get; }
    public string Device => Name.Length > 0 ? Name : M.Ip;
    public string When => M.Time.Date == DateTime.Today ? M.Time.ToString("HH:mm:ss") : M.Time.ToString("dd.MM. HH:mm:ss");
    public string Level => M.SeverityName.ToUpperInvariant();
    public IBrush Brush => Palette.Brush(M.Severity switch { <= 2 => Palette.Red, 3 => Palette.Accent, 4 => Palette.Yellow, 5 => Palette.Blue, 6 => Palette.Muted, _ => Palette.Idle });
    public string Facts => string.Join("  ·  ", new[]
    {
        M.Time.ToString("dd.MM.yyyy HH:mm:ss.fff"), Name.Length > 0 ? $"{Name} ({M.Ip})" : M.Ip, M.SeverityName,
        M.Facility.Length > 0 ? "facility " + M.Facility : "", M.Tag, M.DeviceTime.Length > 0 ? "device clock " + M.DeviceTime : "",
    }.Where(s => s.Length > 0));
}

/// <summary>An entry of the device list: one sender address.</summary>
public sealed record SyslogSender(string Ip, string Text) { public override string ToString() => Text; }

/// <summary>An entry of the day list: live, or the file of one day.</summary>
public sealed record SyslogDay(DateTime? Day) { public override string ToString() => Day is { } d ? d.ToString("dd.MM.yyyy") : "Live"; }

public sealed record KeepChoice(int Days, string Text) { public override string ToString() => Text; }

/// <summary>One step of the instructions for a device, with a command to copy ("" = only text).</summary>
public sealed partial class SetupStep
{
    public SetupStep(string text, string command = "") { Text = text; Command = command; }
    public string Text { get; }
    public string Command { get; }
    public bool HasCommand => Command.Length > 0;
    public bool HasText => Text.Length > 0;
    [RelayCommand] private void Copy() => Clip.Set(Command);
}

/// <summary>Syslog page: receiver on / off, live messages of the open site with filters, saved days, and how to set up the devices.</summary>
public partial class SyslogViewModel : ViewModelBase
{
    private const int MaxRows = 5000;
    private static readonly SyslogSender AllSenders = new("", "All devices");
    private static readonly SyslogDay LiveDay = new((DateTime?)null);
    private readonly SyslogService _s = AppState.Syslog;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(400) };
    private readonly DispatcherTimer _typing = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private CancellationTokenSource? _query;
    private Dictionary<string, string> _names = new();
    private SyslogFilter _filter = new("", 7, "", _ => "");
    private string _site = "";
    private long _seq;
    private int _matches, _total;
    private bool _active, _loading, _quiet, _loaded;

    // ---- receiver
    public ObservableCollection<string> Sites { get; } = new();
    public KeepChoice[] KeepChoices { get; } = { new(7, "7 days"), new(30, "30 days"), new(90, "90 days"), new(365, "1 year"), new(0, "Forever") };
    [ObservableProperty] private string? _saveSite = "";
    [ObservableProperty] private decimal? _port = AppState.Settings.SyslogPort;
    [ObservableProperty] private KeepChoice? _keep;
    [ObservableProperty] private bool _running;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _problem = "";
    [ObservableProperty] private string _otherSite = "";
    [ObservableProperty] private string _otherSiteText = "";

    // ---- list
    public ObservableCollection<SyslogSender> Senders { get; } = new() { AllSenders };
    public ObservableCollection<SyslogDay> Days { get; } = new() { LiveDay };
    public string[] Levels { get; } = { "Any severity", "Info and worse", "Notice and worse", "Warnings and worse", "Errors and worse", "Critical and worse" };
    private static readonly int[] LevelMax = { 7, 6, 5, 4, 3, 2 };
    [ObservableProperty] private SyslogSender? _sender = AllSenders;
    [ObservableProperty] private SyslogDay? _day = LiveDay;
    [ObservableProperty] private string? _level = "Any severity";
    [ObservableProperty] private string? _search = "";
    [ObservableProperty] private AvaloniaList<SyslogRow> _rows = new();
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasSelected))] private SyslogRow? _selected;
    [ObservableProperty] private string _countText = "";
    [ObservableProperty] private bool _isEmpty;
    [ObservableProperty] private string _emptyTitle = "";
    [ObservableProperty] private string _emptyText = "";
    [ObservableProperty] private bool _busy;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(PauseText))] private bool _paused;
    [ObservableProperty] private string _waitingText = "";
    public bool HasSelected => Selected is not null;
    public string PauseText => Paused ? "Resume" : "Pause";
    public bool IsLive => Day?.Day is null;
    private bool Filtered => Sender is { Ip.Length: > 0 } || Level != Levels[0] || !string.IsNullOrWhiteSpace(Search);

    /// <summary>Set by the view: the list is scrolled to the top. Further down new messages wait, so the text under the mouse stays put.</summary>
    public bool AtTop { get; set; } = true;
    public event Action? ScrollToTop;

    // ---- setup help
    [ObservableProperty] private bool _showSetup;
    [ObservableProperty] private string _firewallText = "";
    [ObservableProperty] private string? _address = "";
    [ObservableProperty] private string? _device = "MikroTik";
    [ObservableProperty] private string _setupNote = "";
    public ObservableCollection<string> Addresses { get; } = new();
    public ObservableCollection<SetupStep> Steps { get; } = new();
    public string[] Devices { get; } = { "MikroTik", "Cisco IOS / IOS-XE", "HP ProCurve / ArubaOS-Switch", "Aruba CX", "Ubiquiti UniFi", "Other" };
    public bool IsWindows => EngineService.IsWindows;

    public SyslogViewModel()
    {
        Keep = KeepChoices.FirstOrDefault(k => k.Days == AppState.Settings.SyslogKeepDays) ?? new KeepChoice(AppState.Settings.SyslogKeepDays, $"{AppState.Settings.SyslogKeepDays} days");
        _timer.Tick += (_, _) => Tick();
        _typing.Tick += (_, _) => { _typing.Stop(); Requery(); };
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(() => { if (_active) OpenSite(); });
        AppState.CurrentScanChanged += _ => Dispatcher.UIThread.Post(() => { if (_active) Requery(); });     // names of the new scan
    }

    public override void OnActivated()
    {
        _active = true;
        LoadSites();
        LoadAddresses();
        OpenSite();
        UpdateStatus();
        _timer.Start();
    }

    public override void OnDeactivated()
    {
        _active = false;
        _timer.Stop();
        _query?.Cancel();
    }

    private void OpenSite()
    {
        if (_site != AppState.CurrentSite || !_loaded)
        {
            _site = AppState.CurrentSite;
            _loaded = false;
            _quiet = true;
            Senders.Clear();
            Senders.Add(AllSenders);
            Sender = AllSenders;
            Day = LiveDay;
            Selected = null;
            Rows = new();
            Paused = false;
            AtTop = true;
            _quiet = false;
            LoadSites();
            LoadAddresses();
        }
        LoadDays();
        Requery();
    }

    private void LoadSites()
    {
        var want = _s.Site.Length > 0 && (_s.Running || Sites.Count > 0) ? _s.Site : AppState.CurrentSite;
        if (!_s.Running && !string.IsNullOrEmpty(AppState.CurrentSite)) want = AppState.CurrentSite;       // off: propose the open site
        _quiet = true;
        Sites.Clear();
        foreach (var n in AppState.Sites.SiteNames()) Sites.Add(n);
        SaveSite = Sites.FirstOrDefault(n => AppState.SameSite(n, want)) ?? Sites.FirstOrDefault();
        _quiet = false;
    }

    private void LoadDays()
    {
        _quiet = true;
        var keep = Day;
        var days = SyslogService.Days(_site);
        Days.Clear();
        Days.Add(LiveDay);
        foreach (var d in days) Days.Add(new SyslogDay(d));
        Day = Days.FirstOrDefault(d => d == keep) ?? LiveDay;
        _quiet = false;
    }

    // ------------------------------------------------------------------ receiver

    [RelayCommand]
    private void Start()
    {
        var port = (int)(Port ?? 514);
        _s.Start(SaveSite ?? "", port);
        UpdateStatus();
        UpdateCount();
        BuildSteps();
    }

    [RelayCommand]
    private void Stop() { _s.Stop(); LoadSites(); UpdateStatus(); UpdateCount(); }

    /// <summary>The site can be changed while it listens; the port only while it is off.</summary>
    partial void OnSaveSiteChanged(string? value)
    {
        if (_quiet || string.IsNullOrEmpty(value) || !_s.Running) return;
        AppState.Settings.SyslogSite = value;
        AppState.Settings.Save();
        UpdateStatus();
    }

    partial void OnPortChanged(decimal? value) => BuildSteps();

    partial void OnKeepChanged(KeepChoice? value)
    {
        if (value is null || value.Days == AppState.Settings.SyslogKeepDays) return;
        AppState.Settings.SyslogKeepDays = value.Days;
        AppState.Settings.Save();
    }

    private void UpdateStatus()
    {
        Running = _s.Running;
        var last = _s.LastTime;
        Status = !Running ? "Off. No messages are received."
            : _s.Received == 0 ? $"Listening on UDP port {_s.Port}. Nothing received yet."
            : $"Listening on UDP port {_s.Port}  ·  {_s.Received:N0} received since {_s.Since:HH:mm}" + (last is { } t ? $"  ·  last {t:HH:mm:ss}" : "") + (_s.Lost > 0 ? $"  ·  {_s.Lost:N0} lost" : "");
        Problem = _s.Error.Length > 0 ? _s.Error : _s.SaveError;
        // looking at one customer while the messages belong to another
        var other = Running && _s.LastSite.Length > 0 && !AppState.SameSite(_s.LastSite, _site) ? _s.LastSite : "";
        OtherSite = other;
        OtherSiteText = other.Length > 0 ? $"The last message came from a device of {other} and was saved there." : "";
    }

    [RelayCommand] private async Task OpenOtherSite() { if (OtherSite.Length > 0) await AppState.SwitchSiteAsync(OtherSite); }

    // ------------------------------------------------------------------ list

    partial void OnSenderChanged(SyslogSender? value) { if (!_quiet && value is not null) Requery(); }
    partial void OnLevelChanged(string? value) { if (!_quiet && value is not null) Requery(); }
    partial void OnDayChanged(SyslogDay? value) { OnPropertyChanged(nameof(IsLive)); if (_quiet || value is null) return; Paused = false; Requery(); }
    partial void OnSearchChanged(string? value) { if (_quiet) return; _typing.Stop(); _typing.Start(); }

    /// <summary>Builds the list again: from memory for Live, from the file for a day.</summary>
    private async void Requery()
    {
        _query?.Cancel();
        var cts = _query = new CancellationTokenSource();
        var (site, day, ip) = (_site, Day?.Day, Sender?.Ip ?? "");
        var (max, search) = (LevelMax[Math.Max(0, Array.IndexOf(Levels, Level))], Search ?? "");
        _loading = true;
        Busy = day is not null || !_loaded;
        try
        {
            var r = await Task.Run(() =>
            {
                var names = _s.Names(site);
                var filter = new SyslogFilter(ip, max, search, a => names.GetValueOrDefault(a, ""));
                if (day is { } d)
                {
                    var found = SyslogService.Search(site, d, filter, MaxRows, cts.Token);
                    return (names, filter, rows: found.Newest.Select(m => new SyslogRow(m, names.GetValueOrDefault(m.Ip, ""))).ToList(), matches: found.Matches, total: found.Total, seq: 0L,
                            senders: found.Senders.Select(i => (i, "")).ToList());
                }
                var all = _s.Live(site);
                var hit = all.Where(filter.Match).ToList();
                return (names, filter, rows: hit.TakeLast(MaxRows).Reverse().Select(m => new SyslogRow(m, names.GetValueOrDefault(m.Ip, ""))).ToList(), matches: hit.Count, total: all.Count,
                        seq: all.Count > 0 ? all[^1].Seq : 0L, senders: all.GroupBy(m => m.Ip).Select(g => (g.Key, g.Last().Host)).ToList());
            }, cts.Token);
            if (cts.IsCancellationRequested) return;
            (_names, _filter, _seq, _matches, _total) = (r.names, r.filter, r.seq, r.matches, r.total);
            var keep = Selected?.M;
            Rows = new AvaloniaList<SyslogRow>(r.rows);
            Selected = keep is null ? null : Rows.FirstOrDefault(x => x.M == keep || x.M.Seq == 0 && x.M.Time == keep.Time && x.M.Text == keep.Text);
            foreach (var (addr, host) in r.senders) AddSender(addr, host);
            _loaded = true;
            WaitingText = "";
            UpdateCount();
        }
        catch (OperationCanceledException) { }
        catch (Exception e) { if (ReferenceEquals(cts, _query)) (IsEmpty, EmptyTitle, EmptyText, Rows) = (true, "The log could not be read", e.Message, new()); }
        finally { if (ReferenceEquals(cts, _query)) (_loading, Busy) = (false, false); }
    }

    private void AddSender(string ip, string host)
    {
        if (Senders.Any(s => s.Ip == ip)) return;
        var name = _names.GetValueOrDefault(ip, "") is { Length: > 0 } n ? n : host;
        var item = new SyslogSender(ip, name.Length > 0 ? $"{name}  ({ip})" : ip);
        int i = 1;
        while (i < Senders.Count && string.Compare(Senders[i].Text, item.Text, StringComparison.OrdinalIgnoreCase) < 0) i++;
        Senders.Insert(i, item);
    }

    private void Tick()
    {
        UpdateStatus();
        if (_loading || !_loaded || !IsLive) return;
        var fresh = _s.After(_site, _seq);
        if (fresh.Count == 0) return;
        if (Paused || !AtTop)
        {
            var n = fresh.Count(_filter.Match);
            WaitingText = n == 0 ? "" : n == 1 ? "1 new message" : $"{n:N0} new messages";
            return;
        }
        WaitingText = "";
        _seq = fresh[^1].Seq;
        _total = Math.Min(_total + fresh.Count, SyslogService.MaxLive);
        foreach (var m in fresh.DistinctBy(m => m.Ip)) AddSender(m.Ip, m.Host);
        if (Days.Count < 2 || Days[1].Day < DateTime.Today) LoadDays();
        var add = fresh.Where(_filter.Match).ToList();
        if (add.Count > 0)
        {
            _matches = Math.Min(_matches + add.Count, _total);
            Rows.InsertRange(0, add.TakeLast(MaxRows).Reverse().Select(m => new SyslogRow(m, _names.GetValueOrDefault(m.Ip, ""))));
            if (Rows.Count > MaxRows) Rows.RemoveRange(MaxRows, Rows.Count - MaxRows);
        }
        UpdateCount();
    }

    private void UpdateCount()
    {
        var kept = IsLive && _total >= SyslogService.MaxLive ? $" of the newest {_total:N0}" : $" of {_total:N0}";
        CountText = _total == 0 ? "" : (Filtered ? $"{_matches:N0}{kept} messages match" : IsLive && _total >= SyslogService.MaxLive ? $"newest {_total:N0} messages" : _total == 1 ? "1 message" : $"{_total:N0} messages")
                    + (_matches > MaxRows ? $"  ·  newest {MaxRows:N0} shown" : "");
        IsEmpty = Rows.Count == 0;
        if (!IsEmpty) return;
        if (_site.Length == 0) (EmptyTitle, EmptyText) = ("No site open", "Add a site on the Sites page first. The messages are saved in its folder.");
        else if (_total > 0) (EmptyTitle, EmptyText) = ("Nothing matches", IsLive ? "None of the messages in the live view matches this filter. Older ones are in the day list." : "No message of this day matches the filter.");
        else if (!_s.Running) (EmptyTitle, EmptyText) = ("No messages yet", "Press Start, then tell your routers and switches to send their log to this PC. \"Set up devices\" shows the commands.");
        else (EmptyTitle, EmptyText) = ("Waiting for messages", "Nothing arrived for this site yet. Check with \"Set up devices\" that the device sends to this PC and that Windows Firewall lets it in.");
    }

    [RelayCommand] private void TogglePause() { Paused = !Paused; if (!Paused) ShowNew(); }
    [RelayCommand] private void ShowNew() { Paused = false; AtTop = true; WaitingText = ""; ScrollToTop?.Invoke(); Tick(); }

    [RelayCommand]
    private void ClearFilter()
    {
        _quiet = true;
        (Sender, Level, Search) = (AllSenders, Levels[0], "");
        _quiet = false;
        Requery();
    }

    [RelayCommand] private void OnlyThisDevice() { if (Selected is { } r) { AddSender(r.M.Ip, r.M.Host); Sender = Senders.First(s => s.Ip == r.M.Ip); } }
    [RelayCommand] private void CopyMessage() { if (Selected is { } r) Clip.Set(r.Facts + "\r\n" + r.M.Text); }
    [RelayCommand] private void CloseMessage() => Selected = null;

    [RelayCommand]
    private void OpenFolder()
    {
        if (_site.Length == 0) return;
        var f = SyslogService.Folder(_site);
        OpenPath(Directory.Exists(f) ? f : AppState.Sites.SiteFolder(_site));
    }

    // ------------------------------------------------------------------ setup help

    partial void OnDeviceChanged(string? value) => BuildSteps();
    partial void OnAddressChanged(string? value) { if (!_quiet) BuildSteps(); }

    private void LoadAddresses()
    {
        _quiet = true;
        var keep = Address;
        Addresses.Clear();
        foreach (var a in DiscoveryService.LanAdapters().Select(a => a.Ip.ToString()).Distinct()) Addresses.Add(a);
        // the address in the site's own network first: that is the one its devices reach
        var nets = AppState.CurrentScan is { } s && AppState.SameSite(s.Site, AppState.CurrentSite) ? s.Subnets : new List<string>();
        var here = Addresses.FirstOrDefault(a => Ip4.TryParse(a, out var v) && nets.Any(n => Ip4.TryCidr(n, out var net, out var bits) && Ip4.In(v, net, bits)));
        Address = here ?? (keep is { Length: > 0 } && Addresses.Contains(keep) ? keep : Addresses.FirstOrDefault());
        _quiet = false;
        BuildSteps();
    }

    private void BuildSteps()
    {
        var ip = Address is { Length: > 0 } a ? a : "<address of this PC>";
        var port = _s.Running ? _s.Port : (int)(Port ?? 514);
        bool std = port == 514;
        Steps.Clear();
        void Add(string text, string cmd = "") => Steps.Add(new SetupStep(text, cmd));
        switch (Device)
        {
            case "MikroTik":
                Add("In a WinBox terminal: where to send the log", $"/system logging action add name=netrecon target=remote remote={ip} remote-port={port}");
                Add("What to send. Each level needs its own rule:", "/system logging add topics=critical action=netrecon");
                Add("", "/system logging add topics=error action=netrecon");
                Add("", "/system logging add topics=warning action=netrecon");
                Add("", "/system logging add topics=info action=netrecon");
                break;
            case "Cisco IOS / IOS-XE":
                Add("In enable mode:", "configure terminal");
                Add("", $"logging host {ip}" + (std ? "" : $" transport udp port {port}"));
                Add("Everything from \"informational\" up:", "logging trap informational");
                Add("", "end");
                Add("Keep it after a reboot:", "copy running-config startup-config");
                break;
            case "HP ProCurve / ArubaOS-Switch":
                Add("", "configure terminal");
                Add("", $"logging {ip}" + (std ? "" : $" udp {port}"));
                Add("", "logging severity info");
                Add("Keep it after a reboot:", "write memory");
                break;
            case "Aruba CX":
                Add("", "configure terminal");
                Add("Add \"vrf mgmt\" at the end when the switch reaches this PC through its management port.", $"logging {ip} udp {port} severity info");
                Add("Keep it after a reboot:", "write memory");
                break;
            case "Ubiquiti UniFi":
                Add("In the UniFi Network application open the settings and go to Integration > System Logging / SIEM (older versions have it in another place; search the settings for \"syslog\").");
                Add("Choose SIEM Server, tick what to send, and enter this address:", ip);
                Add("Port:", port.ToString());
                break;
            default:
                Add("Look for \"Syslog\", \"Remote log\" or \"Log server\" in the device's web page. Enter this address:", ip);
                Add("Port (UDP):", port.ToString());
                Add("Choose level \"informational\" if it asks for one.");
                break;
        }
        SetupNote = (VendorService.IsRemote(AppState.CurrentSite) ? "This site is set to Remote site. Syslog is not encrypted, so don't send it over the open internet: use a VPN to the site. " : "")
                    + "Give this PC a fixed address or a DHCP reservation, or the devices will send to the wrong place after it changes.";
    }

    [RelayCommand]
    private async Task AllowFirewallAsync()
    {
        FirewallText = "Windows asks for permission…";
        FirewallText = await SyslogService.AllowInFirewallAsync(_s.Running ? _s.Port : (int)(Port ?? 514));
    }
}
