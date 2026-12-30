using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public partial class ScanViewModel : ViewModelBase
{
    public ObservableCollection<AdapterInfo> Adapters { get; } = new() { AdapterInfo.Auto };
    public ObservableCollection<LogLine> Log { get; } = new();
    public string[] Profiles { get; } = { "quick", "standard", "deep", "passive-only" };

    [ObservableProperty] private string _site = "";
    [ObservableProperty] private string _profile = "standard";
    [ObservableProperty] private AdapterInfo? _adapter;
    [ObservableProperty] private string _snmp = "public";
    [ObservableProperty] private string _extraRanges = "";
    [ObservableProperty] private string _ports = "";
    [ObservableProperty] private string _vlanProbe = "";
    [ObservableProperty] private decimal _listenSeconds;
    [ObservableProperty] private bool _audit = true;
    [ObservableProperty] private bool _noInternet;
    [ObservableProperty] private bool _snmpTables;
    [ObservableProperty] private bool _savePcap;
    [ObservableProperty] private bool _openReport;
    [ObservableProperty] private bool _includeVpn;

    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(StartCommand), nameof(StopCommand), nameof(RescanSecurityCommand))] private bool _isRunning;
    [ObservableProperty] private string _statusLine = "Ready";
    [ObservableProperty] private string _elapsed = "";
    [ObservableProperty] private string _stage = "";
    [ObservableProperty] private string _commandPreview = "";
    /// <summary>Set when the site is read through its router instead of scanning from this PC.</summary>
    [ObservableProperty] private string _remoteText = "";
    private System.Threading.CancellationTokenSource? _remoteCts;
    [ObservableProperty] private bool _npcap;
    [ObservableProperty] private string _npcapText = "";
    [ObservableProperty] private int _goodCount;
    [ObservableProperty] private int _warnCount;
    [ObservableProperty] private bool _stopRequested;

    /// <summary>Result of the last rescan started from the Security page, shown there.</summary>
    [ObservableProperty] private string _rescanNote = "";
    /// <summary>Set while a rescan from the Security page runs: the scan it replaces.</summary>
    private ScanData? _rescanOf;

    public ProgressState Progress { get; } = new();
    private EngineProcess? _proc;
    private string _outDir = "";
    private readonly Stopwatch _sw = new();
    private readonly DispatcherTimer _timer;
    private bool _loadedAdapters;

    public ScanViewModel()
    {
        var s = AppState.Settings;
        _site = s.LastSite; _profile = s.Profile; _snmp = s.Snmp; _extraRanges = s.RangesFor(s.LastSite); _ports = s.Ports; _vlanProbe = s.VlanProbe;
        _listenSeconds = s.ListenSeconds; _audit = s.Audit; _noInternet = s.NoInternet; _snmpTables = s.SnmpTables; _savePcap = s.SavePcap;
        _openReport = s.OpenReportWhenDone;
        _adapter = AdapterInfo.Auto;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => Elapsed = _sw.Elapsed.ToString(@"mm\:ss");
        Npcap = EngineService.NpcapInstalled;
        NpcapText = Npcap ? "Npcap installed: LLDP/CDP, VLANs, DHCP and STP enabled" : "Npcap not found: L2 discovery (LLDP/CDP/VLAN/DHCP) is off";
        UpdatePreview();
        Services.Vendors.VendorService.Changed += () => Dispatcher.UIThread.Post(UpdatePreview);
        // New scans go into the site picked in Sites (unless a scan is running).
        AppState.CurrentSiteChanged += site => Dispatcher.UIThread.Post(() => { if (_proc is null && _remoteCts is null) Site = site; });
    }

    public override void OnActivated()
    {
        UpdatePreview();
        if (!_loadedAdapters) _ = LoadAdaptersAsync();
    }

    [RelayCommand]
    private async Task LoadAdaptersAsync()
    {
        _loadedAdapters = true;
        try
        {
            var list = await AppState.Engine.ListAdaptersAsync();
            Adapters.Clear();
            Adapters.Add(AdapterInfo.Auto);
            foreach (var a in list.OrderByDescending(a => a.Up).ThenBy(a => a.Wifi)) Adapters.Add(a);
            Adapter = Adapters.FirstOrDefault(a => a.Index == AppState.Settings.Adapter && a.Index != "") ?? AdapterInfo.Auto;
        }
        catch (Exception e)
        {
            Append(new LogLine(LogLevel.Warn, "", "Could not list adapters: " + e.Message, e.Message));
        }
    }

    partial void OnProfileChanged(string value) { if (value == "quick") Audit = false; else if (value != "passive-only") Audit = true; UpdatePreview(); }
    partial void OnSiteChanged(string value)
    {
        ExtraRanges = AppState.Settings.RangesFor(value);   // ranges are kept per site
        UpdatePreview();
    }
    partial void OnAdapterChanged(AdapterInfo? value) => UpdatePreview();
    partial void OnSnmpChanged(string value) => UpdatePreview();
    partial void OnExtraRangesChanged(string value) { AppState.Settings.SetRanges(Site, value ?? ""); UpdatePreview(); }
    partial void OnPortsChanged(string value) => UpdatePreview();
    partial void OnVlanProbeChanged(string value) => UpdatePreview();
    partial void OnListenSecondsChanged(decimal value) => UpdatePreview();
    partial void OnAuditChanged(bool value) => UpdatePreview();
    partial void OnNoInternetChanged(bool value) => UpdatePreview();
    partial void OnSnmpTablesChanged(bool value) => UpdatePreview();
    partial void OnSavePcapChanged(bool value) => UpdatePreview();
    partial void OnIncludeVpnChanged(bool value) => UpdatePreview();

    private void UpdatePreview()
    {
        RemoteText = Services.Vendors.VendorService.RemoteText(Site ?? "");
        CommandPreview = RemoteText.Length > 0 ? "Remote site: the options above are for scans from this PC and are not used." : "netrecon.exe " + string.Join(" ", BuildArgs("<out>").Select(a => a.Contains(' ') ? $"\"{a}\"" : a));
    }

    /// <param name="rescanOf">Set for a rescan from the Security page: same depth as that scan, always with the security audit.</param>
    public List<string> BuildArgs(string outDir, ScanData? rescanOf = null)
    {
        var profile = rescanOf is null ? Profile : rescanOf.Profile is "quick" or "deep" ? rescanOf.Profile : "standard";
        var audit = Audit || rescanOf is not null;
        var a = new List<string> { "--site", string.IsNullOrWhiteSpace(Site) ? "site" : Site.Trim() };
        switch (profile)
        {
            case "quick": a.Add("--quick"); if (audit) a.Add("--audit"); break;
            case "deep": a.Add("--deep"); break;
            case "passive-only": a.Add("--passive-only"); break;
        }
        if (profile != "quick" && !audit) a.Add("--no-audit");
        if (Adapter is { Index.Length: > 0 }) { a.Add("-i"); a.Add(Adapter.Index); }
        if (!string.IsNullOrWhiteSpace(Snmp)) { a.Add("--snmp"); a.Add(Snmp.Trim()); }
        // the rescan becomes the newest scan, so keep the switch MAC tables Rack / Topology read from it
        if (SnmpTables || rescanOf?.Switches.Count > 0) a.Add("--snmp-tables");
        foreach (var r in ExtraRanges.Split(new[] { ',', ';', ' ', '\n' }, StringSplitOptions.RemoveEmptyEntries)) { a.Add("--range"); a.Add(r.Trim()); }
        if (!string.IsNullOrWhiteSpace(Ports)) { a.Add("--ports"); a.Add(Ports.Trim()); }
        if (!string.IsNullOrWhiteSpace(VlanProbe)) { a.Add("--vlan-probe"); a.Add(VlanProbe.Trim()); }
        if (ListenSeconds > 0) { a.Add("--listen"); a.Add(((int)ListenSeconds).ToString()); }
        if (NoInternet) a.Add("--no-internet");
        if (IncludeVpn) a.Add("--include-vpn");
        if (SavePcap) { a.Add("--pcap"); a.Add(Path.Combine(outDir, "capture.pcap")); }
        if (AppState.Settings.NoNpcap) a.Add("--no-npcap");
        if (AppState.Settings.CsvSemicolon) a.Add("--csv-semicolon");
        a.Add("-o"); a.Add(outDir);
        return a;
    }

    private bool CanStart() => !IsRunning;
    private bool CanStop() => IsRunning;

    [RelayCommand(CanExecute = nameof(CanStart))]
    private void Start()
    {
        Site = AppState.CurrentSite;
        if (string.IsNullOrWhiteSpace(Site)) { StatusLine = "Pick the site you are scanning first (or press + to add one)."; return; }
        SaveSettings();
        if (AppState.Schedule.BusyText is { } busy) { StatusLine = busy; return; }
        if (Services.Vendors.VendorService.IsRemote(Site)) { _ = StartRemoteAsync(Site.Trim()); return; }
        StartEngine(null);
    }

    /// <summary>Security page: scan the current site again with the audit on, and stay on that page.</summary>
    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task RescanSecurityAsync()
    {
        RescanNote = "";
        var site = AppState.CurrentSite;
        if (AppState.CurrentScan is not { } old || string.IsNullOrWhiteSpace(site)) return;
        if (Services.Vendors.VendorService.LocalToolBlock(site, "The security audit") is { } block) { RescanNote = block; return; }
        if (AppState.Schedule.BusyText is { } busy) { RescanNote = busy; return; }
        if (AppState.Monitor.Running) { RescanNote = "Monitoring is scanning right now. Try again when it has finished."; return; }
        if (!_loadedAdapters)
        {
            // the saved adapter is only known once the list was read (normally when the Scan page opens)
            IsRunning = true;
            StopRequested = false;
            Stage = "reading network adapters";
            await LoadAdaptersAsync();
            IsRunning = false;
            Stage = "";
            if (StopRequested) { RescanNote = "Stopped before the scan started."; return; }
            if (!AppState.SameSite(site, AppState.CurrentSite)) { RescanNote = "Not started: the site was changed."; return; }
        }
        Site = site;
        StartEngine(old);
        if (_proc is null) RescanNote = StatusLine;
    }

    private void StartEngine(ScanData? rescanOf)
    {
        _rescanOf = rescanOf;
        RescanNote = "";
        _outDir = AppState.Sites.NewScanFolder(Site.Trim());
        Log.Clear();
        GoodCount = WarnCount = 0;
        StopRequested = false;
        try
        {
            Directory.CreateDirectory(_outDir);
            var args = BuildArgs(_outDir, rescanOf);
            _proc = AppState.Engine.Start(args, AppState.Sites.SiteFolder(Site.Trim()), Services.Vendors.VendorService.SnmpV3Env(Site.Trim()));
            Append(new LogLine(LogLevel.Plain, "", "> " + _proc.CommandLine, ""));
            _proc.LineReceived += l => Dispatcher.UIThread.Post(() => Append(l));
            var step = Progress.Begin();
            _proc.Progressed += d => step(new(d));
            _proc.Exited += code => Dispatcher.UIThread.Post(() => OnExited(code));
            IsRunning = true;
            Stage = "starting";
            StatusLine = $"Scanning {Site}…";
            _sw.Restart();
            _timer.Start();
        }
        catch (Exception e)
        {
            Append(new LogLine(LogLevel.Error, "", e.Message, e.Message));
            StatusLine = "Could not start: " + e.Message;
            Progress.End();
        }
    }

    /// <summary>This PC is not at the site: its router is asked instead, nothing is sent to the network here.</summary>
    private async Task StartRemoteAsync(string site)
    {
        Log.Clear();
        GoodCount = WarnCount = 0;
        StopRequested = false;
        IsRunning = true;
        StatusLine = $"Reading {site} through its router…";
        _sw.Restart();
        _timer.Start();
        _remoteCts = new();
        var step = Progress.Begin();
        Append(new LogLine(LogLevel.Info, "", RemoteText, ""));
        try
        {
            var r = await Services.Vendors.RemoteScan.RunAsync(site, t => Dispatcher.UIThread.Post(() => Append(new LogLine(LogLevel.Info, "", t, ""))), _remoteCts.Token, step);
            foreach (var p in r.Pulls) Append(new LogLine(LogLevel.Good, "", p.Note, ""));
            foreach (var f in r.Failed) Append(new LogLine(LogLevel.Error, "", f, f));
            if (r.Scan is null)
            {
                StatusLine = _remoteCts.IsCancellationRequested ? "Stopped. Nothing was saved." : $"{site} could not be read. Nothing was scanned.";
                return;
            }
            _outDir = r.Scan.Folder;
            AppState.Alerts.OnNewScan(site, r.Scan, partial: r.Failed.Count > 0);
            StatusLine = $"Done: {r.Scan.Hosts.Count} devices behind {r.Scan.RemoteVia}";
            Append(new LogLine(LogLevel.Good, "", StatusLine + ". No port scan or security audit: those need this PC on the site's network or its VPN.", ""));
            if (AppState.SameSite(AppState.CurrentSite, site)) { AppState.CurrentScan = r.Scan; AppState.Navigate("overview"); }
        }
        catch (Exception e) { Append(new LogLine(LogLevel.Error, "", e.Message, e.Message)); StatusLine = e.Message; }
        finally
        {
            _timer.Stop(); _sw.Stop();
            Elapsed = _sw.Elapsed.ToString(@"mm\:ss");
            Stage = "";
            Progress.End();
            _remoteCts = null;
            IsRunning = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void Stop()
    {
        if (_remoteCts is not null) { StopRequested = true; _remoteCts.Cancel(); return; }
        if (_proc is null) { StopRequested = true; return; }
        if (!StopRequested)
        {
            StopRequested = true;
            var ok = _proc.RequestStop();
            Append(new LogLine(LogLevel.Warn, "", ok ? "Stop requested - the engine finishes the current step and still writes the report. Press Stop again to abort." : "Could not send Ctrl+C; press Stop again to abort.", ""));
        }
        else
        {
            _proc.Kill();
            Append(new LogLine(LogLevel.Error, "", "Aborted.", ""));
        }
    }

    private void OnExited(int code)
    {
        _timer.Stop();
        _sw.Stop();
        Elapsed = _sw.Elapsed.ToString(@"mm\:ss");
        IsRunning = false;
        Progress.End();
        _proc = null;
        Stage = "";
        var rescanOf = _rescanOf;
        _rescanOf = null;
        if (File.Exists(Path.Combine(_outDir, "scan.json")))
        {
            try
            {
                var data = ScanData.Load(_outDir);
                AppState.Alerts.OnNewScan(data.Site, data, partial: StopRequested || code != 0);
                // the scan stays in its own site when another site was opened meanwhile
                var here = AppState.SameSite(AppState.CurrentSite, data.Site);
                if (here) AppState.CurrentScan = data;
                StatusLine = $"Done in {Elapsed}: {data.Hosts.Count} devices" + (data.Security.Present ? $", security grade {data.Security.Grade} ({data.Security.Score})" : "") + (here ? "" : $". Saved in {data.Site}");
                Append(new LogLine(LogLevel.Good, "", StatusLine, ""));
                if (rescanOf is not null) { RescanNote = RescanResult(rescanOf, data); return; }
                if (OpenReport && File.Exists(data.ReportPath)) OpenPath(data.ReportPath);
                if (here) AppState.Navigate("overview");
            }
            catch (Exception e) { StatusLine = "Scan finished but scan.json could not be read: " + e.Message; if (rescanOf is not null) RescanNote = StatusLine; }
        }
        else
        {
            StatusLine = code == 0 ? "Finished (no scan.json written)" : $"Engine exited with code {code}";
            if (rescanOf is not null) RescanNote = StopRequested ? "Stopped. The previous result is kept." : $"The rescan failed, the previous result is kept. {StatusLine}. Details are in the log on the Scan page.";
            try { if (Directory.Exists(_outDir) && !Directory.EnumerateFileSystemEntries(_outDir).Any()) Directory.Delete(_outDir); } catch { }
        }
    }

    private string RescanResult(ScanData old, ScanData cur)
    {
        var t = (StopRequested ? "Stopped early, so this result is incomplete" : $"Rescanned in {Elapsed}") + (AppState.SameSite(AppState.CurrentSite, cur.Site) ? "" : $" ({cur.Site})");
        if (!cur.Security.Present) return t + ". No security audit was written.";
        return t + (old.Security.Present ? $". Score {old.Security.Score} → {cur.Security.Score}." : $". Score {cur.Security.Score}.");
    }

    private void Append(LogLine l)
    {
        if (l.Level == LogLevel.Good) GoodCount++;
        if (l.Level is LogLevel.Warn or LogLevel.Error) WarnCount++;
        if (l.Level == LogLevel.Info && l.Text.Length > 0) Stage = l.Text.TrimEnd('.', ' ', '…');
        Log.Add(l);
        if (Log.Count > 5000) Log.RemoveAt(0);
    }

    [RelayCommand]
    private void OpenOutput() { if (Directory.Exists(_outDir)) OpenPath(_outDir); else OpenPath(AppState.Sites.SiteFolder(Site)); }

    private void SaveSettings()
    {
        var s = AppState.Settings;
        s.LastSite = Site.Trim(); s.Profile = Profile; s.Snmp = Snmp; s.SetRanges(Site, ExtraRanges); s.Ports = Ports; s.VlanProbe = VlanProbe;
        s.ListenSeconds = (int)ListenSeconds; s.Audit = Audit; s.NoInternet = NoInternet; s.SnmpTables = SnmpTables; s.SavePcap = SavePcap;
        s.OpenReportWhenDone = OpenReport; s.Adapter = Adapter?.Index ?? "";
        s.Save();
    }
}
