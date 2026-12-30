using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Controls;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Tools;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>An entry of the DEVICE list: this PC, a MikroTik login, a device that answered SNMP in the scan, or an address to type.</summary>
public sealed record TrafficDevice(string Kind, string Title, string Host = "", VendorAccount? Account = null)
{
    public string Key => $"{Kind}|{Account?.Id}|{Host}";
    public override string ToString() => Title;

    /// <summary>What can be read at a site: this PC, its MikroTik logins, and what answered SNMP in the scan shown.</summary>
    public static List<TrafficDevice> ListFor(string site)
    {
        var list = new List<TrafficDevice> { new("pc", "This PC") };
        list.AddRange(VendorService.Store.Accounts.Where(a => a.Kind == "mikrotik" && a.Host.Trim().Length > 0 && VendorService.ForSite(a, site) && VendorService.UsableNow(a, site))
            .Select(a => new TrafficDevice("mikrotik", $"{a.DisplayName}  ·  {(a.DisplayName.Contains(a.Host) ? "API login" : a.Host)}", a.Host, a)));
        if (!VendorService.IsRemote(site) && AppState.CurrentScan is { Remote: false } scan && (scan.Site.Length == 0 || AppState.SameSite(scan.Site, site)))
            list.AddRange(scan.Hosts.Where(h => h.SnmpDescr.Length > 0 && h.Ip.Length > 0).Select(h => new TrafficDevice("snmp", $"{(h.Name.Length > 0 ? h.Name : h.Ip)}  ·  {(h.Name.Length > 0 && h.Name != h.Ip ? h.Ip + "  ·  " : "")}SNMP", h.Ip)));
        list.Add(new("other", "Other device (SNMP)…"));
        return list;
    }
}

public partial class PortRow : ObservableObject
{
    public PortRow(PortTraffic t) { T = t; }
    public PortTraffic T { get; }
    public string Name => T.Now.Name;
    public string Note => T.Now.Note;
    public IBrush Dot => T.Now.Up ? UpBrush : DownBrush;
    public string StateText => T.Now.Up ? "Link up" : "No link";
    public string Speed => T.Now.Up ? TrafficText.Speed(T.Now.SpeedMbps) : "down";
    public string In => TrafficText.Rate(T.In);
    public string Out => TrafficText.Rate(T.Out);
    public string TotalIn => TrafficText.Bytes(T.Now.InBytes);
    public string TotalOut => TrafficText.Bytes(T.Now.OutBytes);
    public string PacketsIn => TrafficText.Count(T.Now.InPackets);
    public string PacketsOut => TrafficText.Count(T.Now.OutPackets);
    public string Errors => TrafficText.Count(T.Now.Errors);
    public IBrush ErrorBrush => T.Now.Errors > 0 ? WarnBrush : DownBrush;
    public ChartData Spark => PortTrafficViewModel.Chart(T, TimeSpan.FromMinutes(2));
    private static readonly IBrush UpBrush = Palette.Brush(Palette.Green), DownBrush = Palette.Brush(Palette.Muted), WarnBrush = Palette.Brush(Palette.Yellow);
    public void Refresh() => OnPropertyChanged("");
}

/// <summary>Live bandwidth and counters of every port of one device.</summary>
public partial class PortTrafficViewModel : ViewModelBase
{
    public ObservableCollection<TrafficDevice> Devices { get; } = new();
    public ObservableCollection<PortRow> Rows { get; } = new();
    public int[] Intervals { get; } = { 1, 2, 5, 10, 30 };
    public string[] Windows { get; } = { "2 minutes", "10 minutes", "1 hour" };

    [ObservableProperty] private TrafficDevice? _device;
    [ObservableProperty] private string _host = "";
    [ObservableProperty] private string _community = "";
    [ObservableProperty] private int _interval = 2;
    [ObservableProperty] private string _window = "2 minutes";
    [ObservableProperty] private bool _showVirtual;
    [ObservableProperty] private bool _busiestFirst;
    [ObservableProperty] private bool _running;
    [ObservableProperty] private bool _hasRows;
    [ObservableProperty] private string _status = "Pick a device and press Start.";
    [ObservableProperty] private bool _problem;
    [ObservableProperty] private PortRow? _selected;
    [ObservableProperty] private ChartData? _data;
    [ObservableProperty] private string _detail = "";
    [ObservableProperty] private string _title = "Bandwidth";

    private TrafficTracker _tracker = new();
    private readonly Dictionary<string, PortRow> _rows = new();
    private CancellationTokenSource? _cts;
    private bool _filling;

    public PortTrafficViewModel()
    {
        Fill();
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(() => { StopNow(); Clear(); Fill(); });
        AppState.CurrentScanChanged += _ => Dispatcher.UIThread.Post(Fill);
        VendorService.Changed += () => Dispatcher.UIThread.Post(Fill);
    }

    public override void OnActivated() => Fill();

    public bool AskHost => Device?.Kind == "other";
    public bool AskCommunity => Device?.Kind is "other" or "snmp";
    public bool NoMikrotik => Devices.All(d => d.Kind != "mikrotik");
    public bool Idle => !Running;
    public string EmptyText => Running ? "Waiting for the first answer…" : "Shows live In / Out per port, total bytes and packets, and errors.";

    private void Fill()
    {
        if (Running) return;
        var list = TrafficDevice.ListFor(AppState.CurrentSite);
        if (list.Select(d => d.Key + d.Title).SequenceEqual(Devices.Select(d => d.Key + d.Title))) return;
        var keep = Device?.Key;
        _filling = true;
        Devices.Clear();
        foreach (var d in list) Devices.Add(d);
        _filling = false;
        Device = Devices.FirstOrDefault(d => d.Key == keep) ?? Devices.FirstOrDefault(d => d.Kind == "mikrotik") ?? Devices[0];
        OnPropertyChanged(nameof(NoMikrotik));
    }

    partial void OnDeviceChanged(TrafficDevice? value)
    {
        if (_filling || value is null) return;
        Interval = value.Kind switch { "pc" => 1, "mikrotik" => 2, _ => 5 };
        OnPropertyChanged(nameof(AskHost));
        OnPropertyChanged(nameof(AskCommunity));
    }

    partial void OnRunningChanged(bool value) { OnPropertyChanged(nameof(Idle)); OnPropertyChanged(nameof(EmptyText)); }
    partial void OnShowVirtualChanged(bool value) => ShowRows();
    partial void OnBusiestFirstChanged(bool value) => ShowRows();
    partial void OnSelectedChanged(PortRow? value) => ShowDetail();
    partial void OnWindowChanged(string value) => ShowDetail();

    /// <summary>The history tab should start recording this device (and typed address).</summary>
    public event Action<TrafficDevice, string>? RecordRequested;
    [RelayCommand] private void Record() { if (Device is { } d) RecordRequested?.Invoke(d, Host.Trim()); }

    [RelayCommand] private void OpenLogins() => AppState.Navigate("vendors");
    [RelayCommand] private void Stop() { if (Running) Say($"Stopped at {DateTime.Now:HH:mm:ss}. The values shown are the last ones read."); StopNow(); }

    private void StopNow() { _cts?.Cancel(); _cts = null; Running = false; }
    private void Say(string text, bool problem = false) { Status = text; Problem = problem; }

    private void Clear()
    {
        _tracker = new();
        _rows.Clear();
        Rows.Clear();
        Selected = null;
        HasRows = false;
        Say("Pick a device and press Start.");
    }

    [RelayCommand]
    private async Task Start()
    {
        if (Running || Device is not { } dev) return;
        var site = AppState.CurrentSite;
        ITrafficSource source;
        switch (dev.Kind)
        {
            case "pc": source = new PcTrafficSource(); break;
            case "mikrotik":
                if (dev.Account!.Secret.Length == 0 && dev.Account.SessionSecret.Length == 0 && !dev.Account.Remember)
                { Say("The password of this login is not saved. Type it again on the Vendor logins page.", true); return; }
                source = new RouterOsTrafficSource(dev.Account);
                break;
            default:
                var host = (dev.Kind == "other" ? Host : dev.Host).Trim();
                if (host.Length == 0) { Say("Type the address of the device.", true); return; }
                if (!VendorAccount.IsPublicHost(host) && VendorService.LocalToolBlock(site, "SNMP") is { } block) { Say(block, true); return; }
                // a typed community is meant for this device: then nothing else is tried
                source = new SnmpTrafficSource(host, Community.Trim().Length > 0 ? Community : VendorService.SnmpCommunities(site, AppState.Settings.Snmp.Length > 0 ? AppState.Settings.Snmp : "public"), Community.Trim().Length > 0 ? null : VendorService.SnmpV3Users(site));
                break;
        }
        Clear();
        var cts = _cts = new CancellationTokenSource();
        Running = true;
        var name = dev.Kind == "other" ? Host.Trim() : dev.Title.Split("  ·  ")[0];
        Say($"Connecting to {name}…");
        try { await PollAsync(source, name, cts.Token); }
        catch (OperationCanceledException) { }
        catch (Exception e) { if (_cts == cts) Say(e.Message, true); }
        finally
        {
            try { await source.DisposeAsync(); } catch { }
            if (_cts == cts) StopNow();
        }
    }

    private async Task PollAsync(ITrafficSource source, string name, CancellationToken ct)
    {
        int failed = 0;
        bool ever = false;
        while (true)
        {
            var next = DateTime.UtcNow.AddSeconds(Interval);
            try
            {
                var r = await Task.Run(() => source.ReadAsync(ct), ct);
                ct.ThrowIfCancellationRequested();
                failed = 0;
                ever = true;
                bool fresh = _tracker.Add(r);
                if (fresh) ShowRows();
                var up = r.Ports.Where(p => p.Physical).ToList();
                Say($"{name}: {up.Count(p => p.Up)} of {up.Count} ports up, read every {Interval} s" + (source is SnmpTrafficSource { Via.Length: > 0 } s ? $" over {s.Via}." : ".") + (r.Ports.Any(p => p.Counter32) ? " Old 32-bit counters: keep the interval at 10 s or less on gigabit ports." : ""));
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                // a wrong password or a wrong community is never tried again; a dropped connection is, five times
                if (!ever || e.Message.Contains("login failed") || ++failed > 5)
                    throw new VendorException((ever && failed > 5 ? $"{name} stopped answering: " : "") + Explain(e));
                _tracker.Lost(DateTime.Now);
                ShowRows();
                Say($"{name} did not answer ({Explain(e)}). Trying again ({failed} of 5)…", true);
                try { await source.DisposeAsync(); } catch { }
                source = source switch { RouterOsTrafficSource when Device?.Account is { } a => new RouterOsTrafficSource(a), _ => source };
                next = DateTime.UtcNow.AddSeconds(Math.Max(Interval, 3 * failed));
            }
            var wait = next - DateTime.UtcNow;
            await Task.Delay(wait > TimeSpan.Zero ? wait : TimeSpan.FromMilliseconds(100), ct);
        }
    }

    private static string Explain(Exception e) => e switch
    {
        VendorException or SnmpException => e.Message,
        OperationCanceledException => "timed out",
        IOException or SocketException => "the connection was lost",
        _ => e.Message,
    };

    private void ShowRows()
    {
        var now = DateTime.Now;
        IEnumerable<PortTraffic> want = _tracker.Ports.Where(p => ShowVirtual || p.Now.Physical);
        if (BusiestFirst) want = want.OrderByDescending(p => p.Average(TimeSpan.FromSeconds(30), now));
        var rows = want.Select(p => _rows.TryGetValue(p.Now.Key, out var r) ? r : _rows[p.Now.Key] = new PortRow(p)).ToList();
        var keep = Selected;
        for (int i = Rows.Count - 1; i >= 0; i--) if (!rows.Contains(Rows[i])) Rows.RemoveAt(i);
        for (int i = 0; i < rows.Count; i++)
        {
            int at = Rows.IndexOf(rows[i]);
            if (at < 0) Rows.Insert(i, rows[i]);
            else if (at != i) Rows.Move(at, i);
            rows[i].Refresh();
        }
        HasRows = Rows.Count > 0;
        Selected = keep is not null && Rows.Contains(keep) ? keep : Rows.FirstOrDefault(r => r.T.Now.Up) ?? Rows.FirstOrDefault();
        ShowDetail();
    }

    private void ShowDetail()
    {
        if (Selected is not { } s) { Data = null; Detail = ""; Title = "Bandwidth"; return; }
        Data = Chart(s.T, Window switch { "10 minutes" => TimeSpan.FromMinutes(10), "1 hour" => TimeSpan.FromHours(1), _ => TimeSpan.FromMinutes(2) });
        Title = "Bandwidth: " + s.Name + (s.Note.Length > 0 ? $" ({s.Note})" : "");
        var c = s.T.Now;
        string Load(double bps) => c.SpeedMbps > 0 && !double.IsNaN(bps) ? $" ({bps / c.SpeedMbps / 1e4:0.#}% of {TrafficText.Speed(c.SpeedMbps)})" : "";
        Detail = $"In {s.In}{Load(s.T.In)}, peak {TrafficText.Rate(s.T.PeakIn)}   ·   Out {s.Out}{Load(s.T.Out)}, peak {TrafficText.Rate(s.T.PeakOut)}   ·   " +
                 $"since Start: {TrafficText.Bytes(s.T.SessionIn)} in, {TrafficText.Bytes(s.T.SessionOut)} out";
    }

    internal static ChartData Chart(PortTraffic t, TimeSpan window) =>
        new(t.History.Select(p => (p.Time, p.In, p.Out)).ToList(), "In", "Out", window, t.History.Count > 0 ? t.History[^1].Time : DateTime.Now, TrafficText.Rate) { MinTop = 10_000 };
}
