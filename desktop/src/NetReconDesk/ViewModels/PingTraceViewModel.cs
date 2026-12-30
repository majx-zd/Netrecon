using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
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

/// <summary>Where the ping is sent from.</summary>
public sealed record ProbeOrigin(string Title, VendorAccount? Account)
{
    public override string ToString() => Title;
}

public sealed record PingLine(string Time, string Text, IBrush Brush);

public partial class HopRow : ObservableObject
{
    public HopRow(TraceHop h) { H = h; }
    public TraceHop H { get; }
    public string Number => H.Number.ToString();
    public string Address => H.Address.Length > 0 ? H.Address : "no answer";
    [ObservableProperty] private string _name = "";
    public string T1 => Time(0);
    public string T2 => Time(1);
    public string T3 => Time(2);
    private string Time(int i) => i >= H.Replies.Count ? "" : H.Replies[i] is { } r && (r.Ok || r.Expired) ? PingTraceViewModel.Ms(r.Ms) : "*";
    public IBrush Brush => Palette.Brush(H.Reached ? Palette.Green : H.Answered ? Palette.Blue : H.Refused.Length > 0 ? Palette.Red : Palette.Muted);
}

/// <summary>Ping with a live latency chart, and traceroute hop by hop. Sent by this PC or by a MikroTik of the site.</summary>
public partial class PingTraceViewModel : ViewModelBase
{
    public ObservableCollection<ProbeOrigin> Origins { get; } = new();
    public ObservableCollection<PingLine> Log { get; } = new();
    public ObservableCollection<HopRow> Hops { get; } = new();
    public string[] Counts { get; } = { "Until stopped", "4", "10", "100" };

    [ObservableProperty] private string _target = "8.8.8.8";
    [ObservableProperty] private ProbeOrigin? _origin;
    [ObservableProperty] private string _count = "Until stopped";
    [ObservableProperty] private bool _pinging;
    [ObservableProperty] private bool _tracing;
    [ObservableProperty] private string _pingStatus = "Type an address or name and press Ping.";
    [ObservableProperty] private string _traceStatus = "Shows every router on the way and how long each takes.";
    [ObservableProperty] private bool _pingProblem;
    [ObservableProperty] private bool _traceProblem;
    [ObservableProperty] private bool _hasPing;
    [ObservableProperty] private bool _hasTrace;
    [ObservableProperty] private ChartData? _data;
    [ObservableProperty] private string _sent = "–";
    [ObservableProperty] private string _loss = "–";
    [ObservableProperty] private string _average = "–";
    [ObservableProperty] private string _range = "–";
    [ObservableProperty] private string _jitter = "–";

    private readonly List<(DateTime Time, double Ms, double)> _points = new();
    private CancellationTokenSource? _ping, _trace;

    public PingTraceViewModel()
    {
        Fill();
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(() => { StopPing(); StopTrace(); Origin = null; Fill(); });
        VendorService.Changed += () => Dispatcher.UIThread.Post(Fill);
    }

    public override void OnActivated() => Fill();

    private void Fill()
    {
        var site = AppState.CurrentSite;
        var list = new List<ProbeOrigin> { new("This PC", null) };
        list.AddRange(VendorService.Store.Accounts.Where(a => a.Kind == "mikrotik" && a.Host.Trim().Length > 0 && VendorService.ForSite(a, site) && VendorService.UsableNow(a, site))
            .Select(a => new ProbeOrigin(a.DisplayName, a)));
        if (Origin is not null && list.SequenceEqual(Origins)) return;
        var keep = Origin;
        Origins.Clear();
        foreach (var o in list) Origins.Add(o);
        // at a remote site the private addresses only mean something to its router
        Origin = Origins.FirstOrDefault(o => o == keep) ?? (VendorService.IsRemote(site) ? Origins.FirstOrDefault(o => o.Account?.IsRemote == true) : null) ?? Origins[0];
    }

    public static string Ms(double ms) => ms < 1 ? "<1 ms" : ms < 10 ? $"{ms:0.#} ms" : $"{ms:0} ms";

    private (IProber prober, string host) Prepare()
    {
        var host = (Target ?? "").Trim();
        // a pasted web address is fine too
        if (Uri.TryCreate(host, UriKind.Absolute, out var u) && u.Host.Length > 0 && host.Contains("://")) host = u.Host;
        if (host.Length == 0) throw new VendorException("Type an address or name first.");
        return (Origin?.Account is { } a ? new RouterOsProber(a) : new PcProber(), host);
    }

    private async Task<IPAddress> ResolveAsync(string host, CancellationToken ct)
    {
        var ip = await Tracer.ResolveAsync(host, ct);
        if (Origin?.Account is null && ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip) && !VendorAccount.IsPublicHost(ip.ToString()) &&
            VendorService.LocalToolBlock(AppState.CurrentSite, "Ping") is { } block)
            throw new VendorException(block + (Origins.Any(o => o.Account is not null) ? " Or pick the router under SENT FROM." : ""));
        return ip;
    }

    private static string Explain(Exception e) => e switch
    {
        OperationCanceledException => "Timed out: the router did not answer.",
        IOException or SocketException => "The connection to the router was lost.",
        _ => e.Message,
    };

    // ------------------------------------------------------------------ ping

    [RelayCommand]
    private async Task Ping()
    {
        if (Pinging) return;
        var cts = _ping = new CancellationTokenSource();
        Pinging = true;
        PingProblem = false;
        Log.Clear();
        _points.Clear();
        HasPing = false;
        Data = null;
        Sent = Loss = Average = Range = Jitter = "–";
        IProber? prober = null;
        try
        {
            (prober, var host) = Prepare();
            PingStatus = $"Looking up {host}…";
            var ip = await ResolveAsync(host, cts.Token);
            var from = Origin?.Account is null ? "" : $" from {Origin.Title}";
            var label = host == ip.ToString() ? host : $"{host} ({ip})";
            PingStatus = $"Pinging {label}{from}…";
            int limit = int.TryParse(Count, out var n) ? n : int.MaxValue;
            int sent = 0, got = 0;
            double sum = 0, min = double.MaxValue, max = 0, jitter = 0, before = double.NaN;
            int jitters = 0;
            while (sent < limit)
            {
                var due = DateTime.UtcNow.AddSeconds(1);
                var r = await Task.Run(() => prober.SendAsync(ip, 128, 2000, cts.Token), cts.Token);
                cts.Token.ThrowIfCancellationRequested();
                sent++;
                if (r.Ok)
                {
                    got++;
                    sum += r.Ms;
                    min = Math.Min(min, r.Ms);
                    max = Math.Max(max, r.Ms);
                    if (!double.IsNaN(before)) { jitter += Math.Abs(r.Ms - before); jitters++; }
                    before = r.Ms;
                }
                var now = DateTime.Now;
                _points.Add((now, r.Ok ? r.Ms : double.NaN, double.NaN));
                if (_points.Count > 3600) _points.RemoveAt(0);
                Log.Insert(0, new PingLine(now.ToString("HH:mm:ss"), r.Ok ? $"reply in {Ms(r.Ms)}" : r.Address.Length > 0 ? $"{r.Status} ({r.Address})" : r.Status,
                    Palette.Brush(r.Ok ? Palette.Green : Palette.Red)));
                if (Log.Count > 300) Log.RemoveAt(Log.Count - 1);
                Sent = $"{got} / {sent}";
                Loss = $"{100.0 * (sent - got) / sent:0.#} %";
                if (got > 0) { Average = Ms(sum / got); Range = $"{Ms(min)} – {Ms(max)}"; }
                if (jitters > 0) Jitter = Ms(jitter / jitters);
                HasPing = true;
                Data = new ChartData(_points.ToList(), "Reply time", "", TimeSpan.FromMinutes(2), now, v => v == 0 ? "0" : $"{v:0.##} ms") { MarkGaps = true, MinTop = 4 };
                PingProblem = got == 0 && sent >= 3;
                PingStatus = PingProblem ? $"{label} does not answer{from}. It is down, or a firewall drops ping." : $"Pinging {label}{from}…";
                if (sent == limit) break;
                var wait = due - DateTime.UtcNow;
                if (wait > TimeSpan.Zero) await Task.Delay(wait, cts.Token);
            }
            if (!PingProblem) PingStatus = $"Done: {got} of {sent} answered by {label}{from}.";
        }
        catch (Exception e)
        {
            if (cts.IsCancellationRequested) { if (_ping == cts || _ping is null) PingStatus = HasPing ? "Stopped." : "Type an address or name and press Ping."; }
            else { PingStatus = Explain(e); PingProblem = true; }
        }
        finally
        {
            if (prober is not null) try { await prober.DisposeAsync(); } catch { }
            if (_ping == cts || _ping is null) Pinging = false;
        }
    }

    [RelayCommand] private void StopPing() { _ping?.Cancel(); }

    // ------------------------------------------------------------------ traceroute

    /// <summary>From the Devices page: fill in the address and go.</summary>
    public async void TraceTo(string host)
    {
        StopPing();
        StopTrace();
        for (int i = 0; i < 100 && Tracing; i++) await Task.Delay(50);   // the running one winds down first
        Target = host;
        await Trace();
    }

    [RelayCommand]
    private async Task Trace()
    {
        if (Tracing) return;
        var cts = _trace = new CancellationTokenSource();
        Tracing = true;
        TraceProblem = false;
        HasTrace = false;
        Hops.Clear();
        IProber? prober = null;
        try
        {
            (prober, var host) = Prepare();
            TraceStatus = $"Looking up {host}…";
            var ip = await ResolveAsync(host, cts.Token);
            TraceStatus = $"Tracing the route to {(host == ip.ToString() ? host : $"{host} ({ip})")}{(Origin?.Account is null ? "" : $" from {Origin.Title}")}…";
            var end = await Task.Run(() => Tracer.RunAsync(prober, ip, 30, h => Dispatcher.UIThread.Post(() => AddHop(h, cts.Token)), cts.Token), cts.Token);
            await Dispatcher.UIThread.InvokeAsync(() => { TraceStatus = end; TraceProblem = !end.StartsWith("Reached"); });
        }
        catch (Exception e)
        {
            if (cts.IsCancellationRequested) TraceStatus = "Stopped.";
            else { TraceStatus = Explain(e); TraceProblem = true; }
        }
        finally
        {
            if (prober is not null) try { await prober.DisposeAsync(); } catch { }
            Tracing = false;
        }
    }

    [RelayCommand] private void StopTrace() { _trace?.Cancel(); }

    private void AddHop(TraceHop h, CancellationToken ct)
    {
        if (ct.IsCancellationRequested) return;
        var row = new HopRow(h);
        Hops.Add(row);
        HasTrace = true;
        if (h.Address.Length > 0) _ = NameAsync(row);
    }

    private static async Task NameAsync(HopRow row)
    {
        var ip = row.H.Address;
        var site = AppState.CurrentSite;
        if (AppState.CurrentScan?.Hosts.FirstOrDefault(x => x.Ip == ip)?.Name is { Length: > 0 } known && known != ip) { row.Name = known; return; }
        // the DNS server here would name the wrong device for a private address of a remote site
        if (VendorService.IsRemote(site) && !VendorAccount.IsPublicHost(ip)) return;
        try { var n = (await Dns.GetHostEntryAsync(ip)).HostName; if (n != ip) row.Name = n; } catch { }
    }

    [RelayCommand]
    private void CopyTrace()
    {
        var sb = new StringBuilder($"Traceroute to {Target}  {DateTime.Now:dd.MM.yyyy HH:mm}\n");
        foreach (var h in Hops) sb.Append($"{h.Number,3}  {h.T1,8}  {h.T2,8}  {h.T3,8}  {h.Address}{(h.Name.Length > 0 ? $"  {h.Name}" : "")}\n");
        Clip.Set(sb.Append(TraceStatus).ToString());
    }
}
