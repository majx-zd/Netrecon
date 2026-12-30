using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using NetReconDesk.Models;
using NetReconDesk.Services.Tools;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Services;

/// <summary>
/// Records the traffic of the chosen devices while the app is open: reads the counters about once a minute, adds them up to
/// five minutes and appends those to the site's traffic folder. Lives on the UI thread; network and disk run on the thread pool.
/// </summary>
public sealed class TrafficRecorder
{
    private const int MaxUnsaved = 288;   // a day, when the disk or share is not reachable
    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(45), Recheck = TimeSpan.FromMinutes(10), Pause = TimeSpan.FromMinutes(3);

    /// <summary>A device being recorded.</summary>
    public sealed class Session
    {
        internal Session(TrafficWatch w) { Watch = w; Writer = new(w.Site, w.FolderId); }
        public TrafficWatch Watch { get; }
        public string Status { get; internal set; } = "Starting…";
        public bool Problem { get; internal set; }
        /// <summary>Waiting only because this PC does not seem to be on the site's network.</summary>
        public bool WrongNetwork { get; internal set; }
        internal readonly CancellationTokenSource Cts = new();
        internal CancellationTokenSource Wake = new();
        internal readonly TrafficStore.Writer Writer;
        internal TrafficTracker Tracker = new();
        internal readonly Dictionary<string, TrafficPort> Ports = new();
        internal TrafficBucket? Bucket;
        internal readonly List<TrafficBucket> Unsaved = new();
        internal bool Saving, NetworkChanged = true;
        internal double LastAt = double.NaN;
    }

    private readonly Dictionary<TrafficWatch, Session> _sessions = new();
    private FileStream? _lock;
    private DispatcherTimer? _lockTimer;
    private readonly NetworkAddressChangedEventHandler _netChanged;

    public List<TrafficWatch> Watches => AppState.Settings.TrafficWatches;
    /// <summary>Another NetRecon window does the recording.</summary>
    public bool Elsewhere { get; private set; }

    /// <summary>A device was added, removed, paused, or its status line changed.</summary>
    public event Action? Changed;
    /// <summary>New values of a device (on the UI thread).</summary>
    public event Action<TrafficWatch>? Recorded;

    public TrafficRecorder() => _netChanged = (_, _) => Dispatcher.UIThread.Post(() => { foreach (var s in _sessions.Values.ToList()) { s.NetworkChanged = true; s.Wake.Cancel(); } });

    public void Init()
    {
        NetworkChange.NetworkAddressChanged += _netChanged;
        VendorService.Changed += () => Dispatcher.UIThread.Post(WakeRefused);
        Dispatcher.UIThread.Post(StartAll);
    }

    public Session? SessionOf(TrafficWatch w) => _sessions.GetValueOrDefault(w);

    // ------------------------------------------------------------------ editing

    public TrafficWatch Add(TrafficWatch w)
    {
        if (Watches.FirstOrDefault(x => AppState.SameSite(x.Site, w.Site) && x.FolderId == w.FolderId) is { } have) { SetEnabled(have, true); return have; }
        Directory.CreateDirectory(AppState.Sites.SiteFolder(w.Site));
        Watches.Add(w);
        AppState.Settings.Save();
        StartAll();
        return w;
    }

    public void SetEnabled(TrafficWatch w, bool on)
    {
        w.Enabled = on;
        w.RefusedLogin = "";
        AppState.Settings.Save();
        if (on) StartAll(); else Stop(w, true);
        Changed?.Invoke();
    }

    /// <summary>For a site reached over a VPN: read the device although this PC is not on the network of the last scan.</summary>
    public void IgnoreNetwork(TrafficWatch w)
    {
        w.CheckNetwork = false;
        AppState.Settings.Save();
        SessionOf(w)?.Wake.Cancel();
    }

    /// <summary>Stops the recording and deletes what was recorded.</summary>
    public void Remove(TrafficWatch w)
    {
        Stop(w, false);
        Watches.Remove(w);
        AppState.Settings.Save();
        Changed?.Invoke();
        TrafficStore.Delete(w.Site, w.FolderId);
    }

    private void Stop(TrafficWatch w, bool keep)
    {
        if (!_sessions.Remove(w, out var s)) return;
        s.Cts.Cancel();
        if (keep) SaveNow(s);
        s.Writer.Close();
    }

    public void Shutdown()
    {
        NetworkChange.NetworkAddressChanged -= _netChanged;
        _lockTimer?.Stop();
        foreach (var w in _sessions.Keys.ToList()) Stop(w, true);
        _lock?.Dispose();
        _lock = null;
    }

    private static void SaveNow(Session s)
    {
        if (s.Bucket is { } b) { s.Unsaved.Add(b); s.Bucket = null; }
        foreach (var x in s.Unsaved)   // the writer knows the one a running save may have finished already
            try { s.Writer.Append(x, s.Ports); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        s.Unsaved.Clear();
    }

    // ------------------------------------------------------------------ recording

    /// <summary>Two open NetRecon windows would count everything twice.</summary>
    private bool HaveLock()
    {
        if (_lock is not null) return true;
        try
        {
            Directory.CreateDirectory(AppSettings.Dir);
            _lock = new FileStream(Path.Combine(AppSettings.Dir, "traffic.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    private void StartAll()
    {
        if (!Watches.Any(w => w.Enabled)) { Changed?.Invoke(); return; }
        Elsewhere = !HaveLock();
        if (Elsewhere)
        {
            if (_lockTimer is null) { _lockTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(1) }; _lockTimer.Tick += (_, _) => StartAll(); }
            _lockTimer.Start();
        }
        else
        {
            _lockTimer?.Stop();
            foreach (var w in Watches.Where(w => w.Enabled && !_sessions.ContainsKey(w)).ToList())
            {
                var s = _sessions[w] = new Session(w);
                _ = RunAsync(s);
            }
        }
        Changed?.Invoke();
    }

    private void WakeRefused()
    {
        foreach (var s in _sessions.Values.Where(s => s.Watch.RefusedLogin.Length > 0 && s.Watch.RefusedLogin != Fingerprint(Account(s.Watch))).ToList()) s.Wake.Cancel();
    }

    private static VendorAccount? Account(TrafficWatch w) => VendorService.Store.Accounts.FirstOrDefault(a => a.Id == w.AccountId);

    /// <summary>Changes when the login is edited. Made from the encrypted password; one that is not saved counts only for this session.</summary>
    private static string Fingerprint(VendorAccount? a) => a is null ? "" :
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{a.Host}|{a.Port}|{a.User}|{(a.Secret.Length > 0 ? a.Secret : a.SessionSecret.GetHashCode())}")))[..16];

    private void Say(Session s, string text, bool problem = false, bool wrongNetwork = false)
    {
        if (s.Status == text && s.Problem == problem && s.WrongNetwork == wrongNetwork) return;
        (s.Status, s.Problem, s.WrongNetwork) = (text, problem, wrongNetwork);
        Changed?.Invoke();
    }

    /// <summary>Why the device can't be read now, without touching the network (null = go ahead).</summary>
    private static string? Obstacle(TrafficWatch w)
    {
        if (!Directory.Exists(AppState.Sites.SiteFolder(w.Site))) return "The folder of this site was not found.";
        if (w.Kind == "snmp") return VendorAccount.IsPublicHost(w.Host) ? null : VendorService.LocalToolBlock(w.Site, "SNMP");
        if (w.Kind != "mikrotik") return null;
        if (Account(w) is not { } a || !VendorService.ForSite(a, w.Site)) return "Its login is no longer on the Vendor logins page of this site.";
        if (!VendorService.UsableNow(a, w.Site)) return VendorService.LocalToolBlock(w.Site, "This login");
        if (a.Secret.Length == 0 && a.SessionSecret.Length == 0 && !a.Remember) return "The password of this login is not saved. Type it again on the Vendor logins page.";
        return w.RefusedLogin.Length > 0 && w.RefusedLogin == Fingerprint(a) ? "The router refused this login, so it is not tried again. Correct it on the Vendor logins page." : null;
    }

    private static bool NeedsNetwork(TrafficWatch w) => w.CheckNetwork && w.Kind switch
    {
        "pc" => false,
        "mikrotik" => Account(w) is { IsRemote: false } a && !VendorAccount.IsPublicHost(a.Host),
        _ => !VendorAccount.IsPublicHost(w.Host),
    };

    private static ITrafficSource Open(TrafficWatch w) => w.Kind switch
    {
        "pc" => new PcTrafficSource(),
        "mikrotik" => new RouterOsTrafficSource(Account(w)!),
        _ => new SnmpTrafficSource(w.Host, VendorService.SnmpCommunities(w.Site, AppState.Settings.Snmp.Length > 0 ? AppState.Settings.Snmp : "public"), VendorService.SnmpV3Users(w.Site)),
    };

    private async Task RunAsync(Session s)
    {
        var w = s.Watch;
        var ct = s.Cts.Token;
        ITrafficSource? source = null;
        var checkedAt = DateTime.MinValue;
        var alive = DateTime.UtcNow;
        int failed = 0;
        async Task Close() { if (source is { } old) { source = null; try { await old.DisposeAsync(); } catch { } } }
        async Task Lost() { await Close(); s.Tracker.Lost(DateTime.Now); s.LastAt = double.NaN; }
        try
        {
            try { await Task.Run(() => { TrafficStore.Prune(w.Site, w.FolderId, DateTime.UtcNow); if (Directory.Exists(AppState.Sites.SiteFolder(w.Site))) TrafficStore.SaveTitle(w.Site, w.FolderId, w.Title); }, ct); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                if (s.Wake.IsCancellationRequested) s.Wake = new();
                // the PC slept: it may be somewhere else now, and nobody knows when the traffic in between happened
                if (DateTime.UtcNow - alive > Pause) { await Lost(); s.NetworkChanged = true; }
                var wait = TimeSpan.FromMinutes(1);
                var why = Obstacle(w);
                bool network = false;
                if (why is null && NeedsNetwork(w) && (s.NetworkChanged || DateTime.UtcNow - checkedAt > Recheck))
                {
                    s.NetworkChanged = false;
                    why = await Task.Run(() => SiteCheck.WhyNotHere(w.Site), ct);
                    network = why is not null;
                    if (network) s.NetworkChanged = true; else checkedAt = DateTime.UtcNow;
                }
                if (why is not null)
                {
                    await Lost();
                    Say(s, why, true, network);
                    if (network) wait = TimeSpan.FromMinutes(2);
                }
                else
                {
                    var next = DateTime.UtcNow;
                    try
                    {
                        source ??= Open(w);
                        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        limit.CancelAfter(ReadTimeout);
                        var src = source;
                        var r = await Task.Run(() => src.ReadAsync(limit.Token), limit.Token);
                        ct.ThrowIfCancellationRequested();
                        failed = 0;
                        w.RefusedLogin = "";
                        await Take(s, r);   // on disk before anyone is told
                        // a 32-bit counter of a busy gigabit port starts again every 34 seconds
                        next += TimeSpan.FromSeconds(r.Ports.Any(p => p.Counter32) ? 20 : 60);
                        if (s.Unsaved.Count == 0) Say(s, $"Recording, last read {DateTime.Now:HH:mm}");
                        Recorded?.Invoke(w);
                    }
                    catch (Exception e) when (!ct.IsCancellationRequested)
                    {
                        await Lost();
                        if (e.Message.Contains("login failed"))
                        {
                            w.RefusedLogin = Fingerprint(Account(w));
                            AppState.Settings.Save();
                            Say(s, Obstacle(w) ?? e.Message, true);
                        }
                        else
                        {
                            next += TimeSpan.FromMinutes(Math.Min(10, 1 << Math.Min(failed++, 4)));
                            Say(s, $"No values: {(e is OperationCanceledException ? "it did not answer in time" : e is IOException or SocketException ? "the connection was lost" : e.Message.TrimEnd('.'))}. Next try {next.ToLocalTime():HH:mm}.", true);
                        }
                    }
                    wait = next - DateTime.UtcNow;
                }
                alive = DateTime.UtcNow + (wait > TimeSpan.Zero ? wait : TimeSpan.Zero);
                try { using var any = CancellationTokenSource.CreateLinkedTokenSource(ct, s.Wake.Token); await Task.Delay(wait > TimeSpan.FromSeconds(1) ? wait : TimeSpan.FromSeconds(1), any.Token); }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested) { if (alive > DateTime.UtcNow) alive = DateTime.UtcNow; await Task.Delay(2000, ct); }   // woken up; address changes come in bursts
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception e) { Say(s, "Stopped: " + e.Message, true); }
        finally { await Close(); }
    }

    /// <summary>Adds one reading to the current five minutes.</summary>
    internal Task Take(Session s, TrafficReading r)
    {
        if (r.At - s.LastAt > Pause.TotalSeconds) { s.Tracker.Lost(r.Time); s.LastAt = double.NaN; }   // the PC slept
        var before = s.Tracker.Ports.ToDictionary(p => p.Now.Key, p => (p.SessionIn, p.SessionOut));
        if (!s.Tracker.Add(r)) return Task.CompletedTask;
        double dt = r.At - s.LastAt;
        s.LastAt = r.At;
        if (double.IsNaN(dt) || dt <= 0) return Task.CompletedTask;
        var start = TrafficBucket.StartOf(r.Time.ToUniversalTime().AddSeconds(-dt / 2));
        var save = Task.CompletedTask;
        if (s.Bucket is { } full && full.Start != start) { s.Unsaved.Add(full); s.Bucket = null; save = SaveAsync(s); }
        var b = s.Bucket ??= new TrafficBucket(start);
        var names = r.Ports.GroupBy(p => p.Name).ToDictionary(g => g.Key, g => g.Count());
        var live = r.Ports.Select(p => p.Key).ToHashSet();
        foreach (var t in s.Tracker.Ports)
        {
            var c = t.Now;
            if (!live.Contains(c.Key) || double.IsNaN(t.In)) continue;
            // 32-bit counters: a reset looks like a wrap-around and would show up as a huge peak
            if (c is { Counter32: true, Physical: true, SpeedMbps: > 0 } && Math.Max(t.In, t.Out) > c.SpeedMbps * 1.5e6) continue;
            var (i0, o0) = before.GetValueOrDefault(c.Key);
            var id = names[c.Name] > 1 ? $"{c.Name} #{c.Key}" : c.Name;
            s.Ports[id] = new TrafficPort(id, c.Name, c.Note, c.Physical, c.SpeedMbps > 0 ? c.SpeedMbps : s.Ports.GetValueOrDefault(id)?.SpeedMbps ?? 0);
            if (!b.Ports.TryGetValue(id, out var sum)) b.Ports[id] = sum = new PortSum();
            sum.Add(t.SessionIn - i0, t.SessionOut - o0, t.In, t.Out, dt);
        }
        return save;
    }

    private async Task SaveAsync(Session s)
    {
        if (s.Saving) return;
        s.Saving = true;
        try
        {
            while (s.Unsaved.Count > 0)
            {
                var b = s.Unsaved[0];
                var ports = new Dictionary<string, TrafficPort>(s.Ports);
                await Task.Run(() => s.Writer.Append(b, ports));
                if (s.Unsaved.Count > 0) s.Unsaved.RemoveAt(0);
            }
        }
        catch (Exception e)
        {
            if (s.Unsaved.Count > MaxUnsaved) s.Unsaved.RemoveAt(0);
            Say(s, $"Can't write the history: {e.Message} It is kept in memory and tried again.", true);
        }
        finally { s.Saving = false; }
    }

    /// <summary>What is not on disk yet, copied for another thread.</summary>
    public List<(TrafficBucket, IReadOnlyDictionary<string, TrafficPort>)> Pending(string site, string folderId)
    {
        var s = _sessions.Values.FirstOrDefault(s => AppState.SameSite(s.Watch.Site, site) && s.Watch.FolderId == folderId);
        if (s is null) return new();
        var ports = new Dictionary<string, TrafficPort>(s.Ports);
        return s.Unsaved.Skip(s.Saving ? 1 : 0).Append(s.Bucket).Where(b => b is not null).Select(b =>
        {
            var copy = new TrafficBucket(b!.Start);
            foreach (var (id, p) in b.Ports) copy.Ports[id] = new PortSum { In = p.In, Out = p.Out, PeakIn = p.PeakIn, PeakOut = p.PeakOut, Seconds = p.Seconds };
            return (copy, (IReadOnlyDictionary<string, TrafficPort>)ports);
        }).ToList();
    }
}
