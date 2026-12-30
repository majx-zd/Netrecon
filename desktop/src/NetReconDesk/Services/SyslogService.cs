using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using NetReconDesk.Models;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Services;

/// <summary>
/// Syslog server (UDP). One thread reads the socket, one worker parses, files each message under the site its sender belongs to and
/// appends it to &lt;site&gt;\syslog\yyyy-MM-dd.log. The newest messages of each site stay in memory for the live view.
/// Listens only while NetRecon is open. Thread safe; nothing here raises events, the page asks for what is new.
/// </summary>
public sealed class SyslogService
{
    /// <summary>Messages per site kept in memory for the live view.</summary>
    public const int MaxLive = 20000;
    /// <summary>One site's file of one day stops growing here: a device stuck in debug mode must not fill the disk.</summary>
    public const long MaxFileBytes = 200L << 20;
    private const int MaxPending = 100000;

    private sealed class SiteLog
    {
        public readonly LinkedList<SyslogMessage> Live = new();
        public DateTime? FirstLive;
        public bool Loaded;
    }

    private sealed class SiteNet
    {
        public string Site = "";
        public List<(uint net, int bits)> Nets = new();
        public Dictionary<string, string> Names = new();
        public HashSet<string> Logins = new();
        public bool Knows(string ip) => Names.ContainsKey(ip) || Logins.Contains(ip) || Ip4.TryParse(ip, out var v) && Nets.Any(n => Ip4.In(v, n.net, n.bits));
    }

    private readonly object _lock = new();
    private readonly Dictionary<string, SiteLog> _logs = new(StringComparer.OrdinalIgnoreCase);   // by site folder
    private Socket? _socket;
    private Channel<(string ip, byte[] data, DateTime time)>? _queue;
    private Task? _worker;
    private long _seq, _received, _lost;
    private List<SiteNet> _sites = new();
    private DateTime _sitesRead;
    private volatile bool _sitesStale = true;

    public bool Running => _socket is not null;
    public int Port { get; private set; }
    public DateTime? Since { get; private set; }
    public DateTime? LastTime { get; private set; }
    public string LastSite { get; private set; } = "";
    public long Received => Interlocked.Read(ref _received);
    /// <summary>Messages that arrived but could not be kept (too many at once, or the disk was not writable for long).</summary>
    public long Lost => Interlocked.Read(ref _lost);
    /// <summary>Why it does not listen ("" = fine).</summary>
    public string Error { get; private set; } = "";
    /// <summary>Why messages are not saved right now ("" = fine).</summary>
    public string SaveError { get; private set; } = "";

    /// <summary>Site that gets the messages of senders no other site knows.</summary>
    public string Site => AppState.Settings.SyslogSite;

    public static string Folder(string site) => Path.Combine(AppState.Sites.SiteFolder(site), "syslog");
    private static string FileOf(string site, DateTime day) => Path.Combine(Folder(site), day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + ".log");

    // ------------------------------------------------------------------ start / stop

    /// <summary>Starts again after a restart of the app when it was on.</summary>
    public void Init()
    {
        AppState.CurrentScanChanged += _ => _sitesStale = true;
        AppState.CurrentSiteChanged += _ => _sitesStale = true;
        VendorService.Changed += () => _sitesStale = true;
        if (AppState.Settings.SyslogEnabled) Start(AppState.Settings.SyslogSite, AppState.Settings.SyslogPort);
    }

    public bool Start(string site, int port)
    {
        Stop(keepOn: true);
        var s = AppState.Settings;
        if (string.IsNullOrWhiteSpace(site)) { Error = "Add a site first: the messages are saved in a site folder."; return false; }
        (s.SyslogSite, s.SyslogPort, s.SyslogEnabled) = (site.Trim(), port, true);
        s.Save();
        var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (OperatingSystem.IsWindows()) sock.ExclusiveAddressUse = true;   // a second syslog server must fail loudly, not split the messages
            sock.ReceiveBufferSize = 8 << 20;
            sock.Bind(new IPEndPoint(IPAddress.Any, port));
        }
        catch (SocketException e)
        {
            sock.Dispose();
            Error = e.SocketErrorCode switch
            {
                SocketError.AddressAlreadyInUse => $"UDP port {port} is already used by another program, for example a second NetRecon window or another syslog server. Close it, or pick another port here and on the devices.",
                SocketError.AccessDenied => $"Windows does not let NetRecon use UDP port {port}. Another program may have reserved it. Pick another port here and on the devices.",
                _ => $"UDP port {port} could not be opened: {e.Message}",
            };
            return false;
        }
        Error = SaveError = "";
        Port = port;
        Since = DateTime.Now;
        LastTime = null;
        LastSite = "";
        Interlocked.Exchange(ref _received, 0);
        Interlocked.Exchange(ref _lost, 0);
        _sitesStale = true;
        var queue = _queue = Channel.CreateBounded<(string, byte[], DateTime)>(new BoundedChannelOptions(50000) { SingleReader = true, SingleWriter = true });
        _socket = sock;
        _worker = Task.Run(() => WorkAsync(queue.Reader));
        new Thread(() => Receive(sock, queue.Writer)) { IsBackground = true, Name = "syslog" }.Start();
        return true;
    }

    /// <summary>Stops listening and writes what is still in memory.</summary>
    /// <param name="keepOn">Listen again at the next start of the app.</param>
    public void Stop(bool keepOn = false)
    {
        if (!keepOn && AppState.Settings.SyslogEnabled) { AppState.Settings.SyslogEnabled = false; AppState.Settings.Save(); }
        if (!keepOn) Error = "";
        var sock = _socket;
        _socket = null;
        Since = null;
        if (sock is null) return;
        sock.Dispose();
        _queue?.Writer.TryComplete();
        try { _worker?.Wait(5000); } catch (AggregateException) { }
    }

    // ------------------------------------------------------------------ receiving

    private void Receive(Socket sock, ChannelWriter<(string, byte[], DateTime)> to)
    {
        var buf = new byte[65535];
        int errors = 0;
        while (ReferenceEquals(sock, _socket))
        {
            try
            {
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                int n = sock.ReceiveFrom(buf, ref from);
                errors = 0;
                if (n == 0) continue;
                Interlocked.Increment(ref _received);
                if (!to.TryWrite((((IPEndPoint)from).Address.ToString(), buf[..n], DateTime.Now))) Interlocked.Increment(ref _lost);
            }
            catch (ObjectDisposedException) { return; }
            catch (SocketException e)
            {
                if (!ReferenceEquals(sock, _socket)) return;
                if (++errors < 20) { Thread.Sleep(250); continue; }
                Error = "Listening stopped: " + e.Message;
                if (Interlocked.CompareExchange(ref _socket, null, sock) == sock) { sock.Dispose(); to.TryComplete(); }
                return;
            }
        }
    }

    private async Task WorkAsync(ChannelReader<(string ip, byte[] data, DateTime time)> from)
    {
        var pending = new Dictionary<string, List<SyslogMessage>>(StringComparer.OrdinalIgnoreCase);
        var day = DateTime.MinValue;
        bool open = true;
        while (open)
        {
            try
            {
                using var wait = new CancellationTokenSource(1000);
                try { open = await from.WaitToReadAsync(wait.Token); } catch (OperationCanceledException) { }
                if (day != DateTime.Today) { day = DateTime.Today; DeleteOld(day); }
                for (int n = 0; n < 5000 && from.TryRead(out var x); n++) Take(x.ip, x.data, x.time, pending);
                Save(pending);
                if (open && from.Count < 1000) await Task.Delay(300);            // collect a little, so the file is not opened for every line
            }
            catch (Exception e) { SaveError = "Messages could not be processed: " + e.Message; await Task.Delay(500); }
        }
        Save(pending);
        foreach (var p in pending.Values) Interlocked.Add(ref _lost, p.Count);
    }

    private void Take(string ip, byte[] data, DateTime time, Dictionary<string, List<SyslogMessage>> pending)
    {
        var m = SyslogMessage.Parse(data, ip, time);
        if (m.Text.Length == 0 && m.Tag.Length == 0) return;
        m.Seq = ++_seq;
        var site = SiteFor(ip);
        lock (_lock)
        {
            var log = LogOf(site);
            log.FirstLive ??= m.Time;
            log.Live.AddLast(m);
            if (log.Live.Count > MaxLive) log.Live.RemoveFirst();
        }
        LastTime = m.Time;
        LastSite = site;
        if (!pending.TryGetValue(site, out var list)) pending[site] = list = new();
        if (list.Count < MaxPending) list.Add(m); else Interlocked.Increment(ref _lost);
    }

    private SiteLog LogOf(string site)
    {
        var key = AppState.Sites.SiteFolder(site);
        return _logs.TryGetValue(key, out var l) ? l : _logs[key] = new SiteLog();
    }

    // ------------------------------------------------------------------ which site

    /// <summary>
    /// The chosen site, unless the sender is in the networks of exactly one other site and not in those of the chosen one.
    /// A chosen site that was never scanned gets everything: its networks are unknown and may well be the same as another customer's.
    /// </summary>
    private string SiteFor(string ip)
    {
        var all = SiteNets();
        var mine = all.FirstOrDefault(s => AppState.SameSite(s.Site, Site));
        if (mine is null || mine.Nets.Count == 0 || mine.Knows(ip)) return Site;
        var others = all.Where(s => s != mine && s.Knows(ip)).Take(2).ToList();
        return others.Count == 1 ? others[0].Site : Site;
    }

    private List<SiteNet> SiteNets()
    {
        lock (_lock) if (!_sitesStale && DateTime.UtcNow - _sitesRead < TimeSpan.FromMinutes(5)) return _sites;
        _sitesStale = false;
        var list = new List<SiteNet>();
        try
        {
            var logins = VendorService.Store.Accounts.ToList();
            foreach (var site in AppState.Sites.SiteNames().ToList())
            {
                var n = new SiteNet { Site = site };
                try
                {
                    if (AppState.Sites.NewestScan(site) is { } f)
                    {
                        var scan = ScanData.Load(f);
                        foreach (var c in scan.Subnets) if (Ip4.TryCidr(c, out var net, out var bits)) n.Nets.Add((net, bits));
                        foreach (var h in scan.Hosts.Where(h => h.Name.Length > 0 && h.Ip.Length > 0)) n.Names[h.Ip] = h.Name;
                    }
                }
                catch (Exception) { /* a damaged scan: this site is then only known by its logins */ }
                foreach (var a in logins.Where(a => !a.IsSnmp && AppState.SameSite(a.NetSite, site)))
                {
                    var ip = Regex.Match(a.Host, @"\b\d{1,3}(\.\d{1,3}){3}\b").Value;
                    if (ip.Length == 0) continue;
                    n.Logins.Add(ip);
                    if (a.Name.Length > 0) n.Names.TryAdd(ip, a.Name);
                }
                list.Add(n);
            }
        }
        catch (Exception) { lock (_lock) { if (_sites.Count > 0) list = _sites; } }        // logins edited at this very moment, folder away: next time
        lock (_lock) { _sites = list; _sitesRead = DateTime.UtcNow; }
        return list;
    }

    /// <summary>Address → name of the devices a site knows (newest scan, logins). Reads files: not for the UI thread.</summary>
    public Dictionary<string, string> Names(string site) => SiteNets().FirstOrDefault(s => AppState.SameSite(s.Site, site))?.Names ?? new();

    // ------------------------------------------------------------------ files

    private void Save(Dictionary<string, List<SyslogMessage>> pending)
    {
        string error = "";
        foreach (var (site, list) in pending.ToList())
        {
            foreach (var day in list.GroupBy(m => m.Time.Date).ToList())
            {
                var file = FileOf(site, day.Key);
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                    using var f = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.Read | FileShare.Delete);
                    var size = f.Position;
                    if (size >= MaxFileBytes)
                        error = $"Today's log of {site} reached {MaxFileBytes >> 20} MB. Newer messages are shown but not saved until tomorrow. Send fewer topics from the device that floods it.";
                    else
                    {
                        var sb = new StringBuilder(size == 0 ? SyslogMessage.FileHeader + "\r\n" : "");
                        foreach (var m in day) sb.Append(m.ToLine()).Append("\r\n");
                        try { f.Write(Encoding.UTF8.GetBytes(sb.ToString())); f.Flush(); }
                        catch (IOException) { try { f.SetLength(size); } catch (IOException) { } throw; }   // half a batch would be there twice after the retry
                    }
                    list.RemoveAll(m => m.Time.Date == day.Key);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    error = $"The log of {site} can't be written right now: {e.Message} NetRecon keeps trying.";   // open in Excel, disk full, network drive away
                }
            }
            if (list.Count == 0) pending.Remove(site);
        }
        SaveError = error;
    }

    private static readonly Regex DayFile = new(@"^\d{4}-\d{2}-\d{2}$");

    /// <summary>Days with a log file, newest first.</summary>
    public static List<DateTime> Days(string site)
    {
        var res = new List<DateTime>();
        try
        {
            if (site.Length > 0 && Directory.Exists(Folder(site)))
                foreach (var f in Directory.GetFiles(Folder(site), "*.log"))
                    if (DayFile.IsMatch(Path.GetFileNameWithoutExtension(f)) && DateTime.TryParseExact(Path.GetFileNameWithoutExtension(f), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)) res.Add(d);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return res.OrderByDescending(d => d).ToList();
    }

    /// <summary>Deletes day files older than the chosen time. Only files with a date as name; 0 days = keep everything.</summary>
    private static void DeleteOld(DateTime today)
    {
        var keep = AppState.Settings.SyslogKeepDays;
        if (keep <= 0) return;
        foreach (var site in AppState.Sites.SiteNames().ToList())
            foreach (var d in Days(site).Where(d => d < today.AddDays(-keep)))
                try { File.Delete(FileOf(site, d)); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private static IEnumerable<SyslogMessage> ReadFile(string site, DateTime day)
    {
        var file = FileOf(site, day);
        if (!File.Exists(file)) yield break;
        using var r = new StreamReader(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), Encoding.UTF8);
        while (r.ReadLine() is { } line)
            if (SyslogMessage.FromLine(line) is { } m) yield return m;
    }

    public sealed record DayResult(List<SyslogMessage> Newest, int Matches, int Total, HashSet<string> Senders);

    /// <summary>Searches the whole file of one day; returns the newest matches.</summary>
    public static DayResult Search(string site, DateTime day, SyslogFilter filter, int max, CancellationToken ct)
    {
        var last = new Queue<SyslogMessage>();
        var senders = new HashSet<string>();
        int total = 0, matches = 0;
        foreach (var m in ReadFile(site, day))
        {
            if ((++total & 1023) == 0) ct.ThrowIfCancellationRequested();
            senders.Add(m.Ip);
            if (!filter.Match(m)) continue;
            matches++;
            last.Enqueue(m);
            if (last.Count > max) last.Dequeue();
        }
        return new DayResult(last.Reverse().ToList(), matches, total, senders);
    }

    // ------------------------------------------------------------------ live view

    /// <summary>The newest messages of a site, oldest first. The first call for a site also reads the end of its files: not for the UI thread.</summary>
    public List<SyslogMessage> Live(string site)
    {
        if (site.Length == 0) return new();
        SiteLog log;
        bool load;
        DateTime before;
        int room;
        lock (_lock)
        {
            log = LogOf(site);
            load = !log.Loaded;
            before = log.FirstLive ?? DateTime.MaxValue;
            room = MaxLive - log.Live.Count;
        }
        if (load && room > 0)
        {
            var old = new List<SyslogMessage>();
            foreach (var d in Days(site).Take(7))
            {
                var part = new Queue<SyslogMessage>();
                try { foreach (var m in ReadFile(site, d).TakeWhile(m => m.Time < before)) { part.Enqueue(m); if (part.Count > room - old.Count) part.Dequeue(); } }
                catch (IOException) { continue; }
                old.InsertRange(0, part);
                if (old.Count >= room) break;
            }
            lock (_lock)
                if (!log.Loaded)
                {
                    log.Loaded = true;
                    // messages that arrived while the files were read may be in both
                    var first = log.FirstLive ?? DateTime.MaxValue;
                    for (int i = old.Count - 1; i >= 0 && log.Live.Count < MaxLive; i--) if (old[i].Time < first) log.Live.AddFirst(old[i]);
                }
        }
        lock (_lock) return log.Live.ToList();
    }

    /// <summary>Messages of a site that arrived after this one, oldest first.</summary>
    public List<SyslogMessage> After(string site, long seq)
    {
        var res = new List<SyslogMessage>();
        if (site.Length == 0) return res;
        lock (_lock)
            for (var n = LogOf(site).Live.Last; n is not null && n.Value.Seq > seq; n = n.Previous) res.Add(n.Value);
        res.Reverse();
        return res;
    }

    // ------------------------------------------------------------------ Windows Firewall

    /// <summary>Adds an inbound rule for the port. Windows asks for administrator rights. Returns what happened.</summary>
    public static async Task<string> AllowInFirewallAsync(int port)
    {
        const string name = "NetRecon syslog";
        try
        {
            using var p = Process.Start(new ProcessStartInfo("cmd.exe")
            {
                UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden,
                // the rule of an earlier port is replaced
                Arguments = $"/c netsh advfirewall firewall delete rule name=\"{name}\" & netsh advfirewall firewall add rule name=\"{name}\" dir=in action=allow protocol=UDP localport={port}",
            });
            if (p is null) return "The firewall rule could not be added.";
            await p.WaitForExitAsync();
            return p.ExitCode == 0 ? $"Windows Firewall now lets syslog in on UDP port {port} (rule \"{name}\")." : $"Windows did not accept the firewall rule (netsh exit code {p.ExitCode}).";
        }
        catch (System.ComponentModel.Win32Exception e) { return e.NativeErrorCode == 1223 ? "Not changed: the administrator question was cancelled." : "The firewall rule could not be added: " + e.Message; }
    }
}
