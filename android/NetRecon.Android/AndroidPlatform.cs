using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Android;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using Android.Net.Wifi;
using Android.OS;
using Android.Provider;
using Android.Views;
using AndroidX.Core.Content;
using NetRecon.Core;
using NetRecon.UI.Services;
using System.Threading.Tasks;
using Android.Locations;
using AUri = Android.Net.Uri;

namespace NetRecon.Android;

/// <summary>Everything the shared UI needs from Android: network facts, sharing, Downloads export, wake locks.</summary>
public sealed class AndroidPlatform : IPlatform
{
    private const string Authority = "io.github.majxzd.netrecon.files";
    private Activity _a;
    public AndroidPlatform(Activity a) => _a = a;
    /// <summary>The activity can be recreated while the process (and monitoring) lives on.</summary>
    public void Attach(Activity a) => _a = a;
    private Context Ctx => _a.ApplicationContext ?? _a;

    public string Name => "android";

    public string DataDir
    {
        get
        {
            var d = _a.GetExternalFilesDir(null)?.AbsolutePath ?? _a.FilesDir!.AbsolutePath;
            return Path.Combine(d, "NetRecon");
        }
    }

    // ---------------------------------------------------------------- network
    public LocalNetwork GetNetwork()
    {
        var n = new LocalNetwork
        {
            DeviceModel = $"{Build.Manufacturer} {Build.Model}".Trim(),
            Hostname = DeviceName(),
            Wifi = false,
        };
        var cm = (ConnectivityManager)_a.GetSystemService(Context.ConnectivityService)!;
        // prefer the Wi-Fi / Ethernet link even when a VPN app is the "active" network
        Network? pick = null; LinkProperties? lp = null; NetworkCapabilities? caps = null;
        foreach (var nw in cm.GetAllNetworks())
        {
            var c = cm.GetNetworkCapabilities(nw); var l = cm.GetLinkProperties(nw);
            if (c is null || l is null) continue;
            bool lan = c.HasTransport(TransportType.Wifi) || c.HasTransport(TransportType.Ethernet);
            if (!lan || !l.LinkAddresses.Any(x => x.Address is Java.Net.Inet4Address)) continue;
            if (pick is null || c.HasTransport(TransportType.Wifi)) { pick = nw; lp = l; caps = c; }
        }
        FillVpnRoutes(n, cm);
        if (pick is null || lp is null || caps is null) { FillOther(n, null); return n; }

        n.Wifi = caps.HasTransport(TransportType.Wifi);
        n.Iface = lp.InterfaceName ?? "";
        n.Description = n.Wifi ? "Wi-Fi" : "Ethernet";
        var la = lp.LinkAddresses.First(x => x.Address is Java.Net.Inet4Address);
        n.Ip = Ip.Parse(la.Address!.HostAddress!);
        n.Prefix = la.PrefixLength;
        foreach (var r in lp.Routes)
            if (r.IsDefaultRoute && r.Gateway is Java.Net.Inet4Address g && g.HostAddress is { } gs && gs != "0.0.0.0" && !n.Gateways.Contains(gs))
                n.Gateways.Add(gs);
        foreach (var d in lp.DnsServers)
            if (d is Java.Net.Inet4Address && d.HostAddress is { } ds && !n.Dns.Contains(ds)) n.Dns.Add(ds);
        if (!string.IsNullOrWhiteSpace(lp.Domains))
            n.Domains.AddRange(lp.Domains.Split(new[] { ' ', ',' }, StringSplitOptions.RemoveEmptyEntries));
        if (Build.VERSION.SdkInt >= BuildVersionCodes.R && lp.DhcpServerAddress is Java.Net.Inet4Address dh) n.DhcpServer = dh.HostAddress ?? "";
        if (n.DhcpServer.Length == 0)
        {
            try
            {
                var wm0 = (WifiManager?)_a.ApplicationContext!.GetSystemService(Context.WifiService);
                int s = wm0?.DhcpInfo?.ServerAddress ?? 0;
                if (s != 0) n.DhcpServer = $"{s & 255}.{(s >> 8) & 255}.{(s >> 16) & 255}.{(s >> 24) & 255}";
            }
            catch { }
        }
        if (n.Wifi) FillWifi(n, caps);
        FillOther(n, n.Iface);
        return n;
    }

    private string DeviceName()
    {
        try { var s = global::Android.Provider.Settings.Global.GetString(_a.ContentResolver, "device_name"); if (!string.IsNullOrWhiteSpace(s)) return s!; } catch { }
        return Build.Model ?? "android";
    }

    private void FillWifi(LocalNetwork n, NetworkCapabilities caps)
    {
        var wm = (WifiManager?)_a.ApplicationContext!.GetSystemService(Context.WifiService);
        WifiInfo? wi = null;
        if (Build.VERSION.SdkInt >= BuildVersionCodes.S) wi = caps.TransportInfo as WifiInfo;
        wi ??= wm?.ConnectionInfo;
        if (wi is null) return;
        var ssid = (wi.SSID ?? "").Trim('"');
        if (ssid != "<unknown ssid>" && ssid.Length > 0) n.Ssid = ssid;
        var bssid = wi.BSSID ?? "";
        if (bssid.Length > 0 && bssid != "02:00:00:00:00:00") n.Bssid = bssid;

        string auth = "", cipher = "", src = "";
        if (Build.VERSION.SdkInt >= BuildVersionCodes.S)
        {
            int t = (int)wi.CurrentSecurityType;
            (auth, cipher) = t switch
            {
                0 => ("open", ""), 1 => ("wep", "wep"), 2 => ("wpa2-psk", "ccmp"), 3 => ("wpa2-enterprise", "ccmp"),
                4 => ("wpa3-sae", "ccmp"), 5 or 9 => ("wpa3-enterprise", "gcmp"), 6 => ("owe", "ccmp"),
                7 or 8 => ("wapi", "sms4"), 11 or 12 => ("wpa2-enterprise", "ccmp"), _ => ("", ""),
            };
            if (auth.Length > 0) src = "android-security-type";
        }
        // the scan list tells WPA vs WPA2 and TKIP vs CCMP (needs the location permission)
        try
        {
            var sr = wm?.ScanResults?.FirstOrDefault(r => n.Bssid.Length > 0 && string.Equals(r.Bssid, n.Bssid, StringComparison.OrdinalIgnoreCase));
            if (sr?.Capabilities is { } capStr)
            {
                var (a2, c2) = FromCapabilities(capStr);
                if (auth.Length == 0 || (auth == "wpa2-psk" && a2 is "wpa-psk" or "wpa2-psk") || (auth == "wpa2-enterprise" && a2 is "wpa-enterprise")) { auth = a2; cipher = c2; src = "scan-result " + capStr; }
                else if (auth == "wpa2-psk" && c2 == "tkip") { cipher = c2; src += " + " + capStr; }
            }
        }
        catch { }
        if (auth.Length > 0)
            n.WifiSecurity = new JsonObject { ["auth"] = auth, ["cipher"] = cipher, ["security_enabled"] = auth is not "open", ["source"] = src };
    }

    /// <summary>"[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]" -> (auth, cipher)</summary>
    private static (string, string) FromCapabilities(string c)
    {
        c = c.ToUpperInvariant();
        string cipher = c.Contains("CCMP") ? "ccmp" : c.Contains("GCMP") ? "gcmp" : c.Contains("TKIP") ? "tkip" : "";
        if (c.Contains("WEP")) return ("wep", "wep");
        if (c.Contains("SAE") && !c.Contains("PSK")) return ("wpa3-sae", cipher);
        if (c.Contains("EAP")) return (c.Contains("WPA2") || c.Contains("RSN") ? "wpa2-enterprise" : "wpa-enterprise", cipher);
        if (c.Contains("PSK")) return (c.Contains("WPA2") || c.Contains("RSN") ? "wpa2-psk" : "wpa-psk", cipher);
        if (c.Contains("OWE")) return ("owe", cipher);
        return ("open", "");
    }

    /// <summary>IPv4 routes of VPN networks (Tailscale subnet routers, WireGuard AllowedIPs): remote subnets reachable through the VPN.</summary>
    private static void FillVpnRoutes(LocalNetwork n, ConnectivityManager cm)
    {
        try
        {
            foreach (var nw in cm.GetAllNetworks())
            {
                var c = cm.GetNetworkCapabilities(nw);
                if (c is null || !c.HasTransport(TransportType.Vpn)) continue;
                var l = cm.GetLinkProperties(nw);
                if (l is null) continue;
                foreach (var r in l.Routes)
                {
                    var d = r.Destination;
                    if (d?.Address is not Java.Net.Inet4Address a4 || a4.HostAddress is not { } hs || !Ip.TryParse(hs, out var x)) continue;
                    if (d.PrefixLength <= 0) continue;
                    var net = new Net(x, d.PrefixLength);
                    if (!n.VpnRoutes.Contains(net)) n.VpnRoutes.Add(net);
                }
            }
        }
        catch { }
    }

    /// <summary>Other interfaces with IPv4 (VPN apps show up as tun0 / ppp0, Tailscale's 100.64/10 etc.)</summary>
    private static void FillOther(LocalNetwork n, string? mainIface)
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.Name == mainIface || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback || ni.OperationalStatus == OperationalStatus.Down) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    var ip = Ip.Parse(ua.Address.ToString());
                    var desc = ni.Name.StartsWith("tun") || ni.Name.StartsWith("ppp") || ni.Name.StartsWith("ipsec") ? "VPN app (" + ni.Name + ")"
                             : ni.Name.StartsWith("rmnet") || ni.Name.StartsWith("ccmni") ? "mobile data" : ni.Description;
                    if (desc == "mobile data") continue;
                    n.OtherInterfaces.Add((ni.Name, desc, ip, ua.PrefixLength > 0 ? ua.PrefixLength : 32));
                }
            }
        }
        catch { }
    }

    // ---------------------------------------------------------------- permissions
    public bool HasWifiNamePermission =>
        ContextCompat.CheckSelfPermission(_a, Manifest.Permission.AccessFineLocation) == Permission.Granted;

    public void RequestWifiNamePermission()
    {
        if (Build.VERSION.SdkInt >= BuildVersionCodes.M)
            _a.RequestPermissions(new[] { Manifest.Permission.AccessFineLocation, Manifest.Permission.AccessCoarseLocation }, 42);
    }

    // ---------------------------------------------------------------- files
    private AUri UriFor(string path) => FileProvider.GetUriForFile(_a, Authority, new Java.IO.File(path))!;

    private static string MimeOf(string p) => Path.GetExtension(p).ToLowerInvariant() switch
    {
        ".html" => "text/html", ".json" => "application/json", ".csv" => "text/csv", _ => "application/octet-stream",
    };

    public void Share(IList<string> paths, string title)
    {
        var uris = paths.Where(File.Exists).Select(UriFor).ToList();
        if (uris.Count == 0) return;
        Intent i;
        if (uris.Count == 1)
        {
            i = new Intent(Intent.ActionSend);
            i.SetType(MimeOf(paths[0]));
            i.PutExtra(Intent.ExtraStream, uris[0]);
        }
        else
        {
            i = new Intent(Intent.ActionSendMultiple);
            i.SetType("*/*");
            i.PutParcelableArrayListExtra(Intent.ExtraStream, uris.Cast<IParcelable>().ToList());
        }
        i.PutExtra(Intent.ExtraSubject, title);
        i.AddFlags(ActivityFlags.GrantReadUriPermission);
        _a.StartActivity(Intent.CreateChooser(i, title));
    }

    public void OpenFile(string path, string mime)
    {
        var i = new Intent(Intent.ActionView);
        i.SetDataAndType(UriFor(path), mime);
        i.AddFlags(ActivityFlags.GrantReadUriPermission | ActivityFlags.NewTask);
        try { _a.StartActivity(Intent.CreateChooser(i, "Open report with")); }
        catch (Exception ex) { AppState.ShowToast("No app can open it: " + ex.Message); }
    }

    public void OpenUrl(string url)
    {
        try { _a.StartActivity(new Intent(Intent.ActionView, AUri.Parse(url))); }
        catch (ActivityNotFoundException) when (url.StartsWith("ssh://"))
        { AppState.ShowToast("No SSH app installed. Install Termius, JuiceSSH or ConnectBot, then tap SSH again."); }
        catch (Exception ex) { AppState.ShowToast("Can't open " + url + ": " + ex.Message); }
    }

    public string ExportToDownloads(string folder, string name)
    {
        var files = Directory.GetFiles(folder);
        if (Build.VERSION.SdkInt >= BuildVersionCodes.Q)
        {
            var rel = (global::Android.OS.Environment.DirectoryDownloads ?? "Download") + "/NetRecon/" + name;
            var cr = _a.ContentResolver!;
            foreach (var f in files)
            {
                var v = new ContentValues();
                v.Put(MediaStore.IMediaColumns.DisplayName, Path.GetFileName(f));
                v.Put(MediaStore.IMediaColumns.MimeType, MimeOf(f));
                v.Put(MediaStore.IMediaColumns.RelativePath, rel);
                var uri = cr.Insert(MediaStore.Downloads.ExternalContentUri, v) ?? throw new IOException("MediaStore refused " + f);
                using var o = cr.OpenOutputStream(uri) ?? throw new IOException("can't write " + uri);
                using var i = File.OpenRead(f);
                i.CopyTo(o);
            }
            return rel;
        }
        var dl = global::Android.OS.Environment.GetExternalStoragePublicDirectory(global::Android.OS.Environment.DirectoryDownloads)!.AbsolutePath;
        var dst = Path.Combine(dl, "NetRecon", name);
        Directory.CreateDirectory(dst);
        foreach (var f in files) File.Copy(f, Path.Combine(dst, Path.GetFileName(f)), true);
        return dst;
    }

    // ---------------------------------------------------------------- Wi-Fi analyzer
    private bool HasLocation => ContextCompat.CheckSelfPermission(_a, Manifest.Permission.AccessFineLocation) == Permission.Granted;

    public void RequestLocationPermission()
    {
        if (Build.VERSION.SdkInt < BuildVersionCodes.M) return;
        var perms = new List<string> { Manifest.Permission.AccessFineLocation, Manifest.Permission.AccessCoarseLocation };
        if (Build.VERSION.SdkInt >= BuildVersionCodes.Tiramisu) perms.Add("android.permission.NEARBY_WIFI_DEVICES");
        _a.RequestPermissions(perms.ToArray(), 43);
    }

    private sealed class ScanDone : BroadcastReceiver
    {
        public readonly TaskCompletionSource<bool> Tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override void OnReceive(Context? context, Intent? intent) =>
            Tcs.TrySetResult(intent?.GetBooleanExtra(WifiManager.ExtraResultsUpdated, true) ?? true);
    }

    public async Task<WifiScanResult> ScanWifiAsync()
    {
        var r = new WifiScanResult();
        var wm = (WifiManager?)Ctx.GetSystemService(Context.WifiService);
        if (wm is null) { r.Available = false; r.Note = "This device has no Wi-Fi."; return r; }
        if (!wm.IsWifiEnabled) { r.Available = false; r.Note = "Wi-Fi is switched off. Turn it on to see nearby networks."; return r; }
        try
        {
            var ci = wm.ConnectionInfo;
            if (ci is not null && ci.NetworkId != -1)
            {
                var ssid = (ci.SSID ?? "").Trim('"');
                r.ConnectedSsid = ssid == "<unknown ssid>" ? "(name hidden: allow location)" : ssid;
                r.ConnectedBssid = ci.BSSID is { } b && b != "02:00:00:00:00:00" ? b : "";
                r.ConnectedRssi = ci.Rssi;
                r.ConnectedFrequency = ci.Frequency;
                r.LinkSpeedMbps = ci.LinkSpeed;
            }
        }
        catch { }
        if (!HasLocation)
        {
            r.NeedsPermission = true;
            r.Note = "Android only shows nearby Wi-Fi networks to apps with the location permission. NetRecon uses it only to list networks; nothing is sent anywhere.";
            return r;
        }
        try
        {
            var lm = (LocationManager?)Ctx.GetSystemService(Context.LocationService);
            if (lm is not null && Build.VERSION.SdkInt >= BuildVersionCodes.P && !lm.IsLocationEnabled)
                r.Note = "Location is switched off in Android settings, so the list may be empty or old. Turn Location on (quick settings) and rescan.";
        }
        catch { }

        // ask for a fresh scan; Android allows 4 per 2 minutes, otherwise we get the cached results
        var rx = new ScanDone();
        try
        {
            var filter = new IntentFilter(WifiManager.ScanResultsAvailableAction);
            if (Build.VERSION.SdkInt >= BuildVersionCodes.Tiramisu) Ctx.RegisterReceiver(rx, filter, ReceiverFlags.NotExported);
            else Ctx.RegisterReceiver(rx, filter);
#pragma warning disable CS0618, CA1422
            bool started = wm.StartScan();
#pragma warning restore CS0618, CA1422
            if (started)
            {
                var done = await Task.WhenAny(rx.Tcs.Task, Task.Delay(10000));
                if (done != rx.Tcs.Task || !rx.Tcs.Task.Result) r.Throttled = true;
            }
            else r.Throttled = true;
        }
        catch { r.Throttled = true; }
        finally { try { Ctx.UnregisterReceiver(rx); } catch { } }

        var raw = new List<(string, string, WifiBss)>();
        foreach (var sr in wm.ScanResults ?? new List<ScanResult>())
        {
#pragma warning disable CS0618, CA1422
            var ssid = sr.Ssid ?? "";
#pragma warning restore CS0618, CA1422
            var b = new WifiBss
            {
                Bssid = (sr.Bssid ?? "").ToLowerInvariant(), Rssi = sr.Level, FrequencyMhz = sr.Frequency,
                Capabilities = sr.Capabilities ?? "", Wps = (sr.Capabilities ?? "").Contains("WPS", StringComparison.OrdinalIgnoreCase),
            };
            try
            {
                b.ChannelWidthMhz = (int)sr.ChannelWidth switch { 0 => 20, 1 => 40, 2 => 80, 3 => 160, 4 => 160, 5 => 320, _ => 0 };
                if (Build.VERSION.SdkInt >= BuildVersionCodes.R)
                    b.Standard = (int)sr.WifiStandard switch { 1 => "802.11a/b/g", 4 => "Wi-Fi 4 (n)", 5 => "Wi-Fi 5 (ac)", 6 => "Wi-Fi 6 (ax)", 7 => "802.11ad", 8 => "Wi-Fi 7 (be)", _ => "" };
                if (b.ChannelWidthMhz > 20) b.Standard = (b.Standard.Length > 0 ? b.Standard + " " : "") + b.ChannelWidthMhz + " MHz";
            }
            catch { }
            raw.Add((ssid, sr.Capabilities ?? "", b));
        }
        r.Networks.AddRange(WifiScanResult.Group(raw));
        if (r.Throttled && r.Networks.Count > 0 && r.Note.Length == 0)
            r.Note = "Android limits apps to 4 Wi-Fi scans every 2 minutes, so this list may be up to a minute or two old.";
        if (r.Networks.Count == 0 && r.Note.Length == 0)
            r.Note = "No networks in the scan results yet. Wait a few seconds and rescan.";
        return r;
    }

    // ---------------------------------------------------------------- monitoring notification
    public void SetMonitoring(bool on, string text)
    {
        try
        {
            var i = new Intent(Ctx, typeof(MonitorForegroundService));
            if (on)
            {
                RequestNotificationPermission();
                i.PutExtra("text", text);
                if (Build.VERSION.SdkInt >= BuildVersionCodes.O) Ctx.StartForegroundService(i); else Ctx.StartService(i);
            }
            else Ctx.StopService(i);
        }
        catch (Exception ex) { AppState.ShowToast("Background monitoring isn't allowed: " + ex.Message); }
    }

    private void RequestNotificationPermission()
    {
        if (Build.VERSION.SdkInt >= BuildVersionCodes.Tiramisu
            && ContextCompat.CheckSelfPermission(_a, "android.permission.POST_NOTIFICATIONS") != Permission.Granted)
            try { _a.RequestPermissions(new[] { "android.permission.POST_NOTIFICATIONS" }, 44); } catch { }
    }

    public void Notify(string title, string text) => MonitorForegroundService.PostChange(Ctx, title, text);

    // ---------------------------------------------------------------- keep awake
    public IDisposable KeepAwake() => new Awake(_a);

    private sealed class Awake : IDisposable
    {
        private readonly Activity _a;
        private readonly WifiManager.MulticastLock? _mc;
        private readonly PowerManager.WakeLock? _wl;
        public Awake(Activity a)
        {
            _a = a;
            try { a.RunOnUiThread(() => { try { a.Window?.AddFlags(WindowManagerFlags.KeepScreenOn); } catch { } }); } catch { }
            try
            {
                var wm = (WifiManager?)a.ApplicationContext!.GetSystemService(Context.WifiService);
                _mc = wm?.CreateMulticastLock("netrecon-scan"); _mc?.SetReferenceCounted(false); _mc?.Acquire();
            }
            catch { }
            try
            {
                var pm = (PowerManager?)a.GetSystemService(Context.PowerService);
                _wl = pm?.NewWakeLock(WakeLockFlags.Partial, "netrecon:scan"); _wl?.Acquire(30 * 60 * 1000);
            }
            catch { }
        }
        public void Dispose()
        {
            try { if (_mc?.IsHeld == true) _mc.Release(); } catch { }
            try { if (_wl?.IsHeld == true) _wl.Release(); } catch { }
            try { _a.RunOnUiThread(() => { try { _a.Window?.ClearFlags(WindowManagerFlags.KeepScreenOn); } catch { } }); } catch { }
        }
    }
}
