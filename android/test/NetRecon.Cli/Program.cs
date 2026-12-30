// Test harness: runs the Android engine on Linux against the loopback lab (test/lab.sh).
using NetRecon.Core;
using System.Text.Json.Nodes;

var a = args.ToList();
string Arg(string k, string d) { int i = a.IndexOf(k); return i >= 0 && i + 1 < a.Count ? a[i + 1] : d; }
Net.TryParse(Arg("--ip", "10.99.0.1/24"), out var n);
var ipOnly = Arg("--ip", "10.99.0.1/24").Split('/')[0];
var net = new LocalNetwork
{
    Ip = Ip.Parse(ipOnly), Prefix = n.Prefix, Gateways = { Arg("--gw", "10.99.0.6") }, Dns = { Arg("--dns", "10.99.0.6") },
    Ssid = "LabWiFi", Bssid = "aa:bb:cc:dd:ee:ff", Hostname = "pixel-test", DeviceModel = "Pixel 8 (test)",
    WifiSecurity = new JsonObject { ["auth"] = "wpa2-psk", ["cipher"] = "ccmp", ["security_enabled"] = true, ["source"] = "test" },
};
foreach (var o in Arg("--vpn", "").Split(',', StringSplitOptions.RemoveEmptyEntries))
{ var p = o.Split('='); Net.TryParse(p[1], out var vn); net.OtherInterfaces.Add((p[0], p[0], vn.Addr + 1, vn.Prefix)); }
var opt = new ScanOptions { Site = "lab", Profile = Arg("--profile", "standard"), NoInternet = a.Contains("--no-internet"), IncludeVpn = a.Contains("--include-vpn"), NoAudit = a.Contains("--no-audit"), TimeoutMs = 400 };
foreach (var r in Arg("--range", "").Split(',', StringSplitOptions.RemoveEmptyEntries)) opt.Ranges.Add(r);
foreach (var r in Arg("--vpn-route", "").Split(',', StringSplitOptions.RemoveEmptyEntries)) if (Net.TryParse(r, out var vr)) net.VpnRoutes.Add(vr);
foreach (var h in Arg("--host", "").Split(',', StringSplitOptions.RemoveEmptyEntries)) opt.Hosts.Add(h);
var log = new ConsoleLog();
var outdir = Arg("--out", "/tmp/nrscan");
var s = new Scanner(opt, net, log);
var report = s.Run(outdir, CancellationToken.None);
Console.WriteLine("REPORT " + report);

sealed class ConsoleLog : IScanLog
{
    public void Log(LogKind kind, string text) => Console.WriteLine($"[{kind}] {text}");
    public void Stage(string stage, double p) { }
}
