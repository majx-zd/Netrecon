// Renders phone-size screenshots of every page headlessly (no display needed).
// usage: NetRecon.Preview <dataDir> <outPngDir>
using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NetRecon.Core;
using NetRecon.UI;
using NetRecon.UI.Services;
using NetRecon.UI.ViewModels;
using NetRecon.UI.Views;

var dataDir = args.Length > 0 ? args[0] : "/tmp/nrdata";
var outDir = args.Length > 1 ? args[1] : "/tmp/nrshots";
Directory.CreateDirectory(outDir);
AppBuilder.Configure<App>().UseSkia().UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
    .WithInterFont().SetupWithoutStarting();
AppState.Init(new PreviewPlatform(dataDir));
var vm = new MainViewModel();
var win = new Window { Width = 412, Height = 892, Content = new MainView { DataContext = vm } };
win.Show();
void Pump() { for (int i = 0; i < 6; i++) { Dispatcher.UIThread.RunJobs(); AvaloniaHeadlessPlatform.ForceRenderTimerTick(); Thread.Sleep(30); } }
void Shot(string name)
{
    Pump();
    var bmp = win.CaptureRenderedFrame();
    bmp?.Save(Path.Combine(outDir, name + ".png"));
    Console.WriteLine("shot " + name);
}
foreach (var p in new[] { "scan", "overview", "devices", "security", "map", "history" })
{
    vm.Go(p); Pump();
    if (p == "map") foreach (var t in win.GetVisualDescendants().OfType<NetRecon.UI.Controls.TopologyView>()) t.Settle();
    Shot(p);
}
vm.Go("security"); vm.SecurityVm.SetViewCommand.Execute("network"); Shot("security-network");
vm.SecurityVm.SetViewCommand.Execute("devices"); Shot("security-devices");
vm.Go("devices");
var row = vm.DevicesVm.Rows.FirstOrDefault(r => r.H.Ip.EndsWith(".6")) ?? vm.DevicesVm.Rows.FirstOrDefault();
if (row is not null)
{
    vm.DevicesVm.Selected = row;
    var t = vm.DevicesVm.PingCommand.ExecuteAsync(null);
    for (int i = 0; i < 200 && !t.IsCompleted; i++) { Dispatcher.UIThread.RunJobs(); Thread.Sleep(50); }
    Shot("device-ping");
}
vm.Go("more"); Shot("more");
vm.Go("wifi"); for (int i = 0; i < 20; i++) { Dispatcher.UIThread.RunJobs(); Thread.Sleep(30); } Shot("wifi");
vm.Go("wifisec"); vm.WifiSecurityVm.Authorized = true; vm.WifiSecurityVm.KnownBssids = "64:d1:54:aa:bb:01\n64:d1:54:aa:bb:02";
var a = vm.WifiSecurityVm.AssessCommand.ExecuteAsync(null);
for (int i = 0; i < 50 && !a.IsCompleted; i++) { Dispatcher.UIThread.RunJobs(); Thread.Sleep(30); }
Shot("wifi-security");
vm.Go("monitor"); vm.MonitoringVm.Site = "lab"; vm.MonitoringVm.CompareLatestCommand.Execute(null); Shot("monitoring");
vm.MonitoringVm.StartMonitoringCommand.Execute(null); vm.Go("overview"); AppState.Monitor.ClearHistory(); AppState.Monitor.CompareLatest(); Shot("badge");

// ---- desktop 0.22.0 pages
vm.Go("devices"); vm.DevicesVm.BackCommand.Execute(null); vm.DevicesVm.GroupBy = "Type"; Shot("devices-grouped");
vm.DevicesVm.OpenRowCommand.Execute(vm.DevicesVm.Rows.FirstOrDefault(r => r.H.Ip.EndsWith(".1"))); Shot("device-detail"); vm.DevicesVm.BackCommand.Execute(null); vm.DevicesVm.GroupBy = "No grouping";
vm.Go("more"); Shot("more-1.2");
vm.Go("sites"); Shot("sites");
vm.Go("vendors"); Shot("vendors");
vm.Go("rack");
var rack = vm.RackVm;
rack.PopulateUseLastScan = true;
var sp = rack.ScanAndPopulateCommand.ExecuteAsync(null);
for (int i = 0; i < 100 && !sp.IsCompleted; i++) { Dispatcher.UIThread.RunJobs(); Thread.Sleep(30); }
Console.WriteLine("rack: " + rack.Status);
Shot("rack");
var rv = win.GetVisualDescendants().OfType<RackView>().FirstOrDefault();
var rc = win.GetVisualDescendants().OfType<NetRecon.UI.Controls.RackCanvas>().FirstOrDefault();
if (rc is not null) { rc.Zoom = 56; rv!.FindControl<ScrollViewer>("RackScroll")!.HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto; Shot("rack-zoom"); rc.Zoom = 0; rv.FindControl<ScrollViewer>("RackScroll")!.HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled; }
rack.BottomTab = 1; Shot("rack-catalog");
rack.BottomTab = 2; rack.PlanTab = 0; Shot("rack-vlans");
rack.PlanTab = 3; Shot("rack-check");
var router = rack.Placed.FirstOrDefault(d => d.Kind == "router");
if (router is not null && rv is not null)
{
    rack.ConfigureDevice(router); rv.OpenConfigWindow(rack); Shot("rack-device-config");
    rv.Back();
    rack.SelectedDevice = router; rack.SelectedPort = router.Ports.FirstOrDefault(p => p.Name.Contains("ether2")) ?? router.Ports.FirstOrDefault();
    rv.OpenPortWindow(rack); Shot("rack-port");
    rv.Back();
}
rack.BottomTab = 5; Shot("rack-login");
rack.ToggleIssuePanelCommand.Execute(null); Shot("rack-issues"); rack.ToggleIssuePanelCommand.Execute(null);

sealed class PreviewPlatform(string dir) : IPlatform
{
    public string Name => "preview";
    public string DataDir => dir;
    public LocalNetwork GetNetwork() => new()
    {
        Ip = Ip.Parse("10.99.0.1"), Prefix = 24, Gateways = { "10.99.0.6" }, Dns = { "10.99.0.6" }, Wifi = true,
        Ssid = "LabWiFi", Description = "Wi-Fi", Hostname = "pixel-test", DeviceModel = "Pixel 8 (test)",
        WifiSecurity = new JsonObject { ["auth"] = "wpa2-psk", ["cipher"] = "ccmp", ["security_enabled"] = true },
    };
    public void RequestWifiNamePermission() { }
    public bool HasWifiNamePermission => true;
    public void Share(IList<string> paths, string title) { }
    public void OpenFile(string path, string mime) { }
    public void OpenUrl(string url) { }
    public string ExportToDownloads(string folder, string name) => "Downloads/" + name;
    public IDisposable KeepAwake() => new Dummy();
    public void RequestLocationPermission() { }
    public void SetMonitoring(bool on, string text) => Console.WriteLine($"monitoring {on}: {text}");
    public void Notify(string title, string text) => Console.WriteLine($"notify {title}: {text}");
    public Task<WifiScanResult> ScanWifiAsync()
    {
        var r = new WifiScanResult { ConnectedSsid = "LabWiFi", ConnectedBssid = "64:d1:54:aa:bb:01", ConnectedRssi = -52, ConnectedFrequency = 2437, LinkSpeedMbps = 144 };
        var raw = new List<(string, string, WifiBss)>
        {
            ("LabWiFi", "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]", new WifiBss { Bssid = "64:d1:54:aa:bb:01", Rssi = -52, FrequencyMhz = 2437, Standard = "Wi-Fi 4 (n)" }),
            ("LabWiFi", "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]", new WifiBss { Bssid = "64:d1:54:aa:bb:02", Rssi = -61, FrequencyMhz = 5180, Standard = "Wi-Fi 5 (ac) 80 MHz" }),
            ("LabWiFi", "[ESS]", new WifiBss { Bssid = "de:ad:be:ef:00:01", Rssi = -70, FrequencyMhz = 2462 }),
            ("Guest", "[ESS]", new WifiBss { Bssid = "64:d1:54:aa:bb:03", Rssi = -55, FrequencyMhz = 2437 }),
            ("HP-Print-3F-LaserJet", "[WPA-PSK-TKIP][WPS][ESS]", new WifiBss { Bssid = "a0:b1:c2:00:11:22", Rssi = -66, FrequencyMhz = 2412, Wps = true }),
            ("Neighbour_5G", "[RSN-SAE-CCMP][ESS]", new WifiBss { Bssid = "10:20:30:40:50:60", Rssi = -78, FrequencyMhz = 5500, Standard = "Wi-Fi 6 (ax) 80 MHz" }),
            ("Office-Corp", "[WPA2-EAP-CCMP][RSN-EAP-CCMP][ESS]", new WifiBss { Bssid = "70:80:90:a0:b0:c0", Rssi = -64, FrequencyMhz = 5260, Standard = "Wi-Fi 6 (ax)" }),
            ("", "[WPA2-PSK-CCMP][ESS]", new WifiBss { Bssid = "11:22:33:44:55:66", Rssi = -83, FrequencyMhz = 2412 }),
            ("TP-Link_2.4", "[WPA2-PSK-CCMP][WPS][ESS]", new WifiBss { Bssid = "50:c7:bf:01:02:03", Rssi = -74, FrequencyMhz = 2462, Wps = true }),
        };
        r.Networks.AddRange(WifiScanResult.Group(raw));
        return Task.FromResult(r);
    }
    sealed class Dummy : IDisposable { public void Dispose() { } }
}
