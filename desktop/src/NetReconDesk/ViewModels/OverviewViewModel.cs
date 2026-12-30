using System.Collections.Generic;
using System.Linq;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed record CountBar(string Label, int Count, double Max, IBrush Brush);
public sealed record KeyValue(string Key, string Value);
public sealed record FindingRow(string Severity, string Title, string Detail)
{
    public IBrush Brush => Palette.SeverityBrush(Severity);
    public string SeverityUpper => Severity.ToUpperInvariant();
}

public partial class OverviewViewModel : ViewModelBase
{
    [ObservableProperty] private bool _hasScan;
    [ObservableProperty] private ScanData? _scan;
    [ObservableProperty] private string _devices = "–";
    [ObservableProperty] private string _subnetsCount = "–";
    [ObservableProperty] private string _openPorts = "–";
    [ObservableProperty] private string _findingsCount = "–";
    [ObservableProperty] private string _duration = "–";
    [ObservableProperty] private string _l2Text = "–";
    [ObservableProperty] private double _score;
    [ObservableProperty] private string _grade = "–";
    [ObservableProperty] private string _severityLine = "";
    [ObservableProperty] private List<CountBar> _types = new();
    [ObservableProperty] private List<CountBar> _subnets = new();
    [ObservableProperty] private List<KeyValue> _network = new();
    [ObservableProperty] private List<Neighbor> _neighbors = new();
    [ObservableProperty] private List<DhcpServer> _dhcp = new();
    [ObservableProperty] private List<FindingRow> _findings = new();
    [ObservableProperty] private List<VlanInfo> _vlans = new();
    [ObservableProperty] private bool _hasNeighbors;
    [ObservableProperty] private bool _hasVlans;

    public OverviewViewModel()
    {
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => Load(s));
        Load(AppState.CurrentScan);
    }

    private void Load(ScanData? s)
    {
        Scan = s;
        HasScan = s is not null;
        if (s is null) return;
        Devices = s.Hosts.Count.ToString();
        SubnetsCount = s.Subnets.Count.ToString();
        OpenPorts = s.OpenPortCount.ToString();
        FindingsCount = (s.Security.Present ? s.Security.Critical + s.Security.High + s.Security.Medium + s.Security.Low : s.Findings.Count).ToString();
        Duration = s.DurationS >= 60 ? $"{(int)(s.DurationS / 60)}m {(int)(s.DurationS % 60)}s" : $"{s.DurationS:0}s";
        L2Text = s.Remote ? "remote" : s.Npcap ? $"{s.Neighbors.Count} LLDP/CDP · {s.Vlans.Count} VLANs" : "no Npcap";
        Score = s.Security.Score;
        Grade = s.Security.Grade;
        SeverityLine = s.Security.Present
            ? $"{s.Security.Critical} critical · {s.Security.High} high · {s.Security.Medium} medium · {s.Security.Low} low"
            : s.Remote ? "no audit: read through the router" : "security audit not run";

        var groups = s.Hosts.GroupBy(h => string.IsNullOrEmpty(h.TypeLabel) ? "Unknown" : h.TypeLabel)
            .Select(g => (label: g.Key, count: g.Count(), type: g.First().Type)).OrderByDescending(g => g.count).ToList();
        var max = groups.Count == 0 ? 1 : groups.Max(g => g.count);
        Types = groups.Select(g => new CountBar(g.label, g.count, max, Palette.TypeBrush(g.type))).ToList();

        var subs = s.Hosts.GroupBy(h => string.IsNullOrEmpty(h.Subnet) ? "other" : h.Subnet).Select(g => (g.Key, g.Count())).ToList();
        foreach (var sn in s.Subnets) if (subs.All(x => x.Key != sn)) subs.Add((sn, 0));
        var smax = subs.Count == 0 ? 1 : subs.Max(x => x.Item2);
        Subnets = subs.OrderBy(x => ScanData.IpKey(x.Key.Split('/')[0])).Select(x => new CountBar(x.Key, x.Item2, smax, Palette.Brush(Palette.Blue))).ToList();

        var net = new List<KeyValue>
        {
            s.Remote ? new("Read through", s.RemoteVia + "  ·  remote site, devices only") : new("This PC", $"{s.LocalHostname}  ·  {s.LocalIp}  ·  {s.LocalIface}"),
            new("Gateway", string.Join(", ", s.Gateways)),
            new("DNS", string.Join(", ", s.Dns)),
        };
        if (!string.IsNullOrEmpty(s.WifiSsid)) net.Add(new("Wi-Fi", s.WifiSsid));
        if (!string.IsNullOrEmpty(s.AdDomain)) net.Add(new("AD domain", s.AdDomain));
        foreach (var v in s.VpnOverlays) net.Add(new("VPN overlay", v + "  ·  peers not scanned"));
        if (!string.IsNullOrEmpty(s.PublicIp)) net.Add(new("Public IP", $"{s.PublicIp}  ·  {s.PublicOrg}"));
        if (!s.Remote) net.Add(new("Engine", $"{s.EngineVersion}  ·  {(s.Npcap ? "Npcap" : "no Npcap")}  ·  {(s.Admin ? "admin" : "user")}"));
        Network = net.Where(kv => !string.IsNullOrWhiteSpace(kv.Value)).ToList();

        Neighbors = s.Neighbors;
        HasNeighbors = s.Neighbors.Count > 0;
        Dhcp = s.DhcpServers;
        Vlans = s.Vlans.Values.OrderBy(v => int.TryParse(v.Id, out var n) ? n : 9999).ToList();
        HasVlans = Vlans.Count > 0;
        Findings = s.Findings.OrderBy(f => Finding.Rank(f.Severity)).Select(f => new FindingRow(f.Severity, f.Title, f.Evidence)).ToList();
    }

    [RelayCommand] private void OpenReport() { if (Scan is null) return; if (Scan.Remote) AppState.Navigate("reports"); else OpenPath(Scan.ReportPath); }
    [RelayCommand] private void OpenFolder() { if (Scan is not null) OpenPath(Scan.Folder); }
    [RelayCommand] private void GoSecurity() => AppState.Show("security", "levels");
    [RelayCommand] private void GoDevices() => AppState.Show("devices", "all");
    [RelayCommand] private void GoSubnets() => AppState.Navigate("ipam");
    [RelayCommand] private void GoTopology() => AppState.Navigate("topology");
    [RelayCommand] private void ShowType(string label) => AppState.Show("devices", "type", label);
    [RelayCommand] private void ShowSubnet(string cidr) => AppState.Show("ipam", "subnet", cidr);
    [RelayCommand] private void ShowVlan(string id) => AppState.Show("topology", "vlan", id);
    [RelayCommand] private void GoScan() => AppState.Navigate("scan");
}
