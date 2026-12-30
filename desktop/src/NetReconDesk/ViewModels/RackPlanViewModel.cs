using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed record FilterOption(string Key, string Label)
{
    public override string ToString() => Label;
}

public sealed record ColorModeOption(string Key, string Label)
{
    public override string ToString() => Label;
}

/// <summary>Network plan / simulation part of the Rack view: VLANs, IPs, port VLANs, checks, ping test, config export.</summary>
public partial class RackViewModel
{
    [ObservableProperty] private NetworkPlan _plan = new();
    [ObservableProperty] private bool _showVlans = true;
    [ObservableProperty] private bool _showCables = true;
    [ObservableProperty] private string _cableColorMode = "vlan";
    [ObservableProperty] private ColorModeOption? _cableColorChoice;
    [ObservableProperty] private FilterOption? _netFilterChoice;
    [ObservableProperty] private string _netFilter = "";
    [ObservableProperty] private List<RackCable>? _pathCables;
    [ObservableProperty] private HashSet<string>? _pathPorts;
    [ObservableProperty] private string _planSummaryText = "";
    [ObservableProperty] private Avalonia.Media.IBrush _planSummaryBrush = Avalonia.Media.Brushes.Gray;
    /// <summary>The problem list under the rack toolbar (opened by clicking the error / warning counter).</summary>
    [ObservableProperty] private bool _showIssuePanel;
    [RelayCommand] private void ToggleIssuePanel() => ShowIssuePanel = !ShowIssuePanel;
    /// <summary>The view scrolls the rack to this port.</summary>
    public event Action<RackDevice, RackPort>? RevealPort;

    /// <summary>"Show" on a plan problem: select its port (the first one it names) and scroll the rack to it.</summary>
    public void ShowIssue(PlanIssue issue)
    {
        // highlight every port of the conflict, the cables on them, and (if traceable) the path traffic takes
        var ports = new HashSet<string>(issue.Refs, StringComparer.OrdinalIgnoreCase);
        var cabs = Cables.Where(c => issue.Refs.Any(r => r.Equals(c.FromDevice + "|" + c.FromPort, StringComparison.OrdinalIgnoreCase) ||
                                                        r.Equals(c.ToDevice + "|" + c.ToPort, StringComparison.OrdinalIgnoreCase))).ToList();
        string trace = "";
        if (issue.TraceFrom.Length > 0 && issue.TraceTo.Length > 0 &&
            Placed.FirstOrDefault(x => x.Key == issue.TraceFrom) is { } fd && Placed.FirstOrDefault(x => x.Key == issue.TraceTo) is { } td)
        {
            var t = Sim().Test(fd, issue.TraceFromPort.Length > 0 ? issue.TraceFromPort : NetSim.Cpu, td, NetSim.Cpu);
            foreach (var p in t.Ports) ports.Add(p);
            foreach (var c in t.Cables) if (!cabs.Contains(c)) cabs.Add(c);
            trace = "\nPath: " + string.Join("  ", t.Lines.Take(6).Select(l => l.Trim()));
        }
        PathPorts = ports;
        PathCables = cabs;
        Status = $"{issue.Icon} {issue.Text}" + (issue.Fix.Length > 0 ? $"\nHow to fix: {issue.Fix}" : "") + trace +
                 $"\n({ports.Count} port{(ports.Count == 1 ? "" : "s")} and {cabs.Count} cable{(cabs.Count == 1 ? "" : "s")} highlighted. Clear: Check & test → Clear path, or click the issue again.)";
        if (ReferenceEquals(_shownIssue, issue)) { PathPorts = null; PathCables = null; _shownIssue = null; Status = "Highlight cleared."; return; }
        _shownIssue = issue;
        foreach (var r in issue.Refs)
        {
            var i = r.LastIndexOf('|');
            if (i < 0) continue;
            var d = Placed.FirstOrDefault(x => x.Key == r[..i]);
            var p = d?.FindPort(r[(i + 1)..]);
            if (d is null || p is null) continue;
            SelectedDevice = d;
            SelectedPort = p;
            RevealPort?.Invoke(d, p);
            return;
        }
    }

    /// <summary>Selects a port (or, without one, the device). In the rack it is scrolled to; gear that is not in the rack is shown in the list "Devices on ports".</summary>
    public void ShowPort(string deviceKey, string port)
    {
        if (Placed.FirstOrDefault(x => x.Key == deviceKey) is { } d)
        {
            var p = port.Length > 0 ? d.FindPort(port) : null;
            SelectedDevice = d;
            SelectedPort = p;
            if ((p ?? d.Ports.FirstOrDefault()) is { } at) RevealPort?.Invoke(d, at);
        }
        else if (Devices.FirstOrDefault(x => x.Key == deviceKey)?.FindPort(port)?.Devices.FirstOrDefault() is { } x)
        {
            BottomTab = 3;
            PortFilter = $"{x.Switch} {x.Port}";
            if (PortDevices.Count == 0) HideWan = false;
        }
    }
    [ObservableProperty] private int _planTab;
    private PlanIssue? _shownIssue;

    public ObservableCollection<VlanRow> VlanRows { get; } = new();
    public ObservableCollection<DeviceIpRow> DeviceIpRows { get; } = new();
    public ObservableCollection<PlanIssue> PlanIssues { get; } = new();
    /// <summary>Simulated DHCP: what every host plugged into a port gets.</summary>
    public ObservableCollection<NetSim.Lease> LeaseRows { get; } = new();
    [ObservableProperty] private string _leaseSummary = "";
    /// <summary>"deviceKey|port" → worst problem on that port (error / warn), drawn as a ring in the rack.</summary>
    [ObservableProperty] private Dictionary<string, string>? _portIssues;
    /// <summary>"deviceKey|port" → the simulated host's lease, drawn as a host mark in the rack.</summary>
    [ObservableProperty] private Dictionary<string, NetSim.Lease>? _portLeases;
    /// <summary>Rack: left-drag draws a selection box over ports (instead of cables / moving devices).</summary>
    [ObservableProperty] private bool _boxSelect;
    /// <summary>Rack: selecting ports on two devices (or one, then another) cables them 1:1.</summary>
    [ObservableProperty] private bool _autoConnect = true;
    [ObservableProperty] private string _selectionText = "";
    public ObservableCollection<FilterOption> FilterOptions { get; } = new();
    public ObservableCollection<string> RouterNames { get; } = new();
    public ObservableCollection<int> VlanIds { get; } = new();
    public ObservableCollection<RackDevice> PlanDevices { get; } = new();

    public ColorModeOption[] CableColorModes { get; } =
    {
        new("vlan", "Cable colour: VLAN"), new("pair", "Cable colour: device pair"), new("manual", "Cable colour: real cable"),
    };

    private bool _planUiBusy;

    public static readonly Avalonia.Data.Converters.IValueConverter OkBrush =
        new Avalonia.Data.Converters.FuncValueConverter<bool, Avalonia.Media.IBrush>(ok => Palette.Brush(ok ? Palette.Green : Palette.Accent));

    partial void OnCableColorChoiceChanged(ColorModeOption? value)
    {
        if (value is null || _planUiBusy) return;
        CableColorMode = value.Key;
        if (!_loadingLayout) Save();
    }

    partial void OnCableColorModeChanged(string value)
    {
        var o = CableColorModes.FirstOrDefault(m => m.Key == value);
        if (o is not null && CableColorChoice != o) { _planUiBusy = true; CableColorChoice = o; _planUiBusy = false; }
    }

    partial void OnNetFilterChoiceChanged(FilterOption? value) => NetFilter = value?.Key ?? "";

    /// <summary>Plan changed (here or on the canvas): save, re-check, refresh the lists.</summary>
    public void OnPlanEdited()
    {
        EnsureMgmtAddresses();
        Save();
        RefreshPlan(false);
        RackRevision++;
    }

    private void RefreshPlan(bool rebuildVlans)
    {
        if (Site.Length > 0 && Placed.Count > 0)
        {
            int vBefore = Plan.Vlans.Count;
            if (EnsureMgmtAddresses() > 0 || Plan.Vlans.Count != vBefore) { rebuildVlans = true; Save(); }
        }
        _planUiBusy = true;
        try
        {
            // routers / devices in the rack
            var routers = Placed.Where(NetSim.Routes).Select(d => d.Name).ToList();
            RouterNames.Clear();
            RouterNames.Add("(none)");
            foreach (var r in routers) RouterNames.Add(r);
            if (rebuildVlans || VlanRows.Count != Plan.Vlans.Count || VlanRows.Zip(Plan.Vlans).Any(z => z.First.Model != z.Second))
            {
                VlanRows.Clear();
                foreach (var v in Plan.Vlans.OrderBy(v => v.Id)) VlanRows.Add(new VlanRow(v, this));
            }
            else foreach (var r in VlanRows) r.Refresh();
            VlanIds.Clear();
            foreach (var v in Plan.Vlans.OrderBy(v => v.Id)) VlanIds.Add(v.Id);

            DeviceIpRows.Clear();
            foreach (var d in Placed.Where(d => d.Kind != "patch").OrderBy(d => d.U)) DeviceIpRows.Add(new DeviceIpRow(d, Plan.Dev(d.Key), this));
            var keep = PlanDevices.ToList();
            PlanDevices.Clear();
            foreach (var d in Placed.OrderBy(d => d.U)) PlanDevices.Add(d);

            // filter choices: planned VLANs + IP ranges the scan saw on the ports
            var cur = NetFilter;
            FilterOptions.Clear();
            FilterOptions.Add(new FilterOption("", "Show: all networks"));
            foreach (var v in Plan.Vlans.OrderBy(v => v.Id))
                FilterOptions.Add(new FilterOption($"vlan:{v.Id}", $"VLAN {v.Label}" + (v.Subnet.Length > 0 ? "  ·  " + v.Subnet : "")));
            var planned = Plan.Vlans.Select(v => v.Subnet).Where(x => x.Length > 0).ToHashSet();
            var nets = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var d in Placed)
            {
                if (Models.Ip4.TryParse(d.Ip, out var di)) nets.Add(Models.Ip4.Str(di & Models.Ip4.Mask(24)) + "/24");
                foreach (var p in d.Ports)
                    foreach (var x in p.Devices)
                        if (Models.Ip4.TryParse(x.Ip, out var ip)) nets.Add(Models.Ip4.Str(ip & Models.Ip4.Mask(24)) + "/24");
            }
            foreach (var n in nets.Where(n => !planned.Contains(n)))
                FilterOptions.Add(new FilterOption("net:" + n, $"IP range {n}  (scan)"));
            NetFilterChoice = FilterOptions.FirstOrDefault(f => f.Key == cur) ?? FilterOptions[0];
            if (CableColorChoice is null) CableColorChoice = CableColorModes.FirstOrDefault(m => m.Key == CableColorMode) ?? CableColorModes[0];

            if (TestFrom is null || !Placed.Contains(TestFrom)) TestFrom = Placed.OrderBy(d => d.U).FirstOrDefault();
            if (TestTo is null || !Placed.Contains(TestTo)) TestTo = Placed.OrderBy(d => d.U).Skip(1).FirstOrDefault() ?? TestFrom;
        }
        finally { _planUiBusy = false; }
        RunChecks();
        LoadPortEditor();
        UnroutedVlans.Clear();
        foreach (var v in Plan.Vlans.Where(v => v.Subnet.Length > 0 && (SelectedDevice is null || !SelectedDevice.Is(v.Router))).OrderBy(v => v.Id)) UnroutedVlans.Add(v.Id);
        LoadDeviceConfig(false);
    }

    private NetSim Sim() => new(Placed, Cables, Plan);

    private HashSet<string>? _lastIssueTexts;

    private void RunChecks()
    {
        var sim = Sim();
        var issues = sim.Check();
        // diagnose what the last change broke: new errors / warnings since the previous check
        var now = issues.Where(i => i.Severity is "error" or "warn").Select(i => i.Text).ToHashSet();
        if (_lastIssueTexts is not null)
        {
            var fresh = issues.Where(i => i.Severity is "error" or "warn" && !_lastIssueTexts.Contains(i.Text)).ToList();
            if (fresh.Count > 0)
            {
                var f = fresh.OrderBy(i => i.Severity == "error" ? 0 : 1).First();
                Status = $"{(f.Severity == "error" ? "✖" : "▲")} Your change caused {fresh.Count} new problem{(fresh.Count == 1 ? "" : "s")}: {f.Text}." + (f.Fix.Length > 0 ? $"\nHow to fix: {f.Fix}" : "");
            }
            else if (now.Count < _lastIssueTexts.Count && now.All(_lastIssueTexts.Contains))
                Status = $"✔ Fixed {_lastIssueTexts.Count - now.Count} problem{(_lastIssueTexts.Count - now.Count == 1 ? "" : "s")}." + (now.Count == 0 ? " The plan has no errors or warnings now." : "");
        }
        _lastIssueTexts = now;
        PlanIssues.Clear();
        foreach (var i in issues) PlanIssues.Add(i);
        // "deviceKey|port" → "severity\ntext\ntext…" (errors first)
        var pi = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var i in issues.Where(i => i.Severity is "error" or "warn"))
            foreach (var r in i.Refs)
                pi[r] = pi.TryGetValue(r, out var cur) ? cur + "\n" + i.Text : i.Severity + "\n" + i.Text;
        PortIssues = pi;
        var leases = sim.Leases();
        LeaseRows.Clear();
        foreach (var l in leases.OrderBy(l => l.Vlan).ThenBy(l => Models.Ip4.TryParse(l.Ip, out var x) ? x : uint.MaxValue)) LeaseRows.Add(l);
        DeviceIps = BuildDeviceIps(leases);
        PortNet = BuildPortNet(leases);
        PortLeases = leases.GroupBy(l => l.D.Key + "|" + l.Port, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        int ok = leases.Count(l => l.Severity == "ok");
        LeaseSummary = leases.Count == 0 ? "No hosts yet. Select ports in the rack and right-click → Plug in hosts, or use the port editor above the tabs."
            : $"{leases.Count} host{(leases.Count == 1 ? "" : "s")}: {ok} got an address, {leases.Count - ok} with a problem";
        int e = PlanIssues.Count(i => i.Severity == "error"), w = PlanIssues.Count(i => i.Severity == "warn");
        PlanSummaryText = e + w == 0 ? "✔ Plan OK" : $"{(e > 0 ? "✖" : "▲")} {e} error{(e == 1 ? "" : "s")}, {w} warning{(w == 1 ? "" : "s")}";
        FixIssuesCommand.NotifyCanExecuteChanged();
        PlanSummaryBrush = Palette.Brush(e > 0 ? Palette.Red : w > 0 ? Palette.Yellow : Palette.Green);
    }

    public string RouterKeyFromName(string? name) => Placed.FirstOrDefault(d => d.Name == name && NetSim.Routes(d))?.Key ?? "";
    public string RouterNameFromKey(string key) => key.Length == 0 ? "(none)" : Placed.FirstOrDefault(d => d.Is(key))?.Name ?? "(none)";

    [RelayCommand]
    private void AddVlan()
    {
        int id = Plan.NextVlanId();
        var router = Placed.FirstOrDefault(NetSim.Routes);
        var v = new PlanVlan
        {
            Id = id, Name = id switch { 10 => "LAN", 20 => "VOIP", 30 => "WIFI", 40 => "GUEST", 50 => "CCTV", 99 => "MGMT", _ => "" },
            Subnet = id <= 254 ? $"192.168.{id}.0/24" : "", Gateway = id <= 254 ? $"192.168.{id}.1" : "",
            Router = router?.Key ?? "", Color = Plan.NextColor(),
        };
        Plan.Vlans.Add(v);
        OnPlanEdited();
        RefreshPlan(true);
        Status = $"Added VLAN {id}. Assign it to ports: right-click a port (or a device for many ports) → VLAN.";
    }

    public void RemoveVlan(VlanRow row)
    {
        if (Plan.Vlans.Count <= 1) { Status = "Keep at least one VLAN."; return; }
        Plan.Vlans.Remove(row.Model); if (Plan.Vlans.Count == 0) Plan.AutoLan = false;
        int id = row.Model.Id;
        foreach (var p in Plan.Ports.ToList())
        {
            p.Tagged.Remove(id);
            if (p.Pvid == id) { if (p.Mode == "access") Plan.Ports.Remove(p); else p.Pvid = 0; }
        }
        OnPlanEdited();
        RefreshPlan(true);
    }

    public void ChangeVlanId(PlanVlan v, int newId)
    {
        if (newId < 1 || newId > 4094 || Plan.Vlans.Any(x => x != v && x.Id == newId)) return;
        int old = v.Id;
        v.Id = newId;
        foreach (var p in Plan.Ports)
        {
            if (p.Pvid == old) p.Pvid = newId;
            for (int i = 0; i < p.Tagged.Count; i++) if (p.Tagged[i] == old) p.Tagged[i] = newId;
        }
        foreach (var d in Plan.Devices) if (d.MgmtVlan == old) d.MgmtVlan = newId;
    }

    [RelayCommand]
    private void AutoIps()
    {
        int n = Sim().AutoAssign();
        OnPlanEdited();
        Status = n == 0 ? "No device without an IP has a management VLAN with a subnet." : $"Gave {n} device{(n == 1 ? "" : "s")} a management IP.";
    }

    [RelayCommand]
    private void ClearPlan()
    {
        Plan.Ports.Clear();
        Plan.Hosts.Clear();
        foreach (var d in Plan.Devices) d.Ip = "";
        ClearPath();
        OnPlanEdited();
        Status = "All port VLANs and device IPs cleared (the VLAN list is kept).";
    }

    [RelayCommand] private void CopyPlanSummary() { Clip.Set(Sim().Summary()); Status = "Plan summary copied."; }

    [RelayCommand]
    private void CopyConfig()
    {
        var d = SelectedDevice ?? TestFrom;
        if (d is null || !Placed.Contains(d)) { Status = "Select a device in the rack first."; return; }
        ConfigText = Sim().Config(d);
        Clip.Set(ConfigText);
        Status = $"Configuration for {d.Name} copied to the clipboard.";
    }

    [ObservableProperty] private string _configText = "";
    /// <summary>Config text for a device (used by tests).</summary>
    public string Sim2Config(RackDevice d) => Sim().Config(d);

    partial void OnSelectedDeviceChanged(RackDevice? value)
    {
        if (value is not null && Placed.Contains(value)) ConfigText = Sim().Config(value);
        LoadDeviceConfig(false);
    }

    // ------------------------------------------------------------------ reachability test

    [ObservableProperty] private RackDevice? _testFrom;
    [ObservableProperty] private RackDevice? _testTo;
    [ObservableProperty] private string? _testFromPort;
    [ObservableProperty] private string? _testToPort;
    [ObservableProperty] private string _testSummary = "Pick two endpoints and press Test.";
    [ObservableProperty] private string _testDetails = "";
    [ObservableProperty] private bool _testOk;
    public ObservableCollection<string> TestFromPorts { get; } = new();
    public ObservableCollection<string> TestToPorts { get; } = new();
    public const string ItselfLabel = "(the device itself)";

    partial void OnTestFromChanged(RackDevice? value) => FillPorts(TestFromPorts, value, v => TestFromPort = v);
    partial void OnTestToChanged(RackDevice? value) => FillPorts(TestToPorts, value, v => TestToPort = v);

    private static void FillPorts(ObservableCollection<string> list, RackDevice? d, Action<string?> set)
    {
        list.Clear();
        if (d is null) { set(null); return; }
        if (d.Kind != "patch") list.Add(ItselfLabel);
        foreach (var p in d.Ports) list.Add(p.Name);
        set(list.FirstOrDefault());
    }

    [RelayCommand]
    private void RunTest()
    {
        if (TestFrom is null || TestTo is null || TestFromPort is null || TestToPort is null) { TestSummary = "Pick both ends first."; return; }
        var r = Sim().Test(TestFrom, TestFromPort == ItselfLabel ? NetSim.Cpu : TestFromPort, TestTo, TestToPort == ItselfLabel ? NetSim.Cpu : TestToPort);
        TestOk = r.Ok;
        TestSummary = r.Summary;
        TestDetails = string.Join("\n", r.Lines);
        PathCables = r.Cables;
        PathPorts = r.Ports;
    }

    [RelayCommand]
    private void ClearPath()
    {
        PathCables = null;
        PathPorts = null;
        TestDetails = "";
        TestSummary = "Pick two endpoints and press Test.";
    }

    // ------------------------------------------------------------------ selected port editor

    public string[] PortModes { get; } = { "Not set", "Access", "Trunk", "Off" };
    [ObservableProperty] private bool _hasPortEditor;
    [ObservableProperty] private string _portMode = "Not set";
    [ObservableProperty] private int _portPvid = 1;
    [ObservableProperty] private string _portTagged = "";
    [ObservableProperty] private string _portPlanHint = "";
    public ObservableCollection<int> PvidChoices { get; } = new();
    private bool _portEditorLoading;

    public string[] HostModes { get; } = { "No host", "DHCP", "Static IP" };
    [ObservableProperty] private string _hostMode = "No host";
    [ObservableProperty] private string _hostName = "";
    [ObservableProperty] private string _hostIp = "";
    [ObservableProperty] private int _hostExpectVlan;
    [ObservableProperty] private string? _hostExpectText = "any";
    public ObservableCollection<string> HostVlanChoices { get; } = new() { "any" };
    partial void OnHostExpectTextChanged(string? value)
    {
        if (_portEditorLoading || value is null) return;
        HostExpectVlan = Plan.Vlans.FirstOrDefault(v => v.Label == value)?.Id ?? 0;
    }
    [ObservableProperty] private string _hostResult = "";
    [ObservableProperty] private Avalonia.Media.IBrush _hostResultBrush = Avalonia.Media.Brushes.Gray;
    public bool HostIsStatic => HostMode == "Static IP";
    public bool HasHost => HostMode != "No host";
    partial void OnHostModeChanged(string value) { OnPropertyChanged(nameof(HostIsStatic)); OnPropertyChanged(nameof(HasHost)); ApplyHostEditor(); }
    partial void OnHostNameChanged(string value) => ApplyHostEditor();
    partial void OnHostIpChanged(string value) => ApplyHostEditor();
    partial void OnHostExpectVlanChanged(int value) => ApplyHostEditor();

    private void ApplyHostEditor()
    {
        if (_portEditorLoading || SelectedDevice is null || SelectedPort is null) return;
        var d = SelectedDevice; var p = SelectedPort;
        if (HostMode == "No host") Plan.ClearHost(d.Key, p.Name);
        else
        {
            var h = Plan.SetHost(d.Key, p.Name);
            if (HostName.Trim().Length == 0 && h.Name.Length == 0) { h.Name = DefaultHostName(d, p.Name); _portEditorLoading = true; HostName = h.Name; _portEditorLoading = false; }
            else h.Name = HostName.Trim();
            h.IpMode = HostMode == "Static IP" ? "static" : "dhcp";
            h.Ip = HostIp.Trim();
            h.ExpectVlan = HostExpectVlan;
        }
        Save(typing: true);
        RefreshPlanLight();
        ShowHostResult();
    }

    public static string DefaultHostName(RackDevice d, string port) => (d.Kind == "patch" ? "PC " : "Host ") + port;

    private void ShowHostResult()
    {
        var d = SelectedDevice; var p = SelectedPort;
        if (d is null || p is null || PortLeases is null || !PortLeases.TryGetValue(d.Key + "|" + p.Name, out var l)) { HostResult = ""; return; }
        HostResult = l.Severity == "ok"
            ? $"{l.Icon} gets {l.IpText} in VLAN {l.VlanText}  ·  {l.Status}"
            : $"{l.Icon} {l.Status}";
        HostResultBrush = l.Brush;
    }

    private void LoadPortEditor()
    {
        _portEditorLoading = true;
        try
        {
            var d = SelectedDevice; var p = SelectedPort;
            HasPortEditor = d is not null && p is not null && Placed.Contains(d);
            if (!HasPortEditor) return;
            // rebuild only when the VLAN list changed: clearing a bound list resets the combo selection
            var want = new List<int> { 0 };
            want.AddRange(Plan.Vlans.OrderBy(v => v.Id).Select(v => v.Id));
            if (!PvidChoices.SequenceEqual(want)) { PvidChoices.Clear(); foreach (var x in want) PvidChoices.Add(x); }
            var hw = new List<string> { "any" };
            hw.AddRange(Plan.Vlans.OrderBy(v => v.Id).Select(v => v.Label));
            if (!HostVlanChoices.SequenceEqual(hw)) { HostVlanChoices.Clear(); foreach (var x in hw) HostVlanChoices.Add(x); }
            var pp = Plan.Get(d!.Key, p!.Name);
            PortMode = pp is null ? "Not set" : pp.Mode switch { "trunk" => "Trunk", "off" => "Off", _ => "Access" };
            PortPvid = pp?.Pvid ?? 1;
            if (!PvidChoices.Contains(PortPvid)) PvidChoices.Add(PortPvid);
            PortTagged = pp is null || pp.Mode != "trunk" ? "" : pp.AllTagged ? "all" : string.Join(",", pp.Tagged.OrderBy(x => x));
            PortPlanHint = pp is null ? "default: access VLAN 1" : Plan.Describe(pp);
            var h = Plan.Host(d.Key, p.Name);
            HostMode = h is null ? "No host" : h.IpMode == "static" ? "Static IP" : "DHCP";
            HostName = h?.Name ?? "";
            HostIp = h?.Ip ?? "";
            HostExpectVlan = h?.ExpectVlan ?? 0;
            HostExpectText = HostExpectVlan > 0 && Plan.Vlan(HostExpectVlan) is { } ev ? ev.Label : "any";
            HasPoeOut = p.Poe.StartsWith("out");
            PortPoeOn = !Plan.IsPoeOff(d.Key, p.Name);
            PoeHint = !HasPoeOut ? "" : PortPoeOn ? $"gives {p.PoeLabel.Replace(" out", "")} power" : "no power on this port";
        }
        finally { _portEditorLoading = false; }
        // the combos may have been refilled after the value was set: re-announce so they show it
        _portEditorLoading = true;
        OnPropertyChanged(nameof(PortPvid)); OnPropertyChanged(nameof(HostExpectText)); OnPropertyChanged(nameof(PortMode)); OnPropertyChanged(nameof(HostMode));
        _portEditorLoading = false;
        ShowHostResult();
    }

    [ObservableProperty] private bool _hasPoeOut;
    [ObservableProperty] private bool _portPoeOn = true;
    [ObservableProperty] private string _poeHint = "";

    partial void OnPortPoeOnChanged(bool value)
    {
        if (_portEditorLoading || SelectedDevice is null || SelectedPort is null || !HasPoeOut) return;
        Plan.SetPoe(SelectedDevice.Key, SelectedPort.Name, value);
        PoeHint = value ? $"gives {SelectedPort.PoeLabel.Replace(" out", "")} power" : "no power on this port";
        Save();
        RefreshPlanLight();
    }

    partial void OnPortModeChanged(string value) => ApplyPortEditor();
    partial void OnPortPvidChanged(int value) => ApplyPortEditor();
    partial void OnPortTaggedChanged(string value) => ApplyPortEditor();

    private void ApplyPortEditor()
    {
        if (_portEditorLoading || SelectedDevice is null || SelectedPort is null) return;
        var d = SelectedDevice; var p = SelectedPort;
        if (PortMode == "Not set") Plan.Clear(d.Key, p.Name);
        else
        {
            var pp = Plan.Set(d.Key, p.Name);
            pp.Mode = PortMode.ToLowerInvariant();
            pp.Pvid = PortMode == "Access" && PortPvid == 0 ? 1 : PortPvid;
            var t = (PortTagged ?? "").Trim();
            pp.AllTagged = PortMode == "Trunk" && (t.Equals("all", StringComparison.OrdinalIgnoreCase) || t.Length == 0 && pp.Tagged.Count == 0 && PortMode == "Trunk" && false);
            pp.Tagged = PortMode == "Trunk" && !pp.AllTagged ? ParseIds(t) : new List<int>();
        }
        PortPlanHint = Plan.Get(d.Key, p.Name) is { } x ? Plan.Describe(x) : "default: access VLAN 1";
        Save(typing: true);
        RefreshPlanLight();
    }

    /// <summary>Re-check and redraw without rebuilding the editors (keeps the text box focus).</summary>
    private void RefreshPlanLight()
    {
        RunChecks();
        ShowHostResult();
        RackRevision++;
    }

    private static List<int> ParseIds(string s)
    {
        var list = new List<int>();
        foreach (var part in s.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var r = part.Split('-');
            if (r.Length == 2 && int.TryParse(r[0], out var a) && int.TryParse(r[1], out var b) && b >= a && b - a < 4094)
                for (int i = a; i <= b; i++) list.Add(i);
            else if (int.TryParse(part, out var v)) list.Add(v);
        }
        return list.Where(v => v is >= 1 and <= 4094).Distinct().OrderBy(v => v).ToList();
    }

    public void PlanRowEdited() { Save(typing: true); RefreshPlanLight(); RefreshFilterLabels(); }

    private void RefreshFilterLabels()
    {
        var cur = NetFilter;
        _planUiBusy = true;
        for (int i = 0; i < FilterOptions.Count; i++)
            if (FilterOptions[i].Key.StartsWith("vlan:") && int.TryParse(FilterOptions[i].Key[5..], out var id) && Plan.Vlan(id) is { } v)
                FilterOptions[i] = new FilterOption($"vlan:{v.Id}", $"VLAN {v.Label}" + (v.Subnet.Length > 0 ? "  ·  " + v.Subnet : ""));
        NetFilterChoice = FilterOptions.FirstOrDefault(f => f.Key == cur) ?? FilterOptions.FirstOrDefault();
        _planUiBusy = false;
    }
}

/// <summary>Editable row of the VLAN table.</summary>
public sealed partial class VlanRow : ObservableObject
{
    private readonly RackViewModel _vm;
    private bool _loading;
    public PlanVlan Model { get; }

    public VlanRow(PlanVlan v, RackViewModel vm, RackDevice? portsDevice = null) { Model = v; _vm = vm; PortsDevice = portsDevice; Refresh(); }

    [ObservableProperty] private string _idText = "";
    [ObservableProperty] private string _name = "";
    [ObservableProperty] private string _leaseTime = "";
    [ObservableProperty] private string _dns = "";
    partial void OnLeaseTimeChanged(string value) { if (_loading) return; Model.LeaseTime = value.Trim(); _vm.PlanRowEdited(); }
    partial void OnDnsChanged(string value) { if (_loading) return; Model.Dns = value.Trim(); _vm.PlanRowEdited(); }
    public string Label => Model.Label;
    [ObservableProperty] private string _subnet = "";
    [ObservableProperty] private string _gateway = "";
    [ObservableProperty] private string? _routerName;
    [ObservableProperty] private bool _dhcp;
    [ObservableProperty] private string _pool = "";
    /// <summary>Device config of a router: its ports that hand this VLAN out untagged ("" when shown in the VLANs tab).</summary>
    public RackDevice? PortsDevice { get; }
    [ObservableProperty] private string _ports = "";
    partial void OnPortsChanged(string value) { if (_loading || PortsDevice is null) return; _vm.SetUntaggedPorts(PortsDevice, Model, value); }
    public string PoolHint => Model.PoolStart.Length == 0 && Model.PoolText.Length > 0 ? "auto: " + Model.PoolText : "first - last";
    partial void OnPoolChanged(string value)
    {
        if (_loading) return;
        var parts = value.Split(new[] { '-', ' ' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 2 && Models.Ip4.TryParse(parts[0], out _) && Models.Ip4.TryParse(parts[1], out _)) { Model.PoolStart = parts[0]; Model.PoolEnd = parts[1]; }
        else if (value.Trim().Length == 0) { Model.PoolStart = Model.PoolEnd = ""; }
        else return;
        _vm.PlanRowEdited();
    }
    public Avalonia.Media.IBrush ColorBrush => new Avalonia.Media.SolidColorBrush(Avalonia.Media.Color.Parse(Model.ColorHex));

    public void Refresh()
    {
        _loading = true;
        IdText = Model.Id.ToString(); Name = Model.Name; Subnet = Model.Subnet; Gateway = Model.Gateway; Dhcp = Model.Dhcp;
        Pool = Model.PoolStart.Length > 0 ? $"{Model.PoolStart} - {Model.PoolEnd}" : "";
        LeaseTime = Model.LeaseTime; Dns = Model.Dns;
        if (PortsDevice is not null) Ports = _vm.UntaggedPortsText(PortsDevice, Model.Id);
        OnPropertyChanged(nameof(PoolHint));
        RouterName = _vm.RouterNameFromKey(Model.Router);
        _loading = false;
        OnPropertyChanged(nameof(ColorBrush));
    }

    partial void OnIdTextChanged(string value)
    {
        if (_loading || !int.TryParse(value, out var id) || id == Model.Id) return;
        _vm.ChangeVlanId(Model, id);
        _vm.PlanRowEdited();
    }
    partial void OnNameChanged(string value) { if (_loading) return; Model.Name = value.Trim(); _vm.PlanRowEdited(); }
    partial void OnSubnetChanged(string value)
    {
        if (_loading) return;
        Model.Subnet = value.Trim();
        // propose the .1 gateway when a valid subnet is typed and no gateway is set yet
        if (Model.Gateway.Length == 0 && Models.Ip4.TryCidr(Model.Subnet, out var net, out _)) { Model.Gateway = Models.Ip4.Str(net + 1); _loading = true; Gateway = Model.Gateway; _loading = false; }
        _vm.PlanRowEdited();
    }
    partial void OnGatewayChanged(string value) { if (_loading) return; Model.Gateway = value.Trim(); _vm.PlanRowEdited(); }
    partial void OnRouterNameChanged(string? value) { if (_loading || value is null) return; Model.Router = _vm.RouterKeyFromName(value); _vm.PlanRowEdited(); }
    partial void OnDhcpChanged(bool value) { if (_loading) return; Model.Dhcp = value; _vm.PlanRowEdited(); }

    [RelayCommand] private void Remove() => _vm.RemoveVlan(this);

    [RelayCommand]
    private void NextColor()
    {
        Model.Color = (Model.Color + 1) % PlanVlan.Colors.Length;
        OnPropertyChanged(nameof(ColorBrush));
        _vm.PlanRowEdited();
    }
}

/// <summary>Editable row of the device IP table.</summary>
public sealed partial class DeviceIpRow : ObservableObject
{
    private readonly RackViewModel _vm;
    private readonly DevicePlan _dp;
    private readonly bool _loading;
    public RackDevice Device { get; }

    public DeviceIpRow(RackDevice d, DevicePlan dp, RackViewModel vm)
    {
        Device = d; _dp = dp; _vm = vm;
        _loading = true;
        _ip = dp.Ip; _mgmtVlan = dp.MgmtVlan;
        _loading = false;
    }

    public string Name => Device.Name;
    public string KindLabel => RackDevice.KindLabelOf(Device.Kind);
    public Avalonia.Media.IBrush KindBrush => Palette.Brush(RackDevice.KindColorOf(Device.Kind));
    public string ScanIp => Device.Ip.Length > 0 ? "scan: " + Device.Ip : "";
    public ObservableCollection<int> VlanIds => _vm.VlanIds;

    [ObservableProperty] private string _ip = "";
    [ObservableProperty] private int _mgmtVlan;

    partial void OnIpChanged(string value) { if (_loading) return; _dp.Ip = value.Trim(); _vm.PlanRowEdited(); }
    partial void OnMgmtVlanChanged(int value) { if (_loading || value <= 0) return; _dp.MgmtVlan = value; _vm.PlanRowEdited(); }
}
