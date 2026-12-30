using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Controls;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

public sealed record IdentifyResult(string Proto, string Switch, string Port, string PortDesc, string Vlan, string Voice, string Model, string Mgmt, string Chassis, string Caps)
{
    public string VlanText => string.IsNullOrEmpty(Vlan) ? "–" : Vlan;
    public string VoiceText => string.IsNullOrEmpty(Voice) ? "–" : Voice;
}

public partial class RackViewModel : ViewModelBase
{
    private readonly RackService _rack = new();
    private ScanData? _scan;
    private DispatcherTimer? _blinkTimer;
    private bool _mtLoginFailed;
    private readonly List<VendorMerge.Result> _vendorResults = new();

    public ObservableCollection<IdentifyResult> Results { get; } = new();
    public ObservableCollection<SocketRow> Sockets { get; } = new();
    public ObservableCollection<LogLine> Log { get; } = new();
    public ObservableCollection<PortDevice> PortDevices { get; } = new();
    public ObservableCollection<PortDevice> SelectedPortDevices { get; } = new();

    [ObservableProperty] private string _site = "";
    [ObservableProperty] private bool _serviceRunning;
    [ObservableProperty] private bool _busy;
    /// <summary>Bar with percentage in the left panel (Read config, Identify).</summary>
    public ProgressState Progress { get; } = new();
    /// <summary>Bar with percentage of Scan &amp; Populate, next to its button.</summary>
    public ProgressState ScanProgress { get; } = new();
    [ObservableProperty] private string _busyText = "";
    [ObservableProperty] private string _status = "Port tools are not running.";
    [ObservableProperty] private string _adapterText = "";
    [ObservableProperty] private decimal _listenSeconds = 60;
    [ObservableProperty] private string _label = "";
    [ObservableProperty] private decimal _blinkSeconds = 15;
    [ObservableProperty] private decimal _flapCycles = 3;
    [ObservableProperty] private string _mtHost = "";
    [ObservableProperty] private decimal _mtPort = 8728;
    [ObservableProperty] private string _mtUser = "admin";
    [ObservableProperty] private string _mtPass = "";
    [ObservableProperty] private string _mtIface = "";
    [ObservableProperty] private List<RackDevice> _devices = new();
    /// <summary>User-drawn cables (edited in place by the rack canvas).</summary>
    [ObservableProperty] private List<RackCable> _cables = new();
    [ObservableProperty] private string _highlightSwitch = "";
    [ObservableProperty] private string _highlightPort = "";
    [ObservableProperty] private bool _blinkPhase;
    [ObservableProperty] private RackPort? _selectedPort;
    [ObservableProperty] private RackDevice? _selectedDevice;
    [ObservableProperty] private string _selectedPortText = "Click a port to see what's connected.";
    [ObservableProperty] private bool _npcap;
    [ObservableProperty] private bool _hasResult;
    [ObservableProperty] private string _portFilter = "";
    [ObservableProperty] private string _portDevicesText = "";
    [ObservableProperty] private int _bottomTab;
    /// <summary>One name per rack (racks stand side by side).</summary>
    [ObservableProperty] private List<string> _rackNames = new() { "Rack 1" };

    /// <summary>Rack menu: add / rename:NAME / remove.</summary>
    public void RackCommand(int rack, string cmd)
    {
        var names = RackNames.ToList();
        if (cmd == "add") { names.Add($"Rack {names.Count + 1}"); Status = $"Added {names[^1]}. Drag devices into it, or right-click its empty space to add a model."; }
        else if (cmd == "remove" && names.Count > 1 && rack >= 0 && rack < names.Count && !Placed.Any(d => d.U >= 0 && d.Rack == rack))
        {
            Status = $"Removed {names[rack]}.";
            names.RemoveAt(rack);
            foreach (var d in _hidden.Where(d => d.Rack == rack)) d.Rack = -1;   // gets a new slot when shown again
            foreach (var d in Placed.Concat(_hidden).Where(d => d.Rack > rack)) d.Rack--;
        }
        else if (cmd.StartsWith("rename:") && rack >= 0 && rack < names.Count) names[rack] = cmd[7..];
        else return;
        RackNames = names;
        OnRackLayoutChanged();
    }

    [RelayCommand] private void AddRack() => RackCommand(-1, "add");

    private string MtCachePath => Path.Combine(AppState.Sites.SiteFolder(Site), "netrecon_mikrotik.json");
    private string LayoutPath => Path.Combine(AppState.Sites.SiteFolder(Site), "netrecon_rack_layout.json");

    public RackViewModel()
    {
        Npcap = EngineService.NpcapInstalled;
        MtUser = AppState.Settings.MikrotikUser;
        MtPort = AppState.Settings.MikrotikApiPort;
        ListenSeconds = AppState.Settings.IdentifyListenSeconds;
        _rack.Log += l => Dispatcher.UIThread.Post(() => { Log.Add(l); if (Log.Count > 500) Log.RemoveAt(0); });
        _rack.Stopped += () => Dispatcher.UIThread.Post(() => { ServiceRunning = false; Status = "Port tools stopped."; });
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => Load(s));
        AppState.SiteReloaded += _ => _historySite = null;   // undo steps belong to the rack that was there before
        AppState.SavingEdits += RetrySave;
        BuildCatalog();
        try { VendorService.AssignSites(); } catch { }
        VendorService.Changed += () => Dispatcher.UIThread.Post(() => { OnPropertyChanged(nameof(VendorLoginCount)); ShowRemote(loginsChanged: true); });
        Load(AppState.CurrentScan);
    }

    private void Load(ScanData? s)
    {
        if (s is not null && ReferenceEquals(s, _scan) && Devices.Count > 0) return;   // Scan & Populate already loaded it
        _lastIssueTexts = null;
        _scan = s;
        var newSite = s?.Site is { Length: > 0 } st ? st : AppState.Settings.LastSite;
        if (newSite != Site && ServiceRunning) _ = _rack.StopAsync();
        if (!AppState.SameSite(newSite, Site))
        {
            // nothing typed or picked for one site may carry over to another (the same IPs exist at many customers)
            MtHost = MtPass = MtIface = "";
            _mtLoginFailed = false;
            _portOverrides.Clear();
            _saveError = null;
            CloseFixReport();
            SelectedPort = null;
            SelectedDevice = null;
        }
        Site = newSite;
        OnPropertyChanged(nameof(VendorLoginCount));
        FillRemoteBox();
        LoadSockets();
    }

    public override async void OnActivated()
    {
        LoadSockets();
        if (!ServiceRunning && !Busy && EngineService.IsWindows && Site.Length > 0) await StartServiceAsync();
    }

    /// <summary>Firmware versions of the site's devices, for the device window.</summary>
    private FirmwareMap _firmware = new();

    private void LoadSockets()
    {
        _firmware = FirmwareService.Build(Site, _scan);
        Sockets.Clear();
        if (Site.Length == 0) { Devices = RackDevice.PopulateFromScan(_scan, Array.Empty<SocketRow>()); HistoryAfterRebuild(false); return; }
        var rows = SocketRow.Load(Path.Combine(AppState.Sites.SiteFolder(Site), "netrecon_ports.csv"));
        foreach (var r in Enumerable.Reverse(rows)) Sockets.Add(r);
        var list = RackDevice.PopulateFromScan(_scan, rows);
        // last "Populate" result for this site (saved locally, no login needed to show it again)
        try
        {
            if (File.Exists(MtCachePath) && JsonNode.Parse(File.ReadAllText(MtCachePath)) is JsonObject mt && OtherSiteOf(mt["_host"]?.ToString() ?? "") is null)
                RackDevice.ApplyMikrotik(list, mt, mt["_host"]?.ToString() ?? "", _scan);
        }
        catch { }
        // live data from the vendor logins (last pull per login, saved per site)
        _vendorResults.Clear();
        try { VendorService.ApplyAll(list, VendorService.LoadCache(Site), _scan, _vendorResults); } catch { }
        SetDevices(list);
        CheckForeign();
    }

    private void SetDevices(List<RackDevice> list)
    {
        bool replaced = _importedLayout is not null;
        if (!replaced) CommitStep();   // edits made just before belong to the rack as it was
        _rebuilding = true;
        try { BuildRack(list); }
        finally { _rebuilding = false; }
        if (!_restoring) HistoryAfterRebuild(replaced);
    }

    private void BuildRack(List<RackDevice> list)
    {
        Devices = list;
        _layout = _importedLayout ?? (Site.Length > 0 ? RackLayout.Load(LayoutPath) : new RackLayout());
        _importedLayout = null;
        _loadingLayout = true;
        RackUnits = _layout.Units;
        RackNames = _layout.Racks.Count > 0 ? _layout.Racks.ToList() : new List<string> { "Rack 1" };
        ShowSuggested = _layout.ShowSuggested;
        ShowVirtual = _layout.ShowVirtual;
        ShowUnknown = _layout.ShowUnknown;
        _loadingLayout = false;
        BuildPlaced();
        BuildCandidates();
        RefreshPortDevices();
        _loadingLayout = true;
        Plan = _layout.Plan;
        CableColorMode = _layout.CableColorMode is { Length: > 0 } cm ? cm : "vlan";
        _loadingLayout = false;
        RefreshPlan(true);
        // remember which devices are virtual, so they are still known once they are switched off and gone from the scan
        if (Site.Length > 0 && Placed.Concat(_hidden).Any(d => (_layout.Items.FirstOrDefault(i => i.Key == d.Key)?.Virtual ?? "") != d.Virtual)) Save();
        if (SelectedDevice is not null)
        {
            var d = Placed.FirstOrDefault(x => x.Name == SelectedDevice.Name || (x.Ip.Length > 0 && x.Ip == SelectedDevice.Ip))
                    ?? list.FirstOrDefault(x => x.Name == SelectedDevice.Name || (x.Ip.Length > 0 && x.Ip == SelectedDevice.Ip));
            var p = SelectedPort is null ? null : d?.FindPort(SelectedPort.Name);
            SelectedDevice = d;
            SelectedPort = p;
        }
    }

    // ------------------------------------------------------------------ rack placement + cables

    private RackLayout _layout = new();
    private bool _loadingLayout;

    /// <summary>Devices placed in the rack (same instance is edited by the canvas; bump RackRevision after changes).</summary>
    [ObservableProperty] private List<RackDevice> _placed = new();
    [ObservableProperty] private List<RackCable> _suggested = new();
    [ObservableProperty] private int _rackUnits = 16;
    [ObservableProperty] private int _rackRevision;
    [ObservableProperty] private bool _showSuggested = true;
    [ObservableProperty] private string _rackSummary = "";
    public int[] RackSizes { get; } = { 6, 9, 12, 16, 20, 24, 32, 42, 48 };

    private static int KindOrder(string kind) => kind switch
    {
        "router" => 0, "firewall" => 1, "switch" => 2, "ap" => 3, "nas" => 4, "server" => 5, "unknown" => 7, _ => 6,
    };

    private RackDevice? FindPopulated(string key, string ip, string name) =>
        Devices.FirstOrDefault(d => d.Is(key)) ?? (ip.Length > 0 ? Devices.FirstOrDefault(d => d.Ip == ip) : null)
        ?? (name.Length > 0 ? Devices.FirstOrDefault(d => d.Matches(name)) : null);

    private void BuildPlaced()
    {
        foreach (var d in Devices) { d.U = -1; d.Height = 0; d.Retyped = false; }
        _hidden.Clear();
        _hiddenCables.Clear();
        StampVirtual();
        // exact faceplates from the model catalog: the model picked by hand, else a confident match of the scanned model
        foreach (var d in Devices.Where(d => !d.Exact))
        {
            var it = _layout.Items.FirstOrDefault(i => !i.Key.StartsWith("plan:") && d.Is(i.Key));
            var id = it?.CatalogId ?? "";
            if (id == "-") { d.CatalogId = "-"; continue; }
            var m = id.Length > 0 ? DeviceCatalog.Get(id) : DeviceCatalog.Match(d.Model + " " + d.Name);
            if (m is not null) { DeviceCatalog.Apply(d, m, setHeight: false); d.Height = 0; }
        }
        _cablesList = _layout.Cables.Select(c => new RackCable
        {
            FromDevice = c.FromDevice, FromPort = c.FromPort, ToDevice = c.ToDevice, ToPort = c.ToPort,
            ColorIndex = c.Color, BendX = c.BendX, BendY = c.BendY, Manual = true, Info = c.Info?.Clone() ?? new CableInfo(),
        }).ToList();
        Cables = _cablesList;
        CorrectGuessedSwitches();
        var placed = new List<RackDevice>();
        if (!_layout.Initialized)
        {
            // first visit: put the network gear that Populate found into the rack, top down (v1 order respected)
            var order = _layout.DeviceOrder;
            int Ord(RackDevice d) { var i = order.IndexOf(d.Name); if (i < 0) i = order.IndexOf(d.Ip); return i < 0 ? 999 : i; }
            int u = 0;
            foreach (var d in Devices.Where(d => d.Kind is "router" or "firewall" or "switch" && !Hides(d))
                                     .OrderBy(Ord).ThenBy(d => KindOrder(d.Kind)).ThenBy(d => RackDevice.NaturalKey(d.Ip)))
            {
                int h = RackDevice.AutoHeight(d);
                if (u + h > _layout.Units) break;
                d.U = u; u += h;
                placed.Add(d);
            }
            if (Site.Length > 0 && Devices.Count > 0)
            {
                _layout.Initialized = true;
                _layout.DeviceOrder.Clear();
                { int rmax = Math.Max(1, RackNames.Count) - 1; foreach (var x in placed) x.Rack = Math.Clamp(x.Rack, 0, rmax); }
        Placed = placed;
                Save();
            }
        }
        else
        {
            foreach (var it in _layout.Items)
            {
                if (it.Key.StartsWith("plan:"))
                {
                    var pd = new RackDevice { PlanId = it.Key[5..], Name = it.Name, Model = it.Model, Kind = it.Kind };
                    if (DeviceCatalog.Get(it.CatalogId) is { } pm) DeviceCatalog.Apply(pd, pm, setHeight: false);
                    else RackDevice.DefaultPorts(pd, it.PortCount);
                    if (it.Kind == "isp") pd.Kind = "isp";   // the provider's router in front of ours acts as the internet connection (Read config)
                    pd.U = it.U; pd.Height = it.Height; pd.Rack = it.Rack;
                    placed.Add(pd);
                    continue;
                }
                var d = FindPopulated(it.Key, it.Ip, it.Name);
                if (d is null || placed.Contains(d))
                {
                    d = new RackDevice { Name = it.Name.Length > 0 ? it.Name : it.Ip, Ip = it.Ip, Model = it.Model, Kind = it.Kind };
                    var cm = it.CatalogId == "-" ? null : DeviceCatalog.Get(it.CatalogId) ?? DeviceCatalog.Match(it.Model + " " + it.Name);
                    if (cm is not null) DeviceCatalog.Apply(d, cm, setHeight: false);
                    else if (it.PortNames is { Count: > 0 } pn) foreach (var n in pn) d.Ports.Add(new RackPort { Name = n });
                    else RackDevice.DefaultPorts(d, it.PortCount);
                    if (it.CatalogId == "-") d.CatalogId = "-";
                }
                else if (it.PortCount > 0 && !d.Exact && !d.HasCatalog && d.Ports.Count != it.PortCount) SetPortCount(d, it.PortCount);
                else if (d.Ports.Count == 0) RackDevice.DefaultPorts(d);
                d.Virtual = VirtualOf(it.Key, it.Ip);
                d.Retyped = it.Retyped;
                if (it.Retyped) KeepCabledPorts(d);
                d.U = it.U;
                d.Rack = it.Rack;
                d.Height = it.Height;
                if (it.Kind == "isp") d.Kind = "isp";
                placed.Add(d);
            }
            SplitHidden(placed);
        }
        Placed = placed;
        RefreshSuggested();
    }

    private List<RackCable> _cablesList = new();

    private void RefreshSuggested()
    {
        var hidden = new HashSet<string>(_layout.HiddenSuggestions, StringComparer.OrdinalIgnoreCase);
        var list = ShowSuggested ? RackCable.DeriveCables(Placed) : new List<RackCable>();
        // a port that already has a user cable doesn't need a suggestion
        list = list.Where(s => !hidden.Contains(s.Id) &&
                               // other end's port unknown and that device is already cabled by hand: nothing to suggest
                               !(s.ToPort.Length == 0 && Cables.Any(c => c.FromDevice == s.ToDevice || c.ToDevice == s.ToDevice)) &&
                               !Cables.Any(c => c.SameEnds(s) ||
                                                Placed.Any(d => (d.Is(s.FromDevice) && c.Touches(d, s.FromPort)) ||
                                                                (s.ToPort.Length > 0 && d.Is(s.ToDevice) && c.Touches(d, s.ToPort))))).ToList();
        Suggested = list;
        foreach (var c in _allCandidates) c.InRack = Placed.Any(d => d.Is(c.Key) || (c.Ip.Length > 0 && d.Ip == c.Ip));
        int ports = Placed.Sum(d => d.Ports.Count);
        int usedU = Placed.Sum(d => d.EffectiveHeight);
        RackSummary = Placed.Count == 0 ? "" :
            $"{Placed.Count} device{(Placed.Count == 1 ? "" : "s")} · {usedU}/{RackUnits * RackNames.Count}U{(RackNames.Count > 1 ? $" in {RackNames.Count} racks" : "")} · {Cables.Count} cable{(Cables.Count == 1 ? "" : "s")}" +
            (Suggested.Count > 0 ? $" · {Suggested.Count} suggested" : "") +
            (_hidden.Count(d => d.Virtual.Length > 0) is var vms and > 0 ? $" · {Count(vms)} hidden" : "");
        RefreshUnknown();
        RefreshGuessed();
        RackRevision++;
    }

    private void Save(bool typing = false)
    {
        QueueStep(typing);
        if (Site.Length == 0) { SyncLayout(); return; }
        SyncLayout();
        _saveError = _layout.Save(LayoutPath);
    }

    /// <summary>The rack is saved with every change; this only tries again what could not be written then.</summary>
    private string? _saveError;
    private void RetrySave(System.Collections.Generic.List<string> errors)
    {
        if (_saveError is null || Site.Length == 0) return;
        _saveError = _layout.Save(LayoutPath);
        if (_saveError is not null) errors.Add("Rack and network plan: " + _saveError);
    }

    /// <summary>Copies the rack and the plan as shown into _layout (what Save writes and Save as exports).</summary>
    private void SyncLayout()
    {
        var oldItems = _layout.Items.ToList();
        _layout.Initialized = true;   // the user changed the rack (e.g. planned devices on a site with no scan yet): never auto-fill over it
        _layout.Units = RackUnits;
        _layout.Racks = RackNames.ToList();
        _layout.ShowSuggested = ShowSuggested;
        _layout.ShowVirtual = ShowVirtual;
        _layout.ShowUnknown = ShowUnknown;
        _layout.Plan = Plan;
        _layout.CableColorMode = CableColorMode;
        _layout.Items = Placed.Concat(_hidden).Where(d => d.U >= 0).OrderBy(d => d.Rack).ThenBy(d => d.U).Select(d => new RackItem
        {
            Key = d.Key, Name = d.Name, Ip = d.Ip, Model = d.Model, Kind = d.Kind, U = d.U, Rack = d.Rack, Height = d.Height, CatalogId = d.CatalogId, Virtual = d.Virtual, Retyped = d.Retyped,
            PortCount = d.Exact || d.HasCatalog ? 0 : oldItems.FirstOrDefault(o => d.Is(o.Key))?.PortCount ?? 0,
        }).ToList();
        foreach (var it in _layout.Items)
            if (_portOverrides.TryGetValue(it.Key, out var n) && !DeviceCatalog.All.Any(m => m.Id == it.CatalogId)) it.PortCount = n;
        _layout.Cables = Cables.Concat(_hiddenCables).Select(c => new CableRecord
        {
            FromDevice = c.FromDevice, FromPort = c.FromPort, ToDevice = c.ToDevice, ToPort = c.ToPort,
            Color = c.ColorIndex, BendX = Math.Round(c.BendX, 1), BendY = Math.Round(c.BendY, 1),
            Info = c.Info.IsEmpty ? null : c.Info.Clone(),
        }).ToList();
    }

    private readonly Dictionary<string, int> _portOverrides = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Canvas changed positions / cables / heights.</summary>
    public void OnRackLayoutChanged()
    {
        EnsureMgmtAddresses();
        Save();
        RefreshSuggested();
        RefreshPlan(false);
    }

    partial void OnRackUnitsChanged(int value)
    {
        if (_loadingLayout) return;
        int need = Placed.Count == 0 ? 1 : Placed.Max(d => d.U + d.EffectiveHeight);   // per rack: U is counted inside each rack
        if (value < need) { Status = $"The rack needs at least {need}U for the devices in it. Move or remove devices first."; Dispatcher.UIThread.Post(() => RackUnits = Math.Max(need, RackSizes.FirstOrDefault(s => s >= need, need))); return; }
        Save();
        RefreshSuggested();
    }

    partial void OnShowSuggestedChanged(bool value)
    {
        if (_loadingLayout) return;
        Save();
        RefreshSuggested();
    }

    /// <summary>Drop from the list (or the Add button): place the device at the closest free unit to <paramref name="u"/>.</summary>
    public void PlaceDevice(string key, int u, int rack = 0)
    {
        if (key.StartsWith(CatalogDragPrefix)) { AddCatalogModel(key[CatalogDragPrefix.Length..], u, rack); return; }
        var already = Placed.FirstOrDefault(d => d.Is(key));
        if (already is not null)
        {
            int nu = RackPlacement.Nearest(Placed, RackUnits, u, already.EffectiveHeight, already, rack);
            if (nu >= 0) { already.U = nu; already.Rack = rack; }
            SnapIfAuto();
            SelectedDevice = already;
            OnRackLayoutChanged();
            return;
        }
        var cand = _allCandidates.FirstOrDefault(c => c.Key == key);
        if (HiddenVirtualText(key, cand?.Ip ?? "", cand?.Mac ?? "", cand?.Kind ?? "", cand?.DisplayName ?? key) is { } virt) { Status = virt; return; }
        RackDevice dev;
        if (cand?.Populated is { } pop && !Placed.Contains(pop)) dev = pop;
        else if (FindPopulated(key, cand?.Ip ?? "", cand?.Name ?? "") is { } fp && !Placed.Contains(fp)) dev = fp;
        else
        {
            dev = new RackDevice
            {
                Name = cand?.DisplayName ?? key, Ip = cand?.Ip ?? "", Model = cand?.Model ?? "", Kind = cand?.Kind ?? "switch",
            };
            RackDevice.DefaultPorts(dev);
        }
        if (cand is not null) dev.Virtual = cand.Virtual;
        // picked by hand: it stays, recognised or not
        _hidden.RemoveAll(d => d.Is(key));
        if (dev.Ports.Count == 0) RackDevice.DefaultPorts(dev);
        dev.Height = 0;
        dev.Rack = rack;
        int at = FindSlot(dev, u, rack);
        if (at < 0) { Status = $"No free {dev.EffectiveHeight}U slot left. Make the racks taller (size box above the rack), add a rack, or remove a device."; return; }
        dev.U = at;
        if (Unrecognised(dev)) _layout.KeptUnknown.Add(dev.Key);
        Placed.Add(dev);
        SnapIfAuto();
        SelectedDevice = dev;
        SelectedPort = null;
        OnRackLayoutChanged();
        Status = $"Added {dev.Name} at U{dev.U + 1}. Drag from one of its ports to another device's port to draw a cable.";
    }

    public const string CatalogDragPrefix = "catalog:";

    /// <summary>Puts a planned device of a catalog model into the rack (closest free slot to <paramref name="u"/>).</summary>
    /// <summary>Nearest free slot in the wanted rack, else in the other racks (sets dev.Rack).</summary>
    private int FindSlot(RackDevice dev, int u, int rack)
    {
        int n = Math.Max(1, RackNames.Count);
        rack = Math.Clamp(rack, 0, n - 1);
        for (int k = 0; k < n; k++)
        {
            int r = (rack + k) % n;
            dev.Rack = r;
            int at = RackPlacement.Nearest(Placed, RackUnits, k == 0 ? u : 0, dev.EffectiveHeight, dev, r);
            if (at >= 0) return at;
        }
        dev.Rack = rack;
        return -1;
    }

    public void AddCatalogModel(string id, int u = 0, int rack = 0)
    {
        var m = DeviceCatalog.Get(id);
        if (m is null) return;
        if (Site.Length == 0) { Status = "Open or run a scan first: the rack is saved per site."; return; }
        var baseName = m.Vendor == "Generic" ? m.Model : m.Model.Replace("Catalyst ", "");
        var name = baseName;
        for (int k = 2; Placed.Any(d => d.Name.Equals(name, StringComparison.OrdinalIgnoreCase)); k++) name = $"{baseName} #{k}";
        var dev = new RackDevice { PlanId = Guid.NewGuid().ToString("N")[..8], Name = name, Model = m.Title, Kind = m.Kind };
        DeviceCatalog.Apply(dev, m);
        dev.Rack = rack;
        if (m.Kind == "isp") Plan.Dev(dev.Key).Isp = IspPlan.DefaultFor(m.Model);
        int at = FindSlot(dev, u, rack);
        if (at < 0) { Status = $"No free {dev.EffectiveHeight}U slot left for {m.Model}. Make the racks taller, add a rack (+ Rack), or remove a device."; return; }
        dev.U = at;
        Placed.Add(dev);
        SnapIfAuto();
        SelectedDevice = dev;
        SelectedPort = null;
        OnRackLayoutChanged();
        Status = $"Added {m.Title} ({m.Summary}) at U{dev.U + 1}. Right-click it to rename it or change the model.";
    }

    /// <summary>Right-click → Set model: give a device the exact faceplate of a catalog model ("-" = back to the scanned ports).</summary>
    public void SetCatalogModel(RackDevice d, string id)
    {
        if (d.Exact) return;
        _portOverrides.Remove(d.Key);
        if (id == "-")
        {
            d.CatalogId = "-";
            Save();
            LoadSockets();   // rebuild the scanned faceplate from scratch
            Status = $"{d.Name} shows the ports found by the scan again.";
            return;
        }
        var m = DeviceCatalog.Get(id);
        if (m is null) return;
        if (d.Planned) d.Model = m.Title;
        DeviceCatalog.Apply(d, m, setHeight: true);
        if (!RackPlacement.IsFree(Placed, RackUnits, d.U, d.EffectiveHeight, d))
        {
            int nu = RackPlacement.Nearest(Placed, RackUnits, d.U, d.EffectiveHeight, d);
            if (nu >= 0) d.U = nu; else d.Height = 1;
        }
        var names = new HashSet<string>(d.Ports.Select(p => p.Name), StringComparer.OrdinalIgnoreCase);
        foreach (var c in Cables.Where(c => (d.Is(c.FromDevice) && !names.Contains(c.FromPort)) || (d.Is(c.ToDevice) && !names.Contains(c.ToPort))).ToList())
            Cables.Remove(c);
        if (SelectedDevice == d) SelectedPort = null;
        SnapIfAuto();
        OnRackLayoutChanged();
        Status = $"{d.Name} is now a {m.Title}: {m.Summary}.";
    }

    public void RenameDevice(RackDevice d, string name)
    {
        if (!d.Planned) return;
        d.Name = name;
        RackDevice.Stamp(d);
        OnRackLayoutChanged();
    }

    // ------------------------------------------------------------------ model catalog tab

    public ObservableCollection<CatalogModel> CatalogModels { get; } = new();
    public ObservableCollection<VendorChip> CatalogVendors { get; } = new();
    [ObservableProperty] private string _catalogVendor = "All";
    [ObservableProperty] private string _catalogFilter = "";
    [ObservableProperty] private string _catalogText = "";
    public string[] CatalogTypes { get; } = new[] { "All types" }.Concat(DeviceCatalog.Types.Select(t => t.label)).ToArray();
    [ObservableProperty] private string _catalogType = "All types";
    partial void OnCatalogTypeChanged(string value) => FilterCatalog();

    partial void OnCatalogVendorChanged(string value) { foreach (var c in CatalogVendors) c.IsSelected = c.Name == value; FilterCatalog(); }
    partial void OnCatalogFilterChanged(string value) => FilterCatalog();

    private void BuildCatalog()
    {
        CatalogVendors.Clear();
        CatalogVendors.Add(new VendorChip("All", DeviceCatalog.All.Count, this) { IsSelected = CatalogVendor == "All" });
        foreach (var v in DeviceCatalog.Vendors)
            CatalogVendors.Add(new VendorChip(v, DeviceCatalog.All.Count(m => m.Vendor == v), this) { IsSelected = CatalogVendor == v });
        FilterCatalog();
    }

    private void FilterCatalog()
    {
        CatalogModels.Clear();
        var q = (CatalogFilter ?? "").Trim().ToLowerInvariant();
        foreach (var m in DeviceCatalog.All)
        {
            if (CatalogVendor != "All" && m.Vendor != CatalogVendor) continue;
            if (CatalogType != "All types" && DeviceCatalog.Types.FirstOrDefault(t => t.label == CatalogType).kind != m.MenuType) continue;
            if (q.Length > 0 && !$"{m.Vendor} {m.Model} {m.KindLabel} {m.Summary} {m.Note} {string.Join(' ', m.Aliases)}".ToLowerInvariant().Contains(q)) continue;
            CatalogModels.Add(m);
        }
        CatalogText = CatalogModels.Count == DeviceCatalog.All.Count ? $"{CatalogModels.Count} models" : $"{CatalogModels.Count} of {DeviceCatalog.All.Count}";
    }

    [RelayCommand]
    private void AddCatalog(CatalogModel? m)
    {
        if (m is not null) AddCatalogModel(m.Id, 0);
    }

    public void RemoveFromRack(RackDevice d)
    {
        Placed.Remove(d);
        d.U = -1;
        foreach (var c in Cables.Where(c => d.Is(c.FromDevice) || d.Is(c.ToDevice)).ToList()) Cables.Remove(c);
        _layout.KeptUnknown.RemoveAll(k => d.Is(k));
        if (SelectedDevice == d) { SelectedDevice = null; SelectedPort = null; }
        SnapIfAuto();
        OnRackLayoutChanged();
    }

    public void HideSuggestion(RackCable s)
    {
        if (!_layout.HiddenSuggestions.Contains(s.Id)) _layout.HiddenSuggestions.Add(s.Id);
        OnRackLayoutChanged();
    }

    public void ChangePortCount(RackDevice d, int n)
    {
        if (d.Exact) return;
        SetPortCount(d, n);
        _portOverrides[d.Key] = n;
        var names = new HashSet<string>(d.Ports.Select(p => p.Name), StringComparer.OrdinalIgnoreCase);
        foreach (var c in Cables.Where(c => (d.Is(c.FromDevice) && !names.Contains(c.FromPort)) || (d.Is(c.ToDevice) && !names.Contains(c.ToPort))).ToList())
            Cables.Remove(c);
        OnRackLayoutChanged();
    }

    /// <summary>Resize a hand-made faceplate, keeping what is known about ports that stay.</summary>
    private static void SetPortCount(RackDevice d, int n)
    {
        var old = d.Ports.ToList();
        var prefix = old.Select(p => System.Text.RegularExpressions.Regex.Match(p.Name, @"^(.*?)\d+$")).Where(m => m.Success)
                        .GroupBy(m => m.Groups[1].Value).OrderByDescending(g => g.Count()).FirstOrDefault()?.Key;
        if (prefix is null) { RackDevice.DefaultPorts(d, n); prefix = ""; }
        else
        {
            d.Ports.Clear();
            for (int i = 1; i <= n; i++)
                d.Ports.Add(old.FirstOrDefault(p => p.Name.Equals(prefix + i, StringComparison.OrdinalIgnoreCase)) ?? new RackPort { Name = prefix + i });
            // ports with learned devices that don't follow the numbering (e.g. "LAN") stay
            foreach (var p in old.Where(p => p.Devices.Count > 0 && !d.Ports.Contains(p))) d.Ports.Add(p);
        }
    }

    [RelayCommand]
    private void AcceptSuggested()
    {
        int added = 0;
        foreach (var s in Suggested.Where(s => s.ToPort.Length > 0).ToList())
        {
            if (Cables.Any(c => Placed.Any(d => (d.Is(s.FromDevice) && c.Touches(d, s.FromPort)) || (d.Is(s.ToDevice) && c.Touches(d, s.ToPort))))) continue;
            Cables.Add(new RackCable { FromDevice = s.FromDevice, FromPort = s.FromPort, ToDevice = s.ToDevice, ToPort = s.ToPort, Manual = true, ColorIndex = Cables.Count });
            added++;
        }
        OnRackLayoutChanged();
        Status = added == 0 ? "No suggested cable has both ports known. Draw cables by dragging from one port to another."
                            : $"Kept {added} suggested cable{(added == 1 ? "" : "s")}.";
    }

    [RelayCommand]
    private void ClearCables()
    {
        if (Cables.Count == 0) return;
        var kept = BackupDocumentedCables();
        Cables.Clear();
        _hiddenCables.Clear();
        OnRackLayoutChanged();
        Status = "All cables removed from the rack." + kept;
    }

    [RelayCommand]
    private void ClearRack()
    {
        var kept = BackupDocumentedCables();
        foreach (var d in Placed) d.U = -1;
        Placed.Clear();
        Cables.Clear();
        _hidden.Clear();
        _hiddenCables.Clear();
        SelectedDevice = null; SelectedPort = null;
        OnRackLayoutChanged();
        Status = "Rack emptied. Drag devices back in from the Rack devices list." + kept;
    }

    // ------------------------------------------------------------------ rack device list (drag source)

    private readonly List<RackCandidate> _allCandidates = new();
    public ObservableCollection<RackCandidate> Candidates { get; } = new();
    public ObservableCollection<CategoryChip> Categories { get; } = new();
    [ObservableProperty] private string _candidateFilter = "";
    [ObservableProperty] private string _category = "All";
    [ObservableProperty] private string _candidatesText = "";
    [ObservableProperty] private bool _hideInRack;

    public static readonly string[] CategoryNames = { "All", "Router", "Switch", "AP", "Firewall", "NAS", "Server", "Camera", "Phone", "VM", "Other", "Unknown" };

    partial void OnCandidateFilterChanged(string value) => FilterCandidates();
    partial void OnHideInRackChanged(bool value) => FilterCandidates();
    partial void OnCategoryChanged(string value) { foreach (var c in Categories) c.IsSelected = c.Name == value; FilterCandidates(); }

    /// <summary>Local LAN subnets from the scan, so the list never offers WAN-side / ISP hosts.</summary>
    private List<(uint net, uint mask)> LocalNets()
    {
        var nets = new List<(uint, uint)>();
        void Add(string cidr)
        {
            var parts = (cidr ?? "").Split('/');
            if (parts.Length != 2 || !System.Net.IPAddress.TryParse(parts[0], out var ip) || !int.TryParse(parts[1], out var bits) || bits < 8 || bits > 32) return;
            if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return;
            uint mask = bits == 32 ? 0xFFFFFFFF : ~(0xFFFFFFFFu >> bits);
            nets.Add((Ip4(parts[0]) & mask, mask));
        }
        if (_scan is null) return nets;
        foreach (var s in _scan.Subnets) Add(s);
        foreach (var h in _scan.Hosts.Where(h => !h.IsVpnPeer && h.Subnet.Length > 0)) Add(h.Subnet);
        return nets.Distinct().ToList();
    }

    private static uint Ip4(string s)
    {
        var p = s.Split('.');
        if (p.Length != 4) return 0;
        uint v = 0;
        foreach (var x in p) { if (!byte.TryParse(x, out var b)) return 0; v = (v << 8) | b; }
        return v;
    }

    private static bool InNets(string ip, List<(uint net, uint mask)> nets)
    {
        if (nets.Count == 0) return true;
        var v = Ip4(ip);
        return v != 0 && nets.Any(n => (v & n.mask) == n.net);
    }

    private static bool LooksWan(RackPort p) =>
        $"{p.Name} {p.DefaultName} {p.Comment}".Contains("wan", StringComparison.OrdinalIgnoreCase) ||
        p.Name.Contains("pppoe", StringComparison.OrdinalIgnoreCase) || p.Name.Contains("lte", StringComparison.OrdinalIgnoreCase);

    private void BuildCandidates()
    {
        _allCandidates.Clear();
        StampVirtual();
        var virtualSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var nets = LocalNets();
        var byKey = new Dictionary<string, RackCandidate>(StringComparer.OrdinalIgnoreCase);
        void Add(RackCandidate c)
        {
            if (c.Key.Length == 0 || byKey.ContainsKey(c.Key)) return;
            if (c.Ip.Length > 0 && byKey.Values.Any(x => x.Ip == c.Ip)) return;
            if (c.Virtual.Length > 0)
            {
                virtualSeen.Add(c.Key);
                if (!ShowVirtual && !InUseRouter(c.Kind, c.Ip, c.Populated)) return;
            }
            byKey[c.Key] = c;
        }

        // 1. devices Populate built (port data from MikroTik / SNMP / LLDP)
        foreach (var d in Devices.Where(d => d.Kind != "printer"))
            Add(new RackCandidate
            {
                Key = d.Key, Name = d.Name, Ip = d.Ip, Model = d.Model, Kind = d.Kind, Populated = d, Virtual = d.Virtual,
                TypeLabel = RackDevice.CategoryOf(d.Kind),
                Source = d.VendorInfo.Length > 0 ? (RackDevice.IsMikrotik(d.Model) ? "MikroTik API" : "Vendor login") : d.Exact ? "MikroTik API" : "Populate",
            });

        // 2. scan hosts that belong in a rack (no PCs, phones, printers, IoT), LAN side only
        var scanByMac = new Dictionary<string, HostInfo>(StringComparer.OrdinalIgnoreCase);
        var scanByIp = new Dictionary<string, HostInfo>();
        if (_scan is not null)
            foreach (var h in _scan.Hosts)
            {
                if (h.Mac.Length > 0) scanByMac.TryAdd(h.Mac, h);
                if (h.Ip.Length > 0) scanByIp.TryAdd(h.Ip, h);
                if (h.IsVpnPeer || h.IsScanner || !InNets(h.Ip, nets)) continue;
                var virt = VirtualOf(h.Ip.Length > 0 ? h.Ip : h.DisplayName, h.Ip);
                var kind = RackDevice.RackKindOrNull(h) ?? (virt.Length > 0 ? "server" : null);
                if (kind is null) continue;
                Add(new RackCandidate
                {
                    Key = h.Ip.Length > 0 ? h.Ip : h.DisplayName, Name = h.Name, Ip = h.Ip, Mac = h.Mac,
                    Model = h.SnmpDescr is { Length: > 0 } sd ? sd : h.VendorModel, Kind = kind, Virtual = virt,
                    TypeLabel = h.TypeLabel.Length > 0 ? h.TypeLabel : RackDevice.CategoryOf(kind), Source = "scan",
                });
            }

        // 3. devices learned on switch/router ports (MikroTik bridge hosts, leases) that the scan didn't type
        foreach (var d in Devices)
            foreach (var p in d.Ports.Where(p => !LooksWan(p)))
                foreach (var x in p.Devices)
                {
                    if (x.Ip.Length == 0 || !InNets(x.Ip, nets)) continue;
                    var h = (x.Mac.Length > 0 && scanByMac.TryGetValue(x.Mac, out var hm)) ? hm : scanByIp.GetValueOrDefault(x.Ip);
                    if (h is { IsScanner: true } or { IsVpnPeer: true }) continue;
                    var virt = VirtualOf(x.Ip, x.Ip);
                    var kind = (h is not null ? RackDevice.RackKindOrNull(h) : RackDevice.RackKindOrNull("", x.Vendor)) ?? (virt.Length > 0 ? "server" : null);
                    if (kind is null) continue;
                    Add(new RackCandidate
                    {
                        Key = x.Ip, Name = x.Name, Ip = x.Ip, Mac = x.Mac, Model = x.Vendor, Kind = kind, Virtual = virt,
                        TypeLabel = x.Type.Length > 0 ? x.Type : RackDevice.CategoryOf(kind), Source = $"{d.Name} {p.Name}",
                    });
                }

        _allCandidates.AddRange(byKey.Values.OrderBy(c => KindOrder(c.Kind)).ThenBy(c => RackDevice.NaturalKey(c.Ip)).ThenBy(c => c.DisplayName));
        foreach (var c in _allCandidates) c.InRack = Placed.Any(d => d.Is(c.Key) || (c.Ip.Length > 0 && d.Ip == c.Ip));

        foreach (var d in _hidden.Where(d => d.Virtual.Length > 0)) virtualSeen.Add(d.Key);
        RefreshVirtualText(virtualSeen.Count);

        Categories.Clear();
        foreach (var name in CategoryNames)
        {
            int n = name == "All" ? _allCandidates.Count : _allCandidates.Count(c => c.Category == name);
            if (name != "All" && n == 0 && name is "Firewall" or "Camera" or "Phone" or "Other" or "VM" or "Unknown") continue;
            Categories.Add(new CategoryChip(name, n, this) { IsSelected = name == Category });
        }
        if (!Categories.Any(c => c.Name == Category)) Category = "All";
        RefreshUnknown();
        FilterCandidates();
    }

    private void FilterCandidates()
    {
        Candidates.Clear();
        var q = (CandidateFilter ?? "").Trim().ToLowerInvariant();
        foreach (var c in _allCandidates)
        {
            if (Category != "All" && c.Category != Category) continue;
            if (HideInRack && c.InRack) continue;
            if (q.Length > 0 && !$"{c.Name} {c.Ip} {c.Mac} {c.Model} {c.TypeLabel} {c.Category}".ToLowerInvariant().Contains(q)) continue;
            Candidates.Add(c);
        }
        CandidatesText = _allCandidates.Count == 0 ? "" : Candidates.Count == _allCandidates.Count ? $"{_allCandidates.Count} devices" : $"{Candidates.Count} of {_allCandidates.Count}";
    }

    [RelayCommand]
    private void AddCandidate(RackCandidate? c)
    {
        if (c is null) return;
        if (c.InRack) { var d = Placed.FirstOrDefault(x => x.Is(c.Key) || (c.Ip.Length > 0 && x.Ip == c.Ip)); if (d is not null) RemoveFromRack(d); return; }
        PlaceDevice(c.Key, 0);   // first free slot from the top
    }

    /// <summary>From the Discover page: puts a device that announced itself into this site's rack. Returns what happened, for the page to show.</summary>
    public string AddDiscovered(Services.Discovery.DiscoveredDevice d, string kind, string name)
    {
        if (Site.Length == 0) return "Pick or add a site first (Sites page), so the device goes into the right rack.";
        if (VendorService.LocalToolBlock(Site, "Discover") is { } block) return block;
        if (Placed.FirstOrDefault(x => x.Is(d.Ip) || x.Ip == d.Ip) is { } there) return $"{there.Name} ({d.Ip}) is already in the rack of {Site}.";
        if (HiddenVirtualText(d.Ip, d.Ip, d.Mac, kind, name.Length > 0 ? name : d.Ip) is { } virt) return virt;
        var model = d.Model.Contains(d.Vendor, StringComparison.OrdinalIgnoreCase) ? d.Model : $"{d.Vendor} {d.Model}".Trim();
        if (!_allCandidates.Any(c => c.Key == d.Ip))
            _allCandidates.Add(new RackCandidate { Key = d.Ip, Name = name, Ip = d.Ip, Mac = d.Mac, Model = model, Kind = kind, TypeLabel = RackDevice.CategoryOf(kind), Source = "Discover" });
        PlaceDevice(d.Ip, 0);
        FilterCandidates();
        if (Placed.FirstOrDefault(x => x.Ip == d.Ip) is not { } dev) return Status;   // no free slot
        if (dev.CatalogId.Length == 0 && dev.Ports.All(p => p.Devices.Count == 0) && DeviceCatalog.Match(model) is { } cm)
        {
            DeviceCatalog.Apply(dev, cm, setHeight: false);
            OnRackLayoutChanged();
        }
        return $"Added {dev.Name} ({d.Ip}) to the rack of {Site}.";
    }

    public void AddDeviceToRack(PortDevice pd)
    {
        if (pd.Ip.Length == 0 && pd.Name.Length == 0) return;
        var key = pd.Ip.Length > 0 ? pd.Ip : pd.Name;
        if (HiddenVirtualText(key, pd.Ip, pd.Mac, "server", pd.DisplayName) is { } virt) { Status = virt; return; }
        if (!_allCandidates.Any(c => c.Key == key))
        {
            var host = _scan?.Hosts.FirstOrDefault(h => h.Ip == pd.Ip);
            var kind = host is not null ? RackDevice.RackKindOrNull(host) ?? RackDevice.RackKindOf(host) : RackDevice.RackKindOrNull("", pd.Vendor) ?? "server";
            _allCandidates.Add(new RackCandidate { Virtual = VirtualOf(key, pd.Ip), Key = key, Name = pd.Name, Ip = pd.Ip, Mac = pd.Mac, Model = pd.Vendor, Kind = kind, TypeLabel = pd.Type, Source = $"{pd.Switch} {pd.Port}" });
        }
        PlaceDevice(key, 0);
        FilterCandidates();
    }

    partial void OnPortFilterChanged(string value) => RefreshPortDevices();
    [ObservableProperty] private bool _hideWan = true;
    partial void OnHideWanChanged(bool value) => RefreshPortDevices();

    private void RefreshPortDevices()
    {
        PortDevices.Clear();
        var q = (PortFilter ?? "").Trim().ToLowerInvariant();
        int total = 0;
        var nets = HideWan ? LocalNets() : new List<(uint, uint)>();
        int wan = 0;
        foreach (var d in Devices)
            foreach (var p in d.Ports)
                foreach (var x in p.Devices)
                {
                    if (HideWan && (LooksWan(p) || (x.Ip.Length > 0 && !InNets(x.Ip, nets)))) { wan++; continue; }
                    total++;
                    if (q.Length == 0 || $"{x.Switch} {x.Port} {x.Socket} {x.Name} {x.Ip} {x.Mac} {x.Vendor} {x.Type} {x.Vlan}".ToLowerInvariant().Contains(q))
                        PortDevices.Add(x);
                }
        PortDevicesText = (total == 0 ? "" : q.Length == 0 ? $"{total} devices" : $"{PortDevices.Count} of {total}") +
                          (wan > 0 ? $"  ({wan} WAN-side hidden)" : "");
    }

    [RelayCommand]
    private async Task PopulateAsync()
    {
        if (Site.Length == 0) { Status = "Run or open a scan first."; return; }
        var rows = SocketRow.Load(Path.Combine(AppState.Sites.SiteFolder(Site), "netrecon_ports.csv"));
        var host = MtHost.Trim();
        if (host.Length == 0 && !VendorService.IsRemote(Site))
            host = Devices.FirstOrDefault(d => RackDevice.IsMikrotik(d.Model + " " + d.Name) && d.Ip.Length > 0)?.Ip ?? "";
        if (host.Length > 0) MtHost = host;
        if (MtPass.Length > 0 && OtherSiteOf(host) is { } owner) { Status = OtherSiteText(host, owner); return; }
        var site = Site;

        // Always start with credential-free population from scan data
        var list = RackDevice.PopulateFromScan(_scan, rows);

        // Off site there is one way in, the login over the internet
        if (host.Length > 0 && MtPass.Length > 0 && RemoteNow) { await ReadRouterConfigAsync(); BottomTab = 0; return; }

        // If MikroTik credentials are provided, enrich with API data
        if (host.Length > 0 && MtPass.Length > 0)
        {
            if (_mtLoginFailed && MtPass.Length == 0) { Status = "Enter the MikroTik password first (the last login failed)."; return; }
            if (!await EnsureService()) return;
            AppState.Settings.MikrotikUser = MtUser;
            AppState.Settings.MikrotikApiPort = (int)MtPort;
            await Run($"Reading ports, bridge hosts, ARP and leases from {host}…", async () =>
            {
                var j = await _rack.MikrotikQueryAsync(host, (int)MtPort, MtUser, MtPass);
                if (j["ok"]?.GetValue<bool>() != true)
                {
                    Status = j["error"]?.ToString() ?? "MikroTik read failed";
                    _mtLoginFailed = Status.StartsWith("login failed");
                    if (_mtLoginFailed) { MtPass = ""; Status += "  Check user/password and try again; nothing is retried automatically."; }
                    // Still show the credential-free results
                    SetDevices(list);
                    BottomTab = 0;
                    return;
                }
                _mtLoginFailed = false;
                j["_host"] = host;
                if (!AppState.SameSite(site, Site)) { Status = $"The site was changed to {Site} while {host} was being read, so the result was not used."; return; }
                var before = ReadMtCache();
                var beforeTime = before is null ? default : File.GetLastWriteTime(MtCachePath);
                try { File.WriteAllText(MtCachePath, j.ToJsonString()); } catch { }
                AppState.Changes.OnMikrotikRead(site, before, beforeTime, j);
                _firmware = FirmwareService.Build(Site, _scan);
                var dev = RackDevice.ApplyMikrotik(list, j, host, _scan);
                SetDevices(list);
                BottomTab = 0;
                int n = dev.Ports.Sum(p => p.Devices.Count);
                int named = dev.Ports.Sum(p => p.Devices.Count(x => x.Name.Length > 0 || x.Ip.Length > 0));
                // Show diagnostic info about bridge/switch host resolution
                var diag = j["_diag"] as JsonObject;
                var diagText = diag is not null ? $" [bridge hosts: {diag["bridge_hosts"]}, on-bridge: {diag["bridge_on_bridge"]}, switch FDB: {diag["switch_hosts"]}]" : "";
                Status = $"{dev.Name}: {dev.Ports.Count} ports, {n} devices on ports ({named} with name or IP).{diagText} Hover a port for details, right-click to copy.";
            });
            return;
        }

        // No credentials: show scan-based results
        SetDevices(list);
        BottomTab = 0;
        int total = list.Sum(d => d.Ports.Sum(p => p.Devices.Count));
        int infra = list.Count(d => d.Kind is "router" or "firewall" or "switch" or "ap");
        Status = $"Populated {total} devices on {infra} network device(s) from scan data (no login needed)." +
                 (host.Length > 0 ? $" For port-level detail, enter {host}'s password below and press Populate again." : "");
    }

    [RelayCommand]
    private void ExportPortDevices()
    {
        if (Site.Length == 0 || PortDevices.Count == 0) { Status = "Nothing to export yet. Press Populate first."; return; }
        var path = Path.Combine(AppState.Sites.SiteFolder(Site), "netrecon_port_devices.csv");
        try
        {
            File.WriteAllLines(path, new[] { PortDevice.CsvHeader }.Concat(PortDevices.Select(d => d.CsvLine)), new System.Text.UTF8Encoding(true));
            Status = $"Saved {PortDevices.Count} rows to {path}";
            OpenPath(path);
        }
        catch (Exception e) { Status = e.Message; }
    }

    [RelayCommand]
    private void CopyPortDevices() => Clip.Set(string.Join("\n", new[] { PortDevice.CsvHeader.Replace(';', '\t') }.Concat(PortDevices.Select(d => d.CsvLine.Replace(';', '\t')))));

    public void SelectPortDevice(PortDevice? x)
    {
        if (x is null) return;
        var dev = Devices.FirstOrDefault(d => d.Name == x.Switch);
        if (dev is null) return;
        SelectedDevice = dev;
        SelectedPort = dev.FindPort(x.Port);
    }

    [RelayCommand]
    private async Task StartServiceAsync()
    {
        if (Site.Length == 0) { Status = "Run or open a scan first (the site name decides where the socket map is saved)."; return; }
        await Run("Starting port tools…", async () =>
        {
            await _rack.StartAsync(Site, _scan?.Folder);
            ServiceRunning = true;
            var st = await _rack.GetStateAsync();
            var caps = st["caps"] as JsonObject;
            var ad = caps?["adapter"] as JsonObject;
            AdapterText = ad is null ? "no wired adapter with link" : $"{ad["name"]}  ·  {ad["speed"]}  ·  {(string.IsNullOrEmpty(ad["ip"]?.ToString()) ? "no IP" : ad["ip"])}{(ad["wifi"]?.GetValue<bool>() == true ? "  · Wi-Fi (no LLDP over Wi-Fi)" : "")}";
            Npcap = caps?["npcap"]?.GetValue<bool>() == true;
            Status = $"Ready on {AdapterText}" + (caps?["admin"]?.GetValue<bool>() == true ? "  ·  admin" : "");
        });
    }

    [RelayCommand]
    private async Task StopServiceAsync() { await _rack.StopAsync(); ServiceRunning = false; Status = "Port tools stopped."; }

    [RelayCommand]
    private void OpenRackEditor() { if (_rack.IsRunning) OpenPath(_rack.BrowserUrl); }

    [RelayCommand]
    private async Task IdentifyAsync()
    {
        if (VendorService.LocalToolBlock(Site, "Identify socket") is { } block) { Status = block; return; }
        if (!await EnsureService()) return;
        await Run($"Listening for LLDP / CDP (max {ListenSeconds:0}s)…", async () =>
        {
            var max = Math.Max(1, (double)ListenSeconds);
            var step = Progress.Begin();
            var clock = System.Diagnostics.Stopwatch.StartNew();
            JsonObject j;
            await using (new System.Threading.Timer(_ => step(new(clock.Elapsed.TotalSeconds / max)), null, 0, 250))
                j = await _rack.IdentifyAsync((int)max);
            if (j["ok"]?.GetValue<bool>() != true) { Status = j["error"]?.ToString() ?? "identify failed"; return; }
            Results.Clear();
            foreach (var n in (j["neighbors"] as JsonArray ?? new JsonArray()).OfType<JsonObject>())
            {
                var nr = new IdentifyResult(S(n, "proto"), S(n, "sw"), RackDevice.NormPort(S(n, "port")), S(n, "port_desc"), S(n, "vlan"), S(n, "voice"), S(n, "model"), S(n, "mgmt"), S(n, "chassis"), S(n, "caps"));
                // LLDP + CDP from the same switch describe the same port: show it once, fill gaps from the second
                var dup = Results.FirstOrDefault(x => x.Port.Equals(nr.Port, StringComparison.OrdinalIgnoreCase) &&
                                                      (x.Switch.Equals(nr.Switch, StringComparison.OrdinalIgnoreCase) || x.Mgmt.Split(',')[0].Trim() == nr.Mgmt.Split(',')[0].Trim()));
                if (dup is null) { Results.Add(nr); continue; }
                var i = Results.IndexOf(dup);
                Results[i] = dup with
                {
                    Proto = dup.Proto + " + " + nr.Proto, Vlan = dup.Vlan.Length > 0 ? dup.Vlan : nr.Vlan, Voice = dup.Voice.Length > 0 ? dup.Voice : nr.Voice,
                    Model = dup.Model.Length >= nr.Model.Length ? dup.Model : nr.Model, Mgmt = dup.Mgmt.Length > 0 ? dup.Mgmt : nr.Mgmt,
                    PortDesc = dup.PortDesc.Length > 0 ? dup.PortDesc : nr.PortDesc,
                };
            }
            HasResult = Results.Count > 0;
            var after = j["answered_after"]?.GetValue<double>() ?? -1;
            if (Results.Count == 0)
            {
                Status = $"No LLDP/CDP received in {j["listened"]?.GetValue<double>():0}s. Unmanaged switch, discovery disabled, or port down.";
                HighlightSwitch = HighlightPort = "";
                return;
            }
            var r = Results[0];
            Status = $"{r.Switch} port {r.Port}, VLAN {r.VlanText} (answered after {after:0}s). Enter the socket label and save.";
            if (string.IsNullOrEmpty(MtHost)) MtHost = r.Mgmt.Split(',')[0].Trim();
            MtIface = r.Port;
            var known = Devices.FirstOrDefault(d => d.Matches(r.Switch) || (d.Ip.Length > 0 && d.Ip == r.Mgmt.Split(',')[0].Trim()));
            if (known is null)
            {
                var nd = new RackDevice { Name = r.Switch, Ip = r.Mgmt.Split(',')[0].Trim(), Model = r.Model, Kind = RackDevice.IsMikrotik(r.Model) ? "router" : "switch", Ports = { new RackPort { Name = r.Port } } };
                RackDevice.FillGaps(nd);
                SetDevices(Devices.Append(nd).ToList());
            }
            else if (known.FindPort(r.Port) is null) { known.Ports.Add(new RackPort { Name = r.Port }); RackDevice.FillGaps(known); SetDevices(Devices.ToList()); }
            StartBlink(known?.Name ?? r.Switch, r.Port);
            return;
        });
    }

    [RelayCommand]
    private async Task SaveLabelAsync() => await SaveLabel(false);

    [RelayCommand]
    private async Task SaveAndNextAsync() => await SaveLabel(true);

    private async Task SaveLabel(bool next)
    {
        if (Label.Trim().Length == 0) { Status = "Type the socket label first (e.g. \"Ured 3 - A\" or \"PP1-14\")."; return; }
        if (!await EnsureService()) return;
        await Run("Saving…", async () =>
        {
            var j = await _rack.LabelAsync(Label.Trim());
            if (j["ok"]?.GetValue<bool>() != true) { Status = j["error"]?.ToString() ?? "save failed"; return; }
            Status = $"Saved \"{Label.Trim()}\" to netrecon_ports.csv.";
            Label = "";
            LoadSockets();
        });
        if (next)
        {
            Status += " Plug into the next socket…";
            await Task.Delay(1500);
            await IdentifyAsync();
        }
    }

    [RelayCommand]
    private async Task BlinkActivityAsync()
    {
        if (VendorService.LocalToolBlock(Site, "Blinking with this PC's network card") is { } block) { Status = block; return; }
        if (!await EnsureService()) return;
        await Run($"Blinking (activity pattern, {BlinkSeconds:0}s)…", async () => Report(await _rack.BlinkActivityAsync((int)BlinkSeconds)));
    }

    [RelayCommand]
    private async Task BlinkFlapAsync()
    {
        if (VendorService.LocalToolBlock(Site, "Link flap") is { } block) { Status = block; return; }
        if (!await EnsureService()) return;
        await Run($"Link flap ×{FlapCycles:0} (laptop goes offline briefly)…", async () => Report(await _rack.BlinkFlapAsync((int)FlapCycles)));
    }

    [RelayCommand]
    private async Task BlinkMikrotikAsync()
    {
        if (!await EnsureService()) return;
        if (string.IsNullOrWhiteSpace(MtHost) || string.IsNullOrWhiteSpace(MtIface)) { Status = "MikroTik host and interface are needed."; return; }
        AppState.Settings.MikrotikUser = MtUser;
        AppState.Settings.MikrotikApiPort = (int)MtPort;
        if (string.IsNullOrEmpty(MtPass) && _mtLoginFailed) { Status = "Enter the MikroTik password first (the last login failed)."; return; }
        await Run($"MikroTik: blinking {MtIface} on {MtHost}…", async () =>
        {
            var j = await _rack.BlinkMikrotikAsync(MtHost.Trim(), (int)MtPort, MtUser, MtPass, MtIface.Trim(), (int)BlinkSeconds);
            Report(j);
            // one attempt per click, never retried: on a login failure clear the password so the next try needs new input
            _mtLoginFailed = j["ok"]?.GetValue<bool>() != true && (j["error"]?.ToString() ?? "").StartsWith("login failed");
            if (_mtLoginFailed) { MtPass = ""; Status += "  Check user/password and try again; nothing is retried automatically."; }
        });
    }

    [RelayCommand]
    private void OpenCsv()
    {
        var p = Path.Combine(AppState.Sites.SiteFolder(Site), "netrecon_ports.csv");
        OpenPath(File.Exists(p) ? p : AppState.Sites.SiteFolder(Site));
    }

    [RelayCommand]
    private void RefreshSockets() => LoadSockets();

    partial void OnSelectedPortChanged(RackPort? value)
    {
        Avalonia.Threading.Dispatcher.UIThread.Post(RefreshPortInfo);
        SelectedPortDevices.Clear();
        LoadPortEditor();
        if (value is null || SelectedDevice is null) { SelectedPortText = "Click a port to see what's connected. Hover for details, right-click to copy."; return; }
        MtIface = value.Name;
        if (SelectedDevice.Ip.Length > 0 && !RemoteNow) MtHost = SelectedDevice.Ip;
        var head = $"{SelectedDevice.Name} {value.Name}" + (value.DefaultName.Length > 0 && value.DefaultName != value.Name ? $" ({value.DefaultName})" : "") +
                   (value.Comment.Length > 0 ? $"  ·  {value.Comment}" : "") + (value.Socket.Length > 0 ? $"  ·  socket \"{value.Socket}\"" : "") +
                   (value.Disabled ? "  ·  disabled" : value.Running == false ? "  ·  link down" : value.Running == true ? "  ·  link up" : "");
        SelectedPortText = value.Devices.Count == 0 ? head + "   ·   no devices learned on this port" :
            head + $"   ·   {value.Devices.Count} device{(value.Devices.Count == 1 ? "" : "s")}{(value.Uplink ? " (probably an uplink to another switch/AP)" : "")}";
        foreach (var x in value.Devices) SelectedPortDevices.Add(x);
        StartBlink(SelectedDevice.Name, value.Name, 4);
    }

    public void SelectSocket(SocketRow? r)
    {
        if (r is null) return;
        var dev = Devices.FirstOrDefault(d => d.Matches(r.Switch) || (r.MgmtIp.Length > 0 && d.Ip == r.MgmtIp));
        if (dev is null) return;
        SelectedDevice = dev;
        SelectedPort = dev.Ports.FirstOrDefault(p => p.Name.Equals(r.Port, StringComparison.OrdinalIgnoreCase));
    }

    private void StartBlink(string sw, string port, int seconds = 10)
    {
        HighlightSwitch = sw;
        HighlightPort = port;
        _blinkTimer?.Stop();
        var end = DateTime.Now.AddSeconds(seconds);
        _blinkTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(350) };
        _blinkTimer.Tick += (_, _) =>
        {
            BlinkPhase = !BlinkPhase;
            if (DateTime.Now > end) { _blinkTimer?.Stop(); BlinkPhase = true; }
        };
        _blinkTimer.Start();
    }

    private void Report(JsonObject j) =>
        Status = j["ok"]?.GetValue<bool>() == true ? (j["message"]?.ToString() ?? "done") : (j["error"]?.ToString() ?? "failed");

    private async Task<bool> EnsureService()
    {
        if (_rack.IsRunning) return true;
        await StartServiceAsync();
        return _rack.IsRunning;
    }

    private async Task Run(string text, Func<Task> action)
    {
        Busy = true;
        BusyText = text;
        Progress.Begin();
        try { await action(); }
        catch (Exception e) { Status = e.Message; }
        finally { Busy = false; BusyText = ""; Progress.End(); }
    }

    private static string S(JsonObject o, string k) => o[k]?.ToString() ?? "";
}

public sealed partial class CategoryChip : ObservableObject
{
    private readonly RackViewModel _vm;
    public CategoryChip(string name, int count, RackViewModel vm) { Name = name; Count = count; _vm = vm; }
    public string Name { get; }
    public int Count { get; }
    public string Text => $"{Name}  {Count}";
    [ObservableProperty] private bool _isSelected;
    [RelayCommand] private void Select() => _vm.Category = Name;
}

public sealed partial class VendorChip : ObservableObject
{
    private readonly RackViewModel _vm;
    public VendorChip(string name, int count, RackViewModel vm) { Name = name; Count = count; _vm = vm; }
    public string Name { get; }
    public int Count { get; }
    public string Text => $"{Name}  {Count}";
    [ObservableProperty] private bool _isSelected;
    [RelayCommand] private void Select() => _vm.CatalogVendor = Name;
}
