using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using Avalonia;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Controls;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed record MapFilter(string Key, string Label, IBrush Brush, string Count);

public sealed record MapLegend(string Glyph, string Label, int Count);

public sealed record MapArrange(string Key, string Label);

public sealed partial class MapConnection
{
    public string MyPort { get; init; } = "";
    public string Far { get; init; } = "";
    public string FarPort { get; init; } = "";
    public string FarIp { get; init; } = "";
    public string FarId { get; init; } = "";
    public string FarGlyph { get; init; } = "";
    public string Vlans { get; init; } = "";
    public string State { get; init; } = "";
    public string Speed { get; init; } = "";
    public bool IsUplink { get; init; }
    public IBrush StateBrush => Palette.Brush(State == "up" ? Palette.Green : State == "down" ? Palette.Red : Palette.Accent);
    public string MyPortText => MyPort.Length > 0 ? MyPort : "?";
    public string FarText => FarPort.Length > 0 ? $"{Far}  {FarPort}" : Far;
    public string Sub => string.Join("  ·  ", new[] { FarIp, Vlans.Length > 0 ? "VLAN " + Vlans : "", Speed, State == "inferred" ? "port not known" : "", IsUplink ? "uplink" : "" }.Where(s => s.Length > 0));
}

public partial class TopologyViewModel : ViewModelBase
{
    [ObservableProperty] private ScanData? _scan;
    [ObservableProperty] private bool _hasScan;
    [ObservableProperty] private string _selectedId = "";
    [ObservableProperty] private HostInfo? _selectedHost;
    [ObservableProperty] private string _selectedTitle = "Click a device";
    [ObservableProperty] private string _selectedDetail = Hint;
    private const string Hint = "Drag a device to move it (hold Shift to take along everything behind it) · scroll to zoom · drag the background to pan · right-click to copy. Positions are saved for this site.";
    [ObservableProperty] private string _stats = "";

    // physical map
    [ObservableProperty] private bool _physical = true;
    [ObservableProperty] private NetMap? _map;
    [ObservableProperty] private bool _showPorts = true;
    [ObservableProperty] private bool _showSpeeds = true;
    [ObservableProperty] private string _viewKey = "";
    public MapArrange[] Arrangements { get; } = { new("force", "Force-directed"), new("tree", "Tree (top-down)") };
    [ObservableProperty] private MapArrange? _arrange;
    /// <summary>Said when devices were moved by hand in this view, or when that could not be saved.</summary>
    [ObservableProperty] private string _layoutText = "";
    [ObservableProperty] private bool _arranged;
    [ObservableProperty] private string _exportText = "";
    [ObservableProperty] private bool _logicalEmpty;
    public ObservableCollection<MapLegend> Legend { get; } = new();
    [ObservableProperty] private int _fitVersion;
    [ObservableProperty] private int _redrawVersion;
    [ObservableProperty] private MapFilter? _filter;
    [ObservableProperty] private string _filterKey = "";
    public ObservableCollection<MapFilter> Filters { get; } = new();
    public ObservableCollection<MapConnection> Connections { get; } = new();

    // side panel
    [ObservableProperty] private string _selGlyph = "";
    [ObservableProperty] private string _selIp = "";
    [ObservableProperty] private string _selMac = "";
    [ObservableProperty] private string _selType = "";
    [ObservableProperty] private bool _hasSelection;
    [ObservableProperty] private List<RackDevice> _thisRack = new();
    [ObservableProperty] private string _thisRackName = "";
    [ObservableProperty] private string _thisRackPort = "";
    [ObservableProperty] private bool _hasThisRack;
    [ObservableProperty] private List<RackDevice> _upRack = new();
    [ObservableProperty] private string _upRackName = "";
    [ObservableProperty] private string _upRackPort = "";
    [ObservableProperty] private bool _hasUpRack;
    [ObservableProperty] private string _cableText = "";
    [ObservableProperty] private RackPort? _thisRackSelectedPort;
    [ObservableProperty] private RackDevice? _thisRackSelectedDevice;
    [ObservableProperty] private string _note = "";

    public TopologyViewModel()
    {
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => Load(s));
        AppState.PageRequested += (page, what, value) => Dispatcher.UIThread.Post(() =>
        {
            if (page == "topology" && what == "vlan") Filter = Filters.FirstOrDefault(f => f.Key == "vlan:" + value) ?? Filters.FirstOrDefault();
        });
        Load(AppState.CurrentScan);
    }

    // ---- arrangement: automatic, or as dragged by hand (saved per site) ------------------------------------------
    private MapLayoutFile _layout = new();
    private string _folder = "";
    private bool _loading;
    private Dictionary<string, Point> _before = new();
    private readonly List<(Dictionary<string, Point> spots, bool arranged)> _undo = new();

    private string LayoutKey => (Physical ? "cables" : "logical") + "/" + (Arrange?.Key ?? "force");
    private static Dictionary<string, Point> Spots(NetMap m) => m.Nodes.ToDictionary(n => n.Id, n => new Point(n.X, n.Y));

    partial void OnPhysicalChanged(bool value) => Rebuild();
    partial void OnArrangeChanged(MapArrange? value)
    {
        if (_loading || value is null) return;
        _layout.Arrange = value.Key;
        SaveLayout();
        Rebuild();
    }

    private void AutoArrange(NetMap m)
    {
        if (Arrange?.Key == "tree") m.Layout(); else ForceLayout.Run(m);
    }

    private void SaveLayout()
    {
        var error = _layout.Save(_folder);
        LayoutText = error.Length > 0 ? "Positions not saved: " + error : Arranged ? "Arranged by hand, saved for this site." : "";
    }

    /// <summary>Devices were dragged.</summary>
    [RelayCommand]
    private void Moved()
    {
        if (Map is not { } m) return;
        PushUndo();
        Arranged = true;
        _before = Spots(m);
        _layout.Store(LayoutKey, m);
        SaveLayout();
    }

    private void PushUndo()
    {
        _undo.Add((_before, Arranged));
        if (_undo.Count > 50) _undo.RemoveAt(0);
        UndoCommand.NotifyCanExecuteChanged();
    }

    private bool CanUndo() => _undo.Count > 0;

    /// <summary>Takes back the last drag or the last Auto-layout.</summary>
    [RelayCommand(CanExecute = nameof(CanUndo))]
    private void Undo()
    {
        if (Map is not { } m || _undo.Count == 0) return;
        var (spots, arranged) = _undo[^1];
        _undo.RemoveAt(_undo.Count - 1);
        foreach (var n in m.Nodes) if (spots.TryGetValue(n.Id, out var p)) { n.X = p.X; n.Y = p.Y; }
        Arranged = arranged;
        if (arranged) _layout.Store(LayoutKey, m); else _layout.Views.Remove(LayoutKey);
        _before = Spots(m);
        SaveLayout();
        RedrawVersion++;
        UndoCommand.NotifyCanExecuteChanged();
    }

    /// <summary>Forgets the hand-made positions of this view and arranges everything anew.</summary>
    [RelayCommand]
    private void AutoLayout()
    {
        if (Map is not { } m) return;
        PushUndo();
        _layout.Views.Remove(LayoutKey);
        Arranged = false;
        AutoArrange(m);
        _before = Spots(m);
        SaveLayout();
        FitVersion++;
    }

    // ---- export --------------------------------------------------------------------------------------------------
    public string ExportName => SiteStore.SafeName(Scan?.Site is { Length: > 0 } s ? s : "network") + (Physical ? "-network-map" : "-logical-map");

    public void Export(string path, bool light)
    {
        if (Map is not { Nodes.Count: > 0 } m || Scan is not { } s) return;
        try
        {
            var title = (s.Site.Length > 0 ? s.Site + " – " : "") + (Physical ? "network map" : "logical network map");
            var sub = string.Join("   ·   ", new[] { s.StartedAt is { } d ? "scanned " + d.ToString("dd.MM.yyyy HH:mm") : "", $"{m.Nodes.Count(n => n.Glyph is not (Glyph.Internet or Glyph.Subnet or Glyph.Vpn))} devices" }.Where(x => x.Length > 0));
            var size = MapExporter.Save(path, m, new MapExporter.Options(title, sub, light, FilterKey, FilterKey.Length > 0 ? Filter?.Label ?? "" : "", ShowPorts, ShowSpeeds));
            ExportText = $"Saved {Path.GetFileName(path)} ({size})";
        }
        catch (Exception e) { ExportText = "Export failed: " + e.Message; }
    }

    public override void OnActivated() => Rebuild();   // picks up a new MikroTik "Populate" / socket walk

    private void Load(ScanData? s)
    {
        Scan = s;
        HasScan = s is not null;
        Rebuild();
    }

    private void Rebuild()
    {
        var s = Scan;
        if (s is null) { Map = null; Stats = ""; Legend.Clear(); return; }
        var folder = s.Site.Length > 0 ? AppState.Sites.SiteFolder(s.Site) : "";
        _folder = folder;
        _layout = MapLayoutFile.Load(folder);
        _loading = true;
        Arrange = Arrangements.First(a => a.Key == _layout.Arrange);
        _loading = false;
        var m = Physical ? NetMap.Build(s, NetMap.RackFor(s, folder), folder.Length > 0 ? RackLayout.Load(Path.Combine(folder, "netrecon_rack_layout.json")) : null) : NetMap.BuildLogical(s);
        LogicalEmpty = !Physical && m.Nodes.Count == 0;

        // devices keep the place they were given by hand; new ones get a free spot next to their switch
        var placed = _layout.Apply(LayoutKey, m);
        Arranged = placed.Count > 0;
        if (!Arranged) AutoArrange(m); else ForceLayout.PlaceNew(m, placed);
        LayoutText = Arranged ? "Arranged by hand, saved for this site." : "";
        _before = Spots(m);
        _undo.Clear();
        UndoCommand.NotifyCanExecuteChanged();
        ExportText = "";
        Map = m;                                             // first the map, then the key: a new key starts the zoom over
        ViewKey = folder + "|" + LayoutKey;

        Legend.Clear();
        foreach (var g in Glyph.All)
            if (m.Nodes.Count(n => n.Glyph == g) is > 0 and var count) Legend.Add(new MapLegend(g, Glyph.Name(g), count));
        int cables = m.Links.Count(l => l.Kind == "cable" && l.State == "up");
        int infer = m.Links.Count(l => l.State == "inferred");
        Stats = Physical ? $"{m.Nodes.Count} devices · {cables} cables on known ports · {infer} inferred" : $"{m.Nodes.Count(n => n.Host is not null)} devices · {m.Subnets.Count} subnets";
        Note = Physical && infer > cables
            ? "Dashed lines = connected somewhere, port not known. Run the scan with SNMP (switch MAC tables) or press Populate on Rack / Ports with the MikroTik login to place every cable."
            : "";
        var keep = FilterKey;
        Filters.Clear();
        Filters.Add(new MapFilter("", "All VLANs / networks", Palette.Brush(Palette.Muted), ""));
        foreach (var v in m.VlanIds)
            Filters.Add(new MapFilter("vlan:" + v, "VLAN " + v + (s.Vlans.TryGetValue(v, out _) ? "" : ""), Palette.Brush(NetMapPainter.VlanColor(m, v)),
                m.Nodes.Count(n => !n.IsInfra && n.Vlans.Contains(v)).ToString()));
        foreach (var net in m.Subnets)
            Filters.Add(new MapFilter("net:" + net, net, Palette.Brush(NetMapPainter.SubnetColor(m, net)), m.Nodes.Count(n => n.Subnet == net).ToString()));
        Filter = Filters.FirstOrDefault(f => f.Key == keep) ?? Filters[0];
        OnSelectedIdChanged(SelectedId);
    }

    partial void OnFilterChanged(MapFilter? value) => FilterKey = value?.Key ?? "";

    partial void OnSelectedIdChanged(string value)
    {
        Connections.Clear();
        var m = Map;
        var n = m?.Find(value);
        SelectedHost = n?.Host ?? Scan?.Hosts.FirstOrDefault(h => h.Ip == value);
        HasSelection = n is not null;
        HasThisRack = HasUpRack = false;
        CableText = "";
        if (n is null)
        {
            SelectedTitle = "Click a device";
            SelectedDetail = Hint;
            SelGlyph = SelIp = SelMac = SelType = "";
            return;
        }
        SelectedTitle = n.Label;
        SelGlyph = n.Glyph;
        SelIp = n.Ip;
        SelMac = n.Mac.Length > 0 ? n.Mac : n.Host?.Mac ?? "";
        SelType = string.Join("  ·  ", new[] { n.Host?.TypeLabel ?? (n.Glyph == Glyph.Hub ? "Unmanaged switch / hub (inferred)" : Glyph.Name(n.Glyph)), n.Host?.VendorModel ?? n.Rack?.Model ?? "", n.Host?.Os ?? "" }
                                       .Where(x => !string.IsNullOrEmpty(x)).Distinct());
        SelectedDetail = string.Join("\n", new[]
        {
            n.Subnet.Length > 0 ? "Subnet " + n.Subnet : "", n.Vlans.Count > 0 ? "VLAN " + string.Join(", ", n.Vlans.OrderBy(v => v.PadLeft(5))) : "",
            n.Host?.Ports.Count > 0 ? "Open ports " + n.Host.PortSummary : "", n.Host?.Score is { } sc ? $"Security score {sc}" : "",
        }.Where(x => x.Length > 0));

        foreach (var l in n.Links.OrderBy(l => l == n.ParentLink ? 0 : 1).ThenBy(l => RackDevice.NaturalKey(l.PortOf(n))))
        {
            var o = l.Other(n);
            Connections.Add(new MapConnection
            {
                MyPort = l.PortOf(n), Far = o.Label, FarPort = l.PortOf(o), FarIp = o.Ip, FarId = o.Id, FarGlyph = o.Glyph,
                Vlans = string.Join(",", l.Vlans.OrderBy(v => v.PadLeft(5))), State = l.State, Speed = l.SpeedText, IsUplink = l == n.ParentLink,
            });
        }

        // this device's faceplate (switch/router) with the uplink port lit
        if (n.Rack is { } r)
        {
            ThisRack = new List<RackDevice> { r };
            ThisRackName = r.Name;
            ThisRackPort = n.ParentLink?.PortOf(n) ?? "";
            HasThisRack = true;
        }
        // where the cable goes: the upstream switch/router faceplate with that port lit
        if (n.ParentLink is { } pl && pl.Other(n) is { } up)
        {
            var upPort = pl.PortOf(up);
            if (up.Rack is { } ur && pl.Kind == "cable")
            {
                UpRack = new List<RackDevice> { ur };
                UpRackName = ur.Name;
                UpRackPort = upPort;
                HasUpRack = true;
            }
            var mine = pl.PortOf(n);
            CableText = pl.State == "inferred"
                ? $"Connected via {up.Label}, exact port not known."
                : $"{(mine.Length > 0 ? n.Label + " " + mine : n.Label)}  →  {up.Label}{(upPort.Length > 0 ? " port " + upPort : "")}" +
                  (pl.SpeedText.Length > 0 ? "   " + pl.SpeedText : "") + (pl.Vlans.Count > 0 ? $"   (VLAN {string.Join(", ", pl.Vlans.OrderBy(v => v.PadLeft(5)))})" : "");
        }
    }

    partial void OnThisRackSelectedPortChanged(RackPort? value)
    {
        // click a port on the faceplate: jump to whatever is plugged into it
        if (value is null || Map?.Find(SelectedId) is not { } n) return;
        var l = n.Links.FirstOrDefault(x => x.PortOf(n).Equals(value.Name, System.StringComparison.OrdinalIgnoreCase));
        if (l is not null) Dispatcher.UIThread.Post(() => SelectedId = l.Other(n).Id);
    }

    [RelayCommand] private void SelectConnection(MapConnection? c) { if (c is not null) SelectedId = c.FarId; }
    [RelayCommand] private void ClearFilter() => Filter = Filters.FirstOrDefault();
    [RelayCommand] private void CopyIp() => Clip.Set(SelIp);
    [RelayCommand] private void CopyMac() => Clip.Set(SelMac);
    [RelayCommand] private void CopyAll() => Clip.Set(Map?.Find(SelectedId)?.Details);
}
