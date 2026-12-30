using Avalonia.VisualTree;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Media;
using NetReconDesk.Models;
// the rack is drawn as hardware: dark in both themes, so the dark palette colours always apply
using Palette = NetReconDesk.Models.Palette.Dark;

namespace NetReconDesk.Controls;

/// <summary>
/// Interactive rack: devices sit in U slots and can be dragged to another slot, devices are dropped in from the
/// device list, cables are drawn by dragging from one port to another, a cable end can be dragged to re-plug it
/// (dropped on empty space = unplugged), and a cable's belly can be dragged to re-route it.
/// Scan-derived connections are shown as dashed "suggested" cables until confirmed.
/// </summary>
public class RackCanvas : Control
{
    public const string DragFormat = "NetReconRackKey";
    /// <summary>Key of the list row being dragged right now (Windows OLE drag data can come back as bytes).</summary>
    public static string? PendingDragKey;

    public static readonly StyledProperty<IList<RackDevice>?> DevicesProperty = AvaloniaProperty.Register<RackCanvas, IList<RackDevice>?>(nameof(Devices));
    public static readonly StyledProperty<IList<RackCable>?> CablesProperty = AvaloniaProperty.Register<RackCanvas, IList<RackCable>?>(nameof(Cables));
    public static readonly StyledProperty<IList<RackCable>?> SuggestedProperty = AvaloniaProperty.Register<RackCanvas, IList<RackCable>?>(nameof(Suggested));
    public static readonly StyledProperty<int> UnitsProperty = AvaloniaProperty.Register<RackCanvas, int>(nameof(Units), 16);
    public static readonly StyledProperty<IList<string>?> RackNamesProperty = AvaloniaProperty.Register<RackCanvas, IList<string>?>(nameof(RackNames));
    /// <summary>One name per rack; the racks stand side by side.</summary>
    public IList<string>? RackNames { get => GetValue(RackNamesProperty); set => SetValue(RackNamesProperty, value); }
    private int RackCount => Math.Max(1, RackNames?.Count ?? 1);
    /// <summary>Right-click on a rack's name: rename / add / remove racks.</summary>
    public event Action<int, string>? RackCommand;
    public static readonly StyledProperty<int> RevisionProperty = AvaloniaProperty.Register<RackCanvas, int>(nameof(Revision));
    public static readonly StyledProperty<string> HighlightSwitchProperty = AvaloniaProperty.Register<RackCanvas, string>(nameof(HighlightSwitch), "");
    public static readonly StyledProperty<string> HighlightPortProperty = AvaloniaProperty.Register<RackCanvas, string>(nameof(HighlightPort), "");
    public static readonly StyledProperty<bool> BlinkPhaseProperty = AvaloniaProperty.Register<RackCanvas, bool>(nameof(BlinkPhase), true);
    public static readonly StyledProperty<RackPort?> SelectedPortProperty =
        AvaloniaProperty.Register<RackCanvas, RackPort?>(nameof(SelectedPort), defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);
    public static readonly StyledProperty<RackDevice?> SelectedDeviceProperty =
        AvaloniaProperty.Register<RackCanvas, RackDevice?>(nameof(SelectedDevice), defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);

    public static readonly StyledProperty<NetworkPlan?> PlanProperty = AvaloniaProperty.Register<RackCanvas, NetworkPlan?>(nameof(Plan));
    public static readonly StyledProperty<bool> ShowVlansProperty = AvaloniaProperty.Register<RackCanvas, bool>(nameof(ShowVlans), true);
    public static readonly StyledProperty<IList<RackCable>?> PathCablesProperty = AvaloniaProperty.Register<RackCanvas, IList<RackCable>?>(nameof(PathCables));
    public static readonly StyledProperty<ISet<string>?> PathPortsProperty = AvaloniaProperty.Register<RackCanvas, ISet<string>?>(nameof(PathPorts));
    public NetworkPlan? Plan { get => GetValue(PlanProperty); set => SetValue(PlanProperty, value); }
    /// <summary>Colour ports by their planned VLAN.</summary>
    public bool ShowVlans { get => GetValue(ShowVlansProperty); set => SetValue(ShowVlansProperty, value); }
    /// <summary>Cables / ports ("key|port") of the last simulated path, drawn highlighted.</summary>
    public IList<RackCable>? PathCables { get => GetValue(PathCablesProperty); set => SetValue(PathCablesProperty, value); }
    public ISet<string>? PathPorts { get => GetValue(PathPortsProperty); set => SetValue(PathPortsProperty, value); }
    public static readonly StyledProperty<string> CableColorModeProperty = AvaloniaProperty.Register<RackCanvas, string>(nameof(CableColorMode), "vlan");
    public static readonly StyledProperty<string> NetFilterProperty = AvaloniaProperty.Register<RackCanvas, string>(nameof(NetFilter), "");
    public static readonly StyledProperty<IDictionary<string, string>?> PortIssuesProperty = AvaloniaProperty.Register<RackCanvas, IDictionary<string, string>?>(nameof(PortIssues));
    public static readonly StyledProperty<IDictionary<string, NetSim.Lease>?> PortLeasesProperty = AvaloniaProperty.Register<RackCanvas, IDictionary<string, NetSim.Lease>?>(nameof(PortLeases));
    public static readonly StyledProperty<bool> BoxSelectProperty = AvaloniaProperty.Register<RackCanvas, bool>(nameof(BoxSelect));
    public static readonly StyledProperty<bool> AutoConnectProperty = AvaloniaProperty.Register<RackCanvas, bool>(nameof(AutoConnect), true);
    /// <summary>"deviceKey|port" → error / warn from the plan check (ring around the port).</summary>
    public IDictionary<string, string>? PortIssues { get => GetValue(PortIssuesProperty); set => SetValue(PortIssuesProperty, value); }
    /// <summary>"deviceKey|port" → simulated host + lease (host mark on the port).</summary>
    public IDictionary<string, NetSim.Lease>? PortLeases { get => GetValue(PortLeasesProperty); set => SetValue(PortLeasesProperty, value); }
    /// <summary>Left-drag always draws a selection box over ports.</summary>
    public bool BoxSelect { get => GetValue(BoxSelectProperty); set => SetValue(BoxSelectProperty, value); }
    /// <summary>Selecting ports on two devices (in one box, or one box after another) cables them 1:1.</summary>
    public bool AutoConnect { get => GetValue(AutoConnectProperty); set => SetValue(AutoConnectProperty, value); }
    /// <summary>Port selection changed or auto-connect did something: a short status line.</summary>
    public event Action<string>? SelectionChanged;
    /// <summary>vlan = colour = the VLAN on the cable (falls back to one colour per device pair), pair = one colour per device pair, manual = picked per cable.</summary>
    public string CableColorMode { get => GetValue(CableColorModeProperty); set => SetValue(CableColorModeProperty, value); }
    /// <summary>"" = everything, "vlan:10" = only VLAN 10, "net:192.168.1.0/24" = only that IP range.</summary>
    public string NetFilter { get => GetValue(NetFilterProperty); set => SetValue(NetFilterProperty, value); }
    /// <summary>The canvas edited the plan (port VLANs from the right-click menu).</summary>
    public event Action? PlanChanged;

    public IList<RackDevice>? Devices { get => GetValue(DevicesProperty); set => SetValue(DevicesProperty, value); }
    /// <summary>User cables (mutable list owned by the view model; the canvas edits it and raises LayoutChanged).</summary>
    public IList<RackCable>? Cables { get => GetValue(CablesProperty); set => SetValue(CablesProperty, value); }
    public IList<RackCable>? Suggested { get => GetValue(SuggestedProperty); set => SetValue(SuggestedProperty, value); }
    public int Units { get => GetValue(UnitsProperty); set => SetValue(UnitsProperty, value); }
    /// <summary>Bumped by the view model when lists were changed in place.</summary>
    public int Revision { get => GetValue(RevisionProperty); set => SetValue(RevisionProperty, value); }
    public string HighlightSwitch { get => GetValue(HighlightSwitchProperty); set => SetValue(HighlightSwitchProperty, value); }
    public string HighlightPort { get => GetValue(HighlightPortProperty); set => SetValue(HighlightPortProperty, value); }
    public bool BlinkPhase { get => GetValue(BlinkPhaseProperty); set => SetValue(BlinkPhaseProperty, value); }
    public RackPort? SelectedPort { get => GetValue(SelectedPortProperty); set => SetValue(SelectedPortProperty, value); }
    public RackDevice? SelectedDevice { get => GetValue(SelectedDeviceProperty); set => SetValue(SelectedDeviceProperty, value); }

    /// <summary>Positions, cables, heights changed: save.</summary>
    public event Action? LayoutChanged;
    /// <summary>A device was dropped from the list: (key, wanted top unit).</summary>
    public event Action<string, int, int>? DeviceDropped;
    public event Action<RackDevice>? RemoveRequested;
    public event Action<RackDevice, int>? PortCountRequested;
    public event Action<RackCable>? SuggestionHidden;
    /// <summary>Right-click on a cable, or on a port with a cable → Cable details.</summary>
    public event Action<RackCable>? CableDetailsRequested;
    /// <summary>Right-click → Configure IPs, DHCP, WAN (or internet connection settings).</summary>
    public event Action<RackDevice>? ConfigureRequested;

    /// <summary>Double-click on a port (not on a patch panel): port info + VLAN / host settings window.</summary>
    public event Action<RackDevice, RackPort>? PortConfigRequested;

    /// <summary>Right-click → Set model: (device, catalog id; "-" = back to the scanned ports).</summary>
    public event Action<RackDevice, string>? CatalogRequested;
    public event Action<RackDevice, string>? RenameRequested;
    /// <summary>User says a device is virtual (true) or physical (false).</summary>
    public event Action<RackDevice, bool>? VirtualMarkRequested;
    /// <summary>User knows this unrecognised device: never hide it.</summary>
    public event Action<RackDevice>? KeepRequested;
    /// <summary>Right-click on empty rack space → model: (catalog id, unit).</summary>
    public event Action<string, int, int>? CatalogAddRequested;

    private const double RailW = 26, SidePad = 6, InfoMin = 150;
    /// <summary>Room above the racks (rack names when there is more than one).</summary>
    /// <summary>Device key → management IP text drawn on the faceplate.</summary>
    public static readonly StyledProperty<IDictionary<string, string>?> DeviceIpsProperty =
        AvaloniaProperty.Register<RackCanvas, IDictionary<string, string>?>(nameof(DeviceIps));
    public IDictionary<string, string>? DeviceIps { get => GetValue(DeviceIpsProperty); set => SetValue(DeviceIpsProperty, value); }

    public static readonly StyledProperty<IDictionary<string, string>?> PortNetProperty =
        AvaloniaProperty.Register<RackCanvas, IDictionary<string, string>?>(nameof(PortNet));
    /// <summary>"deviceKey|port" → VLAN / subnet / IP lines for hover cards.</summary>
    public IDictionary<string, string>? PortNet { get => GetValue(PortNetProperty); set => SetValue(PortNetProperty, value); }

    public static readonly StyledProperty<bool> ShowCablesProperty =
        AvaloniaProperty.Register<RackCanvas, bool>(nameof(ShowCables), true);
    /// <summary>Off = cables hidden (except the selected port's) for an uncluttered view of the faceplates.</summary>
    public bool ShowCables { get => GetValue(ShowCablesProperty); set => SetValue(ShowCablesProperty, value); }

    /// <summary>
    /// Gentle auto-scroll while dragging: only when the pointer is within 48 px of the top/bottom edge of the
    /// visible area, a few pixels per move, faster the closer to the edge (was: jump straight to the pointer).
    /// </summary>
    private void EdgeScroll(Point p)
    {
        var sv = this.FindAncestorOfType<ScrollViewer>();
        if (sv is null) return;
        var top = this.TranslatePoint(p, sv);
        if (top is null) return;
        double y = top.Value.Y, h = sv.Viewport.Height, zone = 48, step = 0;
        if (y < zone) step = -Math.Max(1, (zone - Math.Max(0, y)) / zone * 7);
        else if (y > h - zone) step = Math.Max(1, (y - (h - zone)) / zone * 7);
        double x = top.Value.X, w = sv.Viewport.Width, side = 0;   // racks further right
        if (x < zone) side = -Math.Max(1, (zone - Math.Max(0, x)) / zone * 7);
        else if (x > w - zone) side = Math.Max(1, (x - (w - zone)) / zone * 7);
        if (step == 0 && side == 0) return;
        sv.Offset = new Vector(Math.Clamp(sv.Offset.X + Math.Clamp(side, -7, 7), 0, Math.Max(0, sv.Extent.Width - w)),
                               Math.Clamp(sv.Offset.Y + Math.Clamp(step, -7, 7), 0, Math.Max(0, sv.Extent.Height - h)));
    }

    private double TopPad => RackCount > 1 ? 34 : 14;
    /// <summary>Height of 1U in pixels: grows with the available width (44 … 84) so a wide window shows bigger, true-to-life faceplates.</summary>
    private double UnitH = 44;
    /// <summary>Scale of text and ports relative to the 44 px base unit.</summary>
    private double K => UnitH / 44.0;
    /// <summary>A 19" device is about 10.8× as wide as 1U is tall; the rack never gets wider than this ratio allows.</summary>
    private const double Aspect = 14;

    private static double UnitFor(double width) => Math.Clamp((width - 2 * (SidePad + RailW)) / Aspect, BaseUnit, 84);

    private const double BaseUnit = 44;
    /// <summary>Narrowest faceplate that still has room for the name and 48 ports. Racks never get narrower: the view scrolls or zooms instead.</summary>
    private const double MinPlate = 420;
    private const double MinSlot = MinPlate + 2 * (SidePad + RailW);
    /// <summary>Smallest size at which every rack is drawn properly.</summary>
    public double MinWidthAll => MinSlot * RackCount;
    public double MinHeightAll => HeightFor(FitUnit);
    /// <summary>Lowest unit in Fit view. Under <see cref="LowUnit"/> a faceplate has name and address on one line and ports without numbers.</summary>
    private const double FitUnit = 22, LowUnit = 36;
    private bool Low => UnitH < LowUnit;
    private double HeightFor(double unit) => TopPad + 14 + Math.Max(1, Units) * unit + 4;

    /// <summary>Height the whole rack has to fit in (0 = as tall as the width allows). Set by <see cref="RackZoom"/>.</summary>
    public double FitHeight { get => _fitHeight; set { if (_fitHeight == value) return; _fitHeight = value; InvalidateMeasure(); InvalidateVisual(); } }
    private double _fitHeight;

    private double UnitNow(double slotWidth)
    {
        var unit = UnitFor(slotWidth);
        return FitHeight <= 0 ? unit : Math.Min(unit, Math.Max(FitUnit, (FitHeight - HeightFor(0)) / Math.Max(1, Units)));
    }
    private readonly List<(Rect r, RackDevice d, RackPort p)> _portHits = new();
    private readonly List<(Rect r, RackDevice d)> _devHits = new();
    private readonly Dictionary<string, Point> _portCenters = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<RackDevice, Rect> _infoRects = new();

    private (RackDevice d, RackPort p)? _hoverPort;
    private RackCable? _hoverCable;
    private Point _mouse;

    private enum Mode { None, PressPort, NewCable, MoveCableEnd, PressCable, BendCable, PressDevice, MoveDevice, Box }

    // ---- port selection (rubber band)
    private readonly List<(RackDevice d, RackPort p)> _sel = new();
    private List<(RackDevice d, RackPort p)> _prevSel = new();
    private bool _boxAdd;
    private bool IsSelected(RackDevice d, RackPort p) => _sel.Any(x => x.d == d && x.p == p);
    public int SelectedPortCount => _sel.Count;
    private Mode _mode;
    /// <summary>The mouse holds a device, cable or selection box.</summary>
    public bool IsDragging => _mode != Mode.None;
    private Point _pressPt;
    private RackDevice? _pressDev;
    private RackPort? _pressPort;
    private RackCable? _pressCable;
    private bool _movingFromEnd;           // MoveCableEnd: true = the "From" end is being moved
    private double _origBendX, _origBendY;
    private double _grabDy;                // MoveDevice: pointer offset inside the device
    private int _ghostU = -1, _ghostH = 1, _ghostRack;
    private int _dropU = -1, _dropRack;

    static RackCanvas()
    {
        AffectsRender<RackCanvas>(ShowCablesProperty, PortNetProperty, DeviceIpsProperty, PlanProperty, ShowVlansProperty, PathCablesProperty, PathPortsProperty, CableColorModeProperty, NetFilterProperty);
        AffectsRender<RackCanvas>(PortIssuesProperty, PortLeasesProperty);
        // the rack was rebuilt (undo, new scan): its old ports can't stay selected
        DevicesProperty.Changed.AddClassHandler<RackCanvas>((c, _) =>
        {
            c._sel.RemoveAll(x => c.Devices?.Contains(x.d) != true);
            c._prevSel.RemoveAll(x => c.Devices?.Contains(x.d) != true);
        });
        AffectsRender<RackCanvas>(HighlightSwitchProperty, HighlightPortProperty, BlinkPhaseProperty, SelectedPortProperty,
            CablesProperty, SuggestedProperty, RevisionProperty, DevicesProperty);
        AffectsMeasure<RackCanvas>(DevicesProperty, UnitsProperty, RevisionProperty, RackNamesProperty);
        AffectsRender<RackCanvas>(RackNamesProperty);
    }

    public RackCanvas()
    {
        Focusable = true;
        DragDrop.SetAllowDrop(this, true);
        AddHandler(DragDrop.DragOverEvent, OnDragOver);
        AddHandler(DragDrop.DragLeaveEvent, (_, _) => { _dropU = -1; InvalidateVisual(); });
        AddHandler(DragDrop.DropEvent, OnDrop);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        var w = double.IsInfinity(availableSize.Width) ? 900 : availableSize.Width;
        w = Math.Max(w, MinWidthAll);
        UnitH = UnitNow(w / RackCount);
        return new Size(w, HeightFor(UnitH));
    }

    // ---------------------------------------------------------------- geometry

    /// <summary>Width of one rack's column.</summary>
    private double SlotW => Bounds.Width / RackCount;
    private double FullW => Math.Max(200, SlotW - 2 * (SidePad + RailW));
    private double RackW => Math.Min(FullW, FitHeight > 0 ? Math.Max(UnitH * Aspect, 900) : UnitH * Aspect);   // Fit view: low units, but as wide as there is room
    private double Off => Math.Max(0, (FullW - RackW) / 2);
    private double RackX => RackXOf(0);
    private double RackXOf(int rack) => rack * SlotW + SidePad + RailW + Off;
    private int RackAt(double x) => Math.Clamp((int)(x / Math.Max(1, SlotW)), 0, RackCount - 1);
    private double UnitY(int u) => TopPad + u * UnitH;

    private int UnitAt(double y, int h)
    {
        int u = (int)Math.Round((y - TopPad) / UnitH);
        return Math.Max(0, Math.Min(Math.Max(0, Units - h), u));
    }

    private Rect PlateRect(RackDevice d, int u) => new(RackXOf(Math.Min(d.Rack, RackCount - 1)), UnitY(u) + 1, RackW, d.EffectiveHeight * UnitH - 2);

    private static string PortKey(RackDevice d, string port) => d.Key + "|" + port;

    private bool TryEnd(string dev, string port, out Point pt)
    {
        pt = default;
        var d = Devices?.FirstOrDefault(x => x.U >= 0 && x.Is(dev));
        if (d is null) return false;
        if (port.Length > 0 && _portCenters.TryGetValue(PortKey(d, port), out pt)) return true;
        var pp = d.FindPort(port);
        if (pp is not null && _portCenters.TryGetValue(PortKey(d, pp.Name), out pt)) return true;
        if (port.Length == 0 && _infoRects.TryGetValue(d, out var r)) { pt = new Point(r.Right - 6, r.Center.Y); return true; }
        return false;
    }

    private static (Point c1, Point c2) Controls(Point a, Point b, double bx, double by)
    {
        double dist = Math.Sqrt((a.X - b.X) * (a.X - b.X) + (a.Y - b.Y) * (a.Y - b.Y));
        double sag = Math.Clamp(30 + dist * 0.25, 30, 150);
        return (new Point(a.X + bx, a.Y + sag + by), new Point(b.X + bx, b.Y + sag + by));
    }

    private static Point Bez(Point a, Point c1, Point c2, Point b, double t)
    {
        double u = 1 - t;
        return new Point(u * u * u * a.X + 3 * u * u * t * c1.X + 3 * u * t * t * c2.X + t * t * t * b.X,
                         u * u * u * a.Y + 3 * u * u * t * c1.Y + 3 * u * t * t * c2.Y + t * t * t * b.Y);
    }

    private bool CableGeom(RackCable c, out Point a, out Point b, out Point c1, out Point c2)
    {
        c1 = c2 = b = default;
        if (!TryEnd(c.FromDevice, c.FromPort, out a) || !TryEnd(c.ToDevice, c.ToPort, out b)) return false;
        // while an end is being dragged it follows the mouse
        if (_mode == Mode.MoveCableEnd && c == _pressCable) { if (_movingFromEnd) a = _mouse; else b = _mouse; }
        (c1, c2) = Controls(a, b, c.BendX, c.BendY);
        return true;
    }

    // ---------------------------------------------------------------- render

    public override void Render(DrawingContext ctx)
    {
        _portHits.Clear(); _devHits.Clear(); _portCenters.Clear(); _infoRects.Clear();
        UnitH = UnitNow(Bounds.Width / RackCount);
        int units = Math.Max(1, Units);
        double w = RackW, bottom = UnitY(units);
        for (int rk = 0; rk < RackCount; rk++) DrawCabinet(ctx, rk, units, w, bottom);
        double x0 = RackX;

        var devices = Devices?.Where(d => d.U >= 0).ToList() ?? new List<RackDevice>();
        if (_revealLater is { } later && devices.Count > 0)
        {
            _revealLater = null;
            Avalonia.Threading.Dispatcher.UIThread.Post(() => RevealPort(later.d, later.p), Avalonia.Threading.DispatcherPriority.Background);
        }
        if (devices.Count == 0)
        {
            var t1 = Text("The rack is empty", 14, Color.Parse("#C8CDD6"), true);
            var t2 = Text("Drag routers, switches, APs, NAS or servers here from the \"Rack devices\" list below.", 12, Palette.Muted);
            double cy = TopPad + Math.Min(units, 6) * UnitH / 2 - 16;
            ctx.DrawText(t1, new Point(x0 + (w - t1.Width) / 2, cy));
            ctx.DrawText(t2, new Point(x0 + Math.Max(8, (w - t2.Width) / 2), cy + 22));
        }
        DrawRackContent(ctx, devices, w);
    }

    private void DrawCabinet(DrawingContext ctx, int rk, int units, double w, double bottom)
    {
        double x0 = RackXOf(rk);
        double Off = x0 - SidePad - RailW;   // left edge of this rack's cabinet

        // cabinet + rails
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#14171C")), new Pen(new SolidColorBrush(Color.Parse("#2B3038")), 2),
            new Rect(Off + SidePad - 2, 2, w + 2 * RailW + 4, bottom + TopPad - 4), 8, 8);
        if (RackCount > 1)
        {
            var nm = Text(RackNames![rk], 13, Color.Parse("#C8CDD6"), true);
            ctx.DrawText(nm, new Point(x0 + (w - nm.Width) / 2, 8));
        }
        var rail = new SolidColorBrush(Color.Parse("#252A32"));
        ctx.DrawRectangle(rail, null, new Rect(Off + SidePad, TopPad - 6, RailW - 4, bottom - TopPad + 12), 3, 3);
        ctx.DrawRectangle(rail, null, new Rect(x0 + w + 4, TopPad - 6, RailW - 4, bottom - TopPad + 12), 3, 3);
        var hole = new SolidColorBrush(Color.Parse("#0E1116"));
        var slotLine = new Pen(new SolidColorBrush(Color.Parse("#1E232A")), 1, new DashStyle(new double[] { 3, 4 }, 0));
        for (int u = 0; u < units; u++)
        {
            double y = UnitY(u);
            var n = Text((u + 1).ToString(), 9, Color.Parse("#5A6270"));
            ctx.DrawText(n, new Point(Off + SidePad + (RailW - 4 - n.Width) / 2, Low ? y + (UnitH - n.Height) / 2 : y + 3));
            if (!Low) foreach (var hy in new[] { y + UnitH / 2 - 6, y + UnitH / 2 + 6 })
            {
                ctx.DrawRectangle(hole, null, new Rect(Off + SidePad + (RailW - 4) / 2 - 3, hy, 6, 4), 1, 1);
                ctx.DrawRectangle(hole, null, new Rect(x0 + w + 4 + (RailW - 4) / 2 - 3, hy, 6, 4), 1, 1);
            }
            if (u > 0) ctx.DrawLine(slotLine, new Point(x0 + 4, y), new Point(x0 + w - 4, y));
        }
    }

    private void DrawRackContent(DrawingContext ctx, List<RackDevice> devices, double w)
    {

        foreach (var d in devices)
        {
            bool moving = _mode == Mode.MoveDevice && d == _pressDev;
            var plate = PlateRect(d, d.U);
            _devHits.Add((plate, d));
            if (moving) { using (ctx.PushOpacity(0.35)) DrawDevice(ctx, d, plate); }
            else DrawDevice(ctx, d, plate);
        }

        // ghost slot while moving a device / dropping from the list
        int gu = _mode == Mode.MoveDevice ? _ghostU : _dropU;
        int grk = _mode == Mode.MoveDevice ? _ghostRack : _dropRack;
        if (gu >= 0)
        {
            var gr = new Rect(RackXOf(grk), UnitY(gu) + 1, w, _ghostH * UnitH - 2);
            bool free = _mode == Mode.MoveDevice || RackPlacement.IsFree(Devices, Units, gu, _ghostH, null, grk);
            var col = free ? Palette.Accent : Palette.Red;
            ctx.DrawRectangle(new SolidColorBrush(col, 0.12), new Pen(new SolidColorBrush(col), 1.5, new DashStyle(new double[] { 5, 3 }, 0)), gr, 6, 6);
            if (_mode == Mode.MoveDevice && _pressDev is not null)
                using (ctx.PushOpacity(0.85)) DrawDevice(ctx, _pressDev, gr, ghost: true);
        }

        // cables: suggested (dashed) under user cables
        if (Suggested is { } sug)
            foreach (var c in sug) if (CableVisible(c)) DrawCable(ctx, c, suggested: true);
        if (Cables is { } cab)
            foreach (var c in cab) if (CableVisible(c)) DrawCable(ctx, c, suggested: false);

        // selection box
        if (_mode == Mode.Box)
        {
            var box = new Rect(_pressPt, _mouse).Normalize();
            ctx.DrawRectangle(new SolidColorBrush(Palette.Accent, 0.10), new Pen(new SolidColorBrush(Palette.Accent), 1.2, new DashStyle(new double[] { 4, 3 }, 0)), box);
            foreach (var h in _portHits.Where(h => h.r.Intersects(box)))
                ctx.DrawRectangle(null, new Pen(new SolidColorBrush(Palette.Accent), 1.6), h.r.Inflate(1.5), 2, 2);
        }

        // rubber band for a new cable
        if (_mode == Mode.NewCable && _pressDev is not null && _pressPort is not null &&
            _portCenters.TryGetValue(PortKey(_pressDev, _pressPort.Name), out var from))
        {
            var col = Color.Parse(RackCable.CableColors[(Cables?.Count ?? 0) % RackCable.CableColors.Length]);
            var (c1, c2) = Controls(from, _mouse, 0, 0);
            DrawBezier(ctx, from, c1, c2, _mouse, col, 3, 0.95, false);
            DrawPlug(ctx, from, col);
            ctx.DrawEllipse(new SolidColorBrush(col), new Pen(Brushes.White, 1.5), _mouse, 5, 5);
        }

        if (_mode is Mode.None or Mode.PressPort or Mode.PressDevice)
        {
            if (_hoverPort is { } hv) DrawPortHover(ctx, hv.d, hv.p);
            else if (_hoverCable is not null) DrawCableHover(ctx, _hoverCable);
        }
        else if (_mode is Mode.NewCable or Mode.MoveCableEnd && _hoverPort is { } tp)
        {
            var r = _portHits.FirstOrDefault(h => h.p == tp.p).r;
            ctx.DrawRectangle(null, new Pen(new SolidColorBrush(Palette.Yellow), 2.5), r.Inflate(3), 3, 3);
            var t = Text($"plug into {tp.d.Name} {tp.p.Name}", 11.5, Palette.Yellow, true);
            ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#E6101318")), null, new Rect(r.X - 4, r.Bottom + 6, t.Width + 12, t.Height + 6), 4, 4);
            ctx.DrawText(t, new Point(r.X + 2, r.Bottom + 9));
        }
    }

    private void DrawDevice(DrawingContext ctx, RackDevice d, Rect plate, bool ghost = false)
    {
        var kindColor = Models.Palette.OnDark(RackDevice.KindColorOf(d.Kind));
        var kindLabel = d.KindLabel;
        var st = FaceStyle.For(d);
        double k = K;
        bool selDev = !ghost && SelectedDevice == d;
        // rack ears over the rails (same finish as the faceplate)
        var ear = new SolidColorBrush(st.Ear);
        ctx.DrawRectangle(ear, null, new Rect(plate.X - RailW + 6, plate.Y + 1, RailW - 4, plate.Height - 2), 3, 3);
        ctx.DrawRectangle(ear, null, new Rect(plate.Right + 2, plate.Y + 1, RailW - 4, plate.Height - 2), 3, 3);
        var screw = new SolidColorBrush(Color.Parse("#8A93A3"));
        var screwPen = new Pen(new SolidColorBrush(Color.Parse("#4A525F")), 1);
        foreach (var sy in plate.Height > 1.6 * UnitH ? new[] { plate.Y + UnitH / 2, plate.Bottom - UnitH / 2 } : new[] { plate.Y + plate.Height / 2 })
        {
            ctx.DrawEllipse(screw, screwPen, new Point(plate.X - RailW / 2 + 4, sy), 3, 3);
            ctx.DrawEllipse(screw, screwPen, new Point(plate.Right + RailW / 2, sy), 3, 3);
        }

        // faceplate: brushed finish in the vendor's colours
        var grad = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(0, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(st.Top, 0), new GradientStop(st.Mid, 0.5), new GradientStop(st.Bottom, 1) },
        };
        ctx.DrawRectangle(grad, new Pen(new SolidColorBrush(selDev ? Palette.Yellow : st.Border), selDev ? 1.8 : 1), plate, 3, 3);
        // top highlight + bottom shadow line = metal edge
        ctx.DrawLine(new Pen(new SolidColorBrush(Colors.White, st.Light ? 0.7 : 0.10), 1), new Point(plate.X + 3, plate.Y + 1.5), new Point(plate.Right - 3, plate.Y + 1.5));
        ctx.DrawLine(new Pen(new SolidColorBrush(Colors.Black, 0.35), 1), new Point(plate.X + 3, plate.Bottom - 1.5), new Point(plate.Right - 3, plate.Bottom - 1.5));
        if (st.Band is { } band)   // coloured trim (Cisco blue, UniFi light bar …)
            ctx.DrawRectangle(new SolidColorBrush(band), null, new Rect(plate.X + 1, plate.Bottom - 3.5, plate.Width - 2, 2.5));
        ctx.DrawRectangle(new SolidColorBrush(kindColor), null, new Rect(plate.X + 1, plate.Y + 1, 3.5, plate.Height - 2), 2, 2);

        // info block (also the grab area)
        double infoW = Low ? Math.Clamp(plate.Width * 0.38, InfoMin, 330)
            : Math.Max(InfoMin * Math.Min(k, 1.3), Math.Min(220 * Math.Min(k, 1.4), plate.Width * 0.24));
        var info = new Rect(plate.X, plate.Y, infoW, plate.Height);
        if (!ghost) _infoRects[d] = info;
        for (int gi = 0; gi < 3; gi++)
            for (int gj = 0; gj < 2; gj++)
                ctx.DrawEllipse(new SolidColorBrush(st.Grip), null, new Point(plate.X + 11 + gj * 4, plate.Y + plate.Height / 2 - 5 + gi * 5), 1.2, 1.2);
        double fk = Low ? 0.92 : Math.Min(k, 1.35);
        var badge = Text(kindLabel, 8.5 * fk, st.Light ? Darker(kindColor) : kindColor, true);
        double tx = plate.X + 22;
        double lineH = 16 * fk;
        double ty = Math.Max(plate.Y + 3, plate.Y + Math.Min(UnitH, plate.Height) / 2 - lineH);
        if (Low) ty = plate.Center.Y - lineH / 2 + 1;
        ctx.DrawText(badge, new Point(tx, ty + 1));
        var name = Trim(d.Name.Length > 0 ? d.Name : d.Ip, 12 * fk, Low ? Math.Max(30, (infoW - 34 - badge.Width) * (infoW > 240 ? 0.6 : 1)) : Math.Max(30, infoW - 30 - badge.Width - 6), true, st.Text);
        ctx.DrawText(name, new Point(tx + badge.Width + 6, ty - 1));
        var sub = d.Ip.Length > 0 && d.Ip != d.Name ? d.Ip + (d.Model.Length > 0 ? "  ·  " + d.Model : "") : d.Model;
        if (d.Planned) sub = "plan  ·  " + (DeviceCatalog.Get(d.CatalogId) is { } cm ? (d.Name.StartsWith(cm.Model) ? "" : cm.Model + "  ·  ") + cm.Summary : d.Model);
        if (Low)
        {
            // one line: the address behind the name when there is room, the rest is in the device window
            double x1 = tx + badge.Width + name.Width + 14, rest = plate.X + infoW - x1;
            var ip = d.Ip != d.Name ? d.Ip : "";
            if (ip.Length == 0 && d.Planned) ip = "plan";
            if (ip.Length > 0 && rest > 40) ctx.DrawText(Trim(ip, 10 * fk, rest, false, st.Muted), new Point(x1, ty + 1));
        }
        else if (DeviceIps is not null && DeviceIps.TryGetValue(d.Key, out var mip) && mip.Length > 0)
        {
            var ipT = Trim(mip, 10 * fk, infoW - 24, true, mip.StartsWith("DHCP: no") ? Palette.Red : Color.Parse("#4FD1C5"));
            ctx.DrawText(ipT, new Point(tx, ty + lineH));
            double rest = infoW - 24 - ipT.Width - 8;
            if (sub.Length > 0 && rest > 30) ctx.DrawText(Trim("·  " + sub, 10 * fk, rest, false, st.Muted), new Point(tx + ipT.Width + 6, ty + lineH));
        }
        else if (sub.Length > 0) ctx.DrawText(Trim(sub, 10 * fk, infoW - 24, false, st.Muted), new Point(tx, ty + lineH));

        // decorations for NAS/servers (drive bays) and APs
        double portsLeft = plate.X + infoW + 8, portsRight = plate.Right - 12;
        // vendor wordmark (and the UniFi touch display) when the faceplate has room for it
        int estCols = d.Ports.Count > 16 || (d.Ports.Count > 8 && plate.Height >= 2 * UnitH - 4) ? (d.Ports.Count + 1) / 2 + 2 : d.Ports.Count + 1;
        if (st.Logo.Length > 0)
        {
            var logo = Text(st.Logo, st.LogoSize * fk, st.LogoColor, st.LogoBold, false, st.LogoItalic);
            double extra = st.Display ? UnitH * 0.9 + 10 : 0;
            if ((portsRight - portsLeft - logo.Width - 18 - extra) / Math.Max(1, estCols) >= 18 * Math.Min(k, 1.2))
            {
                ctx.DrawText(logo, new Point(portsLeft + 2, plate.Y + Math.Min(UnitH, plate.Height) / 2 - logo.Height / 2));
                portsLeft += logo.Width + 18;
                if (st.Display)
                {
                    var lr = new Rect(portsLeft, plate.Y + Math.Min(UnitH, plate.Height) / 2 - UnitH * 0.22, UnitH * 0.9, UnitH * 0.44);
                    ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#0B1017")), new Pen(new SolidColorBrush(Color.Parse("#7A828C")), 1), lr, 2, 2);
                    var glow = new LinearGradientBrush
                    {
                        StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
                        GradientStops = { new GradientStop(Color.Parse("#1F6FEB"), 0), new GradientStop(Color.Parse("#0B1017"), 1) },
                    };
                    ctx.DrawRectangle(glow, null, lr.Deflate(2.5), 1, 1);
                    var t = Text(d.Ip.Length > 0 ? d.Ip : "UniFi", 7 * fk, Colors.White);
                    if (t.Width < lr.Width - 6) ctx.DrawText(t, new Point(lr.X + 4, lr.Center.Y - t.Height / 2));
                    portsLeft += lr.Width + 12;
                }
            }
        }
        if (d.Kind is "nas" or "server" && d.Virtual.Length == 0 && plate.Height >= 40)
        {
            // drive sleds: NAS = vertical bays, server = rows of horizontal sleds
            double bayArea = Math.Min((d.Kind == "nas" ? 150 : 240) * k, (portsRight - portsLeft) * 0.5);
            int cols = d.Kind == "nas" ? 4 : 3, rowsB = d.Kind == "nas" ? 1 : Math.Max(1, (int)((plate.Height - 8) / (16 * k)));
            double bw = (bayArea - (cols - 1) * 4) / cols, bh = (plate.Height - 10 - (rowsB - 1) * 3) / rowsB;
            for (int r0 = 0; r0 < rowsB; r0++)
                for (int i = 0; i < cols; i++)
                {
                    var br = new Rect(portsLeft + i * (bw + 4), plate.Y + 5 + r0 * (bh + 3), bw, bh);
                    ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#1B1F26")), new Pen(new SolidColorBrush(Color.Parse("#3A414D")), 1), br, 2, 2);
                    var led = (i + r0) % 3 == 0 ? Palette.Green : Color.Parse("#3A414D");
                    if (d.Kind == "nas") ctx.DrawEllipse(new SolidColorBrush(led), null, new Point(br.X + bw / 2, br.Bottom - 5), 1.8, 1.8);
                    else ctx.DrawEllipse(new SolidColorBrush(led), null, new Point(br.Right - 5, br.Y + bh / 2), 1.6, 1.6);
                }
            portsLeft += bayArea + 14;
        }
        else if (d.Kind == "ap")
        {
            var c = new Point(portsLeft + 16 * k, plate.Y + plate.Height / 2);
            ctx.DrawEllipse(new SolidColorBrush(st.Light ? Color.Parse("#F4F6F8") : Color.Parse("#1B1F26")), new Pen(new SolidColorBrush(Palette.Blue, 0.7), 1.5), c, 12 * k, Math.Min(12 * k, plate.Height / 2 - 4));
            ctx.DrawEllipse(new SolidColorBrush(Palette.Blue), null, c, 2.5, 2.5);
            portsLeft += 40 * k;
        }

        var ports = d.Ports;
        int n = ports.Count;
        if (n == 0)
        {
            ctx.DrawText(Text("ports unknown — right-click → Set model / Ports", 10.5, st.Muted), new Point(portsLeft, plate.Y + plate.Height / 2 - 7));
            return;
        }
        int rows = n > 16 || (n > 8 && plate.Height >= 2 * UnitH - 4) ? 2 : 1;
        // blocks: catalog blocks, else copper vs. SFP cages (an SFP group sits apart like on the real faceplate)
        var segs = new List<(int start, int count)>();
        for (int i = 0; i < n; i++)
        {
            if (i == 0 || SegKey(ports[i]) != SegKey(ports[i - 1])) segs.Add((i, 1));
            else segs[^1] = (segs[^1].start, segs[^1].count + 1);
        }
        bool tight = rows == 2 && plate.Height < 60;
        bool tightK = tight && UnitH < 56;
        double fk2 = Math.Min(K, 1.4);
        double pk = Low ? Math.Max(K, 0.7) : K;
        double labelH = Low ? 0 : (tightK ? 7.5 : 11) * (tightK ? 1 : fk2), labelSize = (tightK ? 7 : 8.5) * (tightK ? 1 : fk2), rowGap = tightK ? 2 : 4;
        double maxPh = 19 * pk, maxPw = 24 * pk;
        double ph = rows == 1 ? Math.Min(maxPh, plate.Height - labelH - (Low ? 6 : 8)) : Math.Min(maxPh, (plate.Height - 2 * labelH - 4 - rowGap) / 2);
        ph = Math.Max(Low ? 6 : 8, ph);
        double avail = portsRight - portsLeft;
        double gap = 4, groupGap = 6, segGap = 12;
        int SegCols(int count) => rows == 1 ? count : (count + 1) / 2;
        int totalCols = segs.Sum(sg => SegCols(sg.count));
        int autoGaps = segs.Sum(sg => (SegCols(sg.count) - 1) / 6);
        double fixedGaps = autoGaps * groupGap + (segs.Count - 1) * segGap;
        double cap = Math.Min(maxPw, ph * (Low && rows == 2 ? 1.8 : 1.3));
        double pw = Math.Min(cap, (avail - fixedGaps) / totalCols - gap);
        if (pw < 10)
        {
            gap = 2; groupGap = 3; segGap = 7;
            fixedGaps = autoGaps * groupGap + (segs.Count - 1) * segGap;
            pw = Math.Min(Math.Max(cap, 10), (avail - fixedGaps) / totalCols - gap);
            if (pw < 5) { gap = 0.5; pw = Math.Max(1.5, (avail - fixedGaps) / totalCols - gap); }   // very many ports: small, but on the faceplate
        }
        double usedW = totalCols * (pw + gap) + autoGaps * groupGap + (segs.Count - 1) * segGap;
        double px0 = d.Kind is "nas" or "server" or "ap" ? portsRight - usedW : portsLeft;
        double blockH = rows * ph + (rows == 2 ? rowGap : 0);
        double py0 = plate.Y + (plate.Height - blockH) / 2 + (rows == 1 ? labelH / 2 : 0);

        double segX = px0;
        foreach (var (start, count) in segs)
        {
            int cols = SegCols(count);
            for (int j = 0; j < count; j++)
            {
                int i = start + j;
                var p = ports[i];
                int col = rows == 1 ? j : j / 2, row = rows == 1 ? 0 : j % 2;
                var r = new Rect(segX + col * (pw + gap) + (col / 6) * groupGap, py0 + row * (ph + rowGap), pw, ph);
                DrawPort(ctx, d, p, r, ghost);
                if (Low || pw < 13 && col % 4 != 0 && j != count - 1 && j != count - 2) continue;
                var lbl = Text(p.ShortLabel, labelSize, st.Label);
                double ly = row == 0 ? r.Y - labelH - (tight ? 0 : 1) : r.Bottom + (tight ? 0 : 1);
                ctx.DrawText(lbl, new Point(r.X + (pw - lbl.Width) / 2, ly));
            }
            segX += cols * (pw + gap) + ((cols - 1) / 6) * groupGap + segGap;
        }
    }

    private static string SegKey(RackPort p) => p.Block >= 0 ? "b" + p.Block : p.IsCage ? "cage" : "cu";

    private static readonly Color Metal = Color.Parse("#9AA3B2");

    private static Color? SpeedColor(string speed) => speed switch
    {
        "2.5G" => Color.Parse("#4DB6AC"), "5G" => Color.Parse("#81C784"), "10G" => Color.Parse("#4FC3F7"),
        "25G" => Color.Parse("#BA68C8"), "40G" or "100G" => Color.Parse("#FF8A1E"), _ => null,
    };

    // ---------------------------------------------------------------- cable colours + network filter

    private static readonly Color TrunkColor = Color.Parse("#CFD8DC");

    private (RackDevice? a, RackDevice? b) Ends(RackCable c) =>
        (Devices?.FirstOrDefault(d => d.U >= 0 && d.Is(c.FromDevice)), Devices?.FirstOrDefault(d => d.U >= 0 && d.Is(c.ToDevice)));

    /// <summary>VLAN a cable carries untagged (access end wins), -1 = trunk only, 0 = no plan on either end.</summary>
    private int CableVlan(RackCable c)
    {
        if (Plan is not { } plan) return 0;
        var pa = plan.Get(c.FromDevice, c.FromPort);
        var pb = c.ToPort.Length > 0 ? plan.Get(c.ToDevice, c.ToPort) : null;
        if (pa is null && pb is null) return 0;
        foreach (var p in new[] { pa, pb })
            if (p is { Mode: "access" }) return p.Pvid;
        if (pa is { Mode: "trunk" } || pb is { Mode: "trunk" }) return -1;
        return 0;
    }

    private string CableVlanText(RackCable c)
    {
        int v = CableVlan(c);
        if (v == 0 || Plan is null) return "";
        if (v == -1) return "trunk";
        return Plan.Vlan(v) is { } pv ? "VLAN " + pv.Label + (pv.Subnet.Length > 0 ? "  " + pv.Subnet : "") : $"VLAN {v}";
    }

    /// <summary>One colour per pair of devices (all patch cables from the patch panel to a switch look alike).</summary>
    private Color PairColor(RackCable c)
    {
        var pairs = new List<string>();
        if (Cables is not null)
            foreach (var x in Cables)
            {
                var k = PairKey(x);
                if (!pairs.Contains(k)) pairs.Add(k);
            }
        int i = pairs.IndexOf(PairKey(c));
        if (i < 0) i = Math.Abs(PairKey(c).GetHashCode());
        return Color.Parse(RackCable.CableColors[i % RackCable.CableColors.Length]);
    }

    private static string PairKey(RackCable c) => string.CompareOrdinal(c.FromDevice, c.ToDevice) < 0 ? c.FromDevice + "|" + c.ToDevice : c.ToDevice + "|" + c.FromDevice;

    private Color CableColor(RackCable c)
    {
        if (!c.Manual) return Color.Parse(c.ColorHex);
        switch (CableColorMode)
        {
            case "manual": return Color.Parse(c.ColorHex);
            case "pair": return PairColor(c);
            default:
                int v = CableVlan(c);
                if (v == -1) return TrunkColor;
                if (v > 0 && Plan?.Vlan(v) is { } pv) return Color.Parse(pv.ColorHex);
                return PairColor(c);
        }
    }

    private Color FilterColor =>
        NetFilter.StartsWith("vlan:") && int.TryParse(NetFilter[5..], out var v) && Plan?.Vlan(v) is { } pv ? Color.Parse(pv.ColorHex) : Palette.Yellow;

    /// <summary>Does this port belong to the filtered VLAN / IP range (plan, or devices the scan learned on it)?</summary>
    private bool PortMatches(RackDevice d, RackPort p)
    {
        var f = NetFilter;
        if (f.Length == 0) return true;
        uint net = 0; int bits = 0; bool haveNet = false;
        if (f.StartsWith("vlan:") && int.TryParse(f[5..], out var v))
        {
            if (Plan is { } plan)
            {
                if (plan.Get(d.Key, p.Name) is { } pp && plan.Carries(pp, v)) return true;
                if (plan.Vlan(v) is { } pv && Ip4.TryCidr(pv.Subnet, out net, out bits)) haveNet = true;
            }
        }
        else if (f.StartsWith("net:")) haveNet = Ip4.TryCidr(f[4..], out net, out bits);
        if (!haveNet) return false;
        foreach (var x in p.Devices)
            if (Ip4.TryParse(x.Ip, out var ip) && Ip4.In(ip, net, bits)) return true;
        return false;
    }

    private bool FilterNet(out uint net, out int bits)
    {
        net = 0; bits = 0;
        if (NetFilter.StartsWith("net:")) return Ip4.TryCidr(NetFilter[4..], out net, out bits);
        return NetFilter.StartsWith("vlan:") && int.TryParse(NetFilter[5..], out var v) && Plan?.Vlan(v) is { } pv && Ip4.TryCidr(pv.Subnet, out net, out bits);
    }

    private bool CableVisible(RackCable c)
    {
        if (!ShowCables)
        {
            // hidden: only the cable of the selected port stays visible, so you can still trace one link
            if (SelectedDevice is not { } sd || SelectedPort is not { } sp || !c.Touches(sd, sp.Name)) return false;
        }
        if (NetFilter.Length == 0) return true;
        var (a, b) = Ends(c);
        if (a is not null && a.FindPort(c.FromPort) is { } pa && PortMatches(a, pa)) return true;
        if (b is not null && c.ToPort.Length > 0 && b.FindPort(c.ToPort) is { } pb && PortMatches(b, pb)) return true;
        // a cable whose far end is a rack device with an address in the range (e.g. the NAS on the switch)
        if (FilterNet(out var net, out var bits))
            foreach (var d in new[] { a, b })
                if (d is not null && Ip4.TryParse(d.Ip, out var ip) && Ip4.In(ip, net, bits)) return true;
        return false;
    }

    private void DrawVlanMark(DrawingContext ctx, NetworkPlan plan, PortPlan vp, Rect r)
    {
        double k = Math.Min(K, 1.4);
        if (vp.Mode == "off")
        {
            ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#3A1E22")), null, r.Deflate(1.5), 1, 1);
            ctx.DrawLine(new Pen(new SolidColorBrush(Palette.Red), 1.3), new Point(r.X + 3, r.Bottom - 3), new Point(r.Right - 3, r.Y + 3));
            return;
        }
        if (vp.Pvid > 0 && plan.Vlan(vp.Pvid) is { } nv)
            ctx.DrawRectangle(new SolidColorBrush(Color.Parse(nv.ColorHex), vp.Mode == "trunk" ? 0.35 : 0.6), null, r.Deflate(1.5), 1, 1);
        else if (vp.Pvid > 0)
            ctx.DrawRectangle(new SolidColorBrush(Palette.Red, 0.5), null, r.Deflate(1.5), 1, 1);
        if (vp.Mode == "trunk")
        {
            var tagged = plan.CarriedVlans(vp).Where(v => v != vp.Pvid).Select(v => plan.Vlan(v)).Where(v => v is not null).Take(8).ToList();
            double sw = (r.Width - 3) / Math.Max(1, tagged.Count);
            for (int i = 0; i < tagged.Count; i++)
                ctx.DrawRectangle(new SolidColorBrush(Color.Parse(tagged[i]!.ColorHex)), null, new Rect(r.X + 1.5 + i * sw, r.Bottom - 4, sw, 2.5));
        }
        if (r.Width >= 14 && r.Height >= 11)
        {
            var t = Text(vp.Mode == "trunk" ? "T" : vp.Pvid.ToString(), (vp.Pvid >= 100 ? 6.5 : 7.5) * k, Colors.White, true);
            if (t.Width < r.Width - 2) ctx.DrawText(t, new Point(r.Center.X - t.Width / 2, r.Center.Y - t.Height / 2));
        }
    }

    private void DrawPort(DrawingContext ctx, RackDevice d, RackPort p, Rect r, bool ghost)
    {
        if (!ghost)
        {
            _portHits.Add((r, d, p));
            _portCenters[PortKey(d, p.Name)] = r.Center;
        }
        double pw = r.Width, ph = r.Height;
        bool hl = d.Matches(HighlightSwitch) && p.Name.Equals(HighlightPort, StringComparison.OrdinalIgnoreCase);
        bool sel = !ghost && SelectedPort == p;
        bool hov = _hoverPort is { } h && h.p == p;
        bool cableHl = _hoverCable is not null && _hoverCable.Touches(d, p.Name);
        var media = p.EffectiveMedia;
        bool cage = p.IsCage;
        var fill = (hl && BlinkPhase) || cableHl ? Palette.Accent : cage ? Color.Parse("#07090C") : Color.Parse("#0E1116");
        var idle = cage ? Metal : media == "jack" ? Color.Parse("#6B7380") : Color.Parse("#4A525F");
        var border = sel ? Palette.Yellow : hov ? Colors.White : cableHl ? Palette.Accent : idle;
        double bw = sel || hl || cableHl ? 2 : cage ? 1.3 : 1;
        var pen = new Pen(new SolidColorBrush(border), bw);
        if (media == "combo" && !(sel || hov || hl || cableHl)) pen = new Pen(new SolidColorBrush(Metal), 1, new DashStyle(new double[] { 2, 1.5 }, 0));
        ctx.DrawRectangle(new SolidColorBrush(fill), pen, r, cage ? 1 : 2, cage ? 1 : 2);
        if (media == "air")
        {
            // radio: antenna dot with two arcs on each side
            var tc = new SolidColorBrush(Palette.Teal);
            var c0 = r.Center;
            double rad = Math.Min(pw, ph) / 2 - 1;
            ctx.DrawEllipse(tc, null, c0, Math.Max(1.5, rad / 4), Math.Max(1.5, rad / 4));
            foreach (var k0 in new[] { 0.55, 0.9 })
            {
                var g = new StreamGeometry();
                using (var gc = g.Open())
                {
                    double rr = rad * k0;
                    gc.BeginFigure(new Point(c0.X - rr * 0.7, c0.Y - rr * 0.7), false);
                    gc.ArcTo(new Point(c0.X - rr * 0.7, c0.Y + rr * 0.7), new Size(rr, rr), 0, false, SweepDirection.CounterClockwise);
                    gc.EndFigure(false);
                    gc.BeginFigure(new Point(c0.X + rr * 0.7, c0.Y - rr * 0.7), false);
                    gc.ArcTo(new Point(c0.X + rr * 0.7, c0.Y + rr * 0.7), new Size(rr, rr), 0, false, SweepDirection.Clockwise);
                    gc.EndFigure(false);
                }
                ctx.DrawGeometry(null, new Pen(tc, 1.2), g);
            }
        }
        else if (media == "coax")
        {
            var c0 = r.Center; double rr = Math.Min(pw, ph) / 2 - 1.5;
            ctx.DrawEllipse(new SolidColorBrush(Color.Parse("#B8A14A")), new Pen(new SolidColorBrush(Color.Parse("#6B5B22")), 1), c0, rr, rr);
            ctx.DrawEllipse(new SolidColorBrush(Color.Parse("#1A1A1A")), null, c0, rr / 3, rr / 3);
        }
        else if (media == "pon")
        {
            // SC/APC fiber port: green connector body
            if (pw >= 8 && ph >= 8) ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#2E7D32")), null, new Rect(r.X + pw * 0.3, r.Y + ph * 0.25, pw * 0.4, ph * 0.5), 1, 1);
        }
        else if (cage)
        {
            // SFP cage: inner slot instead of the RJ45 latch
            if (pw >= 9 && ph >= 9)
                ctx.DrawRectangle(null, new Pen(new SolidColorBrush(Color.Parse("#3A414D")), 1), new Rect(r.X + 2.5, r.Y + ph * 0.45, pw - 5, ph * 0.45 - 2));
        }
        else if (pw >= 14 && ph >= 14) ctx.DrawRectangle(new SolidColorBrush(Color.Parse(media == "jack" ? "#3A414D" : "#2B3038")), null, new Rect(r.X + pw / 2 - 4, r.Bottom - 5, 8, 5));
        bool onPath = !ghost && PathPorts is { } pp0 && pp0.Contains(PortKey(d, p.Name));
        if (!ghost && ShowVlans && Plan is { } plan && plan.Get(d.Key, p.Name) is { } vp)
            DrawVlanMark(ctx, plan, vp, r);
        if (onPath) ctx.DrawRectangle(null, new Pen(new SolidColorBrush(Palette.Yellow), 2.2), r.Inflate(2), 3, 3);
        if (!ghost && NetFilter.Length > 0)
        {
            if (PortMatches(d, p)) ctx.DrawRectangle(null, new Pen(new SolidColorBrush(FilterColor), 1.6), r.Inflate(1.5), 2, 2);
            else ctx.DrawRectangle(new SolidColorBrush(Colors.Black, 0.55), null, r, 2, 2);
        }
        if (!ghost)
        {
            var key = PortKey(d, p.Name);
            if (PortLeases is { } pl && pl.TryGetValue(key, out var ls))
            {
                // host plugged in: small screen icon under the port, in its VLAN colour (grey = no address)
                var hc = ls.Severity == "ok" && Plan?.Vlan(ls.Vlan) is { } hv ? Color.Parse(hv.ColorHex) : ls.Severity == "ok" ? Palette.Green : Color.Parse("#8A93A0");
                double s = Math.Max(5, Math.Min(9, pw * 0.5));
                var hr = new Rect(r.Center.X - s / 2, r.Bottom - s - 1.5, s, s * 0.72);
                ctx.DrawRectangle(new SolidColorBrush(hc), new Pen(new SolidColorBrush(Colors.Black, 0.7), 1), hr, 1, 1);
            }
            if (PortIssues is { } pi && pi.TryGetValue(key, out var sevText))
            {
                var sev = sevText.Split('\n')[0];
                var ic = sev == "error" ? Palette.Red : Palette.Yellow;
                ctx.DrawRectangle(null, new Pen(new SolidColorBrush(ic), 1.8), r.Inflate(2.5), 3, 3);
                double rr = Math.Max(3, Math.Min(4.5, pw / 4));
                ctx.DrawEllipse(new SolidColorBrush(ic), new Pen(new SolidColorBrush(Colors.Black, 0.6), 1), new Point(r.Right + 1, r.Y - 1), rr, rr);
            }
            if (_reveal is { } rv && rv.p == p && DateTime.UtcNow < _revealUntil)
                ctx.DrawRectangle(null, new Pen(new SolidColorBrush(Colors.White), 2.5), r.Inflate(5), 4, 4);
            if (IsSelected(d, p))
            {
                ctx.DrawRectangle(new SolidColorBrush(Palette.Accent, 0.35), new Pen(new SolidColorBrush(Palette.Accent), 2), r.Inflate(1), 2, 2);
            }
        }
        // speed stripe along the top edge (2.5G teal, 10G blue, 25G purple, 40/100G orange)
        if (SpeedColor(p.EffectiveSpeed) is { } sc)
            ctx.DrawRectangle(new SolidColorBrush(sc), null, new Rect(r.X + 1, r.Y + 0.5, pw - 2, Math.Min(2.5, ph / 5)));
        // PoE: yellow corner (solid = supplies power, outline = powered by PoE)
        if (p.Poe.Length > 0)
        {
            double s = Math.Max(3.5, Math.Min(6, pw / 3.5));
            var tri = new StreamGeometry();
            using (var g = tri.Open())
            {
                g.BeginFigure(new Point(r.Right - 0.5, r.Bottom - 0.5 - s), true);
                g.LineTo(new Point(r.Right - 0.5, r.Bottom - 0.5));
                g.LineTo(new Point(r.Right - 0.5 - s, r.Bottom - 0.5));
                g.EndFigure(true);
            }
            if (p.Poe == "in") ctx.DrawGeometry(null, new Pen(new SolidColorBrush(Palette.Yellow), 1), tri);
            else if (Plan?.IsPoeOff(d.Key, p.Name) == true)
            {
                // PoE switched off: grey outline with a red slash
                ctx.DrawGeometry(null, new Pen(new SolidColorBrush(Color.Parse("#8A919C")), 1), tri);
                ctx.DrawLine(new Pen(new SolidColorBrush(Palette.Red), 1.3), new Point(r.Right - 0.5 - s, r.Bottom - 0.5), new Point(r.Right - 0.5, r.Bottom - 0.5 - s));
            }
            else ctx.DrawGeometry(new SolidColorBrush(p.Poe == "out++" ? Palette.Accent : Palette.Yellow), null, tri);
        }
        if (media is not "jack" and not "air")
        {
            var led = p.Devices.Count > 0 ? (p.Uplink ? Palette.Blue : Palette.Green) : p.Running == true ? Color.Parse("#5A6270") : Color.Parse("#2E333B");
            ctx.DrawEllipse(new SolidColorBrush(led), null, new Point(r.X + Math.Min(4, pw / 3), r.Y + Math.Min(4.5, ph / 3)), Math.Min(2, pw / 6), Math.Min(2, pw / 6));
        }
        if (p.Disabled) ctx.DrawLine(new Pen(new SolidColorBrush(Palette.Red), 1.2), new Point(r.X + 3, r.Bottom - 3), new Point(r.Right - 3, r.Y + 3));
        if (p.Socket.Length > 0) ctx.DrawRectangle(new SolidColorBrush(Palette.Accent), null, new Rect(r.Right - 6, r.Y + 2, 4, 4), 1, 1);
    }

    private void DrawCable(DrawingContext ctx, RackCable c, bool suggested)
    {
        if (!CableGeom(c, out var a, out var b, out var c1, out var c2)) return;
        bool hov = c == _hoverCable || (c == _pressCable && _mode is Mode.BendCable or Mode.MoveCableEnd);
        var col = CableColor(c);
        if (PathCables is { } pc && pc.Contains(c))
            DrawBezier(ctx, a, c1, c2, b, Palette.Yellow, 9, 0.45, false);
        bool radio = !suggested && IsRadio(c);
        if (radio) DrawBezier(ctx, a, c1, c2, b, col, hov ? 3.5 : 2.5, 0.95, true);
        else if (suggested) DrawBezier(ctx, a, c1, c2, b, col, hov ? 3 : 2, hov ? 0.95 : 0.5, true);
        else DrawBezier(ctx, a, c1, c2, b, col, hov ? 4.5 : 3.2, hov ? 1 : 0.88, false);
        if (!suggested)
        {
            DrawPlug(ctx, a, col);
            DrawPlug(ctx, b, col);
            if (hov)
            {
                var m = Bez(a, c1, c2, b, 0.5);
                ctx.DrawEllipse(new SolidColorBrush(Colors.White), new Pen(new SolidColorBrush(col), 2), m, 5, 5);
            }
        }
        else
        {
            ctx.DrawEllipse(null, new Pen(new SolidColorBrush(col, 0.8), 1.5), a, 4, 4);
            ctx.DrawEllipse(null, new Pen(new SolidColorBrush(col, 0.8), 1.5), b, 4, 4);
        }
    }

    /// <summary>A "cable" between two radio ports is the wireless link of a PtP pair: drawn dashed.</summary>
    private bool IsRadio(RackCable c) =>
        Devices?.FirstOrDefault(d => d.Is(c.FromDevice))?.FindPort(c.FromPort) is { IsAir: true } ||
        Devices?.FirstOrDefault(d => d.Is(c.ToDevice))?.FindPort(c.ToPort) is { IsAir: true };

    private static void DrawBezier(DrawingContext ctx, Point a, Point c1, Point c2, Point b, Color col, double thick, double opacity, bool dashed)
    {
        var geo = new StreamGeometry();
        using (var g = geo.Open())
        {
            g.BeginFigure(a, false);
            g.CubicBezierTo(c1, c2, b);
            g.EndFigure(false);
        }
        using (ctx.PushOpacity(opacity))
        {
            if (!dashed) ctx.DrawGeometry(null, new Pen(new SolidColorBrush(Colors.Black, 0.6), thick + 2.5) { LineCap = PenLineCap.Round }, geo);
            var pen = new Pen(new SolidColorBrush(col), thick) { LineCap = PenLineCap.Round };
            if (dashed) pen.DashStyle = new DashStyle(new double[] { 2.5, 2 }, 0);
            ctx.DrawGeometry(null, pen, geo);
            if (!dashed) ctx.DrawGeometry(null, new Pen(new SolidColorBrush(Colors.White, 0.18), Math.Max(1, thick / 3)) { LineCap = PenLineCap.Round }, geo);
        }
    }

    private void DrawPlug(DrawingContext ctx, Point p, Color col)
    {
        if (Low) { ctx.DrawRectangle(new SolidColorBrush(col), new Pen(new SolidColorBrush(Colors.Black, 0.5), 1), new Rect(p.X - 3.5, p.Y - 3.5, 7, 7), 1.5, 1.5); return; }
        ctx.DrawRectangle(new SolidColorBrush(col), new Pen(new SolidColorBrush(Colors.Black, 0.5), 1), new Rect(p.X - 5, p.Y - 5, 10, 10), 2, 2);
        ctx.DrawRectangle(new SolidColorBrush(Colors.White, 0.35), null, new Rect(p.X - 3, p.Y - 3, 6, 2), 1, 1);
    }

    private void DrawPortHover(DrawingContext ctx, RackDevice d, RackPort p)
    {
        var head = $"{d.Name}  {p.Name}" + (p.DefaultName.Length > 0 && p.DefaultName != p.Name ? $" ({p.DefaultName})" : "") +
                   (p.Socket.Length > 0 ? $"   socket {p.Socket}" : "") + (p.Disabled ? "   disabled" : p.Running == false ? "   link down" : "");
        var lines = new List<(string text, Color c, bool bold, bool mono)> { (head, Palette.Accent, true, false) };
        if (p.TypeText.Length > 0 && (p.Media.Length > 0 || p.IsCage || p.Poe.Length > 0)) lines.Add((p.TypeText, Color.Parse("#C8CDD6"), false, false));
        if (p.Poe.StartsWith("out") && Plan?.IsPoeOff(d.Key, p.Name) == true) lines.Add(("PoE turned OFF on this port", Palette.Red, true, false));
        if (DeviceIps is not null && DeviceIps.TryGetValue(d.Key, out var dip) && dip.Length > 0)
            lines.Add(($"{d.Name}: {dip}", Color.Parse("#4FD1C5"), false, false));
        if (PortNet is not null && PortNet.TryGetValue(PortKey(d, p.Name), out var pn))
            foreach (var (t, i) in pn.Split('\n').Select((t, i) => (t, i))) lines.Add((t, t.StartsWith("✖") ? Palette.Red : Palette.Teal, i == 0, false));
        else if (Plan is { } pl && pl.Get(d.Key, p.Name) is { } ppl)
            lines.Add(("VLAN plan: " + pl.Describe(ppl) + (ppl.Pvid > 0 && pl.Vlan(ppl.Pvid) is { Subnet.Length: > 0 } pv ? $"   ({pv.Subnet})" : ""), Palette.Teal, true, false));
        if (p.Comment.Length > 0) lines.Add((p.Comment, Palette.Muted, false, false));
        if (PortLeases is { } tl && tl.TryGetValue(PortKey(d, p.Name), out var tls))
        {
            var col = tls.Severity == "ok" ? Palette.Green : tls.Severity == "warn" ? Palette.Yellow : Palette.Red;
            lines.Add(($"{(tls.Host.Name.Length > 0 ? tls.Host.Name : "Host")}   {tls.IpText}   {(tls.Vlan > 0 ? "VLAN " + tls.Vlan : "")}   ({tls.ModeText})", col, true, false));
            lines.Add((tls.Status, col, false, false));
        }
        if (PortIssues is { } ti && ti.TryGetValue(PortKey(d, p.Name), out var it))
        {
            var parts = it.Split('\n');
            var col = parts[0] == "error" ? Palette.Red : Palette.Yellow;
            foreach (var t in parts.Skip(1).Take(3)) lines.Add(((parts[0] == "error" ? "✖ " : "▲ ") + (t.Length > 110 ? t[..108] + "…" : t), col, false, false));
        }
        var cab = Cables?.FirstOrDefault(c => c.Touches(d, p.Name));
        if (cab is not null)
        {
            bool fromHere = d.Is(cab.FromDevice) && cab.FromPort.Equals(p.Name, StringComparison.OrdinalIgnoreCase);
            var od = fromHere ? cab.ToDevice : cab.FromDevice;
            var op = fromHere ? cab.ToPort : cab.FromPort;
            var other = Devices?.FirstOrDefault(x => x.Is(od));
            lines.Add(($"cable → {(other?.Name ?? od)} {op}" + (other is { Ip.Length: > 0 } && other.Ip != other.Name ? $"  ({other.Ip})" : ""), CableColor(cab), true, false));
            CableInfoLines(cab, lines);
        }
        if (p.Devices.Count == 0 && !d.Planned) lines.Add(("no devices learned on this port", Palette.Muted, false, false));
        foreach (var x in p.Devices.Take(6))
        {
            lines.Add((x.DisplayName + (x.Type.Length > 0 ? "   " + x.Type : ""), Colors.White, true, false));
            lines.Add(($"{(x.Ip.Length > 0 ? x.Ip : "no IP"),-16} {x.Mac}{(x.Vlan.Length > 0 ? "   vlan " + x.Vlan : "")}", Color.Parse("#C8CDD6"), false, true));
        }
        if (p.Devices.Count > 6) lines.Add(($"+ {p.Devices.Count - 6} more", Palette.Muted, false, false));
        lines.Add((cab is null ? "drag to another port: add cable  ·  right-click: copy" : "drag: re-plug the cable  ·  right-click: disconnect / copy", Color.Parse("#6B7380"), false, false));
        DrawTooltip(ctx, lines, _portHits.FirstOrDefault(x => x.p == p).r);
    }

    private void DrawCableHover(DrawingContext ctx, RackCable cable)
    {
        var fromDev = Devices?.FirstOrDefault(d => d.Is(cable.FromDevice));
        var toDev = Devices?.FirstOrDefault(d => d.Is(cable.ToDevice));
        var lines = new List<(string text, Color c, bool bold, bool mono)>
        {
            (cable.Manual ? "Cable" + (CableVlanText(cable) is { Length: > 0 } vt ? "   ·   " + vt : "") : "Suggested cable (from scan MAC tables)", CableColor(cable), true, false),
        };
        void End(RackDevice? dv, string port)
        {
            if (dv is null) return;
            string ip = DeviceIps is not null && DeviceIps.TryGetValue(dv.Key, out var di) && di.Length > 0 ? di : dv.Ip != dv.Name ? dv.Ip : "";
            lines.Add(($"{dv.Name}  {(port.Length > 0 ? port : "(port unknown)")}   {ip}", Colors.White, true, false));
            if (port.Length > 0 && PortNet is not null && PortNet.TryGetValue(PortKey(dv, port), out var pn))
                foreach (var t in pn.Split('\n')) lines.Add(("   " + t, t.StartsWith("✖") ? Palette.Red : Palette.Teal, false, false));
        }
        End(fromDev, cable.FromPort);
        lines.Add(("  ↕", Palette.Muted, false, false));
        End(toDev, cable.ToPort);
        CableInfoLines(cable, lines);
        lines.Add((cable.Manual ? "drag: re-route  ·  double-click: straighten  ·  right-click: details / colour / delete"
                                : "right-click: keep as cable / hide", Color.Parse("#6B7380"), false, false));
        DrawTooltip(ctx, lines, new Rect(_mouse.X - 5, _mouse.Y - 5, 10, 10));
    }

    /// <summary>What is written down about the cable: "C-001 · Cat6 · Blue · 2 m · panel PP1 12" and the notes.</summary>
    private void CableInfoLines(RackCable c, List<(string text, Color c, bool bold, bool mono)> lines)
    {
        if (!c.Manual || c.Info.IsEmpty) return;
        var sum = CableSchedule.Line(c, Devices ?? Array.Empty<RackDevice>()).Summary;
        if (sum.Length > 0) lines.Add((sum, Palette.Yellow, true, false));
        var note = c.Info.Notes.Replace('\n', ' ');
        if (note.Length > 0) lines.Add((note.Length > 110 ? note[..108] + "…" : note, Color.Parse("#C8CDD6"), false, false));
    }

    private void DrawTooltip(DrawingContext ctx, List<(string text, Color c, bool bold, bool mono)> lines, Rect anchor)
    {
        var texts = lines.Select(l => Text(l.text, l.bold ? 12 : 11.5, l.c, l.bold, l.mono)).ToList();
        double w = texts.Max(t => t.Width) + 20, h = texts.Sum(t => t.Height + 1) + 14;
        double bx = Math.Max(4, Math.Min(anchor.X, Bounds.Width - w - 8));
        double by = anchor.Bottom + 14;
        if (by + h > Bounds.Height - 4) by = Math.Max(4, anchor.Y - h - 8);
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#F2101318")), new Pen(new SolidColorBrush(Palette.Accent), 1), new Rect(bx, by, w, h), 6, 6);
        double y = by + 7;
        foreach (var t in texts) { ctx.DrawText(t, new Point(bx + 10, y)); y += t.Height + 1; }
    }

    // ---------------------------------------------------------------- hit testing

    private (RackDevice d, RackPort p)? PortAt(Point pt)
    {
        var h = _portHits.FirstOrDefault(x => x.r.Inflate(2).Contains(pt));
        return h.p is null ? null : (h.d, h.p);
    }

    private RackCable? CableAt(Point pt, bool suggested)
    {
        var list = suggested ? Suggested : Cables;
        if (list is null) return null;
        if (!ShowCables) list = list.Where(CableVisible).ToList();
        RackCable? best = null;
        double bestD = 7;
        foreach (var c in list)
        {
            if (!CableVisible(c) || !CableGeom(c, out var a, out var b, out var c1, out var c2)) continue;
            for (int i = 0; i <= 40; i++)
            {
                var q = Bez(a, c1, c2, b, i / 40.0);
                double dd = Math.Sqrt((pt.X - q.X) * (pt.X - q.X) + (pt.Y - q.Y) * (pt.Y - q.Y));
                if (dd < bestD) { bestD = dd; best = c; }
            }
        }
        return best;
    }

    private RackDevice? DeviceAt(Point pt) => _devHits.LastOrDefault(h => h.r.Contains(pt)).d;

    // ---------------------------------------------------------------- pointer

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        _mouse = e.GetPosition(this);
        double moved = Math.Abs(_mouse.X - _pressPt.X) + Math.Abs(_mouse.Y - _pressPt.Y);

        switch (_mode)
        {
            case Mode.PressPort when moved > 5 && _pressDev is not null && _pressPort is not null:
                var existing = Cables?.FirstOrDefault(c => c.Touches(_pressDev, _pressPort.Name));
                if (existing is not null)
                {
                    _pressCable = existing;
                    _movingFromEnd = _pressDev.Is(existing.FromDevice) && existing.FromPort.Equals(_pressPort.Name, StringComparison.OrdinalIgnoreCase);
                    _mode = Mode.MoveCableEnd;
                }
                else _mode = Mode.NewCable;
                break;
            case Mode.PressCable when moved > 3:
                _mode = Mode.BendCable;
                break;
            case Mode.PressDevice when moved > 4 && _pressDev is not null:
                _mode = Mode.MoveDevice;
                _ghostH = _pressDev.EffectiveHeight;
                break;
        }

        // keep the pointer visible while dragging inside a scrolled rack
        if (_mode == Mode.Box) { InvalidateVisual(); EdgeScroll(_mouse); Cursor = new Cursor(StandardCursorType.Cross); return; }
        if (_mode is Mode.NewCable or Mode.MoveCableEnd or Mode.MoveDevice or Mode.BendCable)
            EdgeScroll(_mouse);

        switch (_mode)
        {
            case Mode.NewCable:
            case Mode.MoveCableEnd:
                _hoverPort = PortAt(_mouse);
                Cursor = new Cursor(StandardCursorType.Cross);
                InvalidateVisual();
                return;
            case Mode.BendCable when _pressCable is not null:
                // the curve's midpoint moves 3/4 of a control-point move
                _pressCable.BendX = _origBendX + (_mouse.X - _pressPt.X) / 0.75;
                _pressCable.BendY = _origBendY + (_mouse.Y - _pressPt.Y) / 0.75;
                InvalidateVisual();
                return;
            case Mode.MoveDevice when _pressDev is not null:
                _ghostU = UnitAt(_mouse.Y - _grabDy, _ghostH);
                _ghostRack = RackAt(_mouse.X);
                Cursor = new Cursor(StandardCursorType.SizeAll);
                InvalidateVisual();
                return;
        }

        var np = PortAt(_mouse);
        var nc = np is null ? CableAt(_mouse, false) ?? CableAt(_mouse, true) : null;
        if (!Equals(np, _hoverPort) || nc != _hoverCable)
        {
            _hoverPort = np;
            _hoverCable = nc;
            InvalidateVisual();
        }
        Cursor = np is not null || nc is not null ? new Cursor(StandardCursorType.Hand)
            : DeviceAt(_mouse) is not null ? new Cursor(StandardCursorType.SizeAll) : Cursor.Default;
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_mode != Mode.None) return;
        _hoverPort = null;
        _hoverCable = null;
        InvalidateVisual();
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        Focus();
        var pt = e.GetPosition(this);
        _mouse = _pressPt = pt;
        var props = e.GetCurrentPoint(this).Properties;
        var port = PortAt(pt);
        var cable = port is null ? CableAt(pt, false) : null;
        var sug = port is null && cable is null ? CableAt(pt, true) : null;
        var dev = port is null && cable is null && sug is null ? DeviceAt(pt) : null;

        if (props.IsRightButtonPressed)
        {
            if (port is { } sp && _sel.Count > 1 && IsSelected(sp.d, sp.p)) OpenSelectionMenu();
            else if (port is { } pp) { SelectedDevice = pp.d; SelectedPort = pp.p; OpenPortMenu(pp.d, pp.p); }
            else if (cable is not null) OpenCableMenu(cable);
            else if (sug is not null) OpenSuggestionMenu(sug);
            else if (dev is not null) { SelectedDevice = dev; OpenDeviceMenu(dev); }
            else if (pt.Y < TopPad)
                OpenRackMenu(RackAt(pt.X));
            else if (pt.Y <= UnitY(Math.Max(1, Units)))
                OpenAddMenu(Math.Max(0, Math.Min(Units - 1, (int)((pt.Y - TopPad) / UnitH))), RackAt(pt.X));
            return;
        }
        if (!props.IsLeftButtonPressed) return;

        bool shift = e.KeyModifiers.HasFlag(KeyModifiers.Shift), ctrl = e.KeyModifiers.HasFlag(KeyModifiers.Control);
        bool emptyRack = port is null && cable is null && sug is null && dev is null;
        if (BoxSelect || shift || emptyRack)
        {
            _boxAdd = ctrl;
            if (port is { } bp) { SelectedDevice = bp.d; SelectedPort = bp.p; }
            _mode = Mode.Box;
            e.Pointer.Capture(this);
            return;
        }
        if (ctrl && port is { } cp)
        {
            if (IsSelected(cp.d, cp.p)) _sel.RemoveAll(x => x.d == cp.d && x.p == cp.p); else _sel.Add(cp);
            SelectedDevice = cp.d; SelectedPort = cp.p;
            SelectionDone(false);
            return;
        }

        if (port is { } p)
        {
            SelectedDevice = p.d;
            SelectedPort = p.p;
            if (e.ClickCount == 2 && p.d.Kind != "patch") { _mode = Mode.None; PortConfigRequested?.Invoke(p.d, p.p); e.Handled = true; return; }
            _pressDev = p.d; _pressPort = p.p; _mode = Mode.PressPort;
            e.Pointer.Capture(this);
        }
        else if (cable is not null)
        {
            if (e.ClickCount == 2) { cable.BendX = cable.BendY = 0; InvalidateVisual(); LayoutChanged?.Invoke(); return; }
            _pressCable = cable; _origBendX = cable.BendX; _origBendY = cable.BendY; _mode = Mode.PressCable;
            e.Pointer.Capture(this);
        }
        else if (sug is not null)
        {
            var d = Devices?.FirstOrDefault(x => x.Is(sug.FromDevice));
            if (d is not null) { SelectedDevice = d; SelectedPort = d.FindPort(sug.FromPort); }
        }
        else if (dev is not null)
        {
            SelectedDevice = dev;
            if (e.ClickCount == 2) { _mode = Mode.None; ConfigureRequested?.Invoke(dev); e.Handled = true; return; }
            _pressDev = dev; _mode = Mode.PressDevice; _grabDy = pt.Y - UnitY(dev.U);
            e.Pointer.Capture(this);
        }
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        var pt = e.GetPosition(this);
        var mode = _mode;
        _mode = Mode.None;
        e.Pointer.Capture(null);
        bool changed = false;

        if (mode == Mode.Box)
        {
            var box = new Rect(_pressPt, pt).Normalize();
            var hits = box.Width + box.Height < 6
                ? (PortAt(pt) is { } one ? new List<(RackDevice d, RackPort p)> { one } : new())
                : _portHits.Where(h => h.r.Intersects(box)).Select(h => (h.d, h.p)).ToList();
            var before = _sel.ToList();
            if (!_boxAdd) { _prevSel = before; _sel.Clear(); }
            foreach (var h in hits) if (!IsSelected(h.d, h.p)) _sel.Add(h);
            Cursor = Cursor.Default;
            SelectionDone(!_boxAdd && hits.Count > 0, hits);
            InvalidateVisual();
            return;
        }

        switch (mode)
        {
            case Mode.NewCable when _pressDev is not null && _pressPort is not null:
                if (PortAt(pt) is { } t && !(t.d == _pressDev && t.p == _pressPort) && Cables is not null)
                {
                    Unplug(t.d, t.p.Name);
                    Cables.Add(new RackCable
                    {
                        FromDevice = _pressDev.Key, FromPort = _pressPort.Name, ToDevice = t.d.Key, ToPort = t.p.Name,
                        Manual = true, ColorIndex = NextColor(),
                    });
                    changed = true;
                }
                break;
            case Mode.MoveCableEnd when _pressCable is not null && Cables is not null:
                if (PortAt(pt) is { } t2)
                {
                    var (keepDev, keepPort) = _movingFromEnd ? (_pressCable.ToDevice, _pressCable.ToPort) : (_pressCable.FromDevice, _pressCable.FromPort);
                    bool same = t2.d.Is(_movingFromEnd ? _pressCable.FromDevice : _pressCable.ToDevice) &&
                                t2.p.Name.Equals(_movingFromEnd ? _pressCable.FromPort : _pressCable.ToPort, StringComparison.OrdinalIgnoreCase);
                    bool onOtherEnd = t2.d.Is(keepDev) && t2.p.Name.Equals(keepPort, StringComparison.OrdinalIgnoreCase);
                    if (!same && !onOtherEnd)
                    {
                        foreach (var c in Cables.Where(c => c != _pressCable && c.Touches(t2.d, t2.p.Name)).ToList()) Cables.Remove(c);
                        if (_movingFromEnd) { _pressCable.FromDevice = t2.d.Key; _pressCable.FromPort = t2.p.Name; }
                        else { _pressCable.ToDevice = t2.d.Key; _pressCable.ToPort = t2.p.Name; }
                        changed = true;
                    }
                }
                else { Cables.Remove(_pressCable); changed = true; }   // dropped on nothing = unplugged
                break;
            case Mode.BendCable:
                changed = true;
                break;
            case Mode.MoveDevice when _pressDev is not null && _ghostU >= 0 && _ghostRack != _pressDev.Rack:
                {
                    // into another rack: the slot it was dropped on, else the closest free one there
                    int nu = RackPlacement.Nearest(Devices, Units, _ghostU, _pressDev.EffectiveHeight, _pressDev, _ghostRack);
                    if (nu >= 0) { _pressDev.Rack = _ghostRack; _pressDev.U = nu; changed = true; }
                    break;
                }
            case Mode.MoveDevice when _pressDev is not null && _ghostU >= 0:
                if (_ghostU != _pressDev.U)
                {
                    if (RackPlacement.IsFree(Devices, Units, _ghostU, _pressDev.EffectiveHeight, _pressDev)) _pressDev.U = _ghostU;
                    else RackPlacement.MoveShifting(Devices, _pressDev, _ghostU);   // dropped on other devices: they swap / shift into its place
                    changed = true;
                }
                break;
        }
        _pressCable = null; _pressPort = null; _pressDev = null; _ghostU = -1;
        Cursor = Cursor.Default;
        InvalidateVisual();
        if (changed) { InvalidateMeasure(); LayoutChanged?.Invoke(); }
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Key == Key.Escape && _mode == Mode.None && _sel.Count > 0) { ClearSelection(); e.Handled = true; return; }
        if (e.Key == Key.Escape && _mode != Mode.None)
        {
            if (_mode == Mode.BendCable && _pressCable is not null) { _pressCable.BendX = _origBendX; _pressCable.BendY = _origBendY; }
            _mode = Mode.None; _pressCable = null; _pressPort = null; _pressDev = null; _ghostU = -1;
            InvalidateVisual();
            e.Handled = true;
        }
        else if (e.Key == Key.Delete && _hoverCable is { Manual: true } hc && Cables is not null)
        {
            Cables.Remove(hc); _hoverCable = null; InvalidateVisual(); LayoutChanged?.Invoke(); e.Handled = true;
        }
    }

    private int NextColor()
    {
        var used = Cables?.Select(c => c.ColorIndex % RackCable.CableColors.Length).ToList() ?? new List<int>();
        for (int i = 0; i < RackCable.CableColors.Length; i++) if (!used.Contains(i)) return i;
        return used.Count;
    }

    private void Unplug(RackDevice d, string port)
    {
        if (Cables is null) return;
        foreach (var c in Cables.Where(c => c.Touches(d, port)).ToList()) Cables.Remove(c);
    }

    // ---------------------------------------------------------------- drag & drop from the list

#pragma warning disable CS0618 // DataObject API: still supported in Avalonia 11.3, simplest for in-process drags
    private void OnDragOver(object? sender, DragEventArgs e)
    {
        if (PendingDragKey is null && !e.Data.Contains(DragFormat)) { e.DragEffects = DragDropEffects.None; return; }
        e.DragEffects = DragDropEffects.Copy;
        _ghostH = 1;
        var dp = e.GetPosition(this);
        EdgeScroll(dp);
        _dropU = UnitAt(e.GetPosition(this).Y - UnitH / 2, 1);
        _dropRack = RackAt(e.GetPosition(this).X);
        InvalidateVisual();
    }

    private void OnDrop(object? sender, DragEventArgs e)
    {
        var u = _dropU;
        int rk = RackAt(e.GetPosition(this).X);
        _dropU = -1;
        InvalidateVisual();
        if (u < 0) u = UnitAt(e.GetPosition(this).Y - UnitH / 2, 1);
        var key = PendingDragKey;
        if (string.IsNullOrEmpty(key))
            key = e.Data.Get(DragFormat) switch
            {
                string str => str,
                byte[] b => System.Text.Encoding.Unicode.GetString(b).TrimEnd('\0') is { } k && k.Length > 0 && !k.Contains('\uFFFD') ? k : System.Text.Encoding.UTF8.GetString(b).TrimEnd('\0'),
                _ => null,
            };
        PendingDragKey = null;
        if (!string.IsNullOrEmpty(key))
            DeviceDropped?.Invoke(key, u, rk);
    }
#pragma warning restore CS0618

    public void ClearDropGhost() { if (_dropU >= 0) { _dropU = -1; InvalidateVisual(); } }

    // ---------------------------------------------------------------- menus

    private void OpenPortMenu(RackDevice d, RackPort port)
    {
        var items = new List<object>();
        MenuItem Item(string header, string? value) =>
            new() { Header = header, IsEnabled = !string.IsNullOrEmpty(value), Command = new Cmd(() => Services.Clip.Set(value)) };
        if (Plan is { } plan)
        {
            if (NetSim.Bridges(d) || plan.Get(d.Key, port.Name) is not null)
                items.Add(new MenuItem { Header = "VLAN" + (plan.Get(d.Key, port.Name) is { } cur ? $"   ({plan.Describe(cur)})" : ""), ItemsSource = VlanMenu(plan, new[] { port }, d) });
            if (plan.Host(d.Key, port.Name) is { } host)
                items.Add(new MenuItem { Header = $"Remove host \"{host.Name}\"", Command = new Cmd(() => { plan.ClearHost(d.Key, port.Name); InvalidateVisual(); PlanChanged?.Invoke(); }) });
            else
                items.Add(new MenuItem
                {
                    Header = "Plug in a host (DHCP)",
                    Command = new Cmd(() => { plan.SetHost(d.Key, port.Name, (d.Kind == "patch" ? "PC " : "Host ") + port.Name); InvalidateVisual(); PlanChanged?.Invoke(); }),
                });
            if (port.Poe.StartsWith("out"))
            {
                bool off = plan.IsPoeOff(d.Key, port.Name);
                items.Add(new MenuItem
                {
                    Header = off ? "PoE on (power the device on this port)" : "PoE off (no power on this port)",
                    Command = new Cmd(() => { plan.SetPoe(d.Key, port.Name, off); InvalidateVisual(); PlanChanged?.Invoke(); }),
                });
            }
            items.Add(new Separator());
        }
        var cab = Cables?.FirstOrDefault(c => c.Touches(d, port.Name));
        if (cab is not null)
        {
            items.Add(new MenuItem { Header = "Cable details…", Command = new Cmd(() => CableDetailsRequested?.Invoke(cab)) });
            items.Add(new MenuItem { Header = "Disconnect cable", Command = new Cmd(() => { Cables!.Remove(cab); InvalidateVisual(); LayoutChanged?.Invoke(); }) });
            items.Add(new Separator());
        }
        foreach (var x in port.Devices.Take(15))
        {
            var sub = new MenuItem { Header = x.Short + (x.Mac.Length > 0 ? "   " + x.Mac : "") };
            sub.ItemsSource = new object[]
            {
                Item($"Copy IP   {x.Ip}", x.Ip), Item($"Copy MAC   {x.Mac}", x.Mac), Item($"Copy name   {x.Name}", x.Name),
                Item($"Copy vendor   {x.Vendor}", x.Vendor), new Separator(), Item("Copy all details", x.Details),
            };
            items.Add(sub);
        }
        if (port.Devices.Count > 0) items.Add(new Separator());
        items.Add(Item($"Copy port name   {port.Name}", port.Name));
        if (port.Socket.Length > 0) items.Add(Item($"Copy socket   {port.Socket}", port.Socket));
        if (port.Devices.Count > 0)
            items.Add(Item("Copy all devices on this port", string.Join("\n\n", port.Devices.Select(x => x.Details))));
        new ContextMenu { ItemsSource = items }.Open(this);
    }

    private void OpenCableMenu(RackCable c)
    {
        var colors = CableInfo.Colors.Select(x => (object)new MenuItem
        {
            Header = x.Name,
            Icon = new Border { Width = 12, Height = 12, CornerRadius = new CornerRadius(2), Background = new SolidColorBrush(Color.Parse(x.Hex)) },
            Command = new Cmd(() => { c.Info.Color = x.Name; InvalidateVisual(); LayoutChanged?.Invoke(); }),
        }).ToList();
        var items = new List<object>
        {
            new MenuItem { Header = "Cable details…", Command = new Cmd(() => CableDetailsRequested?.Invoke(c)) },
            new MenuItem { Header = "Colour of the real cable", ItemsSource = colors },
            new MenuItem { Header = "Straighten (reset shape)", Command = new Cmd(() => { c.BendX = c.BendY = 0; InvalidateVisual(); LayoutChanged?.Invoke(); }) },
            new Separator(),
            new MenuItem { Header = "Delete cable", Command = new Cmd(() => { Cables?.Remove(c); _hoverCable = null; InvalidateVisual(); LayoutChanged?.Invoke(); }) },
        };
        new ContextMenu { ItemsSource = items }.Open(this);
    }

    private void OpenSuggestionMenu(RackCable s)
    {
        var items = new List<object>
        {
            new MenuItem
            {
                Header = "Keep as a cable", IsEnabled = s.ToPort.Length > 0,
                Command = new Cmd(() =>
                {
                    if (Cables is null) return;
                    var a = Devices?.FirstOrDefault(d => d.Is(s.FromDevice));
                    var b = Devices?.FirstOrDefault(d => d.Is(s.ToDevice));
                    if (a is not null) Unplug(a, s.FromPort);
                    if (b is not null) Unplug(b, s.ToPort);
                    Cables.Add(new RackCable { FromDevice = s.FromDevice, FromPort = s.FromPort, ToDevice = s.ToDevice, ToPort = s.ToPort, Manual = true, ColorIndex = NextColor() });
                    SuggestionHidden?.Invoke(s);
                }),
            },
            new MenuItem { Header = "Hide this suggestion", Command = new Cmd(() => SuggestionHidden?.Invoke(s)) },
        };
        if (s.ToPort.Length == 0)
            items.Insert(1, new MenuItem { Header = "(port on the other end unknown: drag from the port to draw it)", IsEnabled = false });
        new ContextMenu { ItemsSource = items }.Open(this);
    }

    private void OpenDeviceMenu(RackDevice d)
    {
        var heights = new[] { 1, 2, 3, 4 }.Select(h => (object)new MenuItem
        {
            Header = $"{h}U" + (d.EffectiveHeight == h ? "  ✓" : ""),
            Command = new Cmd(() =>
            {
                if (!RackPlacement.IsFree(Devices, Units, d.U, h, d))
                {
                    int nu = RackPlacement.Nearest(Devices, Units, d.U, h, d);
                    if (nu < 0) return;
                    d.U = nu;
                }
                d.Height = h; InvalidateMeasure(); InvalidateVisual(); LayoutChanged?.Invoke();
            }),
        }).ToList();
        var ports = new[] { 1, 2, 4, 5, 8, 10, 12, 16, 24, 28, 48, 52 }.Select(n => (object)new MenuItem
        {
            Header = n + (d.Ports.Count == n ? "  ✓" : ""), IsEnabled = !d.Exact && !d.HasCatalog,
            Command = new Cmd(() => PortCountRequested?.Invoke(d, n)),
        }).ToList();
        var models = new List<object>();
        if (!d.Planned)
            models.Add(new MenuItem
            {
                Header = "From the scan (no model)" + (!d.HasCatalog ? "  ✓" : ""),
                Command = new Cmd(() => CatalogRequested?.Invoke(d, "-")),
            });
        models.AddRange(CatalogMenu.Build(m => CatalogRequested?.Invoke(d, m.Id), d.CatalogId));
        var items = new List<object>
        {
            new MenuItem { Header = d.Title + (DeviceCatalog.Get(d.CatalogId) is { } cm ? "   (" + cm.Title + ")" : ""), IsEnabled = false },
            new Separator(),
            new MenuItem
            {
                Header = d.Exact ? "Model (ports read from the device)" : "Set model…", IsEnabled = !d.Exact, ItemsSource = models,
            },
            new MenuItem { Header = "Rename…", IsVisible = d.Planned, Command = new Cmd(() => ShowRename(d)) },
            new MenuItem
            {
                Header = d.Kind == "isp" ? "Internet connection settings…" : "Configure IPs, DHCP, WAN…",
                Command = new Cmd(() => ConfigureRequested?.Invoke(d)),
            },
            new MenuItem
            {
                Header = "VLANs on ports", IsVisible = Plan is not null && d.Ports.Count > 0,
                ItemsSource = Plan is null ? null : new object[]
                {
                    new MenuItem { Header = "All ports", ItemsSource = VlanMenu(Plan, d.Ports, d) },
                    new MenuItem { Header = "Copper (RJ45) ports", IsEnabled = d.Ports.Any(p => !p.IsCage), ItemsSource = VlanMenu(Plan, d.Ports.Where(p => !p.IsCage).ToList(), d) },
                    new MenuItem { Header = "SFP ports", IsEnabled = d.Ports.Any(p => p.IsCage), ItemsSource = VlanMenu(Plan, d.Ports.Where(p => p.IsCage).ToList(), d) },
                    new MenuItem { Header = "Ports with a cable", IsEnabled = Cables?.Any(c => d.Is(c.FromDevice) || d.Is(c.ToDevice)) == true,
                                   ItemsSource = VlanMenu(Plan, d.Ports.Where(p => Cables?.Any(c => c.Touches(d, p.Name)) == true).ToList(), d) },
                },
            },
            new MenuItem
            {
                Header = "PoE", IsVisible = Plan is not null && d.Ports.Any(p => p.Poe.StartsWith("out")),
                ItemsSource = Plan is null ? null : new object[]
                {
                    new MenuItem { Header = "PoE on, all PoE ports", Command = new Cmd(() => SetPoe(d.Ports.Where(p => p.Poe.StartsWith("out")).Select(p => (d, p)), true)) },
                    new MenuItem { Header = "PoE off, all PoE ports", Command = new Cmd(() => SetPoe(d.Ports.Where(p => p.Poe.StartsWith("out")).Select(p => (d, p)), false)) },
                    new MenuItem { Header = "PoE off on PoE ports without a cable", Command = new Cmd(() => SetPoe(d.Ports.Where(p => p.Poe.StartsWith("out") && Cables?.Any(c => c.Touches(d, p.Name)) != true).Select(p => (d, p)), false)) },
                },
            },
            new MenuItem { Header = "Height", ItemsSource = heights },
            new MenuItem { Header = d.Exact ? "Ports (read from the device)" : d.HasCatalog ? "Ports (from the model)" : "Ports", ItemsSource = ports },
            new MenuItem
            {
                Header = d.Virtual.Length > 0 ? "This is a physical device" : "This is a VM / container", IsVisible = !d.Planned && d.Kind != "isp",
                Command = new Cmd(() => VirtualMarkRequested?.Invoke(d, d.Virtual.Length == 0)),
            },
            new MenuItem { Header = "I know this device, keep it", IsVisible = d.Unrecognised, Command = new Cmd(() => KeepRequested?.Invoke(d)) },
            new MenuItem { Header = "Copy IP", IsEnabled = d.Ip.Length > 0, Command = new Cmd(() => Services.Clip.Set(d.Ip)) },
            new Separator(),
            new MenuItem { Header = "Remove from rack", Command = new Cmd(() => RemoveRequested?.Invoke(d)) },
        };
        new ContextMenu { ItemsSource = items }.Open(this);
    }

    private List<object> VlanMenu(NetworkPlan plan, IList<RackPort> ports, RackDevice d) =>
        VlanMenu(plan, ports.Select(p => (d, p)).ToList());

    /// <summary>Access VLAN n / Trunk (all VLANs) / Trunk native n + all / Off / Not set, for one or many ports (on any devices).</summary>
    private List<object> VlanMenu(NetworkPlan plan, IList<(RackDevice d, RackPort p)> ports)
    {
        // VLAN plans only apply to ports that switch (patch-panel jacks pass their switch port's VLAN through)
        void Apply(Action<PortPlan?, (RackDevice d, string name)> f0)
        {
            foreach (var (d, p) in ports)
            {
                var dd = d; var name = p.Name;
                f0(plan.Get(dd.Key, name), (dd, name));
            }
            InvalidateVisual();
            PlanChanged?.Invoke();
        }
        Border Swatch(PlanVlan v) => new() { Width = 12, Height = 12, CornerRadius = new CornerRadius(2), Background = new SolidColorBrush(Color.Parse(v.ColorHex)) };
        var access = plan.Vlans.OrderBy(v => v.Id).Select(v => (object)new MenuItem
        {
            Header = v.Label + (v.Subnet.Length > 0 ? "   " + v.Subnet : ""), Icon = Swatch(v),
            Command = new Cmd(() => Apply((_, t) => { var pp = plan.Set(t.d.Key, t.name); pp.Mode = "access"; pp.Pvid = v.Id; pp.Tagged.Clear(); pp.AllTagged = false; })),
        }).ToList();
        var native = plan.Vlans.OrderBy(v => v.Id).Select(v => (object)new MenuItem
        {
            Header = $"native {v.Label} + all others tagged", Icon = Swatch(v),
            Command = new Cmd(() => Apply((_, t) => { var pp = plan.Set(t.d.Key, t.name); pp.Mode = "trunk"; pp.Pvid = v.Id; pp.AllTagged = true; pp.Tagged.Clear(); })),
        }).ToList();
        var tagOnly = plan.Vlans.OrderBy(v => v.Id).Select(v => (object)new MenuItem
        {
            Header = $"add tagged {v.Label}", Icon = Swatch(v),
            Command = new Cmd(() => Apply((_, t) =>
            {
                var pp = plan.Set(t.d.Key, t.name);
                if (pp.Mode != "trunk") { pp.Mode = "trunk"; pp.AllTagged = false; pp.Tagged.Clear(); }
                if (!pp.AllTagged && !pp.Tagged.Contains(v.Id) && v.Id != pp.Pvid) pp.Tagged.Add(v.Id);
            })),
        }).ToList();
        return new List<object>
        {
            new MenuItem { Header = ports.Count == 1 ? "Access (untagged) VLAN" : $"Access VLAN on {ports.Count} ports", ItemsSource = access },
            new MenuItem
            {
                Header = "Trunk: all VLANs tagged, no native",
                Command = new Cmd(() => Apply((_, t) => { var pp = plan.Set(t.d.Key, t.name); pp.Mode = "trunk"; pp.Pvid = 0; pp.AllTagged = true; pp.Tagged.Clear(); })),
            },
            new MenuItem { Header = "Trunk with native VLAN", ItemsSource = native },
            new MenuItem { Header = "Trunk: pick tagged VLANs", ItemsSource = tagOnly },
            new Separator(),
            new MenuItem { Header = "Switched off", Command = new Cmd(() => Apply((_, t) => { var pp = plan.Set(t.d.Key, t.name); pp.Mode = "off"; })) },
            new MenuItem { Header = "Not set (default VLAN 1)", Command = new Cmd(() => Apply((_, t) => plan.Clear(t.d.Key, t.name))) },
        };
    }

    // ---------------------------------------------------------------- port selection

    /// <summary>Scroll the rack to a port and blink a ring around it.</summary>
    public void RevealPort(RackDevice d, RackPort p)
    {
        var h = _portHits.FirstOrDefault(x => x.d == d && x.p == p);
        if (h.p is null)
        {
            // the page was opened a moment ago and the rack is not drawn yet: once more after the first drawing
            if (_portHits.Count == 0) { _revealLater = (d, p); InvalidateVisual(); }
            return;
        }
        this.BringIntoView(h.r.Inflate(60));
        _reveal = (d, p);
        _revealUntil = DateTime.UtcNow.AddSeconds(3);
        InvalidateVisual();
        Avalonia.Threading.DispatcherTimer.RunOnce(InvalidateVisual, TimeSpan.FromSeconds(3.1));
    }
    private (RackDevice d, RackPort p)? _reveal, _revealLater;
    private DateTime _revealUntil;

    public void ClearSelection()
    {
        _sel.Clear(); _prevSel.Clear();
        InvalidateVisual();
        SelectionChanged?.Invoke("");
    }

    private string SelText()
    {
        if (_sel.Count == 0) return "";
        var devs = _sel.Select(x => x.d).Distinct().ToList();
        return $"{_sel.Count} port{(_sel.Count == 1 ? "" : "s")} selected on {(devs.Count == 1 ? devs[0].Name : devs.Count + " devices")}  ·  right-click a selected port for actions, Esc clears";
    }

    /// <summary>After a box: with auto-connect on, ports on two devices get cabled 1:1 (one box over both, or one box after the other).</summary>
    private void SelectionDone(bool fresh, List<(RackDevice d, RackPort p)>? hits = null)
    {
        string msg = SelText();
        if (fresh && AutoConnect && Cables is not null && hits is not null)
        {
            var devs = hits.Select(h => h.d).Distinct().ToList();
            List<(RackDevice d, RackPort p)>? a = null, b = null;
            if (devs.Count == 2) { a = hits.Where(h => h.d == devs[0]).ToList(); b = hits.Where(h => h.d == devs[1]).ToList(); }
            else if (devs.Count == 1 && _prevSel.Count > 0 && _prevSel.Select(x => x.d).Distinct().Count() == 1 && _prevSel[0].d != devs[0])
            { a = _prevSel; b = hits; }
            if (a is not null && b is not null)
            {
                int n = ConnectPairs(a, b, out int skipped);
                if (n > 0)
                {
                    msg = $"Auto-connect: {n} cable{(n == 1 ? "" : "s")} {a[0].d.Name} → {b[0].d.Name}" + (skipped > 0 ? $"  ({skipped} port{(skipped == 1 ? "" : "s")} already cabled, skipped)" : "");
                    _sel.Clear(); _prevSel.Clear();
                }
            }
        }
        InvalidateVisual();
        SelectionChanged?.Invoke(msg);
    }

    private List<(RackDevice d, RackPort p)> InOrder(IEnumerable<(RackDevice d, RackPort p)> ports) =>
        ports.OrderBy(x => x.d.U).ThenBy(x => x.d.Ports.IndexOf(x.p)).ToList();

    /// <summary>Cables a[i] ↔ b[i] over the free ports of both lists, in port order. Returns the number of cables made.</summary>
    private int ConnectPairs(IEnumerable<(RackDevice d, RackPort p)> a, IEnumerable<(RackDevice d, RackPort p)> b, out int skipped)
    {
        skipped = 0;
        if (Cables is null) return 0;
        bool Free((RackDevice d, RackPort p) x) => !Cables.Any(c => c.Touches(x.d, x.p.Name));
        var la = InOrder(a); var lb = InOrder(b);
        skipped = la.Count(x => !Free(x)) + lb.Count(x => !Free(x));
        la = la.Where(Free).ToList(); lb = lb.Where(Free).ToList();
        int n = Math.Min(la.Count, lb.Count);
        for (int i = 0; i < n; i++)
            Cables.Add(new RackCable { FromDevice = la[i].d.Key, FromPort = la[i].p.Name, ToDevice = lb[i].d.Key, ToPort = lb[i].p.Name, Manual = true, ColorIndex = NextColor() });
        if (n > 0) { InvalidateVisual(); LayoutChanged?.Invoke(); }
        return n;
    }

    private void SetPoe(IEnumerable<(RackDevice d, RackPort p)> ports, bool on)
    {
        if (Plan is not { } plan) return;
        foreach (var (d, p) in ports.ToList()) plan.SetPoe(d.Key, p.Name, on);
        InvalidateVisual();
        PlanChanged?.Invoke();
    }

    private void OpenSelectionMenu()
    {
        var sel = InOrder(_sel);
        var devs = sel.Select(x => x.d).Distinct().ToList();
        var items = new List<object> { new MenuItem { Header = SelText().Split("  ·")[0], IsEnabled = false }, new Separator() };
        if (Plan is { } plan)
        {
            var sw = sel.Where(x => NetSim.Bridges(x.d)).ToList();
            if (sw.Count > 0) items.Add(new MenuItem { Header = $"VLAN on {sw.Count} switch port{(sw.Count == 1 ? "" : "s")}", ItemsSource = VlanMenu(plan, sw) });
            var poe = sel.Where(x => x.p.Poe.StartsWith("out")).ToList();
            if (poe.Count > 0)
            {
                items.Add(new MenuItem { Header = $"PoE on, {poe.Count} PoE port{(poe.Count == 1 ? "" : "s")}", Command = new Cmd(() => SetPoe(poe, true)) });
                items.Add(new MenuItem { Header = $"PoE off, {poe.Count} PoE port{(poe.Count == 1 ? "" : "s")}", Command = new Cmd(() => SetPoe(poe, false)) });
            }

            // simulated hosts
            void Hosts(int expect, bool remove)
            {
                foreach (var (d, p) in sel)
                {
                    if (remove) { plan.ClearHost(d.Key, p.Name); continue; }
                    var h = plan.SetHost(d.Key, p.Name, (d.Kind == "patch" ? "PC " : "Host ") + p.Name);
                    h.IpMode = "dhcp";
                    if (expect >= 0) h.ExpectVlan = expect;
                }
                InvalidateVisual();
                PlanChanged?.Invoke();
            }
            var expectItems = plan.Vlans.OrderBy(v => v.Id).Select(v => (object)new MenuItem
            {
                Header = $"must be in {v.Label}", Icon = new Border { Width = 12, Height = 12, CornerRadius = new CornerRadius(2), Background = new SolidColorBrush(Color.Parse(v.ColorHex)) },
                Command = new Cmd(() => Hosts(v.Id, false)),
            }).ToList();
            items.Add(new MenuItem { Header = $"Plug in {sel.Count} host{(sel.Count == 1 ? "" : "s")} (DHCP)", Command = new Cmd(() => Hosts(0, false)) });
            items.Add(new MenuItem { Header = "Plug in hosts that must be in a VLAN", ItemsSource = expectItems });
            if (sel.Any(x => plan.Host(x.d.Key, x.p.Name) is not null))
                items.Add(new MenuItem { Header = "Remove hosts", Command = new Cmd(() => Hosts(-1, true)) });
            items.Add(new Separator());
        }

        // cabling
        if (devs.Count == 2)
        {
            var a = sel.Where(x => x.d == devs[0]).ToList(); var b = sel.Where(x => x.d == devs[1]).ToList();
            items.Add(new MenuItem { Header = $"Connect {devs[0].Name} ↔ {devs[1].Name} 1:1", Command = new Cmd(() => { ConnectPairs(a, b, out _); ClearSelection(); }) });
        }
        var targets = new List<object>();
        foreach (var t in (Devices ?? new List<RackDevice>()).Where(x => x.U >= 0 && !devs.Contains(x)).OrderBy(x => x.U))
        {
            var free = t.Ports.Where(p => Cables?.Any(c => c.Touches(t, p.Name)) != true).Select(p => (t, p)).ToList();
            if (free.Count == 0) continue;
            var sub = new List<object>
            {
                new MenuItem { Header = $"next free ports ({free.Count} free)", Command = new Cmd(() => { ConnectPairs(sel, free, out _); ClearSelection(); }) },
            };
            if (Plan is { } pl2)
                foreach (var g in free.Where(f => pl2.Get(t.Key, f.p.Name) is { Mode: "access" }).GroupBy(f => pl2.Get(t.Key, f.p.Name)!.Pvid).OrderBy(g => g.Key))
                {
                    var list = g.ToList();
                    var v = pl2.Vlan(g.Key);
                    sub.Add(new MenuItem
                    {
                        Header = $"free ports in VLAN {v?.Label ?? g.Key.ToString()} ({list.Count})",
                        Icon = v is null ? null : new Border { Width = 12, Height = 12, CornerRadius = new CornerRadius(2), Background = new SolidColorBrush(Color.Parse(v.ColorHex)) },
                        Command = new Cmd(() => { ConnectPairs(sel, list, out _); ClearSelection(); }),
                    });
                }
            targets.Add(new MenuItem { Header = $"{t.Name}  ({t.KindLabel})", ItemsSource = sub });
        }
        if (targets.Count > 0) items.Add(new MenuItem { Header = "Connect to", ItemsSource = targets });
        if (sel.Any(x => Cables?.Any(c => c.Touches(x.d, x.p.Name)) == true))
            items.Add(new MenuItem
            {
                Header = "Disconnect cables",
                Command = new Cmd(() => { foreach (var (d, p) in sel) Unplug(d, p.Name); InvalidateVisual(); LayoutChanged?.Invoke(); }),
            });
        items.Add(new Separator());
        items.Add(new MenuItem { Header = "Clear selection   (Esc)", Command = new Cmd(ClearSelection) });
        new ContextMenu { ItemsSource = items }.Open(this);
    }

    /// <summary>Right-click on an empty slot: Manufacturer → Model, placed at that unit.</summary>
    private void OpenAddMenu(int u, int rack)
    {
        var items = new List<object>
        {
            new MenuItem { Header = $"Add a device at U{u + 1}" + (RackCount > 1 ? $" in {RackNames![rack]}" : ""), IsEnabled = false },
            new Separator(),
        };
        items.AddRange(CatalogMenu.Build(m => CatalogAddRequested?.Invoke(m.Id, u, rack)));
        items.Add(new Separator());
        items.AddRange(RackItems(rack));
        new ContextMenu { ItemsSource = items }.Open(this);
    }

    private List<object> RackItems(int rack)
    {
        bool empty = Devices?.Any(d => d.U >= 0 && d.Rack == rack) != true;
        var list = new List<object>
        {
            new MenuItem { Header = "Add another rack", Command = new Cmd(() => RackCommand?.Invoke(-1, "add")) },
        };
        if (RackCount > 1 || (RackNames?.Count ?? 0) > 0)
            list.Add(new MenuItem { Header = $"Rename {(RackNames is { Count: > 0 } rn ? rn[rack] : "rack")}…", Command = new Cmd(() => ShowRackRename(rack)) });
        if (RackCount > 1)
            list.Add(new MenuItem
            {
                Header = empty ? $"Remove {RackNames![rack]}" : $"Remove {RackNames![rack]} (move its devices out first)", IsEnabled = empty,
                Command = new Cmd(() => RackCommand?.Invoke(rack, "remove")),
            });
        return list;
    }

    private void OpenRackMenu(int rack) => new ContextMenu { ItemsSource = RackItems(rack) }.Open(this);

    private void ShowRackRename(int rack)
    {
        var tb = new TextBox { Text = RackNames is { Count: > 0 } rn ? rn[rack] : "Rack 1", Width = 240 };
        var ok = new Button { Content = "Rename", Classes = { "accent" } };
        var fl = new Flyout { Content = new StackPanel { Spacing = 8, Margin = new Thickness(4), Children = { new TextBlock { Text = "Rack name" }, tb, ok } } };
        void Done() { var n = (tb.Text ?? "").Trim(); fl.Hide(); if (n.Length > 0) RackCommand?.Invoke(rack, "rename:" + n); }
        ok.Click += (_, _) => Done();
        tb.KeyDown += (_, e) => { if (e.Key == Key.Enter) Done(); };
        fl.ShowAt(this, true);
        tb.Focus();
    }

    private void ShowRename(RackDevice d)
    {
        var tb = new TextBox { Text = d.Name, Width = 240 };
        var ok = new Button { Content = "Rename", Classes = { "accent" } };
        var fl = new Flyout
        {
            Content = new StackPanel
            {
                Spacing = 8,
                Children = { new TextBlock { Text = "Name of the planned device" }, tb, ok },
            },
            Placement = PlacementMode.Pointer,
        };
        void Done()
        {
            var name = (tb.Text ?? "").Trim();
            fl.Hide();
            if (name.Length > 0 && name != d.Name) RenameRequested?.Invoke(d, name);
        }
        ok.Click += (_, _) => Done();
        tb.KeyDown += (_, e) => { if (e.Key == Key.Enter) { Done(); e.Handled = true; } };
        fl.ShowAt(this, true);
        Avalonia.Threading.Dispatcher.UIThread.Post(() => { tb.Focus(); tb.SelectAll(); });
    }

    private sealed class Cmd : System.Windows.Input.ICommand
    {
        private readonly Action _a;
        public Cmd(Action a) => _a = a;
        public event EventHandler? CanExecuteChanged { add { } remove { } }
        public bool CanExecute(object? parameter) => true;
        public void Execute(object? parameter) => _a();
    }

    private static readonly FontFamily Mono = new("Cascadia Mono, Consolas, DejaVu Sans Mono, monospace");

    private static FormattedText Text(string s, double size, Color c, bool bold = false, bool mono = false, bool italic = false) =>
        new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(mono ? Mono : FontFamily.Default, italic ? FontStyle.Italic : FontStyle.Normal, bold ? FontWeight.Bold : FontWeight.Normal), size, new SolidColorBrush(c));

    private static Color Darker(Color c) => Color.FromRgb((byte)(c.R * 0.7), (byte)(c.G * 0.7), (byte)(c.B * 0.7));

    private static FormattedText Trim(string s, double size, double maxW, bool bold, Color? c = null)
    {
        var col = c ?? Color.Parse("#E6E9EF");
        var t = Text(s, size, col, bold);
        if (t.Width <= maxW || s.Length < 4) return t;
        int lo = 1, hi = s.Length;
        while (lo < hi)
        {
            int mid = (lo + hi + 1) / 2;
            if (Text(s[..mid] + "…", size, col, bold).Width <= maxW) lo = mid; else hi = mid - 1;
        }
        return Text(s[..lo] + "…", size, col, bold);
    }
}

/// <summary>Free-slot logic shared by the canvas and the view model.</summary>
public static class RackPlacement
{
    /// <summary>Is units u..u+h-1 free in rack <paramref name="rack"/> (-1 = the rack of <paramref name="except"/>)?</summary>
    public static bool IsFree(IList<RackDevice>? devices, int units, int u, int h, RackDevice? except, int rack = -1)
    {
        if (u < 0 || u + h > units) return false;
        if (devices is null) return true;
        if (rack < 0) rack = except?.Rack ?? 0;
        foreach (var d in devices)
        {
            if (d == except || d.U < 0 || d.Rack != rack) continue;
            int a = d.U, b = d.U + d.EffectiveHeight;
            if (u < b && a < u + h) return false;
        }
        return true;
    }

    /// <summary>
    /// Moves <paramref name="a"/> to top unit <paramref name="target"/> when that space is taken: the devices it passes over
    /// slide into the space it left (dragging onto the neighbour = swap places, further = re-order).
    /// </summary>
    public static void MoveShifting(IList<RackDevice>? devices, RackDevice a, int target)
    {
        if (devices is null || a.U < 0) return;
        int h = a.EffectiveHeight, old = a.U;
        var others = devices.Where(d => d != a && d.U >= 0 && d.Rack == a.Rack).ToList();
        if (target > old)
        {
            // devices below a that start before a's new bottom edge move up by h
            var moved = others.Where(d => d.U > old && d.U < target + h).ToList();
            if (moved.Count == 0) return;
            int end = moved.Max(d => d.U + d.EffectiveHeight);
            foreach (var d in moved) d.U -= h;
            a.U = end - h;
        }
        else if (target < old)
        {
            // devices above a that end after a's new top edge move down by h
            var moved = others.Where(d => d.U < old && d.U + d.EffectiveHeight > target).ToList();
            if (moved.Count == 0) return;
            int start = moved.Min(d => d.U);
            foreach (var d in moved) d.U += h;
            a.U = start;
        }
    }

    /// <summary>Closest free top unit to <paramref name="want"/>, or -1 when the rack is full.</summary>
    public static int Nearest(IList<RackDevice>? devices, int units, int want, int h, RackDevice? except, int rack = -1)
    {
        for (int dist = 0; dist < units; dist++)
        {
            if (IsFree(devices, units, want + dist, h, except, rack)) return want + dist;
            if (dist > 0 && IsFree(devices, units, want - dist, h, except, rack)) return want - dist;
        }
        return -1;
    }
}
