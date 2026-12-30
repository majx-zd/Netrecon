using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using NetReconDesk.Models;
// the rack is drawn as hardware: dark in both themes, so the dark palette colours always apply
using Palette = NetReconDesk.Models.Palette.Dark;

namespace NetReconDesk.Controls;

public class RackView : Control
{
    public static readonly StyledProperty<IList<RackDevice>?> DevicesProperty = AvaloniaProperty.Register<RackView, IList<RackDevice>?>(nameof(Devices));
    public static readonly StyledProperty<IList<RackCable>?> CablesProperty = AvaloniaProperty.Register<RackView, IList<RackCable>?>(nameof(Cables));
    public static readonly StyledProperty<string> HighlightSwitchProperty = AvaloniaProperty.Register<RackView, string>(nameof(HighlightSwitch), "");
    public static readonly StyledProperty<string> HighlightPortProperty = AvaloniaProperty.Register<RackView, string>(nameof(HighlightPort), "");
    public static readonly StyledProperty<bool> BlinkPhaseProperty = AvaloniaProperty.Register<RackView, bool>(nameof(BlinkPhase), true);
    public static readonly StyledProperty<RackPort?> SelectedPortProperty =
        AvaloniaProperty.Register<RackView, RackPort?>(nameof(SelectedPort), defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);
    public static readonly StyledProperty<RackDevice?> SelectedDeviceProperty =
        AvaloniaProperty.Register<RackView, RackDevice?>(nameof(SelectedDevice), defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);

    public IList<RackDevice>? Devices { get => GetValue(DevicesProperty); set => SetValue(DevicesProperty, value); }
    public IList<RackCable>? Cables { get => GetValue(CablesProperty); set => SetValue(CablesProperty, value); }
    public string HighlightSwitch { get => GetValue(HighlightSwitchProperty); set => SetValue(HighlightSwitchProperty, value); }
    public string HighlightPort { get => GetValue(HighlightPortProperty); set => SetValue(HighlightPortProperty, value); }
    public bool BlinkPhase { get => GetValue(BlinkPhaseProperty); set => SetValue(BlinkPhaseProperty, value); }
    public RackPort? SelectedPort { get => GetValue(SelectedPortProperty); set => SetValue(SelectedPortProperty, value); }
    public RackDevice? SelectedDevice { get => GetValue(SelectedDeviceProperty); set => SetValue(SelectedDeviceProperty, value); }

    public event Action? LayoutChanged;

    private const double Unit = 96, PortW = 24, PortH = 19, Gap = 4, Pad = 16, Header = 26, DevSpacing = 14;
    private readonly List<(Rect r, RackDevice d, RackPort p)> _portHits = new();
    private readonly List<(Rect r, RackDevice d)> _devHits = new();
    private readonly Dictionary<string, Point> _portCenters = new();
    private (RackDevice d, RackPort p)? _hoverPort;
    private RackCable? _hoverCable;
    private Point _mousePos;

    // drag state
    private bool _dragging;
    private RackDevice? _dragDevice;
    private double _dragStartY, _dragOffY;
    private int _dragOrigIdx;

    static RackView()
    {
        AffectsRender<RackView>(HighlightSwitchProperty, HighlightPortProperty, BlinkPhaseProperty, SelectedPortProperty, CablesProperty, ThemeVariantScope.ActualThemeVariantProperty);
        AffectsMeasure<RackView>(DevicesProperty);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        var n = Devices?.Count ?? 0;
        var w = double.IsInfinity(availableSize.Width) ? 900 : availableSize.Width;
        return new Size(w, Math.Max(140, n * (Unit + Header + DevSpacing) + 60));
    }

    public override void Render(DrawingContext ctx)
    {
        _portHits.Clear();
        _devHits.Clear();
        _portCenters.Clear();
        var devices = Devices;
        if (devices is null || devices.Count == 0)
        {
            var t = Text("No switches yet. Run a scan or press Populate.", 13, Models.Palette.Muted);
            ctx.DrawText(t, new Point(10, 20));
            return;
        }

        // rack frame
        double w = Bounds.Width - 20, totalH = devices.Count * (Unit + Header + DevSpacing) + 20;
        var frameRect = new Rect(4, 0, w + 12, totalH + 10);
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#191D23")), new Pen(new SolidColorBrush(Color.Parse("#2B3038")), 2), frameRect, 8, 8);
        // rack rails
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#252A32")), null, new Rect(6, 2, 14, totalH + 6), 4, 4);
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#252A32")), null, new Rect(w + 1, 2, 14, totalH + 6), 4, 4);

        double y = 14;
        for (int di = 0; di < devices.Count; di++)
        {
            var d = devices[di];
            bool isDragging = _dragging && d == _dragDevice;

            // faceplate background
            var plate = new Rect(22, y + Header, w - 24, Unit);
            _devHits.Add((new Rect(22, y, w - 24, Header + Unit), d));

            // drag visual: shift the dragged device
            if (isDragging)
            {
                using (ctx.PushOpacity(0.7))
                    DrawDevice(ctx, d, plate, y, w);
            }
            else
            {
                DrawDevice(ctx, d, plate, y, w);
            }

            // rack screw holes on rails
            foreach (var sy in new[] { y + Header + 14, y + Header + Unit - 14 })
            {
                ctx.DrawEllipse(new SolidColorBrush(Color.Parse("#0E1116")), null, new Point(13, sy), 3, 3);
                ctx.DrawEllipse(new SolidColorBrush(Color.Parse("#0E1116")), null, new Point(w + 8, sy), 3, 3);
            }

            y += Unit + Header + DevSpacing;
        }

        // draw cables
        DrawCables(ctx);

        // hover tooltip (port or cable)
        if (_hoverPort is { } hv) DrawPortHover(ctx, hv.d, hv.p);
        else if (_hoverCable is not null) DrawCableHover(ctx, _hoverCable);
    }

    private void DrawDevice(DrawingContext ctx, RackDevice d, Rect plate, double y, double w)
    {
        // device header with drag handle
        var headerRect = new Rect(22, y, w - 24, Header);
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#1C2028")), null, headerRect, 4, 4);
        // drag grip dots
        for (int gi = 0; gi < 3; gi++)
            ctx.DrawEllipse(new SolidColorBrush(Color.Parse("#4A525F")), null, new Point(32, y + 8 + gi * 6), 1.5, 1.5);
        ctx.DrawText(Text(d.Title, 12.5, Color.Parse("#E6E9EF"), true), new Point(42, y + 5));
        if (d.Model.Length > 0)
        {
            var title = Text(d.Title, 12.5, Colors.White, true);
            var model = Text(d.Model.Length > 80 ? d.Model[..80] + "…" : d.Model, 10.5, Palette.Muted);
            ctx.DrawText(model, new Point(52 + title.Width, y + 7));
        }

        // faceplate
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#2B3038")), new Pen(new SolidColorBrush(Color.Parse("#3A414D")), 1), plate, 6, 6);
        // rack ears
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#1F2329")), null, new Rect(plate.X, plate.Y, 18, plate.Height), 6, 6);
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#1F2329")), null, new Rect(plate.Right - 18, plate.Y, 18, plate.Height), 6, 6);

        var kindLabel = d.Kind switch { "router" => "ROUTER", "ap" => "AP", "firewall" => "FW", "nas" => "NAS", "server" => "SERVER", "camera" => "CAM", "bmc" => "BMC", "printer" => "PRT", "pdu" => "PDU", "voip" => "VOIP", _ => "SWITCH" };
        var kindColor = d.Kind switch { "router" => Palette.Accent, "ap" => Palette.Blue, "firewall" => Palette.Red, "nas" => Palette.Teal, "server" => Palette.Purple, "camera" => Palette.Yellow, "bmc" => Palette.Pink, "printer" => Palette.Muted, "pdu" => Palette.Green, "voip" => Palette.Blue, _ => Color.Parse("#5A6270") };
        var brand = Text(kindLabel, 9, kindColor, true);
        ctx.DrawText(brand, new Point(plate.X + 28, plate.Y + 8));

        var ports = d.Ports;
        int perRow = ports.Count <= 12 ? ports.Count : (ports.Count + 1) / 2;
        int rows = ports.Count <= 12 ? 1 : 2;
        double avail = plate.Width - 28 - 28 - 90;
        double pw = PortW, gap = Gap;
        if (perRow > 0 && perRow * (pw + gap) + (perRow / 6) * 6 > avail) { gap = avail < 400 ? 2 : 3; pw = Math.Max(5, (avail - (perRow / 6) * (avail < 400 ? 2 : 6)) / perRow - gap); }
        double px0 = plate.X + 28 + 60, py0 = plate.Y + (rows == 1 ? (Unit - PortH) / 2 - 4 : 18);
        for (int i = 0; i < ports.Count; i++)
        {
            var p = ports[i];
            int col = rows == 1 ? i : i / 2, row = rows == 1 ? 0 : i % 2;
            var r = new Rect(px0 + col * (pw + gap) + (col / 6) * 6, py0 + row * (PortH + 22), pw, PortH);
            _portHits.Add((r, d, p));
            var portKey = $"{d.Name}|{p.Name}";
            _portCenters[portKey] = new Point(r.X + pw / 2, r.Y + PortH / 2);

            bool hl = d.Matches(HighlightSwitch) && p.Name.Equals(HighlightPort, StringComparison.OrdinalIgnoreCase);
            bool sel = SelectedPort == p;
            bool hov = _hoverPort is { } h && h.p == p;
            bool cableHl = IsCableHighlighted(d, p);
            var fill = (hl && BlinkPhase) || cableHl ? Palette.Accent : Color.Parse("#0E1116");
            var border = sel ? Palette.Yellow : hov ? Colors.White : cableHl ? Palette.Accent : Color.Parse("#4A525F");
            ctx.DrawRectangle(new SolidColorBrush(fill), new Pen(new SolidColorBrush(border), sel || hl || cableHl ? 2 : 1), r, 2, 2);
            // RJ45 notch
            if (pw >= 16) ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#2B3038")), null, new Rect(r.X + pw / 2 - 4, r.Bottom - 5, 8, 5));
            // link LED
            var led = p.Devices.Count > 0 ? (p.Uplink ? Palette.Blue : Palette.Green) : p.Running == true ? Color.Parse("#5A6270") : Color.Parse("#2E333B");
            if (p.Disabled) ctx.DrawLine(new Pen(new SolidColorBrush(Palette.Red), 1.2), new Point(r.X + 3, r.Bottom - 3), new Point(r.Right - 3, r.Y + 3));
            ctx.DrawEllipse(new SolidColorBrush(led), null, new Point(r.X + 4, r.Y + 4), 2.2, 2.2);
            // socket tag
            if (p.Socket.Length > 0) ctx.DrawRectangle(new SolidColorBrush(Palette.Accent), null, new Rect(r.Right - 7, r.Y + 2, 5, 5), 1, 1);
            if (pw < 13 && col % 4 != 0 && i != ports.Count - 1) continue;
            var lbl = Text(p.ShortLabel, 9, Color.Parse("#8A93A3"));
            double ly = row == 0 ? r.Y - 13 : r.Bottom + 2;
            if (rows == 1) ly = r.Bottom + 3;
            ctx.DrawText(lbl, new Point(r.X + (pw - lbl.Width) / 2, ly));
        }
        if (ports.Count == 0)
            ctx.DrawText(Text("ports unknown — needs SNMP, LLDP or Populate", 11, Palette.Muted), new Point(px0, plate.Y + Unit / 2 - 8));
    }

    private bool IsCableHighlighted(RackDevice d, RackPort p)
    {
        if (_hoverCable is null) return false;
        return (d.Matches(_hoverCable.FromDevice) && p.Name.Equals(_hoverCable.FromPort, StringComparison.OrdinalIgnoreCase)) ||
               (d.Matches(_hoverCable.ToDevice) && p.Name.Equals(_hoverCable.ToPort, StringComparison.OrdinalIgnoreCase));
    }

    private void DrawCables(DrawingContext ctx)
    {
        var cables = Cables;
        if (cables is null || cables.Count == 0) return;

        foreach (var cable in cables)
        {
            var fromKey = $"{cable.FromDevice}|{cable.FromPort}";
            var toKey = cable.ToPort.Length > 0 ? $"{cable.ToDevice}|{cable.ToPort}" : "";

            if (!_portCenters.TryGetValue(fromKey, out var from)) continue;
            Point to;
            if (toKey.Length > 0 && _portCenters.TryGetValue(toKey, out var tp)) to = tp;
            else
            {
                // connect to device header center if no specific port
                var targetDev = _devHits.FirstOrDefault(h => h.d.Matches(cable.ToDevice));
                if (targetDev.d is null) continue;
                to = new Point(targetDev.r.X + targetDev.r.Width / 2, targetDev.r.Y + Header / 2);
            }

            bool isHovered = cable == _hoverCable;
            var color = Color.Parse(cable.ColorHex);
            double thick = isHovered ? 3.5 : 2;
            double opacity = isHovered ? 1.0 : 0.6;

            DrawCableBezier(ctx, from, to, color, thick, opacity);
        }
    }

    private static void DrawCableBezier(DrawingContext ctx, Point from, Point to, Color color, double thickness, double opacity)
    {
        double dx = Math.Abs(to.X - from.X);
        double dy = Math.Abs(to.Y - from.Y);
        double sag = Math.Max(40, Math.Min(dy * 0.4 + dx * 0.15, 120));

        // Reason-style: cables hang down with gravity (control points below both endpoints)
        double midX = (from.X + to.X) / 2;
        double maxY = Math.Max(from.Y, to.Y);
        var cp1 = new Point(from.X, from.Y + sag);
        var cp2 = new Point(to.X, to.Y + sag);

        var geo = new StreamGeometry();
        using (var gc = geo.Open())
        {
            gc.BeginFigure(from, false);
            gc.CubicBezierTo(cp1, cp2, to);
            gc.EndFigure(false);
        }

        using (ctx.PushOpacity(opacity))
        {
            // cable shadow
            ctx.DrawGeometry(null, new Pen(new SolidColorBrush(Colors.Black), thickness + 2) { LineCap = PenLineCap.Round }, geo);
            // cable body
            ctx.DrawGeometry(null, new Pen(new SolidColorBrush(color), thickness) { LineCap = PenLineCap.Round }, geo);
        }

        // draw plugs (small circles at endpoints)
        using (ctx.PushOpacity(opacity))
        {
            ctx.DrawEllipse(new SolidColorBrush(color), null, from, 3.5, 3.5);
            ctx.DrawEllipse(new SolidColorBrush(color), null, to, 3.5, 3.5);
        }
    }

    private void DrawPortHover(DrawingContext ctx, RackDevice d, RackPort p)
    {
        var head = $"{d.Name}  {p.Name}" + (p.DefaultName.Length > 0 && p.DefaultName != p.Name ? $" ({p.DefaultName})" : "") +
                   (p.Socket.Length > 0 ? $"   socket {p.Socket}" : "") + (p.Disabled ? "   disabled" : p.Running == false ? "   link down" : "");
        var lines = new List<(string text, Color c, bool bold, bool mono)> { (head, Palette.Accent, true, false) };
        if (p.Comment.Length > 0) lines.Add((p.Comment, Palette.Muted, false, false));
        if (p.Devices.Count == 0) lines.Add(("no devices learned on this port", Palette.Muted, false, false));
        foreach (var x in p.Devices.Take(8))
        {
            lines.Add((x.DisplayName + (x.Type.Length > 0 ? "   " + x.Type : ""), Colors.White, true, false));
            lines.Add(($"{(x.Ip.Length > 0 ? x.Ip : "no IP"),-16} {x.Mac}{(x.Vlan.Length > 0 ? "   vlan " + x.Vlan : "")}", Color.Parse("#C8CDD6"), false, true));
            if (x.Vendor.Length > 0 || x.Os.Length > 0) lines.Add((string.Join("  ·  ", new[] { x.Vendor, x.Os }.Where(s => s.Length > 0)), Palette.Muted, false, false));
        }
        if (p.Devices.Count > 8) lines.Add(($"+ {p.Devices.Count - 8} more (see Devices on ports)", Palette.Muted, false, false));
        lines.Add(("click: select   ·   right-click: copy", Color.Parse("#6B7380"), false, false));
        DrawTooltip(ctx, lines, _portHits.FirstOrDefault(x => x.p == p).r);
    }

    private void DrawCableHover(DrawingContext ctx, RackCable cable)
    {
        var devices = Devices;
        if (devices is null) return;
        var fromDev = devices.FirstOrDefault(d => d.Matches(cable.FromDevice));
        var toDev = devices.FirstOrDefault(d => d.Matches(cable.ToDevice));

        var lines = new List<(string text, Color c, bool bold, bool mono)>
        {
            ("Cable connection", Color.Parse(cable.ColorHex), true, false),
        };
        if (fromDev is not null)
        {
            lines.Add(($"{fromDev.Name}  port {cable.FromPort}", Colors.White, true, false));
            lines.Add(($"{(fromDev.Ip.Length > 0 ? fromDev.Ip : "—")}   {fromDev.Model}", Color.Parse("#C8CDD6"), false, true));
        }
        lines.Add(("  ↕", Palette.Muted, false, false));
        if (toDev is not null)
        {
            lines.Add(($"{toDev.Name}" + (cable.ToPort.Length > 0 ? $"  port {cable.ToPort}" : ""), Colors.White, true, false));
            lines.Add(($"{(toDev.Ip.Length > 0 ? toDev.Ip : "—")}   {toDev.Model}", Color.Parse("#C8CDD6"), false, true));
        }
        // show devices on the from-port
        if (fromDev is not null)
        {
            var port = fromDev.FindPort(cable.FromPort);
            if (port is not null)
                foreach (var x in port.Devices.Where(pd => toDev is null || pd.Ip != toDev.Ip).Take(4))
                    lines.Add(($"  {x.DisplayName}  {x.Ip}  {x.Mac}", Palette.Muted, false, true));
        }
        lines.Add(("click cable to highlight ports", Color.Parse("#6B7380"), false, false));
        DrawTooltip(ctx, lines, new Rect(_mousePos.X - 5, _mousePos.Y - 5, 10, 10));
    }

    private void DrawTooltip(DrawingContext ctx, List<(string text, Color c, bool bold, bool mono)> lines, Rect anchor)
    {
        var texts = lines.Select(l => Text(l.text, l.bold ? 12 : 11.5, l.c, l.bold, l.mono)).ToList();
        double w = texts.Max(t => t.Width) + 20, h = texts.Sum(t => t.Height + 1) + 14;
        double bx = Math.Max(4, Math.Min(anchor.X, Bounds.Width - w - 8));
        double by = anchor.Bottom + 16;
        if (by + h > Bounds.Height - 4) by = Math.Max(4, anchor.Y - h - 8);
        var box = new Rect(bx, by, w, h);
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#F2101318")), new Pen(new SolidColorBrush(Palette.Accent), 1), box, 6, 6);
        double y = by + 7;
        foreach (var t in texts) { ctx.DrawText(t, new Point(bx + 10, y)); y += t.Height + 1; }
    }

    private RackCable? HitTestCable(Point pt)
    {
        var cables = Cables;
        if (cables is null) return null;
        const double hitDist = 8;
        foreach (var cable in cables)
        {
            var fromKey = $"{cable.FromDevice}|{cable.FromPort}";
            var toKey = cable.ToPort.Length > 0 ? $"{cable.ToDevice}|{cable.ToPort}" : "";
            if (!_portCenters.TryGetValue(fromKey, out var from)) continue;
            Point to;
            if (toKey.Length > 0 && _portCenters.TryGetValue(toKey, out var tp)) to = tp;
            else
            {
                var targetDev = _devHits.FirstOrDefault(h => h.d.Matches(cable.ToDevice));
                if (targetDev.d is null) continue;
                to = new Point(targetDev.r.X + targetDev.r.Width / 2, targetDev.r.Y + Header / 2);
            }
            if (DistToBezier(pt, from, to) < hitDist) return cable;
        }
        return null;
    }

    private static double DistToBezier(Point pt, Point from, Point to)
    {
        double sag = Math.Max(40, Math.Min(Math.Abs(to.Y - from.Y) * 0.4 + Math.Abs(to.X - from.X) * 0.15, 120));
        var cp1 = new Point(from.X, from.Y + sag);
        var cp2 = new Point(to.X, to.Y + sag);
        double best = double.MaxValue;
        for (int i = 0; i <= 30; i++)
        {
            double t = i / 30.0;
            double u = 1 - t;
            double x = u * u * u * from.X + 3 * u * u * t * cp1.X + 3 * u * t * t * cp2.X + t * t * t * to.X;
            double y = u * u * u * from.Y + 3 * u * u * t * cp1.Y + 3 * u * t * t * cp2.Y + t * t * t * to.Y;
            double d = Math.Sqrt((pt.X - x) * (pt.X - x) + (pt.Y - y) * (pt.Y - y));
            if (d < best) best = d;
        }
        return best;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this);
        _mousePos = p;

        if (_dragging && _dragDevice is not null)
        {
            HandleDragMove(p);
            return;
        }

        // check port hit
        var portHit = _portHits.FirstOrDefault(h => h.r.Inflate(2).Contains(p));
        (RackDevice, RackPort)? np = portHit.p is null ? null : (portHit.d, portHit.p);
        // check cable hit
        var cableHit = np is null ? HitTestCable(p) : null;

        bool changed = false;
        if (!Equals(np, _hoverPort)) { _hoverPort = np; changed = true; }
        if (cableHit != _hoverCable) { _hoverCable = cableHit; changed = true; }
        if (changed)
        {
            Cursor = np is not null || cableHit is not null ? new Cursor(StandardCursorType.Hand)
                : _devHits.Any(h => new Rect(h.r.X, h.r.Y, h.r.Width, Header).Contains(p)) ? new Cursor(StandardCursorType.SizeAll)
                : Cursor.Default;
            InvalidateVisual();
        }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        _hoverPort = null;
        _hoverCable = null;
        InvalidateVisual();
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        var p = e.GetPosition(this);

        // check port click
        var portHit = _portHits.FirstOrDefault(h => h.r.Inflate(2).Contains(p));
        if (portHit.p is not null)
        {
            SelectedDevice = portHit.d;
            SelectedPort = portHit.p;
            if (e.GetCurrentPoint(this).Properties.IsRightButtonPressed) OpenCopyMenu(portHit.d, portHit.p);
            return;
        }

        // check cable click → select both ports
        var cableHit = HitTestCable(p);
        if (cableHit is not null && Devices is not null)
        {
            var fromDev = Devices.FirstOrDefault(d => d.Matches(cableHit.FromDevice));
            var fromPort = fromDev?.FindPort(cableHit.FromPort);
            if (fromDev is not null && fromPort is not null)
            {
                SelectedDevice = fromDev;
                SelectedPort = fromPort;
            }
            return;
        }

        // check drag start on device header
        var devHit = _devHits.FirstOrDefault(h => new Rect(h.r.X, h.r.Y, h.r.Width, Header).Contains(p));
        if (devHit.d is not null && Devices is not null && e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            _dragging = true;
            _dragDevice = devHit.d;
            _dragStartY = p.Y;
            _dragOffY = 0;
            _dragOrigIdx = ((List<RackDevice>)Devices).IndexOf(devHit.d);
            e.Pointer.Capture(this);
        }
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (_dragging)
        {
            _dragging = false;
            _dragDevice = null;
            e.Pointer.Capture(null);
            InvalidateVisual();
            LayoutChanged?.Invoke();
        }
    }

    private void HandleDragMove(Point p)
    {
        if (_dragDevice is null || Devices is null) return;
        var devices = (List<RackDevice>)Devices;
        int curIdx = devices.IndexOf(_dragDevice);
        if (curIdx < 0) return;

        double slotH = Unit + Header + DevSpacing;
        _dragOffY = p.Y - _dragStartY;
        int targetIdx = (int)Math.Round((14 + curIdx * slotH + _dragOffY) / slotH);
        targetIdx = Math.Max(0, Math.Min(devices.Count - 1, targetIdx));

        if (targetIdx != curIdx)
        {
            devices.RemoveAt(curIdx);
            devices.Insert(targetIdx, _dragDevice);
            _dragStartY = p.Y;
            _dragOffY = 0;
        }
        InvalidateMeasure();
        InvalidateVisual();
    }

    private void OpenCopyMenu(RackDevice d, RackPort port)
    {
        var items = new List<object>();
        MenuItem Item(string header, string? value) =>
            new() { Header = header, IsEnabled = !string.IsNullOrEmpty(value), Command = new Cmd(() => Services.Clip.Set(value)) };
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
        if (items.Count > 0) items.Add(new Separator());
        items.Add(Item($"Copy port name   {port.Name}", port.Name));
        if (port.Socket.Length > 0) items.Add(Item($"Copy socket   {port.Socket}", port.Socket));
        if (port.Devices.Count > 0)
            items.Add(Item("Copy all devices on this port", string.Join("\n\n", port.Devices.Select(x => x.Details))));
        var menu = new ContextMenu { ItemsSource = items };
        menu.Open(this);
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

    private static FormattedText Text(string s, double size, Color c, bool bold = false, bool mono = false) =>
        new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(mono ? Mono : FontFamily.Default, FontStyle.Normal, bold ? FontWeight.SemiBold : FontWeight.Normal), size, new SolidColorBrush(c));
}
