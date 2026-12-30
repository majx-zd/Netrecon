using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Threading;
using NetRecon.UI.Models;

namespace NetRecon.UI.Controls;

/// <summary>
/// Force-directed network map (internet → gateways → subnets → hosts), drawn natively.
/// Drag nodes, drag background to pan, wheel to zoom, click to select.
/// </summary>
public class TopologyView : Control
{
    public static readonly StyledProperty<ScanData?> ScanProperty = AvaloniaProperty.Register<TopologyView, ScanData?>(nameof(Scan));
    public static readonly StyledProperty<string> SelectedIdProperty =
        AvaloniaProperty.Register<TopologyView, string>(nameof(SelectedId), "", defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);
    public static readonly StyledProperty<bool> ShowLabelsProperty = AvaloniaProperty.Register<TopologyView, bool>(nameof(ShowLabels), true);
    public static readonly StyledProperty<int> LayoutVersionProperty = AvaloniaProperty.Register<TopologyView, int>(nameof(LayoutVersion));

    public ScanData? Scan { get => GetValue(ScanProperty); set => SetValue(ScanProperty, value); }
    public string SelectedId { get => GetValue(SelectedIdProperty); set => SetValue(SelectedIdProperty, value); }
    public bool ShowLabels { get => GetValue(ShowLabelsProperty); set => SetValue(ShowLabelsProperty, value); }
    public int LayoutVersion { get => GetValue(LayoutVersionProperty); set => SetValue(LayoutVersionProperty, value); }

    private sealed class N
    {
        public string Id = "", Label = "", Kind = "", Type = "";
        public double X, Y, Vx, Vy, R;
        public bool Pinned;
        public int Degree;
        public Color Color;
    }

    private readonly List<N> _nodes = new();
    private readonly List<(N a, N b, string kind)> _edges = new();
    private readonly Dictionary<string, N> _byId = new();
    private readonly DispatcherTimer _timer;
    private int _ticks;
    private double _zoom = 1;
    private Vector _pan;
    private N? _drag;
    private Point _lastPointer;
    private bool _panning, _moved;
    private string _hoverId = "";
    private bool _fitted;

    static TopologyView()
    {
        AffectsRender<TopologyView>(SelectedIdProperty, ShowLabelsProperty);
        ClipToBoundsProperty.OverrideDefaultValue<TopologyView>(true);
        FocusableProperty.OverrideDefaultValue<TopologyView>(true);
    }

    public TopologyView()
    {
        _timer = new DispatcherTimer(TimeSpan.FromMilliseconds(16), DispatcherPriority.Render, (_, _) => Tick());
        // phone: two-finger pinch zoom
        GestureRecognizers.Add(new PinchGestureRecognizer());
        AddHandler(Gestures.PinchEvent, (_, e) =>
        {
            if (_pinchZoom0 <= 0) { _pinchZoom0 = _zoom; _drag = null; _panning = false; }
            var before = ToWorld(e.ScaleOrigin);
            _zoom = Math.Clamp(_pinchZoom0 * e.Scale, 0.15, 5);
            _pan = new Vector(e.ScaleOrigin.X - before.X * _zoom, e.ScaleOrigin.Y - before.Y * _zoom);
            _moved = true;
            InvalidateVisual();
        });
        AddHandler(Gestures.PinchEndedEvent, (_, _) => _pinchZoom0 = 0);
    }

    private double _pinchZoom0;

    /// <summary>zoom buttons on the phone toolbar</summary>
    public void ZoomBy(double f)
    {
        var c = new Point(Bounds.Width / 2, Bounds.Height / 2);
        var before = ToWorld(c);
        _zoom = Math.Clamp(_zoom * f, 0.15, 5);
        _pan = new Vector(c.X - before.X * _zoom, c.Y - before.Y * _zoom);
        InvalidateVisual();
    }

    public void FitView() { Fit(); InvalidateVisual(); }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == ScanProperty || change.Property == LayoutVersionProperty) Build();
    }

    /// <summary>Run the simulation synchronously (used for headless screenshots/tests).</summary>
    public void Settle(int steps = 400) { for (int i = 0; i < steps; i++) Step(); Fit(); InvalidateVisual(); _timer.Stop(); }

    private void Build()
    {
        _nodes.Clear(); _edges.Clear(); _byId.Clear();
        var s = Scan;
        if (s is null) { InvalidateVisual(); return; }
        var rnd = new Random(42);
        foreach (var n in s.TopoNodes)
        {
            var host = s.Hosts.FirstOrDefault(h => h.Ip == n.Ip && n.Ip.Length > 0);
            var label = (n.Label ?? "").Split('\n')[0];
            if (n.Kind == "host" && host is not null && host.Name.Length > 0) label = host.Name.Split('.')[0];
            var node = new N
            {
                Id = n.Id, Label = label, Kind = n.Kind, Type = n.Kind == "internet" ? "internet" : n.Type,
                X = rnd.NextDouble() * 600 - 300, Y = rnd.NextDouble() * 400 - 200,
            };
            node.R = n.Kind switch { "internet" => 16, "subnet" => 13, _ => n.Type is "router" or "firewall" or "switch" ? 11 : 7 };
            node.Color = n.Kind == "subnet" ? Color.Parse("#5A6270") : Palette.Type(node.Type);
            if (n.Kind == "internet") node.Y = -400;
            _nodes.Add(node);
            _byId[node.Id] = node;
        }
        foreach (var e in s.TopoEdges)
            if (_byId.TryGetValue(e.Source, out var a) && _byId.TryGetValue(e.Target, out var b))
            {
                _edges.Add((a, b, e.Kind));
                a.Degree++; b.Degree++;
            }
        _ticks = 0;
        _fitted = false;
        if (VisualRoot is not null) _timer.Start();
        InvalidateVisual();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (_nodes.Count > 0 && _ticks < 600) _timer.Start();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        _timer.Stop();
    }

    private void Tick()
    {
        for (int i = 0; i < 3; i++) Step();
        if (!_fitted) { Fit(); if (_ticks > 90) _fitted = true; }
        if (_ticks > 600 && _drag is null) _timer.Stop();
        InvalidateVisual();
    }

    private void Step()
    {
        _ticks++;
        double alpha = Math.Max(0.02, 1.0 - _ticks / 500.0);
        int n = _nodes.Count;
        for (int i = 0; i < n; i++)
        {
            var a = _nodes[i];
            for (int j = i + 1; j < n; j++)
            {
                var b = _nodes[j];
                double dx = a.X - b.X, dy = a.Y - b.Y;
                double d2 = dx * dx + dy * dy + 0.01;
                double f = 3200 * alpha / d2;
                double d = Math.Sqrt(d2);
                double fx = f * dx / d, fy = f * dy / d;
                a.Vx += fx; a.Vy += fy; b.Vx -= fx; b.Vy -= fy;
            }
        }
        foreach (var (a, b, kind) in _edges)
        {
            double rest = kind switch { "member" => 70, "wan" => 150, "gateway" => 90, _ => 120 };
            double dx = b.X - a.X, dy = b.Y - a.Y;
            double d = Math.Sqrt(dx * dx + dy * dy) + 0.01;
            double k = 0.06 * alpha * (d - rest) / d;
            a.Vx += dx * k; a.Vy += dy * k; b.Vx -= dx * k; b.Vy -= dy * k;
        }
        foreach (var v in _nodes)
        {
            v.Vx -= v.X * 0.004 * alpha; v.Vy -= v.Y * 0.004 * alpha;     // gravity to centre
            if (v.Kind == "internet") v.Vy -= 1.5 * alpha;                 // internet floats to the top
            if (v.Pinned || v == _drag) { v.Vx = v.Vy = 0; continue; }
            v.Vx *= 0.6; v.Vy *= 0.6;
            v.X += Math.Clamp(v.Vx, -30, 30); v.Y += Math.Clamp(v.Vy, -30, 30);
        }
    }

    private void Fit()
    {
        if (_nodes.Count == 0 || Bounds.Width < 10) return;
        double minX = _nodes.Min(n => n.X) - 40, maxX = _nodes.Max(n => n.X) + 40, minY = _nodes.Min(n => n.Y) - 40, maxY = _nodes.Max(n => n.Y) + 40;
        _zoom = Math.Clamp(Math.Min(Bounds.Width / (maxX - minX), Bounds.Height / (maxY - minY)), 0.2, 2.2);
        _pan = new Vector(Bounds.Width / 2 - (minX + maxX) / 2 * _zoom, Bounds.Height / 2 - (minY + maxY) / 2 * _zoom);
    }

    private Point ToScreen(double x, double y) => new(x * _zoom + _pan.X, y * _zoom + _pan.Y);
    private Point ToWorld(Point p) => new((p.X - _pan.X) / _zoom, (p.Y - _pan.Y) / _zoom);

    private N? HitTest(Point screen)
    {
        var w = ToWorld(screen);
        return _nodes.LastOrDefault(n => Math.Pow(n.X - w.X, 2) + Math.Pow(n.Y - w.Y, 2) <= Math.Pow(n.R + 4 / _zoom, 2));
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        var p = e.GetPosition(this);
        _lastPointer = p;
        _moved = false;
        _drag = HitTest(p);
        _panning = _drag is null;
        e.Pointer.Capture(this);
        if (_drag is not null && _ticks > 400) { _ticks = 420; _timer.Start(); }
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this);
        var d = p - _lastPointer;
        if (_drag is not null)
        {
            var w = ToWorld(p);
            _drag.X = w.X; _drag.Y = w.Y; _drag.Pinned = true;
            _moved |= Math.Abs(d.X) + Math.Abs(d.Y) > 1;
            InvalidateVisual();
        }
        else if (_panning && _pinchZoom0 <= 0)
        {
            _pan += d;
            _moved = true;
            InvalidateVisual();
        }
        else
        {
            var h = HitTest(p)?.Id ?? "";
            if (h != _hoverId) { _hoverId = h; Cursor = h.Length > 0 ? new Cursor(StandardCursorType.Hand) : Cursor.Default; InvalidateVisual(); }
        }
        _lastPointer = p;
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (!_moved) SelectedId = HitTest(e.GetPosition(this))?.Id ?? "";
        _drag = null;
        _panning = false;
        e.Pointer.Capture(null);
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        var p = e.GetPosition(this);
        var before = ToWorld(p);
        _zoom = Math.Clamp(_zoom * (e.Delta.Y > 0 ? 1.15 : 1 / 1.15), 0.15, 5);
        _pan = new Vector(p.X - before.X * _zoom, p.Y - before.Y * _zoom);
        InvalidateVisual();
        e.Handled = true;
    }

    public override void Render(DrawingContext ctx)
    {
        ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#12151A")), null, new Rect(Bounds.Size));
        // dotted grid
        var dot = new SolidColorBrush(Color.Parse("#1F242C"));
        double step = 28 * _zoom;
        if (step > 8)
            for (double x = _pan.X % step; x < Bounds.Width; x += step)
                for (double y = _pan.Y % step; y < Bounds.Height; y += step)
                    ctx.DrawRectangle(dot, null, new Rect(x, y, 1.5, 1.5));

        if (_nodes.Count == 0)
        {
            var t = Text("No topology in this scan", 14, Color.Parse("#8A93A3"));
            ctx.DrawText(t, new Point((Bounds.Width - t.Width) / 2, Bounds.Height / 2));
            return;
        }

        var sel = SelectedId;
        var neighbours = new HashSet<string>();
        if (sel.Length > 0)
            foreach (var (a, b, _) in _edges) { if (a.Id == sel) neighbours.Add(b.Id); if (b.Id == sel) neighbours.Add(a.Id); }

        foreach (var (a, b, kind) in _edges)
        {
            bool hi = sel.Length > 0 && (a.Id == sel || b.Id == sel);
            var col = kind switch
            {
                "wan" => Color.Parse("#EF5350"),
                "gateway" or "routed" => Color.Parse("#FF8A1E"),
                "routed?" => Color.Parse("#8AFF8A1E"),
                "switchport" or "direct" => Color.Parse("#4FC3F7"),
                _ => Color.Parse("#3A414D"),
            };
            if (hi) col = Color.Parse("#FFD54F");
            var pen = new Pen(new SolidColorBrush(col), (hi ? 2.2 : kind == "member" ? 1 : 1.8), kind == "routed?" ? new DashStyle(new double[] { 4, 3 }, 0) : null);
            ctx.DrawLine(pen, ToScreen(a.X, a.Y), ToScreen(b.X, b.Y));
        }

        foreach (var n in _nodes)
        {
            var c = ToScreen(n.X, n.Y);
            double r = n.R * Math.Clamp(_zoom, 0.6, 1.6);
            bool isSel = n.Id == sel, dim = sel.Length > 0 && !isSel && !neighbours.Contains(n.Id);
            var col = dim ? Color.FromArgb(110, n.Color.R, n.Color.G, n.Color.B) : n.Color;
            if (isSel) ctx.DrawEllipse(null, new Pen(new SolidColorBrush(Color.Parse("#FFD54F")), 2.5), c, r + 5, r + 5);
            if (n.Kind == "subnet")
            {
                ctx.DrawRectangle(new SolidColorBrush(Color.Parse("#22272F")), new Pen(new SolidColorBrush(col), 1.6), new Rect(c.X - r * 1.4, c.Y - r, r * 2.8, r * 2), 5, 5);
            }
            else
            {
                ctx.DrawEllipse(new SolidColorBrush(col), new Pen(new SolidColorBrush(Color.Parse("#12151A")), 2), c, r, r);
                if (n.Id == _hoverId) ctx.DrawEllipse(null, new Pen(Brushes.White, 1.2), c, r + 2, r + 2);
            }
            bool showLabel = ShowLabels && (n.Kind != "host" || _zoom > 0.75 || n.R > 8 || isSel || n.Id == _hoverId || neighbours.Contains(n.Id) && sel.Length > 0);
            if (showLabel)
            {
                var t = Text(n.Label, n.Kind == "host" ? 11 : 12, dim ? Color.Parse("#5A6270") : Color.Parse(n.Kind == "host" ? "#C3C9D3" : "#E6E9EF"),
                    n.Kind != "host");
                ctx.DrawText(t, new Point(c.X - t.Width / 2, c.Y + r + 3));
            }
        }

        // legend
        var legend = new (string, string)[] { ("Router / FW", "router"), ("Switch / AP", "switch"), ("Server / NAS", "server"), ("PC", "windows"), ("IoT / printer / cam", "printer"), ("Mobile", "mobile"), ("Other", "") };
        double lx = 12, ly = Bounds.Height - 22;
        foreach (var (label, type) in legend)
        {
            ctx.DrawEllipse(new SolidColorBrush(Palette.Type(type)), null, new Point(lx + 5, ly + 7), 5, 5);
            var t = Text(label, 11, Color.Parse("#8A93A3"));
            ctx.DrawText(t, new Point(lx + 14, ly));
            lx += t.Width + 30;
        }
    }

    private static FormattedText Text(string s, double size, Color c, bool bold = false) =>
        new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(FontFamily.Default, FontStyle.Normal, bold ? FontWeight.SemiBold : FontWeight.Normal), size, new SolidColorBrush(c));
}
