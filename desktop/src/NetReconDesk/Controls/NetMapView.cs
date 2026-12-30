using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows.Input;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>
/// The interactive network map (drawn by <see cref="NetMapPainter"/>). Pan: drag the background, middle button or arrow keys.
/// Zoom: wheel, + / − or the buttons. Drag a device to move it, with Shift everything behind it comes along.
/// Click to select, right-click to copy.
/// </summary>
public class NetMapView : Control
{
    public static readonly StyledProperty<NetMap?> MapProperty = AvaloniaProperty.Register<NetMapView, NetMap?>(nameof(Map));
    public static readonly StyledProperty<string> SelectedIdProperty =
        AvaloniaProperty.Register<NetMapView, string>(nameof(SelectedId), "", defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);
    public static readonly StyledProperty<string> FilterProperty = AvaloniaProperty.Register<NetMapView, string>(nameof(Filter), "");
    public static readonly StyledProperty<bool> ShowPortsProperty = AvaloniaProperty.Register<NetMapView, bool>(nameof(ShowPorts), true);
    public static readonly StyledProperty<int> FitVersionProperty = AvaloniaProperty.Register<NetMapView, int>(nameof(FitVersion));

    public NetMap? Map { get => GetValue(MapProperty); set => SetValue(MapProperty, value); }
    public string SelectedId { get => GetValue(SelectedIdProperty); set => SetValue(SelectedIdProperty, value); }
    /// <summary>"" = all, "vlan:10", "net:192.168.10.0/24"</summary>
    public string Filter { get => GetValue(FilterProperty); set => SetValue(FilterProperty, value); }
    public bool ShowPorts { get => GetValue(ShowPortsProperty); set => SetValue(ShowPortsProperty, value); }
    public int FitVersion { get => GetValue(FitVersionProperty); set => SetValue(FitVersionProperty, value); }

    /// <summary>Changes when another site, view or arrangement is shown: only then the zoom starts over.</summary>
    public static readonly StyledProperty<string> ViewKeyProperty = AvaloniaProperty.Register<NetMapView, string>(nameof(ViewKey), "");
    public static readonly StyledProperty<bool> ShowSpeedsProperty = AvaloniaProperty.Register<NetMapView, bool>(nameof(ShowSpeeds), true);
    /// <summary>Positions were changed from outside.</summary>
    public static readonly StyledProperty<int> RedrawVersionProperty = AvaloniaProperty.Register<NetMapView, int>(nameof(RedrawVersion));
    /// <summary>Runs after devices were dragged to a new place.</summary>
    public static readonly StyledProperty<ICommand?> MovedCommandProperty = AvaloniaProperty.Register<NetMapView, ICommand?>(nameof(MovedCommand));
    public static readonly DirectProperty<NetMapView, string> ZoomTextProperty = AvaloniaProperty.RegisterDirect<NetMapView, string>(nameof(ZoomText), o => o.ZoomText);

    public string ViewKey { get => GetValue(ViewKeyProperty); set => SetValue(ViewKeyProperty, value); }
    public int RedrawVersion { get => GetValue(RedrawVersionProperty); set => SetValue(RedrawVersionProperty, value); }
    public bool ShowSpeeds { get => GetValue(ShowSpeedsProperty); set => SetValue(ShowSpeedsProperty, value); }
    public ICommand? MovedCommand { get => GetValue(MovedCommandProperty); set => SetValue(MovedCommandProperty, value); }
    private string _zoomText = "100%";
    public string ZoomText { get => _zoomText; private set => SetAndRaise(ZoomTextProperty, ref _zoomText, value); }

    private const double MinZoom = 0.08, MaxZoom = 3;
    private double _zoom = 1;
    private Vector _pan;
    private MapNode? _drag, _hover;
    private List<MapNode> _dragged = new();
    private Point _last, _downAt;
    private bool _panning, _moved;
    private Vector _done;
    private string? _fitKey;

    static NetMapView()
    {
        AffectsRender<NetMapView>(SelectedIdProperty, FilterProperty, ShowPortsProperty, ShowSpeedsProperty, RedrawVersionProperty, ThemeVariantScope.ActualThemeVariantProperty);
        ClipToBoundsProperty.OverrideDefaultValue<NetMapView>(true);
        FocusableProperty.OverrideDefaultValue<NetMapView>(true);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == MapProperty)
        {
            // a new scan of the same site keeps the zoom and the part of the map you were looking at
            _hover = _drag = null; _panning = false;
            if (_fitKey != ViewKey) Start();
            InvalidateVisual();
        }
        if (change.Property == ViewKeyProperty) { _fitKey = null; Start(); InvalidateVisual(); }
        if (change.Property == FitVersionProperty) Fit();
        if (change.Property == BoundsProperty && change.OldValue is Rect o && (o.Width < 10 || _fitKey is null)) { Start(); InvalidateVisual(); }
    }

    // ---- zoom and pan --------------------------------------------------------------------------------------------
    private void SetView(double zoom, Vector pan)
    {
        _zoom = zoom; _pan = pan;
        ZoomText = $"{zoom * 100:0}%";
        InvalidateVisual();
    }

    private bool Ready => Map is { Nodes.Count: > 0 } && Bounds.Width >= 10 && Bounds.Height >= 10;

    /// <summary>First look: everything if the names stay readable, else a readable part around the internet / core.</summary>
    private void Start()
    {
        if (!Ready) return;
        _fitKey = ViewKey;
        var b = NetMapPainter.BoundsOf(Map!);
        double all = Math.Min(Bounds.Width / b.Width, Bounds.Height / b.Height), zoom = Math.Clamp(all, 0.6, 1.2);
        double Place(double from, double size, double room, double focus) =>
            size * zoom <= room ? room / 2 - (from + size / 2) * zoom : Math.Clamp(room / 2 - focus * zoom, room - (from + size) * zoom, -from * zoom);
        var root = Map!.Root ?? Map.Nodes[0];
        SetView(zoom, new Vector(Place(b.X, b.Width, Bounds.Width, root.X), Place(b.Y, b.Height, Bounds.Height, root.Y)));
    }

    /// <summary>Shows the whole map.</summary>
    public void Fit()
    {
        if (!Ready) return;
        _fitKey = ViewKey;
        var b = NetMapPainter.BoundsOf(Map!);
        double zoom = Math.Clamp(Math.Min(Bounds.Width / b.Width, Bounds.Height / b.Height), MinZoom, 1.3);
        SetView(zoom, new Vector(Bounds.Width / 2 - b.Center.X * zoom, Bounds.Height / 2 - b.Center.Y * zoom));
    }

    public void ZoomBy(double factor) => ZoomAt(_zoom * factor, new Point(Bounds.Width / 2, Bounds.Height / 2));
    public void ZoomTo(double zoom) => ZoomAt(zoom, new Point(Bounds.Width / 2, Bounds.Height / 2));

    private void ZoomAt(double zoom, Point p)
    {
        zoom = Math.Clamp(zoom, MinZoom, MaxZoom);
        var at = ToWorld(p);
        SetView(zoom, new Vector(p.X - at.X * zoom, p.Y - at.Y * zoom));
    }

    /// <summary>Brings the selected device (else the internet / core) to the middle.</summary>
    public void CenterSelected()
    {
        if (!Ready) return;
        var n = Map!.Find(SelectedId) ?? Map.Root ?? Map.Nodes[0];
        double zoom = Math.Max(_zoom, 0.8);
        SetView(zoom, new Vector(Bounds.Width / 2 - n.X * zoom, Bounds.Height / 2 - n.Y * zoom));
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Handled || (e.KeyModifiers & ~KeyModifiers.Shift) != 0) return;
        const double step = 80;
        switch (e.Key)
        {
            case Key.Left: SetView(_zoom, _pan + new Vector(step, 0)); break;
            case Key.Right: SetView(_zoom, _pan - new Vector(step, 0)); break;
            case Key.Up: SetView(_zoom, _pan + new Vector(0, step)); break;
            case Key.Down: SetView(_zoom, _pan - new Vector(0, step)); break;
            case Key.Add or Key.OemPlus: ZoomBy(1.25); break;
            case Key.Subtract or Key.OemMinus: ZoomBy(1 / 1.25); break;
            case Key.D0 or Key.NumPad0 or Key.Home: Fit(); break;
            default: return;
        }
        e.Handled = true;
    }

    private Point ToWorld(Point p) => new((p.X - _pan.X) / _zoom, (p.Y - _pan.Y) / _zoom);

    public override void Render(DrawingContext ctx)
    {
        var g = new ScreenCanvas(ctx);
        var th = MapTheme.Screen;
        g.Rect(new Rect(Bounds.Size), th.Back);
        // subtle grid like a canvas
        var line = new Stroke(th.Grid, 1);
        double step = 40 * _zoom;
        if (step > 8)
        {
            for (double gx = _pan.X % step; gx < Bounds.Width; gx += step) g.Line(new Point(gx, 0), new Point(gx, Bounds.Height), line);
            for (double gy = _pan.Y % step; gy < Bounds.Height; gy += step) g.Line(new Point(0, gy), new Point(Bounds.Width, gy), line);
        }
        var m = Map;
        if (m is null || m.Nodes.Count == 0) { g.Text("No devices to draw yet.", new Point(16, 16), 13, th.Muted); return; }
        var view = new MapView
        {
            Zoom = _zoom, Pan = _pan, Size = Bounds.Size, Theme = th, Filter = Filter ?? "", ShowPorts = ShowPorts, ShowSpeeds = ShowSpeeds, Selected = m.Find(SelectedId ?? ""), Hover = _hover,
        };
        NetMapPainter.Draw(g, m, view);
        if (_hover is { } hv && !_panning && _drag is null) HoverCard(g, hv, view.ToScreen(hv.X, hv.Y));
    }

    private void HoverCard(IMapCanvas g, MapNode n, Point p)
    {
        var rows = new List<(string s, double size, Color c, bool bold, bool mono)> { (n.Label, 12.5, Palette.Accent, true, false) };
        rows.AddRange(n.Details.Split('\n').Where(s => s.Length > 0).Select(s => (s, 11.5, Palette.Soft, false, true)));
        rows.Add(("click: details   ·   drag: move   ·   right-click: copy", 10.5, Palette.Hint, false, false));
        var sizes = rows.Select(r => MapText.Measure(r.s, r.size, r.bold, r.mono)).ToList();
        double w = sizes.Max(t => t.Width) + 20, h = sizes.Sum(t => t.Height + 1) + 14;
        double x = p.X + 36 * _zoom, y = p.Y - h / 2;
        if (x + w > Bounds.Width - 6) x = p.X - 36 * _zoom - w;
        y = Math.Clamp(y, 6, Math.Max(6, Bounds.Height - h - 6));
        g.Rect(new Rect(x, y, w, h), Palette.Tip, new Stroke(Palette.Accent, 1), 6);
        double yy = y + 7;
        for (int i = 0; i < rows.Count; i++) { g.Text(rows[i].s, new Point(x + 10, yy), rows[i].size, rows[i].c, Align.Left, rows[i].bold, rows[i].mono); yy += sizes[i].Height + 1; }
    }

    // ---- input ---------------------------------------------------------------------------------------------------
    private MapNode? HitTest(Point screen)
    {
        var w = ToWorld(screen);
        return Map?.Nodes.Where(n => Math.Abs(n.X - w.X) < 26 && Math.Abs(n.Y - w.Y) < 30).OrderBy(n => Math.Abs(n.X - w.X) + Math.Abs(n.Y - w.Y)).FirstOrDefault();
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (_drag is not null || _panning) return;      // a second button during a drag
        Focus();
        var p = e.GetPosition(this);
        _last = _downAt = p; _moved = false; _done = default;
        var hit = HitTest(p);
        if (e.GetCurrentPoint(this).Properties.IsRightButtonPressed)
        {
            if (hit is not null) { SelectedId = hit.Id; OpenCopyMenu(hit); }
            return;
        }
        if (hit is not null && e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            _drag = hit;
            _dragged = e.KeyModifiers.HasFlag(KeyModifiers.Shift) ? Behind(hit) : new List<MapNode> { hit };
        }
        else _panning = true;
        e.Pointer.Capture(this);
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this);
        var d = p - _last;
        _last = p;
        if (Math.Abs(p.X - _downAt.X) + Math.Abs(p.Y - _downAt.Y) > 4) _moved = true;
        if (_drag is not null)
        {
            if (!_moved) return;
            // from where the button went down, so the device stays under the pointer
            var step = (p - _downAt) / _zoom - _done;
            _done += step;
            foreach (var n in _dragged) { n.X += step.X; n.Y += step.Y; }
            InvalidateVisual();
            return;
        }
        if (_panning) { SetView(_zoom, _pan + d); return; }
        var h = HitTest(p);
        if (h != _hover) { _hover = h; Cursor = h is null ? Cursor.Default : new Cursor(StandardCursorType.Hand); InvalidateVisual(); }
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (!_moved && e.InitialPressMouseButton == MouseButton.Left)
        {
            var hit = HitTest(e.GetPosition(this));
            SelectedId = hit?.Id ?? "";
        }
        EndDrag();
        e.Pointer.Capture(null);
        InvalidateVisual();
    }

    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        EndDrag();
    }

    private void EndDrag()
    {
        bool moved = _drag is not null && _moved;
        _drag = null; _panning = false; _dragged = new();
        if (moved) MovedCommand?.Execute(null);
    }

    /// <summary>The device and everything that reaches the internet through it.</summary>
    private List<MapNode> Behind(MapNode n)
    {
        var list = new List<MapNode> { n };
        for (int i = 0; i < list.Count; i++) list.AddRange(Map!.Children(list[i]));
        return list;
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        _hover = null;
        InvalidateVisual();
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        var p = e.GetPosition(this);
        if (e.Delta.Y != 0) ZoomAt(_zoom * (e.Delta.Y > 0 ? 1.15 : 1 / 1.15), p);
        e.Handled = true;
    }

    private void OpenCopyMenu(MapNode n)
    {
        MenuItem Item(string header, string? v) => new()
        {
            Header = header + (string.IsNullOrEmpty(v) ? "" : "   " + (v.Length > 40 ? v[..40] + "…" : v)),
            IsEnabled = !string.IsNullOrEmpty(v), Command = new Cmd(() => Services.Clip.Set(v)),
        };
        var mac = n.Mac.Length > 0 ? n.Mac : n.Host?.Mac ?? "";
        var items = new List<object>
        {
            Item("Copy IP", n.Ip), Item("Copy MAC", mac), Item("Copy name", n.Host?.Name is { Length: > 0 } hn ? hn : n.Label),
            Item("Copy vendor", n.Host?.VendorModel), new Separator(), Item("Copy all details", n.Details),
        };
        if (n.ParentLink is { } pl && pl.PortOf(pl.Other(n)).Length > 0) items.Insert(4, Item("Copy switch port", $"{pl.Other(n).Label} {pl.PortOf(pl.Other(n))}"));
        new ContextMenu { ItemsSource = items }.Open(this);
    }

    private sealed class Cmd : System.Windows.Input.ICommand
    {
        private readonly Action _a;
        public Cmd(Action a) => _a = a;
        public event EventHandler? CanExecuteChanged { add { } remove { } }
        public bool CanExecute(object? parameter) => true;
        public void Execute(object? parameter) => _a();
    }
}
