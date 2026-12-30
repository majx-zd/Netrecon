using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Data;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>What the map shows: up to 256 addresses of a subnet. A new object per change.</summary>
public sealed record IpMapPage(IpSubnet Subnet, uint First, int Count, IReadOnlyDictionary<uint, string> Notes, IReadOnlySet<uint>? Found);

/// <summary>Colours of the address states, shared by the map, the strips and the legend.</summary>
public static class IpColors
{
    public static Color Of(IpEntry? e, IpState s) => e?.Level == "conflict" ? Palette.Red : s switch
    {
        IpState.Used => e?.Gateway == true ? Palette.Accent : Palette.Blue,
        IpState.Seen or IpState.Leased or IpState.Reserved => Palette.Purple,
        _ => Palette.Track,
    };
    public static Color Pool => Palette.Teal;
}

/// <summary>One cell per address with its last number. Click or arrow keys select, the card under the mouse says who it is.</summary>
public class IpMap : Control
{
    public static readonly StyledProperty<IpMapPage?> PageProperty = AvaloniaProperty.Register<IpMap, IpMapPage?>(nameof(Page));
    public static readonly StyledProperty<uint?> SelectedProperty = AvaloniaProperty.Register<IpMap, uint?>(nameof(Selected), defaultBindingMode: BindingMode.TwoWay);
    static IpMap()
    {
        AffectsRender<IpMap>(PageProperty, SelectedProperty, IsFocusedProperty, ThemeVariantScope.ActualThemeVariantProperty);
        AffectsMeasure<IpMap>(PageProperty);
        FocusableProperty.OverrideDefaultValue<IpMap>(true);
    }
    public IpMapPage? Page { get => GetValue(PageProperty); set => SetValue(PageProperty, value); }
    public uint? Selected { get => GetValue(SelectedProperty); set => SetValue(SelectedProperty, value); }

    private const double Gap = 2;
    private Point? _mouse;

    private static int Cols(double w) => w >= 760 ? 32 : 16;
    private static double CellH(double w) => Math.Clamp((w / Cols(w) - Gap) * (Cols(w) == 32 ? 1.2 : 0.72), 20, 36);

    protected override Size MeasureOverride(Size avail)
    {
        var w = double.IsInfinity(avail.Width) ? 640 : avail.Width;
        if (Page is not { } p) return new Size(w, 0);
        int c = Cols(w), rows = (p.Count + c - 1) / c;
        return new Size(w, rows * (CellH(w) + Gap));
    }

    private Rect Cell(int i)
    {
        double w = Bounds.Width, cw = w / Cols(w), h = CellH(w);
        return new Rect(i % Cols(w) * cw, i / Cols(w) * (h + Gap), cw - Gap, h);
    }

    private uint? At(Point m)
    {
        if (Page is not { } p || m.X < 0 || m.Y < 0 || m.X >= Bounds.Width) return null;
        int c = Cols(Bounds.Width), i = (int)(m.Y / (CellH(Bounds.Width) + Gap)) * c + (int)(m.X / (Bounds.Width / c));
        return i >= 0 && i < p.Count ? p.First + (uint)i : null;
    }

    protected override void OnPointerMoved(PointerEventArgs e) { base.OnPointerMoved(e); _mouse = e.GetPosition(this); InvalidateVisual(); }
    protected override void OnPointerExited(PointerEventArgs e) { base.OnPointerExited(e); _mouse = null; InvalidateVisual(); }
    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (At(e.GetPosition(this)) is not { } ip) return;
        Focus();
        Selected = ip;
        if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) e.Handled = true;
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (Page is not { } p) return;
        int step = e.Key switch { Key.Left => -1, Key.Right => 1, Key.Up => -Cols(Bounds.Width), Key.Down => Cols(Bounds.Width), _ => 0 };
        if (step == 0) return;
        long to = Selected is { } s && s >= p.First && s < p.First + p.Count ? s + step : p.First;
        if (to >= p.First && to < (long)p.First + p.Count) Selected = (uint)to;
        e.Handled = true;
    }

    private static FormattedText Text(string s, Color c, double size, bool bold = false) =>
        new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(FontFamily.Default, weight: bold ? FontWeight.SemiBold : FontWeight.Normal), size, new SolidColorBrush(c));

    public override void Render(DrawingContext ctx)
    {
        ctx.DrawRectangle(Brushes.Transparent, null, new Rect(Bounds.Size));
        if (Page is not { } p) return;
        var onFill = Palette.Pick("#15181D", "#FFFFFF");
        for (int i = 0; i < p.Count; i++)
        {
            uint ip = p.First + (uint)i;
            var r = Cell(i);
            var e = p.Subnet.Entries.GetValueOrDefault(ip);
            var state = p.Subnet.StateOf(ip);
            var color = IpColors.Of(e, state);
            var solid = state == IpState.Used || e?.Level == "conflict";
            var held = !solid && state is IpState.Seen or IpState.Leased or IpState.Reserved;
            using var dim = ctx.PushOpacity(p.Found is { } f && !f.Contains(ip) ? 0.25 : 1);
            if (state != IpState.Network || solid)
                ctx.DrawRectangle(new SolidColorBrush(held ? Color.FromArgb(60, color.R, color.G, color.B) : color), held ? new Pen(new SolidColorBrush(color), 1) : null, r.Deflate(held ? 0.5 : 0), 4, 4);
            if (p.Subnet.InPool(ip)) ctx.DrawRectangle(new SolidColorBrush(IpColors.Pool), null, new Rect(r.X + 3, r.Bottom - 3, r.Width - 6, 3), 1.5, 1.5);
            if (e?.Level == "warn") ctx.DrawRectangle(null, new Pen(new SolidColorBrush(Palette.Yellow), 2), r.Deflate(1), 4, 4);
            var label = (ip & 255) + (e?.Level is "conflict" or "warn" ? "!" : "");
            var t = Text(label, solid ? onFill : state is IpState.Free or IpState.Network ? Palette.Muted : Palette.Ink, r.Width >= 28 ? 11 : label.Length > 3 ? 8.5 : 9.5, solid);
            ctx.DrawText(t, new Point(r.Center.X - t.Width / 2, r.Center.Y - t.Height / 2 - 1));
            if (p.Notes.ContainsKey(ip))
            {
                var g = new StreamGeometry();
                using (var o = g.Open()) { o.BeginFigure(new Point(r.Right - 9, r.Y), true); o.LineTo(new Point(r.Right, r.Y)); o.LineTo(new Point(r.Right, r.Y + 9)); o.EndFigure(true); }
                ctx.DrawGeometry(new SolidColorBrush(solid ? onFill : Palette.Ink), null, g);
            }
            if (Selected == ip) ctx.DrawRectangle(null, new Pen(new SolidColorBrush(Palette.Hover), 2), r.Inflate(1), 5, 5);
        }
        if (_mouse is { } m && At(m) is { } over) Card(ctx, p, over);
    }

    private void Card(DrawingContext ctx, IpMapPage p, uint ip)
    {
        var e = p.Subnet.Entries.GetValueOrDefault(ip);
        var lines = new List<FormattedText> { Text(Ip4.Str(ip), Palette.Ink, 12.5, true), Text(Describe(p.Subnet, ip), Palette.Muted, 11.5) };
        if (e is not null)
        {
            if (e.Name.Length > 0) lines.Add(Text(e.Name, Palette.Ink, 11.5));
            var what = string.Join("  ·  ", new[] { e.Type, e.Vendor }.Where(s => s.Length > 0));
            if (what.Length > 0) lines.Add(Text(what, Palette.Soft, 11.5));
        }
        if (p.Notes.TryGetValue(ip, out var note)) { var one = note.Split('\n')[0].Trim(); lines.Add(Text("Note: " + (one.Length > 60 ? one[..60] + "…" : one), Palette.Ink, 11.5)); }
        foreach (var l in lines) { l.MaxTextWidth = 320; l.MaxLineCount = 1; l.Trimming = TextTrimming.CharacterEllipsis; }
        double w = lines.Max(l => l.Width) + 20, h = lines.Sum(l => l.Height + 2) + 14;
        var c = Cell((int)(ip - p.First));
        double x = Math.Clamp(c.Right + 6 + w > Bounds.Width ? c.X - w - 6 : c.Right + 6, 0, Math.Max(0, Bounds.Width - w));
        double y = Math.Clamp(c.Y, 0, Math.Max(0, Bounds.Height - h));
        ctx.DrawRectangle(new SolidColorBrush(Palette.Tip), new Pen(new SolidColorBrush(Palette.CardLine), 1), new Rect(x, y, w, h), 6, 6);
        y += 7;
        foreach (var l in lines) { ctx.DrawText(l, new Point(x + 10, y)); y += l.Height + 2; }
    }

    /// <summary>State of an address in words.</summary>
    public static string Describe(IpSubnet s, uint ip)
    {
        var e = s.Entries.GetValueOrDefault(ip);
        var state = s.StateOf(ip);
        var text = state switch
        {
            IpState.Network => ip == s.Net ? "Network address, not for devices" : "Broadcast address, not for devices",
            IpState.Used => e?.Gateway == true ? "Used, gateway" : "Used",
            IpState.Reserved => "Reserved on the router, no answer",
            IpState.Leased => "Given out by DHCP, no answer",
            IpState.Seen => "Known, no answer in this scan",
            _ => s.Swept ? "Free" : "Nothing known",
        };
        if (e?.Level == "conflict") text = "IP conflict";
        return text + (s.InPool(ip) ? "  ·  DHCP range" : "");
    }
}

/// <summary>A whole subnet as one thin bar: where addresses are in use, the DHCP range below.</summary>
public class IpStrip : Control
{
    public static readonly StyledProperty<IpSubnet?> SubnetProperty = AvaloniaProperty.Register<IpStrip, IpSubnet?>(nameof(Subnet));
    static IpStrip() => AffectsRender<IpStrip>(SubnetProperty, ThemeVariantScope.ActualThemeVariantProperty);
    public IpSubnet? Subnet { get => GetValue(SubnetProperty); set => SetValue(SubnetProperty, value); }

    public override void Render(DrawingContext ctx)
    {
        double w = Bounds.Width, h = Bounds.Height;
        if (Subnet is not { } s || w < 4 || h < 8) return;
        double size = (double)s.Last - s.Net + 1, bar = h - 5;
        double X(uint ip) => (ip - s.Net) / size * w;
        ctx.DrawRectangle(new SolidColorBrush(Palette.Pick("#2F3641", "#D5DAE2")), null, new Rect(0, 0, w, bar), 2, 2);
        double one = Math.Max(1.5, w / size);
        // conflicts last, so they are never covered
        foreach (var e in s.Entries.Values.Where(e => e.State != IpState.Free).OrderBy(e => e.Level == "conflict" ? 2 : e.State == IpState.Used ? 1 : 0))
            ctx.DrawRectangle(new SolidColorBrush(IpColors.Of(e, e.State)), null, new Rect(Math.Min(X(e.Ip), w - one), 0, e.Level == "conflict" ? Math.Max(3, one) : one, bar));
        foreach (var p in s.Pools)
            ctx.DrawRectangle(new SolidColorBrush(IpColors.Pool), null, new Rect(X(p.Start), h - 3, Math.Max(2, X(p.End) - X(p.Start) + w / size), 3), 1, 1);
    }
}
