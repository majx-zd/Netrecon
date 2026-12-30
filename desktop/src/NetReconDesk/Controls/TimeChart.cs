using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>What a <see cref="TimeChart"/> draws. A new object per update; B may be NaN throughout for a single line.</summary>
public sealed record ChartData(IReadOnlyList<(DateTime Time, double A, double B)> Points, string NameA, string NameB, TimeSpan Window, DateTime End, Func<double, string> Format)
{
    /// <summary>Red mark on the time axis where A has no value (a lost ping).</summary>
    public bool MarkGaps { get; init; }
    /// <summary>The axis never gets smaller than this, so noise on an idle port does not fill the chart.</summary>
    public double MinTop { get; init; } = 1;
    /// <summary>Own marks on the time axis with a line up through the chart (day boundaries). Null = five even ones.</summary>
    public IReadOnlyList<(DateTime Time, string Text)>? Ticks { get; init; }
    /// <summary>Text of a time in the hover box. Null = the clock time.</summary>
    public Func<DateTime, string>? TimeText { get; init; }
}

/// <summary>Live line chart over time: one or two lines on one axis, crosshair with the values under the mouse. Mini = bare sparkline.</summary>
public class TimeChart : Control
{
    // checked for contrast and colour-blind separation on the panel colour
    public static Color ColorA => Palette.Pick("#2F9FD8", "#0271B0");
    public static Color ColorB => Palette.Pick("#E07A1F", "#C25A00");

    public static readonly StyledProperty<ChartData?> DataProperty = AvaloniaProperty.Register<TimeChart, ChartData?>(nameof(Data));
    public static readonly StyledProperty<bool> MiniProperty = AvaloniaProperty.Register<TimeChart, bool>(nameof(Mini));
    static TimeChart() => AffectsRender<TimeChart>(DataProperty, MiniProperty, ThemeVariantScope.ActualThemeVariantProperty);

    public ChartData? Data { get => GetValue(DataProperty); set => SetValue(DataProperty, value); }
    public bool Mini { get => GetValue(MiniProperty); set => SetValue(MiniProperty, value); }

    private Point? _mouse;
    protected override void OnPointerMoved(PointerEventArgs e) { base.OnPointerMoved(e); if (Mini) return; _mouse = e.GetPosition(this); InvalidateVisual(); }
    protected override void OnPointerExited(PointerEventArgs e) { base.OnPointerExited(e); if (_mouse is null) return; _mouse = null; InvalidateVisual(); }

    private static IBrush Ink => new SolidColorBrush(Palette.Ink);
    private static IBrush Muted => new SolidColorBrush(Palette.Muted);
    private static IBrush Tip => new SolidColorBrush(Palette.Pick("#15181D", "#FFFFFF"));
    private static IBrush Lost => new SolidColorBrush(Palette.Red);
    private static IPen Grid => new Pen(new SolidColorBrush(Palette.Line), 1);
    private static IPen Cross => new Pen(new SolidColorBrush(Palette.Idle), 1);

    private static FormattedText Text(string s, IBrush b, double size = 11) =>
        new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, Typeface.Default, size, b);

    public override void Render(DrawingContext ctx)
    {
        double w = Bounds.Width, h = Bounds.Height;
        if (Data is not { } d || w < 10 || h < 10) return;
        if (!Mini) ctx.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, w, h));   // the whole area takes the mouse
        var plot = Mini ? new Rect(1, 2, w - 2, h - 4) : new Rect(72, 26, Math.Max(10, w - 84), Math.Max(10, h - 48));
        var start = d.End - d.Window;
        double X(DateTime t) => plot.Left + (t - start) / d.Window * plot.Width;
        var pts = d.Points.Where(p => p.Time >= start).ToList();
        bool two = pts.Any(p => !double.IsNaN(p.B));
        double max = d.MinTop;
        foreach (var p in pts) { if (p.A > max) max = p.A; if (p.B > max) max = p.B; }
        double top = Mini ? max : NiceTop(max);
        double Y(double v) => plot.Bottom - v / top * plot.Height;

        if (!Mini)
        {
            for (int i = 0; i <= 4; i++)
            {
                double v = top * i / 4, y = Math.Round(Y(v)) + 0.5;
                ctx.DrawLine(Grid, new Point(plot.Left, y), new Point(plot.Right, y));
                var t = Text(d.Format(v), Muted);
                ctx.DrawText(t, new Point(plot.Left - 8 - t.Width, y - t.Height / 2));
            }
            foreach (var (time, text) in d.Ticks ?? Array.Empty<(DateTime, string)>())
            {
                double x = Math.Round(X(time)) + 0.5;
                if (x < plot.Left - 1 || x > plot.Right + 1) continue;
                ctx.DrawLine(Grid, new Point(x, plot.Top), new Point(x, plot.Bottom));
                var t = Text(text, Muted);
                ctx.DrawText(t, new Point(Math.Clamp(x - t.Width / 2, 0, w - t.Width), plot.Bottom + 6));
            }
            for (int i = 0; i <= 4 && d.Ticks is null; i++)
            {
                var time = start + d.Window * (i / 4.0);
                var t = Text(time.ToString(d.Window.TotalMinutes > 10 ? "HH:mm" : "HH:mm:ss"), Muted);
                ctx.DrawText(t, new Point(Math.Clamp(X(time) - t.Width / 2, 0, w - t.Width), plot.Bottom + 6));
            }
            double lx = plot.Left;
            foreach (var (name, color) in two ? new[] { (d.NameA, ColorA), (d.NameB, ColorB) } : new[] { (d.NameA, ColorA) })
            {
                ctx.DrawRectangle(new SolidColorBrush(color), null, new Rect(lx, 9, 14, 3), 1.5, 1.5);
                var t = Text(name, Ink, 11.5);
                ctx.DrawText(t, new Point(lx + 20, 10.5 - t.Height / 2));
                lx += 20 + t.Width + 18;
            }
        }
        if (two) Line(ctx, pts, p => p.B, ColorB, X, Y, plot);
        Line(ctx, pts, p => p.A, ColorA, X, Y, plot);
        if (d.MarkGaps && !Mini)
            foreach (var p in pts.Where(p => double.IsNaN(p.A))) ctx.DrawRectangle(Lost, null, new Rect(X(p.Time) - 1.5, plot.Bottom - 8, 3, 8));

        if (Mini || _mouse is not { } m || !plot.Inflate(6).Contains(m) || pts.Count == 0) return;
        var near = pts.MinBy(p => Math.Abs(X(p.Time) - m.X));
        double cx = X(near.Time);
        if (Math.Abs(cx - m.X) > 40) return;
        ctx.DrawLine(Cross, new Point(cx, plot.Top), new Point(cx, plot.Bottom));
        var lines = new List<(FormattedText text, Color? dot)> { (Text(d.TimeText?.Invoke(near.Time) ?? near.Time.ToString("HH:mm:ss"), Muted), null) };
        lines.Add((Text($"{d.NameA}  {(double.IsNaN(near.A) ? "no value" : d.Format(near.A))}", Ink, 12), ColorA));
        if (two) lines.Add((Text($"{d.NameB}  {(double.IsNaN(near.B) ? "no value" : d.Format(near.B))}", Ink, 12), ColorB));
        foreach (var (v, c) in new[] { (near.A, ColorA), (near.B, ColorB) })
            if (!double.IsNaN(v)) ctx.DrawEllipse(new SolidColorBrush(c), new Pen(Tip, 2), new Point(cx, Y(v)), 5, 5);
        double tw = lines.Max(l => l.text.Width) + 34, th = lines.Sum(l => l.text.Height + 3) + 11;
        double tx = cx + 12 + tw > w ? cx - 12 - tw : cx + 12, ty = Math.Clamp(m.Y - th / 2, 0, Math.Max(0, h - th));
        ctx.DrawRectangle(Tip, Cross, new Rect(tx, ty, tw, th), 6, 6);
        double yy = ty + 7;
        foreach (var (t, dot) in lines)
        {
            if (dot is { } c) ctx.DrawRectangle(new SolidColorBrush(c), null, new Rect(tx + 9, yy + t.Height / 2 - 1.5, 10, 3), 1.5, 1.5);
            ctx.DrawText(t, new Point(tx + (dot is null ? 9 : 25), yy));
            yy += t.Height + 3;
        }
    }

    private void Line(DrawingContext ctx, List<(DateTime Time, double A, double B)> pts, Func<(DateTime Time, double A, double B), double> val, Color color,
        Func<DateTime, double> x, Func<double, double> y, Rect plot)
    {
        // never more than one point per 1.5 pixels; the highest stays, so short peaks are not lost
        var line = new List<Point?>();
        double bucket = double.NegativeInfinity;
        foreach (var p in pts)
        {
            double v = val(p), px = x(p.Time);
            if (double.IsNaN(v)) { if (line.Count > 0 && line[^1] is not null) line.Add(null); bucket = double.NegativeInfinity; continue; }
            var pt = new Point(px, y(v));
            if (px - bucket < 1.5 && line.Count > 0 && line[^1] is { } l) { if (pt.Y < l.Y) line[^1] = new Point(l.X, pt.Y); continue; }
            line.Add(pt);
            bucket = px;
        }
        var pen = new Pen(new SolidColorBrush(color), Mini ? 1.5 : 2, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
        var soft = new SolidColorBrush(color, 0.12);
        for (int i = 0; i < line.Count;)
        {
            if (line[i] is null) { i++; continue; }
            var run = line.Skip(i).TakeWhile(p => p is not null).Select(p => p!.Value).ToList();
            i += run.Count;
            if (run.Count == 1) { ctx.DrawEllipse(new SolidColorBrush(color), null, run[0], Mini ? 1.5 : 2, Mini ? 1.5 : 2); continue; }
            var g = new StreamGeometry();
            using (var c = g.Open()) { c.BeginFigure(run[0], false); foreach (var p in run.Skip(1)) c.LineTo(p); c.EndFigure(false); }
            var f = new StreamGeometry();
            using (var c = f.Open()) { c.BeginFigure(new Point(run[0].X, plot.Bottom), true); foreach (var p in run) c.LineTo(p); c.LineTo(new Point(run[^1].X, plot.Bottom)); c.EndFigure(true); }
            ctx.DrawGeometry(soft, null, f);
            ctx.DrawGeometry(null, pen, g);
        }
    }

    /// <summary>1, 2, 4, 5 or 8 × a power of ten, so the quarter lines have short labels.</summary>
    private static double NiceTop(double v)
    {
        double p = Math.Pow(10, Math.Floor(Math.Log10(v)));
        foreach (var m in new[] { 1, 2, 4, 5, 8 }) if (v <= m * p) return m * p;
        return 10 * p;
    }
}
