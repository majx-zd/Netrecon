using System;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace NetRecon.UI.Controls;

/// <summary>270° arc gauge 0-100 with the grade letter in the middle.</summary>
public class ScoreGauge : Control
{
    public static readonly StyledProperty<double> ValueProperty = AvaloniaProperty.Register<ScoreGauge, double>(nameof(Value));
    public static readonly StyledProperty<string?> GradeProperty = AvaloniaProperty.Register<ScoreGauge, string?>(nameof(Grade));

    static ScoreGauge() => AffectsRender<ScoreGauge>(ValueProperty, GradeProperty);

    public double Value { get => GetValue(ValueProperty); set => SetValue(ValueProperty, value); }
    public string? Grade { get => GetValue(GradeProperty); set => SetValue(GradeProperty, value); }

    public static Color ColorFor(double v) =>
        v >= 85 ? Color.Parse("#81C784") : v >= 70 ? Color.Parse("#4FC3F7") : v >= 55 ? Color.Parse("#FFD54F") : v >= 40 ? Color.Parse("#FF8A1E") : Color.Parse("#EF5350");

    public override void Render(DrawingContext ctx)
    {
        double size = Math.Min(Bounds.Width, Bounds.Height);
        if (size <= 10) return;
        var c = new Point(Bounds.Width / 2, Bounds.Height / 2);
        double r = size / 2 - 8;
        DrawArc(ctx, c, r, 135, 270, new Pen(new SolidColorBrush(Color.Parse("#2A2F38")), 10, lineCap: PenLineCap.Round));
        double v = Math.Clamp(Value, 0, 100);
        if (v > 0) DrawArc(ctx, c, r, 135, 270 * v / 100, new Pen(new SolidColorBrush(ColorFor(v)), 10, lineCap: PenLineCap.Round));
        var tf = new Typeface(FontFamily.Default, FontStyle.Normal, FontWeight.Bold);
        var big = new FormattedText(Grade ?? "–", CultureInfo.CurrentCulture, FlowDirection.LeftToRight, tf, size * 0.30, new SolidColorBrush(ColorFor(v)));
        ctx.DrawText(big, new Point(c.X - big.Width / 2, c.Y - big.Height / 2 - size * 0.05));
        var small = new FormattedText($"{v:0} / 100", CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(FontFamily.Default), size * 0.09, new SolidColorBrush(Color.Parse("#8A93A3")));
        ctx.DrawText(small, new Point(c.X - small.Width / 2, c.Y + size * 0.17));
    }

    private static void DrawArc(DrawingContext ctx, Point c, double r, double startDeg, double sweepDeg, Pen pen)
    {
        if (sweepDeg <= 0.1) return;
        Point P(double deg) => new(c.X + r * Math.Cos(deg * Math.PI / 180), c.Y + r * Math.Sin(deg * Math.PI / 180));
        var g = new StreamGeometry();
        using (var s = g.Open())
        {
            s.BeginFigure(P(startDeg), false);
            s.ArcTo(P(startDeg + sweepDeg), new Size(r, r), 0, sweepDeg > 180, SweepDirection.Clockwise);
            s.EndFigure(false);
        }
        ctx.DrawGeometry(null, pen, g);
    }
}
