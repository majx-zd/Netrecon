using System;
using System.Collections.Generic;
using Avalonia;
using Avalonia.Media;
using SkiaSharp;

namespace NetReconDesk.Controls;

/// <summary>Draws the network map on a Skia canvas, so it goes into a PDF as vectors and stays sharp when zoomed.</summary>
public sealed class SkiaMapCanvas : IMapCanvas
{
    private readonly SKCanvas _c;
    private readonly SKTypeface _reg, _bold, _mono;

    private SkiaMapCanvas(SKCanvas c)
    {
        _c = c;
        _reg = SKTypeface.FromFamilyName("Segoe UI") ?? SKTypeface.Default;
        _bold = SKTypeface.FromFamilyName("Segoe UI", SKFontStyle.Bold) ?? _reg;
        _mono = SKTypeface.FromFamilyName("Consolas") ?? _reg;
    }

    /// <summary>Records the drawing. Call it on the UI thread (text is measured by Avalonia); the picture can be used anywhere.</summary>
    public static SKPicture Record(Size size, Action<IMapCanvas> draw)
    {
        using var rec = new SKPictureRecorder();
        draw(new SkiaMapCanvas(rec.BeginRecording(new SKRect(0, 0, (float)size.Width, (float)size.Height))));
        return rec.EndRecording();
    }

    private static SKColor C(Color c) => new(c.R, c.G, c.B, c.A);
    private static SKPaint Fill(Color c) => new() { Color = C(c), IsAntialias = true };
    private static SKPaint Pen(Stroke s, double div = 1)
    {
        var w = (float)(s.Width / div);
        var p = new SKPaint { Color = C(s.Color), IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = w };
        if (s.Dashed) p.PathEffect = SKPathEffect.CreateDash(new[] { 4 * w, 3 * w }, 0);
        return p;
    }

    private void Both(Color? fill, Stroke? stroke, double div, Action<SKPaint> draw)
    {
        if (fill is { } f) { using var p = Fill(f); draw(p); }
        if (stroke is { } s) { using var p = Pen(s, div); draw(p); }
    }

    public void Rect(Rect r, Color? fill, Stroke? stroke = null, double radius = 0) =>
        Both(fill, stroke, 1, p => _c.DrawRoundRect(new SKRect((float)r.X, (float)r.Y, (float)r.Right, (float)r.Bottom), (float)radius, (float)radius, p));

    public void Ellipse(Point c, double rx, double ry, Color? fill, Stroke? stroke = null) =>
        Both(fill, stroke, 1, p => _c.DrawOval((float)c.X, (float)c.Y, (float)rx, (float)ry, p));

    public void Line(Point a, Point b, Stroke stroke)
    {
        using var p = Pen(stroke);
        _c.DrawLine((float)a.X, (float)a.Y, (float)b.X, (float)b.Y, p);
    }

    public void Polygon(IReadOnlyList<Point> pts, Color fill)
    {
        using var path = new SKPath();
        path.MoveTo((float)pts[0].X, (float)pts[0].Y);
        for (int i = 1; i < pts.Count; i++) path.LineTo((float)pts[i].X, (float)pts[i].Y);
        path.Close();
        using var p = Fill(fill);
        _c.DrawPath(path, p);
    }

    public void Path(string data, Point c, double scale, Color? fill, Stroke? stroke = null)
    {
        using var path = SKPath.ParseSvgPathData(data);
        if (path is null) return;
        _c.Save();
        _c.Translate((float)c.X, (float)c.Y);
        _c.Scale((float)scale);
        Both(fill, stroke, scale, p => _c.DrawPath(path, p));
        _c.Restore();
    }

    public void Text(string s, Point at, double size, Color color, Align align = Align.Left, bool bold = false, bool mono = false)
    {
        if (string.IsNullOrWhiteSpace(s)) return;
        var t = MapText.Make(s, size, color, bold, mono);
        using var font = new SKFont(mono ? _mono : bold ? _bold : _reg, (float)size) { Subpixel = true, LinearMetrics = true, Hinting = SKFontHinting.None };
        // the labels are sized for the app's font: stretch this one to the same width
        using var m = new SKPaint { Typeface = font.Typeface, TextSize = (float)size, SubpixelText = true, IsLinearText = true, HintingLevel = SKPaintHinting.NoHinting };
        var w = m.MeasureText(s);
        if (w > 0) font.ScaleX = Math.Clamp((float)t.Width / w, 0.8f, 1.1f);
        using var p = Fill(color);
        var x = align == Align.Center ? at.X - w * font.ScaleX / 2 : at.X;
        _c.DrawText(s, (float)x, (float)(at.Y + t.Baseline), font, p);
    }

    public void BeginGroup(string title) { }
    public void EndGroup() { }
}
