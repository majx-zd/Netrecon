using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Avalonia;
using Avalonia.Media;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

public readonly record struct Stroke(Color Color, double Width, bool Dashed = false);

public enum Align { Left, Center }

/// <summary>The few drawing operations the network map needs, so the same code draws it on screen, into a PNG and into an SVG.</summary>
public interface IMapCanvas
{
    void Rect(Rect r, Color? fill, Stroke? stroke = null, double radius = 0);
    void Ellipse(Point c, double rx, double ry, Color? fill, Stroke? stroke = null);
    void Line(Point a, Point b, Stroke stroke);
    void Polygon(IReadOnlyList<Point> pts, Color fill);
    /// <summary>A shape in SVG path syntax, drawn at c with one unit = scale pixels.</summary>
    void Path(string data, Point c, double scale, Color? fill, Stroke? stroke = null);
    /// <summary>at = top left corner, or the middle of the top edge when centred.</summary>
    void Text(string s, Point at, double size, Color color, Align align = Align.Left, bool bold = false, bool mono = false);
    void BeginGroup(string title);
    void EndGroup();
}

public static class MapText
{
    public static readonly FontFamily Mono = new("Cascadia Mono, Consolas, DejaVu Sans Mono, monospace");

    public static FormattedText Make(string s, double size, Color c, bool bold = false, bool mono = false) =>
        new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(mono ? Mono : FontFamily.Default, FontStyle.Normal, bold ? FontWeight.SemiBold : FontWeight.Normal), size, new SolidColorBrush(c));

    public static Size Measure(string s, double size, bool bold = false, bool mono = false)
    {
        var t = Make(s, size, Colors.Black, bold, mono);
        return new Size(t.Width, t.Height);
    }
}

public sealed class ScreenCanvas : IMapCanvas
{
    private static readonly ConcurrentDictionary<string, Geometry> Shapes = new();
    private readonly DrawingContext _c;
    public ScreenCanvas(DrawingContext c) => _c = c;

    private static IBrush? B(Color? c) => c is { } x ? new SolidColorBrush(x) : null;
    private static readonly DashStyle Dash = new(new double[] { 4, 3 }, 0);
    private static Pen? P(Stroke? s, double div = 1) => s is { } x ? new Pen(new SolidColorBrush(x.Color), x.Width / div, x.Dashed ? Dash : null) : null;

    public void Rect(Rect r, Color? fill, Stroke? stroke = null, double radius = 0) => _c.DrawRectangle(B(fill), P(stroke), r, radius, radius);
    public void Ellipse(Point c, double rx, double ry, Color? fill, Stroke? stroke = null) => _c.DrawEllipse(B(fill), P(stroke), c, rx, ry);
    public void Line(Point a, Point b, Stroke stroke) => _c.DrawLine(P(stroke)!, a, b);
    public void Polygon(IReadOnlyList<Point> pts, Color fill)
    {
        var geo = new StreamGeometry();
        using (var g = geo.Open())
        {
            g.BeginFigure(pts[0], true);
            for (int i = 1; i < pts.Count; i++) g.LineTo(pts[i]);
            g.EndFigure(true);
        }
        _c.DrawGeometry(B(fill), null, geo);
    }
    public void Path(string data, Point c, double scale, Color? fill, Stroke? stroke = null)
    {
        using (_c.PushTransform(Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(c.X, c.Y)))
            _c.DrawGeometry(B(fill), P(stroke, scale), Shapes.GetOrAdd(data, d => StreamGeometry.Parse(d)));
    }
    public void Text(string s, Point at, double size, Color color, Align align = Align.Left, bool bold = false, bool mono = false)
    {
        var t = MapText.Make(s, size, color, bold, mono);
        _c.DrawText(t, align == Align.Center ? new Point(at.X - t.Width / 2, at.Y) : at);
    }
    public void BeginGroup(string title) { }
    public void EndGroup() { }
}

/// <summary>Writes the map as a plain SVG 1.1 file: real text, one group per device and cable, so PowerPoint, Inkscape or Visio can edit it.</summary>
public sealed class SvgCanvas : IMapCanvas
{
    private readonly StringBuilder _b = new();
    private readonly double _w, _h;
    public SvgCanvas(double w, double h) { _w = w; _h = h; }

    private static string N(double v) => Math.Round(v, 2).ToString("0.##", CultureInfo.InvariantCulture);
    private static string Hex(Color c) => $"#{c.R:X2}{c.G:X2}{c.B:X2}";
    private static string Esc(string s)
    {
        var b = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { b.Append(c).Append(s[++i]); continue; }
            if (char.IsSurrogate(c) || (c < ' ' && c is not ('\t' or '\n' or '\r')) || c >= '\uFFFE') continue;    // not allowed in XML
            b.Append(c switch { '&' => "&amp;", '<' => "&lt;", '>' => "&gt;", '"' => "&quot;", _ => c.ToString() });
        }
        return b.ToString();
    }

    private static string Paint(Color? fill, Stroke? stroke, double div = 1)
    {
        var s = fill is { } f ? $" fill=\"{Hex(f)}\"" + (f.A < 255 ? $" fill-opacity=\"{N(f.A / 255.0)}\"" : "") : " fill=\"none\"";
        if (stroke is { } k)
        {
            var w = k.Width / div;
            string W(double v) => Math.Round(v, 4).ToString("0.####", CultureInfo.InvariantCulture);
            s += $" stroke=\"{Hex(k.Color)}\" stroke-width=\"{W(w)}\"" + (k.Color.A < 255 ? $" stroke-opacity=\"{N(k.Color.A / 255.0)}\"" : "") + (k.Dashed ? $" stroke-dasharray=\"{W(4 * w)} {W(3 * w)}\"" : "");
        }
        return s;
    }

    public void Rect(Rect r, Color? fill, Stroke? stroke = null, double radius = 0) =>
        _b.Append($"<rect x=\"{N(r.X)}\" y=\"{N(r.Y)}\" width=\"{N(r.Width)}\" height=\"{N(r.Height)}\"{(radius > 0 ? $" rx=\"{N(radius)}\"" : "")}{Paint(fill, stroke)}/>\n");
    public void Ellipse(Point c, double rx, double ry, Color? fill, Stroke? stroke = null) =>
        _b.Append($"<ellipse cx=\"{N(c.X)}\" cy=\"{N(c.Y)}\" rx=\"{N(rx)}\" ry=\"{N(ry)}\"{Paint(fill, stroke)}/>\n");
    public void Line(Point a, Point b, Stroke stroke) =>
        _b.Append($"<line x1=\"{N(a.X)}\" y1=\"{N(a.Y)}\" x2=\"{N(b.X)}\" y2=\"{N(b.Y)}\"{Paint(null, stroke)}/>\n");
    public void Polygon(IReadOnlyList<Point> pts, Color fill) =>
        _b.Append($"<polygon points=\"{string.Join(" ", pts.Select(p => N(p.X) + "," + N(p.Y)))}\"{Paint(fill, null)}/>\n");
    public void Path(string data, Point c, double scale, Color? fill, Stroke? stroke = null) =>
        _b.Append($"<path transform=\"translate({N(c.X)} {N(c.Y)}) scale({N(scale)})\" d=\"{data}\"{Paint(fill, stroke, scale)}/>\n");
    public void Text(string s, Point at, double size, Color color, Align align = Align.Left, bool bold = false, bool mono = false)
    {
        if (string.IsNullOrWhiteSpace(s)) return;
        var h = MapText.Measure(s, size, bold, mono).Height;
        // SVG places text by its baseline
        _b.Append($"<text x=\"{N(at.X)}\" y=\"{N(at.Y + h / 2 + size * 0.36)}\" font-size=\"{N(size)}\" font-family=\"{(mono ? "Cascadia Mono, Consolas, DejaVu Sans Mono, monospace" : "Inter, Segoe UI, Arial, sans-serif")}\"" +
                  $"{(bold ? " font-weight=\"600\"" : "")}{(align == Align.Center ? " text-anchor=\"middle\"" : "")}{Paint(color, null)}>{Esc(s)}</text>\n");
    }
    public void BeginGroup(string title) => _b.Append($"<g><title>{Esc(title)}</title>\n");
    public void EndGroup() => _b.Append("</g>\n");

    public string Finish(string title) =>
        $"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{N(_w)}\" height=\"{N(_h)}\" viewBox=\"0 0 {N(_w)} {N(_h)}\">\n<title>{Esc(title)}</title>\n{_b}</svg>\n";
}

/// <summary>Colours of the map: dark like the app, or light for slides and paper.</summary>
public sealed record MapTheme
{
    public bool IsLight { get; private init; }
    public Color Back { get; private init; }
    public Color Grid { get; private init; }
    public Color Text { get; private init; }
    public Color Muted { get; private init; }
    public Color Cable { get; private init; }
    public Color Body { get; private init; }
    public Color Inset { get; private init; }
    public Color Detail { get; private init; }
    public Color Label { get; private init; }
    public Color LabelBorder { get; private init; }

    public static readonly MapTheme Dark = new()
    {
        Back = Color.Parse("#14171C"), Grid = Color.Parse("#1A1E24"), Text = Color.Parse("#E6E9EF"), Muted = Color.Parse("#8A93A3"), Cable = Color.Parse("#8A93A3"),
        Body = Color.Parse("#2B3038"), Inset = Color.Parse("#20242B"), Detail = Color.Parse("#C8CDD6"), Label = Color.Parse("#1F2329"), LabelBorder = Color.Parse("#3A414D"),
    };
    public static readonly MapTheme Light = new()
    {
        IsLight = true, Back = Colors.White, Grid = Color.Parse("#F1F3F6"), Text = Color.Parse("#1C2128"), Muted = Color.Parse("#59626F"), Cable = Color.Parse("#7C8797"),
        Body = Color.Parse("#F4F6F9"), Inset = Color.Parse("#DDE3EB"), Detail = Color.Parse("#4A5566"), Label = Colors.White, LabelBorder = Color.Parse("#C3CAD5"),
    };

    private static readonly MapTheme LightScreen = Light with { Back = Color.Parse("#FAFBFC"), Grid = Color.Parse("#E9ECF1") };
    /// <summary>The theme the app shows right now.</summary>
    public static MapTheme Screen => Palette.IsLight ? LightScreen : Dark;

    /// <summary>A palette colour in this theme, which may differ from the one the app shows (export).</summary>
    public Color Tone(Color c) => Palette.For(c, IsLight);

    public static Color Fade(Color c, double opacity) => Color.FromArgb((byte)Math.Round(c.A * Math.Clamp(opacity, 0, 1)), c.R, c.G, c.B);
}
