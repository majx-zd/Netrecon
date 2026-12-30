using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using NetRecon.UI.Models;

namespace NetRecon.UI.Controls;

/// <summary>Our own flat device icons for the dark theme (router, switch, AP, server, PC, …), drawn as vectors.</summary>
public static class DeviceGlyph
{
    private static readonly Color Body = Color.Parse("#2B3038"), Body2 = Color.Parse("#20242B"), Line = Color.Parse("#C8CDD6");

    public static Color ColorOf(string g) => g switch
    {
        Glyph.Internet => Palette.Red,
        Glyph.Router => Palette.Accent,
        Glyph.Switch or Glyph.Ap => Palette.Blue,
        Glyph.Hub => Palette.Muted,
        Glyph.Server or Glyph.Nas => Palette.Purple,
        Glyph.Pc => Palette.Green,
        Glyph.Laptop => Palette.Teal,
        Glyph.Phone => Palette.Pink,
        Glyph.Printer or Glyph.Camera => Palette.Yellow,
        Glyph.Vpn => Palette.Purple,
        _ => Palette.Muted,
    };

    /// <summary>Draws the icon centred on c, about s pixels wide.</summary>
    public static void Draw(DrawingContext ctx, string g, Point c, double s, double opacity = 1)
    {
        var col = ColorOf(g);
        Color A(Color x) => Color.FromArgb((byte)(x.A * opacity), x.R, x.G, x.B);
        var stroke = new Pen(new SolidColorBrush(A(col)), Math.Max(1.2, s / 22));
        var thin = new Pen(new SolidColorBrush(A(Line)), Math.Max(1, s / 30));
        var body = new SolidColorBrush(A(Body));
        var body2 = new SolidColorBrush(A(Body2));
        var accent = new SolidColorBrush(A(col));
        double x = c.X, y = c.Y, h = s / 2;

        switch (g)
        {
            case Glyph.Router:
            {
                // cylinder seen from the side + 4 arrows on the lid
                var top = new Rect(x - h, y - h * 0.62, s, h * 0.62);
                ctx.DrawRectangle(body, null, new Rect(x - h, y - h * 0.31, s, h * 0.85));
                ctx.DrawEllipse(body, stroke, new Point(x, y + h * 0.54), h, h * 0.31);
                ctx.DrawRectangle(body, null, new Rect(x - h + 1, y - h * 0.31, s - 2, h * 0.85));
                ctx.DrawLine(stroke, new Point(x - h, y - h * 0.31), new Point(x - h, y + h * 0.54));
                ctx.DrawLine(stroke, new Point(x + h, y - h * 0.31), new Point(x + h, y + h * 0.54));
                ctx.DrawEllipse(body2, stroke, new Point(x, y - h * 0.31), h, h * 0.31);
                double ay = y - h * 0.31;
                Arrow(ctx, thin, new Point(x - h * 0.15, ay - h * 0.05), new Point(x - h * 0.65, ay - h * 0.18));
                Arrow(ctx, thin, new Point(x + h * 0.15, ay + h * 0.05), new Point(x + h * 0.65, ay + h * 0.18));
                Arrow(ctx, thin, new Point(x + h * 0.65, ay - h * 0.18), new Point(x + h * 0.15, ay - h * 0.05));
                Arrow(ctx, thin, new Point(x - h * 0.65, ay + h * 0.18), new Point(x - h * 0.15, ay + h * 0.05));
                break;
            }
            case Glyph.Switch:
            case Glyph.Hub:
            {
                var r = new Rect(x - h * 1.1, y - h * 0.38, s * 1.1, h * 0.95);
                ctx.DrawRectangle(body, g == Glyph.Hub ? new Pen(stroke.Brush, stroke.Thickness, new DashStyle(new double[] { 3, 2 }, 0)) : stroke, r, 4, 4);
                // ports row
                for (int i = 0; i < 6; i++)
                    ctx.DrawRectangle(body2, null, new Rect(r.X + 5 + i * (r.Width - 10) / 6, r.Bottom - h * 0.32, (r.Width - 10) / 6 - 2, h * 0.2));
                double ay = r.Y + h * 0.3;
                Arrow(ctx, thin, new Point(x - h * 0.75, ay), new Point(x - h * 0.1, ay));
                Arrow(ctx, thin, new Point(x + h * 0.75, ay + h * 0.02), new Point(x + h * 0.1, ay + h * 0.02));
                break;
            }
            case Glyph.Ap:
            {
                ctx.DrawEllipse(body, stroke, new Point(x, y + h * 0.35), h * 0.9, h * 0.35);
                ctx.DrawEllipse(accent, null, new Point(x, y + h * 0.35), 2.2, 2.2);
                for (int i = 1; i <= 2; i++)
                {
                    double rr = h * 0.32 * i;
                    var geo = new StreamGeometry();
                    using (var gc = geo.Open())
                    {
                        gc.BeginFigure(new Point(x - rr, y - h * 0.05), false);
                        gc.ArcTo(new Point(x + rr, y - h * 0.05), new Size(rr, rr), 0, false, SweepDirection.Clockwise);
                    }
                    ctx.DrawGeometry(null, stroke, geo);
                }
                break;
            }
            case Glyph.Server:
            {
                var r = new Rect(x - h * 0.55, y - h, s * 0.55, s);
                ctx.DrawRectangle(body, stroke, r, 3, 3);
                for (int i = 0; i < 4; i++) ctx.DrawLine(thin, new Point(r.X + 4, r.Y + 6 + i * 6), new Point(r.Right - 4, r.Y + 6 + i * 6));
                ctx.DrawEllipse(accent, null, new Point(x, r.Bottom - 6), 2, 2);
                break;
            }
            case Glyph.Nas:
            {
                var r = new Rect(x - h * 0.7, y - h * 0.8, s * 0.7, s * 0.8);
                ctx.DrawRectangle(body, stroke, r, 3, 3);
                for (int i = 0; i < 4; i++)
                {
                    var bay = new Rect(r.X + 3 + i * (r.Width - 6) / 4, r.Y + 4, (r.Width - 6) / 4 - 2, r.Height - 12);
                    ctx.DrawRectangle(body2, thin, bay, 1, 1);
                }
                ctx.DrawEllipse(accent, null, new Point(r.X + 6, r.Bottom - 4), 1.6, 1.6);
                break;
            }
            case Glyph.Pc:
            {
                var scr = new Rect(x - h * 0.9, y - h * 0.8, s * 0.9, h * 1.1);
                ctx.DrawRectangle(body, stroke, scr, 3, 3);
                ctx.DrawRectangle(body2, null, scr.Deflate(4), 1, 1);
                ctx.DrawLine(stroke, new Point(x, scr.Bottom), new Point(x, scr.Bottom + h * 0.3));
                ctx.DrawLine(stroke, new Point(x - h * 0.45, scr.Bottom + h * 0.32), new Point(x + h * 0.45, scr.Bottom + h * 0.32));
                break;
            }
            case Glyph.Laptop:
            {
                var scr = new Rect(x - h * 0.75, y - h * 0.75, s * 0.75, h * 1.05);
                ctx.DrawRectangle(body, stroke, scr, 3, 3);
                ctx.DrawRectangle(body2, null, scr.Deflate(4), 1, 1);
                var geo = new StreamGeometry();
                using (var gc = geo.Open())
                {
                    gc.BeginFigure(new Point(scr.X - 2, scr.Bottom + 1), true);
                    gc.LineTo(new Point(scr.Right + 2, scr.Bottom + 1));
                    gc.LineTo(new Point(scr.Right + h * 0.25, scr.Bottom + h * 0.3));
                    gc.LineTo(new Point(scr.X - h * 0.25, scr.Bottom + h * 0.3));
                    gc.EndFigure(true);
                }
                ctx.DrawGeometry(body, stroke, geo);
                break;
            }
            case Glyph.Phone:
            {
                var r = new Rect(x - h * 0.38, y - h * 0.8, h * 0.76, s * 0.8);
                ctx.DrawRectangle(body, stroke, r, 5, 5);
                ctx.DrawRectangle(body2, null, new Rect(r.X + 3, r.Y + 5, r.Width - 6, r.Height - 12), 1, 1);
                ctx.DrawEllipse(accent, null, new Point(x, r.Bottom - 3.5), 1.5, 1.5);
                break;
            }
            case Glyph.Printer:
            {
                ctx.DrawRectangle(body2, thin, new Rect(x - h * 0.45, y - h * 0.85, h * 0.9, h * 0.6));
                ctx.DrawRectangle(body, stroke, new Rect(x - h * 0.85, y - h * 0.3, s * 0.85, h * 0.75), 3, 3);
                ctx.DrawRectangle(new SolidColorBrush(A(Colors.White)), null, new Rect(x - h * 0.4, y + h * 0.3, h * 0.8, h * 0.45));
                ctx.DrawEllipse(accent, null, new Point(x + h * 0.6, y - h * 0.1), 1.8, 1.8);
                break;
            }
            case Glyph.Camera:
            {
                ctx.DrawRectangle(body, stroke, new Rect(x - h * 0.85, y - h * 0.45, s * 0.7, h * 0.9), 4, 4);
                ctx.DrawEllipse(body2, stroke, new Point(x - h * 0.15, y), h * 0.32, h * 0.32);
                ctx.DrawEllipse(accent, null, new Point(x - h * 0.15, y), 2, 2);
                ctx.DrawLine(stroke, new Point(x + h * 0.55, y - h * 0.2), new Point(x + h * 0.9, y - h * 0.45));
                ctx.DrawLine(stroke, new Point(x + h * 0.55, y + h * 0.2), new Point(x + h * 0.9, y + h * 0.45));
                break;
            }
            case Glyph.Internet:
            case Glyph.Vpn:
            {
                var geo = new StreamGeometry();
                using (var gc = geo.Open())
                {
                    gc.BeginFigure(new Point(x - h, y + h * 0.4), true);
                    gc.ArcTo(new Point(x - h * 0.55, y - h * 0.15), new Size(h * 0.4, h * 0.4), 0, false, SweepDirection.Clockwise);
                    gc.ArcTo(new Point(x + h * 0.25, y - h * 0.4), new Size(h * 0.5, h * 0.5), 0, false, SweepDirection.Clockwise);
                    gc.ArcTo(new Point(x + h * 0.95, y + h * 0.05), new Size(h * 0.45, h * 0.45), 0, false, SweepDirection.Clockwise);
                    gc.ArcTo(new Point(x + h * 0.8, y + h * 0.55), new Size(h * 0.3, h * 0.3), 0, false, SweepDirection.Clockwise);
                    gc.LineTo(new Point(x - h * 0.8, y + h * 0.55));
                    gc.ArcTo(new Point(x - h, y + h * 0.4), new Size(h * 0.15, h * 0.15), 0, false, SweepDirection.Clockwise);
                    gc.EndFigure(true);
                }
                ctx.DrawGeometry(body, stroke, geo);
                if (g == Glyph.Vpn)
                {
                    ctx.DrawRectangle(accent, null, new Rect(x - h * 0.2, y + h * 0.02, h * 0.4, h * 0.32), 1, 1);
                    var geo2 = new StreamGeometry();
                    using (var gc = geo2.Open())
                    {
                        gc.BeginFigure(new Point(x - h * 0.13, y + h * 0.02), false);
                        gc.ArcTo(new Point(x + h * 0.13, y + h * 0.02), new Size(h * 0.13, h * 0.15), 0, false, SweepDirection.Clockwise);
                    }
                    ctx.DrawGeometry(null, new Pen(accent, 1.5), geo2);
                }
                else
                {
                    ctx.DrawEllipse(null, thin, new Point(x, y + h * 0.1), h * 0.28, h * 0.28);
                    ctx.DrawLine(thin, new Point(x - h * 0.28, y + h * 0.1), new Point(x + h * 0.28, y + h * 0.1));
                    ctx.DrawEllipse(null, thin, new Point(x, y + h * 0.1), h * 0.12, h * 0.28);
                }
                break;
            }
            default:
            {
                ctx.DrawEllipse(body, stroke, c, h * 0.7, h * 0.7);
                var t = new FormattedText("?", System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, Typeface.Default, h * 0.8, accent);
                ctx.DrawText(t, new Point(x - t.Width / 2, y - t.Height / 2));
                break;
            }
        }
    }

    private static void Arrow(DrawingContext ctx, Pen pen, Point from, Point to)
    {
        ctx.DrawLine(pen, from, to);
        var d = to - from;
        var len = Math.Sqrt(d.X * d.X + d.Y * d.Y);
        if (len < 1) return;
        var u = new Vector(d.X / len, d.Y / len);
        var n = new Vector(-u.Y, u.X);
        double a = Math.Min(4, len * 0.45);
        ctx.DrawLine(pen, to, to - u * a + n * a * 0.6);
        ctx.DrawLine(pen, to, to - u * a - n * a * 0.6);
    }
}

/// <summary>A single device icon as a control (used in the side panel).</summary>
public class DeviceIconView : Control
{
    public static readonly StyledProperty<string> GlyphProperty = AvaloniaProperty.Register<DeviceIconView, string>(nameof(Glyph), "");
    public string Glyph { get => GetValue(GlyphProperty); set => SetValue(GlyphProperty, value); }
    static DeviceIconView() => AffectsRender<DeviceIconView>(GlyphProperty);

    public override void Render(DrawingContext ctx)
    {
        if (string.IsNullOrEmpty(Glyph)) return;
        var s = Math.Min(Bounds.Width, Bounds.Height) * 0.8;
        DeviceGlyph.Draw(ctx, Glyph, new Point(Bounds.Width / 2, Bounds.Height / 2), s);
    }
}
