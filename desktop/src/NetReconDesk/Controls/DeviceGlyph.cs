using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>Our own flat device icons (router, firewall, switch, AP, server, PC, camera, …), drawn as vectors.</summary>
public static class DeviceGlyph
{
    public static Color ColorOf(string g) => g switch
    {
        Glyph.Internet or Glyph.Firewall => Palette.Red,
        Glyph.Router => Palette.Accent,
        Glyph.Switch or Glyph.Ap => Palette.Blue,
        Glyph.Hub => Palette.Muted,
        Glyph.Server or Glyph.Nas or Glyph.Hypervisor => Palette.Purple,
        Glyph.Pc or Glyph.Mac => Palette.Green,
        Glyph.Laptop or Glyph.Subnet => Palette.Teal,
        Glyph.Phone or Glyph.Voip => Palette.Pink,
        Glyph.Printer or Glyph.Camera or Glyph.Nvr or Glyph.Tv or Glyph.Iot or Glyph.Ups => Palette.Yellow,
        Glyph.Vpn => Palette.Purple,
        _ => Palette.Muted,
    };

    /// <summary>Draws the icon centred on c, about s pixels wide.</summary>
    public static void Draw(IMapCanvas ctx, MapTheme theme, string g, Point c, double s, double opacity = 1)
    {
        Color A(Color x) => MapTheme.Fade(x, opacity);
        Color col = A(theme.Tone(ColorOf(g))), body = A(theme.Body), body2 = A(theme.Inset);
        var stroke = new Stroke(col, Math.Max(1.2, s / 22));
        var thin = new Stroke(A(theme.Detail), Math.Max(1, s / 30));
        double x = c.X, y = c.Y, h = s / 2, dot = s / 20;
        Rect R(double x0, double y0, double w, double hh) => new(x + h * x0, y + h * y0, h * w, h * hh);
        Point P(double px, double py) => new(x + h * px, y + h * py);
        void Shape(string d, Color? fill, Stroke? st) => ctx.Path(d, c, h, fill, st);

        switch (g)
        {
            case Glyph.Router:
                // cylinder seen from the side + 4 arrows on the lid
                Shape("M-1,-0.31 V0.54 A1,0.31 0 0 0 1,0.54 V-0.31 Z", body, stroke);
                ctx.Ellipse(P(0, -0.31), h, h * 0.31, body2, stroke);
                Arrow(ctx, thin, P(-0.15, -0.36), P(-0.65, -0.49));
                Arrow(ctx, thin, P(0.15, -0.26), P(0.65, -0.13));
                Arrow(ctx, thin, P(0.65, -0.49), P(0.15, -0.36));
                Arrow(ctx, thin, P(-0.65, -0.13), P(-0.15, -0.26));
                break;
            case Glyph.Firewall:
                ctx.Rect(R(-0.9, -0.7, 1.8, 1.4), body, stroke, 3);
                foreach (var by in new[] { -0.35, 0.0, 0.35 }) ctx.Line(P(-0.9, by), P(0.9, by), stroke);
                foreach (var (bx, by) in new[] { (-0.3, -0.7), (0.3, -0.7), (-0.6, -0.35), (0, -0.35), (0.6, -0.35), (-0.3, 0.0), (0.3, 0.0), (-0.6, 0.35), (0, 0.35), (0.6, 0.35) })
                    ctx.Line(P(bx, by), P(bx, by + 0.35), stroke);
                break;
            case Glyph.Switch:
            case Glyph.Hub:
            {
                var r = R(-1.1, -0.38, 2.2, 0.95);
                ctx.Rect(r, body, stroke with { Dashed = g == Glyph.Hub }, 4);
                for (int i = 0; i < 6; i++)
                    ctx.Rect(new Rect(r.X + h * 0.25 + i * (r.Width - h * 0.5) / 6, r.Bottom - h * 0.32, (r.Width - h * 0.5) / 6 - h * 0.1, h * 0.2), body2);
                Arrow(ctx, thin, P(-0.75, -0.08), P(-0.1, -0.08));
                Arrow(ctx, thin, P(0.75, -0.06), P(0.1, -0.06));
                break;
            }
            case Glyph.Ap:
                ctx.Ellipse(P(0, 0.35), h * 0.9, h * 0.35, body, stroke);
                ctx.Ellipse(P(0, 0.35), dot * 1.1, dot * 1.1, col);
                Shape("M-0.32,-0.05 A0.32,0.32 0 0 1 0.32,-0.05 M-0.64,-0.05 A0.64,0.64 0 0 1 0.64,-0.05", null, stroke);
                break;
            case Glyph.Server:
                ctx.Rect(R(-0.55, -1, 1.1, 2), body, stroke, 3);
                for (int i = 0; i < 4; i++) ctx.Line(P(-0.35, -0.7 + i * 0.3), P(0.35, -0.7 + i * 0.3), thin);
                ctx.Ellipse(P(0, 0.7), dot, dot, col);
                break;
            case Glyph.Hypervisor:
                // a server with two machines inside
                ctx.Rect(R(-0.8, -0.9, 1.6, 1.8), body, stroke, 3);
                ctx.Rect(R(-0.6, -0.68, 0.75, 0.6), body2, thin, 1.5);
                ctx.Rect(R(-0.15, -0.28, 0.75, 0.6), body2, thin, 1.5);
                ctx.Line(P(-0.55, 0.6), P(0.15, 0.6), thin);
                ctx.Ellipse(P(0.5, 0.6), dot, dot, col);
                break;
            case Glyph.Nas:
            {
                ctx.Rect(R(-0.7, -0.8, 1.4, 1.6), body, stroke, 3);
                for (int i = 0; i < 4; i++) ctx.Rect(R(-0.55 + i * 0.29, -0.6, 0.21, 0.95), body2, thin, 1);
                ctx.Ellipse(P(-0.45, 0.58), dot * 0.8, dot * 0.8, col);
                break;
            }
            case Glyph.Pc:
            case Glyph.Tv:
                ctx.Rect(R(-0.9, -0.8, 1.8, 1.1), body, stroke, 3);
                ctx.Rect(R(-0.72, -0.62, 1.44, 0.74), body2, null, 1);
                if (g == Glyph.Tv)
                {
                    Shape("M-0.18,-0.45 L0.22,-0.25 L-0.18,-0.05 Z", col, null);
                    ctx.Line(P(-0.5, 0.3), P(-0.65, 0.62), stroke);
                    ctx.Line(P(0.5, 0.3), P(0.65, 0.62), stroke);
                    break;
                }
                ctx.Line(P(0, 0.3), P(0, 0.6), stroke);
                ctx.Line(P(-0.45, 0.62), P(0.45, 0.62), stroke);
                break;
            case Glyph.Mac:
                ctx.Rect(R(-0.9, -0.8, 1.8, 1.25), body, stroke, 4);
                ctx.Rect(R(-0.76, -0.66, 1.52, 0.78), body2, null, 1);
                Shape("M-0.2,0.45 L-0.28,0.72 H0.28 L0.2,0.45 Z", body, stroke);
                break;
            case Glyph.Laptop:
                ctx.Rect(R(-0.75, -0.75, 1.5, 1.05), body, stroke, 3);
                ctx.Rect(R(-0.57, -0.57, 1.14, 0.69), body2, null, 1);
                Shape("M-0.85,0.35 H0.85 L1,0.6 H-1 Z", body, stroke);
                break;
            case Glyph.Phone:
                ctx.Rect(R(-0.42, -0.8, 0.84, 1.6), body, stroke, 5);
                ctx.Rect(R(-0.27, -0.56, 0.54, 1.0), body2, null, 1);
                ctx.Ellipse(P(0, 0.62), dot * 0.75, dot * 0.75, col);
                break;
            case Glyph.Voip:
                // desk phone: handset on the left, display and keys on the right
                ctx.Rect(R(-0.85, -0.55, 1.7, 1.2), body, stroke, 4);
                ctx.Rect(R(-0.95, -0.7, 0.42, 1.5), body, stroke, 5);
                ctx.Rect(R(-0.35, -0.36, 0.98, 0.36), body2, thin, 1);
                for (int i = 0; i < 6; i++) ctx.Ellipse(P(-0.22 + i % 3 * 0.36, 0.2 + i / 3 * 0.24), dot * 0.7, dot * 0.7, col);
                break;
            case Glyph.Printer:
                ctx.Rect(R(-0.45, -0.85, 0.9, 0.6), body2, thin);
                ctx.Rect(R(-0.85, -0.3, 1.7, 0.75), body, stroke, 3);
                ctx.Rect(R(-0.4, 0.3, 0.8, 0.45), A(Colors.White), thin);
                ctx.Ellipse(P(0.6, -0.1), dot * 0.9, dot * 0.9, col);
                break;
            case Glyph.Camera:
                // bullet camera on a wall mount
                Shape("M-0.95,-0.5 L0.55,-0.5 L0.75,-0.3 L0.75,0.1 L-0.95,0.1 Z", body, stroke);
                ctx.Ellipse(P(-0.62, -0.2), h * 0.2, h * 0.2, body2, stroke);
                ctx.Ellipse(P(-0.62, -0.2), dot * 0.8, dot * 0.8, col);
                ctx.Line(P(0.25, 0.1), P(0.25, 0.55), stroke);
                ctx.Line(P(0.25, 0.55), P(0.85, 0.55), stroke);
                ctx.Line(P(0.85, 0.3), P(0.85, 0.8), stroke);
                break;
            case Glyph.Nvr:
                ctx.Rect(R(-1, -0.45, 2, 0.95), body, stroke, 3);
                ctx.Ellipse(P(-0.55, 0.02), h * 0.26, h * 0.26, body2, stroke);
                ctx.Ellipse(P(-0.55, 0.02), dot * 0.8, dot * 0.8, col);
                ctx.Line(P(-0.05, -0.12), P(0.75, -0.12), thin);
                ctx.Line(P(-0.05, 0.18), P(0.45, 0.18), thin);
                ctx.Ellipse(P(0.7, 0.18), dot * 0.9, dot * 0.9, col);
                break;
            case Glyph.Iot:
                // chip
                foreach (var t in new[] { -0.32, 0.0, 0.32 })
                {
                    ctx.Line(P(t, -0.85), P(t, 0.85), thin);
                    ctx.Line(P(-0.85, t), P(0.85, t), thin);
                }
                ctx.Rect(R(-0.58, -0.58, 1.16, 1.16), body, stroke, 3);
                ctx.Rect(R(-0.26, -0.26, 0.52, 0.52), body2, new Stroke(col, thin.Width), 1);
                break;
            case Glyph.Ups:
                ctx.Rect(R(-0.62, -0.75, 1.24, 1.6), body, stroke, 3);
                ctx.Rect(R(-0.25, -0.92, 0.5, 0.17), col);
                Shape("M0.12,-0.48 L-0.3,0.12 H-0.02 L-0.12,0.6 L0.3,-0.04 H0.02 Z", col, null);
                break;
            case Glyph.Subnet:
                ctx.Ellipse(c, h * 0.82, h * 0.82, body, stroke);
                ctx.Line(P(0, -0.32), P(-0.38, 0.3), thin);
                ctx.Line(P(0, -0.32), P(0.38, 0.3), thin);
                ctx.Line(P(-0.38, 0.3), P(0.38, 0.3), thin);
                ctx.Ellipse(P(0, -0.32), h * 0.17, h * 0.17, col);
                ctx.Ellipse(P(-0.38, 0.3), h * 0.17, h * 0.17, col);
                ctx.Ellipse(P(0.38, 0.3), h * 0.17, h * 0.17, col);
                break;
            case Glyph.Internet:
            case Glyph.Vpn:
                Shape("M-1,0.4 A0.4,0.4 0 0 1 -0.55,-0.15 A0.5,0.5 0 0 1 0.25,-0.4 A0.45,0.45 0 0 1 0.95,0.05 A0.3,0.3 0 0 1 0.8,0.55 L-0.8,0.55 A0.15,0.15 0 0 1 -1,0.4 Z", body, stroke);
                if (g == Glyph.Vpn)
                {
                    ctx.Rect(R(-0.2, 0.02, 0.4, 0.32), col, null, 1);
                    Shape("M-0.13,0.02 A0.13,0.15 0 0 1 0.13,0.02", null, stroke);
                }
                else
                {
                    ctx.Ellipse(P(0, 0.1), h * 0.28, h * 0.28, null, thin);
                    ctx.Line(P(-0.28, 0.1), P(0.28, 0.1), thin);
                    ctx.Ellipse(P(0, 0.1), h * 0.12, h * 0.28, null, thin);
                }
                break;
            default:
                ctx.Ellipse(c, h * 0.7, h * 0.7, body, stroke);
                ctx.Text("?", new Point(x, y - MapText.Measure("?", h * 0.8).Height / 2), h * 0.8, col, Align.Center);
                break;
        }
    }

    private static void Arrow(IMapCanvas ctx, Stroke pen, Point from, Point to)
    {
        ctx.Line(from, to, pen);
        var d = to - from;
        var len = Math.Sqrt(d.X * d.X + d.Y * d.Y);
        if (len < 1) return;
        var u = new Vector(d.X / len, d.Y / len);
        var n = new Vector(-u.Y, u.X);
        double a = len * 0.4;
        ctx.Line(to, to - u * a + n * a * 0.6, pen);
        ctx.Line(to, to - u * a - n * a * 0.6, pen);
    }
}

/// <summary>A single device icon as a control (used in the side panel and the legend).</summary>
public class DeviceIconView : Control
{
    public static readonly StyledProperty<string> GlyphProperty = AvaloniaProperty.Register<DeviceIconView, string>(nameof(Glyph), "");
    public string Glyph { get => GetValue(GlyphProperty); set => SetValue(GlyphProperty, value); }
    static DeviceIconView() => AffectsRender<DeviceIconView>(GlyphProperty, ThemeVariantScope.ActualThemeVariantProperty);

    public override void Render(DrawingContext ctx)
    {
        if (string.IsNullOrEmpty(Glyph)) return;
        var s = Math.Min(Bounds.Width, Bounds.Height) * 0.8;
        DeviceGlyph.Draw(new ScreenCanvas(ctx), MapTheme.Screen, Glyph, new Point(Bounds.Width / 2, Bounds.Height / 2), s);
    }
}
