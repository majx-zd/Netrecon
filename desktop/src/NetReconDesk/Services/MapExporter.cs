using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Avalonia;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using NetReconDesk.Controls;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>Saves the whole network map (not only the part on screen) with title and legend as PNG or SVG.</summary>
public static class MapExporter
{
    public sealed record Options(string Title, string SubTitle, bool Light, string Filter, string FilterText, bool ShowPorts, bool ShowSpeeds);

    private const double Margin = 28, Header = 62, MinWidth = 900, LegendRow = 26;
    private const double MaxSide = 12000, MaxPixels = 80_000_000;

    /// <summary>Writes the file; the format follows the extension (.svg, else PNG). Returns the size as text.</summary>
    public static string Save(string path, NetMap map, Options o)
    {
        var (size, view, legend) = Prepare(map, o);
        if (path.EndsWith(".svg", StringComparison.OrdinalIgnoreCase))
        {
            var svg = new SvgCanvas(size.Width, size.Height);
            Paint(svg, map, o, size, view, legend);
            File.WriteAllText(path, svg.Finish(o.Title));
            return $"{size.Width:0} × {size.Height:0}, vector";
        }
        // sharp on a 4K screen, but never so big that the picture can't be opened
        double scale = Math.Clamp(3840 / size.Width, 1.5, 3);
        scale = Math.Min(scale, Math.Min(MaxSide / Math.Max(size.Width, size.Height), Math.Sqrt(MaxPixels / (size.Width * size.Height))));
        var px = new PixelSize(Math.Max(1, (int)Math.Ceiling(size.Width * scale)), Math.Max(1, (int)Math.Ceiling(size.Height * scale)));
        using var bmp = new RenderTargetBitmap(px, new Vector(96, 96));
        using (var ctx = bmp.CreateDrawingContext())
        using (ctx.PushTransform(Matrix.CreateScale(scale, scale)))
            Paint(new ScreenCanvas(ctx), map, o, size, view, legend);
        bmp.Save(path);
        return $"{px.Width} × {px.Height} pixels";
    }

    /// <summary>The map alone, without title and legend, for a page that has its own (client report).</summary>
    public static (Size Size, Action<IMapCanvas> Draw) MapOnly(NetMap map, Options o)
    {
        var b = NetMapPainter.BoundsOf(map);
        var view = new MapView
        {
            Pan = new Vector(-b.X, -b.Y), Size = b.Size, Theme = o.Light ? MapTheme.Light : MapTheme.Dark,
            Filter = o.Filter, ShowPorts = o.ShowPorts, ShowSpeeds = o.ShowSpeeds,
        };
        return (b.Size, g => NetMapPainter.Draw(g, map, view));
    }

    /// <summary>The legend alone, wrapped at the given width.</summary>
    public static (Size Size, Action<IMapCanvas> Draw) LegendOnly(NetMap map, Options o, double width)
    {
        var th = o.Light ? MapTheme.Light : MapTheme.Dark;
        var rows = Rows(Items(map, th, o.ShowSpeeds), width);
        return (new Size(width, rows.Count * LegendRow), g => PaintLegend(g, rows, th, 0, 0));
    }

    private sealed record LegendItem(string Text, double Width, Action<IMapCanvas, Point> Mark);

    private static (Size, MapView, List<List<LegendItem>>) Prepare(NetMap map, Options o)
    {
        var th = o.Light ? MapTheme.Light : MapTheme.Dark;
        var b = NetMapPainter.BoundsOf(map);
        double width = Math.Max(MinWidth, b.Width + 2 * Margin);
        var rows = Rows(Items(map, th, o.ShowSpeeds), width - 2 * Margin);
        var size = new Size(Math.Ceiling(width), Math.Ceiling(Header + b.Height + 2 * Margin + rows.Count * LegendRow));
        var view = new MapView
        {
            Pan = new Vector((width - b.Width) / 2 - b.X, Header + Margin - b.Y), Size = size, Theme = th,
            Filter = o.Filter, ShowPorts = o.ShowPorts, ShowSpeeds = o.ShowSpeeds,
        };
        return (size, view, rows);
    }

    private static List<LegendItem> Items(NetMap map, MapTheme th, bool showSpeeds)
    {
        var list = new List<LegendItem>();
        void Add(string text, Action<IMapCanvas, Point> mark) => list.Add(new LegendItem(text, 32 + MapText.Measure(text, 11.5).Width + 20, mark));
        void Cable(string text, Color c, double w, bool dashed) => Add(text, (g, p) => g.Line(new Point(p.X + 2, p.Y), new Point(p.X + 26, p.Y), new Stroke(c, w, dashed)));
        foreach (var k in Glyph.All)
            if (map.Nodes.Count(n => n.Glyph == k) is > 0 and var n) Add(k == Glyph.Internet ? Glyph.Name(k) : $"{Glyph.Name(k)} ({n})", (g, p) => DeviceGlyph.Draw(g, th, k, new Point(p.X + 14, p.Y), 19));
        if (map.Links.Any(l => l.State == "up" && l.Kind == "cable")) Cable("connection", th.Cable, 1.6, false);
        if (map.Links.Any(l => l.State == "inferred")) Cable("inferred, port not known", th.Cable, 1.6, true);
        if (map.Links.Any(l => l.Vlans.Count > 1)) Cable("trunk, several VLANs", th.Cable, 3, false);
        if (map.Links.Any(l => l.Kind == "wan")) Cable("WAN", th.Tone(Palette.Red), 1.8, false);
        if (map.Links.Any(l => l.Kind == "wifi")) Cable("Wi-Fi", th.Tone(Palette.Blue), 1.8, true);
        if (map.Links.Any(l => l.Kind == "vpn")) Cable("VPN", th.Tone(Palette.Purple), 1.8, true);
        if (showSpeeds && map.Links.Any(l => l.SpeedMbps > 0 && !l.SpeedLive)) Add("port maximum, actual speed not read", (g, p) => g.Text("≤1G", new Point(p.X + 2, p.Y - 7), 11, th.Text, mono: true));
        foreach (var v in map.VlanIds)
            Add("VLAN " + v, (g, p) => g.Ellipse(new Point(p.X + 14, p.Y), 7, 7, th.Tone(NetMapPainter.VlanColor(map, v))));
        return list;
    }

    private static List<List<LegendItem>> Rows(List<LegendItem> items, double width)
    {
        var rows = new List<List<LegendItem>>();
        double x = double.MaxValue;
        foreach (var i in items)
        {
            if (x + i.Width > width) { rows.Add(new()); x = 0; }
            rows[^1].Add(i);
            x += i.Width;
        }
        return rows;
    }

    private static void Paint(IMapCanvas g, NetMap map, Options o, Size size, MapView view, List<List<LegendItem>> legend)
    {
        var th = view.Theme;
        g.Rect(new Rect(size), th.Back);
        g.Text(o.Title, new Point(Margin, 18), 20, th.Text, bold: true);
        g.Text(o.SubTitle + (o.FilterText.Length > 0 ? "   ·   highlighted: " + o.FilterText : ""), new Point(Margin, 46), 12, th.Muted);
        NetMapPainter.Draw(g, map, view);
        double y = size.Height - legend.Count * LegendRow - 8;
        g.Line(new Point(Margin, y - 8), new Point(size.Width - Margin, y - 8), new Stroke(th.LabelBorder, 1));
        PaintLegend(g, legend, th, Margin, y);
    }

    private static void PaintLegend(IMapCanvas g, List<List<LegendItem>> legend, MapTheme th, double left, double y)
    {
        foreach (var row in legend)
        {
            double x = left;
            foreach (var i in row)
            {
                i.Mark(g, new Point(x, y + LegendRow / 2));
                g.Text(i.Text, new Point(x + 32, y + LegendRow / 2 - 7), 11.5, th.Muted);
                x += i.Width;
            }
            y += LegendRow;
        }
    }
}
