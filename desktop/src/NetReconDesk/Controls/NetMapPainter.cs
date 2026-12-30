using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Media;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>What to draw and where: the same settings serve the screen and the exported picture.</summary>
public sealed class MapView
{
    public double Zoom { get; init; } = 1;
    public Vector Pan { get; init; }
    public Size Size { get; init; }
    public MapTheme Theme { get; init; } = MapTheme.Dark;
    /// <summary>"" = all, "vlan:10", "net:192.168.10.0/24"</summary>
    public string Filter { get; init; } = "";
    public bool ShowPorts { get; init; } = true;
    public bool ShowSpeeds { get; init; } = true;
    public MapNode? Selected { get; init; }
    public MapNode? Hover { get; init; }

    public Point ToScreen(double x, double y) => new(x * Zoom + Pan.X, y * Zoom + Pan.Y);
    public Point ToWorld(Point p) => new((p.X - Pan.X) / Zoom, (p.Y - Pan.Y) / Zoom);
}

/// <summary>
/// Draws the network map: device icons, cables with port names and speed, a link marker at each end (green = learned on that port,
/// orange = inferred, red = down), VLAN halos, and the route of the selected VLAN / subnet up to the internet.
/// </summary>
public static class NetMapPainter
{
    public static readonly Color[] VlanColors =
    {
        Color.Parse("#4FC3F7"), Color.Parse("#81C784"), Color.Parse("#BA68C8"), Color.Parse("#FFD54F"), Color.Parse("#F06292"),
        Color.Parse("#4DB6AC"), Color.Parse("#FF8A65"), Color.Parse("#9575CD"), Color.Parse("#AED581"), Color.Parse("#E57373"),
    };

    public static Color VlanColor(NetMap? m, string vlan)
    {
        var i = m?.VlanIds.IndexOf(vlan) ?? -1;
        return i < 0 ? Palette.Muted : VlanColors[i % VlanColors.Length];
    }

    public static Color SubnetColor(NetMap? m, string net)
    {
        var i = m?.Subnets.IndexOf(net) ?? -1;
        return i < 0 ? Palette.Muted : VlanColors[(i + 3) % VlanColors.Length];
    }

    private const double Icon = 40;

    private sealed record Highlight(HashSet<MapNode> Nodes, HashSet<MapLink> Route, Color Color);

    private static Highlight? Active(NetMap m, string f)
    {
        if (f.Length == 0) return null;
        HashSet<MapNode> nodes;
        Color col;
        if (f.StartsWith("vlan:"))
        {
            var v = f[5..];
            nodes = m.Nodes.Where(n => !n.IsInfra && n.Vlans.Contains(v)).ToHashSet();
            col = VlanColor(m, v);
        }
        else
        {
            var net = f[4..];
            nodes = m.Nodes.Where(n => n.Subnet == net && !n.IsInfra).ToHashSet();
            col = SubnetColor(m, net);
        }
        var route = m.RouteOf(nodes);
        foreach (var l in route) { nodes.Add(l.A); nodes.Add(l.B); }
        return new Highlight(nodes, route, col);
    }

    /// <summary>The space the devices take incl. their names, in map units.</summary>
    public static Rect BoundsOf(NetMap m)
    {
        if (m.Nodes.Count == 0) return default;
        double x0 = m.Nodes.Min(n => n.X) - 80, x1 = m.Nodes.Max(n => n.X) + 80, y0 = m.Nodes.Min(n => n.Y) - 48, y1 = m.Nodes.Max(n => n.Y) + 68;
        return new Rect(x0, y0, x1 - x0, y1 - y0);
    }

    public static void Draw(IMapCanvas ctx, NetMap m, MapView v)
    {
        var th = v.Theme;
        double z = v.Zoom;
        var act = Active(m, v.Filter);
        var selLinks = v.Selected?.Links.ToHashSet() ?? new HashSet<MapLink>();
        var view = new Rect(v.Size);
        // off-screen devices and cables are skipped, so a big network stays smooth while zoomed in
        bool Seen(Point p) => view.Inflate(110 * Math.Max(1, z)).Contains(p);
        bool CableSeen(Point a, Point b) => view.Intersects(new Rect(new Point(Math.Min(a.X, b.X), Math.Min(a.Y, b.Y)), new Point(Math.Max(a.X, b.X) + 1, Math.Max(a.Y, b.Y) + 1)));
        var links = m.Links.Select(l => (l, a: v.ToScreen(l.A.X, l.A.Y), b: v.ToScreen(l.B.X, l.B.Y))).Where(t => CableSeen(t.a, t.b)).ToList();
        var nodes = m.Nodes.Select(n => (n, p: v.ToScreen(n.X, n.Y))).Where(t => Seen(t.p)).ToList();

        // VLAN halos (the coloured circles behind end devices)
        foreach (var (n, p) in nodes.Where(t => !t.n.IsInfra && t.n.Vlans.Count == 1))
            ctx.Ellipse(new Point(p.X, p.Y + 4 * z), 46 * z, 46 * z, MapTheme.Fade(th.Tone(VlanColor(m, n.Vlans.First())), act is not null && !act.Nodes.Contains(n) ? 0.04 : 0.13));

        foreach (var (l, p1, p2) in links)
        {
            bool inRoute = act?.Route.Contains(l) == true, dim = act is not null && !inRoute, hl = selLinks.Contains(l);
            Color col = l.Kind switch
            {
                "wan" => th.Tone(Palette.Red),
                "vpn" => th.Tone(Palette.Purple),
                "wifi" => th.Tone(Palette.Blue),
                _ => l.Vlans.Count == 1 && act is null ? Mix(th.Tone(VlanColor(m, l.Vlans.First())), th.Cable, 0.35) : th.Cable,
            };
            if (inRoute) col = th.Tone(act!.Color);
            if (hl) col = th.Tone(Palette.Accent);
            double w = (inRoute ? 4 : hl ? 3 : l.Vlans.Count > 1 ? 2.4 : 1.6) * Math.Max(0.6, z);
            var pen = new Stroke(MapTheme.Fade(col, dim ? 0.18 : 1), w, l.State == "inferred" || l.Kind is "vpn" or "routed" or "wifi");
            ctx.BeginGroup($"{l.A.Label} {l.PortA} – {l.B.Label} {l.PortB}".Replace("  ", " ").Trim());
            if (inRoute) ctx.Line(p1, p2, new Stroke(MapTheme.Fade(col, 0.22), w + 7 * z));
            if (l.Kind == "wan") Zigzag(ctx, pen, p1, p2, z);
            else ctx.Line(p1, p2, pen);
            ctx.EndGroup();
        }

        Labels(ctx, v, act, links, nodes);

        foreach (var (n, p) in nodes)
        {
            bool dim = act is not null && !act.Nodes.Contains(n);
            ctx.BeginGroup(n.Label + (n.Ip.Length > 0 && n.Ip != n.Label ? " " + n.Ip : ""));
            if (n == v.Selected) ctx.Ellipse(p, 34 * z, 34 * z, MapTheme.Fade(th.Tone(Palette.Accent), 0.16), new Stroke(th.Tone(Palette.Accent), 2));
            else if (n == v.Hover) ctx.Ellipse(p, 32 * z, 32 * z, MapTheme.Fade(th.Text, 0.06));
            DeviceGlyph.Draw(ctx, th, n.Glyph, p, Icon * z, dim ? 0.3 : 1);
            var tag = n.Scanner ? "YOU" : n.Host?.VirtualKind is { Length: > 0 } vk ? VirtualMachines.IsContainer(vk) ? "CT" : "VM" : "";
            if (tag.Length > 0 && z > 0.35) ctx.Text(tag, new Point(p.X + 19 * z, p.Y - 27 * z), 9 * Math.Max(0.8, z), MapTheme.Fade(th.Tone(n.Scanner ? Palette.Teal : Palette.Purple), dim ? 0.3 : 1), bold: true);
            if (z > 0.35)
            {
                double s1 = 12 * Math.Max(0.85, z);
                var name = Cut(n.Label, 20);
                double nw = name.Length * s1 * 0.58;
                ctx.Rect(new Rect(p.X - nw / 2, p.Y + 25 * z, nw, s1 * 1.25), MapTheme.Fade(th.Back, dim ? 0.3 : 0.6), null, 3);    // keeps the name readable over cables
                ctx.Text(name, new Point(p.X, p.Y + 24 * z), s1, MapTheme.Fade(th.Text, dim ? 0.3 : 1), Align.Center, true);
                if (n.Sub.Length > 0 && z > 0.55)
                {
                    var sub = Cut(n.Sub, 24);
                    double s2 = 10.5 * Math.Max(0.85, z), w2 = sub.Length * s2 * 0.54, y2 = p.Y + 24 * z + s1 * 1.25;
                    ctx.Rect(new Rect(p.X - w2 / 2, y2, w2, s2 * 1.25), MapTheme.Fade(th.Back, dim ? 0.3 : 0.6), null, 3);
                    ctx.Text(sub, new Point(p.X, y2), s2, MapTheme.Fade(th.Muted, dim ? 0.4 : 1), Align.Center);
                }
            }
            ctx.EndGroup();
        }
    }

    /// <summary>Markers at both cable ends, then port names and speed. A label moves along its cable until it covers no device and no other label.</summary>
    private static void Labels(IMapCanvas ctx, MapView v, Highlight? act, List<(MapLink l, Point a, Point b)> links, List<(MapNode n, Point p)> nodes)
    {
        double z = v.Zoom, size = 10 * Math.Max(0.85, z);
        var th = v.Theme;
        var taken = nodes.Select(t => new Rect(t.p.X - 24 * z, t.p.Y - 24 * z, 48 * z, 48 * z))
            .Concat(nodes.Select(t => new Rect(t.p.X - 46 * z, t.p.Y + 24 * z, 92 * z, 28 * z))).ToList();
        double CharW = MapText.Measure("0000000000", size, false, true).Width / 10, textH = MapText.Measure("0", size, false, true).Height;
        bool text = (v.ShowPorts || v.ShowSpeeds) && z > 0.45;

        foreach (var (l, p1, p2) in links)
        {
            bool dim = act is not null && !act.Route.Contains(l);
            var d = p2 - p1;
            var len = Math.Sqrt(d.X * d.X + d.Y * d.Y);
            if (len < 60 * z) continue;
            var u = new Vector(d.X / len, d.Y / len);
            Color mk = MapTheme.Fade(th.Tone(l.Kind == "vpn" ? Palette.Purple : l.State == "up" ? Palette.Green : l.State == "down" ? Palette.Red : Palette.Accent), dim ? 0.25 : 1);
            // a cable that leaves downwards runs behind the device's name: its marker goes below the name
            double Off(Vector dir) => Math.Min(len * 0.4, (dir.Y > 0.6 ? 60 / dir.Y : 30) * z);
            if (z >= 0.3)
            {
                Marker(ctx, p1 + u * Off(u), u, mk, z);
                Marker(ctx, p2 - u * Off(-u), -u, mk, z);
            }
            if (!text) continue;

            string pa = v.ShowPorts ? l.PortA : "", pb = v.ShowPorts ? l.PortB : "", sp = v.ShowSpeeds ? l.SpeedLabel : "";
            // a short cable has no room for a third label: the speed joins the port name
            if (sp.Length > 0 && (pa.Length > 0 || pb.Length > 0) && (pa.Length == 0 || pb.Length == 0 || len < 260 * z))
            {
                if (pa.Length > 0) pa += " · " + sp; else pb += " · " + sp;
                sp = "";
            }
            bool one = pa.Length == 0 || pb.Length == 0;
            Put(pa, one ? new[] { 0.5, 0.45, 0.55, 0.4, 0.6, 0.35, 0.65, 0.3, 0.7, 0.75, 0.8 } : new[] { 0.3, 0.24, 0.36, 0.42 });
            Put(pb, one ? new[] { 0.5, 0.55, 0.45, 0.6, 0.4, 0.65, 0.35, 0.7, 0.3, 0.25, 0.2 } : new[] { 0.7, 0.76, 0.64, 0.58 });
            Put(sp, new[] { 0.5, 0.45, 0.55, 0.4, 0.6 });

            void Put(string s, double[] at)
            {
                if (s.Length == 0) return;
                double w = s.Length * CharW + 8, h = textH + 2;
                Rect At(double t) => new(p1.X + d.X * t - w / 2, p1.Y + d.Y * t - h / 2, w, h);
                var r = At(at[0]);
                bool placed = false;
                foreach (var t in at)
                {
                    var c = At(t);
                    bool free = true;
                    foreach (var o in taken) if (o.Intersects(c)) { free = false; break; }
                    if (free) { r = c; placed = true; break; }
                }
                if (!placed && z < 0.9 && l.A != v.Selected && l.B != v.Selected) return;      // no room at this size: shown after zooming in
                taken.Add(r);
                ctx.Rect(r, MapTheme.Fade(th.Label, dim ? 0.5 : 0.95), new Stroke(MapTheme.Fade(th.LabelBorder, dim ? 0.4 : 1), 1), 3);
                ctx.Text(s, new Point(r.X + r.Width / 2, r.Y + 1), size, MapTheme.Fade(th.Text, dim ? 0.3 : 1), Align.Center, false, true);
            }
        }
    }

    private static void Marker(IMapCanvas ctx, Point at, Vector dir, Color c, double z)
    {
        double s = 5.5 * Math.Max(0.7, z);
        var n = new Vector(-dir.Y, dir.X);
        ctx.Polygon(new[] { at + dir * s, at - dir * s + n * s, at - dir * s - n * s }, c);
    }

    private static void Zigzag(IMapCanvas ctx, Stroke pen, Point a, Point b, double z)
    {
        // serial/WAN style "lightning" in the middle third
        var d = b - a;
        var len = Math.Sqrt(d.X * d.X + d.Y * d.Y);
        if (len < 40) { ctx.Line(a, b, pen); return; }
        var u = new Vector(d.X / len, d.Y / len);
        var n = new Vector(-u.Y, u.X) * (7 * Math.Max(0.7, z));
        var m1 = a + u * (len * 0.42); var m2 = a + u * (len * 0.58);
        var k1 = m1 + u * (len * 0.06) + n; var k2 = m2 - u * (len * 0.06) - n;
        ctx.Line(a, m1, pen); ctx.Line(m1, k1, pen); ctx.Line(k1, k2, pen); ctx.Line(k2, m2, pen); ctx.Line(m2, b, pen);
    }

    public static string Cut(string s, int n) => s.Length > n ? s[..(n - 1)] + "…" : s;
    private static Color Mix(Color a, Color b, double t) =>
        Color.FromRgb((byte)(a.R * t + b.R * (1 - t)), (byte)(a.G * t + b.G * (1 - t)), (byte)(a.B * t + b.B * (1 - t)));
}
