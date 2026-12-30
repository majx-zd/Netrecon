using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace NetReconDesk.Models;

/// <summary>
/// Force-directed layout of the network map. Every switch / router / subnet with its end devices around it is one body:
/// cables pull the bodies together like springs, bodies push each other away, then overlaps are removed.
/// Same network in, same picture out. Devices that already have a place are never moved by <see cref="PlaceNew"/>.
/// </summary>
public static class ForceLayout
{
    // room one device needs incl. its name and address (centre = icon)
    private const double CellW = 134, CellTop = 38, CellBottom = 66;
    private const double FirstRing = 180, RingStep = 112;

    private sealed class Body
    {
        public MapNode Node = null!;
        public List<MapNode> Leaves = new();
        public List<(int from, int count, double radius)> Rings = new();
        public double R = 62, X, Y, Fx, Fy;
        public List<Body> Near = new();
    }

    public static void Run(NetMap m)
    {
        if (m.Nodes.Count == 0) return;
        var leafOf = new Dictionary<MapNode, MapNode>();
        foreach (var n in m.Nodes)
            if (n != m.Root && n.Links.Count == 1 && n.Links[0].Other(n) is var hub && (hub.Links.Count > 1 || hub == m.Root)) leafOf[n] = hub;

        var bodies = m.Nodes.Where(n => !leafOf.ContainsKey(n)).Select(n => new Body { Node = n }).ToList();
        var bodyOf = bodies.ToDictionary(b => b.Node);
        foreach (var (leaf, hub) in leafOf) bodyOf[hub].Leaves.Add(leaf);
        foreach (var b in bodies) MakeRings(b);
        foreach (var l in m.Links)
            if (bodyOf.TryGetValue(l.A, out var a) && bodyOf.TryGetValue(l.B, out var b) && a != b && !a.Near.Contains(b)) { a.Near.Add(b); b.Near.Add(a); }

        StartRadial(bodies);
        Simulate(bodies);
        Separate(bodies);
        InternetUp(bodies, m.Root is { } root ? bodyOf.GetValueOrDefault(root) : null);
        foreach (var b in bodies) { b.Node.X = b.X; b.Node.Y = b.Y; }
        foreach (var b in bodies) PlaceLeaves(b);
        RemoveOverlaps(m.Nodes);
        foreach (var n in m.Nodes) { n.X = Math.Round(n.X, 1); n.Y = Math.Round(n.Y, 1); }
    }

    private static void MakeRings(Body b)
    {
        int left = b.Leaves.Count, from = 0;
        for (double r = FirstRing; left > 0; r += RingStep)
        {
            int cap = Math.Max(6, (int)(2 * Math.PI * r / CellW));
            int take = Math.Min(cap, left);
            b.Rings.Add((from, take, r));
            from += take; left -= take;
            b.R = r + 70;
        }
    }

    /// <summary>Start: the middle of the network in the centre, branches fanned out by size. That already avoids most crossings.</summary>
    private static void StartRadial(List<Body> bodies)
    {
        var left = new HashSet<Body>(bodies);
        double offset = 0;
        while (left.Count > 0)
        {
            // one connected part of the network
            var order = new List<Body>();
            var up = new Dictionary<Body, Body?>();
            void Walk(Body start)
            {
                order.Clear(); up.Clear();
                var q = new Queue<Body>();
                q.Enqueue(start); up[start] = null;
                while (q.Count > 0)
                {
                    var b = q.Dequeue(); order.Add(b);
                    foreach (var c in b.Near) if (up.TryAdd(c, b)) q.Enqueue(c);
                }
            }
            Dictionary<Body, double> Weights()
            {
                var w = order.ToDictionary(b => b, b => b.R);
                foreach (var b in Enumerable.Reverse(order)) if (up[b] is { } p) w[p] += w[b];
                return w;
            }
            Walk(bodies.First(left.Contains));
            var weight = Weights();
            double total = weight[order[0]];
            var centre = order.OrderBy(b => Math.Max(total - weight[b], order.Where(c => up[c] == b).Select(c => weight[c]).DefaultIfEmpty(0).Max())).First();
            Walk(centre);
            weight = Weights();
            var kids = order.Where(b => up[b] is not null).ToLookup(b => up[b]!);
            void Fan(Body b, double a0, double a1)
            {
                double sum = kids[b].Sum(c => weight[c]), a = a0;
                foreach (var c in kids[b])
                {
                    double part = (a1 - a0) * weight[c] / sum, mid = a + part / 2, d = b.R + c.R;
                    c.X = b.X + Math.Cos(mid) * d; c.Y = b.Y + Math.Sin(mid) * d;
                    Fan(c, Math.Max(a, mid - 1.4), Math.Min(a + part, mid + 1.4));
                    a += part;
                }
            }
            centre.X = offset; centre.Y = 0;
            Fan(centre, 0, 2 * Math.PI);
            offset += order.Max(b => b.X + b.R) - offset + 400;
            left.ExceptWith(order);
        }
    }

    private static void Simulate(List<Body> bodies)
    {
        int n = bodies.Count;
        if (n < 2) return;
        int steps = n > 300 ? 120 : 400;
        for (int s = 0; s < steps; s++)
        {
            double cool = 1 - (double)s / steps;
            foreach (var b in bodies) b.Fx = b.Fy = 0;
            double cx = bodies.Average(b => b.X), cy = bodies.Average(b => b.Y);
            for (int i = 0; i < n; i++)
            {
                var a = bodies[i];
                for (int j = i + 1; j < n; j++)
                {
                    var b = bodies[j];
                    double dx = a.X - b.X, dy = a.Y - b.Y, d = Math.Sqrt(dx * dx + dy * dy);
                    if (d < 0.5) { double t = (i * 31 + j) * 2.4; dx = Math.Cos(t); dy = Math.Sin(t); d = 1; }
                    double room = a.R + b.R;
                    double f = 0.025 * room * room / d;                      // soft push over distance …
                    if (d < room) f += (room - d) * 0.9;                     // … and a hard one when they would overlap
                    f = Math.Min(f, 200);
                    a.Fx += dx / d * f; a.Fy += dy / d * f; b.Fx -= dx / d * f; b.Fy -= dy / d * f;
                }
                foreach (var b in a.Near)
                {
                    double dx = b.X - a.X, dy = b.Y - a.Y, d = Math.Sqrt(dx * dx + dy * dy) + 0.01;
                    double f = 0.35 * (d - (a.R + b.R) * 0.95);              // visited from both ends, so this is half of it
                    a.Fx += dx / d * f; a.Fy += dy / d * f;
                }
                a.Fx += (cx - a.X) * 0.02; a.Fy += (cy - a.Y) * 0.02;
            }
            double max = 4 + 60 * cool;
            foreach (var b in bodies)
            {
                double d = Math.Sqrt(b.Fx * b.Fx + b.Fy * b.Fy);
                if (d < 0.01) continue;
                double go = Math.Min(d * 0.45, max);
                b.X += b.Fx / d * go; b.Y += b.Fy / d * go;
            }
        }
    }

    /// <summary>With many switches the springs win over the pushing: move bodies that still cover each other fully apart.</summary>
    private static void Separate(List<Body> bodies)
    {
        for (int pass = 0; pass < 400; pass++)
        {
            bool any = false;
            for (int i = 0; i < bodies.Count; i++)
                for (int j = i + 1; j < bodies.Count; j++)
                {
                    var a = bodies[i]; var b = bodies[j];
                    double dx = b.X - a.X, dy = b.Y - a.Y, d = Math.Sqrt(dx * dx + dy * dy), room = (a.R + b.R) * 0.96;
                    if (d >= room - 1) continue;
                    if (d < 0.5) { double t = (i * 31 + j) * 2.4; dx = Math.Cos(t); dy = Math.Sin(t); d = 1; }
                    any = true;
                    double p = (room - d) / 2 / d;
                    a.X -= dx * p; a.Y -= dy * p; b.X += dx * p; b.Y += dy * p;
                }
            if (!any) return;
        }
    }

    /// <summary>Turns the picture so the internet is at the top.</summary>
    private static void InternetUp(List<Body> bodies, Body? root)
    {
        if (root is null || bodies.Count < 2) return;
        double w = bodies.Sum(b => b.R), cx = bodies.Sum(b => b.X * b.R) / w, cy = bodies.Sum(b => b.Y * b.R) / w;
        double dx = root.X - cx, dy = root.Y - cy;
        if (dx * dx + dy * dy < 1) return;
        double turn = -Math.PI / 2 - Math.Atan2(dy, dx), c = Math.Cos(turn), s = Math.Sin(turn);
        foreach (var b in bodies) { double x = b.X - cx, y = b.Y - cy; b.X = x * c - y * s; b.Y = x * s + y * c; }
    }

    private static List<MapNode> Sorted(MapNode hub, IEnumerable<MapNode> leaves) => leaves
        .OrderBy(n => n.Vlans.Count == 1 ? n.Vlans.First().PadLeft(5) : "~").ThenBy(n => n.Subnet, StringComparer.Ordinal)
        .ThenBy(n => RackDevice.NaturalKey(n.Links[0].PortOf(hub) is { Length: > 0 } p ? p : "~"), StringComparer.Ordinal)
        .ThenBy(n => ScanData.IpKey(n.Ip)).ThenBy(n => n.Id, StringComparer.Ordinal).ToList();

    /// <summary>End devices on rings around their switch, same VLAN / subnet side by side, leaving a gap where the cables to other switches run.</summary>
    private static void PlaceLeaves(Body b)
    {
        if (b.Leaves.Count == 0) return;
        var slots = new List<(double angle, double r)>();
        foreach (var (_, count, r) in b.Rings)
        {
            double gap = Math.Min(0.55, 75 / r);
            var cuts = b.Near.Select(o => Math.Atan2(o.Y - b.Y, o.X - b.X)).OrderBy(x => x).ToList();
            var arcs = new List<(double from, double len)>();
            if (cuts.Count == 0) arcs.Add((-Math.PI / 2, 2 * Math.PI));
            for (int i = 0; i < cuts.Count; i++)
            {
                double from = cuts[i] + gap, to = (i + 1 < cuts.Count ? cuts[i + 1] : cuts[0] + 2 * Math.PI) - gap;
                if (to - from > 0.05) arcs.Add((from, to - from));
            }
            if (arcs.Count == 0) arcs.Add((0, 2 * Math.PI));
            double total = arcs.Sum(a => a.len), step = total / count;
            if (slots.Count > 0 && Between(slots, arcs, count, r, step) is { } gaps) { slots.AddRange(gaps); continue; }
            for (int i = 0; i < count; i++)
            {
                double at = (i + 0.5) * step;
                foreach (var (from, len) in arcs) { if (at <= len) { slots.Add((from + at, r)); break; } at -= len; }
            }
        }
        double Turn(double a) { a = (a + Math.PI / 2) % (2 * Math.PI); return a < 0 ? a + 2 * Math.PI : a; }
        var bySlot = slots.OrderBy(s => Turn(s.angle)).ThenBy(s => s.r).ToList();
        var leaves = Sorted(b.Node, b.Leaves);
        for (int i = 0; i < leaves.Count && i < bySlot.Count; i++)
        {
            leaves[i].X = b.X + Math.Cos(bySlot[i].angle) * bySlot[i].r;
            leaves[i].Y = b.Y + Math.Sin(bySlot[i].angle) * bySlot[i].r;
        }
    }

    /// <summary>Places on an outer ring whose cables pass between the devices of the inner rings, spread as wide as possible.</summary>
    private static List<(double angle, double r)>? Between(List<(double angle, double r)> inner, List<(double from, double len)> arcs, int count, double r, double step)
    {
        foreach (var clear in new[] { 44.0, 34, 26 })
            for (double gap = step; gap * r > CellW * 0.8; gap *= 0.94)
            {
                var found = new List<(double angle, double r)>();
                double last = double.MinValue;
                foreach (var (from, len) in arcs)
                    for (double a = from; a <= from + len && found.Count < count; a += 0.02)
                    {
                        if (a - last < gap || inner.Any(s => Math.Abs(Math.IEEERemainder(a - s.angle, 2 * Math.PI)) * s.r < clear)) continue;
                        if (found.Count > 0 && Math.Abs(Math.IEEERemainder(a - found[0].angle, 2 * Math.PI)) < gap) continue;
                        found.Add((a, r)); last = a;
                    }
                if (found.Count == count) return found;
            }
        return null;
    }

    private static bool Overlap(double ax, double ay, double bx, double by, out double ox, out double oy)
    {
        ox = CellW - Math.Abs(ax - bx); oy = CellTop + CellBottom - Math.Abs(ay - by);
        return ox > 0 && oy > 0;
    }

    private static void RemoveOverlaps(List<MapNode> nodes)
    {
        for (int pass = 0; pass < 300; pass++)
        {
            bool any = false;
            var grid = nodes.GroupBy(n => ((int)Math.Floor(n.X / CellW), (int)Math.Floor(n.Y / CellW))).ToDictionary(g => g.Key, g => g.ToList());
            foreach (var ((gx, gy), here) in grid)
                for (int dx = 0; dx <= 1; dx++)
                    for (int dy = dx == 0 ? 0 : -1; dy <= 1; dy++)
                    {
                        if (!grid.TryGetValue((gx + dx, gy + dy), out var there)) continue;
                        for (int i = 0; i < here.Count; i++)
                            for (int j = dx == 0 && dy == 0 ? i + 1 : 0; j < there.Count; j++)
                            {
                                var a = here[i]; var b = there[j];
                                if (!Overlap(a.X, a.Y, b.X, b.Y, out var ox, out var oy)) continue;
                                any = true;
                                if (ox < oy) { double p = (ox / 2 + 0.5) * (a.X < b.X ? -1 : 1); a.X += p; b.X -= p; }
                                else { double p = (oy / 2 + 0.5) * (a.Y < b.Y ? -1 : 1); a.Y += p; b.Y -= p; }
                            }
                    }
            if (!any) return;
        }
    }

    /// <summary>Puts devices that have no saved position on a free spot near what they are connected to. The others stay where they are.</summary>
    public static void PlaceNew(NetMap m, HashSet<MapNode> placed)
    {
        foreach (var n in m.Nodes.Where(n => !placed.Contains(n)).OrderBy(n => n.Depth).ThenBy(n => ScanData.IpKey(n.Ip)).ThenBy(n => n.Id, StringComparer.Ordinal).ToList())
        {
            var near = n.Links.OrderBy(l => l == n.ParentLink ? 0 : 1).Select(l => l.Other(n)).FirstOrDefault(placed.Contains) ?? placed.FirstOrDefault();
            double x0 = near?.X ?? 0, y0 = near?.Y ?? 0;
            // away from the middle of the map first: that is where the free space is
            double start = near is null ? 0 : Math.Atan2(y0 - placed.Average(p => p.Y), x0 - placed.Average(p => p.X));
            bool done = near is null;
            if (done) { n.X = n.Y = 0; }
            for (double r = FirstRing; !done; r += 40)
            {
                int count = Math.Max(8, (int)(2 * Math.PI * r / 60));
                for (int i = 0; i < count && !done; i++)
                {
                    double a = start + (i % 2 == 0 ? 1 : -1) * ((i + 1) / 2) * 2 * Math.PI / count;
                    double x = x0 + Math.Cos(a) * r, y = y0 + Math.Sin(a) * r;
                    if (placed.Any(p => Overlap(x, y, p.X, p.Y, out _, out _))) continue;
                    n.X = Math.Round(x, 1); n.Y = Math.Round(y, 1);
                    done = true;
                }
            }
            placed.Add(n);
        }
    }
}

/// <summary>Where one device stands on the map. Found again by its address, or by its MAC when the address has changed.</summary>
public sealed class MapSpot
{
    public string Id { get; set; } = "";
    public string Mac { get; set; } = "";
    public double X { get; set; }
    public double Y { get; set; }
}

/// <summary>The network map of a site as the user arranged it: &lt;site&gt;\netrecon_topology_layout.json.</summary>
public sealed class MapLayoutFile
{
    public const string FileName = "netrecon_topology_layout.json";
    private const int MaxSpots = 4000;

    public int Version { get; set; } = 1;
    /// <summary>force / tree</summary>
    public string Arrange { get; set; } = "force";
    /// <summary>"cables/force", "logical/tree" … → the positions arranged by hand in that view.</summary>
    public Dictionary<string, List<MapSpot>> Views { get; set; } = new();

    public static MapLayoutFile Load(string siteFolder)
    {
        try
        {
            var p = Path.Combine(siteFolder, FileName);
            if (siteFolder.Length > 0 && File.Exists(p) && JsonSerializer.Deserialize<MapLayoutFile>(File.ReadAllText(p)) is { } f)
            {
                f.Views ??= new();
                if (f.Arrange is not ("force" or "tree")) f.Arrange = "force";
                return f;
            }
        }
        catch { }   // damaged file: start with the automatic layout
        return new MapLayoutFile();
    }

    /// <summary>Returns the error text, or "" when it is saved.</summary>
    public string Save(string siteFolder)
    {
        if (siteFolder.Length == 0) return "this scan belongs to no site";
        try
        {
            Directory.CreateDirectory(siteFolder);
            var p = Path.Combine(siteFolder, FileName);
            File.WriteAllText(p + ".tmp", JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(p + ".tmp", p, true);
            return "";
        }
        catch (Exception e) { return e.Message; }
    }

    private static bool SameMac(string a, string b) => a.Length == 0 || b.Length == 0 || a.Equals(b, StringComparison.OrdinalIgnoreCase);

    /// <summary>MACs that belong to one device only (a router shows the same one on every VLAN address).</summary>
    private static HashSet<string> Unique(IEnumerable<string> macs) =>
        macs.Where(x => x.Length > 0).GroupBy(x => x, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() == 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);

    private static Dictionary<MapNode, MapSpot> Match(NetMap m, List<MapSpot> spots)
    {
        var found = new Dictionary<MapNode, MapSpot>();
        var byId = spots.GroupBy(s => s.Id).ToDictionary(g => g.Key, g => g.First());
        foreach (var n in m.Nodes) if (byId.TryGetValue(n.Id, out var s) && SameMac(s.Mac, n.Mac)) found[n] = s;
        var used = found.Values.ToHashSet();
        var nodeMacs = Unique(m.Nodes.Select(n => n.Mac));
        var spotMacs = Unique(spots.Select(s => s.Mac));
        var byMac = spots.Where(s => spotMacs.Contains(s.Mac) && !used.Contains(s)).ToDictionary(s => s.Mac, StringComparer.OrdinalIgnoreCase);
        foreach (var n in m.Nodes) if (!found.ContainsKey(n) && nodeMacs.Contains(n.Mac) && byMac.TryGetValue(n.Mac, out var s)) found[n] = s;
        return found;
    }

    /// <summary>Moves the devices to their saved positions. Returns the ones that had one.</summary>
    public HashSet<MapNode> Apply(string view, NetMap m)
    {
        var set = new HashSet<MapNode>();
        if (!Views.TryGetValue(view, out var spots) || spots is null) return set;
        foreach (var (n, s) in Match(m, spots.Where(s => s?.Id is not null && s.Mac is not null && double.IsFinite(s.X) && double.IsFinite(s.Y)).ToList())) { n.X = s.X; n.Y = s.Y; set.Add(n); }
        return set;
    }

    /// <summary>Remembers every device's position. Devices missing from this scan (switched off) keep the place they had.</summary>
    public void Store(string view, NetMap m)
    {
        var old = Views.GetValueOrDefault(view) ?? new List<MapSpot>();
        var gone = old.Except(Match(m, old).Values).Where(s => m.Find(s.Id) is null);
        Views[view] = m.Nodes.Select(n => new MapSpot { Id = n.Id, Mac = n.Mac, X = Math.Round(n.X, 1), Y = Math.Round(n.Y, 1) }).Concat(gone).Take(MaxSpots).ToList();
    }
}
