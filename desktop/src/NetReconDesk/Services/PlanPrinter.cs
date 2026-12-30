using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using NetReconDesk.Models;
using SkiaSharp;

namespace NetReconDesk.Services;

/// <summary>
/// Print layout of the rack as a PDF (SkiaSharp SKDocument): the rack picture, then devices, cable schedule,
/// VLANs / subnets / DHCP, device interfaces, internet connections, hosts and the plan check. A4 landscape.
/// </summary>
public static class PlanPrinter
{
    /// <summary>PNG of the rack as drawn on screen, and its size in pixels.</summary>
    public sealed record RackImage(byte[] Png, int Width, int Height);

    public sealed record Data(
        string Title, string RackSummary, string PlanSummary, List<string> RackNames, int Units,
        List<RackDevice> Devices, List<RackCable> Cables, NetworkPlan Plan, IDictionary<string, string>? DeviceIps,
        List<PlanIssue> Issues, List<NetSim.Lease> Leases);

    private const float PageW = 842, PageH = 595, M = 32;   // A4 landscape, points

    public static int Write(string path, Data d, RackImage? img)
    {
        using var fs = File.Create(path);
        var meta = new SKDocumentPdfMetadata
        {
            Title = d.Title + " - rack plan", Creator = "NetRecon", Producer = "NetRecon",
            Creation = DateTime.Now, Modified = DateTime.Now, RasterDpi = 300,
        };
        using var doc = SKDocument.CreatePdf(fs, meta);
        var w = new Writer(doc, d.Title);
        Build(w, d, img);
        w.Finish();
        doc.Close();
        return w.Pages;
    }

    private static string NameOf(Data d, string key) => d.Devices.FirstOrDefault(x => x.Is(key))?.Name ?? key;

    private static string PortVlan(Data d, string dev, string port)
    {
        var plan = d.Plan;
        if (plan.Get(dev, port) is null && d.Devices.FirstOrDefault(x => x.Is(dev)) is { } rd && !NetSim.Bridges(rd)) return "pass-through";
        var p = plan.Effective(dev, port);
        if (p.Mode == "routed") return "routed";
        if (p.Mode == "off") return "off";
        if (p.Mode == "trunk")
        {
            var tags = p.AllTagged ? "all" : string.Join(",", p.Tagged.OrderBy(x => x));
            return $"trunk {(p.Pvid > 0 ? "native " + p.Pvid + ", " : "")}tagged {(tags.Length > 0 ? tags : "-")}";
        }
        return $"access {p.Pvid}";
    }

    private static void Build(Writer w, Data d, RackImage? img)
    {
        // ---- page 1: the rack
        w.NewPage();
        w.Title(d.Title);
        w.Line($"Rack plan · printed {DateTime.Now:yyyy-MM-dd HH:mm} · {d.RackNames.Count} rack{(d.RackNames.Count == 1 ? "" : "s")} of {d.Units}U ({string.Join(", ", d.RackNames)})", 9, Writer.Muted);
        var sum = string.Join("   ·   ", new[] { d.RackSummary, d.PlanSummary }.Where(s => s.Length > 0));
        if (sum.Length > 0) w.Line(sum, 9, Writer.Muted);
        w.Gap(6);
        if (img is not null)
        {
            using var sk = SKImage.FromEncodedData(img.Png);
            if (sk is not null) w.Image(sk, img.Width, img.Height);
        }
        else w.Line("(No rack picture: open the Rack page once and print again.)", 9, Writer.Muted);

        // ---- devices
        w.NewPage();
        w.Heading("Devices in the rack");
        var devRows = d.Devices.OrderBy(x => x.Rack).ThenBy(x => x.U).Select(x =>
        {
            var rack = d.RackNames.Count > 1 ? d.RackNames[Math.Clamp(x.Rack, 0, d.RackNames.Count - 1)] : "";
            int h = x.EffectiveHeight;
            var ip = d.DeviceIps is not null && d.DeviceIps.TryGetValue(x.Key, out var t) ? t : x.Ip;
            var cm = DeviceCatalog.Get(x.CatalogId);
            var media = string.Join(", ", x.Ports.GroupBy(p => p.MediaLabel).Select(g => $"{g.Count()}× {g.Key}"));
            return new[]
            {
                (rack.Length > 0 ? rack + " " : "") + (h > 1 ? $"U{x.U + 1}-{x.U + h}" : $"U{x.U + 1}"),
                x.Name, x.KindLabel, cm is not null ? $"{cm.Vendor} {cm.Model}" : x.Model, ip,
                x.Ports.Count == 0 ? "" : $"{x.Ports.Count}: {media}",
            };
        }).ToList();
        w.Table(new[] { ("Position", 1.1f), ("Name", 1.8f), ("Type", 0.9f), ("Model", 2.0f), ("IP / management", 2.2f), ("Ports", 2.0f) }, devRows,
            "No devices in the rack.");

        // ---- cables
        w.Heading("Cable schedule");
        var ordered = CableSchedule.Order(d.Cables, d.Devices);
        int n = 0;
        var cabRows = ordered.Select(c => new[]
            {
                (++n).ToString(), c.Info.Label, NameOf(d, c.FromDevice), c.FromPort, PortVlan(d, c.FromDevice, c.FromPort),
                NameOf(d, c.ToDevice), c.ToPort, PortVlan(d, c.ToDevice, c.ToPort),
            }).ToList();
        w.Table(new[] { ("#", 0.35f), ("Label", 0.7f), ("From", 1.8f), ("Port", 0.9f), ("VLAN (from)", 1.5f), ("To", 1.8f), ("Port", 0.9f), ("VLAN (to)", 1.5f) }, cabRows,
            "No cables drawn.");
        if (ordered.Any(c => !c.Info.IsEmpty))
        {
            w.Heading("Cable details");
            n = 0;
            w.Table(new[] { ("#", 0.35f), ("Label", 0.7f), ("Type", 1.3f), ("Colour", 0.7f), ("Length", 0.6f), ("Patch panel port", 1.8f), ("Notes", 4f) },
                ordered.Select(c => (no: ++n, c, l: CableSchedule.Line(c, d.Devices))).Where(x => !x.c.Info.IsEmpty)
                       .Select(x => new[] { x.no.ToString(), x.c.Info.Label, x.c.Info.Type, x.c.Info.Color, x.l.Length, x.l.PanelPort, x.c.Info.Notes.Replace('\n', ' ') }).ToList(), "");
        }

        // ---- network
        w.Heading("VLANs, subnets and DHCP");
        var vRows = d.Plan.Vlans.OrderBy(v => v.Id).Select(v => new[]
        {
            v.Id.ToString(), v.Name, v.Subnet, v.Gateway, v.Router.Length > 0 ? NameOf(d, v.Router) : "not routed",
            v.Router.Length > 0 && v.Dhcp ? "on" : "off", v.Router.Length > 0 && v.Dhcp ? v.PoolText : "", v.LeaseTime, v.Dns.Length > 0 ? v.Dns : "gateway",
            string.Join(", ", d.Devices.SelectMany(x => x.Ports.Where(p => { var pp = d.Plan.Get(x.Key, p.Name); return pp is not null && pp.Mode == "access" && pp.Pvid == v.Id; })
                .Select(p => (x, p))).GroupBy(t => t.x.Name).Select(g => $"{g.Key} {Compact(g.Select(t => t.p.Name).ToList())}")),
        }).ToList();
        w.Table(new[] { ("VLAN", 0.45f), ("Name", 0.9f), ("Subnet", 1.2f), ("Gateway", 1.0f), ("Routed by", 1.3f), ("DHCP", 0.45f), ("Pool", 1.9f), ("Lease", 0.5f), ("DNS", 0.7f), ("Access ports", 3.4f) }, vRows,
            "No VLANs planned.");

        var ifRows = d.Plan.Devices.SelectMany(dp => dp.Interfaces.Select(f => new[]
        {
            NameOf(d, dp.Device), f.Role.ToUpperInvariant(), f.Port, f.Vlan > 0 ? f.Vlan.ToString() : "-",
            f.Mode switch { "static" => "static", "pppoe" => "PPPoE", "none" => "none", _ => "DHCP client" },
            f.Mode == "pppoe" ? f.PppoeUser : f.Ip, f.Gateway, f.Dns, f.Role == "wan" ? (f.Nat ? "yes" : "no") : "", f.Note,
        })).ToList();
        if (ifRows.Count > 0)
        {
            w.Heading("Device interfaces (WAN, LAN, management)");
            w.Table(new[] { ("Device", 1.5f), ("Role", 0.5f), ("Port", 0.8f), ("VLAN", 0.45f), ("Addressing", 0.9f), ("IP / PPPoE user", 1.5f), ("Gateway", 1.1f), ("DNS", 1.0f), ("NAT", 0.4f), ("Note", 1.6f) }, ifRows, "");
        }

        var mgRows = d.Plan.Devices.Where(dp => dp.Isp is null && (dp.Ip.Length > 0 || dp.IpMode == "dhcp") && d.Devices.Any(x => x.Is(dp.Device)))
            .Select(dp => new[] { NameOf(d, dp.Device), dp.IpMode == "dhcp" ? "DHCP" : "static", dp.IpMode == "dhcp" ? dp.LastLease : dp.Ip, dp.MgmtVlan.ToString() }).ToList();
        if (mgRows.Count > 0)
        {
            w.Heading("Management addresses");
            w.Table(new[] { ("Device", 2f), ("Mode", 0.8f), ("IP", 1.6f), ("VLAN", 0.6f) }, mgRows, "");
        }

        var ispRows = d.Plan.Devices.Where(dp => dp.Isp is not null && d.Devices.Any(x => x.Is(dp.Device))).Select(dp =>
        {
            var i = dp.Isp!;
            return new[]
            {
                NameOf(d, dp.Device), i.Mode switch { "static" => "static public IP", "pppoe" => "PPPoE (bridge)", _ => "DHCP (router mode)" },
                i.Subnet, i.Gateway, i.PublicIp, i.Dns, i.Speed, i.Up ? "up" : "DOWN",
            };
        }).ToList();
        if (ispRows.Count > 0)
        {
            w.Heading("Internet connections");
            w.Table(new[] { ("Connection", 1.6f), ("Mode", 1.2f), ("Subnet", 1.2f), ("Gateway", 1.0f), ("Public IP", 1.1f), ("DNS", 1.0f), ("Speed", 0.9f), ("Line", 0.5f) }, ispRows, "");
        }

        var hostRows = d.Leases.Where(l => l.Port != NetSim.Cpu).Select(l => new[]
        {
            l.Host.Name, l.D.Name, l.Port, l.VlanText, l.ModeText, l.IpText, l.Status,
        }).ToList();
        if (hostRows.Count > 0)
        {
            w.Heading("Hosts on ports (simulated)");
            w.Table(new[] { ("Host", 1.3f), ("Device", 1.4f), ("Port", 0.8f), ("VLAN", 0.45f), ("Mode", 0.6f), ("IP", 1.1f), ("Result", 3.5f) }, hostRows, "");
        }

        w.Heading("Plan check");
        var issues = d.Issues.Where(i => i.Severity is "error" or "warn").OrderBy(i => i.Severity == "error" ? 0 : 1).ToList();
        if (issues.Count == 0) w.Line("No errors or warnings.", 9, Writer.Ok);
        foreach (var i in issues)
        {
            w.Para((i.Severity == "error" ? "Error: " : "Warning: ") + i.Text, 9, i.Severity == "error" ? Writer.Err : Writer.Warn, bold: true);
            if (i.Fix.Length > 0) w.Para("How to fix: " + i.Fix, 8.5f, Writer.Muted, indent: 12);
            w.Gap(3);
        }
    }

    /// <summary>ether2, ether3, ether4 → ether2-4.</summary>
    public static string Compact(List<string> ports)
    {
        var res = new List<string>();
        int i = 0;
        while (i < ports.Count)
        {
            var (pre, num) = SplitNum(ports[i]);
            int j = i;
            while (num >= 0 && j + 1 < ports.Count)
            {
                var (p2, n2) = SplitNum(ports[j + 1]);
                if (p2 != pre || n2 != num + (j + 1 - i)) break;
                j++;
            }
            if (j >= i + 2) res.Add($"{ports[i]}-{SplitNum(ports[j]).num}");
            else for (int k = i; k <= j; k++) res.Add(ports[k]);
            i = j + 1;
        }
        return string.Join(", ", res);
    }

    public static (string pre, int num) SplitNum(string s)
    {
        int k = s.Length;
        while (k > 0 && char.IsDigit(s[k - 1])) k--;
        return k < s.Length && int.TryParse(s[k..], out var n) ? (s[..k], n) : (s, -1);
    }

    // ------------------------------------------------------------------ simple paginating writer

    private sealed class Writer
    {
        public static readonly SKColor Text = new(0x1E, 0x23, 0x2B), Muted = new(0x60, 0x68, 0x75), Accent = new(0xE0, 0x6C, 0x00),
            Err = new(0xC6, 0x28, 0x28), Warn = new(0xB2, 0x6A, 0x00), Ok = new(0x2E, 0x7D, 0x32), Rule = new(0xD5, 0xD9, 0xE0), Zebra = new(0xF3, 0xF5, 0xF8);

        private readonly SKDocument _doc;
        private readonly string _title;
        private SKCanvas? _c;
        private float _y;
        public int Pages { get; private set; }
        private readonly SKTypeface _reg, _bold;

        public Writer(SKDocument doc, string title)
        {
            _doc = doc; _title = title;
            _reg = SKTypeface.FromFamilyName("Segoe UI") ?? SKTypeface.Default;
            _bold = SKTypeface.FromFamilyName("Segoe UI", SKFontStyle.Bold) ?? _reg;
        }

        public void NewPage()
        {
            EndPage();
            _c = _doc.BeginPage(PageW, PageH);
            Pages++;
            _y = M;
            using var f = Font(7.5f, false);
            using var p = Paint(Muted);
            _c.DrawText(Clean($"NetRecon · {_title}"), M, PageH - 16, f, p);
            var pg = $"Page {Pages}";
            _c.DrawText(pg, PageW - M - MeasureW(f, pg), PageH - 16, f, p);
        }

        private void EndPage()
        {
            if (_c is null) return;
            _doc.EndPage();
            _c = null;
        }

        public void Finish() => EndPage();

        private float Bottom => PageH - M - 8;
        private void Ensure(float h) { if (_c is null || _y + h > Bottom) NewPage(); }

        private SKFont Font(float size, bool bold) => new(bold ? _bold : _reg, size) { Subpixel = true };
        private static SKPaint Paint(SKColor c) => new() { Color = c, IsAntialias = true };

        public void Title(string t)
        {
            Ensure(26);
            using var f = Font(18, true);
            using var p = Paint(Text);
            _c!.DrawText(Clean(t), M, _y + 17, f, p);
            using var a = Paint(Accent);
            _c.DrawRect(M, _y + 23, 40, 2.5f, a);
            _y += 30;
        }

        public void Heading(string t)
        {
            if (_y > M + 1) _y += 10;
            Ensure(40);
            using var f = Font(12, true);
            using var p = Paint(Text);
            _c!.DrawText(Clean(t), M, _y + 12, f, p);
            _y += 18;
        }

        public void Line(string t, float size, SKColor color)
        {
            Ensure(size + 5);
            using var f = Font(size, false);
            using var p = Paint(color);
            _c!.DrawText(Fit(Clean(t), f, PageW - 2 * M), M, _y + size, f, p);
            _y += size + 5;
        }

        public void Para(string t, float size, SKColor color, bool bold = false, float indent = 0)
        {
            using var f = Font(size, bold);
            using var p = Paint(color);
            foreach (var line in Wrap(Clean(t), f, PageW - 2 * M - indent))
            {
                Ensure(size + 3);
                _c!.DrawText(line, M + indent, _y + size, f, p);
                _y += size + 3;
            }
        }

        public void Gap(float h) => _y += h;

        public void Image(SKImage img, int pw, int ph)
        {
            Ensure(60);
            float aw = PageW - 2 * M, ah = Bottom - _y;
            float s = Math.Min(aw / pw, ah / ph);
            float w = pw * s, h = ph * s;
            var dst = SKRect.Create(M + (aw - w) / 2, _y, w, h);
            using var p = new SKPaint { FilterQuality = SKFilterQuality.High, IsAntialias = true };
            _c!.DrawImage(img, dst, p);
            _y += h + 6;
        }

        public void Table((string head, float weight)[] cols, List<string[]> rows, string empty)
        {
            if (rows.Count == 0) { if (empty.Length > 0) Line(empty, 9, Muted); return; }
            float total = cols.Sum(c => c.weight), width = PageW - 2 * M;
            var xs = new float[cols.Length];
            var ws = new float[cols.Length];
            float x = M;
            for (int i = 0; i < cols.Length; i++) { xs[i] = x; ws[i] = cols[i].weight / total * width; x += ws[i]; }
            const float rh = 13.5f, fs = 8f;
            using var hf = Font(fs, true);
            using var bf = Font(fs, false);
            using var tp = Paint(Text);
            using var hp = Paint(Muted);
            using var zp = Paint(Zebra);
            using var rp = new SKPaint { Color = Rule, StrokeWidth = 0.6f, IsAntialias = true };
            void Header()
            {
                Ensure(rh * 2);
                for (int i = 0; i < cols.Length; i++) _c!.DrawText(Fit(cols[i].head.ToUpperInvariant(), hf, ws[i] - 4), xs[i] + 2, _y + 9.5f, hf, hp);
                _y += rh;
                _c!.DrawLine(M, _y - 2, M + width, _y - 2, rp);
            }
            Header();
            int r = 0;
            foreach (var row in rows)
            {
                if (_y + rh > Bottom) { NewPage(); Header(); }
                if (r++ % 2 == 1) _c!.DrawRect(M, _y - 1.5f, width, rh, zp);
                for (int i = 0; i < cols.Length && i < row.Length; i++)
                    _c!.DrawText(Fit(Clean(row[i] ?? ""), bf, ws[i] - 4), xs[i] + 2, _y + 8.5f, bf, tp);
                _y += rh;
            }
            _y += 2;
        }

        private static float MeasureW(SKFont f, string s)
        {
            using var p = new SKPaint { Typeface = f.Typeface, TextSize = f.Size, IsAntialias = true };
            return p.MeasureText(s);
        }

        private static string Fit(string s, SKFont f, float w)
        {
            if (MeasureW(f, s) <= w) return s;
            int lo = 0, hi = s.Length;
            while (lo < hi) { int mid = (lo + hi + 1) / 2; if (MeasureW(f, s[..mid] + "…") <= w) lo = mid; else hi = mid - 1; }
            return lo == 0 ? "" : s[..lo].TrimEnd() + "…";
        }

        private static IEnumerable<string> Wrap(string s, SKFont f, float w)
        {
            foreach (var para in s.Split('\n'))
            {
                var line = new StringBuilder();
                foreach (var word in para.Split(' '))
                {
                    var tryLine = line.Length == 0 ? word : line + " " + word;
                    if (MeasureW(f, tryLine) <= w || line.Length == 0) { line.Clear().Append(tryLine); continue; }
                    yield return line.ToString();
                    line.Clear().Append(word);
                }
                yield return line.ToString();
            }
        }

        /// <summary>Symbols most PDF fonts don't have.</summary>
        private static string Clean(string s) => s.Replace("✔", "OK").Replace("✖", "x").Replace("▲", "!").Replace("→", "->").Replace("⧉", "").Replace("✕", "x").Replace("▾", "");
    }
}
