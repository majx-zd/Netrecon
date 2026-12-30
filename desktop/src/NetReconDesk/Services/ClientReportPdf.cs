using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using NetReconDesk.Models;
using SkiaSharp;
using static NetReconDesk.Services.ReportWriters.Pdf.Writer;

namespace NetReconDesk.Services;

/// <summary>Draws a <see cref="ClientReport"/> as an A4 PDF in the company's colour: cover, executive summary, network overview
/// with map, device inventory, security findings, recommendations.</summary>
public static class ClientReportPdf
{
    /// <summary>Writes the file and returns the number of pages.</summary>
    public static int Write(ClientReport r, string path)
    {
        using var logo = Branding.LoadLogo();
        int pages = Render(r, logo, Stream.Null, 0);          // first pass only counts, for "Page 2 of 9"
        using var ms = new MemoryStream();
        Render(r, logo, ms, pages);
        File.WriteAllBytes(path, ms.ToArray());
        return pages;
    }

    private static int Render(ClientReport r, SKBitmap? logo, Stream to, int total)
    {
        var company = r.Brand.Company.Trim();
        var meta = new SKDocumentPdfMetadata
        {
            Title = $"Network and security report: {r.Client}", Author = company, Subject = "Scan of " + ClientReportBuilder.Day(r.Scan),
            Creator = "NetRecon", Producer = "NetRecon", Creation = r.Created, Modified = r.Created, RasterDpi = 300,
        };
        using var doc = SKDocument.CreatePdf(to, meta);
        using var logoImage = logo is null ? null : SKImage.FromBitmap(logo);
        var p = new Painter(doc, r, logoImage, logo is not null && Branding.NeedsDarkBack(logo), total);
        p.Cover();
        p.Summary();
        p.Overview();
        p.Map();
        p.Inventory();
        p.Findings();
        p.Recommendations();
        p.Closing();
        p.End();
        doc.Close();
        return p.Pages;
    }

    private static readonly string[] Levels = { "critical", "high", "medium", "low", "info" };
    private static string LevelName(string s) => s.Length == 0 ? "" : char.ToUpperInvariant(s[0]) + s[1..];
    private static SKColor LevelColor(string s) => SKColor.Parse("#" + (ReportWriters.Tone(s).Text is { Length: > 0 } t ? t : "5F6773"));
    private static SKColor LevelFill(string s) => SKColor.Parse("#" + (ReportWriters.Tone(s).Fill is { Length: > 0 } t ? t : "EEF0F3"));

    private sealed class Painter
    {
        private const float M = 36, Top = 74, FootH = 44;
        private static readonly SKColor Ink = new(0x1E, 0x23, 0x2B), Soft = new(0x5A, 0x63, 0x70), Line = new(0xD5, 0xD9, 0xE0), Pale = new(0xF5, 0xF6, 0xF8);

        private readonly SKDocument _doc;
        private readonly ClientReport _r;
        private readonly SKImage? _logo;
        private readonly bool _logoOnDark;
        private readonly int _total;
        private readonly SKTypeface _reg, _bold;
        private readonly SKColor _brand, _onBrand, _brandInk;
        private readonly string _company;
        private SKCanvas _c = null!;
        private bool _open;
        private float _y, _w = 595, _h = 842;
        private string _section = "";
        public int Pages { get; private set; }

        public Painter(SKDocument doc, ClientReport r, SKImage? logo, bool logoOnDark, int total)
        {
            _doc = doc; _r = r; _logo = logo; _logoOnDark = logoOnDark; _total = total;
            _reg = SKTypeface.FromFamilyName("Segoe UI") ?? SKTypeface.Default;
            _bold = SKTypeface.FromFamilyName("Segoe UI", SKFontStyle.Bold) ?? _reg;
            _brand = Branding.Color(r.Brand);
            _onBrand = Branding.TextOn(_brand);
            _brandInk = Branding.Ink(_brand);
            _company = r.Brand.Company.Trim();
        }

        // -------------------------------------------------------------- basics

        private float Width => _w - 2 * M;
        private float Bottom => _h - FootH;
        private SKTypeface Face(bool bold) => bold ? _bold : _reg;

        private void Text(string s, float x, float baseline, float size, SKColor color, bool bold = false, float? fit = null)
        {
            s = Clean(s);
            if (fit is { } w) s = Fit(s, Face(bold), size, w);
            using var f = new SKFont(Face(bold), size) { Subpixel = true, LinearMetrics = true, Hinting = SKFontHinting.None };
            using var p = new SKPaint { Color = color, IsAntialias = true };
            _c.DrawText(s, x, baseline, f, p);
        }

        private void RightText(string s, float right, float baseline, float size, SKColor color, bool bold = false) =>
            Text(s, right - Measure(Face(bold), size, Clean(s)), baseline, size, color, bold);

        private void Box(float x, float y, float w, float h, SKColor color, float radius = 0)
        {
            using var p = new SKPaint { Color = color, IsAntialias = true };
            _c.DrawRoundRect(new SKRect(x, y, x + w, y + h), radius, radius, p);
        }

        private List<string> Lines(string s, float size, float width, bool bold = false) => Wrap(Clean(s), Face(bold), size, width).ToList();

        /// <summary>The logo inside a box, never enlarged beyond it. Returns the width used.</summary>
        private float Logo(float x, float y, float maxW, float maxH, bool alignRight = false)
        {
            if (_logo is null) return 0;
            float pad = _logoOnDark ? maxH * 0.14f : 0;
            float f = Math.Min((maxW - 2 * pad) / _logo.Width, (maxH - 2 * pad) / _logo.Height);
            float w = _logo.Width * f, h = _logo.Height * f;
            if (alignRight) x -= w + 2 * pad;
            // a white logo needs something dark behind it: the brand colour when that is dark enough
            if (_logoOnDark) Box(x, y + (maxH - h) / 2 - pad, w + 2 * pad, h + 2 * pad, _onBrand == SKColors.White ? _brand : Ink, 4);
            using var p = new SKPaint { FilterQuality = SKFilterQuality.High, IsAntialias = true };
            var top = y + (maxH - h) / 2;
            _c.DrawImage(_logo, new SKRect(x + pad, top, x + pad + w, top + h), p);
            return w + 2 * pad;
        }

        private void NewPage(float w = 595, float h = 842)
        {
            End();
            _w = w; _h = h;
            _c = _doc.BeginPage(w, h);
            _open = true;
            Pages++;
            _y = Top;
            // header
            Text(_section, M, 44, 9, Soft, fit: Width - 170);
            if (_logo is not null) Logo(_w - M, 26, 150, 26, alignRight: true);
            else if (_company.Length > 0) RightText(Fit(_company, _bold, 9.5f, 160), _w - M, 44, 9.5f, _brandInk, true);
            Box(M, 57, Width, 1.2f, _brand);
            // footer
            Box(M, _h - 32, Width, 0.6f, Line);
            Text(string.Join("  ·  ", new[] { _company, _r.Client, "Confidential" }.Where(x => x.Length > 0)), M, _h - 19, 7.5f, Soft, fit: Width - 90);
            RightText(_total > 0 ? $"Page {Pages} of {_total}" : $"Page {Pages}", _w - M, _h - 19, 7.5f, Soft);
        }

        public void End() { if (_open) _doc.EndPage(); _open = false; }

        private void Ensure(float h) { if (_y + h > Bottom) NewPage(_w, _h); }

        /// <summary>A chapter starts on a new page.</summary>
        private void Chapter(string title, float w = 595, float h = 842)
        {
            _section = title;
            NewPage(w, h);
            Text(title, M, _y + 20, 21, _brandInk, true, Width);
            _y += 38;
        }

        private void Heading(string t, float keep = 60)
        {
            _y += 8;
            Ensure(keep + 20);
            Text(t, M, _y + 11, 12, Ink, true, Width);
            _y += 20;
        }

        private void Para(string t, float size = 9.5f, SKColor? color = null, bool bold = false, float gap = 6, float indent = 0)
        {
            foreach (var l in Lines(t, size, Width - indent, bold))
            {
                Ensure(size * 1.45f);
                Text(l, M + indent, _y + size, size, color ?? Ink, bold);
                _y += size * 1.45f;
            }
            _y += gap;
        }

        private float Pill(string level, float x, float y)
        {
            var t = LevelName(level);
            float w = Measure(_bold, 7.5f, t) + 12;
            Box(x, y, w, 13, LevelFill(level), 6.5f);
            Text(t, x + 6, y + 9.2f, 7.5f, LevelColor(level), true);
            return w;
        }

        // -------------------------------------------------------------- cover

        public void Cover()
        {
            _c = _doc.BeginPage(_w, _h);
            _open = true;
            Pages++;
            const float L = 54, band = 612;
            float wide = _w - 2 * L;
            if (_logo is not null) Logo(L, 58, 230, 84);
            else if (_company.Length > 0) Text(_company, L, 96, 24, _brandInk, true, wide);

            Box(L, 262, 46, 4, _brand);
            Text("Network and security report", L, 298, 15, Soft);
            float size = 38;
            while (size > 22 && Lines(_r.Client, size, wide, true).Count > 2) size -= 2;
            float y = 312;
            foreach (var l in Lines(_r.Client, size, wide, true).Take(3)) { Text(l, L, y + size, size, Ink, true, wide); y += size * 1.2f; }
            y += 26;
            Text("Network scan of " + ClientReportBuilder.Day(_r.Scan), L, y, 12.5f, Ink);
            Text("Report of " + _r.Created.ToString("d MMMM yyyy", CultureInfo.InvariantCulture), L, y + 19, 12.5f, Ink);

            Box(0, band, _w, _h - band, _brand);
            float by = band + 42;
            if (_company.Length > 0 || _r.Brand.ContactLines().Any())
            {
                Text("Prepared by", L, by, 9.5f, _onBrand);
                by += 21;
                if (_company.Length > 0) { Text(_company, L, by, 15, _onBrand, true, wide); by += 20; }
                foreach (var l in _r.Brand.ContactLines()) { Text(l, L, by, 10.5f, _onBrand, fit: wide); by += 15.5f; }
            }
            Text("Confidential. This report describes weaknesses of the network. Pass it on only to people who need it.", L, _h - 30, 8.5f, _onBrand, fit: wide);
            _w = 595; _h = 842;
        }

        // -------------------------------------------------------------- executive summary

        private static string N(int n, string one, string many) => n == 1 ? "1 " + one : $"{n} {many}";

        public void Summary()
        {
            Chapter("Executive summary");
            var x = _r.Scan.Security;
            int crit = _r.Count("critical"), high = _r.Count("high"), rest = _r.Issues.Count - crit - high;
            var lead = !x.Present ? "This report lists the network and its devices. The scan did not include a security check."
                : crit > 0 ? N(crit, "critical weakness needs", "critical weaknesses need") + " action now." + (high > 0 ? " " + N(high, "more serious one", "more serious ones") + " should follow soon." : "")
                : high > 0 ? "No critical weaknesses were found. " + N(high, "serious weakness", "serious weaknesses") + " should be fixed soon."
                : rest > 0 ? "No critical or serious weaknesses were found. " + N(rest, "point", "points") + " can be improved."
                : _r.MaxRank < 3 ? $"No issues at the level \"{LevelName(Levels[_r.MaxRank])}\" or above were found."
                : "The security check found nothing that needs action.";
            Para(lead, 14, _brandInk, true, 8);

            var infra = _r.Hosts.Count(h => h.Type is "router" or "switch" or "access-point" or "firewall");
            var text = $"On {ClientReportBuilder.Day(_r.Scan)} the network of {_r.Client} was scanned. {N(_r.Hosts.Count, "device", "devices")} answered" +
                       (_r.Subnets.Count > 1 ? $" in {_r.Subnets.Count} subnets" : "") + (infra > 0 ? $", {infra} of them network equipment such as routers, switches and access points" : "") + ".";
            if (_r.Scan.Remote) text += " The list was read from the router over the internet, so devices behind other routers can be missing.";
            Para(text);
            if (_r.Progress.Length > 0) Para(_r.Progress);

            if (x.Present)
            {
                _y += 6;
                ScoreBar(x.Score, x.Grade);
                Tiles();
            }

            var top = _r.Issues.Take(6).ToList();
            if (top.Count > 0)
            {
                Heading("Most important points");
                foreach (var i in top)
                {
                    var lines = Lines(i.Title, 10, Width - 66 - 80, true);
                    float h = Math.Max(20, lines.Count * 13.5f + 7);
                    Ensure(h);
                    Pill(i.Severity, M, _y + 1);
                    float ty = _y;
                    foreach (var l in lines) { Text(l, M + 62, ty + 10.5f, 10, Ink, true); ty += 13.5f; }
                    RightText(i.Affects, M + Width, _y + 10.5f, 9, Soft);
                    _y += h;
                    Box(M, _y - 4, Width, 0.6f, Line);
                    _y += 3;
                }
                Para("Each point is explained under Security findings. What to do, in order of urgency, is under Recommendations.", 9, Soft);
            }
        }

        private void ScoreBar(int score, string grade)
        {
            const float h = 66;
            Ensure(h + 8);
            var level = score >= 80 ? "good" : score >= 60 ? "medium" : "high";       // same limits as in the app
            Box(M, _y, Width, h, Pale, 6);
            Text(score.ToString(), M + 16, _y + 45, 34, LevelColor(level), true);
            float sw = Measure(_bold, 34, score.ToString());
            Text("of 100", M + 21 + sw, _y + 45, 10, Soft);
            float bx = M + 150, bw = Width - 150 - 18, by = _y + 34;
            Text("Security score", bx, _y + 21, 10, Ink, true);
            RightText("Grade " + grade, bx + bw, _y + 21, 10, LevelColor(level), true);
            Box(bx, by, bw, 9, Line, 4.5f);
            Box(bx, by, Math.Max(9, bw * Math.Clamp(score, 0, 100) / 100f), 9, LevelColor(level), 4.5f);
            Text("0", bx, by + 21, 7.5f, Soft);
            RightText("100, nothing found", bx + bw, by + 21, 7.5f, Soft);
            _y += h + 8;
        }

        private void Tiles()
        {
            var levels = Levels.Take(_r.MaxRank + 1).ToList();
            const float h = 50, gap = 8;
            Ensure(h + 26);
            float w = (Width - gap * (levels.Count - 1)) / levels.Count, x = M;
            foreach (var l in levels)
            {
                int n = _r.Count(l);
                Box(x, _y, w, h, n > 0 ? LevelFill(l) : Pale, 6);
                Text(n.ToString(), x + 12, _y + 26, 20, n > 0 ? LevelColor(l) : Soft, true);
                Text(l == "info" ? "For information" : LevelName(l), x + 12, _y + 41, 9, n > 0 ? LevelColor(l) : Soft);
                x += w + gap;
            }
            _y += h + 6;
            Para("The same issue on several devices counts once." + (_r.MaxRank < 3 ? $" Issues below \"{LevelName(Levels[_r.MaxRank])}\" are not listed." : ""), 8.5f, Soft);
        }

        // -------------------------------------------------------------- network overview

        public void Overview()
        {
            var s = _r.Scan;
            Chapter("Network overview");
            var dhcp = s.DhcpServers.Select(d => d.Server).Where(d => d.Length > 0).Distinct().ToList();
            var facts = new List<(string, string)>
            {
                ("Internet provider", s.PublicOrg), ("Public IP address", s.PublicIp), ("Router (gateway)", string.Join(", ", s.Gateways)),
                ("DNS servers", string.Join(", ", s.Dns)), ("DHCP servers", string.Join(", ", dhcp)), ("Windows domain", s.AdDomain),
            }.Where(f => f.Item2.Trim().Length > 0).ToList();
            foreach (var (k, v) in facts)
            {
                var lines = Lines(v, 9.5f, Width - 140);
                Ensure(lines.Count * 13.5f + 5);
                Text(k, M, _y + 10, 9.5f, Soft);
                foreach (var l in lines) { Text(l, M + 140, _y + 10, 9.5f, Ink); _y += 13.5f; }
                Box(M, _y + 1.5f, Width, 0.5f, Line);
                _y += 5;
            }

            var types = _r.Hosts.GroupBy(TypeName).Select(g => (Name: g.Key, N: g.Count())).OrderByDescending(g => g.N).ThenBy(g => g.Name).ToList();
            if (types.Count > 0)
            {
                Heading("Devices by type");
                float max = types[0].N;
                foreach (var (name, n) in types)
                {
                    Ensure(16);
                    Text(name, M, _y + 10, 9.5f, Ink, fit: 165);
                    Box(M + 175, _y + 2, Math.Max(3, (Width - 175 - 34) * n / max), 9.5f, _brand, 2);
                    RightText(n.ToString(), M + Width, _y + 10, 9.5f, Ink, true);
                    _y += 16;
                }
            }

            if (_r.Subnets.Count > 1)
                Table("Subnets", new[] { ("Subnet", 2f), ("Devices", 1f) }, _r.Subnets.Select(n => new[] { n.Net, n.Devices.ToString() }));
            if (s.Vlans.Count > 0)
                Table("VLANs seen", new[] { ("VLAN", 1f), ("Name", 3f) },
                    s.Vlans.Values.OrderBy(v => int.TryParse(v.Id, out var n) ? n : 9999).Select(v => new[] { v.Id, v.Names.Length > 0 ? v.Names : "name not seen" }));
        }

        public void Map()
        {
            if (_r.Map is not { } m) return;
            bool wide = ClientReportBuilder.Fit(m.MapSize, ClientReportBuilder.Landscape) >= ClientReportBuilder.Fit(m.MapSize, ClientReportBuilder.Portrait);
            if (wide) Chapter("Network map", 842, 595); else Chapter("Network map");
            if (m.Simplified) Para("Network equipment only, with the number of devices connected to each. All devices are in the inventory.", 9, Soft, gap: 2);
            float ls = Math.Min(0.8f, Width / (float)m.LegendSize.Width), lh = (float)m.LegendSize.Height * ls;
            float room = Bottom - lh - 10 - _y;
            float f = (float)Math.Min(1, Math.Min(Width / m.MapSize.Width, room / m.MapSize.Height));
            Picture(m.Map, M + (Width - (float)m.MapSize.Width * f) / 2, _y, f);
            Picture(m.Legend, M, Bottom - lh, ls);
            _w = 595; _h = 842;
        }

        private void Picture(SKPicture pic, float x, float y, float scale)
        {
            _c.Save();
            _c.Translate(x, y);
            _c.Scale(scale);
            _c.DrawPicture(pic);
            _c.Restore();
        }

        // -------------------------------------------------------------- inventory

        private static string TypeName(HostInfo h) => h.TypeLabel.Length > 0 && h.TypeLabel != "Unknown" ? h.TypeLabel : "Not identified";

        public void Inventory()
        {
            Chapter("Device inventory");
            Para($"{N(_r.Hosts.Count, "device", "devices")} answered during the scan. Devices that were switched off are missing. {_r.LeftOut}".TrimEnd(), 9.5f, Soft, gap: 2);
            var cols = new[] { ("Name", 1.5f), ("IP address", 0.95f), ("Manufacturer / model", 1.75f), ("MAC address", 1.2f), ("System", 1.15f) };
            foreach (var g in _r.Hosts.GroupBy(TypeName).OrderBy(g => g.Key == "Not identified" ? 1 : 0).ThenBy(g => TypeOrder(g.First().Type)).ThenBy(g => g.Key))
                Table($"{g.Key} ({g.Count()})", cols, g.Select(h => new[] { h.Name.Length > 0 ? h.Name : "–", h.Ip, h.VendorModel, h.Mac.ToUpperInvariant(), h.Os }));
        }

        private static int TypeOrder(string t) => t switch
        {
            "router" or "firewall" => 0, "switch" => 1, "access-point" => 2, "domain-controller" => 3, "windows-server" or "server" => 4, "hypervisor" => 5, "nas" => 6,
            "bmc/oob" => 7, "windows" or "workstation" or "apple-mac" or "mac" => 8, "linux" => 9, "printer" => 10, "voip" => 11, "camera/nvr" => 12, _ => 13,
        };

        private void Table(string title, (string Name, float Weight)[] cols, IEnumerable<string[]> rows)
        {
            const float fs = 8.3f, lh = 11, pad = 4;
            Heading(title, 40);
            float sum = cols.Sum(c => c.Weight);
            var ws = cols.Select(c => c.Weight / sum * Width).ToArray();
            void Head()
            {
                float x = M;
                for (int i = 0; i < cols.Length; i++) { Text(cols[i].Name, x + pad, _y + 9, 8, Soft, true); x += ws[i]; }
                _y += 14;
                Box(M, _y, Width, 0.9f, _brand);
                _y += 1;
            }
            Head();
            foreach (var row in rows)
            {
                var cells = row.Select((c, i) => Lines(c, fs, ws[i] - 2 * pad)).ToList();
                float h = cells.Max(c => c.Count) * lh + 5;
                if (_y + h > Bottom) { NewPage(_w, _h); Head(); }
                float x = M;
                for (int i = 0; i < cells.Count; i++)
                {
                    for (int k = 0; k < cells[i].Count; k++) Text(cells[i][k], x + pad, _y + 2 + fs + k * lh, fs, Ink, i == 0);
                    x += ws[i];
                }
                _y += h;
                Box(M, _y - 0.5f, Width, 0.5f, Line);
            }
            _y += 6;
        }

        // -------------------------------------------------------------- findings

        private static string Meaning(string level) => level switch
        {
            "critical" => "Can be misused right away, without special knowledge.",
            "high" => "A known way into the network or to its data. Fix soon.",
            "medium" => "Makes an attack easier or its damage bigger. Plan the fix.",
            "low" => "Small improvements that reduce the exposed surface.",
            _ => "Good to know, no action needed.",
        };

        public void Findings()
        {
            Chapter("Security findings");
            if (!_r.Scan.Security.Present)
            {
                Para(_r.Scan.Remote ? "The devices were read from the router over the internet, so their security was not checked."
                                    : "The scan was made without the security check, so there is no score" + (_r.Issues.Count > 0 ? ". The points below were noticed during the scan." : "."), color: Soft);
                if (_r.Issues.Count == 0) return;
            }
            else if (_r.Issues.Count == 0) { Para($"No issues at the level \"{LevelName(Levels[_r.MaxRank])}\" or above were found."); return; }
            foreach (var g in _r.Issues.GroupBy(i => i.Severity))
            {
                Heading(g.Key == "info" ? "For information" : LevelName(g.Key), Math.Min(24 + Layout(g.First()).Height, Bottom - Top - 40));   // never alone at the end of a page
                _y -= 4;
                Para(Meaning(g.Key), 9, Soft, gap: 5);
                foreach (var i in g) Issue(i);
            }
        }

        private const int MaxDevices = 30;

        private const float IssueIndent = 34, IssueLabel = 72, IssueSize = 9, IssueLine = 12.4f;

        private (List<string> Title, List<(string Name, List<string> Text)> Rows, float Height) Layout(ClientIssue i)
        {
            float inner = Width - IssueIndent;
            var title = Lines(i.Title, 10.5f, inner - 8, true);
            var rows = new List<(string Name, List<string> Text)>();
            void Row(string n, string v) { if (v.Trim().Length > 0) rows.Add((n, Lines(v, IssueSize, inner - IssueLabel - 4))); }
            Row("Affected", i.Devices.Count == 0 ? "The network as a whole" : string.Join(", ", i.Devices.Take(MaxDevices)) + (i.Devices.Count > MaxDevices ? $" and {i.Devices.Count - MaxDevices} more" : ""));
            Row("Why it matters", i.Why);
            Row("Seen", i.Evidence);
            Row("What to do", i.Action);
            return (title, rows, title.Count * 14.5f + rows.Sum(r => r.Text.Count * IssueLine + 3) + 12);
        }

        private void Issue(ClientIssue i)
        {
            const float indent = IssueIndent, lab = IssueLabel, fs = IssueSize, lh = IssueLine;
            var (title, rows, h) = Layout(i);
            Ensure(Math.Min(h, Bottom - Top));          // whole when it fits on a page
            Number(i, _y);
            foreach (var l in title) { Text(l, M + indent, _y + 11.5f, 10.5f, Ink, true); _y += 14.5f; }
            _y += 2;
            foreach (var (name, lines) in rows)
            {
                for (int k = 0; k < lines.Count; k++)
                {
                    Ensure(lh);
                    if (k == 0) Text(name, M + indent, _y + fs, 8, Soft);
                    Text(lines[k], M + indent + lab, _y + fs, fs, Ink, name == "What to do");
                    _y += lh;
                }
                _y += 3;
            }
            Box(M, _y + 1, Width, 0.6f, Line);
            _y += 8;
        }

        /// <summary>The issue number, the same in findings and recommendations.</summary>
        private void Number(ClientIssue i, float y)
        {
            var t = i.Number.ToString();
            Box(M, y, 24, 16, LevelFill(i.Severity), 4);
            Text(t, M + 12 - Measure(_bold, 9, t) / 2, y + 11.3f, 9, LevelColor(i.Severity), true);
        }

        // -------------------------------------------------------------- recommendations

        public void Recommendations()
        {
            var todo = _r.Issues.Where(i => i.Severity != "info").ToList();
            if (todo.Count > 0 || _r.Notes.Length > 0) Chapter("Recommendations"); else { _section = "Contact"; return; }
            if (todo.Count > 0)
            {
                Para("The steps in order of urgency. The numbers are those of the security findings.", color: Soft, gap: 2);
                Group("Now", todo.Where(i => i.Severity == "critical"));
                Group("Soon, within the next weeks", todo.Where(i => i.Severity == "high"));
                Group("Plan for the next months", todo.Where(i => i.Severity == "medium"));
                Group("When there is an opportunity", todo.Where(i => i.Severity == "low"));
                Para("After the changes, a new scan shows which points are solved.", gap: 4);
            }
            if (_r.Notes.Length > 0)
            {
                Heading("Work already done");
                foreach (var n in _r.Notes.Replace("\r", "").Split("\n\n", StringSplitOptions.RemoveEmptyEntries)) Para(n.Trim());
            }
        }

        private void Group(string title, IEnumerable<ClientIssue> items)
        {
            var list = items.ToList();
            if (list.Count == 0) return;
            Heading(title, 50);
            const float indent = 34;
            foreach (var i in list)
            {
                var action = Lines(i.Action, 10, Width - indent - 90, true);
                var solves = Lines(i.Title, 8.5f, Width - indent - 90);
                var steps = _r.TechnicalSteps && i.Fix.Length > 0 ? Lines(i.Fix, 8, Width - indent - 10) : new List<string>();
                float h = action.Count * 13.5f + solves.Count * 11.5f + 8;
                Ensure(h + (steps.Count > 0 ? 24 : 0));
                Number(i, _y);
                RightText(i.Affects, M + Width, _y + 10.5f, 9, Soft);
                foreach (var l in action) { Text(l, M + indent, _y + 10.5f, 10, Ink, true); _y += 13.5f; }
                foreach (var l in solves) { Text(l, M + indent, _y + 9, 8.5f, Soft); _y += 11.5f; }
                if (steps.Count > 0) _y += 3;
                foreach (var l in steps) { Ensure(11); Text(l, M + indent + 8, _y + 8, 8, Ink); _y += 11; }
                _y += 4;
                Box(M, _y, Width, 0.6f, Line);
                _y += 6;
            }
        }

        // -------------------------------------------------------------- last block

        public void Closing()
        {
            var contact = _r.Brand.ContactLines().ToList();
            Heading("About this report", 70);
            Para($"It shows the network as it was during the scan on {ClientReportBuilder.Day(_r.Scan)}. The scan looks at the network from the inside and checks for known weak points. " +
                 "It does not replace a penetration test and can't prove that a network is secure.", 9, Soft);
            if (_company.Length == 0 && contact.Count == 0) return;
            float h = 40 + (contact.Count + (_company.Length > 0 ? 1 : 0)) * 14.5f;
            Ensure(h + 6);
            _y += 6;
            Box(M, _y, Width, h, Pale, 6);
            Box(M, _y, 4, h, _brand);
            float y = _y + 21;
            Text("Questions about this report?", M + 18, y, 10.5f, Ink, true);
            y += 17;
            if (_company.Length > 0) { Text(_company, M + 18, y, 9.5f, Ink, true, Width - 220); y += 14.5f; }
            foreach (var l in contact) { Text(l, M + 18, y, 9.5f, Ink, fit: Width - 220); y += 14.5f; }
            Logo(M + Width - 16, _y + 14, 160, Math.Min(56, h - 28), alignRight: true);
            _y += h;
        }
    }
}
