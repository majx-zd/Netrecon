using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security;
using System.Text;
using NetReconDesk.Models;
using SkiaSharp;

namespace NetReconDesk.Services;

/// <summary>Writes a <see cref="Report"/> as PDF, Excel (.xlsx), Word (.docx) or plain text. No extra libraries:
/// PDF via SkiaSharp (ships with Avalonia), the Office files are written as Open XML zip packages.</summary>
public static class ReportWriters
{
    public static readonly string[] Formats = { "pdf", "xlsx", "docx", "txt" };

    public static void Write(Report r, string path)
    {
        switch (Path.GetExtension(path).ToLowerInvariant())
        {
            case ".pdf": Pdf.Write(r, path); break;
            case ".xlsx": Xlsx.Write(r, path); break;
            case ".docx": Docx.Write(r, path); break;
            default: File.WriteAllText(path, Txt.Build(r), new UTF8Encoding(true)); break;
        }
    }

    // colours per tone: (fill, text) as RRGGBB
    internal static (string Fill, string Text) Tone(string tone) => tone switch
    {
        "critical" => ("F8D7DA", "B71C1C"),
        "high" or "new" => ("FDE2CC", "C2410C"),
        "medium" or "open" => ("FFF3C4", "7A5B00"),
        "low" => ("DCEBFB", "1D5FA8"),
        "info" => ("EEF0F3", "5F6773"),
        "good" or "fixed" => ("DDF3E2", "1E7B34"),
        "device not seen" => ("EEF0F3", "5F6773"),
        _ => ("", ""),
    };

    internal static string StatusText(string s) => s switch
    {
        "fixed" => "FIXED", "open" => "STILL OPEN", "new" => "NEW", "device not seen" => "DEVICE NOT SEEN", _ => s.ToUpperInvariant(),
    };

    internal static string FileStamp(Report r) => r.Created.ToString("yyyy-MM-dd HH:mm");

    // ====================================================================== TXT

    public static class Txt
    {
        private const int W = 110;

        public static string Build(Report r)
        {
            var sb = new StringBuilder();
            sb.AppendLine(r.Title);
            sb.AppendLine(new string('=', Math.Min(W, r.Title.Length)));
            foreach (var l in Wrap(r.Subtitle, W)) sb.AppendLine(l);
            foreach (var s in r.Sections)
            {
                sb.AppendLine().AppendLine();
                sb.AppendLine(s.Heading.ToUpperInvariant());
                sb.AppendLine(new string('-', Math.Min(W, s.Heading.Length)));
                foreach (var b in s.Blocks) Block(sb, b);
            }
            sb.AppendLine().AppendLine("-- end of report --");
            return sb.ToString();
        }

        private static void Block(StringBuilder sb, ReportBlock b)
        {
            switch (b)
            {
                case RText t:
                    sb.AppendLine();
                    if (t.Style == TextStyle.Subheading) { sb.AppendLine(t.Text); sb.AppendLine(new string('~', Math.Min(W, t.Text.Length))); break; }
                    var pre = t.Style == TextStyle.Bad ? "! " : t.Style == TextStyle.Good ? "OK " : "";
                    foreach (var l in Wrap(pre + t.Text, W)) sb.AppendLine(l);
                    break;
                case RKeyValues kv:
                    sb.AppendLine();
                    int kw = Math.Min(46, kv.Items.Select(i => i.Key.Length).DefaultIfEmpty(0).Max());
                    foreach (var (k, v) in kv.Items)
                    {
                        var lines = Wrap(v, W - kw - 3).ToList();
                        sb.AppendLine(k.PadRight(kw) + " : " + lines[0]);
                        foreach (var l in lines.Skip(1)) sb.AppendLine(new string(' ', kw + 3) + l);
                    }
                    break;
                case RStats st:
                    sb.AppendLine();
                    sb.AppendLine(string.Join("   ", st.Items.Select(i => $"{i.Label}: {i.Value}")));
                    break;
                case RTable t: Table(sb, t); break;
                case RFindings f: Findings(sb, f); break;
            }
        }

        private static void Table(StringBuilder sb, RTable t)
        {
            sb.AppendLine();
            if (t.Title.Length > 0) { sb.AppendLine(t.Title); sb.AppendLine(new string('~', Math.Min(W, t.Title.Length))); }
            if (t.Rows.Count == 0) { sb.AppendLine(t.Empty); return; }
            int n = t.Columns.Length;
            var natural = new int[n];
            for (int i = 0; i < n; i++)
                natural[i] = Math.Max(t.Columns[i].Name.Length, t.Rows.Select(r => i < r.Cells.Length ? (r.Cells[i] ?? "").Length : 0).DefaultIfEmpty(0).Max());
            int avail = W - 2 * (n - 1);
            var widths = natural.Select(x => Math.Max(3, x)).ToArray();
            // narrowest a column may get: its longest word (so MACs / IPs don't break), at most 18
            var minW = new int[n];
            for (int i = 0; i < n; i++)
                minW[i] = Math.Min(Math.Min(18, natural[i]), Math.Max(4, t.Rows.Select(r => i < r.Cells.Length ? r.Cells[i] ?? "" : "")
                    .Append(t.Columns[i].Name).SelectMany(c => c.Split(' ')).Select(w => w.Length).DefaultIfEmpty(0).Max()));
            while (widths.Sum() > avail)
            {
                // shrink the column that is widest for its weight
                int pick = -1; double worst = 0;
                for (int i = 0; i < n; i++)
                {
                    if (widths[i] <= minW[i]) continue;
                    var ratio = widths[i] / Math.Max(0.1, t.Columns[i].Weight);
                    if (ratio > worst) { worst = ratio; pick = i; }
                }
                if (pick < 0) break;
                widths[pick]--;
            }
            void Line(string[] cells)
            {
                var wrapped = Enumerable.Range(0, n).Select(i => Wrap(i < cells.Length ? cells[i] ?? "" : "", widths[i]).ToList()).ToList();
                int h = wrapped.Max(w => w.Count);
                for (int k = 0; k < h; k++)
                    sb.AppendLine(string.Join("  ", Enumerable.Range(0, n).Select(i => (k < wrapped[i].Count ? wrapped[i][k] : "").PadRight(widths[i]))).TrimEnd());
            }
            Line(t.Columns.Select(c => c.Name.ToUpperInvariant()).ToArray());
            sb.AppendLine(string.Join("  ", widths.Select(x => new string('-', x))));
            foreach (var r in t.Rows) Line(r.Cells);
        }

        private static void Findings(StringBuilder sb, RFindings f)
        {
            sb.AppendLine();
            if (f.Title.Length > 0) { sb.AppendLine(f.Title); sb.AppendLine(new string('~', Math.Min(W, f.Title.Length))); }
            if (f.Items.Count == 0) { sb.AppendLine(f.Empty); return; }
            int n = 0;
            foreach (var i in f.Items)
            {
                n++;
                var head = $"{n}. [{i.Severity.ToUpperInvariant()}]" + (i.Status.Length > 0 ? $" [{StatusText(i.Status)}]" : "") + " " + i.Title;
                foreach (var l in Wrap(head, W)) sb.AppendLine(l);
                void Field(string name, string v)
                {
                    if (string.IsNullOrWhiteSpace(v)) return;
                    var lines = Wrap(v, W - 15).ToList();
                    sb.AppendLine("     " + (name + ":").PadRight(10) + lines[0]);
                    foreach (var l in lines.Skip(1)) sb.AppendLine(new string(' ', 15) + l);
                }
                Field("Where", i.Device);
                Field("Seen", i.Evidence);
                Field("Why", i.Why);
                Field("Fix", i.Fix);
                sb.AppendLine();
            }
        }

        public static IEnumerable<string> Wrap(string s, int w)
        {
            var any = false;
            foreach (var para in (s ?? "").Replace("\r", "").Split('\n'))
            {
                var line = new StringBuilder();
                foreach (var word0 in para.Split(' '))
                {
                    var word = word0;
                    while (word.Length > w) // very long tokens (URLs, port lists without spaces)
                    {
                        if (line.Length > 0) { yield return line.ToString(); line.Clear(); }
                        yield return word[..w]; any = true;
                        word = word[w..];
                    }
                    if (line.Length == 0) line.Append(word);
                    else if (line.Length + 1 + word.Length <= w) line.Append(' ').Append(word);
                    else { yield return line.ToString(); any = true; line.Clear().Append(word); }
                }
                yield return line.ToString(); any = true;
            }
            if (!any) yield return "";
        }
    }

    // ====================================================================== PDF

    public static class Pdf
    {
        private const float M = 36;

        public static int Write(Report r, string path)
        {
            using var fs = File.Create(path);
            var meta = new SKDocumentPdfMetadata
            {
                Title = r.Title, Subject = r.Subtitle, Creator = "NetRecon", Producer = "NetRecon",
                Creation = DateTime.Now, Modified = DateTime.Now, RasterDpi = 300,
            };
            using var doc = SKDocument.CreatePdf(fs, meta);
            var w = new Writer(doc, r.Title, FileStamp(r), r.Landscape);
            w.NewPage();
            w.Title(r.Title);
            w.Para(r.Subtitle, 9, Writer.Muted);
            foreach (var s in r.Sections)
            {
                w.Heading(s.Heading);
                foreach (var b in s.Blocks)
                    switch (b)
                    {
                        case RText t when t.Style == TextStyle.Subheading: w.Sub(t.Text); break;
                        case RText t:
                            w.Para(t.Text, 9, t.Style switch { TextStyle.Muted => Writer.Muted, TextStyle.Bad => Writer.Err, TextStyle.Good => Writer.Ok, _ => Writer.Text }, t.Style == TextStyle.Bold);
                            w.Gap(3);
                            break;
                        case RKeyValues kv: w.KeyValues(kv.Items); break;
                        case RStats st: w.Stats(st.Items); break;
                        case RTable t: w.Table(t); break;
                        case RFindings f: w.Findings(f); break;
                    }
            }
            w.Finish();
            doc.Close();
            return w.Pages;
        }

        internal sealed class Writer
        {
            public static readonly SKColor Text = new(0x1E, 0x23, 0x2B), Muted = new(0x60, 0x68, 0x75), Accent = new(0xE0, 0x6C, 0x00),
                Err = new(0xC6, 0x28, 0x28), Ok = new(0x2E, 0x7D, 0x32), Rule = new(0xD5, 0xD9, 0xE0), Zebra = new(0xF5, 0xF6, 0xF8), Card = new(0xF7, 0xF8, 0xFA);

            private readonly SKDocument _doc;
            private readonly string _title, _stamp;
            private readonly float PageW, PageH;   // A4, points
            private SKCanvas? _c;
            private float _y;
            public int Pages { get; private set; }
            private readonly SKTypeface _reg, _bold;

            public Writer(SKDocument doc, string title, string stamp, bool landscape)
            {
                (PageW, PageH) = landscape ? (842f, 595f) : (595f, 842f);
                _doc = doc; _title = title; _stamp = stamp;
                _reg = SKTypeface.FromFamilyName("Segoe UI") ?? SKTypeface.Default;
                _bold = SKTypeface.FromFamilyName("Segoe UI", SKFontStyle.Bold) ?? _reg;
            }

            private static SKColor Hex(string h) => SKColor.Parse("#" + h);

            public void NewPage()
            {
                EndPage();
                _c = _doc.BeginPage(PageW, PageH);
                Pages++;
                _y = M;
                using var p = Paint(Muted);
                using var rp = Paint(Rule);
                _c.DrawRect(M, PageH - 28, PageW - 2 * M, 0.6f, rp);
                var left = Clean($"NetRecon · {_title}");
                _c.DrawText(Fit(left, _reg, 7.5f, PageW - 2 * M - 120), M, PageH - 17, Font(7.5f, false), p);
                var pg = $"{_stamp}   ·   page {Pages}";
                _c.DrawText(pg, PageW - M - Measure(_reg, 7.5f, pg), PageH - 17, Font(7.5f, false), p);
            }

            private void EndPage() { if (_c is null) return; _doc.EndPage(); _c = null; }
            public void Finish() => EndPage();

            private float Bottom => PageH - M - 6;
            private void Ensure(float h) { if (_c is null || _y + h > Bottom) NewPage(); }

            private SKFont Font(float size, bool bold) => new(bold ? _bold : _reg, size) { Subpixel = true, LinearMetrics = true, Hinting = SKFontHinting.None };
            private static SKPaint Paint(SKColor c) => new() { Color = c, IsAntialias = true };

            public void Title(string t)
            {
                Ensure(32);
                using var p = Paint(Text);
                using var f = Font(18, true);
                foreach (var line in Wrap(Clean(t), _bold, 18, PageW - 2 * M))
                {
                    _c!.DrawText(line, M, _y + 17, f, p);
                    _y += 22;
                }
                using var a = Paint(Accent);
                _c!.DrawRect(M, _y + 1, 44, 2.5f, a);
                _y += 10;
            }

            public void Heading(string t)
            {
                if (_y > M + 1) _y += 14;
                Ensure(60);
                using var f = Font(13.5f, true);
                using var p = Paint(Text);
                _c!.DrawText(Clean(t), M, _y + 13, f, p);
                using var a = Paint(Accent);
                _c.DrawRect(M, _y + 18, PageW - 2 * M, 1.2f, a);
                _y += 26;
            }

            public void Sub(string t)
            {
                _y += 6;
                Ensure(90);   // keep the sub-heading with the first rows / card below it
                using var f = Font(10.5f, true);
                using var p = Paint(Text);
                _c!.DrawText(Clean(t), M, _y + 10, f, p);
                _y += 16;
            }

            public void Para(string t, float size, SKColor color, bool bold = false, float indent = 0)
            {
                using var f = Font(size, bold);
                using var p = Paint(color);
                foreach (var line in Wrap(Clean(t), bold ? _bold : _reg, size, PageW - 2 * M - indent))
                {
                    Ensure(size + 3.5f);
                    _c!.DrawText(line, M + indent, _y + size, f, p);
                    _y += size + 3.5f;
                }
            }

            public void Gap(float h) => _y += h;

            public void KeyValues(List<(string Key, string Value)> items)
            {
                if (items.Count == 0) return;
                _y += 2;
                const float fs = 9, kw = 170;
                using var kf = Font(fs, true);
                using var vf = Font(fs, false);
                using var kp = Paint(Muted);
                using var vp = Paint(Text);
                foreach (var (k, v) in items)
                {
                    var lines = Wrap(Clean(v), _reg, fs, PageW - 2 * M - kw).ToList();
                    Ensure(fs + 4);
                    _c!.DrawText(Fit(Clean(k), _bold, fs, kw - 8), M, _y + fs, kf, kp);
                    foreach (var l in lines)
                    {
                        Ensure(fs + 4);
                        _c!.DrawText(l, M + kw, _y + fs, vf, vp);
                        _y += fs + 4;
                    }
                }
                _y += 4;
            }

            public void Stats(List<(string Label, string Value, string Severity)> items)
            {
                if (items.Count == 0) return;
                const float h = 46, gap = 6;
                Ensure(h + 8);
                float w = (PageW - 2 * M - gap * (items.Count - 1)) / items.Count;
                float x = M;
                using var lf = Font(7.5f, true);
                using var vf = Font(18, true);
                foreach (var (label, value, sev) in items)
                {
                    var (fill, text) = Tone(sev);
                    using var bg = Paint(fill.Length > 0 ? Hex(fill) : Card);
                    _c!.DrawRoundRect(new SKRect(x, _y, x + w, _y + h), 5, 5, bg);
                    using var lp = Paint(text.Length > 0 ? Hex(text) : Muted);
                    using var vp = Paint(text.Length > 0 ? Hex(text) : Text);
                    _c.DrawText(Fit(label.ToUpperInvariant(), _bold, 7.5f, w - 12), x + 8, _y + 13, lf, lp);
                    _c.DrawText(Fit(Clean(value), _bold, 18, w - 12), x + 8, _y + 37, vf, vp);
                    x += w + gap;
                }
                _y += h + 10;
            }

            public void Table(RTable t)
            {
                if (t.Title.Length > 0) Sub(t.Title);
                if (t.Rows.Count == 0) { Para(t.Empty, 8.5f, Muted); _y += 2; return; }
                var cols = t.Columns;
                float total = cols.Sum(c => c.Weight), width = PageW - 2 * M;
                var xs = new float[cols.Length];
                var ws = new float[cols.Length];
                float x = M;
                for (int i = 0; i < cols.Length; i++) { xs[i] = x; ws[i] = cols[i].Weight / total * width; x += ws[i]; }
                const float fs = 7.6f, lh = 9.6f, pad = 3;
                using var hf = Font(fs, true);
                using var bf = Font(fs, false);
                using var hp = Paint(Muted);
                using var zp = Paint(Zebra);
                using var rp = new SKPaint { Color = Rule, StrokeWidth = 0.6f, IsAntialias = true };
                void Header()
                {
                    var hl = cols.Select((c, i) => Wrap(c.Name.ToUpperInvariant(), _bold, fs, ws[i] - 2 * pad).ToList()).ToList();
                    float hh = hl.Max(l => l.Count) * lh + 2 * pad;
                    Ensure(hh + lh * 2 + 2 * pad);
                    for (int i = 0; i < cols.Length; i++)
                        for (int k = 0; k < hl[i].Count; k++) _c!.DrawText(hl[i][k], xs[i] + pad, _y + pad + fs + k * lh, hf, hp);
                    _y += hh;
                    _c!.DrawLine(M, _y - 1, M + width, _y - 1, rp);
                }
                Header();
                int r = 0;
                foreach (var row in t.Rows)
                {
                    var cells = cols.Select((c, i) => Wrap(Clean(i < row.Cells.Length ? row.Cells[i] ?? "" : ""), _reg, fs, ws[i] - 2 * pad).ToList()).ToList();
                    float rh = Math.Max(1, cells.Max(l => l.Count)) * lh + 2 * pad;
                    if (rh > Bottom - M - 30) rh = Bottom - M - 30; // a single giant row: clip
                    if (_y + rh > Bottom) { NewPage(); Header(); }
                    var (fill, text) = Tone(row.Tone);
                    if (fill.Length > 0) { using var tp = Paint(Hex(fill).WithAlpha(110)); _c!.DrawRect(M, _y, width, rh, tp); }
                    else if (r % 2 == 1) _c!.DrawRect(M, _y, width, rh, zp);
                    r++;
                    for (int i = 0; i < cols.Length; i++)
                    {
                        bool sevCol = cols[i].IsSeverity;
                        var (_, ct) = sevCol ? Tone(row.Tone) : ("", "");
                        using var cp = Paint(ct.Length > 0 ? Hex(ct) : Text);
                        using var cf = Font(fs, sevCol);
                        int maxLines = (int)((rh - 2 * pad) / lh);
                        for (int k = 0; k < cells[i].Count && k < maxLines; k++) _c!.DrawText(cells[i][k], xs[i] + pad, _y + pad + fs + k * lh, cf, cp);
                    }
                    _y += rh;
                    _c!.DrawLine(M, _y, M + width, _y, rp);
                }
                _y += 6;
            }

            public void Findings(RFindings f)
            {
                if (f.Title.Length > 0) Sub(f.Title);
                if (f.Items.Count == 0) { Para(f.Empty, 8.5f, Muted); _y += 2; return; }
                const float fs = 8.2f, lh = 10.6f, pad = 7, lab = 44;
                float width = PageW - 2 * M, inner = width - 2 * pad - 6;
                foreach (var i in f.Items)
                {
                    var title = Wrap(Clean(i.Title), _bold, 9.5f, inner - 120).ToList();
                    var fields = new List<(string, List<string>)>();
                    void Add(string n, string v) { if (!string.IsNullOrWhiteSpace(v)) fields.Add((n, Wrap(Clean(v), _reg, fs, inner - lab).ToList())); }
                    Add("Where", i.Device); Add("Seen", i.Evidence); Add("Why", i.Why); Add("Fix", i.Fix);
                    float h = pad * 2 + title.Count * 12.5f + 3 + fields.Sum(x => x.Item2.Count * lh + 2);
                    if (h > Bottom - M - 20) h = Bottom - M - 20;
                    Ensure(Math.Min(h, 120) + 6);
                    float top = _y;
                    float avail = Bottom - top;
                    float cardH = Math.Min(h, avail);
                    var (fill, text) = Tone(i.Severity);
                    using var bg = Paint(Card);
                    _c!.DrawRoundRect(new SKRect(M, top, M + width, top + cardH), 4, 4, bg);
                    using var bar = Paint(text.Length > 0 ? Hex(text) : Muted);
                    _c.DrawRect(M, top, 3.5f, cardH, bar);
                    // severity / status pills, right side
                    float px = M + width - pad;
                    void Pill(string label, string tone)
                    {
                        var (pf, pt) = Tone(tone);
                        float tw = Measure(_bold, 7, label) + 10;
                        px -= tw;
                        using var pb = Paint(pf.Length > 0 ? Hex(pf) : Rule);
                        _c!.DrawRoundRect(new SKRect(px, top + pad - 1, px + tw, top + pad + 11), 5.5f, 5.5f, pb);
                        using var pp = Paint(pt.Length > 0 ? Hex(pt) : Text);
                        _c.DrawText(label, px + 5, top + pad + 7.6f, Font(7, true), pp);
                        px -= 4;
                    }
                    Pill(i.Severity.ToUpperInvariant(), i.Severity);
                    if (i.Status.Length > 0) Pill(StatusText(i.Status), i.Status);
                    _y = top + pad;
                    using var tp = Paint(Text);
                    using var tf = Font(9.5f, true);
                    foreach (var l in title) { _c.DrawText(l, M + pad + 4, _y + 9.5f, tf, tp); _y += 12.5f; }
                    _y += 3;
                    using var lf = Font(fs, true);
                    using var vf = Font(fs, false);
                    using var lp = Paint(Muted);
                    foreach (var (name, lines) in fields)
                    {
                        if (_y + lh > Bottom) break;
                        _c.DrawText(name, M + pad + 4, _y + fs, lf, lp);
                        foreach (var l in lines)
                        {
                            if (_y + lh > Bottom) break;
                            using var vp = Paint(name == "Fix" ? new SKColor(0x1E, 0x5E, 0x2E) : Text);
                            _c.DrawText(l, M + pad + 4 + lab, _y + fs, vf, vp);
                            _y += lh;
                        }
                        _y += 2;
                    }
                    _y = top + cardH + 6;
                }
                _y += 2;
            }

            internal static float Measure(SKTypeface tf, float size, string s)
            {
                // unhinted widths, as the PDF prints them; screen hinting rounds them and lines ran over the margin
                using var p = new SKPaint { Typeface = tf, TextSize = size, IsAntialias = true, SubpixelText = true, IsLinearText = true, HintingLevel = SKPaintHinting.NoHinting };
                return p.MeasureText(s);
            }

            internal static string Fit(string s, SKTypeface tf, float size, float w)
            {
                if (Measure(tf, size, s) <= w) return s;
                int lo = 0, hi = s.Length;
                while (lo < hi) { int mid = (lo + hi + 1) / 2; if (Measure(tf, size, s[..mid] + "…") <= w) lo = mid; else hi = mid - 1; }
                return lo == 0 ? "" : s[..lo].TrimEnd() + "…";
            }

            internal static IEnumerable<string> Wrap(string s, SKTypeface tf, float size, float w)
            {
                var any = false;
                foreach (var para in s.Replace("\r", "").Split('\n'))
                {
                    var line = new StringBuilder();
                    foreach (var word0 in para.Split(' '))
                    {
                        var word = word0;
                        // break tokens that are wider than the column (long port lists, URLs)
                        while (Measure(tf, size, word) > w && word.Length > 1)
                        {
                            if (line.Length > 0) { yield return line.ToString(); any = true; line.Clear(); }
                            int k = word.Length - 1;
                            while (k > 1 && Measure(tf, size, word[..k]) > w) k--;
                            yield return word[..k]; any = true;
                            word = word[k..];
                        }
                        var tryLine = line.Length == 0 ? word : line + " " + word;
                        if (line.Length == 0 || Measure(tf, size, tryLine) <= w) { line.Clear().Append(tryLine); continue; }
                        yield return line.ToString(); any = true;
                        line.Clear().Append(word);
                    }
                    yield return line.ToString(); any = true;
                }
                if (!any) yield return "";
            }

            /// <summary>Symbols most PDF fonts don't have.</summary>
            internal static string Clean(string s) => (s ?? "").Replace("✔", "OK").Replace("✖", "x").Replace("▲", "!").Replace("→", "->")
                .Replace("⧉", "").Replace("✕", "x").Replace("▾", "").Replace("−", "-").Replace("\t", " ");
        }
    }

    // ====================================================================== shared Open XML helpers

    private static string X(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s)
        {
            // drop characters XML 1.0 does not allow
            if (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r') continue;
            if (ch is '\uFFFE' or '\uFFFF') continue;
            sb.Append(ch);
        }
        return SecurityElement.Escape(sb.ToString()) ?? "";
    }

    private static void Entry(ZipArchive z, string name, string content)
    {
        var e = z.CreateEntry(name, CompressionLevel.Optimal);
        using var w = new StreamWriter(e.Open(), new UTF8Encoding(false));
        w.Write(content);
    }

    // ====================================================================== DOCX

    public static class Docx
    {
        private const int PageTw = 11906, MarginTw = 1000, BodyTw = PageTw - 2 * MarginTw;   // A4, twips

        public static void Write(Report r, string path)
        {
            using var fs = File.Create(path);
            using var z = new ZipArchive(fs, ZipArchiveMode.Create);
            Entry(z, "[Content_Types].xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">" +
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/>" +
                "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>" +
                "<Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>" +
                "<Override PartName=\"/word/footer1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml\"/>" +
                "<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/></Types>");
            Entry(z, "_rels/.rels",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
                "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>" +
                "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/></Relationships>");
            Entry(z, "docProps/core.xml", Core(r));
            Entry(z, "word/_rels/document.xml.rels",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
                "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>" +
                "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer\" Target=\"footer1.xml\"/></Relationships>");
            Entry(z, "word/styles.xml", Styles());
            Entry(z, "word/footer1.xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:ftr xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">" +
                $"<w:p><w:pPr><w:pStyle w:val=\"Footer\"/></w:pPr><w:r><w:t xml:space=\"preserve\">NetRecon · {X(r.Title)} · {X(FileStamp(r))} · page </w:t></w:r>" +
                "<w:r><w:fldChar w:fldCharType=\"begin\"/></w:r><w:r><w:instrText xml:space=\"preserve\"> PAGE </w:instrText></w:r><w:r><w:fldChar w:fldCharType=\"separate\"/></w:r><w:r><w:t>1</w:t></w:r><w:r><w:fldChar w:fldCharType=\"end\"/></w:r></w:p></w:ftr>");
            Entry(z, "word/document.xml", Document(r));
        }

        private static string Core(Report r)
        {
            var now = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
            return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" " +
                   "xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:dcterms=\"http://purl.org/dc/terms/\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">" +
                   $"<dc:title>{X(r.Title)}</dc:title><dc:creator>NetRecon</dc:creator><dcterms:created xsi:type=\"dcterms:W3CDTF\">{now}</dcterms:created>" +
                   $"<dcterms:modified xsi:type=\"dcterms:W3CDTF\">{now}</dcterms:modified></cp:coreProperties>";
        }

        private static string Styles() =>
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:styles xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">" +
            "<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii=\"Segoe UI\" w:hAnsi=\"Segoe UI\" w:cs=\"Segoe UI\" w:eastAsia=\"Segoe UI\"/><w:sz w:val=\"19\"/><w:szCs w:val=\"19\"/><w:color w:val=\"1E232B\"/><w:lang w:val=\"en-GB\"/></w:rPr></w:rPrDefault>" +
            "<w:pPrDefault><w:pPr><w:spacing w:after=\"80\" w:line=\"264\" w:lineRule=\"auto\"/></w:pPr></w:pPrDefault></w:docDefaults>" +
            "<w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\"><w:name w:val=\"Normal\"/><w:qFormat/></w:style>" +
            "<w:style w:type=\"paragraph\" w:styleId=\"Title\"><w:name w:val=\"Title\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:pBdr><w:bottom w:val=\"single\" w:sz=\"18\" w:space=\"4\" w:color=\"E06C00\"/></w:pBdr><w:spacing w:after=\"120\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"40\"/></w:rPr></w:style>" +
            "<w:style w:type=\"paragraph\" w:styleId=\"Heading1\"><w:name w:val=\"heading 1\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:keepNext/><w:pBdr><w:bottom w:val=\"single\" w:sz=\"8\" w:space=\"2\" w:color=\"E06C00\"/></w:pBdr><w:spacing w:before=\"360\" w:after=\"140\"/><w:outlineLvl w:val=\"0\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"30\"/></w:rPr></w:style>" +
            "<w:style w:type=\"paragraph\" w:styleId=\"Heading2\"><w:name w:val=\"heading 2\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before=\"220\" w:after=\"80\"/><w:outlineLvl w:val=\"1\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"23\"/></w:rPr></w:style>" +
            "<w:style w:type=\"paragraph\" w:styleId=\"Heading3\"><w:name w:val=\"heading 3\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before=\"160\" w:after=\"40\"/><w:outlineLvl w:val=\"2\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"20\"/></w:rPr></w:style>" +
            "<w:style w:type=\"paragraph\" w:styleId=\"Footer\"><w:name w:val=\"footer\"/><w:basedOn w:val=\"Normal\"/><w:rPr><w:color w:val=\"606875\"/><w:sz w:val=\"15\"/></w:rPr></w:style>" +
            "<w:style w:type=\"paragraph\" w:styleId=\"Cell\"><w:name w:val=\"Table cell\"/><w:basedOn w:val=\"Normal\"/><w:pPr><w:spacing w:after=\"0\" w:line=\"240\" w:lineRule=\"auto\"/></w:pPr><w:rPr><w:sz w:val=\"16\"/></w:rPr></w:style>" +
            "<w:style w:type=\"table\" w:default=\"1\" w:styleId=\"TableNormal\"><w:name w:val=\"Normal Table\"/><w:tblPr><w:tblInd w:w=\"0\" w:type=\"dxa\"/><w:tblCellMar><w:top w:w=\"0\" w:type=\"dxa\"/><w:left w:w=\"108\" w:type=\"dxa\"/><w:bottom w:w=\"0\" w:type=\"dxa\"/><w:right w:w=\"108\" w:type=\"dxa\"/></w:tblCellMar></w:tblPr></w:style>" +
            "</w:styles>";

        private static string Run(string text, bool bold = false, string color = "", int size = 0, bool italic = false)
        {
            var rpr = (bold ? "<w:b/>" : "") + (italic ? "<w:i/>" : "") + (color.Length > 0 ? $"<w:color w:val=\"{color}\"/>" : "") + (size > 0 ? $"<w:sz w:val=\"{size}\"/><w:szCs w:val=\"{size}\"/>" : "");
            var sb = new StringBuilder("<w:r>");
            if (rpr.Length > 0) sb.Append("<w:rPr>").Append(rpr).Append("</w:rPr>");
            var lines = (text ?? "").Replace("\r", "").Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                if (i > 0) sb.Append("<w:br/>");
                sb.Append("<w:t xml:space=\"preserve\">").Append(X(lines[i])).Append("</w:t>");
            }
            return sb.Append("</w:r>").ToString();
        }

        private static string P(string runs, string style = "", string extra = "") =>
            "<w:p>" + (style.Length > 0 || extra.Length > 0 ? "<w:pPr>" + (style.Length > 0 ? $"<w:pStyle w:val=\"{style}\"/>" : "") + extra + "</w:pPr>" : "") + runs + "</w:p>";

        private static string Document(Report r)
        {
            var b = new StringBuilder();
            b.Append("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><w:body>");
            b.Append(P(Run(r.Title), "Title"));
            b.Append(P(Run(r.Subtitle, color: "606875", size: 18)));
            foreach (var s in r.Sections)
            {
                b.Append(P(Run(s.Heading), "Heading1"));
                foreach (var blk in s.Blocks)
                    switch (blk)
                    {
                        case RText t when t.Style == TextStyle.Subheading: b.Append(P(Run(t.Text), "Heading2")); break;
                        case RText t:
                            var col = t.Style switch { TextStyle.Muted => "606875", TextStyle.Bad => "C62828", TextStyle.Good => "2E7D32", _ => "" };
                            b.Append(P(Run(t.Text, t.Style is TextStyle.Bold or TextStyle.Bad, col)));
                            break;
                        case RKeyValues kv: b.Append(KeyValues(kv)); break;
                        case RStats st: b.Append(Stats(st)); break;
                        case RTable t: b.Append(Table(t)); break;
                        case RFindings f: b.Append(Findings(f)); break;
                    }
            }
            b.Append($"<w:sectPr><w:footerReference w:type=\"default\" r:id=\"rId2\"/><w:pgSz w:w=\"{PageTw}\" w:h=\"16838\"/><w:pgMar w:top=\"1000\" w:right=\"{MarginTw}\" w:bottom=\"1000\" w:left=\"{MarginTw}\" w:header=\"500\" w:footer=\"500\" w:gutter=\"0\"/></w:sectPr>");
            b.Append("</w:body></w:document>");
            return b.ToString();
        }

        private static string Borders(string color = "D5D9E0") =>
            $"<w:tblBorders><w:top w:val=\"single\" w:sz=\"4\" w:color=\"{color}\"/><w:left w:val=\"nil\"/><w:bottom w:val=\"single\" w:sz=\"4\" w:color=\"{color}\"/><w:right w:val=\"nil\"/>" +
            $"<w:insideH w:val=\"single\" w:sz=\"4\" w:color=\"{color}\"/><w:insideV w:val=\"nil\"/></w:tblBorders>";

        private static string Cell(int w, string content, string fill = "", string extraTcPr = "") =>
            $"<w:tc><w:tcPr><w:tcW w:w=\"{w}\" w:type=\"dxa\"/>{(fill.Length > 0 ? $"<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"{fill}\"/>" : "")}{extraTcPr}<w:tcMar><w:top w:w=\"40\" w:type=\"dxa\"/><w:bottom w:w=\"40\" w:type=\"dxa\"/></w:tcMar></w:tcPr>{content}</w:tc>";

        private static string Grid(int[] ws) => "<w:tblGrid>" + string.Concat(ws.Select(w => $"<w:gridCol w:w=\"{w}\"/>")) + "</w:tblGrid>";

        private static string KeyValues(RKeyValues kv)
        {
            if (kv.Items.Count == 0) return "";
            var ws = new[] { 3000, BodyTw - 3000 };
            var b = new StringBuilder($"<w:tbl><w:tblPr><w:tblW w:w=\"{BodyTw}\" w:type=\"dxa\"/>{Borders("EEF0F3")}<w:tblLayout w:type=\"fixed\"/></w:tblPr>{Grid(ws)}");
            foreach (var (k, v) in kv.Items)
                b.Append("<w:tr>").Append(Cell(ws[0], P(Run(k, true, "606875"), "Cell"))).Append(Cell(ws[1], P(Run(v), "Cell"))).Append("</w:tr>");
            return b.Append("</w:tbl>").Append(P("")).ToString();
        }

        private static string Stats(RStats st)
        {
            if (st.Items.Count == 0) return "";
            int w = BodyTw / st.Items.Count;
            var ws = Enumerable.Repeat(w, st.Items.Count).ToArray();
            var b = new StringBuilder($"<w:tbl><w:tblPr><w:tblW w:w=\"{BodyTw}\" w:type=\"dxa\"/><w:tblBorders><w:insideV w:val=\"single\" w:sz=\"24\" w:color=\"FFFFFF\"/></w:tblBorders><w:tblLayout w:type=\"fixed\"/></w:tblPr>{Grid(ws)}<w:tr>");
            foreach (var (label, value, sev) in st.Items)
            {
                var (fill, text) = Tone(sev);
                b.Append(Cell(w, P(Run(label.ToUpperInvariant(), true, text.Length > 0 ? text : "606875", 14), "Cell") + P(Run(value, true, text.Length > 0 ? text : "1E232B", 34), "Cell"),
                    fill.Length > 0 ? fill : "F3F5F8"));
            }
            return b.Append("</w:tr></w:tbl>").Append(P("")).ToString();
        }

        private static string Table(RTable t)
        {
            var b = new StringBuilder();
            if (t.Title.Length > 0) b.Append(P(Run(t.Title), "Heading2"));
            if (t.Rows.Count == 0) return b.Append(P(Run(t.Empty, color: "606875", italic: true))).ToString();
            float total = t.Columns.Sum(c => c.Weight);
            var ws = t.Columns.Select(c => (int)(BodyTw * c.Weight / total)).ToArray();
            b.Append($"<w:tbl><w:tblPr><w:tblW w:w=\"{BodyTw}\" w:type=\"dxa\"/>{Borders()}<w:tblLayout w:type=\"fixed\"/></w:tblPr>{Grid(ws)}");
            b.Append("<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>");
            for (int i = 0; i < t.Columns.Length; i++) b.Append(Cell(ws[i], P(Run(t.Columns[i].Name.ToUpperInvariant(), true, "606875", 14), "Cell"), "E9ECF1"));
            b.Append("</w:tr>");
            foreach (var row in t.Rows)
            {
                var (fill, text) = Tone(row.Tone);
                b.Append("<w:tr><w:trPr><w:cantSplit/></w:trPr>");
                for (int i = 0; i < t.Columns.Length; i++)
                {
                    var v = i < row.Cells.Length ? row.Cells[i] ?? "" : "";
                    bool sev = t.Columns[i].IsSeverity;
                    b.Append(Cell(ws[i], P(Run(v, sev, sev ? text : ""), "Cell"), fill));
                }
                b.Append("</w:tr>");
            }
            return b.Append("</w:tbl>").Append(P("")).ToString();
        }

        private static string Findings(RFindings f)
        {
            var b = new StringBuilder();
            if (f.Title.Length > 0) b.Append(P(Run(f.Title), "Heading2"));
            if (f.Items.Count == 0) return b.Append(P(Run(f.Empty, color: "606875", italic: true))).ToString();
            var ws = new[] { 1000, BodyTw - 1000 };
            foreach (var i in f.Items)
            {
                var (fill, text) = Tone(i.Severity);
                var head = Run(" " + i.Severity.ToUpperInvariant() + " ", true, text, 15);
                if (i.Status.Length > 0) { var (_, st) = Tone(i.Status); head += Run("  " + StatusText(i.Status), true, st, 15); }
                head += Run("   " + i.Title, true, "1E232B", 20);
                var leftBorder = $"<w:tcBorders><w:left w:val=\"single\" w:sz=\"24\" w:color=\"{(text.Length > 0 ? text : "606875")}\"/></w:tcBorders>";
                b.Append($"<w:tbl><w:tblPr><w:tblW w:w=\"{BodyTw}\" w:type=\"dxa\"/><w:tblLayout w:type=\"fixed\"/></w:tblPr>{Grid(ws)}");
                b.Append("<w:tr><w:trPr><w:cantSplit/></w:trPr>").Append(Cell(BodyTw, P(head, "Cell", "<w:keepNext/>"), fill.Length > 0 ? fill : "F3F5F8", "<w:gridSpan w:val=\"2\"/>" + leftBorder)).Append("</w:tr>");
                void Field(string name, string v)
                {
                    if (string.IsNullOrWhiteSpace(v)) return;
                    b.Append("<w:tr><w:trPr><w:cantSplit/></w:trPr>")
                     .Append(Cell(ws[0], P(Run(name, true, "606875", 15), "Cell"), "F7F8FA", leftBorder))
                     .Append(Cell(ws[1], P(Run(v, false, name == "Fix" ? "1E5E2E" : ""), "Cell"), "F7F8FA"))
                     .Append("</w:tr>");
                }
                Field("Where", i.Device); Field("Seen", i.Evidence); Field("Why", i.Why); Field("Fix", i.Fix);
                b.Append("</w:tbl>").Append(P("", "", "<w:spacing w:after=\"60\"/>"));
            }
            return b.ToString();
        }
    }

    // ====================================================================== XLSX

    public static class Xlsx
    {
        // style ids (cellXfs order in Styles())
        private const int SNormal = 0, SWrap = 1, SHeader = 2, STitle = 3, SSection = 4, SKey = 5, SMuted = 6, SBad = 7, SGood = 8;
        private const int SNumber = 1000;   // added to a style id: the text is a number
        private static readonly string[] ToneOrder = { "critical", "high", "medium", "low", "info", "good" };
        private static int ToneFill(string tone) => Idx(tone) is int i and >= 0 ? 9 + i : SWrap;           // tinted wrapped cell
        private static int ToneBold(string tone) => Idx(tone) is int i and >= 0 ? 9 + ToneOrder.Length + i : SWrap; // tinted bold coloured
        private static int Idx(string tone) => Array.IndexOf(ToneOrder, tone switch { "new" => "high", "open" => "medium", "fixed" => "good", "device not seen" => "info", _ => tone });

        private sealed class Sheet
        {
            public Sheet(string name) { Name = name; }
            public string Name;
            public List<List<(string V, int S)>> Rows { get; } = new();
            public double[] Widths = new double[0];
            public string? Filter;
            public int FreezeRow;
            public void Add(params (string, int)[] cells) => Rows.Add(cells.ToList());
            public void Blank() => Rows.Add(new());
            public void Widen(int col, double w)
            {
                if (Widths.Length <= col) Array.Resize(ref Widths, col + 1);
                Widths[col] = Math.Max(Widths[col], w);
            }
        }

        public static void Write(Report r, string path)
        {
            var sheets = new List<Sheet>();
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Sheet NewSheet(string name)
            {
                var n = new string((name.Length > 0 ? name : "Sheet").Where(c => !"[]:*?/\\".Contains(c)).ToArray());
                if (n.Length > 28) n = n[..28];
                var u = n; int k = 2;
                while (!names.Add(u)) u = $"{n} {k++}";
                var s = new Sheet(u);
                sheets.Add(s);
                return s;
            }

            bool first = true;
            foreach (var sec in r.Sections)
            {
                var sh = NewSheet(sec.Sheet);
                sh.Widen(0, 26); sh.Widen(1, 18);
                if (first)
                {
                    sh.Add((r.Title, STitle)); sh.Add((r.Subtitle, SMuted)); sh.Blank();
                    first = false;
                }
                sh.Add((sec.Heading, SSection));
                foreach (var b in sec.Blocks)
                    switch (b)
                    {
                        case RText t when t.Style == TextStyle.Subheading: sh.Blank(); sh.Add((t.Text, SSection)); break;
                        case RText t: sh.Add((t.Text, t.Style switch { TextStyle.Bad => SBad, TextStyle.Good => SGood, TextStyle.Muted => SMuted, _ => SNormal })); break;
                        case RKeyValues kv:
                            sh.Blank();
                            foreach (var (k, v) in kv.Items) { sh.Add((k, SKey), (v, SNormal)); sh.Widen(0, Math.Min(40, k.Length + 2)); }
                            break;
                        case RStats st:
                            sh.Blank();
                            foreach (var (label, value, sev) in st.Items) sh.Add((label, SKey), (value, sev.Length > 0 ? ToneBold(sev) : SNormal));
                            break;
                        case RTable t:
                            if (t.OwnSheet is { } own && t.Rows.Count > 0)
                            {
                                sh.Blank(); sh.Add(($"{t.Title}: {t.Rows.Count} rows, see sheet \"{own}\"", SMuted));
                                var ts = NewSheet(own);
                                TableTo(ts, t, withTitle: false);
                                ts.Filter = $"A1:{Col(t.Columns.Length - 1)}{t.Rows.Count + 1}";
                                ts.FreezeRow = 1;
                            }
                            else { sh.Blank(); TableTo(sh, t, withTitle: true); }
                            break;
                        case RFindings when sec.MergeFindings: break;
                        case RFindings f:
                            if (f.OwnSheet is { } fo && f.Items.Count > 0)
                            {
                                sh.Blank(); sh.Add(($"{f.Title}: {f.Items.Count} findings, see sheet \"{fo}\"", SMuted));
                                var fs = NewSheet(fo);
                                FindingsTo(fs, f, withTitle: false);
                                fs.Filter = $"A1:{Col(FindingCols(f).Length - 1)}{f.Items.Count + 1}";
                                fs.FreezeRow = 1;
                            }
                            else { sh.Blank(); FindingsTo(sh, f, withTitle: true); }
                            break;
                    }
                if (sec.MergeFindings)
                {
                    // one filterable table of every finding: the sheet to work through when fixing
                    var merged = new RFindings("") { Empty = "No findings." };
                    foreach (var f in sec.Blocks.OfType<RFindings>()) merged.Items.AddRange(f.Items);
                    sh.Blank();
                    int head = sh.Rows.Count + 1;
                    FindingsTo(sh, merged, withTitle: false);
                    if (merged.Items.Count > 0)
                    {
                        sh.Filter = $"A{head}:{Col(FindingCols(merged).Length - 1)}{head + merged.Items.Count}";
                        sh.FreezeRow = head;
                    }
                }
            }
            using var file = File.Create(path);
            using var z = new ZipArchive(file, ZipArchiveMode.Create);
            Entry(z, "[Content_Types].xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">" +
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/>" +
                "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>" +
                "<Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>" +
                string.Concat(sheets.Select((_, i) => $"<Override PartName=\"/xl/worksheets/sheet{i + 1}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>")) +
                "</Types>");
            Entry(z, "_rels/.rels",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
                "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>");
            Entry(z, "xl/workbook.xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets>" +
                string.Concat(sheets.Select((s, i) => $"<sheet name=\"{X(s.Name)}\" sheetId=\"{i + 1}\" r:id=\"rId{i + 1}\"/>")) + "</sheets>" +
                (sheets.Any(s => s.Filter is not null)
                    ? "<definedNames>" + string.Concat(sheets.Select((s, i) => (s, i)).Where(t => t.s.Filter is not null)
                        .Select(t => $"<definedName name=\"_xlnm._FilterDatabase\" localSheetId=\"{t.i}\" hidden=\"1\">'{X(t.s.Name.Replace("'", "''"))}'!{Abs(t.s.Filter!)}</definedName>")) + "</definedNames>"
                    : "") +
                "</workbook>");
            Entry(z, "xl/_rels/workbook.xml.rels",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
                string.Concat(sheets.Select((_, i) => $"<Relationship Id=\"rId{i + 1}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{i + 1}.xml\"/>")) +
                $"<Relationship Id=\"rId{sheets.Count + 1}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/></Relationships>");
            Entry(z, "xl/styles.xml", Styles());
            for (int i = 0; i < sheets.Count; i++) Entry(z, $"xl/worksheets/sheet{i + 1}.xml", SheetXml(sheets[i]));
        }

        private static string Abs(string range) => string.Join(":", range.Split(':').Select(c =>
        {
            int k = 0; while (k < c.Length && char.IsLetter(c[k])) k++;
            return "$" + c[..k] + "$" + c[k..];
        }));

        private static void TableTo(Sheet sh, RTable t, bool withTitle)
        {
            if (withTitle && t.Title.Length > 0) sh.Add((t.Title, SSection));
            if (t.Rows.Count == 0) { sh.Add((t.Empty, SMuted)); return; }
            sh.Add(t.Columns.Select(c => (c.Name, SHeader)).ToArray());
            for (int i = 0; i < t.Columns.Length; i++) sh.Widen(i, Math.Max(8, t.Columns[i].Name.Length + 3));
            foreach (var row in t.Rows)
            {
                var cells = new List<(string, int)>();
                for (int i = 0; i < t.Columns.Length; i++)
                {
                    var v = i < row.Cells.Length ? row.Cells[i] ?? "" : "";
                    cells.Add((v, (t.Columns[i].IsNumber ? SNumber : 0) + (t.Columns[i].IsSeverity ? ToneBold(row.Tone) : row.Tone.Length > 0 ? ToneFill(row.Tone) : SWrap)));
                    sh.Widen(i, Math.Min(60, v.Length * 1.05 + 2));
                }
                sh.Rows.Add(cells);
            }
        }

        private static string[] FindingCols(RFindings f) => f.Items.Any(i => i.Status.Length > 0)
            ? new[] { "Status", "Severity", "Finding", "Where", "Category", "Seen", "Why it matters", "How to fix" }
            : new[] { "Severity", "Finding", "Where", "Category", "Seen", "Why it matters", "How to fix" };

        private static void FindingsTo(Sheet sh, RFindings f, bool withTitle)
        {
            if (withTitle && f.Title.Length > 0) sh.Add((f.Title, SSection));
            if (f.Items.Count == 0) { sh.Add((f.Empty, SMuted)); return; }
            var cols = FindingCols(f);
            bool st = cols[0] == "Status";
            sh.Add(cols.Select(c => (c, SHeader)).ToArray());
            var widths = st ? new double[] { 16, 10, 40, 26, 14, 40, 50, 60 } : new double[] { 10, 40, 26, 14, 40, 50, 60 };
            for (int i = 0; i < widths.Length; i++) sh.Widen(i, widths[i]);
            foreach (var i in f.Items)
            {
                var row = new List<(string, int)>();
                if (st) row.Add((StatusText(i.Status), ToneBold(i.Status)));
                row.Add((i.Severity.ToUpperInvariant(), ToneBold(i.Severity)));
                row.Add((i.Title, SWrap)); row.Add((i.Device, SWrap)); row.Add((i.Category, SWrap));
                row.Add((i.Evidence, SWrap)); row.Add((i.Why, SWrap)); row.Add((i.Fix, SWrap));
                sh.Rows.Add(row);
            }
        }

        private static string Col(int i)
        {
            var s = "";
            i++;
            while (i > 0) { int m = (i - 1) % 26; s = (char)('A' + m) + s; i = (i - 1) / 26; }
            return s;
        }

        private static string SheetXml(Sheet s)
        {
            var b = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">");
            b.Append("<sheetViews><sheetView workbookViewId=\"0\"");
            if (s.FreezeRow > 0) b.Append($"><pane ySplit=\"{s.FreezeRow}\" topLeftCell=\"A{s.FreezeRow + 1}\" activePane=\"bottomLeft\" state=\"frozen\"/><selection pane=\"bottomLeft\"/></sheetView>");
            else b.Append("/>");
            b.Append("</sheetViews><sheetFormatPr defaultRowHeight=\"15\"/>");
            if (s.Widths.Length > 0)
            {
                b.Append("<cols>");
                for (int i = 0; i < s.Widths.Length; i++) b.Append($"<col min=\"{i + 1}\" max=\"{i + 1}\" width=\"{Math.Max(6, s.Widths[i]):0.#}\" customWidth=\"1\"/>");
                b.Append("</cols>");
            }
            b.Append("<sheetData>");
            for (int r = 0; r < s.Rows.Count; r++)
            {
                var row = s.Rows[r];
                b.Append($"<row r=\"{r + 1}\">");
                for (int c = 0; c < row.Count; c++)
                {
                    var (v, st) = row[c];
                    bool isNum = st >= SNumber;
                    if (isNum) st -= SNumber;
                    var re = $"{Col(c)}{r + 1}";
                    if (v.Length > 0 && v.Length < 16 && double.TryParse(v, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var num) && !v.StartsWith("0"))
                        b.Append($"<c r=\"{re}\" s=\"{st}\"><v>{num}</v></c>");
                    else if (isNum && double.TryParse(v, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _))
                        b.Append($"<c r=\"{re}\" s=\"{st}\"><v>{v}</v></c>");
                    else if (v.Length > 0)
                        b.Append($"<c r=\"{re}\" s=\"{st}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">{X(v.Length > 32000 ? v[..32000] : v)}</t></is></c>");
                    else if (st != SNormal) b.Append($"<c r=\"{re}\" s=\"{st}\"/>");
                }
                b.Append("</row>");
            }
            b.Append("</sheetData>");
            if (s.Filter is not null) b.Append($"<autoFilter ref=\"{s.Filter}\"/>");
            b.Append("<pageMargins left=\"0.5\" right=\"0.5\" top=\"0.6\" bottom=\"0.6\" header=\"0.3\" footer=\"0.3\"/>");
            b.Append("<pageSetup paperSize=\"9\" orientation=\"landscape\" fitToWidth=\"1\" fitToHeight=\"0\"/>");
            b.Append("</worksheet>");
            return b.ToString();
        }

        private static string Styles()
        {
            // fonts: 0 normal, 1 bold, 2 title, 3 section, 4 muted italic, 5 red bold, 6 green bold, 7.. tone text bold
            var fonts = new List<string>
            {
                "<font><sz val=\"10\"/><name val=\"Segoe UI\"/></font>",
                "<font><b/><sz val=\"10\"/><color rgb=\"FF606875\"/><name val=\"Segoe UI\"/></font>",
                "<font><b/><sz val=\"16\"/><name val=\"Segoe UI\"/></font>",
                "<font><b/><sz val=\"12\"/><color rgb=\"FFE06C00\"/><name val=\"Segoe UI\"/></font>",
                "<font><i/><sz val=\"10\"/><color rgb=\"FF606875\"/><name val=\"Segoe UI\"/></font>",
                "<font><b/><sz val=\"10\"/><color rgb=\"FFC62828\"/><name val=\"Segoe UI\"/></font>",
                "<font><b/><sz val=\"10\"/><color rgb=\"FF2E7D32\"/><name val=\"Segoe UI\"/></font>",
            };
            foreach (var t in ToneOrder) fonts.Add($"<font><b/><sz val=\"10\"/><color rgb=\"FF{Tone(t).Text}\"/><name val=\"Segoe UI\"/></font>");
            // fills: 0 none, 1 gray125 (required), 2 header, 3.. tones
            var fills = new List<string> { "<fill><patternFill patternType=\"none\"/></fill>", "<fill><patternFill patternType=\"gray125\"/></fill>",
                "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFE9ECF1\"/><bgColor indexed=\"64\"/></patternFill></fill>" };
            foreach (var t in ToneOrder) fills.Add($"<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF{Tone(t).Fill}\"/><bgColor indexed=\"64\"/></patternFill></fill>");
            const string border = "<borders count=\"2\"><border><left/><right/><top/><bottom/><diagonal/></border>" +
                                  "<border><left/><right/><top/><bottom style=\"thin\"><color rgb=\"FFD5D9E0\"/></bottom><diagonal/></border></borders>";
            const string top = " applyAlignment=\"1\"><alignment vertical=\"top\" wrapText=\"1\"/></xf>";
            var xfs = new List<string>
            {
                "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/>",                                   // 0 normal
                "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"1\" xfId=\"0\" applyBorder=\"1\"" + top,              // 1 wrap
                "<xf numFmtId=\"0\" fontId=\"1\" fillId=\"2\" borderId=\"1\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"" + top, // 2 header
                "<xf numFmtId=\"0\" fontId=\"2\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>",                     // 3 title
                "<xf numFmtId=\"0\" fontId=\"3\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>",                     // 4 section
                "<xf numFmtId=\"0\" fontId=\"1\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"" + top,                 // 5 key
                "<xf numFmtId=\"0\" fontId=\"4\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>",                     // 6 muted
                "<xf numFmtId=\"0\" fontId=\"5\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>",                     // 7 bad
                "<xf numFmtId=\"0\" fontId=\"6\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>",                     // 8 good
            };
            for (int i = 0; i < ToneOrder.Length; i++)   // 9.. tinted wrap
                xfs.Add($"<xf numFmtId=\"0\" fontId=\"0\" fillId=\"{3 + i}\" borderId=\"1\" xfId=\"0\" applyFill=\"1\" applyBorder=\"1\"" + top);
            for (int i = 0; i < ToneOrder.Length; i++)   // 15.. tinted bold coloured
                xfs.Add($"<xf numFmtId=\"0\" fontId=\"{7 + i}\" fillId=\"{3 + i}\" borderId=\"1\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\" applyBorder=\"1\"" + top);
            return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">" +
                   $"<fonts count=\"{fonts.Count}\">{string.Concat(fonts)}</fonts><fills count=\"{fills.Count}\">{string.Concat(fills)}</fills>{border}" +
                   "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>" +
                   $"<cellXfs count=\"{xfs.Count}\">{string.Concat(xfs)}</cellXfs>" +
                   "<cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>";
        }
    }
}
