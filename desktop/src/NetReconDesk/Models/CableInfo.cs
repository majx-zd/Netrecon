using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace NetReconDesk.Models;

/// <summary>What the user wrote down about a cable. Saved with the cable in the rack layout file.</summary>
public sealed class CableInfo
{
    /// <summary>Text on the cable's label, e.g. C-001.</summary>
    public string Label { get; set; } = "";
    /// <summary>One of <see cref="Types"/>.</summary>
    public string Type { get; set; } = "";
    /// <summary>Name of the jacket colour, one of <see cref="Colors"/>.</summary>
    public string Color { get; set; } = "";
    /// <summary>Metres, 0 = not known.</summary>
    public double LengthM { get; set; }
    /// <summary>Patch panel port typed by hand. Empty = taken from the rack when an end of the cable is on a patch panel.</summary>
    public string PanelPort { get; set; } = "";
    public string Notes { get; set; } = "";

    [JsonIgnore]
    public bool IsEmpty => Label.Length == 0 && Type.Length == 0 && Color.Length == 0 && LengthM <= 0 && PanelPort.Length == 0 && Notes.Length == 0;

    public CableInfo Clone() => (CableInfo)MemberwiseClone();

    public static readonly string[] Types =
    {
        "Cat5e", "Cat6", "Cat6A", "Cat7", "Cat8", "Fiber OS2 (single-mode)", "Fiber OM3 (multi-mode)", "Fiber OM4 (multi-mode)", "Fiber (other)",
        "DAC (copper SFP)", "AOC (optical SFP)", "Coax", "Telephone", "Other",
    };

    public static readonly (string Name, string Hex)[] Colors =
    {
        ("Blue", "#4FC3F7"), ("Green", "#81C784"), ("Red", "#EF5350"), ("Orange", "#FF8A1E"), ("Purple", "#BA68C8"), ("Yellow", "#FFD54F"),
        ("Teal", "#4DB6AC"), ("Pink", "#F06292"), ("Aqua", "#80DEEA"), ("Grey", "#90A4AE"), ("White", "#F5F5F5"), ("Black", "#4A4F59"),
    };

    public static string? HexOf(string color) => Colors.FirstOrDefault(c => c.Name.Equals(color, StringComparison.OrdinalIgnoreCase)).Hex;

    /// <summary>"2", "2.5 m", "2,5", "50 cm", "10 ft" → metres. Empty text = 0 (not known).</summary>
    public static bool TryLength(string? text, out double metres)
    {
        metres = 0;
        var t = (text ?? "").Trim().ToLowerInvariant();
        if (t.Length == 0) return true;
        var m = Regex.Match(t, @"^(\d+(?:[.,]\d*)?|[.,]\d+)\s*(m|cm|ft|')?$");
        if (!m.Success || !double.TryParse(m.Groups[1].Value.Replace(',', '.'), NumberStyles.Float, CultureInfo.InvariantCulture, out var v)) return false;
        v *= m.Groups[2].Value switch { "cm" => 0.01, "ft" or "'" => 0.3048, _ => 1 };
        if (v > 100000) return false;
        metres = Math.Round(v, 2);
        return true;
    }

    /// <summary>In the PC's number format, "" when not known.</summary>
    public static string LengthText(double m) => m > 0 ? m.ToString("0.##", CultureInfo.CurrentCulture) + " m" : "";
}

/// <summary>Everything the cable schedule shows about one cable, with the names and ports resolved.</summary>
public sealed record CableLine(string From, string FromPort, string To, string ToPort, string PanelPort, CableInfo Info)
{
    public string Length => CableInfo.LengthText(Info.LengthM);

    /// <summary>"C-001 · Cat6 · Blue · 2 m · panel PP1 12", "" when nothing is written down.</summary>
    public string Summary => string.Join(" · ", new[]
    {
        Info.Label, Info.Type, Info.Color, Length, PanelPort.Length > 0 ? "panel " + PanelPort : "",
    }.Where(x => x.Length > 0));
}

/// <summary>Cable schedule: order, names, patch panel ports, totals and numbering. Used by the page, the exports and the rack print.</summary>
public static class CableSchedule
{
    /// <summary>Patch panel port(s) the cable is plugged into in the rack, "" when none.</summary>
    public static string PanelFromRack(RackCable c, IList<RackDevice> devices)
    {
        string End(string dev, string port) =>
            port.Length > 0 && devices.FirstOrDefault(d => d.Is(dev)) is { Kind: "patch" } p ? $"{p.Name} {port}" : "";
        return string.Join(" / ", new[] { End(c.FromDevice, c.FromPort), End(c.ToDevice, c.ToPort) }.Where(x => x.Length > 0));
    }

    public static CableLine Line(RackCable c, IList<RackDevice> devices)
    {
        string Name(string key) => devices.FirstOrDefault(d => d.Is(key))?.Name ?? key;
        return new CableLine(Name(c.FromDevice), c.FromPort, Name(c.ToDevice), c.ToPort,
            c.Info.PanelPort.Length > 0 ? c.Info.PanelPort : PanelFromRack(c, devices), c.Info);
    }

    /// <summary>Top of the first rack to the bottom of the last one, ports in number order.</summary>
    public static List<RackCable> Order(IEnumerable<RackCable> cables, IList<RackDevice> devices) =>
        cables.OrderBy(c => devices.FirstOrDefault(x => x.Is(c.FromDevice)) is { } d ? d.Rack * 1000 + d.U : 99999)
              .ThenBy(c => RackDevice.NaturalKey(c.FromPort), StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>Gives every cable without a label the next free number (C-001, C-002, …). Returns how many.</summary>
    public static int Number(IEnumerable<RackCable> inOrder, IEnumerable<RackCable> all)
    {
        int next = all.Select(c => Regex.Match(c.Info.Label, @"^C-(\d{1,6})$", RegexOptions.IgnoreCase)).Where(m => m.Success)
                      .Select(m => int.Parse(m.Groups[1].Value)).DefaultIfEmpty(0).Max();
        int n = 0;
        foreach (var c in inOrder.Where(c => c.Info.Label.Length == 0)) { c.Info.Label = $"C-{++next:000}"; n++; }
        return n;
    }

    public static List<string> DuplicateLabels(IEnumerable<RackCable> cables) =>
        cables.Where(c => c.Info.Label.Length > 0).GroupBy(c => c.Info.Label, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToList();

    public static bool Incomplete(CableInfo i) => i.Label.Length == 0 || i.Type.Length == 0 || i.Color.Length == 0 || i.LengthM <= 0;

    public static Report BuildReport(string site, string filter, IReadOnlyList<CableLine> lines, int total)
    {
        var r = new Report
        {
            Title = "Cable schedule" + (site.Length > 0 ? ": " + site : ""), Site = site, Landscape = true,
            Subtitle = $"{lines.Count} cable{(lines.Count == 1 ? "" : "s")}" + (lines.Count < total ? $" of {total}" + (filter.Length > 0 ? $" (filter: {filter})" : "") : "") +
                       $" · {DateTime.Now:yyyy-MM-dd HH:mm}",
        };
        var sec = new ReportSection("Cable schedule", "Summary");
        var t = new RTable("All cables", new RColumn("Label", 0.8f), new RColumn("From", 1.6f), new RColumn("Port", 0.9f), new RColumn("To", 1.6f), new RColumn("Port", 0.9f),
            new RColumn("Type", 1.2f), new RColumn("Colour", 0.75f), new RColumn("Length (m)", 0.65f) { IsNumber = true }, new RColumn("Patch panel port", 1.5f), new RColumn("Notes", 2.2f))
        { Empty = "No cables.", OwnSheet = "Cables" };
        foreach (var l in lines)
            t.Row("", l.Info.Label, l.From, l.FromPort, l.To, l.ToPort, l.Info.Type, l.Info.Color,
                l.Info.LengthM > 0 ? l.Info.LengthM.ToString("0.##", CultureInfo.InvariantCulture) : "", l.PanelPort, l.Info.Notes);
        sec.Add(t);
        if (lines.Count > 0)
        {
            var sum = new RTable("Totals by type", new RColumn("Type", 2f), new RColumn("Cables", 1f), new RColumn("Total length (m)", 1f) { IsNumber = true }, new RColumn("Without a length", 1f) { IsNumber = true });
            foreach (var g in lines.GroupBy(l => l.Info.Type).OrderBy(g => g.Key.Length == 0 ? 999 : Array.IndexOf(CableInfo.Types, g.Key)))
                sum.Row("", g.Key.Length > 0 ? g.Key : "(type not set)", g.Count().ToString(),
                    g.Sum(l => l.Info.LengthM).ToString("0.##", CultureInfo.InvariantCulture), g.Count(l => l.Info.LengthM <= 0).ToString());
            sec.Add(sum);
        }
        r.Sections.Add(sec);
        return r;
    }

    /// <summary>One line per cable, semicolon or comma separated. Decimals follow the PC's number format, so Excel reads them as numbers.</summary>
    public static IEnumerable<string> Csv(IEnumerable<CableLine> lines, char sep)
    {
        string Q(string s)
        {
            s = s.Replace("\r", "").Replace('\n', ' ');
            return s.Contains(sep) || s.Contains('"') ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
        }
        string Row(params string[] f) => string.Join(sep, f.Select(Q));
        yield return Row("Label", "From", "From port", "To", "To port", "Type", "Colour", "Length (m)", "Patch panel port", "Notes");
        foreach (var l in lines)
            yield return Row(l.Info.Label, l.From, l.FromPort, l.To, l.ToPort, l.Info.Type, l.Info.Color,
                l.Info.LengthM > 0 ? l.Info.LengthM.ToString("0.##", CultureInfo.CurrentCulture) : "", l.PanelPort, l.Info.Notes);
    }
}
