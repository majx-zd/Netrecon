using System.Collections.Generic;

namespace NetReconDesk.Models;

/// <summary>
/// Format-neutral report document. ReportBuilder fills it from scans; ReportWriters turn it into
/// PDF, Excel (.xlsx), Word (.docx) or plain text, so every format carries the same content.
/// </summary>
public sealed class Report
{
    public string Title { get; set; } = "";
    public string Subtitle { get; set; } = "";
    public string Site { get; set; } = "";
    public System.DateTime Created { get; set; } = System.DateTime.Now;
    /// <summary>PDF pages in landscape, for wide tables.</summary>
    public bool Landscape { get; set; }
    public List<ReportSection> Sections { get; } = new();
}

public sealed class ReportSection
{
    public ReportSection(string heading, string sheet) { Heading = heading; Sheet = sheet; }
    public string Heading { get; }
    /// <summary>Excel sheet name (max 31 chars).</summary>
    public string Sheet { get; }
    public List<ReportBlock> Blocks { get; } = new();
    /// <summary>Excel: put all finding lists of this section in one filterable table.</summary>
    public bool MergeFindings { get; set; }

    public ReportSection Text(string t, TextStyle style = TextStyle.Normal) { Blocks.Add(new RText(t, style)); return this; }
    public ReportSection Sub(string t) { Blocks.Add(new RText(t, TextStyle.Subheading)); return this; }
    public ReportSection Add(ReportBlock b) { Blocks.Add(b); return this; }
}

public enum TextStyle { Normal, Subheading, Muted, Good, Bad, Bold }

public abstract class ReportBlock { }

public sealed class RText : ReportBlock
{
    public RText(string text, TextStyle style) { Text = text; Style = style; }
    public string Text { get; }
    public TextStyle Style { get; }
}

/// <summary>Label: value pairs (scan facts).</summary>
public sealed class RKeyValues : ReportBlock
{
    public List<(string Key, string Value)> Items { get; } = new();
    public RKeyValues Add(string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) Items.Add((k, v!)); return this; }
}

/// <summary>Big number tiles: score, severity counts. Severity picks the colour ("good" = green, "" = neutral).</summary>
public sealed class RStats : ReportBlock
{
    public List<(string Label, string Value, string Severity)> Items { get; } = new();
    public RStats Add(string label, string value, string severity = "") { Items.Add((label, value, severity)); return this; }
}

public sealed class RColumn
{
    public RColumn(string name, float weight = 1, bool isSeverity = false) { Name = name; Weight = weight; IsSeverity = isSeverity; }
    public string Name { get; }
    public float Weight { get; }
    /// <summary>Cell holds critical/high/medium/low/info/fixed/new… and is coloured.</summary>
    public bool IsSeverity { get; }
    /// <summary>Excel: a number with a decimal point (invariant) is stored as a number.</summary>
    public bool IsNumber { get; init; }
}

public sealed class RRow
{
    public RRow(string[] cells, string tone = "") { Cells = cells; Tone = tone; }
    public string[] Cells { get; }
    /// <summary>Row tint: a severity, "good" (fixed / closed) or "" (none).</summary>
    public string Tone { get; }
}

public sealed class RTable : ReportBlock
{
    public RTable(string title, params RColumn[] cols) { Title = title; Columns = cols; }
    public string Title { get; }
    public RColumn[] Columns { get; }
    public List<RRow> Rows { get; } = new();
    public string Empty { get; set; } = "None.";
    /// <summary>When set, Excel puts this table on its own sheet with a filter and frozen header.</summary>
    public string? OwnSheet { get; set; }
    public RTable Row(string tone, params string[] cells) { Rows.Add(new RRow(cells, tone)); return this; }
}

/// <summary>One vulnerability / finding with explanation and fix.</summary>
public sealed class RFinding
{
    public string Severity { get; init; } = "info";
    public string Title { get; init; } = "";
    public string Device { get; init; } = "";
    public string Category { get; init; } = "";
    public string Evidence { get; init; } = "";
    public string Why { get; init; } = "";
    public string Fix { get; init; } = "";
    /// <summary>"", or "open" / "fixed" / "new" in fix-verification reports.</summary>
    public string Status { get; init; } = "";
}

public sealed class RFindings : ReportBlock
{
    public RFindings(string title) { Title = title; }
    public string Title { get; }
    public List<RFinding> Items { get; } = new();
    public string Empty { get; set; } = "No findings.";
    public string? OwnSheet { get; set; }
}
