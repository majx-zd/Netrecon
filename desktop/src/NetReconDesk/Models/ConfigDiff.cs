using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using DiffPlex;
using DiffPlex.Chunkers;

namespace NetReconDesk.Models;

/// <summary>One logical config line: number in the file, text, and the block it sits in ("/ip firewall filter", "interface Gi1/0/1").</summary>
public sealed record ConfigLine(int No, string Text, string Section);

/// <summary>Part of a line; Hot = this part differs from the other side.</summary>
public sealed record DiffSegment(string Text, bool Hot);

public enum DiffKind { Same, Added, Removed, Changed }

/// <summary>One aligned row of the comparison. Old is null for an added line, New is null for a removed one.</summary>
public sealed record DiffPair(DiffKind Kind, ConfigLine? Old, ConfigLine? New)
{
    public string Section => (New ?? Old)!.Section;
}

/// <summary>Compares two saved device configs line by line. Lines that change on every export (time stamps) are left out.</summary>
public sealed class ConfigDiff
{
    public List<DiffPair> Pairs { get; } = new();
    public int Added { get; private set; }
    public int Removed { get; private set; }
    public int Changed { get; private set; }
    public bool Same => Added + Removed + Changed == 0;
    public string Summary => Text(Added, Removed, Changed);

    public static string Text(int added, int removed, int changed) =>
        added + removed + changed == 0 ? "no changes" : string.Join(", ", new[] { (added, "added"), (removed, "removed"), (changed, "changed") }.Where(x => x.Item1 > 0).Select(x => $"{x.Item1} {x.Item2}"));

    private static readonly Regex RouterOsHeader = new(@"^# .*\bby (RouterOS \S+)", RegexOptions.Compiled);
    /// <summary>Lines a device writes differently on every read, without any change to its config.</summary>
    private static readonly Regex Volatile = new(
        @"^(Building configuration|Current configuration\s*:|Using \d+ out of \d+ bytes|! (Last configuration change|NVRAM config last updated|No configuration change since)|ntp clock-period|!Time:|!Current Configuration:|!System (Up Time|Description)|!Current S\w+ Time)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>Splits a config into logical lines: RouterOS lines wrapped with "\" are joined, time stamps are dropped.</summary>
    public static List<ConfigLine> Lines(string text)
    {
        var raw = text.Replace("\r", "").Split('\n');
        bool ros = raw.Take(5).Any(l => RouterOsHeader.IsMatch(l));
        var list = new List<ConfigLine>(raw.Length);
        string section = "";
        for (int i = 0; i < raw.Length; i++)
        {
            int no = i + 1;
            var line = raw[i].TrimEnd();
            if (ros)
            {
                if (raw[i].EndsWith('\\') && !raw[i].StartsWith('#'))
                {
                    var sb = new StringBuilder(raw[i]);
                    while (sb.Length > 0 && sb[^1] == '\\' && i + 1 < raw.Length) { sb.Length--; sb.Append(raw[++i].TrimStart(' ')); }
                    line = sb.ToString().TrimEnd();
                }
                if (no <= 5 && RouterOsHeader.Match(line) is { Success: true } m) line = "# by " + m.Groups[1].Value;
            }
            if (line.Length == 0 || Volatile.IsMatch(line)) continue;
            if (ros) { if (line[0] == '/') section = line; }
            else if (!char.IsWhiteSpace(line[0]) && line[0] is not ('!' or '#')) section = line;
            list.Add(new ConfigLine(no, line, section));
        }
        return list;
    }

    public static ConfigDiff Compare(string oldText, string newText)
    {
        var a = Lines(oldText);
        var b = Lines(newText);
        var d = new ConfigDiff();
        var r = Differ.Instance.CreateDiffs(string.Join("\n", a.Select(l => l.Text)), string.Join("\n", b.Select(l => l.Text)), false, false, new LineChunker());
        int i = 0, j = 0;
        foreach (var block in r.DiffBlocks)
        {
            while (i < block.DeleteStartA) d.Pairs.Add(new(DiffKind.Same, a[i++], b[j++]));
            d.AddBlock(a.GetRange(i, Math.Min(block.DeleteCountA, a.Count - i)), b.GetRange(j, Math.Min(block.InsertCountB, b.Count - j)));
            i += block.DeleteCountA;
            j += block.InsertCountB;
        }
        while (i < a.Count && j < b.Count) d.Pairs.Add(new(DiffKind.Same, a[i++], b[j++]));
        d.Added = d.Pairs.Count(p => p.Kind == DiffKind.Added);
        d.Removed = d.Pairs.Count(p => p.Kind == DiffKind.Removed);
        d.Changed = d.Pairs.Count(p => p.Kind == DiffKind.Changed);
        return d;
    }

    /// <summary>Within one block of differences, puts an edited line next to what it was before instead of listing it as removed + added.</summary>
    private void AddBlock(List<ConfigLine> a, List<ConfigLine> b)
    {
        int n = a.Count, m = b.Count;
        var best = new double[n + 1, m + 1];
        bool pair = n > 0 && m > 0 && (long)n * m <= 250_000;
        var sim = pair ? new double[n, m] : new double[0, 0];
        if (pair)
        {
            var ta = a.Select(l => Tokens(l.Text)).ToArray();
            var tb = b.Select(l => Tokens(l.Text)).ToArray();
            for (int i = n - 1; i >= 0; i--)
                for (int j = m - 1; j >= 0; j--)
                {
                    sim[i, j] = a[i].Section == b[j].Section || a[i].Section == a[i].Text ? Similar(ta[i], tb[j]) : 0;
                    best[i, j] = Math.Max(best[i + 1, j], best[i, j + 1]);
                    if (sim[i, j] >= 0.5) best[i, j] = Math.Max(best[i, j], best[i + 1, j + 1] + sim[i, j]);
                }
        }
        int x = 0, y = 0;
        while (x < n || y < m)
        {
            if (pair && x < n && y < m && sim[x, y] >= 0.5 && best[x, y] == best[x + 1, y + 1] + sim[x, y]) Pairs.Add(new(DiffKind.Changed, a[x++], b[y++]));
            else if (x < n && (y >= m || !pair || best[x, y] == best[x + 1, y])) Pairs.Add(new(DiffKind.Removed, a[x++], null));
            else Pairs.Add(new(DiffKind.Added, null, b[y++]));
        }
    }

    private static string[] Tokens(string s) => s.Split(new[] { ' ', '=', ',' }, StringSplitOptions.RemoveEmptyEntries);

    private static double Similar(string[] a, string[] b)
    {
        if (a.Length == 0 || b.Length == 0) return 0;
        var left = new Dictionary<string, int>();
        foreach (var t in a) left[t] = left.GetValueOrDefault(t) + 1;
        int same = 0;
        foreach (var t in b) if (left.TryGetValue(t, out var c) && c > 0) { left[t] = c - 1; same++; }
        return 2.0 * same / (a.Length + b.Length);
    }

    /// <summary>Splits both versions of a changed line into equal and different parts.</summary>
    public static (List<DiffSegment> old, List<DiffSegment> now) Words(string a, string b)
    {
        var r = Differ.Instance.CreateDiffs(a, b, false, false, new DelimiterChunker(new[] { ' ', '=', ',', '"' }));
        var oldHot = new HashSet<int>(r.DiffBlocks.SelectMany(x => Enumerable.Range(x.DeleteStartA, x.DeleteCountA)));
        var newHot = new HashSet<int>(r.DiffBlocks.SelectMany(x => Enumerable.Range(x.InsertStartB, x.InsertCountB)));
        return (Join(r.PiecesOld, oldHot), Join(r.PiecesNew, newHot));
    }

    private static List<DiffSegment> Join(IReadOnlyList<string> pieces, HashSet<int> hot)
    {
        var list = new List<DiffSegment>();
        for (int i = 0; i < pieces.Count; i++)
        {
            bool h = hot.Contains(i);
            if (list.Count > 0 && list[^1].Hot == h) list[^1] = list[^1] with { Text = list[^1].Text + pieces[i] };
            else list.Add(new(pieces[i], h));
        }
        return list;
    }
}
