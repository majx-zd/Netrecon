using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Avalonia.Media;

namespace NetReconDesk.Models;

/// <summary>Order = order of the groups when two match equally well.</summary>
public enum SearchCategory { Devices, Ports, Configs, Alerts, Settings, Pages, Sites }

/// <summary>One thing the global search can find. The index is thrown away and built again each time the search opens.</summary>
public sealed class SearchItem
{
    public required SearchCategory Category { get; init; }
    public required string Title { get; init; }
    public string Detail { get; init; } = "";
    public string IconKey { get; init; } = "";
    /// <summary>Colour of the icon, null = muted. Asked for on the UI thread; the index is partly built on another one.</summary>
    public Func<IBrush>? Brush { get; init; }
    /// <summary>Site to switch to first, "" = it belongs to the open site or to none.</summary>
    public string OtherSite { get; init; } = "";
    /// <summary>Page to open.</summary>
    public string Page { get; init; } = "";
    /// <summary>Selects the item once the page is open. Returns what to scroll to: a row of a list, or the x:Name of a control.</summary>
    public Func<Task<object?>>? Select { get; init; }

    /// <summary>Other names it is known by (IP, MAC, port number). A match here counts like one in the title.</summary>
    public IEnumerable<string> Names { init => _names = value.Where(n => n.Length > 0).Select(SearchText.Fold).ToArray(); }
    /// <summary>Everything else that should find it.</summary>
    public string Text { init => _text = SearchText.Fold(value); }
    /// <summary>Config lines. The item is found when one line has every word; the line is shown and opened.</summary>
    public IReadOnlyList<ConfigLine> Lines { init { _lines = value; _folded = value.Select(l => SearchText.Fold(l.Text)).ToArray(); } }
    public Func<ConfigLine, Task<object?>>? SelectLine { get; init; }

    private string[] _names = Array.Empty<string>();
    private string _text = "";
    private IReadOnlyList<ConfigLine> _lines = Array.Empty<ConfigLine>();
    private string[] _folded = Array.Empty<string>();
    private string? _title, _all;

    public SearchHit? Match(string query, string[] words)
    {
        _title ??= SearchText.Fold(Title);
        _all ??= string.Join('\n', _names.Prepend(_title).Append(SearchText.Fold(Detail)).Append(_text).Append(SearchText.Fold(OtherSite)));
        int score = 0;
        if (words.All(w => _all.Contains(w, StringComparison.Ordinal)))
        {
            score = 10;
            foreach (var n in _names.Prepend(_title))
                score = Math.Max(score, n == query ? 100 : n.StartsWith(query, StringComparison.Ordinal) ? 80 : SearchText.StartsWord(n, query) ? 65 :
                    n.Contains(query, StringComparison.Ordinal) ? 50 : words.All(w => n.Contains(w, StringComparison.Ordinal)) ? 40 : 0);
        }
        ConfigLine? line = null;
        int more = 0;
        if (score == 0)
        {
            for (int i = 0; i < _folded.Length; i++)
                if (words.All(w => _folded[i].Contains(w, StringComparison.Ordinal))) { if (line is null) line = _lines[i]; else more++; }
            if (line is null) return null;
            score = 20;
        }
        return new SearchHit(this, score + (OtherSite.Length == 0 ? 5 : 0), line, more);
    }
}

public sealed record SearchHit(SearchItem Item, int Score, ConfigLine? Line, int MoreLines);

public static class SearchText
{
    /// <summary>Lower case without accents (č → c, đ → d), one character for one, so a position in the result is the same in the original.</summary>
    public static string Fold(string s) => string.Create(s.Length, s, (to, from) => { for (int i = 0; i < to.Length; i++) to[i] = Fold(from[i]); });

    private static char Fold(char c)
    {
        if (c < 128) return char.ToLowerInvariant(c);
        c = char.ToLowerInvariant(c);
        if (c == 'đ') return 'd';
        if (char.IsSurrogate(c)) return c;
        var d = c.ToString().Normalize(NormalizationForm.FormD);
        return d.Length > 1 && CharUnicodeInfo.GetUnicodeCategory(d[1]) == UnicodeCategory.NonSpacingMark ? d[0] : c;
    }

    /// <summary>A MAC address typed in any style (aa:bb…, aa-bb…, aabb.ccdd…, or the start of one) also looks like this in the index.</summary>
    public static string BareMac(string mac) => mac.Replace(":", "").Replace("-", "").Replace(".", "");
    private static readonly Regex MacLike = new(@"^([0-9a-f]{2}([:-][0-9a-f]{2})+|[0-9a-f]{4}(\.[0-9a-f]{4}){1,2})$", RegexOptions.Compiled);

    public static (string query, string[] words) Parse(string typed)
    {
        var words = Fold(typed).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
            .Select(w => MacLike.IsMatch(w) && !Regex.IsMatch(w, @"^\d+\.\d+$") ? BareMac(w) : w).ToArray();
        return (string.Join(' ', words), words);
    }

    public static bool StartsWord(string text, string word)
    {
        for (int i = text.IndexOf(word, StringComparison.Ordinal); i >= 0; i = text.IndexOf(word, i + 1, StringComparison.Ordinal))
            if (i == 0 || !char.IsLetterOrDigit(text[i - 1])) return true;
        return false;
    }

    // ------------------------------------------------------------------ secrets in configs

    private static readonly Regex RosSecret = new(@"([\w-]*(?:password|passphrase|secret|(?<!public-)key))=(""(?:[^""\\]|\\.)*""|\S+)", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex RosName = new(@"\bname=(""(?:[^""\\]|\\.)*""|\S+)", RegexOptions.Compiled);
    private static readonly Regex CliSecret = new(@"\b(password|passwd|passphrase|secret|community|key-string|pre-shared-key|psk|auth|priv|key|version 2c|version 1)\s+\S.*$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>Hides passwords, keys and SNMP communities, so they never show up while someone looks over your shoulder.</summary>
    public static ConfigLine Mask(ConfigLine l)
    {
        var (text, section) = (Mask(l.Text, l.Section), Mask(l.Section, l.Section));
        return text == l.Text && section == l.Section ? l : l with { Text = text, Section = section };
    }

    private static string Mask(string text, string section)
    {
        var t = RosSecret.Replace(text, "$1=•••");
        if (section.StartsWith("/snmp community", StringComparison.Ordinal)) t = RosName.Replace(t, "name=•••");
        return section.StartsWith('/') ? t : CliSecret.Replace(t, "$1 •••");
    }
}
