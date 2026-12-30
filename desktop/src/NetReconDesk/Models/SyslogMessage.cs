using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace NetReconDesk.Models;

/// <summary>One syslog message as it was received: parsed fields, and one tab-separated line in the log file.</summary>
public sealed class SyslogMessage
{
    /// <summary>Counts up while the app runs; 0 = read back from a file.</summary>
    public long Seq { get; set; }
    /// <summary>When it arrived at this PC (whole milliseconds). Device clocks are often wrong, so theirs is only kept as text.</summary>
    public DateTime Time { get; init; }
    /// <summary>Address the packet came from.</summary>
    public string Ip { get; init; } = "";
    /// <summary>Host name inside the message ("" = none).</summary>
    public string Host { get; init; } = "";
    /// <summary>0 emergency … 7 debug.</summary>
    public int Severity { get; init; } = 5;
    public string Facility { get; init; } = "";
    /// <summary>Program, Cisco mnemonic or MikroTik topics.</summary>
    public string Tag { get; init; } = "";
    public string DeviceTime { get; init; } = "";
    public string Text { get; init; } = "";

    public static readonly string[] SeverityNames = { "emergency", "alert", "critical", "error", "warning", "notice", "info", "debug" };
    private static readonly string[] Facilities =
    {
        "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
        "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
    };
    public string SeverityName => SeverityNames[Severity];

    // ------------------------------------------------------------------ parsing

    private const int MaxText = 8192;
    private const string Month = "(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)";
    // every pattern is anchored or bounded: anybody on the network can send us any text
    private static readonly Regex Pri = new(@"^<(\d{1,3})>", RegexOptions.CultureInvariant);
    private static readonly Regex Stamp = new($@"^[*.]?({Month} {{1,2}}\d{{1,2}}(?: \d{{4}})? \d{{2}}:\d{{2}}:\d{{2}}(?:\.\d{{1,9}})?|\d{{4}}-\d{{2}}-\d{{2}}[T ]\d{{2}}:\d{{2}}:\d{{2}}(?:[.,]\d{{1,9}})?(?:Z|[+-]\d{{2}}:?\d{{2}})?)(?: |$)", RegexOptions.CultureInvariant);
    private static readonly Regex Cisco = new(@"%([A-Z][A-Z0-9_]{0,40}(?:-[A-Z0-9_]{1,40}){0,3}-([0-7])-[A-Z0-9_]{1,60}): ?", RegexOptions.CultureInvariant);
    private static readonly Regex CiscoStamp = new($@"^[*.]?{Month} {{1,2}}\d{{1,2}}\b", RegexOptions.CultureInvariant);
    private static readonly Regex Topics = new(@"^([a-z0-9-]{1,30}(?:,[a-z0-9-]{1,30}){1,8})(?:: ?| )", RegexOptions.CultureInvariant);
    private static readonly Regex Program = new(@"^([A-Za-z0-9_./-]{1,48})(?:\[\d{1,10}\])?: ?", RegexOptions.CultureInvariant);

    public static SyslogMessage Parse(ReadOnlySpan<byte> packet, string ip, DateTime time)
    {
        time = new DateTime(time.Ticks - time.Ticks % TimeSpan.TicksPerMillisecond, time.Kind);
        var s = Clean(Decode(packet));
        int severity = -1;
        string facility = "", host = "", tag = "", devTime = "";
        if (Pri.Match(s) is { Success: true } p && int.Parse(p.Groups[1].Value) is <= 191 and var pri)
        {
            severity = pri & 7;
            facility = Facilities[pri >> 3];
            s = s[p.Length..].TrimStart();
        }

        if (s.StartsWith("1 ", StringComparison.Ordinal) && Rfc5424(s) is { } r) (devTime, host, tag, s) = r;
        else if (Cisco.Match(s, 0, Math.Min(s.Length, 240)) is { Success: true } c)
        {
            // "45: core-sw: *Dec 26 10:11:12.345 CET: %LINK-3-UPDOWN: …": number, name and clock are all optional
            foreach (var part in s[..c.Index].Split(": ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var t = part.TrimEnd(':');
                if (CiscoStamp.IsMatch(t)) devTime = t.TrimStart('*', '.');
                else if (t.Length is > 0 and <= 64 && !t.All(char.IsAsciiDigit) && !t.Contains(' ')) host = t;
            }
            tag = c.Groups[1].Value;
            if (severity < 0) severity = c.Groups[2].Value[0] - '0';
            s = s[(c.Index + c.Length)..];
        }
        else
        {
            if (Stamp.Match(s) is { Success: true } st)
            {
                devTime = st.Groups[1].Value;
                s = s[st.Length..].TrimStart();
                var sp = s.IndexOf(' ');
                // the word after the clock is the host name, unless it already is the program ("sshd[12]:") or MikroTik topics
                if (sp is > 0 and <= 255 && s[sp - 1] != ':' && !IsTopics(s)) { host = s[..sp]; s = s[(sp + 1)..].TrimStart(); }
            }
            if (IsTopics(s))
            {
                var t = Topics.Match(s);
                tag = t.Groups[1].Value;
                if (severity < 0) severity = TopicSeverity(tag);
                s = s[t.Length..];
            }
            else if (s.StartsWith("CEF:", StringComparison.Ordinal) && s.Split('|', 8) is { Length: 8 } f)
            {
                tag = f[2];
                if (severity < 0 && int.TryParse(f[6], out var n)) severity = n switch { >= 9 => 2, >= 7 => 3, >= 4 => 4, _ => 6 };
            }
            else if (Program.Match(s) is { Success: true } g) { tag = g.Groups[1].Value; s = s[g.Length..]; }
        }
        return new SyslogMessage
        {
            Time = time, Ip = ip, Host = host == "-" ? "" : host, Tag = tag, DeviceTime = devTime, Facility = facility,
            Severity = severity < 0 ? 5 : severity,            // RFC 3164: without a priority it counts as "notice"
            Text = s.Trim() is var x && x.Length > MaxText ? x[..MaxText] + "…" : x,
        };
    }

    /// <summary>RFC 5424: "1 time host app procid msgid [data] text". Null when it only looks like one.</summary>
    private static (string time, string host, string tag, string text)? Rfc5424(string s)
    {
        var f = s.Split(' ', 7);
        if (f.Length < 7 || !(f[1] == "-" || Stamp.IsMatch(f[1]))) return null;
        var rest = f[6];
        int i = 0;
        if (rest.StartsWith('-')) i = 1;
        else
            while (i < rest.Length && rest[i] == '[')
            {
                bool quoted = false;
                for (i++; i < rest.Length && (quoted || rest[i] != ']'); i++)
                    if (rest[i] == '\\') i++;
                    else if (rest[i] == '"') quoted = !quoted;
                i++;
            }
        i = Math.Min(i, rest.Length);
        var data = rest[..i] is "-" ? "" : rest[..i];
        var text = rest[i..].TrimStart(' ', '\uFEFF');
        return (f[1] == "-" ? "" : f[1], f[2], f[3] != "-" ? f[3] : f[5] != "-" ? f[5] : "", data.Length == 0 ? text : text.Length == 0 ? data : $"{text}  {data}");
    }

    private static bool IsTopics(string s) => Topics.Match(s) is { Success: true } m && TopicSeverity(m.Groups[1].Value) >= 0;

    /// <summary>RouterOS puts the level into the topics ("system,info,account").</summary>
    private static int TopicSeverity(string topics)
    {
        var t = topics.Split(',');
        return t.Contains("critical") ? 2 : t.Contains("error") ? 3 : t.Contains("warning") ? 4 : t.Contains("info") ? 6 : t.Contains("debug") ? 7 : -1;
    }

    private static readonly Encoding Utf8 = new UTF8Encoding(false, true);
    private static readonly Encoding Ansi = CodePagesEncodingProvider.Instance.GetEncoding(1250) ?? Encoding.Latin1;
    private static string Decode(ReadOnlySpan<byte> b)
    {
        try { return Utf8.GetString(b); }
        catch (DecoderFallbackException) { return Ansi.GetString(b); }          // comments typed in WinBox are in the Windows code page
    }

    /// <summary>One line without control characters (also Unicode direction marks), so a message can't forge a second line in the file.</summary>
    private static string Clean(string s)
    {
        s = s.TrimEnd('\0', '\r', '\n', ' ').TrimStart('\uFEFF');
        var sb = new StringBuilder(s.Length);
        foreach (var c in s) sb.Append(char.IsControl(c) || c is '\u2028' or '\u2029' or (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069') ? ' ' : c);
        return sb.ToString();
    }

    // ------------------------------------------------------------------ log file

    public const string FileHeader = "# time\tsender\tname in message\tseverity\tfacility\ttag\tdevice clock\tmessage";
    private const string TimeFormat = "yyyy-MM-dd HH:mm:ss.fff";

    public string ToLine() => string.Join('\t', Time.ToString(TimeFormat, CultureInfo.InvariantCulture), Ip, Host, SeverityName, Facility, Tag, DeviceTime, Text);

    public static SyslogMessage? FromLine(string line)
    {
        var f = line.Split('\t', 8);
        if (f.Length < 8 || !DateTime.TryParseExact(f[0], TimeFormat, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)) return null;
        var sev = Array.IndexOf(SeverityNames, f[3]);
        return new SyslogMessage { Time = t, Ip = f[1], Host = f[2], Severity = sev < 0 ? 5 : sev, Facility = f[4], Tag = f[5], DeviceTime = f[6], Text = f[7] };
    }
}

/// <summary>What the page lets through. Every word must occur somewhere; "two words" in quotes stay together; -word must not occur.</summary>
public sealed class SyslogFilter
{
    private readonly string _ip;
    private readonly int _maxSeverity;
    private readonly List<(string word, bool not)> _words = new();
    private readonly Func<string, string> _nameOf;

    /// <param name="ip">Sender ("" = all).</param>
    /// <param name="maxSeverity">7 = all, 3 = errors and worse.</param>
    /// <param name="nameOf">Name shown for an address, so a search for it works too.</param>
    public SyslogFilter(string ip, int maxSeverity, string search, Func<string, string> nameOf)
    {
        _ip = ip;
        _maxSeverity = maxSeverity;
        _nameOf = nameOf;
        foreach (Match m in Regex.Matches(search ?? "", @"(-?)(?:""([^""]*)""?|(\S+))"))
        {
            var w = m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value;
            if (w.Trim().Length > 0) _words.Add((w, m.Groups[1].Length > 0));
        }
    }

    public bool Match(SyslogMessage m)
    {
        if (_ip.Length > 0 && m.Ip != _ip || m.Severity > _maxSeverity) return false;
        foreach (var (w, not) in _words)
            if ((Has(m.Text, w) || Has(m.Tag, w) || Has(m.Ip, w) || Has(m.Host, w) || Has(m.Facility, w) || Has(m.SeverityName, w) || Has(_nameOf(m.Ip), w)) == not) return false;
        return true;
    }

    private static bool Has(string s, string w) => s.Contains(w, StringComparison.OrdinalIgnoreCase);
}
