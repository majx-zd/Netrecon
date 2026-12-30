using System.Collections.Generic;
using System.Linq;
using Avalonia.Media;

namespace NetReconDesk.Models;

/// <summary>
/// Colours used from C#. The properties give the colour of the theme shown right now, so drawing code reads them in Render.
/// Anything bound in a view takes a brush from <see cref="Brush"/>: those brushes change colour by themselves when the
/// theme is switched. The XAML side of the same palette is Styles/Theme.axaml.
/// </summary>
public static class Palette
{
    /// <summary>One colour of the palette, in both themes. The light one is dark enough for text on white.</summary>
    private sealed record Pair(Color Dark, Color Light)
    {
        public Color Now => IsLight ? Light : Dark;
        public SolidColorBrush Brush { get; } = new(Dark);
    }

    private static readonly List<Pair> Pairs = new();
    private static Pair Def(string dark, string light) { var p = new Pair(Color.Parse(dark), Color.Parse(light)); Pairs.Add(p); return p; }

    private static readonly Pair
        PAccent = Def("#FF8A1E", "#AD4E00"), PBlue = Def("#4FC3F7", "#0271B0"), PGreen = Def("#81C784", "#2A7A30"),
        PPurple = Def("#BA68C8", "#8E24AA"), PYellow = Def("#FFD54F", "#8A6100"), PRed = Def("#EF5350", "#C62828"),
        PMuted = Def("#8A93A3", "#59626F"), PTeal = Def("#4DB6AC", "#00766A"), PPink = Def("#F06292", "#C2185B"),
        PInk = Def("#E6E9EF", "#1C2128"), PSoft = Def("#C8CDD6", "#3D4552"), PIdle = Def("#5A6270", "#8A94A3"),
        // map colours that are not in the list above (see Controls/NetMapPainter.VlanColors)
        PDeepOrange = Def("#FF8A65", "#BF4A1F"), PViolet = Def("#9575CD", "#5E3EA8"), PLime = Def("#AED581", "#56791B"), PRose = Def("#E57373", "#B04545"),
        PPatch = Def("#B0BEC5", "#56666E"), POther = Def("#90A4AE", "#546E7A"),
        // log lines (the terminal colours of Theme.axaml)
        PLogGood = Def("#98C379", "#3B7A1E"), PLogWarn = Def("#E5C07B", "#8A5F00"), PLogError = Def("#E06C75", "#C0303B"),
        PLogInfo = Def("#61AFEF", "#1767B0"), PLogDim = Def("#5C6370", "#66707F");

    /// <summary>True while the light theme is shown. Set by ThemeService only.</summary>
    public static bool IsLight { get; private set; }

    public static void Use(bool light)
    {
        IsLight = light;
        foreach (var p in Pairs) p.Brush.Color = p.Now;
    }

    public static Color Accent => PAccent.Now;
    public static Color Blue => PBlue.Now;
    public static Color Green => PGreen.Now;
    public static Color Purple => PPurple.Now;
    public static Color Yellow => PYellow.Now;
    public static Color Red => PRed.Now;
    public static Color Muted => PMuted.Now;
    public static Color Teal => PTeal.Now;
    public static Color Pink => PPink.Now;
    /// <summary>Normal text.</summary>
    public static Color Ink => PInk.Now;
    /// <summary>Text one step quieter than <see cref="Ink"/>.</summary>
    public static Color Soft => PSoft.Now;
    /// <summary>Something that is off or not in use.</summary>
    public static Color Idle => PIdle.Now;

    // surfaces of the drawn maps, charts and hover cards
    public static Color MapBg => Pick("#14171C", "#FAFBFC");
    public static Color MapGrid => Pick("#1A1E24", "#E9ECF1");
    public static Color Track => Pick("#22272F", "#E2E6EC");
    public static Color Line => Pick("#2A2F38", "#D5DAE2");
    public static Color Card => Pick("#1F2329", "#FFFFFF");
    public static Color CardLine => Pick("#3A414D", "#C0C7D2");
    public static Color Dimmed => Pick("#4A525F", "#A3ACB9");
    public static Color Hint => Pick("#6B7380", "#66707F");
    public static Color Tip => Pick("#F2101318", "#F7FFFFFF");
    /// <summary>Ring or tint around the thing under the mouse.</summary>
    public static Color Hover => Pick("#FFFFFF", "#1C2128");

    public static Color Pick(string dark, string light) => Color.Parse(IsLight ? light : dark);

    /// <summary>The colour of the current theme for a palette colour of either theme. Other colours come back unchanged.</summary>
    public static Color Themed(Color c) => Find(c)?.Now ?? c;

    /// <summary>The colour of the given theme, whatever the app shows (exported pictures).</summary>
    public static Color For(Color c, bool light) => Find(c) is not { } p ? c : light ? p.Light : p.Dark;

    /// <summary>The dark-theme colour, for what is drawn dark in both themes (the rack hardware).</summary>
    public static Color OnDark(Color c) => Find(c)?.Dark ?? c;

    /// <summary>Brush for a palette colour that follows the theme. Other colours get a plain fixed brush.</summary>
    public static IBrush Brush(Color c) => Find(c)?.Brush ?? new SolidColorBrush(c);
    public static IBrush Brush(string hex) => Brush(Color.Parse(hex));

    private static Pair? Find(Color c) => Pairs.FirstOrDefault(p => p.Dark == c || p.Light == c);

    public static Color Severity(string sev) => sev switch
    {
        "critical" => Red, "high" => Accent, "medium" => Yellow, "low" => Blue, _ => Muted,
    };

    public static IBrush SeverityBrush(string sev) => Brush(Severity(sev));

    /// <summary>Device type -> colour (matches the HTML report's topology roughly).</summary>
    public static Color Type(string type) => type switch
    {
        "router" or "firewall" => Accent,
        "switch" or "access-point" => Blue,
        "domain-controller" or "server" or "windows-server" or "hypervisor" or "nas" or "bmc/oob" => Purple,
        "windows" or "workstation" or "linux" or "mac" or "apple-mac" => Green,
        "printer" or "camera/nvr" or "iot" or "voip" or "ups" or "ups/pdu" or "tv/media" or "media/iot" => Yellow,
        "mobile" => Pink,
        "this-scanner" => Teal,
        "internet" => Red,
        _ => Muted,
    };

    public static IBrush TypeBrush(string type) => Brush(Type(type));
    /// <summary>Wi-Fi security class colour: open=red, weak=orange, ok(WPA2)=green, strong(WPA3)=blue.</summary>
    public static Color Wifi(string cls) => cls switch
    {
        "open" => Red, "weak" => Accent, "strong" => Blue, _ => Green,
    };

    /// <summary>The same names with the dark-theme colours, for the rack canvas and faceplates.</summary>
    public static class Dark
    {
        public static Color Accent => PAccent.Dark;
        public static Color Blue => PBlue.Dark;
        public static Color Green => PGreen.Dark;
        public static Color Purple => PPurple.Dark;
        public static Color Yellow => PYellow.Dark;
        public static Color Red => PRed.Dark;
        public static Color Muted => PMuted.Dark;
        public static Color Teal => PTeal.Dark;
        public static Color Pink => PPink.Dark;
    }
}
