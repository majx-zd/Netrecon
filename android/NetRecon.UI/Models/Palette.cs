using Avalonia.Media;

namespace NetRecon.UI.Models;

public static class Palette
{
    public static readonly Color Accent = Color.Parse("#FF8A1E");
    public static readonly Color Blue = Color.Parse("#4FC3F7");
    public static readonly Color Green = Color.Parse("#81C784");
    public static readonly Color Purple = Color.Parse("#BA68C8");
    public static readonly Color Yellow = Color.Parse("#FFD54F");
    public static readonly Color Red = Color.Parse("#EF5350");
    public static readonly Color Muted = Color.Parse("#8A93A3");
    public static readonly Color Teal = Color.Parse("#4DB6AC");
    public static readonly Color Pink = Color.Parse("#F06292");

    public static Color Severity(string sev) => sev switch
    {
        "critical" => Red, "high" => Accent, "medium" => Yellow, "low" => Blue, _ => Muted,
    };

    public static IBrush SeverityBrush(string sev) => new SolidColorBrush(Severity(sev));

    /// <summary>Device type -> colour (matches the HTML report's topology roughly).</summary>
    public static Color Type(string type) => type switch
    {
        "router" or "firewall" => Accent,
        "switch" or "access-point" => Blue,
        "domain-controller" or "server" or "hypervisor" or "nas" or "bmc/oob" => Purple,
        "windows" or "workstation" or "linux" or "mac" => Green,
        "printer" or "camera/nvr" or "iot" or "voip" or "ups" or "tv/media" => Yellow,
        "mobile" => Pink,
        "this-scanner" => Teal,
        "internet" => Red,
        _ => Muted,
    };

    public static IBrush TypeBrush(string type) => new SolidColorBrush(Type(type));

    /// <summary>Wi-Fi security class colour: open=red, weak=orange, ok(WPA2)=green, strong(WPA3)=blue.</summary>
    public static Color Wifi(string cls) => cls switch
    {
        "open" => Red, "weak" => Accent, "strong" => Blue, _ => Green,
    };
}
