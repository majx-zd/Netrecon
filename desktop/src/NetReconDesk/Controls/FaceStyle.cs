using System.Text.RegularExpressions;
using Avalonia.Media;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>
/// How a device's front panel looks in the rack: finish colours, trim and wordmark of the manufacturer, so a UniFi
/// switch reads as silver with its display, a Cisco as dark with the blue logo, a MikroTik desktop box as white, etc.
/// Our own drawing in each vendor's colours; no vendor artwork is used.
/// </summary>
public sealed record FaceStyle
{
    public Color Top { get; init; } = Color.Parse("#343A45");
    public Color Mid { get; init; } = Color.Parse("#2C313A");
    public Color Bottom { get; init; } = Color.Parse("#252A32");
    public Color Border { get; init; } = Color.Parse("#414956");
    public Color Ear { get; init; } = Color.Parse("#323844");
    public Color Text { get; init; } = Color.Parse("#E6E9EF");
    public Color Muted { get; init; } = Color.Parse("#8A93A3");
    public Color Label { get; init; } = Color.Parse("#8A93A3");
    public Color Grip { get; init; } = Color.Parse("#5A6270");
    public bool Light { get; init; }
    public Color? Band { get; init; }
    public string Logo { get; init; } = "";
    public Color LogoColor { get; init; } = Colors.White;
    public double LogoSize { get; init; } = 13;
    public bool LogoBold { get; init; } = true;
    public bool LogoItalic { get; init; }
    /// <summary>Small touch display left of the ports (UniFi Pro / Enterprise switches, UDM).</summary>
    public bool Display { get; init; }

    public static readonly FaceStyle Default = new();

    private static FaceStyle Dark(string top, string mid, string bottom, string border) => new()
    {
        Top = Color.Parse(top), Mid = Color.Parse(mid), Bottom = Color.Parse(bottom), Border = Color.Parse(border), Ear = Color.Parse(mid),
    };

    private static FaceStyle LightFinish(string top, string mid, string bottom) => new()
    {
        Top = Color.Parse(top), Mid = Color.Parse(mid), Bottom = Color.Parse(bottom), Border = Color.Parse("#9EA6B0"), Ear = Color.Parse(mid),
        Text = Color.Parse("#1C2026"), Muted = Color.Parse("#4E5662"), Label = Color.Parse("#4E5662"), Grip = Color.Parse("#8A93A3"), Light = true,
    };

    /// <summary>Manufacturer from the catalog model, else guessed from the scanned model / name.</summary>
    public static string VendorOf(RackDevice d)
    {
        if (DeviceCatalog.Get(d.CatalogId) is { } m) return m.Vendor;
        var s = d.Model + " " + d.Name;
        if (RackDevice.IsMikrotik(s)) return "MikroTik";
        if (Regex.IsMatch(s, @"ubiquiti|unifi|\bUSW|\bUDM|\bUCG|\bU[67]-", RegexOptions.IgnoreCase)) return "Ubiquiti";
        if (Regex.IsMatch(s, @"cisco|catalyst|meraki|\bISR ?\d{4}|\bC[19]\d00|\bSG[235]\d0|\bCBS\d", RegexOptions.IgnoreCase)) return "Cisco";
        if (Regex.IsMatch(s, @"linksys|velop|\bLGS\d{3}|\bLAPAC|\bLAPN\d|\bLRT2\d\d|\bWRT\d|\bEA\d{4}\b|\bMR\d{4}\b|\bMX\d{4}\b|\bMBE\d{4}|\bWHW\d{4}", RegexOptions.IgnoreCase)) return "Linksys";
        if (Regex.IsMatch(s, @"tp-?link|omada|\bTL-|\bSG3\d{3}|\bER\d{3}", RegexOptions.IgnoreCase)) return "TP-Link";
        if (Regex.IsMatch(s, @"planet|\bGS-\d{4}", RegexOptions.IgnoreCase)) return "Planet";
        if (Regex.IsMatch(s, @"fortinet|fortigate", RegexOptions.IgnoreCase)) return "Fortinet";
        if (Regex.IsMatch(s, @"netgear|\bGS\d{3}(T|TP|E)?\b|\bXS\d{3}", RegexOptions.IgnoreCase)) return "Netgear";
        if (Regex.IsMatch(s, @"d-?link|\bDGS-|\bDXS-|\bDES-|\bDAP-", RegexOptions.IgnoreCase)) return "D-Link";
        if (Regex.IsMatch(s, @"zyxel|\bGS19\d\d|\bXG?S19\d\d|USG ?FLEX|\bNWA", RegexOptions.IgnoreCase)) return "Zyxel";
        if (Regex.IsMatch(s, @"aruba|instant on", RegexOptions.IgnoreCase)) return "Aruba";
        if (Regex.IsMatch(s, @"\bHPE?\b|hewlett|procurve|officeconnect|proliant", RegexOptions.IgnoreCase)) return "HPE";
        if (Regex.IsMatch(s, @"\bdell\b|powerconnect|powerswitch|poweredge|idrac", RegexOptions.IgnoreCase)) return "Dell";
        if (Regex.IsMatch(s, @"levelone|level one|\bGES-|\bGSW-", RegexOptions.IgnoreCase)) return "LevelOne";
        if (Regex.IsMatch(s, @"synology", RegexOptions.IgnoreCase)) return "Synology";
        if (Regex.IsMatch(s, @"huawei|\bS57\d\d|\bAR6\d{2}|airengine|echolife|\bHG8\d{3}", RegexOptions.IgnoreCase)) return "Huawei";
        if (Regex.IsMatch(s, @"\bZTE\b|ZXR10|ZXA10|ZXHN", RegexOptions.IgnoreCase)) return "ZTE";
        if (Regex.IsMatch(s, @"cambium|cnpilot|cnmatrix|epmp|cnwave", RegexOptions.IgnoreCase)) return "Cambium";
        if (Regex.IsMatch(s, @"hikvision|\bDS-\d", RegexOptions.IgnoreCase)) return "Hikvision";
        if (Regex.IsMatch(s, @"dahua|\bIPC-H|\bPFS\d{4}|\bDHI-", RegexOptions.IgnoreCase)) return "Dahua";
        if (Regex.IsMatch(s, @"\bDVC\b", RegexOptions.IgnoreCase)) return "DVC";
        return "";
    }

    public static FaceStyle For(RackDevice d)
    {
        var cm = DeviceCatalog.Get(d.CatalogId);
        var model = cm?.Model ?? d.Model;
        if (d.Kind == "patch")
            return Dark("#1E2125", "#191B1F", "#141619", "#30343A") with { Label = Color.Parse("#D0D4DA"), Logo = "CAT6", LogoColor = Color.Parse("#6B7380"), LogoSize = 10 };
        switch (VendorOf(d))
        {
            case "MikroTik":
                // small desktop boxes and the RB4011 are white, the rest is dark graphite
                if (cm?.Desktop == true && !Regex.IsMatch(model, "RB5009|CRS112|CSS610") || Regex.IsMatch(model, @"RB4011|hEX|hAP|cAP|CRS305|CRS310", RegexOptions.IgnoreCase))
                    return LightFinish("#F7F8FA", "#ECEEF1", "#DADEE3") with { Logo = "MikroTik", LogoColor = Color.Parse("#2B3038"), LogoSize = 12 };
                if (Regex.IsMatch(model, "RB5009", RegexOptions.IgnoreCase))
                    return LightFinish("#C9CDD2", "#B7BCC2", "#A3A9B0") with { Logo = "MikroTik", LogoColor = Color.Parse("#1C2026"), LogoSize = 12 };
                return Dark("#2D3136", "#25282C", "#1D2023", "#3C4148") with { Logo = "MikroTik", LogoColor = Color.Parse("#E3E6EA"), LogoSize = 12 };
            case "Ubiquiti" when Regex.IsMatch(model, @"airFiber|airMAX|LiteBeam|PowerBeam|NanoStation|Rocket|Wave|LiteAP|Loco|\bAF", RegexOptions.IgnoreCase):
                return LightFinish("#F4F5F7", "#E6E8EB", "#D2D6DB") with { Logo = "UISP", LogoColor = Color.Parse("#0559C9"), LogoSize = 13 };
            case "Ubiquiti" when cm?.MenuType is "nvr" or "cam":
                return LightFinish("#F1F3F5", "#E1E4E8", "#C9CED4") with { Logo = "Protect", LogoColor = Color.Parse("#006FFF"), LogoSize = 12 };
            case "Ubiquiti":
                return LightFinish("#F1F3F5", "#E1E4E8", "#C9CED4") with
                {
                    Logo = "UniFi", LogoColor = Color.Parse("#006FFF"), LogoSize = 13, Band = Color.Parse("#B8D4FF"),
                    Display = cm is not null && !cm.Desktop && cm.Kind is "switch" or "router" && cm.PortCount >= 11,
                };
            case "Cisco":
                return Dark("#3A3F45", "#2E3237", "#23262A", "#4A5057") with { Logo = "cisco", LogoColor = Color.Parse("#049FD9"), LogoSize = 14, Band = Color.Parse("#049FD9") };
            case "Linksys" when Regex.IsMatch(model, @"Velop|\bMX\d|\bMBE|\bWHW", RegexOptions.IgnoreCase):
                return LightFinish("#F7F8FA", "#ECEEF1", "#DADEE3") with { Logo = "LINKSYS", LogoColor = Color.Parse("#2B3038"), LogoSize = 11.5 };
            case "Linksys":
                return Dark("#26292E", "#1F2226", "#181A1D", "#373B41") with { Logo = "LINKSYS", LogoColor = Color.Parse("#F2F4F7"), LogoSize = 11.5, Band = Color.Parse("#1E88C8") };
            case "TP-Link":
                return Dark("#33373C", "#2A2D31", "#212427", "#40454B") with { Logo = "omada", LogoColor = Color.Parse("#33C2B4"), LogoSize = 13 };
            case "Planet":
                return Dark("#4A5058", "#3D424A", "#30353C", "#5A6069") with { Logo = "PLANET", LogoColor = Color.Parse("#5AA9F5"), LogoSize = 12, LogoItalic = true };
            case "Fortinet":
                return Dark("#2B2B2E", "#222225", "#1A1A1C", "#3A3A3E") with { Logo = "FORTINET", LogoColor = Color.Parse("#EE3124"), LogoSize = 11.5, Band = Color.Parse("#EE3124") };
            case "Netgear":
                return Dark("#2C3038", "#23272E", "#1B1E24", "#3A3F48") with { Logo = "NETGEAR", LogoColor = Color.Parse("#E6E9EF"), LogoSize = 11.5, Band = Color.Parse("#5B3FA0") };
            case "D-Link":
                return Dark("#30353B", "#272B30", "#1F2226", "#40454C") with { Logo = "D-Link", LogoColor = Color.Parse("#22B1DA"), LogoSize = 13, LogoItalic = true };
            case "Zyxel":
                return LightFinish("#E8EBEE", "#D6DADF", "#C0C6CC") with { Logo = "ZYXEL", LogoColor = Color.Parse("#0064B4"), LogoSize = 12.5, Band = Color.Parse("#0064B4") };
            case "Aruba":
                if (Regex.IsMatch(model, "Instant On", RegexOptions.IgnoreCase))
                    return LightFinish("#F4F5F7", "#E5E8EB", "#CFD4D9") with { Logo = "aruba", LogoColor = Color.Parse("#FF8300"), LogoSize = 13 };
                return Dark("#33373C", "#2A2D31", "#202326", "#43484E") with { Logo = "aruba", LogoColor = Color.Parse("#FF8300"), LogoSize = 13 };
            case "HPE":
                return Dark("#2F3337", "#26292D", "#1D2023", "#3E4348") with { Logo = "HPE", LogoColor = Color.Parse("#01A982"), LogoSize = 13, Band = Color.Parse("#01A982") };
            case "Dell":
                return Dark("#2A2C30", "#212326", "#191A1D", "#3A3D42") with { Logo = "DELL", LogoColor = Color.Parse("#0A8FE3"), LogoSize = 12.5 };
            case "LevelOne":
                return Dark("#34383E", "#2B2E33", "#222529", "#44484E") with { Logo = "LevelOne", LogoColor = Color.Parse("#E03A3E"), LogoSize = 12 };
            case "Synology":
                return Dark("#33363A", "#2A2C30", "#212326", "#404348") with { Logo = "Synology", LogoColor = Color.Parse("#C8CDD6"), LogoSize = 12, LogoBold = false };
            case "Huawei":
                return Dark("#33363B", "#2A2D31", "#212327", "#42464C") with { Logo = "HUAWEI", LogoColor = Color.Parse("#E8343A"), LogoSize = 12, Band = Color.Parse("#C7000B") };
            case "ZTE":
                return Dark("#2E3238", "#25292E", "#1D2024", "#3D4248") with { Logo = "ZTE", LogoColor = Color.Parse("#1F8FE5"), LogoSize = 14, LogoItalic = true };
            case "Cambium":
                return Dark("#2F3236", "#26292C", "#1E2023", "#3E4246") with { Logo = "cambium", LogoColor = Color.Parse("#E6E9EE"), LogoSize = 12.5, Band = Color.Parse("#7AC143") };
            case "Hikvision":
                return LightFinish("#ECEEF0", "#DCDFE3", "#C6CBD0") with { Logo = "HIKVISION", LogoColor = Color.Parse("#D7000F"), LogoSize = 11.5 };
            case "Dahua":
                return Dark("#2D3034", "#25272B", "#1D1F22", "#3C3F44") with { Logo = "dahua", LogoColor = Color.Parse("#E8362C"), LogoSize = 13, LogoItalic = true };
            case "DVC":
                return Dark("#30343A", "#272A2F", "#1F2125", "#3F444A") with { Logo = "DVC", LogoColor = Color.Parse("#3D8BFD"), LogoSize = 13 };
            case "Internet":
                return LightFinish("#F5F6F8", "#E7EAED", "#D3D8DD") with
                {
                    Logo = NetSim.IspTypeOf(d) switch { "fiber" => "FIBER", "DSL" => "DSL", "cable" => "CABLE", "5G/LTE" => "5G", "satellite" => "SAT", "fixed wireless" => "WISP", _ => "WAN" },
                    LogoColor = Color.Parse("#1565C0"), LogoSize = 13, Band = Color.Parse("#1565C0"),
                };
            default:
                return Default;
        }
    }
}
