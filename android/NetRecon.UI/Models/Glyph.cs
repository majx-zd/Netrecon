namespace NetRecon.UI.Models;

public static class Glyph
{
    public const string Internet = "internet", Router = "router", Switch = "switch", Ap = "ap", Server = "server", Pc = "pc", Laptop = "laptop",
        Phone = "phone", Printer = "printer", Camera = "camera", Nas = "nas", Hub = "hub", Vpn = "vpn", Unknown = "unknown";

    public static string FromHostType(string t) => t switch
    {
        "router" or "firewall" => Router,
        "switch" => Switch,
        "access-point" => Ap,
        "domain-controller" or "windows-server" or "hypervisor" or "bmc/oob" or "linux" => Server,
        "nas" => Nas,
        "printer" => Printer,
        "camera/nvr" => Camera,
        "voip" or "mobile" or "this-scanner" => Phone,
        "windows" or "apple-mac" => Pc,
        _ => Unknown,
    };
}
