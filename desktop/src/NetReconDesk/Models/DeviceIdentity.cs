using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using NetReconDesk.Services;
using NetReconDesk.Services.Discovery;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Models;

/// <summary>
/// Says what every device of a scan is. Runs whenever a scan is loaded, so old scans profit too. Strongest evidence first: what the user
/// said, the model, how the device asked for its address (DHCP), its name, the comment at its DHCP lease, open ports, the maker of its
/// network card. The last ones are marked as a guess.
/// </summary>
public static class DeviceIdentity
{
    public const string OutdoorLabel = "Outdoor AP / antenna", ApLabel = "Wi-Fi AP", RecorderLabel = "Recorder (NVR)", CameraLabel = "Camera",
        TvLabel = "Smart TV", TvBoxLabel = "TV box", ConsoleLabel = "Game console", VpnLabel = "VPN peer";

    /// <summary>What the user can choose from: type code, label.</summary>
    public static readonly (string Type, string Label)[] Choices =
    {
        ("router", "Router / gateway"), ("firewall", "Firewall"), ("switch", "Switch"), ("access-point", ApLabel), ("access-point", OutdoorLabel),
        ("windows", "Windows PC"), ("windows-server", "Windows server"), ("linux", "Linux / Unix host"), ("apple-mac", "Apple Mac"), ("mobile", "Phone / tablet"),
        ("server", "Server"), ("nas", "NAS / storage"), ("hypervisor", "Hypervisor"), ("printer", "Printer / MFP"),
        ("camera/nvr", CameraLabel), ("camera/nvr", RecorderLabel), ("voip", "VoIP phone/PBX"),
        ("media/iot", TvLabel), ("media/iot", TvBoxLabel), ("media/iot", ConsoleLabel), ("iot", "IoT / smart device"), ("ups/pdu", "UPS / PDU"),
    };

    private const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.Compiled;
    private static Regex R(string p) => new(p, O);

    public sealed record Verdict(string Type, string Label, string Why, bool Guess = false);

    // ------------------------------------------------------------------ models

    private static readonly Regex
        MtSwitch = R(@"\bC[RS]S\d|\bRB260|net ?power|\bFTC\d|fiberbox|\bswos\b"),
        MtOutdoor = R(@"\bRB?wAP|\bwAP|net ?metal|net ?box|base ?box|omni ?tik|groove|\bmetal ?\d|mant ?box|\bmANT|\bRB?SXT|\bSXT|\bRB?LHG|\bLHG|\bRB?LDF|\bLDF|\bRB?DISC|\bDISC|\bQRT|dyna ?dish|\bcube|\bn?RAY|wireless wire|\bRB9(11|12|21|22)\D|\bRBD?(Groove|Metal|OmniTik|DynaDish|Cube)|ltap|-out\b"),
        MtAp = R(@"\bRB?D?cAP|\bcAP|\bRB?mAP|\bmAP|audience"),
        MtWifiRouter = R(@"\bhAP|\bRB?D52|\bRB9(31|41|51|52|62)|\bRBD?\d+\w*-\w*[2-6]\w*Hn|chateau|\bRB(751|2011\w*-2Hn|4011\w*-5Hac)|\bL009\w*-2Hax|\b[CEL]\d+\w*-\w*ax"),
        UbOutdoor = R(@"(nano|power|lite|giga|air|aero)[- ]?(beam|bridge)|nano ?station|\bloco\b|rocket|air ?fiber|\bAF-?\d|lite ?ap|\bLAP-|\b[PLN]BE-|\bbullet ?(m|ac|\d)|prism|\bwave\b|air ?grid|pico ?station|air ?max|\bUBB\b|\bUAP-?(AC-?)?(M|Mesh)\b|\bUAP-Outdoor|\bU[67][- ]?(Mesh|Outdoor)|\bUWB-XG|swiss ?army"),
        CambiumOutdoor = R(@"\bforce ?\d|epmp|\bpmp ?\d|\bptp ?\d|\bradio\b|cnwave|\bxv2-23|\be50[0-9]|\be5[1-9]\d|\be700"),
        CambiumAp = R(@"cnpilot|\be[46][0-9]{2}\b|\bxv[23]");

    private static bool IsMikrotik(string s) => s.Contains("mikrotik", StringComparison.OrdinalIgnoreCase) || s.Contains("routerboard", StringComparison.OrdinalIgnoreCase) || s.Contains("routeros", StringComparison.OrdinalIgnoreCase);

    /// <summary>From maker and model alone, or null. <paramref name="behindBridge"/>: its cable is in a port of its own LAN bridge, so it only passes the network on.</summary>
    public static Verdict? FromModel(string vendor, string model, bool isGateway, bool behindBridge)
    {
        if (model.Length == 0) return null;
        var all = $"{vendor} {model}";
        if (IsMikrotik(all))
        {
            if (isGateway) return new("router", "Router / gateway", "the network's gateway");
            if (MtSwitch.IsMatch(model)) return new("switch", "Switch", "model " + Short(model));
            if (MtOutdoor.IsMatch(model)) return new("access-point", OutdoorLabel, "outdoor model " + Short(model));
            if (MtAp.IsMatch(model)) return new("access-point", ApLabel, "model " + Short(model));
            if (MtWifiRouter.IsMatch(model))
                return behindBridge ? new("access-point", ApLabel, $"Wi-Fi router {Short(model)} working as an access point: its cable is in its own LAN bridge") : new("router", "Router / gateway", "model " + Short(model));
            return Regex.IsMatch(model, @"\bRB\w*\d{3}|\bCCR|\bhEX|\bL\d{3}|\bCHR\b", O) ? new("router", "Router / gateway", "model " + Short(model)) : null;
        }
        if (Regex.IsMatch(all, "cambium", O))
            return CambiumAp.IsMatch(model) && !CambiumOutdoor.IsMatch(model) ? new("access-point", ApLabel, "model " + Short(model))
                 : Regex.IsMatch(model, "cnmatrix|\\bEX\\d{4}", O) ? new("switch", "Switch", "model " + Short(model))
                 : CambiumOutdoor.IsMatch(model) ? new("access-point", OutdoorLabel, "outdoor model " + Short(model)) : null;
        if (UbOutdoor.IsMatch(model) && (Regex.IsMatch(all, "ubiquiti|ubnt|unifi|airos", O) || Regex.IsMatch(model, "beam|station|airfiber", O)))
            return new("access-point", OutdoorLabel, "outdoor model " + Short(model));
        if (Regex.IsMatch(all, "ubiquiti|ubnt|unifi", O))
            return DiscoText.KindOf("Ubiquiti", model) switch
            {
                "router" => new("router", "Router / gateway", "model " + Short(model)), "switch" => new("switch", "Switch", "model " + Short(model)),
                "ap" => new("access-point", ApLabel, "model " + Short(model)), "nvr" => new("camera/nvr", RecorderLabel, "model " + Short(model)),
                "camera" => new("camera/nvr", CameraLabel, "model " + Short(model)), "ptp" => new("access-point", OutdoorLabel, "outdoor model " + Short(model)), _ => null,
            };
        return null;
    }

    private static string Short(string s) => s.Length > 60 ? s[..60].TrimEnd() + "…" : s;

    // ------------------------------------------------------------------ names, DHCP, comments

    private static readonly (Regex Rx, string Type, string Label)[] NameRules =
    {
        (R(@"\bpf-?sense|opnsense|fortigate|sophos"), "firewall", "Firewall"),
        (R(@"\bwap-\d{3,4}\b|\bEA\d{4}\b.*\bAP\b|\bAP[-_ ](home|office|ured|kuca|kat|\d+)\b|access[- ]?point"), "access-point", ApLabel),
        (R(@"(^|[-_ ])nas($|[-_ \d])|diskstation|synology|qnap"), "nas", "NAS / storage"),
        (R(@"\b(nvr|dvr|xvr)\b"), "camera/nvr", RecorderLabel),
        (R(@"\bnpi[0-9a-f]{6}\b|^canon[0-9a-f]{6}\b|^(brn|brw)[0-9a-f]{12}|^epson[0-9a-f]{6}|laserjet|officejet|deskjet|printer|pisa[cč]"), "printer", "Printer / MFP"),
        (R(@"macbook|\bimac\b|mac-?mini|mac-?pro|mac-?studio"), "apple-mac", "Apple Mac"),
        (R(@"iphone|\bipad|\bgalaxy|\bredmi|\bpoco\b|\bxiaomi-|\boppo\b|oneplus|\brealme|\bpixel-?\d|\bhonor-|huawei-(p|mate|nova)|\bmoto-|^(s2\d|a\d\d|s\d\d-)(-|$)|korisnika|\b(s2[0-9]|a[0-9]{2}|z-?f(lip|old)\d?)(-(ultra|plus|fe))?-?(korisnika|od|von|de)\b|-s-s2\d|android-[0-9a-f]{8,}"), "mobile", "Phone / tablet"),
        (R(@"playstation|\bps[45]\b|\bxbox|nintendo"), "media/iot", ConsoleLabel),
        (R(@"\b(lg)?webostv|bravia|smart-?tv|\btizen|\b(samsung|lg|philips|hisense|tcl|sony)[-_ ]?tv"), "media/iot", TvLabel),
        (R(@"chromecast|hybrid-?stb|apple-?tv|fire-?tv|\broku|mi-?box|\bmag\d{3}\b|android-?tv"), "media/iot", TvBoxLabel),
        (R(@"home-?assistant|shelly|tasmota|esp_?[0-9a-f]{6}|\btuya|philips-?hue|\blcn\d{4}-|^nc-link-"), "iot", "IoT / smart device"),
        (R(@"^win-[a-z0-9]{11}\b"), "windows-server", "Windows server"),
        (R(@"^(desktop|laptop)-[a-z0-9]{7}\b"), "windows", "Windows PC"),
    };

    // comments are the user's words, Croatian or English. "na cambium anteni" (behind an antenna) is not "antena".
    private static readonly (Regex Rx, string Type, string Label)[] CommentRules =
    {
        (R(@"\bnvr\b|\bdvr\b|snima[cč]"), "camera/nvr", RecorderLabel),
        (R(@"\bswitch\b|\bsvi[cč]\b|preklopnik"), "switch", "Switch"),
        (R(@"\boutdoor\b|vanjski ap\b|\bptp\b|\bantenn?a\b|\bantenu\b|wireless link"), "access-point", OutdoorLabel),
        (R(@"\bap\b|access ?point|\bwi-?fi(ja)?\b"), "access-point", ApLabel),
        (R(@"\bkamer[aeu]\b|\bcamera"), "camera/nvr", CameraLabel),
        (R(@"printer|pisa[cč]"), "printer", "Printer / MFP"),
        (R(@"\bnas\b"), "nas", "NAS / storage"),
        (R(@"\bserver"), "server", "Server"),
        (R(@"\btv\b|televizor"), "media/iot", TvLabel),
        (R(@"laptop|prijenosnik|ra[cč]unalo|kompjut?er|\bpc\b"), "windows", "Windows PC"),
        (R(@"mobitel|\bmob\b|\bphone\b|tablet"), "mobile", "Phone / tablet"),
        (R(@"\brouter|\bruter"), "router", "Router / gateway"),
    };

    private static readonly Regex PhoneMaker = R(@"samsung|xiaomi|oppo|vivo|motorola|honor|huawei|oneplus|realme|apple|google|htc|nokia|hmd|nothing|zte|lenovo|fairphone|beijing xiaomi");
    private static readonly Regex DahuaSerial = R(@"^[0-9A-Z]{7}P[A-Z][A-Z0-9]{6}$");
    private static readonly Regex CameraModel = R(@"\bds-2[cd]|\bhw[it]-[a-z]|\bipc-|\bdh-ipc|\bip ?camera");
    private static readonly Regex TvMaker = R(@"hisense|\btcl\b|vestel|skyworth|shenzhen skyworth|panasonic|\bsharp\b|\bloewe|tpv|funai|top victory");

    /// <summary>What the DHCP request says: every system fills in its class in its own way.</summary>
    private static Verdict? FromDhcp(string cls, string mac, string vendor)
    {
        if (cls.Length == 0) return null;
        var why = $"DHCP: '{cls}'";
        if (cls.StartsWith("android-dhcp", StringComparison.OrdinalIgnoreCase))
            // phones use a made-up address on Wi-Fi; Android with a real one from a maker that builds no phones is a TV or box
            return RandomMac(mac) || PhoneMaker.IsMatch(vendor) || vendor.Length == 0 ? new("mobile", "Phone / tablet", why)
                 : new("media/iot", TvLabel, $"{why}, but not a phone maker ({vendor})", true);
        if (cls.StartsWith("MSFT", StringComparison.OrdinalIgnoreCase)) return new("windows", "Windows PC", why);
        if (Regex.IsMatch(cls, @"laserjet|officejet|deskjet|^canon|^epson|^brother|kyocera|ricoh|xerox|lexmark|konica|print|Hewlett-Packard JetDirect", O)) return new("printer", "Printer / MFP", why);
        if (Regex.IsMatch(cls, @"infomir|\bmag\d{3}", O)) return new("media/iot", TvBoxLabel, why);
        if (Regex.IsMatch(cls, @"^ps\d|playstation|xbox|nintendo", O)) return new("media/iot", ConsoleLabel, why);
        if (Regex.IsMatch(cls, @"cisco.*phone|yealink|polycom|grandstream|snom|fanvil", O)) return new("voip", "VoIP phone/PBX", why);
        if (Regex.IsMatch(cls, @"^cambium", O)) return new("access-point", OutdoorLabel, why, true);
        if (Regex.IsMatch(cls, @"^dahua|^hikvision|ipcam", O)) return new("camera/nvr", CameraLabel, why, true);
        return null;
    }

    private static Verdict? FromVendor(HostInfo h, string name)
    {
        var v = h.Vendor;
        var why = "maker of the network card: " + v;
        if (v.Length == 0) return null;
        if (h.Mac.StartsWith("00:1a:79", StringComparison.OrdinalIgnoreCase) || v.Contains("infomir", StringComparison.OrdinalIgnoreCase)) return new("media/iot", TvBoxLabel, why);
        if (Regex.IsMatch(v, "philips lighting|signify|espressif|tuya|shelly|allterco", O)) return new("iot", "IoT / smart device", why, true);
        if (Regex.IsMatch(v, "samsung", O) && !RandomMac(h.Mac)) return name.StartsWith("samsung", StringComparison.OrdinalIgnoreCase)
                ? new("media/iot", TvLabel, "Samsung with a fixed address and the name 'Samsung', as its TVs have", true) : null;
        if (TvMaker.IsMatch(v)) return new("media/iot", TvLabel, why, true);
        if (Regex.IsMatch(v, "dahua|hikvision|uniview|reolink|\\baxis comm", O)) return new("camera/nvr", "Camera / NVR", why, true);
        if (Regex.IsMatch(v, "synology|qnap", O)) return new("nas", "NAS / storage", why, true);
        if (Regex.IsMatch(v, "cambium", O)) return new("access-point", OutdoorLabel, why, true);
        if (Regex.IsMatch(v, "brightsign|audinate", O)) return new("media/iot", "Media device", why, true);
        if (Regex.IsMatch(v, "ajax systems", O)) return new("iot", "IoT / smart device", why, true);
        if (Regex.IsMatch(v, "sonos", O)) return new("media/iot", "Media device", why, true);
        if (Regex.IsMatch(v, "nintendo|sony interactive", O)) return new("media/iot", ConsoleLabel, why, true);
        if (Regex.IsMatch(v, "yealink|grandstream|polycom|snom", O)) return new("voip", "VoIP phone/PBX", why, true);
        if (Regex.IsMatch(v, "american power|\\bapc\\b", O)) return new("ups/pdu", "UPS / PDU", why, true);
        return null;
    }

    private static readonly string[] AllCaps = { "other", "repeater", "bridge", "wlan-ap", "router", "telephone", "docsis-cable-device", "station-only" };

    /// <summary>
    /// Windows PCs and some switches fill the capability field with nonsense: "station only" next to other roles contradicts itself, and
    /// nothing is all eight things at once. Such a field says nothing.
    /// </summary>
    public static bool CapsMakeSense(string enabled, string all = "")
    {
        var e = enabled.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return !(e.Length > 1 && e.Contains("station-only")) && !AllCaps.All(c => all.Contains(c));
    }

    internal static bool RandomMac(string mac) => mac.Length > 1 && mac[1] is '2' or '6' or 'a' or 'e' or 'A' or 'E';

    // ------------------------------------------------------------------ the whole scan

    /// <summary>Addresses that answered only with a network card that answers for this many addresses are not devices.</summary>
    public const int GhostMin = 20;

    public sealed record Outcome(HashSet<string> Ghosts, string GhostMac, List<string> ForeignNets, int Foreign);

    public static string SiteFolderOf(string scanFolder)
    {
        var up = scanFolder.Length > 0 ? Path.GetDirectoryName(scanFolder) : null;
        return up is not null && Path.GetFileName(up).ToLowerInvariant() is "scans" or "device-audits" ? Path.GetDirectoryName(up!) ?? "" : "";
    }

    public static Outcome Apply(List<HostInfo> hosts, JsonObject root, string folder)
    {
        var site = SiteFolderOf(folder);
        var meta = root["meta"] as JsonObject;
        var remote = J.B(meta?["remote"]);
        DateTime? when = DateTime.TryParse(J.S(meta?["started"]), out var dt) ? dt : null;

        var own = RouterFacts.FromJson(root["router_facts"]);
        var pulls = RouterFacts.OfSite(site);
        var byMac = new Dictionary<string, DeviceFact>(StringComparer.OrdinalIgnoreCase);
        var byIp = new Dictionary<string, DeviceFact>();
        void Learn(List<DeviceFact> facts, bool sameTime)
        {
            foreach (var f in facts)
            {
                byMac.TryAdd(f.Mac, f);
                if (sameTime && f.Ip.Length > 0 && (f.Lease || f.Arp || f.Identity.Length > 0)) byIp.TryAdd(f.Ip, f);
            }
        }
        Learn(own, true);
        // an address moves to another device sooner or later, a network card doesn't
        foreach (var p in pulls) Learn(p.Facts, own.Count == 0 && when is { } w && (p.Time - w).Duration() < TimeSpan.FromHours(24));

        var foreign = DropForeign(hosts, root);
        var ghosts = new HashSet<string>();
        var ghostMac = "";
        if (remote)
            foreach (var g in hosts.Where(h => h.Mac.Length > 0).GroupBy(h => h.Mac.ToLowerInvariant()).Where(g => g.Count() >= GhostMin).ToList())
            {
                ghostMac = g.Key;
                foreach (var h in g)
                {
                    if (byIp.TryGetValue(h.Ip, out var f) && !f.Mac.Equals(g.Key, StringComparison.OrdinalIgnoreCase)) { h.Mac = f.Mac.ToLowerInvariant(); h.Vendor = OuiNames.Lookup(f.Mac); }
                    else if (h.Hostnames.Count > 0 || h.Model.Length > 0 || h.RttMs is not null || h.Ports.Count > 0) { h.Mac = ""; h.Vendor = ""; }   // something is there, its real address is not known
                    else ghosts.Add(h.Ip);
                }
            }
        if (ghosts.Count > 0) hosts.RemoveAll(h => ghosts.Contains(h.Ip));
        DeviceTyping.MarkShared(hosts);

        var gateways = J.Strs((root["local"] as JsonObject)?["gateways"]).Concat(J.Arr(root["dhcp_servers"]).OfType<JsonObject>().SelectMany(d => J.Strs(d["router"]))).ToHashSet();
        var said = DeviceTypeStore.For(site);
        foreach (var h in hosts)
        {
            if (h.Vendor.Length == 0 && h.Mac.Length > 0) h.Vendor = OuiNames.Lookup(h.Mac);
            var fact = h.Mac.Length > 0 && byMac.TryGetValue(h.Mac, out var m) ? m : null;
            if (fact is not null) Enrich(h, fact);
            if (Decide(h, fact, gateways.Contains(h.Ip), remote) is { } v) h.Identify(v, false);
        }
        LikeItsSiblings(hosts);
        foreach (var h in hosts)
        {
            if (KeyOf(h) is { Length: > 0 } key && said.TryGetValue(key, out var e)) h.Identify(new(e.Type, e.Label, "you said so"), true);
        }
        return new(ghosts, ghostMac, foreign.nets, foreign.count);
    }

    /// <summary>
    /// Several of the same product: an unknown device whose card has the same maker's prefix and which has exactly the same open ports as
    /// ones that said what they are is most likely one more of them.
    /// </summary>
    private static void LikeItsSiblings(List<HostInfo> hosts)
    {
        static string Look(HostInfo h) => h.Mac[..8].ToLowerInvariant() + "|" + string.Join(",", h.Ports.Select(p => p.Port));
        bool Fits(HostInfo h) => h.Mac.Length == 17 && h.Ports.Count > 0 && !RandomMac(h.Mac) && !h.IsScanner && !h.IsVpnPeer && h.VirtualKind.Length == 0;
        var known = hosts.Where(h => Fits(h) && !h.TypeGuess && h.Type is "access-point" or "switch" or "camera/nvr" or "voip" or "iot" or "printer").GroupBy(Look)
            .Where(g => g.Select(h => h.TypeLabel).Distinct().Count() == 1).ToDictionary(g => g.Key, g => g.First());
        foreach (var h in hosts.Where(h => Fits(h) && (h.Type == "unknown" || h.Type == "linux" && Weak(h) && DeviceTyping.IsNetVendor(h.Vendor))))
            if (known.TryGetValue(Look(h), out var like)) h.Identify(new(like.Type, like.TypeLabel, $"same maker and same open ports as {like.DisplayName}", true), false);
    }

    /// <summary>Key of a device in device_types.json.</summary>
    public static string KeyOf(HostInfo h) => h.Mac.Length > 0 && h.SharedMac == 0 ? h.Mac.ToLowerInvariant() : h.Ip;

    private static void Enrich(HostInfo h, DeviceFact f)
    {
        h.Model = RouterFacts.Clean(h.Model);
        foreach (var n in new[] { f.Host, f.Identity })
            if (n.Length > 0 && !h.Hostnames.Contains(n, StringComparer.OrdinalIgnoreCase)) h.Hostnames.Add(n);
        if (f.Model.Length > 0 && (h.Model.Length == 0 || f.Board.Length > 0 && !h.Model.Contains(f.Board, StringComparison.OrdinalIgnoreCase) && h.Model.Length < 12)) h.Model = f.Model;
        else if (h.Model.Length == 0 && f.Descr.Length > 0) h.Model = Short(f.Descr.Split(',')[0]);
    }

    private static readonly Regex WeakReason = R(@"^(network vendor OUI|telnet|ssh|randomized MAC|ttl \d+|nothing known.*|only the maker.*|same network card.*|'\(randomized.*|'openssh'|on .* overlay, not the customer LAN|Tailscale peer .*)$");

    private static bool Weak(HostInfo h) => h.Type is "" or "unknown" || h.TypeReasons.Count == 0 || h.TypeReasons.All(r => WeakReason.IsMatch(r)) ||
        h.TypeReasons.All(r => WeakReason.IsMatch(r) || r.StartsWith('\'') && r.Trim('\'') is { Length: > 0 } w && h.Vendor.Contains(w, StringComparison.OrdinalIgnoreCase));

    private static Verdict? Decide(HostInfo h, DeviceFact? f, bool gateway, bool remote)
    {
        if (h.IsScanner) return null;
        if (h.IsVpnPeer) return VpnPeer(h);
        var name = h.Name.Split('/')[0];

        // the router this scan was read through, and devices a controller login reports, are known for sure
        if (remote && gateway && h.Type == "router") return null;
        var model = f is { Board.Length: > 0 } ? f.Model : h.Model;
        // "SNMP: RouterOS RB951Ui-2HnD" and the like
        if (h.SnmpDescr.StartsWith("RouterOS", StringComparison.OrdinalIgnoreCase) && !model.Any(char.IsDigit)) model = h.SnmpDescr;
        if (FromModel($"{h.Vendor} {f?.Platform}", model, gateway, f?.Port.Contains("bridge", StringComparison.OrdinalIgnoreCase) == true) is { } byModel) return byModel;
        if (f is { Descr.Length: > 0 } && FromModel(h.Vendor, f.Descr, gateway, false) is { } byDescr) return byDescr;
        if (DeviceTyping.IsRecorder($"{f?.Comment}") && h.Type is "camera/nvr" or "unknown" or "") return new("camera/nvr", RecorderLabel, $"your DHCP comment '{Short(f!.Comment)}'");

        var strong = !Weak(h);
        // a neighbour with a nonsense capability field was taken for whatever it listed (up to 0.62.0)
        if (remote && strong && f is not null && h.TypeReasons.Contains("says so itself") && f.Caps.Length > 0 && !CapsMakeSense(f.Caps)) strong = false;
        // words in the name of the maker, typed by the router read ('Hewlett', 'Samsung'), are no proof either: Weak() covers them
        if (strong && !remote) return Fine(h, name);

        var dhcp = FromDhcp(f?.Class ?? "", h.Mac, h.Vendor);
        if (dhcp is { Type: "windows" } && h.Type == "windows-server" && strong) dhcp = null;
        if (dhcp is { Guess: false }) return dhcp;
        foreach (var n in h.Hostnames.Select(n => n.Split('/')[0]))
        {
            foreach (var (rx, type, label) in NameRules) if (rx.IsMatch(n)) return new(type, label, $"name '{Short(n)}'");
            if (DahuaSerial.IsMatch(n) && Regex.IsMatch(h.Vendor, "dahua|^$", O)) return new("camera/nvr", CameraLabel, $"name '{n}' is a Dahua serial number");
        }
        if (f is { Comment.Length: > 0 })
            foreach (var (rx, type, label) in CommentRules) if (rx.IsMatch(f.Comment)) return new(type, label, $"your DHCP comment '{Short(f.Comment)}'");
        if (dhcp is not null) return dhcp;
        if (strong) return Fine(h, name);
        // a camera network says more than the maker of the card, unless the maker builds TVs or lamps
        if (FromVendor(h, name) is { } byVendor) return byVendor;
        if (DeviceTyping.FromText($"{name} {h.Model}") is { } t) return new(t.type, LabelOf(t.type), $"'{t.word}' in its name or model");
        var byTtl = h.TypeReasons.All(r => r == "telnet" || r.StartsWith("ttl "));
        if (byTtl && (h.Type == "switch" && !DeviceTyping.IsNetVendor(h.Vendor) || h.Type == "windows" && !h.TypeReasons.Contains("ttl 128"))) return new("unknown", "Unknown", "nothing it answers says what it is");
        if (h.Type is not ("" or "unknown" or "linux")) return new(h.Type, h.TypeLabel, string.Join(", ", h.TypeReasons), true);
        if (RandomMac(h.Mac) && h.VirtualKind.Length == 0 && h.Ports.Count == 0) return new("mobile", "Phone / tablet", "uses a made-up network address, as phones do", true);
        // a TTL alone fits half the devices in the world
        if (h.Type == "linux" && h.TypeReasons.All(r => r.StartsWith("ttl ")))
            return h.Ports.Select(p => p.Port).ToHashSet() is var p && p.Contains(53) && (p.Contains(80) || p.Contains(443))
                ? new("router", "Router / gateway", "answers DNS and has a web page, as routers do", true) : new("unknown", "Unknown", "nothing it answers says what it is");
        return h.Type is "" or "unknown" && h.TypeReasons.Count == 0 ? new("unknown", "Unknown", "nothing known but its address") : null;
    }

    /// <summary>The scan was sure of the type: keep it, with a finer label where the model tells more.</summary>
    private static Verdict? Fine(HostInfo h, string name)
    {
        var text = $"{name} {h.Model}";
        var label = h.Type switch
        {
            "camera/nvr" when DeviceTyping.IsRecorder(text + " " + h.SnmpDescr) => RecorderLabel,
            "camera/nvr" when CameraModel.IsMatch(text) => CameraLabel,
            "media/iot" or "tv/media" => NameRules.Where(r => r.Type == "media/iot").FirstOrDefault(r => r.Rx.IsMatch(text)).Label,
            _ => null,
        };
        return label is null || label == h.TypeLabel ? null : new(h.Type, label, string.Join(", ", h.TypeReasons));
    }

    private static Verdict VpnPeer(HostInfo h)
    {
        var os = Regex.Match(h.VpnDetail, @"\((windows|ios|android|linux|macos|darwin)\)", O).Groups[1].Value.ToLowerInvariant();
        foreach (var (rx, type, label) in NameRules) if (type == "media/iot" && rx.IsMatch(h.Name)) return new(type, label, $"VPN peer, name '{Short(h.Name)}'");
        if (os.Length > 0)
        {
            var (type, label) = os switch { "windows" => ("windows", "Windows PC"), "ios" or "android" => ("mobile", "Phone / tablet"), "linux" => ("linux", "Linux / Unix host"), _ => ("apple-mac", "Apple Mac") };
            if (Weak(h) || h.Type == "mobile") return new(type, label, $"VPN peer, Tailscale says {os}");
        }
        foreach (var (rx, type, label) in NameRules) if (Weak(h) && rx.IsMatch(h.Name)) return new(type, label, $"VPN peer, name '{Short(h.Name)}'");
        return Weak(h) ? new("unknown", VpnLabel, "reached through a VPN") : new(h.Type, h.TypeLabel, string.Join(", ", h.TypeReasons));
    }

    public static string LabelOf(string type) => Choices.FirstOrDefault(c => c.Type == type).Label is { } l ? type == "camera/nvr" ? "Camera / NVR" : l : "Unknown";

    // ------------------------------------------------------------------ other people's networks

    /// <summary>
    /// Deep scans up to 0.62.0 looked for more private networks and also found those of the internet provider, with other customers' modems in them.
    /// The route tells: it leaves over a public address first. Those are not the site's devices.
    /// </summary>
    private static (List<string> nets, int count) DropForeign(List<HostInfo> hosts, JsonObject root)
    {
        var nets = new List<string>();
        if (root["traceroutes"] is not JsonObject routes) return (nets, 0);
        var behind = new HashSet<string>();
        string Net24(string ip) => ip[..(ip.LastIndexOf('.') + 1)] + "0/24";
        foreach (var kv in routes)
        {
            var outside = false;
            foreach (var hop in J.Arr(kv.Value).OfType<JsonObject>().Select(x => J.S(x["ip"])).Where(x => x.Count(c => c == '.') == 3))
                if (NetMap.IsPublic(hop)) outside = true;
                else if (outside) behind.Add(Net24(hop));
        }
        var local = root["local"] as JsonObject;
        foreach (var n in J.Strs(local?["networks"]).Concat(J.Strs(local?["gateways"]).Append(J.S(local?["ip"])).Where(x => x.Contains('.')).Select(Net24))) behind.Remove(n);
        if (behind.Count == 0) return (nets, 0);
        var gone = hosts.RemoveAll(h => h.Mac.Length == 0 && !h.IsScanner && !h.IsVpnPeer && h.Ip.Contains('.') && behind.Contains(Net24(h.Ip)));
        return (behind.OrderBy(x => x, StringComparer.Ordinal).ToList(), gone);
    }

    // ------------------------------------------------------------------ what the trackers remember

    /// <summary>
    /// The one "device" with hundreds of addresses that alerts, uptime and changes remember from older remote scans is forgotten when it is gone.
    /// Returns its addresses: real devices that hid behind it are not new.
    /// </summary>
    public static HashSet<string> ForgetGhosts<T>(List<T> devices, ScanData scan, Func<T, string> mac, Func<T, List<string>> ips)
    {
        var known = new HashSet<string>();
        if (!scan.Remote) return known;
        var now = scan.Hosts.Select(h => h.Mac.ToLowerInvariant()).ToHashSet();
        foreach (var d in devices.Where(d => ips(d).Count >= GhostMin && !now.Contains(mac(d).ToLowerInvariant())).ToList())
        {
            known.UnionWith(ips(d));
            devices.Remove(d);
        }
        return known;
    }
}
