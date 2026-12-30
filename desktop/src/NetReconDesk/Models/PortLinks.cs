using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.Models;

public sealed class LinkPort
{
    public string Name { get; set; } = "";
    public bool Up { get; set; }
    /// <summary>Switched off in the config of the device.</summary>
    public bool Disabled { get; set; }
    /// <summary>What was plugged in when it was last up.</summary>
    public string Behind { get; set; } = "";
}

/// <summary>Link state of a router's or switch's ports as its login reported it.</summary>
public sealed class LinkDevice
{
    public DateTime Time { get; set; }
    public string Name { get; set; } = "";
    public List<string> Ips { get; set; } = new();
    public List<string> Macs { get; set; } = new();
    public Dictionary<string, LinkPort> Ports { get; set; } = new();
}

/// <summary>A port that lost or got its link between two reads.</summary>
public sealed class LinkEvent
{
    public DateTime When { get; set; }
    public DateTime Since { get; set; }
    /// <summary>Key in LinkFile.Devices.</summary>
    public string Device { get; set; } = "";
    public string Port { get; set; } = "";
    public bool Up { get; set; }
    public bool Disabled { get; set; }
    public string Behind { get; set; } = "";
}

/// <summary>
/// &lt;site&gt;\port_links.json. A scan does not see whether a port has link; only a device login does, and its saved read is
/// overwritten by the next one. So every read is compared with the last state here, and the differences are kept.
/// </summary>
public sealed class LinkFile
{
    public Dictionary<string, LinkDevice> Devices { get; set; } = new();
    public List<LinkEvent> Events { get; set; } = new();

    /// <summary>Takes over a read. Returns false when it is older than what is known or has no port states.</summary>
    public bool Learn(IEnumerable<(string key, LinkDevice dev)> read)
    {
        var any = false;
        foreach (var (key, dev) in read)
        {
            if (dev.Ports.Count == 0) continue;
            if (Devices.TryGetValue(key, out var old))
            {
                if (dev.Time <= old.Time) continue;
                foreach (var (id, p) in dev.Ports)
                {
                    if (!old.Ports.TryGetValue(id, out var was)) continue;       // new port, or the first read that has it
                    if (!p.Up && p.Behind.Length == 0) p.Behind = was.Behind;
                    if (was.Up != p.Up)
                        Events.Add(new LinkEvent { When = dev.Time, Since = old.Time, Device = key, Port = p.Name, Up = p.Up, Disabled = p.Disabled, Behind = p.Behind });
                }
            }
            Devices[key] = dev;
            any = true;
        }
        return any;
    }

    // ------------------------------------------------------------------ what a login returned → link states

    public static List<(string key, LinkDevice dev)> Read(VendorPull pull)
    {
        if (pull.MikrotikJson.Length > 0)
            return JsonNode.Parse(pull.MikrotikJson) is JsonObject mt ? new() { Read(mt, pull.Time) } : new();
        var list = new List<(string, LinkDevice)>();
        foreach (var d in pull.Devices)
        {
            var id = d.Mac.Length > 0 ? d.Mac.ToLowerInvariant() : d.Ip.Length > 0 ? d.Ip : d.Name;
            if (id.Length == 0) continue;
            var dev = new LinkDevice { Time = pull.Time, Name = d.Name.Length > 0 ? d.Name : d.Model };
            if (d.Ip.Length > 0) dev.Ips.Add(d.Ip);
            if (d.Mac.Length > 0) dev.Macs.Add(d.Mac.ToLowerInvariant());
            foreach (var p in d.Ports.Where(p => p.Up is not null && (p.Index > 0 || p.Name.Length > 0)))
            {
                var name = p.Name.Length > 0 ? p.Name : "Port " + p.Index;
                var behind = p.Neighbor.Length > 0 ? p.Neighbor
                    : p.Clients.Count == 1 ? new[] { p.Clients[0].Name, p.Clients[0].Ip, p.Clients[0].Mac }.FirstOrDefault(x => x.Length > 0) ?? "" : "";
                dev.Ports[p.Index > 0 ? "#" + p.Index : p.Name] = new LinkPort
                {
                    Name = p.Label.Length > 0 && !name.Contains(p.Label) ? $"{name} ({p.Label})" : name, Up = p.Up == true, Disabled = p.Disabled, Behind = behind,
                };
            }
            list.Add(($"{pull.AccountId}|{id}", dev));
        }
        return list;
    }

    /// <summary>A MikroTik read, from the login or from Populate on the Rack page: both name the router by its serial number.</summary>
    public static (string key, LinkDevice dev) Read(JsonObject mt, DateTime time)
    {
        static string S(JsonNode? o, string k) => (o as JsonObject)?[k]?.ToString() ?? "";
        IEnumerable<JsonObject> Rows(string k) => (mt[k] as JsonArray ?? new JsonArray()).OfType<JsonObject>();
        var host = S(mt, "_host");
        var dev = new LinkDevice
        {
            Time = time, Name = S(mt, "identity") is { Length: > 0 } n ? n : "MikroTik " + S(mt, "model"),
            Ips = Rows("addresses").Select(a => S(a, "address").Split('/')[0]).Append(host).Where(x => x.Length > 0).Distinct().ToList(),
            Macs = Rows("ethernet").Concat(Rows("interfaces")).Select(e => S(e, "mac-address").ToLowerInvariant()).Where(x => x.Length > 0).Distinct().ToList(),
        };
        foreach (var e in Rows("ethernet"))
        {
            var name = S(e, "name");
            var id = S(e, "default-name") is { Length: > 0 } d ? d : name;
            if (name.Length == 0 || S(e, "running").Length == 0) continue;
            var label = id != name ? $"{name} ({id})" : name;
            dev.Ports[id] = new LinkPort { Name = label, Up = S(e, "running") == "true", Disabled = S(e, "disabled") == "true", Behind = S(e, "comment") };
        }
        return ("mt:" + (S(mt, "serial") is { Length: > 0 } sn ? sn : host), dev);
    }
}
