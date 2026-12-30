using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetRecon.Core;

public static class Oui
{
    private static Dictionary<string, string>? _db;
    private static readonly object Mu = new();

    public static string Source => Db.Count > 0 ? "embedded IEEE list" : "none";

    private static Dictionary<string, string> Db
    {
        get
        {
            lock (Mu)
            {
                if (_db is not null) return _db;
                var db = new Dictionary<string, string>(40000);
                using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("NetRecon.Core.oui.txt");
                if (s is not null)
                {
                    using var r = new StreamReader(s);
                    string? line;
                    while ((line = r.ReadLine()) is not null)
                    {
                        int t = line.IndexOf('\t');
                        if (t == 8) db[line[..8].ToLowerInvariant()] = line[9..].Trim();
                    }
                }
                return _db = db;
            }
        }
    }

    public static string Lookup(string mac)
    {
        if (mac.Length < 8) return "";
        if (Db.TryGetValue(mac[..8].ToLowerInvariant(), out var v)) return v;
        int first = Convert.ToInt32(mac[..2], 16);
        return (first & 0x02) != 0 ? "(randomized / private MAC)" : "";
    }
}

/// <summary>scan.json / CSV / HTML export, same format as the Windows engine so the desktop app can import Android scans.</summary>
public static class Report
{
    private static JsonNode? NullIfEmpty(string s) => s.Length == 0 ? null : JsonValue.Create(s);

    public static JsonObject HostJson(Host h, Dictionary<string, string> subnetOf)
    {
        var ports = new JsonObject();
        foreach (var (port, m) in h.Ports)
        {
            var pj = new JsonObject();
            foreach (var kv in m.OrderBy(k => k.Key, StringComparer.Ordinal)) pj[kv.Key] = kv.Value;
            if (!pj.Has("name")) pj["name"] = "";
            ports[port.ToString()] = pj;
        }
        return new JsonObject
        {
            ["ip"] = h.Ip, ["mac"] = NullIfEmpty(h.Mac), ["vendor"] = NullIfEmpty(h.Vendor),
            ["hostnames"] = h.Hostnames.ToJson(), ["sources"] = h.Sources.ToJson(), ["ports"] = ports,
            ["ttl"] = h.Ttl > 0 ? h.Ttl : null, ["ttl_passive"] = null, ["os"] = NullIfEmpty(h.Os), ["type"] = h.Type,
            ["type_label"] = Analyze.TypeLabel.GetValueOrDefault(h.Type, h.Type), ["type_reasons"] = h.TypeReasons.ToJson(),
            ["virtual"] = NullIfEmpty(h.Virt), ["vlans"] = new JsonArray(h.Vlans.Select(v => (JsonNode)v).ToArray()),
            ["netbios"] = h.Netbios.DeepClone(), ["mdns_services"] = h.MdnsServices.ToJson(), ["model"] = NullIfEmpty(h.Model),
            ["info"] = h.Info.DeepClone(), ["ssdp"] = h.Ssdp.DeepClone(), ["snmp"] = h.Snmp.DeepClone(), ["dhcp"] = h.Dhcp.DeepClone(),
            ["switch_port"] = NullIfEmpty(h.SwitchPort), ["mac_conflicts"] = h.MacConflicts.ToJson(), ["first_seen"] = h.FirstSeen,
            ["rtt_ms"] = h.RttMs >= 0 ? h.RttMs : null, ["audit"] = h.Audit.DeepClone(), ["probes"] = h.Probes.DeepClone(),
            ["score"] = h.Score >= 0 ? h.Score : null, ["subnet"] = subnetOf.TryGetValue(h.Ip, out var s) ? s : null,
        };
    }

    private static string Csv(string s, char sep)
    {
        if (s.IndexOfAny(new[] { '"', '\r', '\n', sep }) < 0) return s;
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }

    public static string Template()
    {
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("NetRecon.Core.report_template.html");
        if (s is null) return "<html><body><script>const D = /*__DATA__*/null;</script><pre id=x></pre><script>x.textContent=JSON.stringify(D,null,1)</script></body></html>";
        using var r = new StreamReader(s);
        return r.ReadToEnd();
    }

    public static string ExportAll(Inventory inv, JsonObject topo, Dictionary<string, string> subnetOf, string outdir, ScanOptions opt, double duration)
    {
        Directory.CreateDirectory(outdir);
        var hosts = new JsonArray(inv.Hosts.Values.Select(h => (JsonNode)HostJson(h, subnetOf)).ToArray());
        var meta = new JsonObject
        {
            ["tool"] = "NetRecon (Android)", ["version"] = Scanner.Version, ["site"] = opt.Site, ["started"] = inv.Started,
            ["duration_s"] = Math.Round(duration, 1), ["profile"] = opt.Profile, ["packets_seen"] = 0, ["oui_source"] = Oui.Source,
            ["admin"] = false, ["npcap"] = false, ["platform"] = "android",
        };
        var bp = new JsonObject();
        foreach (var kv in inv.Bproto) bp[kv.Key] = kv.Value;
        var subnets = new SortedSet<Net>();
        foreach (var s in subnetOf.Values) if (Net.TryParse(s, out var n)) subnets.Add(n);
        foreach (var s in inv.Local.At("networks").Arr()) if (Net.TryParse(s.S(), out var n)) subnets.Add(n);
        var sw = new JsonObject();
        foreach (var kv in inv.Switches) sw[kv.Key] = kv.Value.DeepClone();
        var data = new JsonObject
        {
            ["meta"] = meta, ["local"] = inv.Local.DeepClone(), ["public"] = inv.Pub.DeepClone(), ["hosts"] = hosts,
            ["dhcp_servers"] = new JsonArray(),
            ["l2"] = new JsonObject { ["lldp"] = new JsonArray(), ["cdp"] = new JsonArray(), ["stp"] = new JsonArray(), ["dtp"] = new JsonObject(),
                                     ["vtp"] = new JsonObject(), ["fhrp"] = new JsonArray(), ["routing"] = new JsonArray(), ["vlans"] = new JsonObject() },
            ["broadcast_protocols"] = bp, ["mdns_types"] = inv.MdnsTypes.ToJson(), ["traceroutes"] = new JsonObject(),
            ["switches"] = sw, ["ad"] = inv.Ad.DeepClone(), ["subnets"] = subnets.Select(n => n.ToString()).ToJson(),
            ["findings"] = new JsonArray(inv.Findings.Select(f => (JsonNode)f.DeepClone()).ToArray()),
            ["topology"] = topo, ["security"] = inv.Security.DeepClone(),
        };
        var js = data.ToJsonString(new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        File.WriteAllText(Path.Combine(outdir, "scan.json"), js, new UTF8Encoding(false));

        char sep = opt.CsvSemicolon ? ';' : ',';
        var csv = new StringBuilder("﻿");
        string[] head = { "IP", "Subnet", "MAC", "Vendor", "Hostnames", "Type", "OS hint", "Model", "Open ports", "Web titles",
                          "Switch port", "VLANs", "Virtual", "NetBIOS", "SNMP sysDescr", "Sources" };
        csv.Append(string.Join(sep, head)).Append("\r\n");
        foreach (var hj in hosts.OfType<JsonObject>())
        {
            var ports = hj.At("ports").Obj();
            var titles = ports.Select(p => (p.Key, t: p.Value.Obj().At("title").S() is { Length: > 0 } t1 ? t1 : p.Value.Obj().At("server").S() is { Length: > 0 } t2 ? t2 : p.Value.Obj().At("banner").S()))
                              .Where(x => x.t.Length > 0).Select(x => x.Key + ": " + x.t);
            string[] row =
            {
                hj.At("ip").S(), hj.At("subnet").S(), hj.At("mac").S(), hj.At("vendor").S(), string.Join(" | ", hj.At("hostnames").Arr().Select(x => x.S())),
                hj.At("type_label").S(), hj.At("os").S(), hj.At("model").S(), string.Join(" ", ports.Select(p => p.Key).OrderBy(int.Parse)), string.Join("; ", titles),
                hj.At("switch_port").S(), string.Join(" ", hj.At("vlans").Arr().Select(x => x.S())), hj.At("virtual").S(),
                string.Join(" ", hj.At("netbios").Obj().At("names").Arr().Select(x => x.S())), hj.At("snmp").Obj().At("sysDescr").S().Cut(200),
                string.Join(",", hj.At("sources").Arr().Select(x => x.S())),
            };
            csv.Append(string.Join(sep, row.Select(x => Csv(x, sep)))).Append("\r\n");
        }
        File.WriteAllText(Path.Combine(outdir, "hosts.csv"), csv.ToString(), new UTF8Encoding(false));

        if (inv.Security.Has("score"))
        {
            var sc = new StringBuilder("﻿");
            sc.Append(string.Join(sep, new[] { "Severity", "Scope", "Host", "Type", "Finding", "Evidence", "Why it matters", "How to fix" })).Append("\r\n");
            void Row(string scope, string host, string type, JsonObject f)
            {
                string[] v = { f.At("severity").S(), scope, host, type, f.At("title").S(), f.At("evidence").S(), f.At("why").S(), f.At("fix").S() };
                sc.Append(string.Join(sep, v.Select(x => Csv(x, sep)))).Append("\r\n");
            }
            foreach (var f in inv.Security.At("network").Arr().OfType<JsonObject>()) Row("network", "", "", f);
            foreach (var h in inv.Hosts.Values)
            {
                var name = h.Hostnames.Count == 0 ? h.Ip : h.Hostnames[0] + " (" + h.Ip + ")";
                foreach (var f in h.Audit.OfType<JsonObject>()) Row("device", name, h.Type, f);
            }
            File.WriteAllText(Path.Combine(outdir, "security_findings.csv"), sc.ToString(), new UTF8Encoding(false));
        }

        var tpl = Template();
        const string marker = "/*__DATA__*/null";
        var html = tpl.Replace(marker, js.Replace("</", "<\\/"));
        File.WriteAllText(Path.Combine(outdir, "report.html"), html, new UTF8Encoding(false));
        return Path.Combine(outdir, "report.html");
    }
}
