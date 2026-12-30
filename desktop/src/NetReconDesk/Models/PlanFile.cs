using System;
using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetReconDesk.Models;

/// <summary>
/// A rack + network plan saved by the user with Save as (.netsite = the site as built, .netplan = a planned build).
/// Holds the whole RackLayout (racks, devices with U positions, cables, VLAN / IP plan, hosts, ISP connections).
/// </summary>
public sealed class PlanFile
{
    public const string FormatId = "netrecon-rack-plan";
    public const string SiteExt = "netsite";
    public const string PlanExt = "netplan";

    public string Format { get; set; } = FormatId;
    public int FileVersion { get; set; } = 1;
    /// <summary>site | plan</summary>
    public string Kind { get; set; } = "site";
    public string Name { get; set; } = "";
    /// <summary>Site it was saved from (info only).</summary>
    public string Site { get; set; } = "";
    public DateTime Saved { get; set; } = DateTime.Now;
    public string AppVersion { get; set; } = "";
    public RackLayout Layout { get; set; } = new();

    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };

    public void Write(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Opts));

    /// <summary>Reads a saved site / plan, or a bare netrecon_rack_layout.json. Throws with a readable message when the file is neither.</summary>
    public static PlanFile Read(string path)
    {
        var json = File.ReadAllText(path);
        JsonNode? root;
        try { root = JsonNode.Parse(json); }
        catch (JsonException e) { throw new InvalidDataException($"{Path.GetFileName(path)} is not a NetRecon site or plan file ({e.Message})."); }
        if (root is not JsonObject o) throw new InvalidDataException($"{Path.GetFileName(path)} is not a NetRecon site or plan file.");
        PlanFile? f;
        if (o["Format"]?.ToString() == FormatId) f = JsonSerializer.Deserialize<PlanFile>(json);
        else if (o.ContainsKey("Items") && o.ContainsKey("Units"))
            f = new PlanFile { Kind = "site", Name = Path.GetFileNameWithoutExtension(path), Layout = JsonSerializer.Deserialize<RackLayout>(json) ?? new RackLayout() };
        else throw new InvalidDataException($"{Path.GetFileName(path)} is not a NetRecon site or plan file.");
        if (f is null) throw new InvalidDataException($"{Path.GetFileName(path)} is empty.");
        f.Layout ??= new RackLayout();
        if (f.Layout.Units < 4) f.Layout.Units = 16;
        if (f.Layout.Racks is null || f.Layout.Racks.Count == 0) f.Layout.Racks = new() { "Rack 1" };
        f.Layout.Plan ??= new NetworkPlan();
        f.Layout.Items ??= new();
        f.Layout.Cables ??= new();
        f.Layout.HiddenSuggestions ??= new();
        f.Layout.DeviceOrder ??= new();
        f.Layout.Initialized = true;   // never auto-fill over a loaded rack
        return f;
    }
}
