using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

/// <summary>Rack toolbar: Save as (site / plan file), Load, Print to PDF, Export as image.</summary>
public partial class RackViewModel
{
    private RackLayout? _importedLayout;

    /// <summary>Name for the save / print dialogs: the site, else "rack".</summary>
    public string SuggestedFileName => (Site.Length > 0 ? Site : "rack").Trim();

    /// <summary>The rack and plan as they are now, as a site (as built) or plan (planned build) file.</summary>
    public PlanFile Export(string kind, string name)
    {
        SyncLayout();
        // deep copy, so later edits don't change what was saved
        var copy = JsonSerializer.Deserialize<RackLayout>(JsonSerializer.Serialize(_layout)) ?? new RackLayout();
        copy.Initialized = true;
        copy.DeviceOrder.Clear();
        foreach (var it in copy.Items)
        {
            // a scanned device has no catalog faceplate on another site: keep its ports by name
            var d = Placed.FirstOrDefault(x => x.Key.Equals(it.Key, StringComparison.OrdinalIgnoreCase));
            if (d is not null && DeviceCatalog.Get(it.CatalogId) is null && d.Ports.Count > 0) it.PortNames = d.Ports.Select(p => p.Name).ToList();
        }
        if (kind == "plan") copy.HiddenSuggestions.Clear();
        return new PlanFile
        {
            Kind = kind, Name = name, Site = Site, Saved = DateTime.Now, Layout = copy,
            AppVersion = typeof(RackViewModel).Assembly.GetName().Version?.ToString(3) ?? "",
        };
    }

    public void SaveAsFile(string path)
    {
        var kind = path.EndsWith("." + PlanFile.PlanExt, StringComparison.OrdinalIgnoreCase) ? "plan" : "site";
        try
        {
            var f = Export(kind, Path.GetFileNameWithoutExtension(path));
            f.Write(path);
            Status = $"Saved the {(kind == "plan" ? "planned build" : "site")} ({f.Layout.Items.Count} devices, {f.Layout.Cables.Count} cables, {f.Layout.Plan.Vlans.Count} VLANs) to {path}.";
        }
        catch (Exception e) { Status = $"Could not save {path}: {e.Message}"; }
    }

    /// <summary>Replaces the rack and the plan with a saved file. The rack that was there is kept as a backup file in the site folder.</summary>
    public void LoadFile(string path)
    {
        PlanFile f;
        try { f = PlanFile.Read(path); }
        catch (Exception e) { Status = $"Could not load {Path.GetFileName(path)}: {e.Message}"; return; }
        string backup = "";
        if (Site.Length > 0)
        {
            try
            {
                SyncLayout();
                backup = Path.Combine(AppState.Sites.SiteFolder(Site), $"netrecon_rack_layout.before-load-{DateTime.Now:yyyyMMdd-HHmmss}.json");
                _layout.Save(backup);
                f.Layout.Save(LayoutPath);
            }
            catch (Exception e) { Status = $"Could not write the site's rack file: {e.Message}"; return; }
        }
        _importedLayout = f.Layout;
        _lastIssueTexts = null;
        _portOverrides.Clear();
        ClearPath();
        SelectedPort = null;
        SelectedDevice = null;
        SetDevices(Devices.ToList());
        int missing = f.Layout.Items.Count(i => !i.Key.StartsWith("plan:") && !Devices.Any(d => d.Is(i.Key)));
        Status = $"Loaded {(f.Kind == "plan" ? "plan" : "site")} \"{(f.Name.Length > 0 ? f.Name : Path.GetFileNameWithoutExtension(path))}\"" +
                 (f.Site.Length > 0 && !f.Site.Equals(Site, StringComparison.OrdinalIgnoreCase) ? $" (saved from site {f.Site})" : "") +
                 $": {Placed.Count} devices, {Cables.Count} cables, {Plan.Vlans.Count} VLANs." +
                 (missing > 0 ? $" {missing} device{(missing == 1 ? " is" : "s are")} not in this site's scan, so {(missing == 1 ? "it is" : "they are")} shown as planned." : "") +
                 (backup.Length > 0 ? $" The rack you had is saved as {Path.GetFileName(backup)} in the site folder (Load it to go back)." : "");
    }

    /// <summary>Writes the print layout (rack picture + device, cable and network tables) as a PDF.</summary>
    public void PrintToPdf(string path, PlanPrinter.RackImage? rackImage)
    {
        try
        {
            SyncLayout();
            var title = Site.Length > 0 ? Site : "Rack plan";
            int pages = PlanPrinter.Write(path, new PlanPrinter.Data(
                title, RackSummary, PlanSummaryText, RackNames.ToList(), RackUnits,
                Placed.Where(d => d.U >= 0).ToList(), Cables.ToList(), Plan, DeviceIps, PlanIssues.ToList(), LeaseRows.ToList()), rackImage);
            Status = $"Saved the print layout ({pages} page{(pages == 1 ? "" : "s")}) to {path}.";
        }
        catch (Exception e) { Status = $"Could not write the PDF: {e.Message}"; }
    }

    /// <summary>Where Export as Image writes: &lt;site&gt;\rack-images, or "" when no site is selected.</summary>
    public string RackImageFolder => Site.Length > 0 ? Path.Combine(AppState.Sites.SiteFolder(Site), "rack-images") : "";

    /// <summary>Writes &lt;name&gt;-rack-&lt;time&gt;.png and .svg. Earlier exports are kept.</summary>
    public void SaveRackImages(string folder, string name, byte[] png, byte[] svg)
    {
        try
        {
            Directory.CreateDirectory(folder);
            var file = Path.Combine(folder, $"{name}-rack-{DateTime.Now:yyyyMMdd-HHmmss}");
            File.WriteAllBytes(file + ".png", png);
            File.WriteAllBytes(file + ".svg", svg);
            Status = $"Saved the rack image as {Path.GetFileName(file)}.png and .svg in {folder}.";
        }
        catch (Exception e) { Status = $"Could not save the rack image in {folder}: {e.Message}"; return; }
        OpenPath(folder);
    }
}
