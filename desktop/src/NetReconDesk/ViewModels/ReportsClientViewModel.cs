using System;
using System.IO;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

/// <summary>Reports page, "Client Report": the branded PDF for the customer. Uses the scan, the earlier scan and the
/// lowest level picked on the left.</summary>
public partial class ReportsViewModel
{
    [ObservableProperty] private string _clientName = "";
    [ObservableProperty] private bool _clientSteps;
    [ObservableProperty] private bool _clientNotes;
    [ObservableProperty] private bool _clientOwnDevices;
    [ObservableProperty] private string _brandText = "";
    private string _clientNameSite = "";

    /// <summary>The site name is the client's name until another one is typed; it starts over with each site.</summary>
    private void ReloadClient()
    {
        if (_clientNameSite != Site || string.IsNullOrWhiteSpace(ClientName)) { _clientNameSite = Site; ClientName = Site; }
        var b = AppState.Settings.Brand;
        BrandText = b.Company.Length == 0 && !Branding.HasLogo ? "Your company name and logo are not set yet, so the report has none."
            : $"From {(b.Company.Length > 0 ? b.Company : "(no company name)")}, {(Branding.HasLogo ? "with logo" : "no logo")}.";
    }

    [RelayCommand] private void GoSettings() => AppState.Navigate("settings");

    [RelayCommand]
    private async Task ExportClient()
    {
        if (Busy) return;
        if (SelectedScan is null) { Status = "No scan to report on. Run a scan first."; return; }
        SaveNotes();
        Busy = true;
        Status = "Building the client report…";
        try
        {
            var scanFolder = SelectedScan.Folder;
            var baseFolder = Changes ? SelectedBaseline?.S?.Folder : null;
            var site = Site;
            var siteFolder = site.Length > 0 ? AppState.Sites.SiteFolder(site) : "";
            var (name, steps, notes, own, min, dir) = (ClientName ?? "", ClientSteps, ClientNotes ? NotesText ?? "" : "", ClientOwnDevices, MinSeverity ?? "low", OutputFolder);
            var open = AppState.CurrentScan;
            var (scan, bas) = await Task.Run(() =>
                (open is not null && SameFolder(open.Folder, scanFolder) ? open : ScanData.Load(scanFolder), baseFolder is { Length: > 0 } ? ScanData.Load(baseFolder) : null));
            var map = ClientReportBuilder.RecordMap(scan, siteFolder, own);          // needs the UI thread
            var path = await Task.Run(() =>
            {
                var report = ClientReportBuilder.Build(new ClientReportOptions
                {
                    Scan = scan, Baseline = bas, Client = name, Brand = AppState.Settings.Brand, MinSeverity = min,
                    Notes = notes, TechnicalSteps = steps, OwnDevices = own, Map = map,
                });
                var to = dir.Length > 0 ? dir : Path.Combine(scan.Folder, "reports");
                Directory.CreateDirectory(to);
                var p = Path.Combine(to, $"{SiteStore.SafeName(site.Length > 0 ? site : "scan")}_client-report_{DateTime.Now:yyyy-MM-dd_HHmm}.pdf");
                ClientReportPdf.Write(report, p);
                return p;
            });
            Exported.Insert(0, new ExportedFile(path));
            while (Exported.Count > 12) Exported.RemoveAt(Exported.Count - 1);
            Status = $"Saved {Path.GetFileName(path)}. Read it through before you send it.";
            OpenPath(path);
        }
        catch (IOException e) { Status = "Could not write the file (is it open in a PDF reader?): " + e.Message; }
        catch (Exception e) { Status = "Client report failed: " + e.Message; }
        finally { Busy = false; }
    }
}
