using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Services;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>Sites page: Export site and Import site (.nrsite, see SiteArchive).</summary>
public partial class SitesViewModel
{
    /// <summary>Set by the view: save dialog (suggested file name → path).</summary>
    public Func<string, Task<string?>>? PickSaveFile { get; set; }
    /// <summary>Set by the view: open dialog for a .nrsite file.</summary>
    public Func<Task<string?>>? PickSiteFile { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(Idle))] private bool _working;
    public bool Idle => !Working;

    // ------------------------------------------------------------------ export

    [ObservableProperty] private bool _exporting;
    [ObservableProperty] private string _exportSite = "";
    [ObservableProperty] private bool _exportLogins;
    [ObservableProperty] private string _exportPassword = "";
    [ObservableProperty] private string _exportPassword2 = "";
    [ObservableProperty] private string _exportStatus = "";

    [RelayCommand]
    private void StartExport()
    {
        if (SelectedSite is null) return;
        ExportSite = SelectedSite.Name;
        ExportLogins = false;
        ExportPassword = ExportPassword2 = ExportStatus = "";
        Exporting = true;
    }

    [RelayCommand] private void CancelExport() { Exporting = false; ExportPassword = ExportPassword2 = ""; }

    [RelayCommand]
    private async Task ExportAsync()
    {
        if (PickSaveFile is null || Working || ExportSite.Length == 0) return;
        if (ExportLogins && ExportPassword.Length < SiteArchive.MinPassword) { ExportStatus = $"Type a password with at least {SiteArchive.MinPassword} characters. It protects the logins in the file."; return; }
        if (ExportLogins && ExportPassword != ExportPassword2) { ExportStatus = "The two passwords are not the same."; return; }
        var site = ExportSite;
        var password = ExportLogins ? ExportPassword : null;
        var path = await PickSaveFile($"{SiteStore.SafeName(site)}_{DateTime.Now:yyyy-MM-dd}.{SiteArchive.Ext}");
        if (string.IsNullOrEmpty(path)) return;
        var logins = VendorService.Store.Accounts.Where(a => VendorService.ForSite(a, site)).ToList();
        var oneSite = AppState.Sites.SiteNames().Take(2).Count() < 2;
        var shared = logins.Where(a => a.NetSite == VendorService.AllSites || a.NetSite.Length == 0 && !oneSite).Select(a => a.Id).ToHashSet();
        var job = new SiteArchive.ExportJob(site, AppState.Sites.SiteFolder(site), path, Copies(logins), shared, AppState.Settings.RangesFor(site), password);
        Working = true;
        ExportStatus = "";
        Status = $"Exporting {site}…";
        try
        {
            var r = await Task.Run(() => SiteArchive.Export(job));
            Exporting = false;
            ExportPassword = ExportPassword2 = "";
            Status = $"Exported {site} to {path} ({Size(r.Size)}): {Count(r.Scans, "scan")}, {Count(r.Configs, "config backup")}" +
                     (password is not null ? $", {Count(r.Logins, "login")} with password (encrypted)." : ". Logins went without user name and password.") +
                     (r.ConfigsLeftOut > 0 ? $" {Count(r.ConfigsLeftOut, "config backup")} left out because passwords may be in there." : "") +
                     (password is not null && r.SharedLogins > 0 ? $" {Count(r.SharedLogins, "login")} that other sites use too went without password." : "") +
                     (r.Unreadable.Count > 0 ? $" Could not read: {string.Join(", ", r.Unreadable.Take(5))}{(r.Unreadable.Count > 5 ? " …" : "")}." : "");
        }
        catch (Exception e) { Status = ""; ExportStatus = "Export failed: " + e.Message; }
        finally { Working = false; }
    }

    // ------------------------------------------------------------------ import

    private SiteArchive.Info? _file;
    [ObservableProperty] private bool _importing;
    [ObservableProperty] private string _importTitle = "";
    [ObservableProperty] private string _importInfo = "";
    [ObservableProperty] private bool _importHasLogins;
    [ObservableProperty] private string _importPassword = "";
    [ObservableProperty] private string _importStatus = "";
    /// <summary>Existing site: take rack, map, notes and alerts of the file.</summary>
    [ObservableProperty] private bool _importTakeState;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(ImportExists), nameof(ImportButton))] private string _importName = "";

    private string? ExistingSite => AppState.Sites.SiteNames().FirstOrDefault(n => AppState.SameSite(n, (ImportName ?? "").Trim()));
    public bool ImportExists => ExistingSite is not null;
    public string ImportButton => ImportExists ? "Add to this site" : "Import";

    [RelayCommand]
    private async Task ImportSiteAsync()
    {
        if (PickSiteFile is null || Working) return;
        var path = await PickSiteFile();
        if (!string.IsNullOrEmpty(path)) await OpenSiteFileAsync(path);
    }

    /// <summary>Shows what is in the file. Nothing is imported yet.</summary>
    public async Task OpenSiteFileAsync(string path)
    {
        try { _file = await Task.Run(() => SiteArchive.Inspect(path)); }
        catch (Exception e) { Importing = false; Status = "Can't import: " + e.Message; return; }
        var m = _file.Manifest;
        ImportTitle = $"Import {Path.GetFileName(path)}";
        ImportInfo = $"Saved {m.Saved:dd.MM.yyyy HH:mm}: {Count(_file.Scans, "scan")}, {Count(_file.Configs, "config backup")}" +
                     (_file.HasPrivate ? ", logins with passwords (encrypted)" : ", no passwords") + ".";
        ImportHasLogins = _file.HasPrivate;
        ImportPassword = ImportStatus = "";
        ImportTakeState = false;
        ImportName = m.Site.Trim().Length > 0 ? m.Site.Trim() : Path.GetFileNameWithoutExtension(path);
        OnPropertyChanged(nameof(ImportExists));
        OnPropertyChanged(nameof(ImportButton));
        Adding = false;
        Importing = true;
    }

    [RelayCommand] private void CancelImport() { Importing = false; ImportPassword = ""; _file = null; }

    [RelayCommand]
    private async Task RunImportAsync()
    {
        if (_file is null || Working) return;
        var site = ExistingSite ?? (ImportName ?? "").Trim();
        if (!SiteArchive.IsSafeName(SiteStore.SafeName(site)) || site.Length == 0) { ImportStatus = "Type another name for the site. It becomes a folder name."; return; }
        if (AppState.Schedule.BusyText is { } busy) { ImportStatus = busy; return; }
        if (AppState.Engine.ScanRunning || AppState.Monitor.Running) { ImportStatus = "A scan is running. Import the site when it has finished."; return; }
        var isNew = ExistingSite is null;
        var job = new SiteArchive.ImportJob(_file.File, site, AppState.Sites.SiteFolder(site), ImportTakeState, ImportPassword, Copies(VendorService.Store.Accounts));
        Working = true;
        ImportStatus = "";
        Status = $"Importing {site}…";
        try
        {
            await AppState.Uptime.Idle();                                       // it saves in the background
            var r = await Task.Run(() => SiteArchive.Import(job));
            Importing = false;
            await FinishAsync(site, isNew, r);
            ImportPassword = "";
            _file = null;
        }
        catch (Exception e) { Status = ""; ImportStatus = e is SiteArchiveException ? e.Message : "Import failed: " + e.Message; }
        finally { Working = false; }
    }

    private async Task FinishAsync(string site, bool isNew, SiteArchive.ImportResult r)
    {
        var store = VendorService.Store.Accounts;
        store.AddRange(r.NewLogins);
        foreach (var (id, user, pass, priv) in r.Fill)
            if (store.FirstOrDefault(a => a.Id == id) is { } a)
            {
                if (a.User.Length == 0) a.User = user;
                a.Remember = true;
                a.SetSecret(pass);
                a.SetPrivSecret(priv);
            }
        if (r.NewLogins.Count + r.Fill.Count > 0) VendorService.NotifyChanged();
        if (r.Ranges.Length > 0 && AppState.Settings.RangesFor(site).Length == 0) { AppState.Settings.SetRanges(site, r.Ranges); AppState.Settings.Save(); }
        AppState.Uptime.Reload(site);
        AppState.Alerts.Reload(site);
        if (AppState.SameSite(AppState.Monitor.Site, site)) AppState.Monitor.LoadHistory();
        Filter = "";
        // the import is done either way; the app only moves to the site when the user says so
        if (AppState.SameSite(site, AppState.CurrentSite)) AppState.SelectSite(site, reload: true); else await AppState.SwitchSiteAsync(site);
        Refresh();
        var parts = new List<string>();
        if (r.Scans > 0) parts.Add(Count(r.Scans, "scan"));
        if (r.Configs > 0) parts.Add(Count(r.Configs, "config backup"));
        parts.AddRange(r.Taken);
        if (parts.Count == 0) parts.Add("nothing new");
        Status = $"{(isNew ? "Imported" : "Added to")} {site}: {string.Join(", ", parts)}." +
                 (r.ScansKept > 0 ? $" {Count(r.ScansKept, "scan")} {(r.ScansKept == 1 ? "was" : "were")} here already." : "") +
                 (r.Kept.Count > 0 ? $" Yours kept: {string.Join(", ", r.Kept)}." : "") +
                 (r.Backup.Length > 0 ? $" What was replaced is in {Path.GetFileName(r.Backup)} in the site folder." : "") +
                 (r.LoginsWithoutPassword > 0 ? $" {Count(r.LoginsWithoutPassword, "login")} without password: type it on the Vendor logins page." : "") +
                 (r.ConfigsLeftOut > 0 ? $" {Count(r.ConfigsLeftOut, "config backup")} not in the open part of the file, because passwords may be in there." : "") +
                 (r.Damaged > 0 ? $" {Count(r.Damaged, "damaged file")} skipped." : "");
    }

    private static List<VendorAccount> Copies(IEnumerable<VendorAccount> a) => JsonSerializer.Deserialize<List<VendorAccount>>(JsonSerializer.Serialize(a.ToList()))!;
    private static string Count(int n, string what) => $"{n} {what}{(n == 1 ? "" : "s")}";
    private static string Size(long b) => b < 1 << 20 ? $"{Math.Max(1, b >> 10)} KB" : $"{b / 1048576.0:0.0} MB";
}
