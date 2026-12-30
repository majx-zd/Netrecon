using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed partial class SiteVm : ObservableObject
{
    [ObservableProperty] private bool _isCurrent;
    public string Name { get; init; } = "";
    public List<ScanSummary> Scans { get; init; } = new();
    public int ScanCount => Scans.Count;
    public string LastText => Scans.Count == 0 ? "no scans" : $"{Scans[0].When}  ·  {Scans[0].Hosts} devices";
    public string GradeText => Scans.FirstOrDefault(s => s.Score is not null)?.ScoreText ?? "–";
    public IList<double> ScoreHistory => Scans.Where(s => s.Score is not null).Reverse().Select(s => (double)s.Score!.Value).ToList();
    public bool HasHistory => ScoreHistory.Count > 1;
    public bool HasSockets { get; init; }
    public bool HasScans => Scans.Count > 0;
}

public partial class SitesViewModel : ViewModelBase
{
    public ObservableCollection<SiteVm> Sites { get; } = new();
    [ObservableProperty] private SiteVm? _selectedSite;
    [ObservableProperty] private ScanSummary? _selectedScan;
    [ObservableProperty] private string _filter = "";
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _rootText = "";
    [ObservableProperty] private bool _adding;
    [ObservableProperty] private string _newSiteName = "";
    [ObservableProperty] private string _currentSite = "";
    private bool _suppressSwitch;

    public SitesViewModel()
    {
        CurrentSite = AppState.CurrentSite;
        AppState.CurrentSiteChanged += site => Avalonia.Threading.Dispatcher.UIThread.Post(() => MarkCurrent(site));
    }

    private void MarkCurrent(string site)
    {
        CurrentSite = site;
        foreach (var v in Sites) v.IsCurrent = AppState.SameSite(v.Name, site);
        var cur = Sites.FirstOrDefault(v => v.IsCurrent);
        if (cur is not null && cur != SelectedSite) { _suppressSwitch = true; SelectedSite = cur; _suppressSwitch = false; }
    }

    /// <summary>Set by the view: opens a folder picker and returns the chosen path.</summary>
    public Func<Task<string?>>? PickFolder { get; set; }

    public override void OnActivated() => Refresh();

    partial void OnFilterChanged(string value) => Refresh();

    [RelayCommand]
    private void Refresh()
    {
        _suppressSwitch = true;
        Sites.Clear();
        var q = Filter.Trim().ToLowerInvariant();
        foreach (var n in AppState.Sites.SiteNames().Where(n => q.Length == 0 || n.ToLowerInvariant().Contains(q)))
        {
            var scans = AppState.Sites.ScanFolders(n).Select(SiteStore.Summarize).ToList();
            Sites.Add(new SiteVm { Name = n, Scans = scans, HasSockets = File.Exists(Path.Combine(AppState.Sites.SiteFolder(n), "netrecon_ports.csv")) });
        }
        foreach (var v in Sites) v.IsCurrent = AppState.SameSite(v.Name, AppState.CurrentSite);
        SelectedSite = Sites.FirstOrDefault(v => v.IsCurrent) ?? (q.Length > 0 ? Sites.FirstOrDefault() : null);
        _suppressSwitch = false;
        CurrentSite = AppState.CurrentSite;
        RootText = AppState.Sites.Root;
        Status = Sites.Count == 0 ? "No sites yet. Click \"+ Add site\" to create one, then scan it or plan its rack." : $"{Sites.Count} site{(Sites.Count == 1 ? "" : "s")} · click a site to work on it";
    }

    partial void OnSelectedSiteChanged(SiteVm? value)
    {
        SelectedScan = value?.Scans.FirstOrDefault();
        // Clicking a site makes it the app's current site: every page then shows that site's data.
        if (_suppressSwitch || value is null || AppState.SameSite(value.Name, AppState.CurrentSite) && AppState.CurrentScan is not null) return;
        _ = SwitchToAsync(value);
    }

    private async Task SwitchToAsync(SiteVm value)
    {
        await Task.Yield();   // let the list finish its click first
        if (!await AppState.SwitchSiteAsync(value.Name)) { BackToCurrent(); return; }
        Status = value.HasScans ? $"Switched to {value.Name}. All pages now show its newest scan." : $"Switched to {value.Name}. It has no scans yet: run one, or plan its rack.";
    }

    /// <summary>The user stayed: mark the open site in the list again.</summary>
    private void BackToCurrent()
    {
        _suppressSwitch = true;
        SelectedSite = Sites.FirstOrDefault(v => v.IsCurrent);
        _suppressSwitch = false;
    }

    [RelayCommand] private void StartAdd() { NewSiteName = ""; Adding = true; }
    [RelayCommand] private void CancelAdd() { Adding = false; NewSiteName = ""; }

    [RelayCommand]
    private async Task AddSite()
    {
        var name = (NewSiteName ?? "").Trim();
        if (name.Length == 0) { Status = "Type a name for the new site (customer, office, building …)."; return; }
        var existing = AppState.Sites.SiteNames().FirstOrDefault(n => AppState.SameSite(n, name));
        try
        {
            if (!await AppState.SwitchSiteAsync(existing ?? name)) { Status = existing is not null ? $"Still at {AppState.CurrentSite}." : $"Still at {AppState.CurrentSite}, {name} was not created."; return; }
        }
        catch (Exception e) { Status = "Could not create the site: " + e.Message; return; }
        Adding = false;
        NewSiteName = "";
        Filter = "";
        Refresh();
        Status = existing is not null
            ? $"Site {existing} already exists, switched to it."
            : $"Created site {name} and switched to it. Run a scan (Scan page) or plan its rack in Rack / Ports.";
    }

    [RelayCommand]
    private async Task PlanRack()
    {
        if (SelectedSite is not null && !await AppState.SwitchSiteAsync(SelectedSite.Name)) return;
        AppState.Navigate("rack");
    }

    [RelayCommand]
    private async Task ScanSite()
    {
        if (SelectedSite is not null && !await AppState.SwitchSiteAsync(SelectedSite.Name)) return;
        AppState.Navigate("scan");
    }

    [RelayCommand]
    private async Task Load(ScanSummary? s)
    {
        s ??= SelectedScan;
        if (s is null) return;
        try
        {
            if (!await AppState.OpenScanAsync(ScanData.Load(s.Folder))) return;
            AppState.Navigate("overview");
        }
        catch (Exception e) { Status = "Could not load: " + e.Message; }
    }

    [RelayCommand] private void OpenReport(ScanSummary? s) { s ??= SelectedScan; if (s is not null) OpenPath(Path.Combine(s.Folder, "report.html")); }
    [RelayCommand] private void OpenFolder(ScanSummary? s) { s ??= SelectedScan; if (s is not null) OpenPath(s.Folder); }
    [RelayCommand] private void OpenSiteFolder() { if (SelectedSite is not null) OpenPath(AppState.Sites.SiteFolder(SelectedSite.Name)); }
    [RelayCommand] private void OpenRoot() { Directory.CreateDirectory(AppState.Sites.Root); OpenPath(AppState.Sites.Root); }

    [RelayCommand]
    private void Delete(ScanSummary? s)
    {
        s ??= SelectedScan;
        if (s is null) return;
        try
        {
            Directory.Delete(s.Folder, true);
            Status = $"Deleted scan {s.When}.";
            Refresh();
        }
        catch (Exception e) { Status = "Delete failed: " + e.Message; }
    }

    [RelayCommand]
    private async Task ImportAsync()
    {
        if (PickFolder is null) return;
        var folder = await PickFolder();
        if (string.IsNullOrEmpty(folder)) return;
        try
        {
            if (!File.Exists(Path.Combine(folder, "scan.json"))) { Status = "That folder has no scan.json."; return; }
            var dest = AppState.Sites.Import(folder);
            Status = "Imported to " + dest;
            Refresh();
        }
        catch (Exception e) { Status = "Import failed: " + e.Message; }
    }
}
