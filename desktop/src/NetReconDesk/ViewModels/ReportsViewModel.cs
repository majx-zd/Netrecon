using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed class ScanChoice
{
    public ScanChoice(ScanSummary? s) { S = s; }
    public ScanSummary? S { get; }
    public string Folder => S?.Folder ?? "";
    public string Label => S is null ? "(none: no before/after comparison)"
        : $"{S.When}   ·   {S.Hosts} devices   ·   {(S.Score is null ? "no audit" : $"score {S.Score} ({S.Grade})")}   ·   {S.Profile}";
    public override string ToString() => Label;
}

public sealed partial class ExportedFile
{
    public ExportedFile(string path) { Path = path; }
    public string Path { get; }
    public string Name => System.IO.Path.GetFileName(Path);
    public string Format => System.IO.Path.GetExtension(Path).TrimStart('.').ToUpperInvariant();
    [RelayCommand] private void Open() => ViewModelBase.OpenPath(Path);
}

/// <summary>
/// Reports page: export network state, security status and vulnerabilities to PDF / Excel / Word / text, and a
/// before/after (fix verification) report against an earlier scan of the same site.
/// </summary>
public partial class ReportsViewModel : ViewModelBase
{
    public ObservableCollection<ScanChoice> Scans { get; } = new();
    public ObservableCollection<ScanChoice> Baselines { get; } = new();
    public ObservableCollection<ExportedFile> Exported { get; } = new();
    public string[] SeverityLevels { get; } = { "critical", "high", "medium", "low", "info" };

    [ObservableProperty] private ScanChoice? _selectedScan;
    [ObservableProperty] private ScanChoice? _selectedBaseline;
    [ObservableProperty] private bool _network = true;
    [ObservableProperty] private bool _security = true;
    [ObservableProperty] private bool _vulnerabilities = true;
    [ObservableProperty] private bool _changes = true;
    [ObservableProperty] private bool _reAudits = true;
    [ObservableProperty] private bool _wifi = true;
    [ObservableProperty] private bool _notes = true;
    [ObservableProperty] private string _minSeverity = "low";
    [ObservableProperty] private string _reportTitle = "";
    [ObservableProperty] private string _notesText = "";
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private bool _hasScans;
    [ObservableProperty] private string _siteName = "";
    [ObservableProperty] private string _wifiText = "";
    [ObservableProperty] private string _reAuditText = "";
    [ObservableProperty] private string _outputFolder = "";

    private bool _loading;

    public ReportsViewModel()
    {
        AppState.CurrentScanChanged += _ => Dispatcher.UIThread.Post(Reload);
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(Reload);
        AppState.SavingEdits += KeepNotes;
        AppState.Closing += () => KeepNotes(new());
        Reload();
    }

    public override void OnActivated() => Reload();

    /// <summary>Notes were only saved with a report before, so typed ones were lost and missing in a site export.</summary>
    public override void OnDeactivated() => KeepNotes(new());

    private void KeepNotes(List<string> errors)
    {
        // SiteName is the site the text was loaded for
        if (!AppState.SameSite(SiteName, Site) || (NotesText ?? "") == LoadNotes()) return;
        if (SaveNotes() is { } e) errors.Add("Report notes: " + e);
    }

    private string Site => (AppState.CurrentScan?.Site is { Length: > 0 } s ? s : AppState.CurrentSite).Trim();

    private void Reload()
    {
        _loading = true;
        try
        {
            var keepScan = SelectedScan?.Folder;
            SiteName = Site;
            Scans.Clear();
            var folders = new List<string>();
            try { if (Site.Length > 0) folders.AddRange(AppState.Sites.ScanFolders(Site)); } catch { }
            if (AppState.CurrentScan is { } cur && !folders.Any(f => SameFolder(f, cur.Folder))) folders.Insert(0, cur.Folder);
            foreach (var f in folders) Scans.Add(new ScanChoice(SiteStore.Summarize(f)));
            HasScans = Scans.Count > 0;
            SelectedScan = Scans.FirstOrDefault(c => keepScan is not null && SameFolder(c.Folder, keepScan))
                        ?? Scans.FirstOrDefault(c => AppState.CurrentScan is { } cs && SameFolder(c.Folder, cs.Folder))
                        ?? Scans.FirstOrDefault();
            OutputFolder = Site.Length > 0 ? Path.Combine(AppState.Sites.SiteFolder(Site), "reports") : "";
            NotesText = LoadNotes();
            ReportTitle = Site.Length > 0 ? $"Network & security report: {Site}" : "Network & security report";
            UpdateWifi();
            ReloadClient();
        }
        finally { _loading = false; }
        RebuildBaselines();
    }

    private static bool SameFolder(string a, string b) =>
        string.Equals(Path.GetFullPath(a).TrimEnd('\\', '/'), Path.GetFullPath(b).TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase);

    partial void OnSelectedScanChanged(ScanChoice? value) { if (!_loading) RebuildBaselines(); }

    /// <summary>Baseline = any older scan of the site; default the one right before the selected scan.</summary>
    private void RebuildBaselines()
    {
        var keep = SelectedBaseline?.Folder;
        Baselines.Clear();
        Baselines.Add(new ScanChoice(null));
        var idx = SelectedScan is null ? -1 : Scans.IndexOf(SelectedScan);
        if (idx >= 0) foreach (var c in Scans.Skip(idx + 1)) Baselines.Add(c);
        SelectedBaseline = Baselines.FirstOrDefault(b => keep is { Length: > 0 } && b.Folder == keep) ?? (Baselines.Count > 1 ? Baselines[1] : Baselines[0]);
        UpdateReAudits();
    }

    private void UpdateWifi()
    {
        var w = AppState.LastWifiReview;
        WifiText = w is null ? "Not run in this session (Wi-Fi security page)." : $"Review of {w.When:dd.MM.yyyy HH:mm}: {w.Findings.Count} finding(s).";
    }

    private void UpdateReAudits()
    {
        ReAuditText = "";
        try
        {
            var root = Path.Combine(AppState.Sites.SiteFolder(Site), "device-audits");
            if (SelectedScan?.S is null || !Directory.Exists(root)) { ReAuditText = "No device re-audits yet (Devices → Audit security)."; return; }
            var t = DateTime.TryParse(SelectedScan.S.Started, out var d) ? d : Directory.GetLastWriteTime(SelectedScan.Folder);
            var n = Directory.GetDirectories(root).Count(x => File.Exists(Path.Combine(x, "scan.json")) && File.GetLastWriteTime(Path.Combine(x, "scan.json")) > t);
            ReAuditText = n == 0 ? "No device re-audits after this scan (Devices → Audit security)." : $"{n} device audit(s) run after this scan.";
        }
        catch { }
    }

    // ------------------------------------------------------------------ notes (per site)

    private string NotesPath => Path.Combine(AppState.Sites.SiteFolder(Site), "reports", "remediation_notes.txt");

    private string LoadNotes()
    {
        try { return Site.Length > 0 && File.Exists(NotesPath) ? File.ReadAllText(NotesPath) : ""; } catch { return ""; }
    }

    /// <returns>What went wrong, or null.</returns>
    private string? SaveNotes()
    {
        if (Site.Length == 0) return null;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(NotesPath)!);
            File.WriteAllText(NotesPath, NotesText ?? "");
            return null;
        }
        catch (Exception e) { return e.Message; }
    }

    [RelayCommand]
    private void StampNote()
    {
        var line = $"{DateTime.Now:dd.MM.yyyy HH:mm} - ";
        NotesText = string.IsNullOrWhiteSpace(NotesText) ? line : NotesText.TrimEnd() + "\n\n" + line;
    }

    // ------------------------------------------------------------------ presets

    [RelayCommand]
    private void PresetFull()
    {
        Network = Security = Vulnerabilities = ReAudits = Wifi = Notes = true;
        Changes = SelectedBaseline?.S is not null;
        MinSeverity = "low";
        ReportTitle = $"Network & security report: {Site}";
    }

    [RelayCommand]
    private void PresetAfterFix()
    {
        if (SelectedBaseline?.S is null && Baselines.Count > 1) SelectedBaseline = Baselines[1];
        Network = false; Security = true; Vulnerabilities = false; Changes = true; ReAudits = true; Wifi = false; Notes = true;
        ReportTitle = $"Security fix report: {Site}";
        if (SelectedBaseline?.S is null) Status = "There is no earlier scan to compare with. Run a new scan after fixing, then export again.";
    }

    [RelayCommand]
    private void PresetVulns()
    {
        Network = false; Security = true; Vulnerabilities = true; Changes = false; ReAudits = true; Wifi = true; Notes = false;
        ReportTitle = $"Vulnerability report: {Site}";
    }

    [RelayCommand]
    private void PresetNetwork()
    {
        Network = true; Security = false; Vulnerabilities = false; Changes = false; ReAudits = false; Wifi = false; Notes = false;
        ReportTitle = $"Network state: {Site}";
    }

    [RelayCommand] private void GoScan() => AppState.Navigate("scan");
    [RelayCommand] private void GoDevices() => AppState.Navigate("devices");
    [RelayCommand] private void OpenFolder()
    {
        if (OutputFolder.Length == 0) return;
        try { Directory.CreateDirectory(OutputFolder); } catch { }
        OpenPath(OutputFolder);
    }

    // ------------------------------------------------------------------ export

    [RelayCommand] private Task ExportPdf() => Export(new[] { "pdf" });
    [RelayCommand] private Task ExportXlsx() => Export(new[] { "xlsx" });
    [RelayCommand] private Task ExportDocx() => Export(new[] { "docx" });
    [RelayCommand] private Task ExportTxt() => Export(new[] { "txt" });
    [RelayCommand] private Task ExportAll() => Export(ReportWriters.Formats);

    private async Task Export(string[] formats)
    {
        if (Busy) return;
        if (SelectedScan is null) { Status = "No scan to report on. Run a scan first."; return; }
        if (!Network && !Security && !Vulnerabilities && !Changes && !ReAudits && !Wifi && !Notes)
        {
            Status = "Tick at least one section.";
            return;
        }
        SaveNotes();
        Busy = true;
        Status = "Building the report…";
        var scanFolder = SelectedScan.Folder;
        var baseFolder = Changes ? SelectedBaseline?.S?.Folder : null;
        var site = Site;
        var opts0 = (Network, Security, Vulnerabilities, Changes, ReAudits, Wifi, Notes, MinSeverity, NotesText, ReportTitle);
        var outDir = OutputFolder;
        try
        {
            var written = await Task.Run(() =>
            {
                var cur = AppState.CurrentScan is { } c && SameFolder(c.Folder, scanFolder) ? c : ScanData.Load(scanFolder);
                var bas = baseFolder is { Length: > 0 } ? ScanData.Load(baseFolder) : null;
                var report = ReportBuilder.Build(new ReportOptions
                {
                    Scan = cur, Baseline = bas,
                    Network = opts0.Network, Security = opts0.Security, Vulnerabilities = opts0.Vulnerabilities, Changes = opts0.Changes,
                    ReAudits = opts0.ReAudits, Wifi = opts0.Wifi, Notes = opts0.Notes, MinSeverity = opts0.MinSeverity ?? "low",
                    NotesText = opts0.NotesText ?? "", WifiReview = AppState.LastWifiReview,
                    SiteFolder = site.Length > 0 ? AppState.Sites.SiteFolder(site) : "",
                    Title = (opts0.ReportTitle ?? "").Trim(),
                });
                var dir = outDir.Length > 0 ? outDir : Path.Combine(cur.Folder, "reports");
                Directory.CreateDirectory(dir);
                var kind = bas is not null ? "before-after" : opts0.Network && !opts0.Security && !opts0.Vulnerabilities ? "network" : "report";
                var stem = $"{SiteStore.SafeName(site.Length > 0 ? site : "scan")}_{kind}_{DateTime.Now:yyyy-MM-dd_HHmm}";
                var paths = new List<string>();
                foreach (var f in formats)
                {
                    var p = Path.Combine(dir, $"{stem}.{f}");
                    ReportWriters.Write(report, p);
                    paths.Add(p);
                }
                return paths;
            });
            foreach (var p in written) Exported.Insert(0, new ExportedFile(p));
            while (Exported.Count > 12) Exported.RemoveAt(Exported.Count - 1);
            Status = written.Count == 1 ? $"Saved {Path.GetFileName(written[0])}." : $"Saved {written.Count} files in {Path.GetDirectoryName(written[0])}.";
            if (written.Count == 1) OpenPath(written[0]);
        }
        catch (IOException e) { Status = "Could not write the file (is it open in Word/Excel?): " + e.Message; }
        catch (Exception e) { Status = "Report failed: " + e.Message; }
        finally { Busy = false; }
    }
}
