using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed partial class FindingVm
{
    public FindingVm(Finding f, string? where = null) { F = f; Where = where ?? f.HostsText; }
    /// <summary>Device(s) the finding is on, shown under the title.</summary>
    public string Where { get; }
    public Finding F { get; }
    public IBrush Brush => Palette.SeverityBrush(F.Severity);
    [RelayCommand] private void CopyFix() => Clip.Set(F.Fix);
}

public sealed class DeviceSecurityVm
{
    public DeviceSecurityVm(HostInfo h, IEnumerable<Finding> findings)
    {
        Host = h;
        Findings = findings.Select(f => new FindingVm(f)).ToList();
    }
    public HostInfo Host { get; }
    public List<FindingVm> Findings { get; }
    public string Header => $"{Host.DisplayName}   {Host.Ip}";
    public string Sub => string.Join("  ·  ", new[] { Host.TypeLabel, Host.VendorModel, Host.Os }.Where(s => !string.IsNullOrEmpty(s)));
    public string ScoreText => Host.ScoreText;
    public IBrush ScoreBrush => Host.Score is null ? Palette.Brush(Palette.Muted) : Palette.Brush(Controls.ScoreGauge.ColorFor(Host.Score.Value));
    public string CountText => Findings.Count == 0 ? "clean" : $"{Findings.Count} finding{(Findings.Count == 1 ? "" : "s")}";
}

public partial class SecurityViewModel : ViewModelBase
{
    private ScanData? _scan;
    public ObservableCollection<FindingVm> Top { get; } = new();
    public ObservableCollection<FindingVm> Network { get; } = new();
    public ObservableCollection<DeviceSecurityVm> Devices { get; } = new();
    /// <summary>Every issue of the levels picked with the tiles, devices and network in one list.</summary>
    public ObservableCollection<FindingVm> Issues { get; } = new();
    public ScanViewModel Scan { get; }
    private readonly HashSet<string> _levels = new();
    private string _site = "";
    public string[] SeverityLevels { get; } = { "info", "low", "medium", "high", "critical" };

    [ObservableProperty] private bool _hasScan;
    [ObservableProperty] private bool _hasAudit;
    [ObservableProperty] private double _score;
    [ObservableProperty] private string _grade = "–";
    [ObservableProperty] private int _critical;
    [ObservableProperty] private int _high;
    [ObservableProperty] private int _medium;
    [ObservableProperty] private int _low;
    [ObservableProperty] private int _info;
    [ObservableProperty] private string _egressText = "";
    [ObservableProperty] private string _search = "";
    [ObservableProperty] private string _minSeverity = "low";
    [ObservableProperty] private bool _hideClean = true;
    [ObservableProperty] private string _deviceCountText = "";

    [ObservableProperty] private string _auditText = "";
    [ObservableProperty] private bool _hasLevels;
    [ObservableProperty] private bool _noIssues;
    [ObservableProperty] private string _issuesTitle = "";
    [ObservableProperty] private string _issuesText = "";
    [ObservableProperty] private string _issueSearch = "";
    public bool CriticalOn => _levels.Contains("critical");
    public bool HighOn => _levels.Contains("high");
    public bool MediumOn => _levels.Contains("medium");
    public bool LowOn => _levels.Contains("low");

    public SecurityViewModel(ScanViewModel scan)
    {
        Scan = scan;
        AppState.CurrentScanChanged += s => Dispatcher.UIThread.Post(() => Load(s));
        AppState.PageRequested += (page, what, value) => Dispatcher.UIThread.Post(() => { if (page == "security" && what == "levels") ShowLevels(value.Split(',', System.StringSplitOptions.RemoveEmptyEntries)); });
        Load(AppState.CurrentScan);
    }

    /// <summary>Lists the issues of exactly these levels; none = the whole page.</summary>
    private void ShowLevels(string[] levels)
    {
        _levels.Clear();
        _levels.UnionWith(levels);
        IssueSearch = "";
        ApplyIssues();
    }

    private void Load(ScanData? s)
    {
        _scan = s;
        HasScan = s is not null;
        HasAudit = s?.Security.Present == true;
        Top.Clear(); Network.Clear(); Devices.Clear();
        AuditText = s is null ? "" : (HasAudit ? "Last audit " : "Last scan ") + $"{s.StartedAt?.ToString("dd.MM.yyyy HH:mm") ?? s.Started}  ·  {s.Profile}";
        if (!AppState.SameSite(_site, s?.Site)) { _levels.Clear(); IssueSearch = ""; }
        _site = s?.Site ?? "";
        ApplyIssues();
        if (s is null || !s.Security.Present) return;
        var sec = s.Security;
        Score = sec.Score; Grade = sec.Grade;
        Critical = sec.Critical; High = sec.High; Medium = sec.Medium; Low = sec.Low; Info = sec.Info;
        foreach (var f in sec.Top) Top.Add(new FindingVm(f));
        foreach (var f in sec.Network) Network.Add(new FindingVm(f));
        EgressText = sec.EgressOpen.Count == 0 ? "" : $"Outbound ports open to the internet: {string.Join(", ", sec.EgressOpen)}" + (sec.DnsBypass ? "  ·  external DNS (8.8.8.8) reachable" : "");
        Apply();
    }

    partial void OnSearchChanged(string value) => Apply();
    partial void OnMinSeverityChanged(string value) => Apply();
    partial void OnHideCleanChanged(bool value) => Apply();

    private void Apply()
    {
        Devices.Clear();
        if (_scan is null) return;
        var min = Finding.Rank(MinSeverity ?? "info");
        var q = (Search ?? "").Trim().ToLowerInvariant();
        var list = _scan.Hosts
            .Where(h => !h.IsScanner)
            .Select(h => new DeviceSecurityVm(h, h.Audit.Where(f => Finding.Rank(f.Severity) <= min &&
                (q.Length == 0 || h.SearchText.Contains(q) || f.Title.ToLowerInvariant().Contains(q) || f.Evidence.ToLowerInvariant().Contains(q)))))
            .Where(d => (!HideClean || d.Findings.Count > 0) && (q.Length == 0 || d.Findings.Count > 0 || d.Host.SearchText.Contains(q)))
            .OrderBy(d => d.Host.Score ?? 101).ThenBy(d => ScanData.IpKey(d.Host.Ip));
        foreach (var d in list) Devices.Add(d);
        DeviceCountText = $"{Devices.Count} devices";
    }

    partial void OnIssueSearchChanged(string value) => ApplyIssues();

    /// <summary>A click on a tile shows that level only (again = off); with <paramref name="add"/> it is added to the others.</summary>
    public void ToggleLevel(string level, bool add)
    {
        var wasOn = _levels.Contains(level);
        if (add) { if (wasOn) _levels.Remove(level); else _levels.Add(level); }
        else
        {
            var only = wasOn && _levels.Count == 1;
            _levels.Clear();
            if (!only) _levels.Add(level);
        }
        ApplyIssues();
    }

    [RelayCommand] private void ShowAll() { _levels.Clear(); ApplyIssues(); }

    private void ApplyIssues()
    {
        Issues.Clear();
        HasLevels = _levels.Count > 0;
        OnPropertyChanged(nameof(CriticalOn)); OnPropertyChanged(nameof(HighOn)); OnPropertyChanged(nameof(MediumOn)); OnPropertyChanged(nameof(LowOn));
        if (!HasLevels || _scan is null) { NoIssues = false; return; }
        var names = string.Join(" + ", _levels.OrderBy(Finding.Rank));
        IssuesTitle = char.ToUpperInvariant(names[0]) + names[1..] + " issues";
        // the same set the tiles count: all devices (this PC too) + network
        var all = _scan.Hosts.SelectMany(h => h.Audit.Select(f => (f, host: (HostInfo?)h)))
            .Concat(_scan.Security.Network.Select(f => (f, host: (HostInfo?)null)))
            .Where(x => _levels.Contains(x.f.Severity)).ToList();
        var q = (IssueSearch ?? "").Trim().ToLowerInvariant();
        var shown = all.Where(x => q.Length == 0 || x.f.Title.ToLowerInvariant().Contains(q) || x.f.Evidence.ToLowerInvariant().Contains(q) || (x.host?.SearchText.Contains(q) ?? "network".Contains(q)))
            .OrderBy(x => Finding.Rank(x.f.Severity)).ThenBy(x => x.f.Title, System.StringComparer.OrdinalIgnoreCase).ThenBy(x => x.host is null ? -1 : ScanData.IpKey(x.host.Ip))
            .ToList();
        foreach (var (f, host) in shown) Issues.Add(new FindingVm(f, host is null ? "Network" : Where(host)));
        IssuesText = q.Length == 0 ? $"{all.Count} issue{(all.Count == 1 ? "" : "s")}" : $"{shown.Count} of {all.Count} issues";
        NoIssues = shown.Count == 0;
    }

    private static string Where(HostInfo h) => string.IsNullOrEmpty(h.DisplayName) || h.DisplayName == h.Ip ? h.Ip : $"{h.DisplayName}  ·  {h.Ip}";

    [RelayCommand] private void ExportReport() => AppState.Navigate("reports");
    [RelayCommand] private void OpenReport() { if (_scan is not null) OpenPath(_scan.ReportPath); }
    [RelayCommand] private void OpenCsv()
    {
        if (_scan is null) return;
        var p = Path.Combine(_scan.Folder, "security_findings.csv");
        OpenPath(File.Exists(p) ? p : _scan.Folder);
    }

}
