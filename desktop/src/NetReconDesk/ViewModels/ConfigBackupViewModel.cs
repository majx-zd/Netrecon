using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;
using NetReconDesk.Services.Vendors;

namespace NetReconDesk.ViewModels;

/// <summary>A device with a saved login, or one whose login is gone but whose backups are still there (Account = null).</summary>
public sealed partial class ConfigDeviceRow : ObservableObject
{
    private readonly ConfigBackupViewModel _vm;
    public ConfigDeviceRow(ConfigBackupViewModel vm, VendorAccount? account, List<ConfigSnapshot> history) { _vm = vm; Account = account; History = history; }
    public VendorAccount? Account { get; }
    public List<ConfigSnapshot> History { get; }
    public string Key => Account?.Id ?? "old:" + History[0].AccountId + "|" + History[0].Device;
    public string Title => Account is null ? History[0].Device : Account.DisplayName;
    public string Sub => (Account is null ? "login removed" : $"{Account.Info.Vendor}  ·  {ConfigReader.HostOnly(Account)}") +
                         (History.Count > 0 && Account is not null && History[0].Device != Title ? $"  ·  {History[0].Device}" : "");
    public string Last => History.Count == 0 ? "no backup yet" : $"{History[0].Time:dd.MM.yyyy HH:mm}  ·  {History.Count} saved";
    public bool CanBackup => Account is not null;
    [RelayCommand] private Task Backup() => _vm.BackupRowAsync(this);
}

/// <summary>One line of the history list and of the two compare pickers.</summary>
public sealed class ConfigSnapshotRow
{
    public ConfigSnapshotRow(ConfigSnapshot s, bool first, ConfigSnapshot? previous) { S = s; IsFirst = first; Previous = previous; }
    public ConfigSnapshot S { get; }
    public bool IsFirst { get; }
    public ConfigSnapshot? Previous { get; }
    public string When => S.Time.ToString("dd.MM.yyyy HH:mm:ss");
    public string Changes => IsFirst ? "first backup" : S.PreviousFile == Previous?.File ? S.Changes : "";
    public bool HasChanges => !IsFirst && Changes.Length > 0 && Changes != "no changes";
    public string Info => S.File + (S.Secrets ? "  ·  with passwords" : "");
    public string Tip => $"{S.File}\n{S.Source}" + (S.Warning.Length > 0 ? "\n" + S.Warning : "");
    public bool HasWarning => S.Warning.Length > 0;
    public override string ToString() => When;
}

// rows of the comparison
public sealed record DiffGapRow(string Text);
public sealed record DiffSideRow(string OldNo, IReadOnlyList<DiffSegment> Old, string NewNo, IReadOnlyList<DiffSegment> New, bool IsOld, bool IsNew);
public sealed record DiffLineRow(string OldNo, string NewNo, string Mark, IReadOnlyList<DiffSegment> Text, bool IsOld, bool IsNew);

/// <summary>Config backup page: save device configs into the site folder, list them, compare any two.</summary>
public partial class ConfigBackupViewModel : ViewModelBase
{
    public ObservableCollection<ConfigDeviceRow> Devices { get; } = new();
    public ObservableCollection<ConfigSnapshotRow> History { get; } = new();
    public string[] Modes { get; } = { "Side by side", "Unified", "Whole newer file" };

    [ObservableProperty] private ConfigDeviceRow? _selected;
    [ObservableProperty] private ConfigSnapshotRow? _shown;
    [ObservableProperty] private ConfigSnapshotRow? _from;
    [ObservableProperty] private ConfigSnapshotRow? _to;
    [ObservableProperty] private string _mode = "Side by side";
    [ObservableProperty] private bool _onlyChanges = true;
    [ObservableProperty] private IReadOnlyList<object> _rows = Array.Empty<object>();
    [ObservableProperty] private string _diffNote = "";
    [ObservableProperty] private string _emptyText = "";
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private bool _problem;
    [ObservableProperty] private bool _confirmDelete;

    private string _site = "";
    private bool _filling;
    private int _diffRun;
    private CancellationTokenSource? _cts;

    public ConfigBackupViewModel()
    {
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(() => { _cts?.Cancel(); Say(""); Fill(); });
        VendorService.Changed += () => Dispatcher.UIThread.Post(() => { if (!_ownChange) Fill(); });
        AppState.ConfigBackupRequested += a => Dispatcher.UIThread.Post(() =>
        {
            Fill();
            if (Devices.FirstOrDefault(d => d.Account == a) is { } row) _ = BackupRowAsync(row);
            else Say($"The login {a.DisplayName} belongs to another site. Switch to that site first.", true);
        });
        AppState.ConfigFileRequested += file => Dispatcher.UIThread.Post(() =>
        {
            Fill();
            if (Devices.FirstOrDefault(d => d.History.Any(s => s.File == file)) is not { } row) { Say($"{file} is no longer there.", true); return; }
            Selected = row;
            OnlyChanges = true;
            if (WholeFile) Mode = Modes[0];
            Shown = History.FirstOrDefault(h => h.S.File == file);
        });
        Fill();
    }

    public override void OnActivated() => Fill();

    public bool HasDevices => Devices.Count > 0;
    public bool HasLogins => Devices.Any(d => d.CanBackup);
    public bool HasHistory => History.Count > 0;
    public bool CanCompare => History.Count > 1;
    public bool Idle => !Busy;
    public bool IsMikrotik => Selected?.Account?.Kind == "mikrotik";
    public bool AskSshPort => Selected?.Account is { } a && a.Info.Method != "ssh" && !a.ConfigViaApi;
    public string SiteText => _site.Length > 0 ? $"Saved in the site folder of {_site}, under configs." : "Pick or add a site first.";
    public bool HasRows => Rows.Count > 0;
    public bool WholeFile => Mode == Modes[2];
    partial void OnRowsChanged(IReadOnlyList<object> value) => OnPropertyChanged(nameof(HasRows));
    partial void OnBusyChanged(bool value) => OnPropertyChanged(nameof(Idle));

    // ------------------------------------------------------------------ options kept with the login

    private bool _ownChange;
    private void Keep(Action<VendorAccount> change)
    {
        if (Selected?.Account is not { } a) return;
        change(a);
        _ownChange = true;
        VendorService.NotifyChanged();
        Dispatcher.UIThread.Post(() => _ownChange = false);
        NotifyOptions();
    }
    private void NotifyOptions() { foreach (var n in new[] { nameof(IsMikrotik), nameof(AskSshPort), nameof(SshPort), nameof(ViaApi), nameof(Secrets) }) OnPropertyChanged(n); }
    public decimal? SshPort
    {
        get => Selected?.Account is { } a ? ConfigReader.SshPort(a) : 22;
        set { if (value is { } v && Selected?.Account is { } a && (int)v != ConfigReader.SshPort(a)) Keep(x => x.SshPort = (int)v); }
    }
    public bool ViaApi { get => Selected?.Account?.ConfigViaApi == true; set { if (value != ViaApi) Keep(a => a.ConfigViaApi = value); } }
    public bool Secrets { get => Selected?.Account?.ConfigSecrets == true; set { if (value != Secrets) Keep(a => a.ConfigSecrets = value); } }

    // ------------------------------------------------------------------ lists

    private void Say(string text, bool problem = false) { Status = text; Problem = problem; }

    /// <summary>Rebuilds both lists from the logins and the files of the current site. Keeps what is selected.</summary>
    private void Fill(string? showFile = null)
    {
        bool sameSite = _site == AppState.CurrentSite;
        _site = AppState.CurrentSite;
        List<ConfigSnapshot> all;
        try { all = ConfigStore.Load(_site); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { all = new(); Say($"The backups can't be read: {e.Message}", true); }
        var rows = new List<ConfigDeviceRow>();
        if (_site.Length > 0)
            foreach (var a in VendorService.Store.Accounts.Where(a => ConfigReader.Supports(a) && a.Host.Trim().Length > 0 && VendorService.ForSite(a, _site)))
                rows.Add(new ConfigDeviceRow(this, a, all.Where(s => s.AccountId == a.Id).ToList()));
        var used = rows.SelectMany(r => r.History).ToHashSet();
        foreach (var g in all.Where(s => !used.Contains(s)).GroupBy(s => (s.AccountId, s.Device)))
            rows.Add(new ConfigDeviceRow(this, null, g.ToList()));

        var keep = sameSite ? Selected?.Key : null;
        var (from, to) = (From?.S.File, To?.S.File);
        _filling = true;
        Devices.Clear();
        foreach (var r in rows) Devices.Add(r);
        _filling = false;
        var next = Devices.FirstOrDefault(d => d.Key == keep) ?? Devices.FirstOrDefault();
        Selected = next;
        ShowHistory(next is not null && next.Key == keep && showFile is null ? (from, to) : (null, showFile));
        foreach (var n in new[] { nameof(HasDevices), nameof(HasLogins), nameof(SiteText) }) OnPropertyChanged(n);
    }

    partial void OnSelectedChanged(ConfigDeviceRow? value)
    {
        NotifyOptions();
        ConfirmDelete = false;
        if (!_filling) ShowHistory((null, null));
    }

    private void ShowHistory((string? from, string? to) pick)
    {
        _filling = true;
        History.Clear();
        var h = Selected?.History ?? new();
        for (int i = 0; i < h.Count; i++) History.Add(new ConfigSnapshotRow(h[i], i == h.Count - 1, i + 1 < h.Count ? h[i + 1] : null));
        To = History.FirstOrDefault(r => r.S.File == pick.to) ?? History.FirstOrDefault();
        From = History.FirstOrDefault(r => r.S.File == pick.from) ?? Before(To);
        Shown = To;
        _filling = false;
        OnPropertyChanged(nameof(HasHistory));
        OnPropertyChanged(nameof(CanCompare));
        _ = RefreshDiffAsync();
    }

    /// <summary>Opens a backup: at a line of the file (1 = first), or with what changed in it when line is 0. Returns the row to scroll to.</summary>
    public async Task<object?> ShowAsync(string file, int line)
    {
        if (Devices.FirstOrDefault(d => d.History.Any(s => s.File == file)) is not { } device) return null;
        _filling = true;
        Selected = device;
        if (line > 0) Mode = Modes[2];
        _filling = false;
        ShowHistory((null, file));
        if (line == 0) return Shown;
        await RefreshDiffAsync();
        return Rows.ElementAtOrDefault(line - 1);
    }

    /// <summary>The backup made before this one; for the oldest, the one itself.</summary>
    private ConfigSnapshotRow? Before(ConfigSnapshotRow? r) => r is null ? null : History.ElementAtOrDefault(History.IndexOf(r) + 1) ?? r;

    /// <summary>A click in the history shows what changed in that backup.</summary>
    partial void OnShownChanged(ConfigSnapshotRow? value)
    {
        ConfirmDelete = false;
        if (_filling || value is null) return;
        _filling = true;
        To = value;
        From = Before(value);
        _filling = false;
        _ = RefreshDiffAsync();
    }

    partial void OnFromChanged(ConfigSnapshotRow? value) { if (!_filling) _ = RefreshDiffAsync(); }
    partial void OnToChanged(ConfigSnapshotRow? value) { if (!_filling) _ = RefreshDiffAsync(); }
    partial void OnModeChanged(string value) { OnPropertyChanged(nameof(WholeFile)); _ = RefreshDiffAsync(); }
    partial void OnOnlyChangesChanged(bool value) => _ = RefreshDiffAsync();

    // ------------------------------------------------------------------ backup

    [RelayCommand] private void OpenLogins() => AppState.Navigate("vendors");
    [RelayCommand] private void Stop() => _cts?.Cancel();
    [RelayCommand] private Task BackupSelected() => Selected is { CanBackup: true } r ? BackupRowAsync(r) : Task.CompletedTask;

    public Task BackupRowAsync(ConfigDeviceRow row) { Selected = Devices.FirstOrDefault(d => d.Key == row.Key) ?? Selected; return RunAsync(new[] { row }); }

    [RelayCommand] private Task BackupAll() => RunAsync(Devices.Where(d => d.CanBackup).ToArray());

    private async Task RunAsync(ConfigDeviceRow[] rows)
    {
        if (Busy || rows.Length == 0) return;
        var site = _site;   // the user may switch site while a slow device is still answering
        var cts = _cts = new CancellationTokenSource();
        Busy = true;
        var good = new List<string>();
        var bad = new List<string>();
        string? file = null;
        try
        {
            foreach (var row in rows)
            {
                var a = row.Account!;
                Say($"Reading the config of {row.Title}" + (rows.Length > 1 ? $" ({good.Count + bad.Count + 1} of {rows.Length})" : "") + "…");
                try
                {
                    var secrets = a.Kind == "mikrotik" && a.ConfigSecrets;
                    var cfg = await ConfigReader.ReadAsync(a, site, cts.Token);
                    var snap = new ConfigSnapshot { Time = DateTime.Now, AccountId = a.Id, Device = cfg.Device, Host = ConfigReader.HostOnly(a), Kind = a.Kind, Source = cfg.Source, Warning = cfg.Warning, Secrets = secrets };
                    var previous = row.History.FirstOrDefault();
                    await Task.Run(() => ConfigStore.Save(site, snap, cfg.Text, previous));
                    file = snap.File;
                    good.Add(rows.Length > 1 ? row.Title + (previous is null ? "" : $" ({snap.Changes})")
                        : $"Saved {snap.File}. " + (previous is null ? "This is the first backup of this device." : snap.Changes == "no changes" ? $"No changes since {previous.Time:dd.MM.yyyy HH:mm}." : $"Since {previous.Time:dd.MM.yyyy HH:mm}: {snap.Changes}.") +
                          (previous is not null && previous.Secrets != secrets ? " Passwords were included in only one of the two, so they show as differences." : "") + (cfg.Warning.Length > 0 ? " " + cfg.Warning : ""));
                }
                catch (VendorException e) { bad.Add(rows.Length > 1 ? $"{row.Title}: {e.Message}" : e.Message); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { bad.Add($"{row.Title}: the file could not be saved ({e.Message})."); }
                if (cts.IsCancellationRequested) break;
            }
            if (rows.Length == 1) Say(bad.FirstOrDefault() ?? good.First(), bad.Count > 0);
            else Say((good.Count > 0 ? $"Saved {good.Count} of {rows.Length}: {string.Join(", ", good)}." : "Nothing was saved.") + (bad.Count > 0 ? "\n" + string.Join("\n", bad) : ""), bad.Count > 0);
        }
        catch (OperationCanceledException) { Say(good.Count > 0 ? $"Stopped. Saved before that: {string.Join(", ", good)}." : "Stopped. Nothing was saved."); }
        finally
        {
            Busy = false;
            _cts = null;
            if (site == _site) Fill(rows.Length == 1 ? file : null);
        }
    }

    // ------------------------------------------------------------------ files

    [RelayCommand] private void OpenFile() { if (To is { } r) OpenPath(r.S.Path); }
    [RelayCommand]
    private void OpenFolder()
    {
        if (_site.Length == 0) return;
        try { Directory.CreateDirectory(ConfigStore.Folder(_site)); OpenPath(ConfigStore.Folder(_site)); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Say(e.Message, true); }
    }
    [RelayCommand] private void AskDelete() => ConfirmDelete = Shown is not null;
    [RelayCommand] private void CancelDelete() => ConfirmDelete = false;
    [RelayCommand]
    private void Delete()
    {
        ConfirmDelete = false;
        if (Shown is not { } r) return;
        try { ConfigStore.Delete(_site, r.S); Say($"Deleted {r.S.File}."); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Say($"{r.S.File} could not be deleted: {e.Message}", true); }
        Fill();
    }

    // ------------------------------------------------------------------ comparison

    private async Task RefreshDiffAsync()
    {
        int run = ++_diffRun;
        if (To is not { } to || From is not { } from)
        {
            Rows = Array.Empty<object>();
            DiffNote = "";
            EmptyText = Selected is null ? "" : "No backup of this device yet. Press Back up config.";
            return;
        }
        var (mode, only) = (Mode, OnlyChanges);
        // with a single backup there is nothing to compare: show the file
        bool whole = mode == Modes[2] || History.Count == 1;
        try
        {
            var (rows, note) = await Task.Run(() =>
            {
                var now = File.ReadAllText(to.S.Path);
                if (whole) return (WholeRows(now), $"{to.S.File}, {now.Count(c => c == '\n')} lines");
                var d = ConfigDiff.Compare(File.ReadAllText(from.S.Path), now);
                return (BuildRows(d, mode == Modes[1], only), d.Same ? "" : d.Summary);
            });
            if (run != _diffRun) return;
            Rows = rows;
            DiffNote = note;
            EmptyText = from == to ? "The same backup is picked on both sides." : "No changes between these two backups.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (run != _diffRun) return;
            Rows = Array.Empty<object>();
            DiffNote = "";
            EmptyText = $"The file can't be read: {e.Message}";
        }
    }

    private static readonly IReadOnlyList<DiffSegment> None = Array.Empty<DiffSegment>();
    private static IReadOnlyList<DiffSegment> Plain(string s) => new[] { new DiffSegment(s, false) };

    private static IReadOnlyList<object> WholeRows(string text) =>
        text.Replace("\r", "").TrimEnd('\n').Split('\n').Select((l, i) => (object)new DiffLineRow("", (i + 1).ToString(), "", Plain(l), false, false)).ToList();

    private const int Context = 3;

    public static IReadOnlyList<object> BuildRows(ConfigDiff d, bool unified, bool onlyChanges)
    {
        var rows = new List<object>();
        var p = d.Pairs;
        if (onlyChanges && d.Same) return rows;
        var near = new bool[p.Count];
        for (int i = 0; i < p.Count; i++)
            if (p[i].Kind != DiffKind.Same) for (int k = Math.Max(0, i - Context); k <= Math.Min(p.Count - 1, i + Context); k++) near[k] = true;
        for (int i = 0; i < p.Count;)
        {
            if (onlyChanges && !near[i])
            {
                int skipped = i;
                while (i < p.Count && !near[i]) i++;
                skipped = i - skipped;
                var hidden = $"{skipped} unchanged line{(skipped == 1 ? "" : "s")}";
                rows.Add(new DiffGapRow(i < p.Count ? $"{hidden}   ·   {FirstSection(p, i)}" : hidden));
                continue;
            }
            if (p[i].Kind == DiffKind.Same || !unified) { rows.Add(unified ? Line(p[i], true) : Side(p[i])); i++; continue; }
            // unified: what was there first, then what replaced it
            int e = i;
            while (e < p.Count && p[e].Kind != DiffKind.Same) e++;
            for (int k = i; k < e; k++) if (p[k].Old is not null) rows.Add(Line(p[k], false));
            for (int k = i; k < e; k++) if (p[k].New is not null) rows.Add(Line(p[k], true));
            i = e;
        }
        return rows;
    }

    private static string FirstSection(List<DiffPair> p, int i) { while (i < p.Count - 1 && p[i].Kind == DiffKind.Same) i++; return p[i].Section; }

    private static DiffSideRow Side(DiffPair p)
    {
        IReadOnlyList<DiffSegment> old = p.Old is null ? None : Plain(p.Old.Text), now = p.New is null ? None : Plain(p.New.Text);
        if (p.Kind == DiffKind.Changed) (old, now) = ConfigDiff.Words(p.Old!.Text, p.New!.Text);
        return new(p.Old?.No.ToString() ?? "", old, p.New?.No.ToString() ?? "", now, p.Kind is DiffKind.Removed or DiffKind.Changed, p.Kind is DiffKind.Added or DiffKind.Changed);
    }

    private static DiffLineRow Line(DiffPair p, bool now)
    {
        if (p.Kind == DiffKind.Same) return new(p.Old!.No.ToString(), p.New!.No.ToString(), "", Plain(p.New.Text), false, false);
        var l = (now ? p.New : p.Old)!;
        IReadOnlyList<DiffSegment> text = Plain(l.Text);
        if (p.Kind == DiffKind.Changed) { var w = ConfigDiff.Words(p.Old!.Text, p.New!.Text); text = now ? w.now : w.old; }
        return now ? new("", l.No.ToString(), "+", text, false, true) : new(l.No.ToString(), "", "−", text, true, false);
    }

    /// <summary>The changes as plain text, to paste into a ticket or a mail.</summary>
    [RelayCommand]
    private void CopyDiff()
    {
        if (From is not { } from || To is not { } to) return;
        try
        {
            if (WholeFile || !CanCompare) { Clip.Set(File.ReadAllText(to.S.Path)); return; }
            var sb = new StringBuilder($"--- {from.S.File}\n+++ {to.S.File}\n");
            foreach (var r in BuildRows(ConfigDiff.Compare(File.ReadAllText(from.S.Path), File.ReadAllText(to.S.Path)), true, true))
                if (r is DiffGapRow g) sb.Append("@@ ").Append(g.Text).Append('\n');
                else if (r is DiffLineRow l) sb.Append(l.IsNew ? '+' : l.IsOld ? '-' : ' ').Append(string.Concat(l.Text.Select(s => s.Text))).Append('\n');
            Clip.Set(sb.ToString());
        }
        catch (IOException e) { Say(e.Message, true); }
    }
}
