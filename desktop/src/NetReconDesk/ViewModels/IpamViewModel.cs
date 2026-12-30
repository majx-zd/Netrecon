using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Controls;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed class SubnetRow
{
    public SubnetRow(IpSubnet s) => S = s;
    public IpSubnet S { get; }
    public string Sub => string.Join("  ·  ", new[] { S.Vpn ? "VPN" : "", S.Vlan.Length > 0 ? "VLAN " + S.Vlan : "", S.Name }.Where(x => x.Length > 0));
    public bool HasSub => Sub.Length > 0;
    public string Counts => $"{S.Used} used" + (S.Held > 0 ? $"  ·  {S.Held} held" : "") + (S.Vpn ? "" : S.Swept ? $"  ·  {S.Free:N0} free" : "  ·  free not known");
    public string BadgeText => S.Conflicts > 0 ? $"{S.Conflicts} conflict{(S.Conflicts == 1 ? "" : "s")}" : S.Warnings > 0 ? $"{S.Warnings} to check" : "";
    public bool HasBadge => BadgeText.Length > 0;
    public IBrush BadgeBrush => Palette.Brush(S.Conflicts > 0 ? Palette.Red : Palette.Yellow);
}

public sealed record IpBlock(uint First, string Label);

public sealed record IpProblemVm(IpProblem P)
{
    public IBrush Brush => Palette.Brush(P.Level == "conflict" ? Palette.Red : Palette.Yellow);
    public string Tag => P.Level == "conflict" ? "CONFLICT" : "CHECK";
}

public sealed record IpNoteVm(uint Ip, string Address, string Text, string Changed);

public partial class IpamViewModel : ViewModelBase
{
    private const int PageSize = 256, MaxBlocks = 256;

    public ObservableCollection<SubnetRow> Subnets { get; } = new();
    public ObservableCollection<IpBlock> Blocks { get; } = new();
    public ObservableCollection<IpProblemVm> Problems { get; } = new();
    public ObservableCollection<IpProblemVm> SelProblems { get; } = new();
    public ObservableCollection<IpNoteVm> NoteList { get; } = new();

    [ObservableProperty] private SubnetRow? _subnet;
    [ObservableProperty] private IpBlock? _block;
    [ObservableProperty] private bool _hasBlocks;
    [ObservableProperty] private IpMapPage? _page;
    [ObservableProperty] private uint? _selected;
    [ObservableProperty] private bool _isEmpty = true;
    [ObservableProperty] private string _error = "";
    [ObservableProperty] private string _search = "";
    [ObservableProperty] private string _searchText = "";
    [ObservableProperty] private string _totals = "";
    [ObservableProperty] private string _problemsHeader = "Problems";
    [ObservableProperty] private string _notesHeader = "Notes";
    [ObservableProperty] private bool _noProblems;
    [ObservableProperty] private bool _noNotes;

    // the subnet shown
    [ObservableProperty] private string _subnetTitle = "";
    [ObservableProperty] private string _subnetInfo = "";
    [ObservableProperty] private string _sweepNote = "";
    [ObservableProperty] private string _poolText = "";
    [ObservableProperty] private string _poolEdit = "";
    [ObservableProperty] private string _poolError = "";
    [ObservableProperty] private bool _poolByHand;
    [ObservableProperty] private string _nextFree = "";

    // the address selected
    [ObservableProperty] private bool _hasSelection;
    [ObservableProperty] private string _selIp = "";
    [ObservableProperty] private string _selState = "";
    [ObservableProperty] private string _selName = "";
    [ObservableProperty] private string _selMac = "";
    [ObservableProperty] private string _selWhat = "";
    [ObservableProperty] private string _selFacts = "";
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private string _noteState = "";

    private Ipam _ipam = new();
    private IpNotes _notes = new();
    private Dictionary<uint, string> _noteMap = new();
    private string _site = "";
    private bool _active, _dirty = true, _loading;
    private uint? _noteIp;                                                      // address the text box belongs to
    private uint? _next;
    private readonly DispatcherTimer _saveNote;

    public IpamViewModel()
    {
        _saveNote = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(700) };
        _saveNote.Tick += (_, _) => FlushNote();
        AppState.CurrentScanChanged += _ => Dispatcher.UIThread.Post(MarkDirty);
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(MarkDirty);
        AppState.Alerts.Changed += () => Dispatcher.UIThread.Post(MarkDirty);
        Services.Vendors.VendorService.CacheSaved += site => Dispatcher.UIThread.Post(() => { if (AppState.SameSite(site, _site)) MarkDirty(); });
        AppState.Closing += FlushNote;
        AppState.SavingEdits += errors => { FlushNote(); if (Error.Length > 0) errors.Add("Note at an IP address: " + Error); };
        AppState.PageRequested += (page, what, value) => Dispatcher.UIThread.Post(() =>
        {
            if (page != "ipam" || what != "subnet") return;
            if (_dirty) Refresh();
            if (Subnets.FirstOrDefault(r => r.S.Cidr == value) is { } row) Subnet = row;
        });
    }

    public override void OnActivated() { _active = true; Refresh(); }              // always: the Rack page may have read the router again
    public override void OnDeactivated() { _active = false; FlushNote(); }

    private void MarkDirty() { _dirty = true; if (_active) Dispatcher.UIThread.Post(() => { if (_dirty && _active) Refresh(); }); }

    private void Refresh()
    {
        FlushNote();                                                            // still goes to the site it was typed in
        _noteIp = null;                                                         // the text box must not be saved to the notes loaded below
        _dirty = false;
        var sameSite = AppState.SameSite(_site, AppState.CurrentSite);
        var (oldNet, oldIp, oldBlock) = sameSite ? (Subnet?.S.Cidr, Selected, Block?.First) : (null, null, null);
        _site = AppState.CurrentSite;
        _notes = IpNotes.Load(_site);
        var scan = AppState.CurrentScan;
        if (scan is { Site.Length: > 0 } && !AppState.SameSite(scan.Site, _site)) scan = null;
        try { _ipam = IpamService.Build(_site, scan, _notes); Error = _notes.Error; }
        catch (Exception e) { _ipam = new Ipam(); Error = "The addresses could not be read: " + e.Message; }

        _loading = true;
        if (!sameSite) Search = "";
        Subnets.Clear();
        foreach (var s in _ipam.Subnets) Subnets.Add(new SubnetRow(s));
        IsEmpty = Subnets.Count == 0;
        Problems.Clear();
        foreach (var p in _ipam.Problems) Problems.Add(new IpProblemVm(p));
        ProblemsHeader = $"Problems ({Problems.Count})";
        NoProblems = Problems.Count == 0;
        var known = _ipam.Subnets.Where(s => !s.Vpn).SelectMany(s => s.Entries.Values.Where(e => e.State == IpState.Used)).Select(e => e.Ip).Distinct().Count();
        Totals = $"{Subnets.Count} subnet{(Subnets.Count == 1 ? "" : "s")}  ·  {known} addresses used";
        _loading = false;
        NotesChanged();

        Subnet = Subnets.FirstOrDefault(r => r.S.Cidr == oldNet) ?? Subnets.FirstOrDefault(r => scan is not null && Ip4.TryParse(scan.LocalIp, out var me) && r.S.Has(me)) ?? Subnets.FirstOrDefault();
        if (oldBlock is { } ob && Blocks.FirstOrDefault(b => b.First == ob) is { } blk) Block = blk;
        Selected = oldIp;
        ShowSelected();
        if (Search.Length > 0) Find();
    }

    // ------------------------------------------------------------------ subnet and block

    partial void OnSubnetChanged(SubnetRow? value)
    {
        if (_loading) return;
        Blocks.Clear();
        PoolError = "";
        if (value?.S is not { } s)
        {
            HasBlocks = false; Page = null; SubnetTitle = SubnetInfo = SweepNote = PoolText = PoolEdit = NextFree = ""; PoolByHand = false; _next = null;
            return;
        }
        long pages = ((long)s.Last - s.Net + 1) / PageSize;
        if (pages > 1)
        {
            // a small subnet lists every block, a large one only those with something in them
            IEnumerable<uint> firsts = pages <= MaxBlocks ? Enumerable.Range(0, (int)pages).Select(i => s.Net + (uint)i * PageSize)
                : s.Entries.Keys.Concat(_noteMap.Keys.Where(s.Has)).Select(ip => ip & 0xFFFFFF00).Append(s.Net).Distinct().OrderBy(x => x);
            foreach (var f in firsts) Blocks.Add(BlockOf(s, f));
        }
        HasBlocks = Blocks.Count > 0;
        ShowSubnet();
        PoolEdit = s.PoolByHand ? string.Join(", ", s.Pools.Select(p => p.Text)) : "";
        Block = Blocks.FirstOrDefault(b => Selected is { } ip && (ip & 0xFFFFFF00) == b.First)
             ?? Blocks.FirstOrDefault(b => s.Entries.Keys.Any(ip => (ip & 0xFFFFFF00) == b.First)) ?? Blocks.FirstOrDefault();
        ShowPage();
        if (Selected is { } sel && !s.Has(sel)) Selected = null;
        else ShowSelected();
    }

    private static IpBlock BlockOf(IpSubnet s, uint first)
    {
        int used = s.Entries.Values.Count(e => (e.Ip & 0xFFFFFF00) == first && e.State == IpState.Used);
        return new IpBlock(first, $"{Ip4.Str(first)} - {Ip4.Str(first + 255)}   ({used} used)");
    }

    partial void OnBlockChanged(IpBlock? value) { if (value is not null) ShowPage(); }

    private void ShowPage()
    {
        if (Subnet?.S is not { } s) { Page = null; return; }
        var first = Block?.First ?? s.Net;
        Page = new IpMapPage(s, first, (int)Math.Min(PageSize, (long)s.Last - first + 1), _noteMap, _found);
    }

    private void ShowSubnet()
    {
        if (Subnet?.S is not { } s) return;
        SubnetTitle = s.Cidr;
        SubnetInfo = string.Join("  ·  ", new[]
        {
            s.Gateways.Count > 0 ? "Gateway " + string.Join(", ", s.Gateways.Select(Ip4.Str)) : "",
            s.DhcpServers.Count > 0 ? "DHCP server " + string.Join(", ", s.DhcpServers) : "",
            Subnet.Counts,
        }.Where(x => x.Length > 0));
        SweepNote = s.SweepNote;
        PoolByHand = s.PoolByHand;
        if (s.Pools.Count > 0)
        {
            long size = s.Pools.Sum(p => p.Size), taken = s.Entries.Values.Count(e => e.State is not (IpState.Free or IpState.Network) && s.InPool(e.Ip));
            PoolText = $"DHCP range {string.Join(", ", s.Pools.Select(p => p.Text))}  ({(s.PoolByHand ? "typed here" : "from " + string.Join(", ", s.Pools.Select(p => p.Source).Distinct()))}), {taken} of {size:N0} taken";
        }
        else PoolText = s.DhcpServers.Count > 0
            ? "The DHCP range is not known: a scan only sees the server. Read the router under Vendor logins, or type the range."
            : "No DHCP server seen.";
        _next = s.NextFree(_noteMap.ContainsKey);
        NextFree = _next is { } n ? Ip4.Str(n) : "";
    }

    /// <summary>"Use" on the typed DHCP range. Empty goes back to what the logins say.</summary>
    [RelayCommand]
    private void SavePool()
    {
        if (Subnet?.S is not { } s) return;
        if (!Ipam.ParseRanges(PoolEdit, s, out _, out var err)) { PoolError = err; return; }
        _notes.SetRange(s.Cidr, PoolEdit);
        Refresh();
    }

    [RelayCommand] private void ShowNextFree() { if (_next is { } n) GoTo(n); }
    [RelayCommand] private void OpenVendors() => AppState.Navigate("vendors");
    [RelayCommand] private void OpenScan() => AppState.Navigate("scan");

    // ------------------------------------------------------------------ address

    partial void OnSelectedChanged(uint? value) => ShowSelected();

    /// <summary>Shows an address wherever it is, also when its subnet is not in the list (an old note).</summary>
    public void GoTo(uint ip, string cidr = "")
    {
        var row = Subnets.FirstOrDefault(r => r.S.Cidr == cidr) ?? (Subnet?.S.Has(ip) == true ? Subnet : Subnets.Where(r => r.S.Has(ip)).OrderByDescending(r => r.S.Bits).FirstOrDefault());
        if (row is not null)
        {
            Subnet = row;
            if (HasBlocks)
            {
                var first = ip & 0xFFFFFF00;
                if (Blocks.All(b => b.First != first)) Blocks.Add(BlockOf(row.S, first));
                Block = Blocks.First(b => b.First == first);
            }
        }
        Selected = ip;
    }

    [RelayCommand] private void ShowProblem(IpProblemVm p)
    {
        if (p.P.Ip is { } ip) GoTo(ip, p.P.Subnet);
        else Subnet = Subnets.FirstOrDefault(r => r.S.Cidr == p.P.Subnet) ?? Subnet;
    }
    [RelayCommand] private void ShowNote(IpNoteVm n) => GoTo(n.Ip);
    [RelayCommand] private void CopyIp() => Clip.Set(SelIp);
    [RelayCommand] private void CopyMac() => Clip.Set(SelMac);

    private void ShowSelected()
    {
        if (_noteIp != Selected) FlushNote();
        SelProblems.Clear();
        HasSelection = Selected is not null;
        if (Selected is not { } ip) { _noteIp = null; return; }
        var s = Subnet?.S.Has(ip) == true ? Subnet.S : null;
        var e = s?.Entries.GetValueOrDefault(ip);
        SelIp = Ip4.Str(ip);
        SelState = s is null ? "Not in a subnet of this scan" : IpMap.Describe(s, ip);
        SelName = e?.Name ?? "";
        SelMac = e?.Mac ?? "";
        SelWhat = string.Join("  ·  ", new[] { e?.Type ?? "", e?.Vendor ?? "" }.Where(x => x.Length > 0));
        SelFacts = string.Join("\n", e?.Facts.Distinct() ?? Array.Empty<string>());
        foreach (var p in _ipam.Problems.Where(p => p.Ip == ip)) SelProblems.Add(new IpProblemVm(p));
        _loading = true;
        Note = _notes.NoteAt(SelIp);
        _loading = false;
        _noteIp = ip;
        NoteState = _notes.Notes.TryGetValue(SelIp, out var n) ? $"Saved {n.Changed:dd.MM.yyyy HH:mm}" : "";
    }

    // ------------------------------------------------------------------ notes

    partial void OnNoteChanged(string value)
    {
        if (_loading || _noteIp is null) return;
        NoteState = "";
        _saveNote.Stop();
        _saveNote.Start();
    }

    private void FlushNote()
    {
        _saveNote.Stop();
        if (_noteIp is not { } ip) return;
        var key = Ip4.Str(ip);
        if ((Note ?? "").Trim() == _notes.NoteAt(key)) return;
        _notes.SetNote(key, Note ?? "");
        Error = _notes.Error;
        NoteState = Error.Length > 0 ? "Not saved" : _notes.Notes.ContainsKey(key) ? $"Saved {DateTime.Now:dd.MM.yyyy HH:mm}" : "Note removed";
        NotesChanged();
        ShowSubnet();                                                           // an address with a note is not offered as free
        ShowPage();
    }

    private void NotesChanged()
    {
        _noteMap = _notes.Notes.Where(n => Ip4.TryParse(n.Key, out _)).ToDictionary(n => { Ip4.TryParse(n.Key, out var ip); return ip; }, n => n.Value.Text);
        NoteList.Clear();
        foreach (var n in _noteMap.OrderBy(n => n.Key)) NoteList.Add(new IpNoteVm(n.Key, Ip4.Str(n.Key), n.Value.Replace("\r", "").Replace('\n', ' '), $"{_notes.Notes[Ip4.Str(n.Key)].Changed:dd.MM.yyyy}"));
        NotesHeader = $"Notes ({NoteList.Count})";
        NoNotes = NoteList.Count == 0;
    }

    // ------------------------------------------------------------------ search

    private HashSet<uint>? _found;
    private int _foundAt = -1;

    partial void OnSearchChanged(string value) { if (!_loading) Find(); else if (value.Length == 0) { _found = null; SearchText = ""; } }

    private void Find()
    {
        _foundAt = -1;
        var q = Search.Trim();
        if (q.Length == 0) { _found = null; SearchText = ""; ShowPage(); return; }
        bool Hit(string? s) => s is not null && s.Contains(q, StringComparison.OrdinalIgnoreCase);
        var hits = _ipam.Subnets.SelectMany(s => s.Entries.Values).Where(e => Hit(e.Text) || Hit(e.Name) || Hit(e.Mac) || Hit(e.Mac.Replace(':', '-')) || Hit(e.Vendor) || Hit(e.Type)).Select(e => e.Ip)
            .Concat(_noteMap.Where(n => Hit(n.Value) || Hit(Ip4.Str(n.Key))).Select(n => n.Key));
        _found = hits.ToHashSet();
        if (Ip4.TryParse(q, out var exact)) _found.Add(exact);                      // a free address can be looked up too
        SearchText = _found.Count == 0 ? "Nothing found" : $"{_found.Count} found. Enter shows the next one.";
        ShowPage();
    }

    /// <summary>Enter in the search box: jump to the next hit, in any subnet.</summary>
    [RelayCommand]
    private void NextHit()
    {
        if (_found is not { Count: > 0 }) return;
        var list = _found.OrderBy(x => x).ToList();
        _foundAt = (_foundAt + 1) % list.Count;
        GoTo(list[_foundAt]);
    }
}
