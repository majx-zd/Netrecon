using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

// rows of the result list
public abstract record SearchRow;
public sealed record SearchHeaderRow(string Title, string Count) : SearchRow;
public sealed record SearchMoreRow(SearchCategory Category, string Text) : SearchRow;
public sealed record SearchHitRow(SearchHit Hit, IReadOnlyList<string> Words) : SearchRow
{
    private SearchItem Item => Hit.Item;
    public string Title => Item.Title;
    public string LineText => Hit.Line is { } l ? l.Text.Trim() : "";
    public string Detail => Hit.Line is not { } l ? Item.Detail
        : string.Join("  ·  ", new[] { $"line {l.No}", l.Section != l.Text ? l.Section : "", Hit.MoreLines > 0 ? $"{Hit.MoreLines} more line{(Hit.MoreLines == 1 ? "" : "s")}" : "", Item.Detail }.Where(x => x.Length > 0));
    public string Site => Item.OtherSite;
    public Geometry? Icon => Avalonia.Application.Current is { } app && app.TryFindResource(Item.IconKey, out var r) ? r as Geometry : null;
    public IBrush Brush => Item.Brush?.Invoke() ?? Palette.Brush(Palette.Muted);
}

/// <summary>Global search (Ctrl+K): the box in the top bar and the results under it.</summary>
public partial class SearchViewModel : ViewModelBase
{
    private const int PerGroup = 5, PerGroupOpen = 100;

    private readonly IReadOnlyList<NavItem> _nav;
    private readonly DevicesViewModel _devices;
    private readonly RackViewModel _rack;
    private readonly ConfigBackupViewModel _configs;
    private readonly AlertsViewModel _alerts;
    private List<SearchItem> _near = new(), _disk = new();
    private readonly HashSet<SearchCategory> _expanded = new();
    private int _load;

    [ObservableProperty] private string _query = "";
    [ObservableProperty] private bool _isOpen;
    [ObservableProperty] private IReadOnlyList<SearchRow> _rows = Array.Empty<SearchRow>();
    [ObservableProperty] private SearchRow? _selected;
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private string _emptyText = "";

    /// <summary>The page is open and its item selected: the window scrolls to it (a list row or the name of a control).</summary>
    public event Action<object>? Reveal;

    public SearchViewModel(IReadOnlyList<NavItem> nav, DevicesViewModel devices, RackViewModel rack, ConfigBackupViewModel configs, AlertsViewModel alerts)
    {
        (_nav, _devices, _rack, _configs, _alerts) = (nav, devices, rack, configs, alerts);
        // another site or scan while the results show (a scan finished): look again
        AppState.CurrentScanChanged += _ => Dispatcher.UIThread.Post(() => { if (IsOpen) Reload(); });
        AppState.CurrentSiteChanged += _ => Dispatcher.UIThread.Post(() => { if (IsOpen) Reload(); });
        // a device clicked on the Dashboard: select it and scroll to it
        AppState.DeviceRequested += async ip =>
        {
            await Settled();
            var row = await SelectDevice(ip, "");
            await Settled();
            if (row is not null) Reveal?.Invoke(row);
        };
    }

    public void Open()
    {
        if (IsOpen) return;
        IsOpen = true;
        _ = LoadAsync();
    }

    public void Close() { IsOpen = false; Query = ""; }

    partial void OnIsOpenChanged(bool value)
    {
        if (value) return;
        _load++;
        (_near, _disk) = (new(), new());
        Rows = Array.Empty<SearchRow>();
    }

    partial void OnQueryChanged(string value)
    {
        _expanded.Clear();
        if (IsOpen) Find(); else if (!string.IsNullOrEmpty(value)) Open();
    }

    // ------------------------------------------------------------------ index

    private void Reload() => _ = LoadAsync();

    private async Task LoadAsync()
    {
        int run = ++_load;
        var site = AppState.CurrentSite;
        _near = Near(site);
        _disk = new();
        Note = "Reading saved configs and other sites…";
        Find();
        List<SearchItem> disk;
        var note = "";
        try { disk = await Task.Run(() => SearchIndex.Configs(site, _configs.ShowAsync).Concat(SearchIndex.OtherSites(site, SelectDevice)).ToList()); }
        catch (Exception e) { disk = new(); note = "Saved configs and other sites could not be read: " + e.Message; }
        if (run != _load) return;
        _disk = disk;
        Note = note;
        Find(keep: true);
    }

    private async Task<object?> SelectDevice(string ip, string mac)
    {
        var row = _devices.Show(ip, mac);
        await Settled();
        // with groups, the list of a group that has just opened clears the selection while it is drawn for the first time
        if (row is not null && _devices.Selected != row) _devices.Selected = row;
        return row;
    }

    /// <summary>What the pages already hold in memory.</summary>
    private List<SearchItem> Near(string site)
    {
        var list = new List<SearchItem>();
        foreach (var r in _devices.All)
        {
            var h = r.Host;
            list.Add(new SearchItem
            {
                Category = SearchCategory.Devices, Title = h.DisplayName, Detail = SearchIndex.DetailOf(h), IconKey = "IconDevices", Brush = () => r.TypeBrush, Page = "devices",
                Names = SearchIndex.NamesOf(h), Text = r.SearchText + (r.IsFavorite ? " favorite starred" : ""), Select = () => SelectDevice(h.Ip, h.Mac),
            });
        }
        RackPorts(list);
        foreach (var g in _devices.All.SelectMany(r => r.Host.Ports.Select(p => (r.Host, p))).GroupBy(x => x.p.Port).OrderBy(g => g.Key))
        {
            var hosts = g.Select(x => x.Host).Distinct().ToList();
            var services = g.Select(x => x.p.Service).Where(s => s.Length > 0).Distinct().ToList();
            var port = g.Key;
            list.Add(new SearchItem
            {
                Category = SearchCategory.Ports, Title = $"TCP {port}" + (services.Count > 0 ? "  " + string.Join(", ", services) : ""),
                Detail = hosts.Count == 1 ? $"open on {hosts[0].DisplayName}" + (hosts[0].Name.Length > 0 ? $"  ·  {hosts[0].Ip}" : "") : $"open on {hosts.Count} devices",
                IconKey = "IconPlug", Page = "devices", Names = services.Append(port.ToString()).Append("port " + port), Text = "open port",
                Select = () => { if (hosts.Count == 1) return SelectDevice(hosts[0].Ip, hosts[0].Mac); _devices.ShowPort(port); return Task.FromResult<object?>(null); },
            });
        }
        foreach (var s in AppState.Sites.SiteNames())
        {
            bool here = AppState.SameSite(s, site);
            foreach (var a in AppState.Alerts.For(s).Alerts.OrderByDescending(a => a.When))
            {
                var vm = new AlertVm(a, s);
                list.Add(new SearchItem
                {
                    Category = SearchCategory.Alerts, Title = a.Title, Detail = string.Join("  ·  ", new[] { vm.KindText, vm.When, vm.StateText }.Where(x => x.Length > 0)),
                    IconKey = "IconBell", Brush = () => vm.Brush, OtherSite = here ? "" : s, Page = "alerts", Text = $"alert {a.Severity} {a.Detail}", Select = () => Task.FromResult<object?>(_alerts.Show(a)),
                });
            }
            list.Add(new SearchItem { Category = SearchCategory.Sites, Title = s, Detail = here ? "open now" : "switch to this site", IconKey = "IconSites", OtherSite = here ? "" : s, Page = "overview", Text = "site customer" });
        }
        list.AddRange(SearchIndex.Settings);
        foreach (var n in _nav) list.Add(new SearchItem { Category = SearchCategory.Pages, Title = n.Title, IconKey = n.IconKey, Page = n.Key, Names = new[] { n.Title.Replace("-", ""), n.Key }, Text = "page open" });
        return list;
    }

    /// <summary>Ports of the rack gear, and gear that only the rack knows (planned, or gone from the scan).</summary>
    private void RackPorts(List<SearchItem> list)
    {
        var scanned = _devices.All.Select(r => r.Host.Ip).ToHashSet();
        foreach (var d in _rack.Placed.Concat(_rack.Devices.Where(d => !_rack.Placed.Contains(d))))
        {
            bool placed = _rack.Placed.Contains(d);
            Func<Task<object?>> show(string port) => () => { _rack.ShowPort(d.Key, port); return Task.FromResult<object?>(null); };
            if (placed && !scanned.Contains(d.Ip))
                list.Add(new SearchItem
                {
                    Category = SearchCategory.Devices, Title = d.Name.Length > 0 ? d.Name : d.Key, Detail = string.Join("  ·  ", new[] { d.Name == d.Ip ? "" : d.Ip, d.Model == d.Name ? "" : d.Model, "in the rack" }.Where(x => x.Length > 0)),
                    IconKey = "IconRack", Page = "rack", Names = new[] { d.Ip, d.Model }, Text = $"{d.KindLabel} {d.Virtual} rack", Select = show(""),
                });
            foreach (var p in d.Ports.Where(p => placed || p.Devices.Count > 0))
            {
                var on = p.Devices.Count switch { 0 => "", 1 => p.Devices[0].DisplayName, var n => $"{n} devices" };
                var label = _rack.Cables.FirstOrDefault(c => (c.FromDevice == d.Key && c.FromPort == p.Name) || (c.ToDevice == d.Key && c.ToPort == p.Name))?.Info.Label ?? "";
                list.Add(new SearchItem
                {
                    Category = SearchCategory.Ports, Title = p.Name, IconKey = "IconPort", Page = "rack",
                    Detail = string.Join("  ·  ", new[] { d.Title, on.Length > 0 ? "connected: " + on : "", p.Socket.Length > 0 ? "socket " + p.Socket : "", label.Length > 0 ? "cable " + label : "", p.Comment }.Where(x => x.Length > 0)),
                    Names = new[] { p.DefaultName, p.Socket, label, $"{d.Name} {p.Name}" }, Text = "port " + string.Join(' ', p.Devices.Select(x => $"{x.Name} {x.Ip} {x.Mac} {SearchText.BareMac(x.Mac)}")), Select = show(p.Name),
                });
            }
        }
    }

    // ------------------------------------------------------------------ results

    private void Find(bool keep = false)
    {
        var (query, words) = SearchText.Parse(Query ?? "");
        var rows = new List<SearchRow>();
        if (words.Length == 0)
        {
            rows.Add(new SearchHeaderRow("Go to", ""));
            rows.AddRange(_near.Where(i => i.Category == SearchCategory.Pages).Select(i => new SearchHitRow(new SearchHit(i, 0, null, 0), words)));
        }
        else
            foreach (var g in _near.Concat(_disk).Select(i => i.Match(query, words)).OfType<SearchHit>().GroupBy(h => h.Item.Category).OrderByDescending(g => g.Max(h => h.Score)).ThenBy(g => g.Key))
            {
                var hits = g.OrderByDescending(h => h.Score).ToList();   // stable: equal ones stay in the order of the index
                bool all = _expanded.Contains(g.Key);
                rows.Add(new SearchHeaderRow(g.Key.ToString(), hits.Count.ToString()));
                rows.AddRange(hits.Take(all ? PerGroupOpen : PerGroup).Select(h => new SearchHitRow(h, words)));
                if (!all && hits.Count > PerGroup) rows.Add(new SearchMoreRow(g.Key, hits.Count > PerGroupOpen ? $"Show the first {PerGroupOpen}" : $"Show {hits.Count - PerGroup} more"));
            }
        // the files were read while the user was already going through the list: stay on the same result
        var old = keep && Selected is SearchHitRow s && !ReferenceEquals(s, Rows.FirstOrDefault(r => r is SearchHitRow)) ? s.Hit : null;
        Rows = rows;
        Selected = (old is null ? null : rows.FirstOrDefault(r => r is SearchHitRow h && h.Hit.Item == old.Item)) ?? rows.FirstOrDefault(r => r is SearchHitRow);
        EmptyText = rows.Count > 0 ? "" : $"Nothing found for \"{Query!.Trim()}\".";
    }

    /// <summary>Arrow keys: next or previous row that can be opened, around the ends.</summary>
    public void Move(int step)
    {
        var can = Rows.Where(r => r is not SearchHeaderRow).ToList();
        if (can.Count == 0) return;
        var i = can.FindIndex(r => ReferenceEquals(r, Selected));
        Selected = can[((i < 0 ? 0 : i + step) % can.Count + can.Count) % can.Count];
    }

    public async Task OpenAsync(SearchRow? row)
    {
        if (row is SearchMoreRow more)
        {
            var at = Rows.ToList().IndexOf(more);
            _expanded.Add(more.Category);
            Find();
            Selected = Rows.ElementAtOrDefault(at) ?? Selected;   // the first of the new ones
            return;
        }
        if (row is not SearchHitRow { Hit: var hit }) return;
        var item = hit.Item;
        Close();
        if (item.OtherSite.Length > 0 && !await AppState.SwitchSiteAsync(item.OtherSite)) return;
        AppState.Navigate(item.Page);
        await Settled();
        var target = hit.Line is { } line && item.SelectLine is { } open ? await open(line) : item.Select is { } select ? await select() : null;
        await Settled();
        if (target is not null) Reveal?.Invoke(target);
    }

    /// <summary>Waits until the pages have loaded the site and the new page is on screen.</summary>
    private static async Task Settled() => await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.Background);
}
