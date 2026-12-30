using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

/// <summary>One cable in the cable schedule.</summary>
public sealed partial class CableRow : ObservableObject
{
    private readonly RackViewModel _owner;
    public CableRow(RackViewModel owner, RackCable cable, CableLine line) { _owner = owner; Cable = cable; _line = line; }

    public RackCable Cable { get; }
    private CableLine _line;
    public CableLine Line { get => _line; set { _line = value; OnPropertyChanged(string.Empty); } }

    /// <summary>Ticked rows are edited together.</summary>
    [ObservableProperty] private bool _ticked;
    partial void OnTickedChanged(bool value) => _owner.CableTicksChanged();

    public string Label => Line.Info.Label.Length > 0 ? Line.Info.Label : "–";
    public string From => Line.From;
    public string FromPort => Line.FromPort;
    public string To => Line.To;
    public string ToPort => Line.ToPort;
    public string Type => Line.Info.Type;
    public string Color => Line.Info.Color;
    public bool HasColor => Swatch is not null;
    public IBrush? Swatch => CableInfo.HexOf(Color) is { } h ? new SolidColorBrush(Avalonia.Media.Color.Parse(h)) : null;
    public string Length => Line.Length;
    public string PanelPort => Line.PanelPort;
    public string Notes => Line.Info.Notes;

    public bool Matches(string[] words)
    {
        var all = string.Join(" ", Line.Info.Label, From, FromPort, To, ToPort, Type, Color, Length, PanelPort, Notes);
        return words.All(w => all.Contains(w, StringComparison.OrdinalIgnoreCase));
    }
}

public sealed record CableColorOption(string Name, IBrush? Swatch)
{
    public string Text => Name.Length > 0 ? Name : "Not set";
    public bool HasSwatch => Swatch is not null;
}

/// <summary>Cable schedule: every cable of the rack with its label, type, colour, length, patch panel port and notes; editing and export.</summary>
public partial class RackViewModel
{
    public const int CableScheduleTab = 3;
    private const string NotSet = "Not set";

    public ObservableCollection<CableRow> CableRows { get; } = new();
    [ObservableProperty] private CableRow? _selectedCableRow;
    [ObservableProperty] private string _cableFilter = "";
    [ObservableProperty] private bool _cableOnlyIncomplete;
    [ObservableProperty] private string _cableScheduleText = "";
    [ObservableProperty] private string _cableWarning = "";
    [ObservableProperty] private bool _cableTickAll;

    // ---- editor (the ticked cables, else the clicked one)
    public string[] CableTypes { get; } = new[] { NotSet }.Concat(CableInfo.Types).ToArray();
    public CableColorOption[] CableJackets { get; } = new[] { new CableColorOption("", null) }
        .Concat(CableInfo.Colors.Select(c => new CableColorOption(c.Name, new SolidColorBrush(Color.Parse(c.Hex))))).ToArray();
    [ObservableProperty] private bool _hasCableEdit;
    [ObservableProperty] private bool _isSingleCableEdit;
    [ObservableProperty] private string _cableEditTitle = "";
    [ObservableProperty] private string _cableLabel = "";
    [ObservableProperty] private string? _cableType;
    [ObservableProperty] private CableColorOption? _cableJacket;
    [ObservableProperty] private string _cableLength = "";
    [ObservableProperty] private string _cableLengthHint = "";
    [ObservableProperty] private string _cableLengthMark = "";
    [ObservableProperty] private string _cablePanelPort = "";
    [ObservableProperty] private string _cablePanelMark = "";
    [ObservableProperty] private string _cableNotes = "";
    [ObservableProperty] private string _cableNotesMark = "";

    private bool _cableUiBusy;
    private List<RackCable>? _cableHighlight;

    private List<CableRow> CableTargets()
    {
        var ticked = CableRows.Where(r => r.Ticked).ToList();
        return ticked.Count > 0 ? ticked : SelectedCableRow is { } s ? new List<CableRow> { s } : new();
    }

    // every change of the rack bumps the revision: devices, cables, plan, another site
    partial void OnRackRevisionChanged(int value) { if (!_cableUiBusy) RefreshCableRows(); }
    partial void OnCableFilterChanged(string value) => RefreshCableRows();
    partial void OnCableOnlyIncompleteChanged(bool value) => RefreshCableRows();

    private void RefreshCableRows()
    {
        if (_cableUiBusy) return;
        _cableUiBusy = true;
        try
        {
            var words = (CableFilter ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var old = CableRows.ToDictionary(r => r.Cable);
            var ticked = CableRows.Where(r => r.Ticked).Select(r => r.Cable.Id).ToHashSet();
            var sel = SelectedCableRow?.Cable;
            var rows = new List<CableRow>();
            foreach (var c in CableSchedule.Order(Cables, Placed))
            {
                var line = CableSchedule.Line(c, Placed);
                if (old.TryGetValue(c, out var row)) row.Line = line;
                else row = new CableRow(this, c, line) { Ticked = ticked.Contains(c.Id) };
                if (row.Matches(words) && (!CableOnlyIncomplete || CableSchedule.Incomplete(c.Info))) rows.Add(row);
                else row.Ticked = false;   // never edit a cable that isn't on the screen
            }
            if (!rows.SequenceEqual(CableRows))
            {
                CableRows.Clear();
                foreach (var r in rows) CableRows.Add(r);
            }
            SelectedCableRow = sel is null ? null : rows.FirstOrDefault(r => r.Cable == sel) ?? rows.FirstOrDefault(r => r.Cable.Id == sel.Id);
        }
        finally { _cableUiBusy = false; }
        UpdateCableText();
        LoadCableEditor();
        if (_cableHighlight is not null && ReferenceEquals(PathCables, _cableHighlight)) HighlightCables();   // not over a path test's highlight
    }

    private void UpdateCableText()
    {
        int total = Cables.Count, open = Cables.Count(c => CableSchedule.Incomplete(c.Info));
        double m = Cables.Sum(c => c.Info.LengthM);
        int sug = Suggested.Count(s => s.ToPort.Length > 0);
        CableScheduleText = total == 0
            ? "No cables in this rack yet. Drag from one port to another to draw one."
            : (CableRows.Count < total ? $"{CableRows.Count} of {total}" : $"{total}") + $" cable{(total == 1 ? "" : "s")}" +
              (m > 0 ? $" · {CableInfo.LengthText(m)} in total" : "") + (open > 0 ? $" · {open} with details missing" : " · all documented");
        if (sug > 0) CableScheduleText += $" · {sug} suggested by the scan not listed (press Keep suggested above the rack)";
        var dup = CableSchedule.DuplicateLabels(Cables);
        CableWarning = dup.Count == 0 ? "" : $"▲ Label used more than once: {string.Join(", ", dup.Take(6))}{(dup.Count > 6 ? ", …" : "")}";
        _cableUiBusy = true;
        CableTickAll = CableRows.Count > 0 && CableRows.All(r => r.Ticked);
        _cableUiBusy = false;
    }

    partial void OnSelectedCableRowChanged(CableRow? value)
    {
        if (_cableUiBusy) return;
        if (value is { Ticked: false } && CableRows.Any(r => r.Ticked))
        {
            // another cable was clicked: edit that one, not the ticked ones that may be scrolled away
            _cableUiBusy = true;
            foreach (var r in CableRows) r.Ticked = false;
            CableTickAll = false;
            _cableUiBusy = false;
        }
        LoadCableEditor();
        HighlightCables();
    }

    partial void OnCableTickAllChanged(bool value)
    {
        if (_cableUiBusy) return;
        _cableUiBusy = true;
        foreach (var r in CableRows) r.Ticked = value;
        _cableUiBusy = false;
        LoadCableEditor();
        HighlightCables();
    }

    public void CableTicksChanged()
    {
        if (_cableUiBusy) return;
        if (SelectedCableRow is { Ticked: false } && CableRows.Any(r => r.Ticked))
        {
            _cableUiBusy = true;
            SelectedCableRow = null;   // the ticked cables are edited now, so only they are marked
            _cableUiBusy = false;
        }
        UpdateCableText();
        LoadCableEditor();
        HighlightCables();
    }

    private void LoadCableEditor()
    {
        var t = CableTargets();
        _cableUiBusy = true;
        try
        {
            HasCableEdit = t.Count > 0;
            IsSingleCableEdit = t.Count == 1;
            CableLengthHint = "";
            if (t.Count == 0)
            {
                CableEditTitle = "Click a cable to write down its details, or tick several to fill them in together.";
                CableLabel = CableLength = CablePanelPort = CableNotes = CableLengthMark = CablePanelMark = CableNotesMark = "";
                CableType = null; CableJacket = null;
                return;
            }
            var infos = t.Select(r => r.Cable.Info).ToList();
            bool Same<T>(Func<CableInfo, T> f) => infos.Select(f).Distinct().Count() == 1;
            var one = infos[0];
            var l = t[0].Line;
            CableEditTitle = t.Count == 1 ? $"{l.From} {l.FromPort}  ↔  {l.To} {l.ToPort}" : $"{t.Count} ticked cables: a change goes to all of them";
            CableLabel = t.Count == 1 ? one.Label : "";
            CableType = !Same(i => i.Type) ? null : CableTypes.FirstOrDefault(x => x == one.Type) ?? (one.Type.Length == 0 ? NotSet : null);
            CableJacket = !Same(i => i.Color) ? null : CableJackets.FirstOrDefault(x => x.Name.Equals(one.Color, StringComparison.OrdinalIgnoreCase));
            // the text stays as typed ("2.0", "50 cm") while it still means the saved length
            if (!Same(i => i.LengthM)) CableLength = "";
            else if (!CableInfo.TryLength(CableLength, out var cur) || cur != one.LengthM || one.LengthM <= 0) CableLength = CableInfo.LengthText(one.LengthM);
            CableLengthMark = Same(i => i.LengthM) ? "2 m" : "(different)";
            CablePanelPort = t.Count == 1 ? one.PanelPort : "";
            var auto = t.Count == 1 ? CableSchedule.PanelFromRack(t[0].Cable, Placed) : "";
            CablePanelMark = t.Count > 1 ? "one cable at a time" : auto.Length > 0 ? auto + " (from the rack)" : "e.g. PP1-12";
            CableNotes = Same(i => i.Notes) ? one.Notes : "";
            CableNotesMark = Same(i => i.Notes) ? "" : "(different)";
        }
        finally { _cableUiBusy = false; }
    }

    private void EditCables(Action<CableInfo> change, bool redraw = false, bool typing = false)
    {
        if (_cableUiBusy) return;
        var t = CableTargets();
        if (t.Count == 0) return;
        foreach (var r in t) { change(r.Cable.Info); r.Line = CableSchedule.Line(r.Cable, Placed); }
        Save(typing);
        UpdateCableText();
        if (!redraw) return;
        _cableUiBusy = true;   // same rows, only another colour in the rack
        RackRevision++;
        _cableUiBusy = false;
    }

    partial void OnCableLabelChanged(string value) { if (IsSingleCableEdit) EditCables(i => i.Label = (value ?? "").Trim(), typing: true); }
    partial void OnCableTypeChanged(string? value) { if (value is not null) EditCables(i => i.Type = value == NotSet ? "" : value); }
    partial void OnCableJacketChanged(CableColorOption? value) { if (value is not null) EditCables(i => i.Color = value.Name, redraw: true); }
    partial void OnCablePanelPortChanged(string value) { if (IsSingleCableEdit) EditCables(i => i.PanelPort = (value ?? "").Trim(), typing: true); }
    partial void OnCableNotesChanged(string value) => EditCables(i => i.Notes = (value ?? "").Trim(), typing: true);
    partial void OnCableLengthChanged(string value)
    {
        if (_cableUiBusy) return;
        if (!CableInfo.TryLength(value, out var m)) { CableLengthHint = "Not a length. Type metres, or add cm / ft."; return; }
        CableLengthHint = "";
        EditCables(i => i.LengthM = m, typing: true);
    }

    [RelayCommand]
    private void NumberCables()
    {
        if (Cables.Count == 0) { Status = "No cables to label yet."; return; }
        int n = CableSchedule.Number(CableSchedule.Order(Cables, Placed), Cables.Concat(_hiddenCables));
        if (n > 0) { Save(); RefreshCableRows(); }
        Status = n == 0 ? "Every cable already has a label." : $"Labelled {n} cable{(n == 1 ? "" : "s")}. Labels that were there are unchanged.";
    }

    // ------------------------------------------------------------------ rack ↔ schedule

    private void HighlightCables()
    {
        var t = CableTargets().Select(r => r.Cable).ToList();
        if (t.Count == 0) { ClearCableHighlight(); return; }
        _shownIssue = null;
        _cableHighlight = t;
        PathCables = t;
        PathPorts = t.SelectMany(c => new[] { c.FromDevice + "|" + c.FromPort, c.ToDevice + "|" + c.ToPort }).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Takes the highlight off, unless a path test or a plan problem put its own there since.</summary>
    public void ClearCableHighlight()
    {
        if (_cableHighlight is not null && ReferenceEquals(PathCables, _cableHighlight)) { PathCables = null; PathPorts = null; }
        _cableHighlight = null;
    }

    partial void OnBottomTabChanged(int value) { if (value != CableScheduleTab) ClearCableHighlight(); else HighlightCables(); }

    /// <summary>Right-click on a cable or its port → Cable details.</summary>
    public void SelectCable(RackCable c)
    {
        if (!CableRows.Any(r => r.Cable == c)) { CableOnlyIncomplete = false; CableFilter = ""; }
        _cableUiBusy = true;
        foreach (var r in CableRows) r.Ticked = false;
        _cableUiBusy = false;
        SelectedCableRow = CableRows.FirstOrDefault(r => r.Cable == c);
        UpdateCableText();
        LoadCableEditor();
        HighlightCables();
    }

    [RelayCommand]
    private void ShowCableInRack()
    {
        if (CableTargets().FirstOrDefault()?.Cable is not { } c) return;
        HighlightCables();
        if (Placed.FirstOrDefault(x => x.Is(c.FromDevice)) is { } d && d.FindPort(c.FromPort) is { } p) RevealPort?.Invoke(d, p);
    }

    // ------------------------------------------------------------------ print / export

    [RelayCommand] private void PrintCables() => ExportCables("pdf");
    [RelayCommand] private void ExportCablesXlsx() => ExportCables("xlsx");
    [RelayCommand] private void ExportCablesCsv() => ExportCables("csv");

    private void ExportCables(string ext)
    {
        if (CableRows.Count == 0) { Status = Cables.Count == 0 ? "No cables to export yet." : "No cable matches the filter, so there is nothing to export."; return; }
        var dir = Path.Combine(Site.Length > 0 ? AppState.Sites.SiteFolder(Site) : AppState.Settings.DataFolder, "reports");
        var path = Path.Combine(dir, $"{SiteStore.SafeName(Site.Length > 0 ? Site : "rack")}_cables_{DateTime.Now:yyyy-MM-dd_HHmmss}.{ext}");
        var lines = CableRows.Select(r => r.Line).ToList();
        try
        {
            Directory.CreateDirectory(dir);
            if (ext == "csv") File.WriteAllLines(path, CableSchedule.Csv(lines, AppState.Settings.CsvSemicolon ? ';' : ','), new UTF8Encoding(true));
            else
            {
                var filter = string.Join(", ", new[] { (CableFilter ?? "").Trim(), CableOnlyIncomplete ? "details missing" : "" }.Where(x => x.Length > 0));
                ReportWriters.Write(CableSchedule.BuildReport(Site, filter, lines, Cables.Count), path);
            }
        }
        catch (Exception e) { Status = $"Could not write the cable schedule: {e.Message}"; return; }
        Status = $"Saved {lines.Count} cable{(lines.Count == 1 ? "" : "s")} to {path}." + (ext == "pdf" ? " Print it from the PDF viewer." : "");
        OpenPath(path);
    }

    /// <summary>Written-down cable details can't be read back from the network: keep a copy before they are all removed.</summary>
    private string BackupDocumentedCables()
    {
        if (Site.Length == 0 || Cables.Concat(_hiddenCables).All(c => c.Info.IsEmpty)) return "";
        Save();
        BackupLayout("clear");
        return " The rack with its cable details is kept as netrecon_rack_layout.before-clear-*.json in the site folder (Load… opens it).";
    }
}
