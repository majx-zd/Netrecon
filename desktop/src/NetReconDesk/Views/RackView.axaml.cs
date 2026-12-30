using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Platform.Storage;
using NetReconDesk.Services;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using NetReconDesk.Controls;
using NetReconDesk.Models;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

public partial class RackView : UserControl
{
    private RackCandidate? _dragCandidate;
    private Point _dragStart;

    private void OnOpenVendors(object? sender, RoutedEventArgs e) => AppState.Navigate("vendors");

    public RackView()
    {
        InitializeComponent();
        SocketList.SelectionChanged += (_, _) => (DataContext as RackViewModel)?.SelectSocket(SocketList.SelectedItem as SocketRow);
        PortDeviceList.SelectionChanged += (_, _) => (DataContext as RackViewModel)?.SelectPortDevice(PortDeviceList.SelectedItem as PortDevice);
        Wire(RackControl);
        RightScroll.SizeChanged += (_, _) => FitColumn();
        RackTools.SizeChanged += (_, _) => FitColumn();
        CableTab.PopOutClicked += OpenCableSchedule;
        DataContextChanged += (_, _) =>
        {
            if (DataContext is RackViewModel vm && !ReferenceEquals(vm, _revealVm))
            {
                if (_revealVm is not null) _revealVm.RevealPort -= OnRevealPort;
                _revealVm = vm;
                vm.RevealPort += OnRevealPort;
            }
        };
        // "+ Add model" menu: manufacturer → model
        var flyout = new MenuFlyout();
        flyout.ItemsSource = CatalogMenu.Build(m => (DataContext as RackViewModel)?.AddCatalogModel(m.Id));
        AddModelButton.Flyout = flyout;

        // drag a model from the "Model catalog" tab into the rack
        CatalogList.AddHandler(PointerPressedEvent, OnCatalogPressed, RoutingStrategies.Tunnel);
        CatalogList.AddHandler(PointerMovedEvent, OnCatalogMoved, RoutingStrategies.Tunnel);
        CatalogList.AddHandler(PointerReleasedEvent, (_, _) => _dragModel = null, RoutingStrategies.Tunnel);
        CatalogList.DoubleTapped += (_, _) =>
        {
            if (CatalogList.SelectedItem is CatalogModel m) (DataContext as RackViewModel)?.AddCatalogModel(m.Id);
        };

        // drag a row of the "Rack devices" list into the rack
        CandidateList.AddHandler(PointerPressedEvent, OnCandidatePressed, RoutingStrategies.Tunnel);
        CandidateList.AddHandler(PointerMovedEvent, OnCandidateMoved, RoutingStrategies.Tunnel);
        CandidateList.AddHandler(PointerReleasedEvent, (_, _) => _dragCandidate = null, RoutingStrategies.Tunnel);
        CandidateList.DoubleTapped += (_, _) =>
        {
            if (CandidateList.SelectedItem is RackCandidate c && !c.InRack) (DataContext as RackViewModel)?.AddCandidateCommand.Execute(c);
        };
    }

    private void OnCandidatePressed(object? sender, PointerPressedEventArgs e)
    {
        _dragCandidate = null;
        if (!e.GetCurrentPoint(CandidateList).Properties.IsLeftButtonPressed) return;
        if (e.Source is Visual v && v.FindAncestorOfType<Button>(true) is not null) return;   // the Add button
        _dragCandidate = (e.Source as StyledElement)?.DataContext as RackCandidate;
        _dragStart = e.GetPosition(CandidateList);
    }

#pragma warning disable CS0618 // DataObject drag API (still supported in Avalonia 11.3)
    private async void OnCandidateMoved(object? sender, PointerEventArgs e)
    {
        if (_dragCandidate is null) return;
        var p = e.GetPosition(CandidateList);
        if (System.Math.Abs(p.X - _dragStart.X) + System.Math.Abs(p.Y - _dragStart.Y) < 6) return;
        var c = _dragCandidate;
        _dragCandidate = null;
        var data = new DataObject();
        data.Set(RackCanvas.DragFormat, c.Key);
        data.Set(DataFormats.Text, c.DisplayName);
        RackCanvas.PendingDragKey = c.Key;
        try { await DragDrop.DoDragDrop(e, data, DragDropEffects.Copy); }
        finally { RackCanvas.PendingDragKey = null; RackControl.ClearDropGhost(); }
    }
#pragma warning restore CS0618

    private CatalogModel? _dragModel;

    private void OnCatalogPressed(object? sender, PointerPressedEventArgs e)
    {
        _dragModel = null;
        if (!e.GetCurrentPoint(CatalogList).Properties.IsLeftButtonPressed) return;
        if (e.Source is Visual v && v.FindAncestorOfType<Button>(true) is not null) return;
        _dragModel = (e.Source as StyledElement)?.DataContext as CatalogModel;
        _dragStart = e.GetPosition(CatalogList);
    }

#pragma warning disable CS0618
    private async void OnCatalogMoved(object? sender, PointerEventArgs e)
    {
        if (_dragModel is null) return;
        var p = e.GetPosition(CatalogList);
        if (System.Math.Abs(p.X - _dragStart.X) + System.Math.Abs(p.Y - _dragStart.Y) < 6) return;
        var m = _dragModel;
        _dragModel = null;
        var key = RackViewModel.CatalogDragPrefix + m.Id;
        var data = new DataObject();
        data.Set(RackCanvas.DragFormat, key);
        data.Set(DataFormats.Text, m.Title);
        RackCanvas.PendingDragKey = key;
        try { await DragDrop.DoDragDrop(e, data, DragDropEffects.Copy); }
        finally { RackCanvas.PendingDragKey = null; RackControl.ClearDropGhost(); }
    }
#pragma warning restore CS0618

    private void OnAddToRack(object? sender, RoutedEventArgs e)
    {
        if (sender is MenuItem mi && mi.DataContext is PortDevice pd && DataContext is RackViewModel vm)
            vm.AddDeviceToRack(pd);
    }

    /// <summary>In a narrow window the buttons take many lines. The column then gets taller and scrolls, instead of leaving no room for the rack.</summary>
    private void FitColumn()
    {
        const double rack = 220, around = 90, below = 426;
        RightGrid.Height = Math.Max(RightScroll.Bounds.Height, RackTools.Bounds.Height + rack + around + below);
    }

    private RackViewModel? _revealVm;

    private void OnRevealPort(RackDevice d, RackPort p) => RackControl.RevealPort(d, p);

    private void OnIssueTapped(object? sender, Avalonia.Input.TappedEventArgs e)
    {
        if (e.Source is Visual v && v.FindAncestorOfType<Button>(true) is not null) return;   // the Show button handles itself
        if ((sender as Control)?.DataContext is PlanIssue issue && DataContext is RackViewModel vm) vm.ShowIssue(issue);
    }

    /// <summary>The summary is on top of the problem list.</summary>
    private void OnFixIssues(object? sender, RoutedEventArgs e) => IssueScroll.Offset = default;

    private void OnShowIssue(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if ((sender as Control)?.DataContext is PlanIssue issue && DataContext is RackViewModel vm)
        {
            vm.ShowIssue(issue);
        }
    }

    private DeviceConfigWindow? _cfgWindow;

    /// <summary>One pop-out window; it follows the selected device.</summary>
    public void OpenConfigWindow(RackViewModel vm)
    {
        if (_cfgWindow is null)
        {
            _cfgWindow = new DeviceConfigWindow { DataContext = vm };
            _cfgWindow.Bind(Avalonia.Controls.Window.TitleProperty, new Avalonia.Data.Binding(nameof(RackViewModel.DevConfigTitle)));
            _cfgWindow.KeyDown += OnUndoKeys;
            _cfgWindow.Closed += (_, _) => _cfgWindow = null;
            if (TopLevel.GetTopLevel(this) is Avalonia.Controls.Window owner) _cfgWindow.Show(owner); else _cfgWindow.Show();
        }
        else
        {
            _cfgWindow.DataContext = vm;
            _cfgWindow.Activate();
        }
    }

    private void OnPopOutConfig(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is RackViewModel vm) OpenConfigWindow(vm);
    }

    /// <summary>Connects a rack canvas (the one here, or the one in the pop-out window) to the view model.</summary>
    public void Wire(RackCanvas rc)
    {
        rc.LayoutChanged += () => (DataContext as RackViewModel)?.OnRackLayoutChanged();
        rc.DeviceDropped += (key, u, rk) => (DataContext as RackViewModel)?.PlaceDevice(key, u, rk);
        rc.RackCommand += (rk, cmd) => (DataContext as RackViewModel)?.RackCommand(rk, cmd);
        rc.ConfigureRequested += d => { if (DataContext is RackViewModel vm) { vm.ConfigureDevice(d); OpenConfigWindow(vm); } };
        rc.PortConfigRequested += (d, p) => { if (DataContext is RackViewModel vm) OpenPortWindow(vm); };
        rc.RemoveRequested += d => (DataContext as RackViewModel)?.RemoveFromRack(d);
        rc.PortCountRequested += (d, n) => (DataContext as RackViewModel)?.ChangePortCount(d, n);
        rc.SuggestionHidden += s => (DataContext as RackViewModel)?.HideSuggestion(s);
        rc.CatalogRequested += (d, id) => (DataContext as RackViewModel)?.SetCatalogModel(d, id);
        rc.PlanChanged += () => (DataContext as RackViewModel)?.OnPlanEdited();
        rc.SelectionChanged += t => { if (DataContext is RackViewModel vm) vm.SelectionText = t; };
        rc.CatalogAddRequested += (id, u, rk) => (DataContext as RackViewModel)?.AddCatalogModel(id, u, rk);
        rc.VirtualMarkRequested += (d, v) => (DataContext as RackViewModel)?.MarkVirtual(d, v);
        rc.KeepRequested += d => (DataContext as RackViewModel)?.KeepUnknown(d);
        rc.CableDetailsRequested += c => { if (DataContext is RackViewModel vm) { vm.SelectCable(c); OpenCableWindow(vm); } };
        rc.RenameRequested += (d, name) => (DataContext as RackViewModel)?.RenameDevice(d, name);

    }

    private PortConfigWindow? _portWindow;

    /// <summary>One port window; it follows the selected port.</summary>
    public void OpenPortWindow(RackViewModel vm)
    {
        vm.RefreshPortInfo();
        if (_portWindow is null)
        {
            _portWindow = new PortConfigWindow { DataContext = vm };
            _portWindow.Bind(Window.TitleProperty, new Avalonia.Data.Binding(nameof(RackViewModel.PortInfoTitle)));
            _portWindow.DeviceConfigClicked += () => { if (vm.SelectedDevice is { } d) { vm.ConfigureDevice(d); OpenConfigWindow(vm); } };
            _portWindow.KeyDown += OnUndoKeys;
            _portWindow.Closed += (_, _) => _portWindow = null;
            if (TopLevel.GetTopLevel(this) is Window owner) _portWindow.Show(owner); else _portWindow.Show();
        }
        else _portWindow.Activate();
    }

    private CableWindow? _cableWindow;

    /// <summary>One cable window; it follows the cable picked in the rack or the schedule.</summary>
    private void OpenCableWindow(RackViewModel vm)
    {
        if (_cableWindow is not null) { _cableWindow.Activate(); return; }
        _cableWindow = new CableWindow { DataContext = vm };
        _cableWindow.KeyDown += OnUndoKeys;
        _cableWindow.ScheduleClicked += OpenCableSchedule;
        _cableWindow.Closed += (_, _) => { _cableWindow = null; CableViewClosed(); };
        if (TopLevel.GetTopLevel(this) is Window owner) _cableWindow.Show(owner); else _cableWindow.Show();
    }

    private CableScheduleWindow? _scheduleWindow;

    private void OnOpenCableSchedule(object? sender, RoutedEventArgs e) => OpenCableSchedule();

    private void OpenCableSchedule()
    {
        if (DataContext is not RackViewModel vm) return;
        if (_scheduleWindow is not null) { _scheduleWindow.Activate(); return; }
        _scheduleWindow = new CableScheduleWindow { DataContext = vm };
        _scheduleWindow.KeyDown += OnUndoKeys;
        _scheduleWindow.Closed += (_, _) => { _scheduleWindow = null; CableViewClosed(); };
        if (TopLevel.GetTopLevel(this) is Window owner) _scheduleWindow.Show(owner); else _scheduleWindow.Show();
    }

    /// <summary>The picked cable stays marked in the rack only while the schedule or its details are open.</summary>
    private void CableViewClosed()
    {
        if (_cableWindow is null && _scheduleWindow is null && DataContext is RackViewModel { BottomTab: not RackViewModel.CableScheduleTab } vm) vm.ClearCableHighlight();
    }

    // ------------------------------------------------------------------ undo / redo keys

    private TopLevel? _keyRoot;

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        // on the window: after a click on a button that got disabled or rebuilt, nothing inside this page has the focus
        _keyRoot = TopLevel.GetTopLevel(this);
        if (_keyRoot is not null) _keyRoot.KeyDown += OnUndoKeys;
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        if (_keyRoot is not null) _keyRoot.KeyDown -= OnUndoKeys;
        _keyRoot = null;
        base.OnDetachedFromVisualTree(e);
    }

    /// <summary>Ctrl+Z, Ctrl+Y and Ctrl+Shift+Z. A text box handles them first, for the text typed in it.</summary>
    private void OnUndoKeys(object? sender, KeyEventArgs e)
    {
        if (e.Handled || (DataContext ?? _revealVm) is not RackViewModel vm) return;
        bool undo = e.Key == Key.Z && e.KeyModifiers == KeyModifiers.Control;
        bool redo = (e.Key == Key.Y && e.KeyModifiers == KeyModifiers.Control) || (e.Key == Key.Z && e.KeyModifiers == (KeyModifiers.Control | KeyModifiers.Shift));
        if (!undo && !redo) return;
        e.Handled = true;
        if (RackControl.IsDragging || _rackWindow?.Canvas.IsDragging == true) return;   // the mouse still holds a part of the rack
        var cmd = undo ? vm.UndoRackCommand : vm.RedoRackCommand;
        if (cmd.CanExecute(null)) cmd.Execute(null);
    }

    private RackWindow? _rackWindow;

    private void OnPopOutRack(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RackViewModel vm) return;
        if (_rackWindow is not null) { _rackWindow.Activate(); return; }
        _rackWindow = new RackWindow { DataContext = vm };
        Wire(_rackWindow.Canvas);
        _rackWindow.KeyDown += OnUndoKeys;
        _rackWindow.Closed += (_, _) => _rackWindow = null;
        if (TopLevel.GetTopLevel(this) is Window owner) _rackWindow.Show(owner); else _rackWindow.Show();
    }

    // ------------------------------------------------------------------ Save as / Load / Print

    private static readonly FilePickerFileType SiteType = new("NetRecon site") { Patterns = new[] { "*." + PlanFile.SiteExt } };
    private static readonly FilePickerFileType PlanType = new("NetRecon plan") { Patterns = new[] { "*." + PlanFile.PlanExt } };
    private static readonly FilePickerFileType AnyRackType = new("NetRecon site or plan") { Patterns = new[] { "*." + PlanFile.SiteExt, "*." + PlanFile.PlanExt, "*.json" } };
    private static readonly FilePickerFileType PdfType = new("PDF") { Patterns = new[] { "*.pdf" }, MimeTypes = new[] { "application/pdf" } };

    private void OnSaveAsSite(object? sender, RoutedEventArgs e) => _ = SaveAs(false);
    private void OnSaveAsPlan(object? sender, RoutedEventArgs e) => _ = SaveAs(true);

    private async Task SaveAs(bool plan)
    {
        if (DataContext is not RackViewModel vm || TopLevel.GetTopLevel(this)?.StorageProvider is not { } sp) return;
        var ext = plan ? PlanFile.PlanExt : PlanFile.SiteExt;
        var file = await sp.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = plan ? "Save as plan" : "Save as site",
            SuggestedFileName = SafeName(vm.SuggestedFileName) + (plan ? "-plan" : "") + "." + ext,
            DefaultExtension = ext,
            FileTypeChoices = new[] { plan ? PlanType : SiteType },
            ShowOverwritePrompt = true,
        });
        if (file?.TryGetLocalPath() is not { } path) return;
        if (!path.EndsWith("." + ext, StringComparison.OrdinalIgnoreCase)) path += "." + ext;
        vm.SaveAsFile(path);
    }

    private async void OnLoadPlan(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RackViewModel vm || TopLevel.GetTopLevel(this)?.StorageProvider is not { } sp) return;
        var files = await sp.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Load a site or plan",
            AllowMultiple = false,
            FileTypeFilter = new[] { AnyRackType, SiteType, PlanType },
        });
        if (files.Count == 0 || files[0].TryGetLocalPath() is not { } path) return;
        vm.LoadFile(path);
    }

    private async void OnPrintPdf(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RackViewModel vm || TopLevel.GetTopLevel(this)?.StorageProvider is not { } sp) return;
        var file = await sp.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Print layout: save as PDF",
            SuggestedFileName = SafeName(vm.SuggestedFileName) + "-rack.pdf",
            DefaultExtension = "pdf",
            FileTypeChoices = new[] { PdfType },
            ShowOverwritePrompt = true,
        });
        if (file?.TryGetLocalPath() is not { } path) return;
        if (!path.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase)) path += ".pdf";
        vm.PrintToPdf(path, RenderRackImage(vm));
        try { if (File.Exists(path)) ViewModelBase.OpenPath(path); } catch { }
    }

    private static string SafeName(string s)
    {
        foreach (var c in Path.GetInvalidFileNameChars()) s = s.Replace(c, '_');
        return s.Length > 0 ? s : "rack";
    }

    // ------------------------------------------------------------------ Export as image

    /// <summary>Writes the rack as PNG and SVG into the site's rack-images folder. Without a site, asks where to put them.</summary>
    private async void OnExportImage(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RackViewModel vm) return;
        var folder = vm.RackImageFolder;
        if (folder.Length == 0)
        {
            if (TopLevel.GetTopLevel(this)?.StorageProvider is not { } sp) return;
            var picked = await sp.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "Export the rack image to a folder", AllowMultiple = false });
            if (picked.Count == 0 || picked[0].TryGetLocalPath() is not { } path) return;
            folder = path;
        }
        ExportImage(vm, folder);
    }

    /// <summary>PNG + SVG of the rack into <paramref name="folder"/>; the result is reported in the status line.</summary>
    public static void ExportImage(RackViewModel vm, string folder)
    {
        byte[] png, svg;
        try
        {
            var rc = OffscreenRack(vm);
            png = RackImageWriter.Png(rc);
            svg = RackImageWriter.Svg(rc);
        }
        catch (Exception ex) { vm.Status = $"Could not draw the rack image: {ex.Message}"; return; }
        vm.SaveRackImages(folder, SafeName(vm.SuggestedFileName), png, svg);
    }

    /// <summary>The rack as a PNG for the print layout.</summary>
    public static PlanPrinter.RackImage? RenderRackImage(RackViewModel vm)
    {
        try
        {
            var rc = OffscreenRack(vm);
            var px = RackImageWriter.PixelSizeOf(rc);
            return new PlanPrinter.RackImage(RackImageWriter.Png(rc), px.Width, px.Height);
        }
        catch { return null; }
    }

    /// <summary>
    /// A fresh rack canvas with the current filters and colours, laid out at a print-friendly width.
    /// It has no hover card, selection or drag ghost, and is not limited to the part scrolled into view.
    /// </summary>
    private static RackCanvas OffscreenRack(RackViewModel vm)
    {
        int racks = Math.Max(1, vm.RackNames.Count);
        double width = Math.Min(4200, 1500 * racks);
        var rc = new RackCanvas
        {
            Devices = vm.Placed, Cables = vm.Cables, Suggested = new List<RackCable>(), Units = vm.RackUnits, RackNames = vm.RackNames,
            Plan = vm.Plan, ShowVlans = vm.ShowVlans, CableColorMode = vm.CableColorMode, NetFilter = vm.NetFilter,
            PortIssues = vm.PortIssues, PortLeases = vm.PortLeases, DeviceIps = vm.DeviceIps, PortNet = vm.PortNet,
            ShowCables = vm.ShowCables, BlinkPhase = true, Revision = vm.RackRevision,
        };
        rc.Measure(new Size(Math.Max(width, rc.MinWidthAll), double.PositiveInfinity));
        rc.Arrange(new Rect(0, 0, rc.DesiredSize.Width, rc.DesiredSize.Height + 10));   // room for the cabinet's bottom edge
        return rc;
    }
}
