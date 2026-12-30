using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Platform.Storage;
using NetRecon.UI.Services;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using NetRecon.UI.Controls;
using NetRecon.UI.Models;
using NetRecon.UI.ViewModels;

namespace NetRecon.UI.Views;

public partial class RackView : UserControl
{
    private RackCandidate? _dragCandidate;
    private Point _dragStart;

    private void OnOpenVendors(object? sender, RoutedEventArgs e) => AppState.Navigate("vendors");

    public RackView()
    {
        InitializeComponent();
        PortDeviceList.SelectionChanged += (_, _) => (DataContext as RackViewModel)?.SelectPortDevice(PortDeviceList.SelectedItem as PortDevice);
        Wire(RackControl);
        AttachedToVisualTree += (_, _) => MainViewModel.RackBack = Back;
        DataContextChanged += (_, _) =>
        {
            if (DataContext is RackViewModel vm && !ReferenceEquals(vm, _revealVm))
            {
                if (_revealVm is not null) _revealVm.RevealPort -= OnRevealPort;
                _revealVm = vm;
                vm.RevealPort += OnRevealPort;
            }
        };
        // "+ Add model" menu: manufacturer → type → model
        var flyout = new MenuFlyout();
        flyout.ItemsSource = CatalogMenu.Build(m => (DataContext as RackViewModel)?.AddCatalogModel(m.Id));
        AddModelButton.Flyout = flyout;
        CatalogList.DoubleTapped += (_, _) =>
        {
            if (CatalogList.SelectedItem is CatalogModel m) (DataContext as RackViewModel)?.AddCatalogModel(m.Id);
        };
        CandidateList.DoubleTapped += (_, _) =>
        {
            if (CandidateList.SelectedItem is RackCandidate c && !c.InRack) (DataContext as RackViewModel)?.AddCandidateCommand.Execute(c);
        };
        EditToggle.IsCheckedChanged += (_, _) => HintText.Text = EditToggle.IsChecked == true
            ? "Edit: drag a device to move it, drag port → port for a cable, drag a plug to re-plug (drop on empty space to unplug). Empty space still scrolls."
            : "Tap a port or device for details, long-press for options, double-tap to configure. Turn on ✎ Edit to drag devices and cables.";
    }

    // ------------------------------------------------------------------ zoom and panel size

    private void SetZoom(double unit)
    {
        RackControl.Zoom = unit;
        RackScroll.HorizontalScrollBarVisibility = unit > 0 ? Avalonia.Controls.Primitives.ScrollBarVisibility.Auto : Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled;
    }

    private double CurrentUnit => RackControl.Zoom > 0 ? RackControl.Zoom
        : Math.Clamp((RackScroll.Bounds.Width / Math.Max(1, (DataContext as RackViewModel)?.RackNames.Count ?? 1) - 64) / 14, 20, 84);

    private void OnZoomIn(object? sender, RoutedEventArgs e) => SetZoom(Math.Min(120, CurrentUnit * 1.3));
    private void OnZoomOut(object? sender, RoutedEventArgs e)
    {
        var u = CurrentUnit / 1.3;
        double fit = Math.Clamp((RackScroll.Bounds.Width / Math.Max(1, (DataContext as RackViewModel)?.RackNames.Count ?? 1) - 64) / 14, 20, 84);
        SetZoom(u <= fit + 0.5 ? 0 : u);
    }
    private void OnZoomFit(object? sender, RoutedEventArgs e) => SetZoom(0);

    private int _lowerSize = 1;   // 0 = tabs only, 1 = half, 2 = most of the screen
    private void ApplyLowerSize()
    {
        var rows = Layout.RowDefinitions;
        rows[2].Height = new GridLength(_lowerSize == 2 ? 0.35 : 1.1, GridUnitType.Star);
        rows[4].Height = _lowerSize == 0 ? new GridLength(44) : new GridLength(_lowerSize == 2 ? 2.2 : 1, GridUnitType.Star);
    }
    private void OnLowerBigger(object? sender, RoutedEventArgs e) { _lowerSize = Math.Min(2, _lowerSize + 1); ApplyLowerSize(); }
    private void OnLowerSmaller(object? sender, RoutedEventArgs e) { _lowerSize = Math.Max(0, _lowerSize - 1); ApplyLowerSize(); }

    private void OnShowLogin(object? sender, RoutedEventArgs e)
    {
        if (DataContext is RackViewModel vm) vm.BottomTab = 5;
        if (_lowerSize == 0) { _lowerSize = 1; ApplyLowerSize(); }
    }

    // ------------------------------------------------------------------ sheets (the desktop's pop-out windows)

    private void OnCloseSheets(object? sender, RoutedEventArgs e) { DeviceSheet.IsVisible = false; PortSheet.IsVisible = false; }

    /// <summary>Android back button: closes a sheet or the plan check first.</summary>
    public bool Back()
    {
        if (DeviceSheet.IsVisible || PortSheet.IsVisible) { OnCloseSheets(null, new RoutedEventArgs()); return true; }
        if (DataContext is RackViewModel { ShowIssuePanel: true } vm) { vm.ToggleIssuePanelCommand.Execute(null); return true; }
        return false;
    }

    public void OpenConfigWindow(RackViewModel vm) { PortSheet.IsVisible = false; DeviceSheet.IsVisible = true; }

    public void OpenPortWindow(RackViewModel vm)
    {
        vm.RefreshPortInfo();
        DeviceSheet.IsVisible = false;
        PortSheet.IsVisible = true;
    }

    private void OnOpenPortSheet(object? sender, RoutedEventArgs e) { if (DataContext is RackViewModel vm) OpenPortWindow(vm); }

    private void OnPortToDevice(object? sender, RoutedEventArgs e)
    {
        if (DataContext is RackViewModel vm && vm.SelectedDevice is { } d) { vm.ConfigureDevice(d); OpenConfigWindow(vm); }
    }

    private void OnAddToRack(object? sender, RoutedEventArgs e)
    {
        if (sender is MenuItem mi && mi.DataContext is PortDevice pd && DataContext is RackViewModel vm)
            vm.AddDeviceToRack(pd);
    }

    private RackViewModel? _revealVm;

    private void OnRevealPort(RackDevice d, RackPort p) => RackControl.RevealPort(d, p);

    private void OnIssueTapped(object? sender, Avalonia.Input.TappedEventArgs e)
    {
        if (e.Source is Visual v && v.FindAncestorOfType<Button>(true) is not null) return;   // the Show button handles itself
        if ((sender as Control)?.DataContext is PlanIssue issue && DataContext is RackViewModel vm) vm.ShowIssue(issue);
    }

    private void OnShowIssue(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if ((sender as Control)?.DataContext is PlanIssue issue && DataContext is RackViewModel vm)
        {
            vm.ShowIssue(issue);
        }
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
        rc.RenameRequested += (d, name) => (DataContext as RackViewModel)?.RenameDevice(d, name);

    }

    // ------------------------------------------------------------------ Save as / Load / Print

    private static readonly FilePickerFileType SiteType = new("NetRecon site") { Patterns = new[] { "*." + PlanFile.SiteExt } };
    private static readonly FilePickerFileType PlanType = new("NetRecon plan") { Patterns = new[] { "*." + PlanFile.PlanExt } };
    private static readonly FilePickerFileType AnyRackType = new("NetRecon site or plan") { Patterns = new[] { "*." + PlanFile.SiteExt, "*." + PlanFile.PlanExt, "*.json" } };
    private static readonly FilePickerFileType PdfType = new("PDF") { Patterns = new[] { "*.pdf" }, MimeTypes = new[] { "application/pdf" } };

    private void OnSaveAsSite(object? sender, RoutedEventArgs e) => SaveAs(false);
    private void OnSaveAsPlan(object? sender, RoutedEventArgs e) => SaveAs(true);

    /// <summary>Phones: the file is written to the site folder, then the share sheet opens (Drive, e-mail, Files, ...).</summary>
    private void SaveAs(bool plan)
    {
        if (DataContext is not RackViewModel vm) return;
        var ext = plan ? PlanFile.PlanExt : PlanFile.SiteExt;
        var dir = Path.Combine(AppState.Sites.SiteFolder(vm.Site.Length > 0 ? vm.Site : "site"), "exports");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, SafeName(vm.SuggestedFileName) + (plan ? "-plan" : "") + "." + ext);
        vm.SaveAsFile(path);
        if (File.Exists(path)) AppState.Platform.Share(new[] { path }, Path.GetFileName(path));
    }

    private async void OnLoadPlan(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RackViewModel vm || TopLevel.GetTopLevel(this)?.StorageProvider is not { } sp) return;
        try
        {
            var files = await sp.OpenFilePickerAsync(new FilePickerOpenOptions { Title = "Load a site or plan", AllowMultiple = false });
            if (files.Count == 0) return;
            var name = files[0].Name;
            var ext = Path.GetExtension(name).ToLowerInvariant();
            if (ext is not (".netsite" or ".netplan" or ".json")) ext = ".netsite";
            var tmp = Path.Combine(Path.GetTempPath(), "netrecon-load-" + DateTime.Now.Ticks + ext);
            await using (var src = await files[0].OpenReadAsync())
            await using (var dst = File.Create(tmp))
                await src.CopyToAsync(dst);
            vm.LoadFile(tmp);
            try { File.Delete(tmp); } catch { }
        }
        catch (Exception ex) { vm.Status = "Load failed: " + ex.Message; }
    }

    private void OnPrintPdf(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RackViewModel vm) return;
        var dir = Path.Combine(AppState.Sites.SiteFolder(vm.Site.Length > 0 ? vm.Site : "site"), "exports");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, SafeName(vm.SuggestedFileName) + "-rack.pdf");
        vm.PrintToPdf(path, RenderRackImage(vm));
        if (File.Exists(path)) AppState.Platform.Share(new[] { path }, Path.GetFileName(path));
    }

    private static string SafeName(string s)
    {
        foreach (var c in Path.GetInvalidFileNameChars()) s = s.Replace(c, '_');
        return s.Length > 0 ? s : "rack";
    }

    /// <summary>
    /// Draws the rack off screen (a fresh canvas, so no hover card or drag ghost) at a print-friendly width and 2× pixel density.
    /// </summary>
    public static PlanPrinter.RackImage? RenderRackImage(RackViewModel vm)
    {
        try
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
            rc.Measure(new Size(width, double.PositiveInfinity));
            var size = rc.DesiredSize;
            rc.Arrange(new Rect(size));
            const double scale = 2;
            var px = new PixelSize((int)Math.Ceiling(size.Width * scale), (int)Math.Ceiling(size.Height * scale));
            using var bmp = new RenderTargetBitmap(px, new Vector(96 * scale, 96 * scale));
            bmp.Render(rc);
            using var ms = new MemoryStream();
            bmp.Save(ms);
            return new PlanPrinter.RackImage(ms.ToArray(), px.Width, px.Height);
        }
        catch { return null; }
    }
}
