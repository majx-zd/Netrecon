using System;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

public partial class TopologyView : UserControl
{
    public TopologyView() => InitializeComponent();

    private void OnZoomIn(object? sender, RoutedEventArgs e) => MapView.ZoomBy(1.25);
    private void OnZoomOut(object? sender, RoutedEventArgs e) => MapView.ZoomBy(1 / 1.25);
    private void OnZoomReset(object? sender, RoutedEventArgs e) => MapView.ZoomTo(1);
    private void OnFit(object? sender, RoutedEventArgs e) => MapView.Fit();
    private void OnCenter(object? sender, RoutedEventArgs e) => MapView.CenterSelected();

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Handled || e.Key != Key.Z || e.KeyModifiers != KeyModifiers.Control || DataContext is not TopologyViewModel vm || !vm.UndoCommand.CanExecute(null)) return;
        vm.UndoCommand.Execute(null);
        e.Handled = true;
    }

    private async void OnExport(object? sender, RoutedEventArgs e)
    {
        if (sender is not MenuItem { Tag: string tag } || DataContext is not TopologyViewModel vm || TopLevel.GetTopLevel(this)?.StorageProvider is not { } sp) return;
        bool svg = tag.StartsWith("svg"), light = tag.EndsWith("light");
        var ext = svg ? "svg" : "png";
        var file = await sp.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Export network map",
            SuggestedFileName = $"{vm.ExportName}.{ext}",
            DefaultExtension = ext,
            FileTypeChoices = new[] { svg ? new FilePickerFileType("SVG image") { Patterns = new[] { "*.svg" }, MimeTypes = new[] { "image/svg+xml" } } : FilePickerFileTypes.ImagePng },
            ShowOverwritePrompt = true,
        });
        if (file?.TryGetLocalPath() is not { } path) return;
        if (!path.EndsWith("." + ext, StringComparison.OrdinalIgnoreCase)) path += "." + ext;
        vm.Export(path, light);
    }
}
