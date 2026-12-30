using System;
using System.IO;
using System.Linq;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

public partial class DiscoverView : UserControl
{
    public DiscoverView()
    {
        InitializeComponent();
        SizeChanged += (_, e) => { if (DataContext is DiscoverViewModel vm) vm.Wide = e.NewSize.Width > 1050; };
        DataContextChanged += (_, _) =>
        {
            if (DataContext is not DiscoverViewModel vm) return;
            vm.PickWinbox = async () =>
            {
                if (TopLevel.GetTopLevel(this)?.StorageProvider is not { } sp) return null;
                var downloads = await sp.TryGetWellKnownFolderAsync(WellKnownFolder.Downloads);
                var r = await sp.OpenFilePickerAsync(new FilePickerOpenOptions
                {
                    Title = "Where is winbox.exe?", AllowMultiple = false, SuggestedStartLocation = downloads,
                    FileTypeFilter = new[] { new FilePickerFileType("WinBox") { Patterns = new[] { "winbox*.exe", "WinBox*.exe" } } },
                });
                return r.FirstOrDefault()?.TryGetLocalPath();
            };
        };
    }

    private void OnRowDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Control { DataContext: DiscoRow r }) (DataContext as DiscoverViewModel)?.Default(r);
    }
}
