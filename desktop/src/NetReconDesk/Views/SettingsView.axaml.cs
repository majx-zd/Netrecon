using System.Linq;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

public partial class SettingsView : UserControl
{
    public SettingsView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) =>
        {
            if (DataContext is not SettingsViewModel vm) return;
            vm.PickFolder = async () =>
            {
                var top = TopLevel.GetTopLevel(this);
                if (top is null) return null;
                var r = await top.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "Data folder" });
                return r.FirstOrDefault()?.TryGetLocalPath();
            };
            vm.PickFile = async () =>
            {
                var top = TopLevel.GetTopLevel(this);
                if (top is null) return null;
                var r = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
                {
                    Title = "netrecon.exe",
                    FileTypeFilter = new[] { new FilePickerFileType("netrecon.exe") { Patterns = new[] { "*.exe" } } },
                });
                return r.FirstOrDefault()?.TryGetLocalPath();
            };
        };
    }
}
