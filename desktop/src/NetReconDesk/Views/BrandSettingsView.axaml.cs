using System.Linq;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

public partial class BrandSettingsView : UserControl
{
    public BrandSettingsView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) =>
        {
            if (DataContext is not BrandSettingsViewModel vm) return;
            vm.PickLogo = async () =>
            {
                var top = TopLevel.GetTopLevel(this);
                if (top is null) return null;
                var r = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
                {
                    Title = "Company logo",
                    FileTypeFilter = new[] { new FilePickerFileType("Pictures") { Patterns = new[] { "*.png", "*.jpg", "*.jpeg", "*.webp", "*.bmp" } } },
                });
                return r.FirstOrDefault()?.TryGetLocalPath();
            };
        };
    }
}
