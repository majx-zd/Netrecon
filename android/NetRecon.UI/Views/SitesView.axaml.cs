using System.Linq;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using NetRecon.UI.ViewModels;

namespace NetRecon.UI.Views;

public partial class SitesView : UserControl
{
    public SitesView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) =>
        {
            if (DataContext is SitesViewModel vm)
            {
                vm.PropertyChanged += (_, e) =>
                {
                    if (e.PropertyName == nameof(SitesViewModel.Adding) && vm.Adding)
                        Avalonia.Threading.Dispatcher.UIThread.Post(() => this.FindControl<TextBox>("NewSiteBox")?.Focus());
                };
                vm.PickFolder = async () =>
                {
                    var top = TopLevel.GetTopLevel(this);
                    if (top is null) return null;
                    var r = await top.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "Folder with scan.json", AllowMultiple = false });
                    return r.FirstOrDefault()?.TryGetLocalPath();
                };
            }
        };
    }
}
