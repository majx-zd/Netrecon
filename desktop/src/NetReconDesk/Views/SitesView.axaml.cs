using System.Linq;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using NetReconDesk.Services;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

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
                vm.PickSaveFile = async name =>
                {
                    var top = TopLevel.GetTopLevel(this);
                    if (top is null) return null;
                    var f = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
                    {
                        Title = "Export site", SuggestedFileName = name, DefaultExtension = SiteArchive.Ext, FileTypeChoices = new[] { SiteFile }, ShowOverwritePrompt = true,
                    });
                    return f?.TryGetLocalPath();
                };
                vm.PickSiteFile = async () =>
                {
                    var top = TopLevel.GetTopLevel(this);
                    if (top is null) return null;
                    var r = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { Title = "Import site", AllowMultiple = false, FileTypeFilter = new[] { SiteFile } });
                    return r.FirstOrDefault()?.TryGetLocalPath();
                };
            }
        };
    }

    private static readonly FilePickerFileType SiteFile = new("NetRecon site export") { Patterns = new[] { "*." + SiteArchive.Ext } };
}
