using CommunityToolkit.Mvvm.Input;

namespace NetRecon.UI.ViewModels;

public partial class SitesViewModel
{
    /// <summary>Tap a site card: select it (the app switches to it) and show its scans.</summary>
    [RelayCommand] private void Pick(SiteVm? s) { if (s is not null) SelectedSite = s; }
}
