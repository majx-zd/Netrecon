using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Platform;
using Avalonia.Media;

namespace NetRecon.UI.Views;

public partial class MainView : UserControl
{
    public MainView() => InitializeComponent();

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        var top = TopLevel.GetTopLevel(this);
        if (top is not null)
            top.BackRequested += (_, a) => { if (DataContext is ViewModels.MainViewModel vm && vm.Back()) a.Handled = true; };
        // Android 15 draws apps edge-to-edge: keep the header and the bottom bar out of the status / navigation bars
        var im = TopLevel.GetTopLevel(this)?.InsetsManager;
        if (im is null) return;
        try
        {
            im.DisplayEdgeToEdge = true;
            im.SystemBarColor = Color.Parse("#1C2027");
        }
        catch { }
        Padding = im.SafeAreaPadding;
        im.SafeAreaChanged += (_, a) => Padding = a.SafeAreaPadding;
    }
}
