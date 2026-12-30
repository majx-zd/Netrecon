using Avalonia.Controls;
using Avalonia.Interactivity;
namespace NetRecon.UI.Views;
public partial class MapView : UserControl
{
    public MapView() => InitializeComponent();
    private void ZoomIn(object? s, RoutedEventArgs e) => Topo.ZoomBy(1.3);
    private void ZoomOut(object? s, RoutedEventArgs e) => Topo.ZoomBy(1 / 1.3);
    private void Fit(object? s, RoutedEventArgs e) => Topo.FitView();
}
