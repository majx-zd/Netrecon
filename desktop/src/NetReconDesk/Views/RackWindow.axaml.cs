using Avalonia.Controls;
using NetReconDesk.Controls;

namespace NetReconDesk.Views;

/// <summary>The rack on its own (resizable, maximisable) window, sharing the view model with the Rack / Ports page.</summary>
public partial class RackWindow : Window
{
    public RackWindow() => InitializeComponent();
    public RackCanvas Canvas => PopCanvas;
}
