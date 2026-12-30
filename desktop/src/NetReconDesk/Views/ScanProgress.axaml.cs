using Avalonia;
using Avalonia.Controls;

namespace NetReconDesk.Views;

/// <summary>Loading bar with the percentage next to it. DataContext is a ProgressState.</summary>
public partial class ScanProgress : UserControl
{
    /// <summary>Also show the step under the bar, for places that don't have it in their own status text.</summary>
    public static readonly StyledProperty<bool> ShowDetailProperty = AvaloniaProperty.Register<ScanProgress, bool>(nameof(ShowDetail));
    public bool ShowDetail { get => GetValue(ShowDetailProperty); set => SetValue(ShowDetailProperty, value); }

    public ScanProgress() => InitializeComponent();
}
