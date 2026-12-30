using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace NetReconDesk.Controls;

/// <summary>Dashboard card with optional title, icon and a right-aligned header slot.</summary>
public class TilePanel : ContentControl
{
    public static readonly StyledProperty<string?> TitleProperty = AvaloniaProperty.Register<TilePanel, string?>(nameof(Title));
    public static readonly StyledProperty<Geometry?> IconProperty = AvaloniaProperty.Register<TilePanel, Geometry?>(nameof(Icon));
    public static readonly StyledProperty<object?> HeaderRightProperty = AvaloniaProperty.Register<TilePanel, object?>(nameof(HeaderRight));

    public string? Title { get => GetValue(TitleProperty); set => SetValue(TitleProperty, value); }
    public Geometry? Icon { get => GetValue(IconProperty); set => SetValue(IconProperty, value); }
    public object? HeaderRight { get => GetValue(HeaderRightProperty); set => SetValue(HeaderRightProperty, value); }
}
