using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

public partial class SecurityView : UserControl
{
    private bool _ctrl;

    public SecurityView()
    {
        InitializeComponent();
        // Button.Click has no key modifiers, so remember them from the press that caused it
        AddHandler(PointerPressedEvent, (_, e) => _ctrl = e.KeyModifiers.HasFlag(KeyModifiers.Control), RoutingStrategies.Tunnel);
        AddHandler(KeyDownEvent, (_, e) => _ctrl = e.KeyModifiers.HasFlag(KeyModifiers.Control), RoutingStrategies.Tunnel);
    }

    private void OnLevelClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string level } && DataContext is SecurityViewModel vm) vm.ToggleLevel(level, _ctrl);
    }
}
