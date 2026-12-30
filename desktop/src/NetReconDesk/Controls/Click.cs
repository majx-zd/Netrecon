using System.Windows.Input;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;

namespace NetReconDesk.Controls;

/// <summary>
/// Makes a tile or card clickable as a whole: c:Click.Command="{Binding …}". Buttons, links and scroll bars inside it keep
/// their own click (they handle the press first), and an inner Click wins over an outer one.
/// </summary>
public static class Click
{
    public static readonly AttachedProperty<ICommand?> CommandProperty = AvaloniaProperty.RegisterAttached<Control, ICommand?>("Command", typeof(Click));
    public static ICommand? GetCommand(Control c) => c.GetValue(CommandProperty);
    public static void SetCommand(Control c, ICommand? value) => c.SetValue(CommandProperty, value);

    private static readonly AttachedProperty<bool> PressedProperty = AvaloniaProperty.RegisterAttached<Control, bool>("Pressed", typeof(Click));

    static Click() => CommandProperty.Changed.AddClassHandler<Control>((c, e) =>
    {
        c.RemoveHandler(InputElement.PointerPressedEvent, OnPressed);
        c.RemoveHandler(InputElement.PointerReleasedEvent, OnReleased);
        c.RemoveHandler(InputElement.KeyDownEvent, OnKey);
        var on = e.NewValue is ICommand;
        c.Classes.Set("clickable", on);
        c.Focusable = on;
        if (!on) return;
        c.AddHandler(InputElement.PointerPressedEvent, OnPressed, RoutingStrategies.Bubble);
        c.AddHandler(InputElement.PointerReleasedEvent, OnReleased, RoutingStrategies.Bubble);
        c.AddHandler(InputElement.KeyDownEvent, OnKey, RoutingStrategies.Bubble);
    });

    private static void OnPressed(object? sender, PointerPressedEventArgs e)
    {
        if (sender is not Control c || !e.GetCurrentPoint(c).Properties.IsLeftButtonPressed) return;
        c.SetValue(PressedProperty, true);
        e.Handled = true;
    }

    private static void OnReleased(object? sender, PointerReleasedEventArgs e)
    {
        if (sender is not Control c || !c.GetValue(PressedProperty)) return;
        c.SetValue(PressedProperty, false);
        if (e.InitialPressMouseButton != MouseButton.Left || !new Rect(c.Bounds.Size).Contains(e.GetPosition(c))) return;   // let go somewhere else
        e.Handled = true;
        Run(c);
    }

    private static void OnKey(object? sender, KeyEventArgs e)
    {
        if (sender is not Control c || !ReferenceEquals(e.Source, c) || e.Key is not (Key.Enter or Key.Space)) return;
        e.Handled = true;
        Run(c);
    }

    private static void Run(Control c) { if (GetCommand(c) is { } cmd && cmd.CanExecute(null)) cmd.Execute(null); }
}
