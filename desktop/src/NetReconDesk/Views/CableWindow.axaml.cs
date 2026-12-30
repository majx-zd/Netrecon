using System;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace NetReconDesk.Views;

/// <summary>Right-click a cable or its port → Cable details. One window, it follows the picked cable.</summary>
public partial class CableWindow : Window
{
    public CableWindow() => InitializeComponent();
    public event Action? ScheduleClicked;
    private void OnSchedule(object? sender, RoutedEventArgs e) => ScheduleClicked?.Invoke();
}
