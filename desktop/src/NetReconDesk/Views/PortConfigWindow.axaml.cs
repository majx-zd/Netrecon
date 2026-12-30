using System;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace NetReconDesk.Views;

/// <summary>Double-click a port: what is on it (VLAN, subnet, IP, cable, host, problems) and its VLAN / host settings.</summary>
public partial class PortConfigWindow : Window
{
    public PortConfigWindow() => InitializeComponent();
    public event Action? DeviceConfigClicked;
    private void OnDeviceConfig(object? sender, RoutedEventArgs e) => DeviceConfigClicked?.Invoke();
}
