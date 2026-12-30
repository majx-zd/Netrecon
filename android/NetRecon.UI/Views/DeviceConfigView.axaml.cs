using Avalonia.Controls;

namespace NetRecon.UI.Views;

/// <summary>Device config editor (management IP, interfaces / WAN, DHCP servers, internet connection). Used in the Network plan tab and the pop-out window.</summary>
public partial class DeviceConfigView : UserControl
{
    public DeviceConfigView() => InitializeComponent();
}
