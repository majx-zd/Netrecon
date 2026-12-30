using System.Collections.Generic;
using Avalonia.Controls;
using Avalonia.Data.Converters;

namespace NetReconDesk.Views;

public partial class DevicesView : UserControl
{
    public static readonly IValueConverter JoinList = new FuncValueConverter<IEnumerable<string>?, string>(l => l is null ? "" : string.Join(", ", l));
    public DevicesView()
    {
        InitializeComponent();
        // the TYPE column makes room for name, model and firmware when the window is small
        SizeChanged += (_, e) => Classes.Set("narrow", e.NewSize.Width < 1040);
    }
}
