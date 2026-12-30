namespace NetRecon.UI.ViewModels;

public partial class VendorLoginsViewModel
{
    /// <summary>Port as text (phones get a plain number box).</summary>
    public string PortText
    {
        get => ((int)Port).ToString();
        set { if (int.TryParse(value, out var p) && p is > 0 and < 65536) Port = p; OnPropertyChanged(); }
    }

    partial void OnPortChanged(decimal value) => OnPropertyChanged(nameof(PortText));
}
