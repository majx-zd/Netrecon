namespace NetRecon.UI.ViewModels;

/// <summary>Phone-only bits of the rack page.</summary>
public partial class RackViewModel
{
    /// <summary>MikroTik API port as text (the phone layout uses a plain text box, not a spinner).</summary>
    public string MtPortText
    {
        get => ((int)MtPort).ToString();
        set { if (int.TryParse(value, out var p) && p is > 0 and < 65536) MtPort = p; OnPropertyChanged(); }
    }

    partial void OnMtPortChanged(decimal value) => OnPropertyChanged(nameof(MtPortText));
}
