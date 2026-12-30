using System;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace NetReconDesk.Views;

/// <summary>Table of all cables with their details, the editor and the exports. Used in the Rack page's tab and in its own window.</summary>
public partial class CableScheduleView : UserControl
{
    /// <summary>The table is never lower than this, whatever the buttons and the editor above it need.</summary>
    private const double MinList = 230;

    public CableScheduleView()
    {
        InitializeComponent();
        Fit.SizeChanged += (_, _) => FitHeight();
        Sideways.SizeChanged += (_, _) => FitHeight();
    }

    private void FitHeight()
    {
        double above = Host.Bounds.Height - Sideways.Bounds.Height;
        double h = Math.Max(Fit.Bounds.Height, above + MinList);
        if (double.IsNaN(Host.Height) || Math.Abs(Host.Height - h) > 0.5) Host.Height = h;
    }

    public event Action? PopOutClicked;
    /// <summary>False in the window itself.</summary>
    public bool CanPopOut { get => PopOut.IsVisible; set => PopOut.IsVisible = value; }
    private void OnPopOut(object? sender, RoutedEventArgs e) => PopOutClicked?.Invoke();
}
