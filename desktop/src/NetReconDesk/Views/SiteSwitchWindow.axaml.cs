using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Interactivity;
using NetReconDesk.Services;

namespace NetReconDesk.Views;

/// <summary>"You are switching sites. Save changes and switch?" Closes with true to go ahead, anything else stays.</summary>
public partial class SiteSwitchWindow : Window
{
    public SiteSwitchWindow() => InitializeComponent();

    public SiteSwitchWindow(SiteSwitch s) : this()
    {
        FromText.Text = s.From;
        ToText.Text = s.To;
        ToolTip.SetTip(FromText, s.From);
        ToolTip.SetTip(ToText, s.To);
        if (s.IsNew) ToLabel.Text = "TO NEW SITE";
        ScanText.IsVisible = s.ScanRunning;
        ScanText.Text = $"The running scan goes on and is saved in {s.From}.";
        Opened += (_, _) => SwitchButton.Focus();
    }

    public static async Task<bool> AskAsync(SiteSwitch s)
    {
        if (Application.Current?.ApplicationLifetime is not IClassicDesktopStyleApplicationLifetime { MainWindow: { IsVisible: true } main } app) return true;
        // the rack can be in a window of its own: ask there when the click came from it
        var owner = app.Windows.FirstOrDefault(w => w.IsActive && w.IsVisible) ?? main;
        foreach (var w in app.Windows.ToList()) w.FocusManager?.ClearFocus();   // some boxes take over their text when they lose the focus
        return await new SiteSwitchWindow(s).ShowDialog<bool?>(owner) == true;
    }

    private void OnSwitch(object? sender, RoutedEventArgs e)
    {
        var errors = AppState.SaveOpenEdits();
        if (errors.Count == 0) { Close(true); return; }
        ErrorText.Text = "Could not save. " + string.Join("\n", errors);
        ErrorText.IsVisible = DiscardButton.IsVisible = true;
        SwitchButton.Content = "Try again";
    }

    private void OnDiscard(object? sender, RoutedEventArgs e) => Close(true);
    private void OnCancel(object? sender, RoutedEventArgs e) => Close(false);
}
