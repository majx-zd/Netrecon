using System;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using NetReconDesk.Controls;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

public partial class MainWindow : Window
{
    /// <summary>Pages are laid out at least this tall (content area incl. margins). When the window is
    /// shorter the whole page scrolls with the scroll bar on the right instead of squeezing or cutting
    /// off the lower panels. Taller windows: the page simply fills the window.</summary>
    public const double MinPageHeight = 860;

    static MainWindow()
    {
        // Ctrl+K works in every window of the app: the rack, device and port windows bring the main window forward
        KeyDownEvent.AddClassHandler<Window>((w, e) =>
        {
            if (e.Key != Key.K || e.KeyModifiers != KeyModifiers.Control) return;
            var main = w as MainWindow ?? (Application.Current?.ApplicationLifetime as IClassicDesktopStyleApplicationLifetime)?.MainWindow as MainWindow;
            if (main is null) return;
            e.Handled = true;
            main.StartSearch();
        }, RoutingStrategies.Tunnel);
    }

    public MainWindow()
    {
        InitializeComponent();
        Services.AppState.SiteSwitchPrompt = SiteSwitchWindow.AskAsync;
        PageScroll.SizeChanged += (_, _) => FitPage();

        SearchBox.AddHandler(PointerPressedEvent, (_, _) => OpenSearch(), RoutingStrategies.Tunnel);
        SearchBox.AddHandler(KeyDownEvent, OnSearchKey, RoutingStrategies.Tunnel);
        SearchBox.LostFocus += (_, _) => { if (IsActive) Search?.Close(); };   // Tab, or a click on something else; not another app
        SearchPanel.PropertyChanged += (_, e) => { if (e.Property == IsVisibleProperty) PlaceSearch(); };
        Root.SizeChanged += (_, _) => PlaceSearch();
        Root.SizeChanged += (_, _) => SiteBar.NameMaxWidth = Math.Clamp(Root.Bounds.Width - 990, 90, 280);   // a long site name leaves room for the page title
        AddHandler(PointerPressedEvent, OnAnyPress, RoutingStrategies.Tunnel);
        SearchList.ContainerPrepared += (_, e) => e.Container.IsEnabled = SearchList.Items.ElementAtOrDefault(e.Index) is not SearchHeaderRow;
        SearchList.Tapped += (_, e) => { if ((e.Source as Visual)?.FindAncestorOfType<ListBoxItem>(true) is { DataContext: SearchRow row }) OpenResult(row); };
        DataContextChanged += (_, _) => { if (Search is { } s) s.Reveal += t => Spotlight.Show(PageHost, t); };
    }

    void FitPage()
    {
        var h = PageScroll.Bounds.Height;
        if (h <= 0) return;
        var m = PageHost.Margin;
        PageHost.Height = Math.Max(MinPageHeight, h) - m.Top - m.Bottom;
    }

    // ------------------------------------------------------------------ global search

    private SearchViewModel? Search => (DataContext as MainWindowViewModel)?.Search;
    private IInputElement? _focusBefore;

    private void StartSearch()
    {
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        if (!IsActive) Activate();
        OpenSearch();
        SearchBox.Focus();
        SearchBox.SelectAll();
    }

    private void OpenSearch()
    {
        Spotlight.Clear();
        if (!SearchBox.IsKeyboardFocusWithin) _focusBefore = FocusManager?.GetFocusedElement();
        Search?.Open();
    }

    private void OnSearchKey(object? sender, KeyEventArgs e)
    {
        if (Search is not { } s) return;
        if (!s.IsOpen) { if (e.Key != Key.Down) return; s.Open(); e.Handled = true; return; }
        switch (e.Key)
        {
            case Key.Down: s.Move(1); break;
            case Key.Up: s.Move(-1); break;
            case Key.PageDown: for (int i = 0; i < 6; i++) s.Move(1); break;
            case Key.PageUp: for (int i = 0; i < 6; i++) s.Move(-1); break;
            case Key.Enter: OpenResult(s.Selected); break;
            case Key.Escape: LeaveSearch(true); break;
            default: return;
        }
        e.Handled = true;
        if (s.IsOpen && s.Selected is { } row) SearchList.ScrollIntoView(row);
    }

    private void OpenResult(SearchRow? row)
    {
        if (Search is not { } s || row is null) return;
        if (row is SearchHitRow) LeaveSearch(false);
        _ = s.OpenAsync(row);
    }

    /// <param name="back">Esc: the keyboard goes back to where it was.</param>
    private void LeaveSearch(bool back)
    {
        var to = back && _focusBefore is Visual v && v.IsAttachedToVisualTree() ? _focusBefore : null;
        _focusBefore = null;
        Search?.Close();
        if (to is not null) to.Focus(); else FocusManager?.ClearFocus();
    }

    private void OnAnyPress(object? sender, PointerPressedEventArgs e)
    {
        if (Search is not { IsOpen: true } s || e.Source is not Visual v) return;
        if (SearchBox.IsVisualAncestorOf(v) || SearchPanel.IsVisualAncestorOf(v) || v == SearchPanel || v == SearchBox) return;
        s.Close();
    }

    /// <summary>Right edge under the right edge of the box, and never taller than the window.</summary>
    private void PlaceSearch()
    {
        if (Search?.IsOpen != true || SearchBox.TranslatePoint(new Point(SearchBox.Bounds.Width, SearchBox.Bounds.Height), Root) is not { } p) return;
        SearchPanel.Margin = new Thickness(Math.Max(8, p.X - SearchPanel.Width), p.Y + 6, 0, 0);
        SearchPanel.MaxHeight = Math.Clamp(Root.Bounds.Height - p.Y - 26, 160, 600);
    }
}
