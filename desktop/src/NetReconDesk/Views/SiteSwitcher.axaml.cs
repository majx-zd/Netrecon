using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using NetReconDesk.Services;

namespace NetReconDesk.Views;

/// <summary>Top of every window: the name of the open site and a button with the list of sites to switch to.</summary>
public partial class SiteSwitcher : UserControl
{
    public SiteSwitcher() => InitializeComponent();

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        AppState.CurrentSiteChanged += OnSiteChanged;
        ShowSite();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        AppState.CurrentSiteChanged -= OnSiteChanged;
        base.OnDetachedFromVisualTree(e);
    }

    /// <summary>Longer names end in "…" (the whole name is in the tooltip).</summary>
    public double NameMaxWidth { get => SiteNameText.MaxWidth; set => SiteNameText.MaxWidth = value; }

    /// <summary>For windows about one device, port or cable: it belongs to the site that was left, so the window closes.</summary>
    public bool ClosesWindow { get; set; }

    private void OnSiteChanged(string site) => Dispatcher.UIThread.Post(() =>
    {
        ShowSite();
        if (ClosesWindow) (TopLevel.GetTopLevel(this) as Window)?.Close();
    });

    private void ShowSite()
    {
        var site = AppState.CurrentSite;
        SiteNameText.Text = site;
        ToolTip.SetTip(NameBlock, $"You are working on {site}");
        NameBlock.IsVisible = site.Length > 0;
        ButtonText.Text = site.Length > 0 ? "Switch site" : "Pick a site";
    }

    private void OnOpen(object? sender, RoutedEventArgs e)
    {
        var menu = new MenuFlyout { Placement = PlacementMode.BottomEdgeAlignedLeft };
        foreach (var name in AppState.Sites.SiteNames())
        {
            var open = AppState.SameSite(name, AppState.CurrentSite);
            // a TextBlock, because "_" in a plain header would become a shortcut key
            var item = new MenuItem { Header = new TextBlock { Text = open ? name + "  (open)" : name, FontWeight = open ? FontWeight.Bold : FontWeight.Normal }, MinWidth = 200, Tag = name };
            if (open) item.Icon = new TextBlock { Text = "✓" };
            // after the menu has closed, so the question gets the keyboard
            item.Click += (_, _) => Dispatcher.UIThread.Post(() => _ = AppState.SwitchSiteAsync(name));
            menu.Items.Add(item);
        }
        if (menu.Items.Count > 0) menu.Items.Add(new Separator());
        var manage = new MenuItem { Header = "Add or manage sites…" };
        manage.Click += (_, _) =>
        {
            AppState.Navigate("sites");
            if ((Application.Current?.ApplicationLifetime as Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime)?.MainWindow is { } main) main.Activate();
        };
        menu.Items.Add(manage);
        menu.ShowAt(SwitchButton);
    }
}
