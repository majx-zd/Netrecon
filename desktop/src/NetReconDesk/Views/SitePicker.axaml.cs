using System;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using NetReconDesk.Services;

namespace NetReconDesk.Views;

/// <summary>Site list next to the scan buttons. It shows and sets the app's current site, so a scan always goes to the site on screen.</summary>
public partial class SitePicker : UserControl
{
    private bool _filling;

    public SitePicker()
    {
        InitializeComponent();
        Box.SelectionChanged += (_, _) => { if (!_filling && Box.SelectedItem is string s) Dispatcher.UIThread.Post(() => Switch(s)); };
        Box.DropDownOpened += (_, _) => Fill();
        NewName.KeyDown += (_, e) => { if (e.Key == Key.Enter) { e.Handled = true; OnAdd(null, e); } };
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        AppState.CurrentSiteChanged += OnSiteChanged;
        Fill();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        AppState.CurrentSiteChanged -= OnSiteChanged;
        base.OnDetachedFromVisualTree(e);
    }

    private void OnSiteChanged(string site) => Dispatcher.UIThread.Post(Fill);

    private void Fill()
    {
        var names = AppState.Sites.SiteNames().ToList();
        var cur = AppState.CurrentSite;
        if (cur.Length > 0 && !names.Any(n => AppState.SameSite(n, cur))) names.Add(cur);
        _filling = true;
        if (Box.ItemsSource is not System.Collections.Generic.List<string> old || !old.SequenceEqual(names)) Box.ItemsSource = names;
        Box.SelectedItem = names.FirstOrDefault(n => AppState.SameSite(n, cur));
        _filling = false;
    }

    private async void Switch(string site)
    {
        if (!await AppState.SwitchSiteAsync(site)) Fill();   // stayed: show the open site again
    }

    private async void OnAdd(object? sender, RoutedEventArgs e)
    {
        var name = (NewName.Text ?? "").Trim();
        if (name.Length == 0) return;
        AddButton.Flyout?.Hide();
        if (await AppState.SwitchSiteAsync(AppState.Sites.SiteNames().FirstOrDefault(n => AppState.SameSite(n, name)) ?? name)) NewName.Text = "";
        Fill();
    }
}
