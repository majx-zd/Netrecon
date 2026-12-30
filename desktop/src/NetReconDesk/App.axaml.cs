using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using NetReconDesk.Services;
using NetReconDesk.ViewModels;
using NetReconDesk.Views;

namespace NetReconDesk;

public partial class App : Application
{
    public override void Initialize()
    {
        // Scroll bars always visible (Fluent hides them until the mouse is over them, so pages
        // and lists looked like they could not scroll). Default applies to every control that
        // template-binds ScrollViewer.AllowAutoHide (ScrollViewer, ListBox/ItemsControl/ComboBox, TextBox).
        ScrollViewer.AllowAutoHideProperty.OverrideDefaultValue<ScrollViewer>(false);
        ScrollViewer.AllowAutoHideProperty.OverrideDefaultValue<ItemsControl>(false);
        ScrollViewer.AllowAutoHideProperty.OverrideDefaultValue<TextBox>(false);
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            AppState.Init();
            ThemeService.Init(this);
            var vm = new MainWindowViewModel();
            desktop.MainWindow = new MainWindow { DataContext = vm };
            desktop.ShutdownRequested += (_, _) => AppState.Shutdown();
        }
        base.OnFrameworkInitializationCompleted();
    }
}
