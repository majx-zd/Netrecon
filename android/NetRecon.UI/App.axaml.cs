using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using NetRecon.UI.ViewModels;
using NetRecon.UI.Views;

namespace NetRecon.UI;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is ISingleViewApplicationLifetime single)
            single.MainView = new MainView { DataContext = new MainViewModel() };
        else if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desk)
            desk.MainWindow = new Avalonia.Controls.Window
            {
                Title = "NetRecon (phone preview)", Width = 412, Height = 900,
                Content = new MainView { DataContext = new MainViewModel() },
            };
        base.OnFrameworkInitializationCompleted();
    }
}
