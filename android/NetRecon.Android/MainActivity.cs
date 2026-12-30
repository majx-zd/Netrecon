using Android.App;
using Android.Content.PM;
using Android.OS;
using Avalonia;
using Avalonia.Android;
using NetRecon.UI;
using NetRecon.UI.Services;

namespace NetRecon.Android;

[Activity(Label = "NetRecon", Theme = "@style/NetReconTheme", Icon = "@drawable/icon", MainLauncher = true,
    LaunchMode = LaunchMode.SingleTask, WindowSoftInputMode = global::Android.Views.SoftInput.AdjustResize,
    ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.UiMode | ConfigChanges.ScreenLayout
                           | ConfigChanges.SmallestScreenSize | ConfigChanges.Density | ConfigChanges.KeyboardHidden)]
public class MainActivity : AvaloniaMainActivity<App>
{
    private static AndroidPlatform? _platform;

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        // the process can outlive the activity (monitoring keeps it alive): initialise once, then just re-attach
        if (_platform is null) { _platform = new AndroidPlatform(this); AppState.Init(_platform); }
        else _platform.Attach(this);
        base.OnCreate(savedInstanceState);
    }

    protected override AppBuilder CustomizeAppBuilder(AppBuilder builder) => base.CustomizeAppBuilder(builder).WithInterFont();

    protected override void OnResume()
    {
        base.OnResume();
        AppState.RaiseNetworkChanged();
    }

    public override void OnRequestPermissionsResult(int requestCode, string[] permissions, Permission[] grantResults)
    {
        base.OnRequestPermissionsResult(requestCode, permissions, grantResults);
        AppState.RaiseNetworkChanged();
    }
}
