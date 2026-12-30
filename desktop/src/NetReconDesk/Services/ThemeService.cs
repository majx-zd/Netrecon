using System;
using Avalonia;
using Avalonia.Styling;
using NetReconDesk.Models;

namespace NetReconDesk.Services;

/// <summary>Light / dark look of the whole app. The choice is saved as Settings.Theme: "dark", "light" or "system".</summary>
public static class ThemeService
{
    /// <summary>The saved choice or the shown theme changed (also when Windows switches while "system" is chosen).</summary>
    public static event Action? Changed;

    public static string Mode => AppState.Settings.Theme is "light" or "system" ? AppState.Settings.Theme : "dark";
    public static bool IsLight => Palette.IsLight;

    /// <summary>Call once at start, after the settings are loaded and before the first window.</summary>
    public static void Init(Application app)
    {
        app.ActualThemeVariantChanged += (_, _) => Sync(app);
        Apply(app);
    }

    public static void Set(string mode)
    {
        if (mode == Mode) return;
        AppState.Settings.Theme = mode;
        AppState.Settings.Save();
        if (Application.Current is { } app) Apply(app);
    }

    /// <summary>Top bar button: the other one of light and dark.</summary>
    public static void Toggle() => Set(IsLight ? "dark" : "light");

    private static void Apply(Application app)
    {
        app.RequestedThemeVariant = Mode switch { "light" => ThemeVariant.Light, "system" => ThemeVariant.Default, _ => ThemeVariant.Dark };
        Sync(app);
    }

    private static void Sync(Application app)
    {
        Palette.Use(app.ActualThemeVariant == ThemeVariant.Light);
        Changed?.Invoke();
    }
}
