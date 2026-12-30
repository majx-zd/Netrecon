using Avalonia.Controls.ApplicationLifetimes;

namespace NetReconDesk.Services;

public static class Clip
{
    public static void Set(string? text)
    {
        if (string.IsNullOrEmpty(text)) return;
        var w = (Avalonia.Application.Current?.ApplicationLifetime as IClassicDesktopStyleApplicationLifetime)?.MainWindow;
        _ = w?.Clipboard?.SetTextAsync(text);
    }
}
