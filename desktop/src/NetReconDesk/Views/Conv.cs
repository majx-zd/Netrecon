using Avalonia.Data.Converters;
using Avalonia.Media;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.Views;

public static class Conv
{
    public static readonly IValueConverter LogBrush = new FuncValueConverter<LogLevel, IBrush>(l => Palette.Brush(Color.Parse(l switch
    {
        LogLevel.Good => "#98C379", LogLevel.Warn => "#E5C07B", LogLevel.Error => "#E06C75", LogLevel.Info => "#61AFEF", _ => "#5C6370",
    })));

    public static readonly IValueConverter BoolToOkBrush = new FuncValueConverter<bool, IBrush>(b => Palette.Brush(b ? Palette.Green : Palette.Yellow));
    public static readonly IValueConverter StopLabel = new FuncValueConverter<bool, string>(b => b ? "Abort now" : "Stop (keeps report)");
    public static readonly IValueConverter SeverityBrush = new FuncValueConverter<string, IBrush>(s => Palette.SeverityBrush(s ?? ""));
    public static readonly IValueConverter TypeBrush = new FuncValueConverter<string, IBrush>(s => Palette.TypeBrush(s ?? ""));
    public static readonly IValueConverter Upper = new FuncValueConverter<string, string>(s => (s ?? "").ToUpperInvariant());
}
