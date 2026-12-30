using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>Horizontal bar (value / max) for small breakdown charts.</summary>
public class HBar : Control
{
    public static readonly StyledProperty<double> ValueProperty = AvaloniaProperty.Register<HBar, double>(nameof(Value));
    public static readonly StyledProperty<double> MaximumProperty = AvaloniaProperty.Register<HBar, double>(nameof(Maximum), 1);
    public static readonly StyledProperty<IBrush?> FillProperty = AvaloniaProperty.Register<HBar, IBrush?>(nameof(Fill));

    static HBar() => AffectsRender<HBar>(ValueProperty, MaximumProperty, FillProperty, ThemeVariantScope.ActualThemeVariantProperty);

    public double Value { get => GetValue(ValueProperty); set => SetValue(ValueProperty, value); }
    public double Maximum { get => GetValue(MaximumProperty); set => SetValue(MaximumProperty, value); }
    public IBrush? Fill { get => GetValue(FillProperty); set => SetValue(FillProperty, value); }

    protected override Size MeasureOverride(Size availableSize) => new(0, double.IsNaN(Height) ? 8 : Height);

    public override void Render(DrawingContext ctx)
    {
        var h = Bounds.Height;
        var r = h / 2;
        ctx.DrawRectangle(new SolidColorBrush(Palette.Track), null, new Rect(0, 0, Bounds.Width, h), r, r);
        var w = Maximum <= 0 ? 0 : Math.Clamp(Value / Maximum, 0, 1) * Bounds.Width;
        if (w > 0) ctx.DrawRectangle(Fill ?? Brushes.Orange, null, new Rect(0, 0, Math.Max(w, h), h), r, r);
    }
}
