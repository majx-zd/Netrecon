using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>Stroke-only vector icon drawn from a 24x24 path (see Styles/Icons.axaml).</summary>
public class LineIcon : Control
{
    public static readonly StyledProperty<Geometry?> DataProperty = AvaloniaProperty.Register<LineIcon, Geometry?>(nameof(Data));
    public static readonly StyledProperty<IBrush?> ForegroundProperty =
        TextElement.ForegroundProperty.AddOwner<LineIcon>();
    public static readonly StyledProperty<double> StrokeThicknessProperty = AvaloniaProperty.Register<LineIcon, double>(nameof(StrokeThickness), 1.8);

    /// <summary>Set = the shape is filled too (favorite star).</summary>
    public static readonly StyledProperty<IBrush?> FillProperty = AvaloniaProperty.Register<LineIcon, IBrush?>(nameof(Fill));

    static LineIcon() => AffectsRender<LineIcon>(DataProperty, FillProperty, ForegroundProperty, StrokeThicknessProperty, ThemeVariantScope.ActualThemeVariantProperty);

    public Geometry? Data { get => GetValue(DataProperty); set => SetValue(DataProperty, value); }
    public IBrush? Foreground { get => GetValue(ForegroundProperty); set => SetValue(ForegroundProperty, value); }
    public IBrush? Fill { get => GetValue(FillProperty); set => SetValue(FillProperty, value); }
    public double StrokeThickness { get => GetValue(StrokeThicknessProperty); set => SetValue(StrokeThicknessProperty, value); }

    protected override Size MeasureOverride(Size availableSize) => new(double.IsNaN(Width) ? 18 : Width, double.IsNaN(Height) ? 18 : Height);

    public override void Render(DrawingContext ctx)
    {
        if (Data is null) return;
        var s = System.Math.Min(Bounds.Width, Bounds.Height) / 24.0;
        if (s <= 0) return;
        var pen = new Pen(Foreground ?? new SolidColorBrush(Palette.Ink), StrokeThickness, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
        using (ctx.PushTransform(Matrix.CreateScale(s, s) * Matrix.CreateTranslation((Bounds.Width - 24 * s) / 2, (Bounds.Height - 24 * s) / 2)))
        {
            ctx.DrawGeometry(Fill, pen, Data);  // thickness is in 24-grid units, scales with the icon
        }
    }
}
