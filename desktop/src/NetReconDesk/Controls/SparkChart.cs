using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace NetReconDesk.Controls;

/// <summary>Tiny line chart with a soft fill, used for score history per site.</summary>
public class SparkChart : Control
{
    public static readonly StyledProperty<IList<double>?> ValuesProperty = AvaloniaProperty.Register<SparkChart, IList<double>?>(nameof(Values));
    public static readonly StyledProperty<Color> LineColorProperty = AvaloniaProperty.Register<SparkChart, Color>(nameof(LineColor), Color.Parse("#4FC3F7"));
    public static readonly StyledProperty<double> MinValueProperty = AvaloniaProperty.Register<SparkChart, double>(nameof(MinValue), double.NaN);
    public static readonly StyledProperty<double> MaxValueProperty = AvaloniaProperty.Register<SparkChart, double>(nameof(MaxValue), double.NaN);

    static SparkChart() => AffectsRender<SparkChart>(ValuesProperty, LineColorProperty, MinValueProperty, MaxValueProperty);

    public IList<double>? Values { get => GetValue(ValuesProperty); set => SetValue(ValuesProperty, value); }
    public Color LineColor { get => GetValue(LineColorProperty); set => SetValue(LineColorProperty, value); }
    public double MinValue { get => GetValue(MinValueProperty); set => SetValue(MinValueProperty, value); }
    public double MaxValue { get => GetValue(MaxValueProperty); set => SetValue(MaxValueProperty, value); }

    public override void Render(DrawingContext ctx)
    {
        var v = Values;
        double w = Bounds.Width, h = Bounds.Height;
        if (v is null || v.Count == 0 || w <= 0 || h <= 0) return;
        double min = double.IsNaN(MinValue) ? v.Min() : MinValue, max = double.IsNaN(MaxValue) ? v.Max() : MaxValue;
        if (max - min < 1e-9) { max += 1; min -= 1; }
        var pts = new List<Point>();
        for (int i = 0; i < v.Count; i++)
        {
            double x = v.Count == 1 ? w / 2 : i * (w - 4) / (v.Count - 1) + 2;
            double y = h - 3 - (v[i] - min) / (max - min) * (h - 6);
            pts.Add(new Point(x, y));
        }
        var line = new StreamGeometry();
        using (var g = line.Open())
        {
            g.BeginFigure(pts[0], false);
            foreach (var p in pts.Skip(1)) g.LineTo(p);
            g.EndFigure(false);
        }
        var fill = new StreamGeometry();
        using (var g = fill.Open())
        {
            g.BeginFigure(new Point(pts[0].X, h), true);
            foreach (var p in pts) g.LineTo(p);
            g.LineTo(new Point(pts[^1].X, h));
            g.EndFigure(true);
        }
        var grad = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
            EndPoint = new RelativePoint(0, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(Color.FromArgb(90, LineColor.R, LineColor.G, LineColor.B), 0), new GradientStop(Color.FromArgb(0, LineColor.R, LineColor.G, LineColor.B), 1) }
        };
        ctx.DrawGeometry(grad, null, fill);
        ctx.DrawGeometry(null, new Pen(new SolidColorBrush(LineColor), 2, lineJoin: PenLineJoin.Round), line);
        foreach (var p in pts.Count <= 12 ? pts : new List<Point> { pts[^1] })
            ctx.DrawEllipse(new SolidColorBrush(LineColor), null, p, 2.6, 2.6);
    }
}
