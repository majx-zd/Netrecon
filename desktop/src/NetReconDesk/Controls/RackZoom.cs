using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Media;
using Avalonia.VisualTree;

namespace NetReconDesk.Controls;

/// <summary>
/// Sits between the scroll viewer and the rack. Normally the racks keep a readable width and the view scrolls sideways when they don't
/// all fit. With <see cref="Fit"/> on, the racks are resized until all of them, from the first unit to the last, fit in the visible area.
/// </summary>
public sealed class RackZoom : Decorator
{
    public static readonly StyledProperty<bool> FitProperty = AvaloniaProperty.Register<RackZoom, bool>(nameof(Fit));
    public bool Fit { get => GetValue(FitProperty); set => SetValue(FitProperty, value); }

    /// <summary>Below this the text can't be read any more: scroll instead.</summary>
    public const double MinScale = 0.6;
    private const double Bar = 18;   // room for a scroll bar, always kept free: a bar that comes and goes would change the size it depends on

    private ScrollViewer? _scroll;
    private double _scale = 1;
    public double Scale => _scale;

    static RackZoom() => AffectsMeasure<RackZoom>(FitProperty);

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property != ChildProperty) return;
        if (change.OldValue is RackCanvas a) a.PropertyChanged -= OnRackChanged;
        if (change.NewValue is RackCanvas b) b.PropertyChanged += OnRackChanged;
    }

    /// <summary>More, fewer or taller racks need another scale.</summary>
    private void OnRackChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == RackCanvas.RackNamesProperty || e.Property == RackCanvas.UnitsProperty) InvalidateMeasure();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _scroll = this.FindAncestorOfType<ScrollViewer>();
        if (_scroll is not null) _scroll.SizeChanged += OnScrollSize;
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        if (_scroll is not null) _scroll.SizeChanged -= OnScrollSize;
        _scroll = null;
        base.OnDetachedFromVisualTree(e);
    }

    private void OnScrollSize(object? sender, SizeChangedEventArgs e) => InvalidateMeasure();

    protected override Size MeasureOverride(Size availableSize)
    {
        if (Child is not RackCanvas rack) return base.MeasureOverride(availableSize);
        // the visible area comes from the scroll viewer's own size, which does not change when a scroll bar comes or goes
        double vw = _scroll is { Bounds.Width: > 0 } s ? s.Bounds.Width : double.IsInfinity(availableSize.Width) ? 900 : availableSize.Width;
        double vh = _scroll is { Bounds.Height: > 0 } s2 ? s2.Bounds.Height : double.IsInfinity(availableSize.Height) ? 0 : availableSize.Height;
        vw = Math.Max(1, vw - Bar);
        vh = Math.Max(0, vh - Bar);
        _scale = 1;
        if (Fit && vh > 60)
        {
            double sw = vw / rack.MinWidthAll, sh = vh / rack.MinHeightAll;
            _scale = Math.Min(1, Math.Min(sw, sh));
            if (_scale < MinScale)
            {
                // too much for one screen: fit the one direction that can still be read
                _scale = Math.Clamp(Math.Max(sw, sh), MinScale, 1);
            }
            rack.FitHeight = vh / _scale;
        }
        else rack.FitHeight = 0;
        rack.Measure(new Size(Math.Max(rack.MinWidthAll, vw / _scale), double.PositiveInfinity));
        return new Size(Math.Floor(rack.DesiredSize.Width * _scale), Math.Floor(rack.DesiredSize.Height * _scale));
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        if (Child is not RackCanvas rack) return base.ArrangeOverride(finalSize);
        rack.RenderTransformOrigin = RelativePoint.TopLeft;
        rack.RenderTransform = _scale == 1 ? null : new ScaleTransform(_scale, _scale);
        rack.Arrange(new Rect(0, 0, rack.DesiredSize.Width, rack.DesiredSize.Height));
        return finalSize;
    }
}
