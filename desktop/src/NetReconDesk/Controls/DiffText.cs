using System;
using System.Collections.Generic;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>A config line whose changed parts have their own background. The text can be selected and copied.</summary>
public class DiffText : SelectableTextBlock
{
    public static readonly StyledProperty<IReadOnlyList<DiffSegment>?> SegmentsProperty = AvaloniaProperty.Register<DiffText, IReadOnlyList<DiffSegment>?>(nameof(Segments));
    /// <summary>The older side: its changed parts are red instead of green.</summary>
    public static readonly StyledProperty<bool> IsOldProperty = AvaloniaProperty.Register<DiffText, bool>(nameof(IsOld));
    private static readonly IBrush OldHot = new SolidColorBrush(Color.Parse("#80EF5350")), NewHot = new SolidColorBrush(Color.Parse("#7081C784"));

    public IReadOnlyList<DiffSegment>? Segments { get => GetValue(SegmentsProperty); set => SetValue(SegmentsProperty, value); }
    public bool IsOld { get => GetValue(IsOldProperty); set => SetValue(IsOldProperty, value); }

    protected override Type StyleKeyOverride => typeof(SelectableTextBlock);

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property != SegmentsProperty && change.Property != IsOldProperty) return;
        var inlines = new InlineCollection();
        foreach (var s in Segments ?? Array.Empty<DiffSegment>()) inlines.Add(s.Hot ? new Run(s.Text) { Background = IsOld ? OldHot : NewHot } : new Run(s.Text));
        Inlines = inlines;
    }
}
