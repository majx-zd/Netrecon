using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>Text with the searched words in bold accent colour.</summary>
public class HitText : TextBlock
{
    public static readonly StyledProperty<string?> SourceProperty = AvaloniaProperty.Register<HitText, string?>(nameof(Source));
    public static readonly StyledProperty<IReadOnlyList<string>?> WordsProperty = AvaloniaProperty.Register<HitText, IReadOnlyList<string>?>(nameof(Words));

    public string? Source { get => GetValue(SourceProperty); set => SetValue(SourceProperty, value); }
    public IReadOnlyList<string>? Words { get => GetValue(WordsProperty); set => SetValue(WordsProperty, value); }

    protected override Type StyleKeyOverride => typeof(TextBlock);

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property != SourceProperty && change.Property != WordsProperty) return;
        var text = Source ?? "";
        var folded = SearchText.Fold(text);
        var hot = new bool[text.Length];
        foreach (var w in (Words ?? Array.Empty<string>()).Where(w => w.Length > 0))
            for (int i = folded.IndexOf(w, StringComparison.Ordinal); i >= 0; i = folded.IndexOf(w, i + w.Length, StringComparison.Ordinal))
                Array.Fill(hot, true, i, w.Length);
        var inlines = new InlineCollection();
        for (int i = 0; i < text.Length;)
        {
            int e = i + 1;
            while (e < text.Length && hot[e] == hot[i]) e++;
            inlines.Add(hot[i] ? new Run(text[i..e]) { FontWeight = FontWeight.Bold, Foreground = Palette.Brush(Palette.Accent) } : new Run(text[i..e]));
            i = e;
        }
        Inlines = inlines;
    }
}
