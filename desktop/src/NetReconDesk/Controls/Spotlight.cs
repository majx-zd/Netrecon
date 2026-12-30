using System;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>Scrolls to a control and draws a frame around it for a moment.</summary>
public static class Spotlight
{
    /// <param name="target">x:Name of a control under root, or an item of a list under root.</param>
    public static void Show(Visual root, object target)
    {
        var found = target is string name
            ? root.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name)
            : root.GetVisualDescendants().OfType<ItemsControl>().Where(l => l.IsEffectivelyVisible).Select(l => Row(l, target)).FirstOrDefault(c => c is not null);
        if (found is not null) Show(found);
    }

    private static Control? Row(ItemsControl list, object item)
    {
        var i = list.Items.IndexOf(item);
        if (i < 0) return null;
        list.ScrollIntoView(Math.Min(list.ItemCount - 1, i + 4));   // so it does not end up as the very last row
        list.UpdateLayout();
        list.ScrollIntoView(i);
        list.UpdateLayout();
        return list.ContainerFromIndex(i);
    }

    private static Action? _clear;
    /// <summary>Takes the frame away early: it is drawn above everything, also above the search results.</summary>
    public static void Clear() { _clear?.Invoke(); _clear = null; }

    private static void Show(Control c)
    {
        Clear();
        c.BringIntoView();
        if (AdornerLayer.GetAdornerLayer(c) is not { } layer) return;
        var frame = new Border { BorderBrush = Palette.Brush(Palette.Accent), BorderThickness = new Thickness(2), CornerRadius = new CornerRadius(8), IsHitTestVisible = false };
        AdornerLayer.SetAdornedElement(frame, c);
        layer.Children.Add(frame);
        _clear = () => layer.Children.Remove(frame);
        DispatcherTimer.RunOnce(() => layer.Children.Remove(frame), TimeSpan.FromSeconds(2.2));
    }
}
