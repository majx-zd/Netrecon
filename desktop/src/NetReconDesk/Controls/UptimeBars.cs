using System;
using System.Globalization;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>One bar per day: green from the bottom = online, red on top = offline, short grey stub = no scan. Hover names the day.</summary>
public class UptimeBars : Control
{
    public static readonly StyledProperty<UptimeInfo?> InfoProperty = AvaloniaProperty.Register<UptimeBars, UptimeInfo?>(nameof(Info));
    public static readonly StyledProperty<int> DaysProperty = AvaloniaProperty.Register<UptimeBars, int>(nameof(Days), 7);
    static UptimeBars() => AffectsRender<UptimeBars>(InfoProperty, DaysProperty, ThemeVariantScope.ActualThemeVariantProperty);

    public UptimeInfo? Info { get => GetValue(InfoProperty); set => SetValue(InfoProperty, value); }
    public int Days { get => GetValue(DaysProperty); set => SetValue(DaysProperty, value); }

    private const double Foot = 17;
    private int _hover = -1;

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var i = Math.Clamp((int)(e.GetPosition(this).X / Bounds.Width * Days), 0, Days - 1);
        if (i == _hover) return;
        _hover = i;
        InvalidateVisual();
    }
    protected override void OnPointerExited(PointerEventArgs e) { base.OnPointerExited(e); _hover = -1; InvalidateVisual(); }

    public override void Render(DrawingContext ctx)
    {
        double w = Bounds.Width, h = Bounds.Height - Foot;
        if (Info is not { } u || w < 40 || h < 8) return;
        ctx.DrawRectangle(Brushes.Transparent, null, new Rect(Bounds.Size));     // the whole area takes the mouse
        var days = u.Days.TakeLast(Days).ToList();
        IBrush up = new SolidColorBrush(Palette.Green), down = new SolidColorBrush(Palette.Red), none = new SolidColorBrush(Palette.Line);
        double step = w / days.Count, gap = step > 8 ? 2 : 1;
        for (var i = 0; i < days.Count; i++)
        {
            var d = days[i];
            double x = i * step, bw = step - gap;
            if (_hover == i) ctx.DrawRectangle(new SolidColorBrush(Palette.Hover, 0.14), null, new Rect(x - gap / 2, 0, step, h));
            if (d.Known <= 0) { ctx.DrawRectangle(none, null, new Rect(x, h - 3, bw, 3)); continue; }
            var off = h * (1 - d.Up / d.Known);
            if (off > 0) off = Math.Max(3, off);                                 // a short outage stays visible
            if (off > 0) ctx.DrawRectangle(down, null, new Rect(x, 0, bw, off));
            var from = off > 0 ? off + 1 : 0;
            if (d.Up > 0 && h > from) ctx.DrawRectangle(up, null, new Rect(x, from, bw, h - from));
        }

        var ink = new SolidColorBrush(Palette.Muted);
        FormattedText T(string s, IBrush b) => new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, Typeface.Default, 11, b);
        if (_hover >= 0 && _hover < days.Count)
        {
            var d = days[_hover];
            var t = T($"{d.Date:dd.MM.yyyy}: " + (d.Known <= 0 ? "no scan near this day"
                : $"{UptimeTracker.Percent(100 * d.Up / d.Known)} online, {(d.Scans == 1 ? "1 scan" : d.Scans + " scans")}" + (d.Drops > 0 ? $", went offline {d.Drops}×" : "")), new SolidColorBrush(Palette.Ink));
            ctx.DrawText(t, new Point(Math.Clamp((_hover + 0.5) * step - t.Width / 2, 0, Math.Max(0, w - t.Width)), h + 3));
            return;
        }
        ctx.DrawText(T($"{days[0].Date:dd.MM.}", ink), new Point(0, h + 3));
        var mid = T("green online, red offline, grey no scan", ink);
        ctx.DrawText(mid, new Point((w - mid.Width) / 2, h + 3));
        var end = T("today", ink);
        ctx.DrawText(end, new Point(w - end.Width, h + 3));
    }
}
