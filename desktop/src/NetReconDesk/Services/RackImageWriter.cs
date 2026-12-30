using System;
using System.IO;
using System.Xml.Linq;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Skia.Helpers;
using NetReconDesk.Controls;
using SkiaSharp;

namespace NetReconDesk.Services;

/// <summary>Turns a laid-out rack canvas into a PNG (2x pixels) or an SVG. Both come from RackCanvas.Render, so they match the screen.</summary>
public static class RackImageWriter
{
    /// <summary>2x, less for a very wide row of racks (a picture can't be wider than about 16,000 pixels).</summary>
    private static double ScaleOf(RackCanvas rc) => Math.Min(2, 16000 / Math.Max(1, rc.Bounds.Width));

    public static PixelSize PixelSizeOf(RackCanvas rc) =>
        new((int)Math.Ceiling(rc.Bounds.Width * ScaleOf(rc)), (int)Math.Ceiling(rc.Bounds.Height * ScaleOf(rc)));

    public static byte[] Png(RackCanvas rc)
    {
        using var bmp = new RenderTargetBitmap(PixelSizeOf(rc), new Vector(96 * ScaleOf(rc), 96 * ScaleOf(rc)));
        bmp.Render(rc);
        using var ms = new MemoryStream();
        bmp.Save(ms);
        return ms.ToArray();
    }

    public static byte[] Svg(RackCanvas rc)
    {
        float w = (float)Math.Ceiling(rc.Bounds.Width), h = (float)Math.Ceiling(rc.Bounds.Height);
        using var ms = new MemoryStream();
        using (var canvas = SKSvgCanvas.Create(SKRect.Create(w, h), ms))
            DrawingContextHelper.RenderAsync(canvas, rc, new Rect(0, 0, w, h), new Vector(96, 96)).GetAwaiter().GetResult();
        ms.Position = 0;
        var doc = XDocument.Load(ms);
        // Skia writes only width and height; the viewBox makes the picture scale in browsers and documents
        doc.Root!.SetAttributeValue("viewBox", FormattableString.Invariant($"0 0 {w} {h}"));
        using var res = new MemoryStream();
        using (var tw = new StreamWriter(res, leaveOpen: true)) doc.Save(tw, SaveOptions.DisableFormatting);   // UTF-8 without a byte order mark
        return res.ToArray();
    }
}
