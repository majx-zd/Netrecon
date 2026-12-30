using System;
using System.IO;
using NetReconDesk.Models;
using SkiaSharp;

namespace NetReconDesk.Services;

/// <summary>Logo and colour of the client report. The logo is copied to %APPDATA%\NetRecon, so the report still has it
/// when the original file is moved or deleted.</summary>
public static class Branding
{
    private const int MaxSide = 1600;

    public static string LogoPath => Path.Combine(AppSettings.Dir, "brand_logo.png");
    public static bool HasLogo => File.Exists(LogoPath);

    /// <summary>Copies a picture as the logo. Returns the error text, or "" when it is saved.</summary>
    public static string SetLogo(string file)
    {
        try
        {
            if (Path.GetExtension(file).Equals(".svg", StringComparison.OrdinalIgnoreCase))
                return "SVG logos can't be read. Export the logo as PNG and pick that file.";
            using var src = SKBitmap.Decode(file);
            if (src is null || src.Width == 0 || src.Height == 0) return "This file is not a picture NetRecon can read. Use PNG or JPG.";
            var f = Math.Min(1f, (float)MaxSide / Math.Max(src.Width, src.Height));
            using var small = f < 1 ? src.Resize(new SKImageInfo(Math.Max(1, (int)(src.Width * f)), Math.Max(1, (int)(src.Height * f))), SKFilterQuality.High) : null;
            using var img = SKImage.FromBitmap(small ?? src);
            using var png = img.Encode(SKEncodedImageFormat.Png, 100);
            Directory.CreateDirectory(AppSettings.Dir);
            File.WriteAllBytes(LogoPath + ".tmp", png.ToArray());
            File.Move(LogoPath + ".tmp", LogoPath, true);
            return "";
        }
        catch (Exception e) { return "Logo not saved: " + e.Message; }
    }

    public static string RemoveLogo()
    {
        try { File.Delete(LogoPath); return ""; }
        catch (Exception e) { return "Logo not removed: " + e.Message; }
    }

    public static SKBitmap? LoadLogo()
    {
        try { return HasLogo ? SKBitmap.Decode(LogoPath) : null; } catch { return null; }
    }

    /// <summary>A light logo on a transparent background can't be seen on white paper.</summary>
    public static bool NeedsDarkBack(SKBitmap b)
    {
        long seen = 0, clear = 0; double light = 0;
        int step = Math.Max(1, Math.Max(b.Width, b.Height) / 160);
        for (int y = 0; y < b.Height; y += step)
            for (int x = 0; x < b.Width; x += step)
            {
                var c = b.GetPixel(x, y);
                if (c.Alpha < 128) { clear++; continue; }
                seen++;
                light += Luminance(c);
            }
        return seen > 0 && clear > seen / 20 && light / seen > 0.75;
    }

    public static bool TryColor(string? hex, out SKColor color)
    {
        color = default;
        var h = (hex ?? "").Trim().TrimStart('#');
        return h.Length == 6 && SKColor.TryParse("#" + h, out color);
    }

    public static SKColor Color(BrandSettings b) => TryColor(b.Color, out var c) ? c : SKColor.Parse(BrandSettings.DefaultColor);

    public static double Luminance(SKColor c)
    {
        static double L(byte v) { var x = v / 255.0; return x <= 0.03928 ? x / 12.92 : Math.Pow((x + 0.055) / 1.055, 2.4); }
        return 0.2126 * L(c.Red) + 0.7152 * L(c.Green) + 0.0722 * L(c.Blue);
    }

    /// <summary>White or near-black, whichever is easier to read on the colour.</summary>
    public static SKColor TextOn(SKColor back) => 1.05 / (Luminance(back) + 0.05) >= 4.5 ? SKColors.White : new SKColor(0x16, 0x1B, 0x22);

    /// <summary>The colour, darkened until it can be read as text on white paper.</summary>
    public static SKColor Ink(SKColor c)
    {
        while (1.05 / (Luminance(c) + 0.05) < 4.5) c = new SKColor((byte)(c.Red * 0.92), (byte)(c.Green * 0.92), (byte)(c.Blue * 0.92));
        return c;
    }
}
