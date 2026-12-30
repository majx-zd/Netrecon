using System;
using System.IO;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

/// <summary>Settings page, "Company details": who the client report is from. Every change is saved at once.</summary>
public partial class BrandSettingsViewModel : ViewModelBase
{
    private static BrandSettings B => AppState.Settings.Brand;

    [ObservableProperty] private string _company = B.Company;
    [ObservableProperty] private string _contact = B.Contact;
    [ObservableProperty] private string _email = B.Email;
    [ObservableProperty] private string _phone = B.Phone;
    [ObservableProperty] private string _website = B.Website;
    [ObservableProperty] private string _address = B.Address;
    [ObservableProperty] private string _color = B.Color;
    [ObservableProperty] private IBrush _colorBrush = Brushes.Transparent;
    [ObservableProperty] private bool _colorOk = true;
    [ObservableProperty] private Bitmap? _logo;
    [ObservableProperty] private bool _hasLogo;
    [ObservableProperty] private IBrush _logoBack = Brushes.White;
    [ObservableProperty] private string _status = "";

    /// <summary>Colours to pick from, besides typing one.</summary>
    public string[] Presets { get; } = { "#1F4E79", "#00695C", "#2E7D32", "#8E2430", "#5E3A87", "#C2410C", "#37414F" };

    /// <summary>Set by the view: file dialog.</summary>
    public Func<Task<string?>>? PickLogo { get; set; }

    public BrandSettingsViewModel()
    {
        ShowColor();
        ShowLogo();
    }

    partial void OnCompanyChanged(string value) => Store(() => B.Company = T(value));
    partial void OnContactChanged(string value) => Store(() => B.Contact = T(value));
    partial void OnEmailChanged(string value) => Store(() => B.Email = T(value));
    partial void OnPhoneChanged(string value) => Store(() => B.Phone = T(value));
    partial void OnWebsiteChanged(string value) => Store(() => B.Website = T(value));
    partial void OnAddressChanged(string value) => Store(() => B.Address = T(value));
    partial void OnColorChanged(string value)
    {
        ColorOk = Branding.TryColor(value, out _);
        if (!ColorOk) return;            // keeps the last good one while typing
        Store(() => B.Color = "#" + T(value).TrimStart('#').ToUpperInvariant());
        ShowColor();
    }

    private static string T(string? s) => (s ?? "").Trim();
    private static void Store(Action set) { set(); AppState.Settings.Save(); }

    private void ShowColor()
    {
        var c = Branding.Color(B);
        ColorBrush = new SolidColorBrush(Avalonia.Media.Color.FromRgb(c.Red, c.Green, c.Blue));
        ShowLogoBack();
    }

    private void ShowLogo()
    {
        var old = Logo;
        Logo = null;
        try
        {
            if (Branding.HasLogo) { using var s = new MemoryStream(File.ReadAllBytes(Branding.LogoPath)); Logo = new Bitmap(s); }
        }
        catch (Exception e) { Status = "The saved logo can't be read: " + e.Message; }
        old?.Dispose();
        HasLogo = Logo is not null;
        ShowLogoBack();
    }

    /// <summary>The preview shows the logo on the background it gets in the report.</summary>
    private void ShowLogoBack()
    {
        using var b = Branding.LoadLogo();
        var c = Branding.Color(B);
        LogoBack = b is null || !Branding.NeedsDarkBack(b) ? Brushes.White
            : Branding.TextOn(c) == SkiaSharp.SKColors.White ? ColorBrush : Brushes.Black;
    }

    [RelayCommand] private void UseColor(string hex) => Color = hex;

    [RelayCommand]
    private async Task ChooseLogoAsync()
    {
        if (PickLogo is null || await PickLogo() is not { Length: > 0 } file) return;
        SetLogo(file);
    }

    public void SetLogo(string file)
    {
        Status = Branding.SetLogo(file);
        ShowLogo();
    }

    [RelayCommand]
    private void RemoveLogo()
    {
        Status = Branding.RemoveLogo();
        ShowLogo();
    }
}
