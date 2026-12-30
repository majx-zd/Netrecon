using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public partial class SettingsViewModel : ViewModelBase
{
    [ObservableProperty] private string _dataFolder = AppState.Settings.DataFolder;
    [ObservableProperty] private string _enginePath = AppState.Settings.EnginePath;
    [ObservableProperty] private bool _csvSemicolon = AppState.Settings.CsvSemicolon;
    [ObservableProperty] private bool _noNpcap = AppState.Settings.NoNpcap;
    [ObservableProperty] private decimal _identifyListen = AppState.Settings.IdentifyListenSeconds;
    [ObservableProperty] private string _sshUser = AppState.Settings.SshUser;
    [ObservableProperty] private decimal _sshPort = AppState.Settings.SshPort;
    [ObservableProperty] private string _engineInfo = "";
    [ObservableProperty] private string _npcapInfo = "";
    [ObservableProperty] private bool _npcapInstalled;
    [ObservableProperty] private string _ouiInfo = "";
    [ObservableProperty] private string _output = "";
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private string _adminInfo = "";

    // Look: index into Dark / Light / Same as Windows
    private static readonly string[] ThemeModes = { "dark", "light", "system" };
    public string[] ThemeNames { get; } = { "Dark", "Light", "Same as Windows" };
    public int ThemeIndex
    {
        get => Array.IndexOf(ThemeModes, ThemeService.Mode);
        set { if (value >= 0 && value < ThemeModes.Length) ThemeService.Set(ThemeModes[value]); }
    }

    public SettingsViewModel() => ThemeService.Changed += () => OnPropertyChanged(nameof(ThemeIndex));

    public string AppVersion => "NetRecon " + (Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "");

    public MailSettingsViewModel Mail { get; } = new();
    public BrandSettingsViewModel Brand { get; } = new();

    public Func<Task<string?>>? PickFolder { get; set; }
    public Func<Task<string?>>? PickFile { get; set; }

    public override void OnActivated() => RefreshInfo();

    private void RefreshInfo()
    {
        var exe = AppState.Engine.ResolveEnginePath();
        EngineInfo = exe is null ? "netrecon.exe not found" : $"{AppState.Engine.EngineSource}: {exe}";
        NpcapInstalled = EngineService.NpcapInstalled;
        NpcapInfo = NpcapInstalled
            ? "Npcap is installed. LLDP/CDP, VLAN tags, STP, DHCP discover and passive capture are available."
            : "Npcap is not installed. Without it you still get ARP/ICMP/TCP/SNMP discovery, but no switch-port identify, VLANs or rogue-DHCP check.";
        var oui = exe is null ? null : Path.Combine(Path.GetDirectoryName(exe)!, "oui.txt");
        OuiInfo = oui is not null && File.Exists(oui)
            ? $"IEEE list from {File.GetLastWriteTime(oui):dd.MM.yyyy} ({new FileInfo(oui).Length / 1024} KB)"
            : "Using the vendor list built into the app. Update to get the current IEEE list.";
        AdminInfo = IsAdmin() ? "Running as Administrator (link-flap blink available)." : "Running as a normal user. Link-flap blink needs “Run as administrator”.";
    }

    private static bool IsAdmin()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    partial void OnCsvSemicolonChanged(bool value) { AppState.Settings.CsvSemicolon = value; AppState.Settings.Save(); }
    partial void OnNoNpcapChanged(bool value) { AppState.Settings.NoNpcap = value; AppState.Settings.Save(); }
    partial void OnIdentifyListenChanged(decimal value) { AppState.Settings.IdentifyListenSeconds = (int)value; AppState.Settings.Save(); }
    partial void OnSshUserChanged(string value) { AppState.Settings.SshUser = (value ?? "").Trim(); AppState.Settings.Save(); }
    partial void OnSshPortChanged(decimal value) { AppState.Settings.SshPort = Math.Clamp((int)value, 1, 65535); AppState.Settings.Save(); }

    [RelayCommand]
    private async Task BrowseDataFolderAsync()
    {
        if (PickFolder is null) return;
        var f = await PickFolder();
        if (string.IsNullOrEmpty(f)) return;
        DataFolder = f;
        AppState.Settings.DataFolder = f;
        AppState.Settings.Save();
    }

    [RelayCommand]
    private async Task BrowseEngineAsync()
    {
        if (PickFile is null) return;
        var f = await PickFile();
        if (string.IsNullOrEmpty(f)) return;
        EnginePath = f;
        AppState.Settings.EnginePath = f;
        AppState.Settings.Save();
        RefreshInfo();
    }

    [RelayCommand]
    private void UseBuiltInEngine()
    {
        EnginePath = "";
        AppState.Settings.EnginePath = "";
        AppState.Settings.Save();
        RefreshInfo();
    }

    [RelayCommand]
    private async Task UpdateOuiAsync()
    {
        Busy = true;
        Output = "Downloading the IEEE vendor list…";
        try
        {
            var (code, outp) = await AppState.Engine.RunToEndAsync(new[] { "--update-oui" });
            Output = (code == 0 ? "Vendor list updated.\n" : $"Update failed (exit {code}).\n") + outp.Trim();
        }
        catch (Exception e) { Output = e.Message; }
        finally { Busy = false; RefreshInfo(); }
    }

    [RelayCommand]
    private async Task ListAdaptersAsync()
    {
        Busy = true;
        try { Output = (await AppState.Engine.RunToEndAsync(new[] { "--list-ifaces" })).output.Trim(); }
        catch (Exception e) { Output = e.Message; }
        finally { Busy = false; }
    }

    [RelayCommand]
    private async Task EngineHelpAsync()
    {
        Busy = true;
        try { Output = (await AppState.Engine.RunToEndAsync(new[] { "--help" })).output.Trim(); }
        catch (Exception e) { Output = e.Message; }
        finally { Busy = false; }
    }

    [RelayCommand] private void InstallNpcap() => OpenPath("https://npcap.com/#download");
    [RelayCommand] private void OpenDataFolder() { Directory.CreateDirectory(DataFolder); OpenPath(DataFolder); }
    [RelayCommand] private void OpenEngineFolder() { var e = AppState.Engine.ResolveEnginePath(); if (e is not null) OpenPath(Path.GetDirectoryName(e)!); }

    [RelayCommand]
    private void RestartAsAdmin()
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (exe is null) return;
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" });
            (Avalonia.Application.Current?.ApplicationLifetime as Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime)?.Shutdown();
        }
        catch (Exception e) { Output = "Elevation cancelled: " + e.Message; }
    }
}
