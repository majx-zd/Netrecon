using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed class WifiNetworkVm
{
    public WifiNetworkVm(WifiNetwork n) { N = n; }
    public WifiNetwork N { get; }
    public string Name => N.Hidden ? "(hidden network)" : N.Ssid;
    public string Security => N.Auth.Length > 0 ? N.Auth + (N.Encryption.Length > 0 && !N.Auth.Contains(N.Encryption, StringComparison.OrdinalIgnoreCase) ? "  ·  " + N.Encryption : "") : "Open";
    public double Signal => N.BestSignal / 100.0;
    public string SignalText => N.BestSignal + "%";
    public string Meta => string.Join("   ·   ", new[] { N.Band, N.Channels.Length > 0 ? "ch " + N.Channels : "", N.Radio, N.Bss.Count > 1 ? N.Bss.Count + " APs" : "" }.Where(s => s.Length > 0));
    public IBrush SecBrush => Palette.Brush(Palette.Wifi(N.SecurityClass));
    public IBrush SignalBrush => Palette.Brush(N.BestSignal >= 66 ? Palette.Green : N.BestSignal >= 40 ? Palette.Yellow : Palette.Red);
    public string Tag => N.SecurityClass switch { "open" => "OPEN", "weak" => "WEAK", "strong" => "WPA3", _ => "WPA2" };
}

public partial class WifiViewModel : ViewModelBase
{
    public ObservableCollection<WifiNetworkVm> Networks { get; } = new();
    [ObservableProperty] private bool _hasAdapter = true;
    [ObservableProperty] private bool _scanning;
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private string _ifaceText = "";
    [ObservableProperty] private string _countText = "";
    [ObservableProperty] private bool _scannedOnce;

    public override async void OnActivated()
    {
        if (!ScannedOnce && !Scanning) await ScanAsync();
    }

    [RelayCommand]
    private async Task ScanAsync()
    {
        if (Scanning) return;
        Scanning = true;
        Note = "";
        try
        {
            var iface = await WifiService.GetInterfaceAsync();
            HasAdapter = iface.Present;
            if (!iface.Present)
            {
                Networks.Clear();
                IfaceText = "";
                Note = iface.Note;
                return;
            }
            IfaceText = (iface.Name.Length > 0 ? iface.Name + "  ·  " : "") +
                        (iface.Ssid.Length > 0 ? $"connected to {iface.Ssid}" + (iface.Signal > 0 ? $" ({iface.Signal}%)" : "") : "not connected") +
                        (iface.Radio.Length > 0 ? "  ·  " + iface.Radio : "") + (iface.Channel > 0 ? $"  ·  ch {iface.Channel}" : "");
            var nets = await WifiService.ScanAsync();
            Networks.Clear();
            foreach (var n in nets) Networks.Add(new WifiNetworkVm(n));
            ScannedOnce = true;
            int aps = nets.Sum(n => Math.Max(1, n.Bss.Count));
            CountText = $"{nets.Count} networks · {aps} APs";
            if (nets.Count == 0) Note = "No networks found. Move the adapter or try again.";
        }
        catch (Exception e) { Note = e.Message; }
        finally { Scanning = false; }
    }
}
