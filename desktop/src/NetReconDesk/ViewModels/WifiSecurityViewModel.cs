using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

public sealed class WifiProfileVm
{
    public WifiProfileVm(WifiProfile p, bool reveal) { P = p; Reveal = reveal; }
    public WifiProfile P { get; }
    public bool Reveal { get; }
    public string Name => P.Name;
    public string Auth => P.Auth.Length > 0 ? P.Auth : "unknown";
    public string KeyText => !P.KeyStored ? "no key stored" : Reveal ? P.Key : "key stored (hidden)";
    public string Connect => P.Connect.Length > 0 ? P.Connect + "-connect" : "";
    public bool Weak => P.Auth.Length > 0 && (P.Auth.Contains("open", StringComparison.OrdinalIgnoreCase) || P.Auth.Contains("WEP", StringComparison.OrdinalIgnoreCase));
    public IBrush Brush => Palette.Brush(Weak ? Palette.Red : Palette.Green);
}

/// <summary>
/// WiFi security review for networks the admin is authorized to assess. Passive and non-destructive: it reads the same
/// netsh scan the analyzer uses and flags weak encryption, open SSIDs, possible rogue / evil-twin APs, and (for the
/// admin's own machine) stored Wi-Fi profiles. There is no deauth, handshake capture or cracking — Windows and this tool
/// do not do that; use a dedicated auditing distro for active RF testing on your own gear.
/// </summary>
public partial class WifiSecurityViewModel : ViewModelBase
{
    public ObservableCollection<FindingVm> Findings { get; } = new();
    public ObservableCollection<WifiProfileVm> Profiles { get; } = new();

    [ObservableProperty] private bool _authorized;
    [ObservableProperty] private bool _hasAdapter = true;
    [ObservableProperty] private bool _scanning;
    [ObservableProperty] private string _note = "";
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private string _knownBssids = "";       // admin's authorized AP list, one BSSID per line
    [ObservableProperty] private bool _revealKeys;
    [ObservableProperty] private bool _hasProfiles;
    [ObservableProperty] private string _profileNote = "";

    partial void OnAuthorizedChanged(bool value)
    {
        AssessCommand.NotifyCanExecuteChanged();
        ReviewProfilesCommand.NotifyCanExecuteChanged();
    }

    private bool CanRun() => Authorized && !Scanning;

    [RelayCommand(CanExecute = nameof(CanRun))]
    private async Task AssessAsync()
    {
        Scanning = true;
        Note = "";
        try
        {
            var iface = await WifiService.GetInterfaceAsync();
            HasAdapter = iface.Present;
            if (!iface.Present) { Findings.Clear(); Note = iface.Note; return; }

            var nets = await WifiService.ScanAsync();
            var known = KnownBssids.Split(new[] { '\n', '\r', ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                                   .Select(s => s.Trim().ToUpperInvariant()).Where(s => s.Length >= 11).ToHashSet();
            Findings.Clear();
            var fs = new List<Finding>();

            var open = nets.Where(n => n.SecurityClass == "open" && !n.Hidden).ToList();
            if (open.Count > 0)
                fs.Add(new Finding
                {
                    Severity = "high", Category = "Wi-Fi", Title = $"{open.Count} open Wi-Fi network(s) with no encryption",
                    Evidence = string.Join(", ", open.Select(n => n.Ssid).Take(10)),
                    Why = "Anyone in range can read the traffic and join. On a business site an open SSID is often a misconfigured guest network or a rogue AP someone plugged in.",
                    Fix = "Put guests on WPA2/WPA3 with a rotating passphrase or a captive portal, on an isolated VLAN. If an open SSID is not yours, find and remove the AP broadcasting it.",
                });
            var weak = nets.Where(n => n.SecurityClass == "weak").ToList();
            if (weak.Count > 0)
                fs.Add(new Finding
                {
                    Severity = "high", Category = "Wi-Fi", Title = $"{weak.Count} network(s) using WEP / WPA-TKIP",
                    Evidence = string.Join(", ", weak.Select(n => $"{n.Ssid} ({n.Auth})").Take(10)),
                    Why = "WEP and WPA/TKIP are broken and can be cracked in minutes. They also drag the whole radio down to legacy rates.",
                    Fix = "Move these SSIDs to WPA2-AES at minimum, WPA3 where the clients support it, and disable TKIP / WEP on the AP.",
                });

            // evil-twin: same SSID advertised with different security (e.g. a secured corp SSID also seen open)
            foreach (var g in nets.Where(n => !n.Hidden).GroupBy(n => n.Ssid).Where(g => g.Count() > 1))
            {
                var classes = g.Select(n => n.SecurityClass).Distinct().ToList();
                if (classes.Contains("open") && classes.Any(c => c != "open"))
                    fs.Add(new Finding
                    {
                        Severity = "medium", Category = "Wi-Fi", Title = $"\"{g.Key}\" is advertised both secured and open",
                        Evidence = string.Join("  ", g.SelectMany(n => n.Bss).Select(b => b.Bssid)),
                        Why = "An attacker can stand up an open AP with your SSID so clients auto-join it (evil twin), then intercept traffic.",
                        Fix = "Confirm every BSSID for this SSID is one of your APs. Remove any you don't own. Use 802.11w (management-frame protection) and WPA3 to make spoofing harder.",
                    });
            }
            // rogue APs: BSSIDs not in the admin's authorized list
            if (known.Count > 0)
            {
                var rogue = nets.SelectMany(n => n.Bss.Select(b => (n.Ssid, b.Bssid))).Where(x => !known.Contains(x.Bssid)).ToList();
                if (rogue.Count > 0)
                    fs.Add(new Finding
                    {
                        Severity = "medium", Category = "Wi-Fi", Title = $"{rogue.Count} access point(s) not in your authorized list",
                        Evidence = string.Join("  ", rogue.Select(x => $"{x.Bssid} ({(x.Ssid.Length > 0 ? x.Ssid : "hidden")})").Take(16)),
                        Why = "These BSSIDs are broadcasting near you but aren't on the list you entered. They may be neighbours, or a rogue AP on your network.",
                        Fix = "Check each one. Neighbours are fine; trace any that appear on your own switches (look for its MAC in the Rack / Ports MAC tables) and unplug it.",
                    });
            }
            var hidden = nets.Count(n => n.Hidden);
            if (hidden > 0)
                fs.Add(new Finding
                {
                    Severity = "low", Category = "Wi-Fi", Title = $"{hidden} hidden SSID(s) nearby",
                    Why = "Hiding the SSID is not a security control (clients still broadcast it) but a hidden SSID you don't recognise is worth identifying.",
                    Fix = "Hidden networks of your own are fine. Otherwise identify the AP; hiding is sometimes used to make a rogue AP less obvious.",
                });

            foreach (var f in fs.OrderBy(f => Finding.Rank(f.Severity))) Findings.Add(new FindingVm(f));
            int apn = nets.Sum(n => Math.Max(1, n.Bss.Count));
            Summary = Findings.Count == 0
                ? $"Scanned {nets.Count} networks ({apn} APs). No Wi-Fi security issues flagged."
                : $"{Findings.Count} finding(s) across {nets.Count} networks ({apn} APs).";
            AppState.LastWifiReview = new WifiReview(DateTime.Now, Summary, Findings.Select(f => f.F).ToList());
        }
        catch (Exception e) { Note = e.Message; }
        finally { Scanning = false; }
    }

    [RelayCommand(CanExecute = nameof(CanRun))]
    private async Task ReviewProfilesAsync()
    {
        Scanning = true;
        ProfileNote = "";
        try
        {
            var list = await WifiService.GetProfilesAsync(RevealKeys);
            Profiles.Clear();
            foreach (var p in list) Profiles.Add(new WifiProfileVm(p, RevealKeys));
            HasProfiles = true;
            ProfileNote = list.Count == 0 ? "No saved Wi-Fi profiles on this machine." :
                RevealKeys ? $"{list.Count} saved profiles (keys shown for this machine only)." : $"{list.Count} saved profiles. Tick \"show stored keys\" to reveal passphrases.";
        }
        catch (Exception e) { ProfileNote = e.Message; }
        finally { Scanning = false; }
    }
}
