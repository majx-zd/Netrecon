using System;

namespace NetReconDesk.Models;

/// <summary>A device whose traffic is recorded in the background while NetRecon is open. Saved in the settings.</summary>
public sealed class TrafficWatch
{
    public string Site { get; set; } = "";
    /// <summary>pc, mikrotik or snmp.</summary>
    public string Kind { get; set; } = "";
    public string Title { get; set; } = "";
    public string Host { get; set; } = "";
    /// <summary>MikroTik: the login it is read with.</summary>
    public string AccountId { get; set; } = "";
    public bool Enabled { get; set; } = true;
    /// <summary>Read a private address only while this PC is on the site's network. Off for a site reached over a VPN.</summary>
    public bool CheckNetwork { get; set; } = true;
    /// <summary>Fingerprint of the login the device refused: it is not tried again until that login is changed.</summary>
    public string RefusedLogin { get; set; } = "";

    /// <summary>Name of the history folder. Stays the same when the login or device is renamed.</summary>
    public string FolderId => Services.SiteStore.SafeName(Kind switch { "pc" => "pc-" + Environment.MachineName, "mikrotik" => "mikrotik-" + AccountId, _ => "snmp-" + Host.ToLowerInvariant() });
}
