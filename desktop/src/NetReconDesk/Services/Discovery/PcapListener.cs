using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace NetReconDesk.Services.Discovery;

/// <summary>
/// Optional: listens on one network card through Npcap (or libpcap elsewhere). Adds what sockets can't see: LLDP and CDP, and discovery
/// answers that Windows Firewall would drop. Receive only.
/// </summary>
public sealed class PcapListener : IDisposable
{
    private const string Lib = "wpcap";
    private const string Filter = "ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc or (udp and (dst port 5678 or dst port 29809 or dst port 63321 or dst port 63323 or dst port 37020 or dst port 37810)) or (vlan and ether dst 01:80:c2:00:00:0e)";

    [DllImport(Lib, CharSet = CharSet.Ansi)] private static extern IntPtr pcap_open_live(string dev, int snaplen, int promisc, int ms, StringBuilder err);
    [DllImport(Lib)] private static extern int pcap_next_ex(IntPtr p, out IntPtr hdr, out IntPtr data);
    [DllImport(Lib, CharSet = CharSet.Ansi)] private static extern int pcap_compile(IntPtr p, IntPtr prog, string filter, int optimize, uint mask);
    [DllImport(Lib)] private static extern int pcap_setfilter(IntPtr p, IntPtr prog);
    [DllImport(Lib)] private static extern void pcap_freecode(IntPtr prog);
    [DllImport(Lib)] private static extern int pcap_datalink(IntPtr p);
    [DllImport(Lib)] private static extern void pcap_close(IntPtr p);

    static PcapListener()
    {
        NativeLibrary.SetDllImportResolver(typeof(PcapListener).Assembly, (name, asm, path) =>
        {
            if (name != Lib) return IntPtr.Zero;
            if (!OperatingSystem.IsWindows()) return NativeLibrary.TryLoad("libpcap.so.0.8", out var l) ? l : IntPtr.Zero;
            // Packet.dll lives next to wpcap.dll in System32\Npcap, which is not on the normal search path: load it first
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Npcap");
            NativeLibrary.TryLoad(Path.Combine(dir, "Packet.dll"), out _);
            return NativeLibrary.TryLoad(Path.Combine(dir, "wpcap.dll"), out var h) ? h : IntPtr.Zero;
        });
    }

    private readonly Thread _thread;
    private volatile bool _stop;

    /// <param name="adapterId">NetworkInterface.Id: {GUID} on Windows, the interface name elsewhere.</param>
    public PcapListener(string adapterId, Action<byte[]> onFrame)
    {
        var err = new StringBuilder(512);
        var p = pcap_open_live(OperatingSystem.IsWindows() ? @"\Device\NPF_" + adapterId : adapterId, 2048, 1, 250, err);
        if (p == IntPtr.Zero) throw new IOException(err.ToString());
        bool ok = pcap_datalink(p) == 1;             // Ethernet framing only
        var prog = Marshal.AllocHGlobal(32);
        try
        {
            if (ok && (ok = pcap_compile(p, prog, Filter, 1, 0xFFFFFFFF) == 0)) { ok = pcap_setfilter(p, prog) == 0; pcap_freecode(prog); }
        }
        finally { Marshal.FreeHGlobal(prog); }
        if (!ok) { pcap_close(p); throw new IOException("capture filter not accepted"); }

        int capAt = OperatingSystem.IsWindows() ? 8 : 16;   // struct timeval is 2 × 32 bit on Windows, 2 × 64 bit elsewhere
        _thread = new Thread(() =>
        {
            try
            {
                while (!_stop)
                {
                    int r = pcap_next_ex(p, out var hdr, out var data);
                    if (r < 0) break;                       // adapter gone
                    if (r == 0) continue;
                    int len = Marshal.ReadInt32(hdr, capAt);
                    if (len is < 14 or > 2048) continue;
                    var f = new byte[len];
                    Marshal.Copy(data, f, 0, len);
                    try { onFrame(f); } catch { }
                }
            }
            finally { pcap_close(p); }
        }) { IsBackground = true, Name = "discovery capture" };
        _thread.Start();
    }

    public void Dispose() => _stop = true;                   // the thread ends within one read timeout and closes the handle
}
