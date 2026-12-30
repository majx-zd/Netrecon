using CommunityToolkit.Mvvm.ComponentModel;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

/// <summary>Tools page: live port traffic, bandwidth history, and ping / traceroute.</summary>
public partial class ToolsViewModel : ViewModelBase
{
    public PortTrafficViewModel Traffic { get; } = new();
    public TrafficHistoryViewModel History { get; } = new();
    public PingTraceViewModel Probe { get; } = new();
    [ObservableProperty] private int _tab;

    private bool _active;

    public ToolsViewModel()
    {
        AppState.TraceRequested += host => { Tab = 2; Probe.TraceTo(host); };
        Traffic.RecordRequested += (device, host) => { Tab = 1; History.Record(device, host); };
    }

    public override void OnActivated() { _active = true; Traffic.OnActivated(); History.Show(Tab == 1); Probe.OnActivated(); }
    public override void OnDeactivated() { _active = false; History.Show(false); }
    partial void OnTabChanged(int value) => History.Show(_active && value == 1);
}
