using System;
using System.Threading;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;

namespace NetReconDesk.Services;

/// <summary>How far a read or scan is: 0..1, and what is being done right now.</summary>
public readonly record struct ScanStep(double Done, string Text = "")
{
    /// <summary>Reports into a part of a longer job (login 2 of 3 fills the second third).</summary>
    public static Action<ScanStep>? Part(Action<ScanStep>? report, double from, double to) =>
        report is null ? null : s => report(s with { Done = from + (to - from) * Math.Clamp(s.Done, 0, 1) });
}

/// <summary>
/// What a loading bar shows. Until the first step is reported (older or custom engine, a controller that gives no steps) the
/// share is unknown and the bar just moves. It never runs backwards and never says 100% while the work is still going.
/// </summary>
public sealed partial class ProgressState : ObservableObject
{
    [ObservableProperty] private bool _active;
    /// <summary>0..100, whole numbers.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(Label))] private double _percent;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(Label))] private bool _known;
    [ObservableProperty] private string _detail = "";
    public string Label => Known ? $"{Percent:0}%" : "";

    private int _run;

    /// <summary>Starts at the beginning. The returned action may be called from any thread; steps of an earlier run are ignored.</summary>
    public Action<ScanStep> Begin()
    {
        int run = Interlocked.Increment(ref _run);
        Known = false;
        Percent = 0;
        Detail = "";
        Active = true;
        return s =>
        {
            if (Dispatcher.UIThread.CheckAccess()) Set(run, s);
            else Dispatcher.UIThread.Post(() => Set(run, s));
        };
    }

    private void Set(int run, ScanStep s)
    {
        if (run != _run || !Active) return;
        var p = Math.Min(99, Math.Floor(Math.Clamp(s.Done, 0, 1) * 100 + 1e-6));
        if (p > Percent) Percent = p;
        Known = true;
        if (s.Text.Length > 0) Detail = s.Text;
    }

    public void End()
    {
        Interlocked.Increment(ref _run);
        Active = false;
        Known = false;
        Percent = 0;
        Detail = "";
    }
}
