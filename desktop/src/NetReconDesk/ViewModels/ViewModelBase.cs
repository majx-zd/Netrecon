using System;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;

namespace NetReconDesk.ViewModels;

public abstract class ViewModelBase : ObservableObject
{
    /// <summary>Called when the page becomes visible.</summary>
    public virtual void OnActivated() { }
    /// <summary>Called when another page takes its place.</summary>
    public virtual void OnDeactivated() { }

    public static void OpenPath(string path)
    {
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
        catch (Exception) { /* nothing to open */ }
    }
}
