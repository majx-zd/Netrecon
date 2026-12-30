using System;
using System.Collections.ObjectModel;
using System.Linq;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;

namespace NetReconDesk.ViewModels;

/// <summary>"Fix Issues" of the plan check: applies the clear fixes (PlanFixer) as one undo step and shows what was done.</summary>
public partial class RackViewModel
{
    [ObservableProperty] private bool _showFixReport;
    [ObservableProperty] private string _fixTitle = "";
    [ObservableProperty] private bool _hasFixed;
    [ObservableProperty] private bool _hasLeft;
    public ObservableCollection<string> FixedList { get; } = new();
    public ObservableCollection<string> LeftList { get; } = new();

    /// <summary>There are errors or warnings (the button is grey without them).</summary>
    private bool HasProblems => PlanIssues.Any(i => i.Severity is "error" or "warn");
    private bool _fixing;
    private bool CanFix => HasProblems && !_fixing;
    [ObservableProperty] private string _fixButtonText = "🔧 Fix Issues";

    private const string FixStep = "fix plan issues";
    /// <summary>The fixes are the last thing that was changed; later edits have to be undone first.</summary>
    private bool CanUndoFixes => _history.CanUndo && _history.UndoText == FixStep;
    [RelayCommand(CanExecute = nameof(CanUndoFixes))] private void UndoFixes() => UndoRackCommand.Execute(null);

    [RelayCommand] private void CloseFixReport() => ShowFixReport = false;

    [RelayCommand(CanExecute = nameof(CanFix))]
    private void FixIssues()
    {
        // on a big rack it takes a moment: show that first
        _fixing = true;
        FixButtonText = "Fixing…";
        FixIssuesCommand.NotifyCanExecuteChanged();
        var site = Site;
        Dispatcher.UIThread.Post(() =>
        {
            try { if (site == Site) RunFixes(); }
            finally
            {
                _fixing = false;
                FixButtonText = "🔧 Fix Issues";
                FixIssuesCommand.NotifyCanExecuteChanged();
            }
        }, DispatcherPriority.Background);
    }

    private void RunFixes()
    {
        CommitStep();   // edits made just before are their own step
        ClearPath();
        var fixer = new PlanFixer(Placed, Cables, Plan, _hiddenCables, _layout.HiddenSuggestions, AddInternetBox, RemoveInternetBox);
        fixer.Run();
        int done = fixer.Fixed.Count;
        if (done > 0)
        {
            _lastIssueTexts = null;   // the summary below says it, not "your change caused …"
            OnRackLayoutChanged();
            RefreshPlan(true);
            CommitStep(FixStep);
        }
        FixedList.Clear();
        foreach (var x in fixer.Fixed) FixedList.Add(x);
        LeftList.Clear();
        foreach (var x in fixer.Left) LeftList.Add(x);
        HasFixed = done > 0;
        HasLeft = LeftList.Count > 0;
        static string N(int n, string what) => $"{n} {what}{(n == 1 ? "" : "s")}";
        int before = fixer.ErrorsBefore + fixer.WarningsBefore, now = fixer.Errors + fixer.Warnings;
        FixTitle = done == 0 ? $"Nothing could be fixed automatically. {N(fixer.Errors, "error")} and {N(fixer.Warnings, "warning")} need you"
            : now == 0 ? $"All {N(before, "problem")} fixed"
            : $"{N(fixer.ErrorsBefore, "error")} → {fixer.Errors}, {N(fixer.WarningsBefore, "warning")} → {fixer.Warnings}";
        ShowFixReport = true;
        ShowIssuePanel = true;
        Status = FixTitle + "." + (done > 0 ? " Ctrl+Z takes it all back." : "");
    }

    /// <summary>A free unit for an internet box, in the router's rack if possible; with all racks full it gets a new rack.</summary>
    private RackDevice? AddInternetBox(string model, IspPlan give)
    {
        if (DeviceCatalog.All.FirstOrDefault(x => x.Kind == "isp" && x.Model == model) is not { } m) return null;
        var name = m.Model;
        for (int k = 2; Placed.Any(d => d.Name.Equals(name, StringComparison.OrdinalIgnoreCase)); k++) name = $"{m.Model} #{k}";
        var dev = new RackDevice { PlanId = Guid.NewGuid().ToString("N")[..8], Name = name, Model = m.Title, Kind = m.Kind };
        DeviceCatalog.Apply(dev, m);
        int at = FindSlot(dev, 0, 0);
        if (at < 0)
        {
            RackNames = RackNames.Append($"Rack {RackNames.Count + 1}").ToList();
            at = FindSlot(dev, 0, RackNames.Count - 1);
            if (at < 0) return null;
        }
        dev.U = at;
        Plan.Dev(dev.Key).Isp = give;
        Placed.Add(dev);
        return dev;
    }

    private void RemoveInternetBox(RackDevice d)
    {
        Placed.Remove(d);
        Plan.Devices.RemoveAll(x => x.Device == d.Key);
        // a rack that was added for it
        if (d.Rack == RackNames.Count - 1 && RackNames.Count > 1 && !Placed.Concat(_hidden).Any(x => x.Rack == d.Rack) && !_layout.Racks.Skip(d.Rack).Any())
            RackNames = RackNames.Take(d.Rack).ToList();
    }
}
