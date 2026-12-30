using System;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.Input;
using NetReconDesk.Models;
using NetReconDesk.Services;

namespace NetReconDesk.ViewModels;

/// <summary>
/// Undo / redo of the rack. Every change ends in Save(), which queues one step for all the changes of the same click,
/// so code that edits the rack doesn't have to do anything for it. The history belongs to the open site and lasts until
/// another site is opened or the program closes.
/// </summary>
public partial class RackViewModel
{
    private readonly RackHistory _history = new();
    private string? _historySite;
    private bool _stepQueued;
    private bool _stepTyping;
    /// <summary>The rack is being rebuilt from the file: saves in there are not edits.</summary>
    private bool _rebuilding;

    public string UndoTip => _history.CanUndo ? $"Undo: {_history.UndoText} (Ctrl+Z)" : "Nothing to undo (Ctrl+Z)";
    public string RedoTip => _history.CanRedo ? $"Redo: {_history.RedoText} (Ctrl+Y)" : "Nothing to redo (Ctrl+Y)";
    private bool CanUndoRack => _history.CanUndo;
    private bool CanRedoRack => _history.CanRedo;

    /// <param name="typing">From a text box or picker: more of the same edit shortly after belongs to the same step.</param>
    private void QueueStep(bool typing = false)
    {
        if (_rebuilding) return;
        if (_stepQueued) { _stepTyping &= typing; return; }
        _stepQueued = true;
        _stepTyping = typing;
        Dispatcher.UIThread.Post(CommitStep, DispatcherPriority.Normal);   // before the next key or click is handled
    }

    /// <param name="name">What the step is called in Undo (null = worked out from what changed).</param>
    private void CommitStep(string? name)
    {
        if (!_stepQueued) return;
        _stepQueued = false;
        SyncLayout();
        if (_history.Record(_layout, _stepTyping, DateTime.UtcNow, name)) HistoryChanged();
    }

    /// <summary>After the rack was built: another site starts a new history, the same site with new scan data keeps its own.</summary>
    private void HistoryAfterRebuild(bool replacedByUser)
    {
        bool sameSite = _historySite is not null && AppState.SameSite(_historySite, Site);
        if (sameSite && (replacedByUser || _stepQueued)) { QueueStep(); return; }
        if (_layout.Initialized) SyncLayout();   // an unused rack stays unused, so its first scan can still fill it
        if (sameSite) { _history.Absorb(_layout); return; }
        _historySite = Site;
        _stepQueued = false;
        _history.Reset(_layout);
        HistoryChanged();
    }

    private void CommitStep() => CommitStep(null);

    private void HistoryChanged()
    {
        OnPropertyChanged(nameof(UndoTip));
        OnPropertyChanged(nameof(RedoTip));
        UndoRackCommand.NotifyCanExecuteChanged();
        RedoRackCommand.NotifyCanExecuteChanged();
        UndoFixesCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand(CanExecute = nameof(CanUndoRack))]
    private void UndoRack()
    {
        CommitStep();
        if (_history.Undo() is { } s) RestoreRack(s.Layout, "Undone: " + s.Text + ".");
    }

    [RelayCommand(CanExecute = nameof(CanRedoRack))]
    private void RedoRack()
    {
        CommitStep();
        if (_history.Redo() is { } s) RestoreRack(s.Layout, "Redone: " + s.Text + ".");
    }

    private void RestoreRack(RackLayout l, string status)
    {
        // how the rack is looked at, and answers given since, are not part of an edit
        l.ShowSuggested = ShowSuggested;
        l.CableColorMode = CableColorMode;
        l.KeptForeign = _layout.KeptForeign;
        _portOverrides.Clear();   // the port counts are in the restored rack
        _lastIssueTexts = null;   // no "your change caused …" for going back
        ClearPath();
        CloseFixReport();
        _importedLayout = l;
        _restoring = true;
        try
        {
            // from the scan again: a faceplate that got another model or port count has to be rebuilt
            if (Site.Length > 0) LoadSockets(); else SetDevices(new(Devices));
            if (_layout.Initialized) SyncLayout();
            if (Site.Length > 0) _layout.Save(LayoutPath);
            _history.Absorb(_layout);
        }
        finally { _restoring = false; }
        LoadDeviceConfig(true);
        RefreshPortInfo();
        HistoryChanged();
        Status = status;
    }

    private bool _restoring;
}
