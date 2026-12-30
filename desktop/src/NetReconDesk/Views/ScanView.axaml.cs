using System.Collections.Specialized;
using Avalonia.Controls;
using Avalonia.Threading;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

public partial class ScanView : UserControl
{
    public ScanView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) =>
        {
            if (DataContext is ScanViewModel vm)
                vm.Log.CollectionChanged += (_, e) =>
                {
                    if (e.Action == NotifyCollectionChangedAction.Add && vm.Log.Count > 0)
                        Dispatcher.UIThread.Post(() => LogList.ScrollIntoView(vm.Log.Count - 1), DispatcherPriority.Background);
                };
        };
    }
}
