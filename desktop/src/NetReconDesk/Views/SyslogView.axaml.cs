using System.Linq;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using NetReconDesk.ViewModels;

namespace NetReconDesk.Views;

public partial class SyslogView : UserControl
{
    private SyslogViewModel? _vm;

    public SyslogView()
    {
        InitializeComponent();
        List.AddHandler(ScrollViewer.ScrollChangedEvent, (_, _) => { if (_vm is not null && Scroller is { } s) _vm.AtTop = s.Offset.Y < 4; });
        DataContextChanged += (_, _) => Attach(DataContext as SyslogViewModel);
    }

    private ScrollViewer? Scroller => List.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault();

    protected override void OnLoaded(RoutedEventArgs e) { base.OnLoaded(e); Attach(DataContext as SyslogViewModel); }

    // the page object outlives its views
    protected override void OnUnloaded(RoutedEventArgs e) { base.OnUnloaded(e); Attach(null); }

    private void Attach(SyslogViewModel? vm)
    {
        if (ReferenceEquals(vm, _vm)) return;
        if (_vm is not null) _vm.ScrollToTop -= ToTop;
        _vm = vm;
        if (vm is null) return;
        vm.ScrollToTop += ToTop;
        vm.AtTop = true;
    }

    private void ToTop() => Scroller?.ScrollToHome();
}
