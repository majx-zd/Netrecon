using System;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using NetReconDesk.ViewModels;

namespace NetReconDesk;

/// <summary>Maps FooViewModel -> FooView (same namespace layout as HomelabDesk).</summary>
public class ViewLocator : IDataTemplate
{
    public Control? Build(object? data)
    {
        if (data is null) return null;
        var name = data.GetType().FullName!.Replace(".ViewModels.", ".Views.").Replace("ViewModel", "View");
        var type = Type.GetType(name);
        return type is null ? new TextBlock { Text = "View not found: " + name } : (Control)Activator.CreateInstance(type)!;
    }

    public bool Match(object? data) => data is ViewModelBase;
}
