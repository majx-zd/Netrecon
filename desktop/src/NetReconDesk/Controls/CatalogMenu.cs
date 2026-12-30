using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia.Controls;
using NetReconDesk.Models;

namespace NetReconDesk.Controls;

/// <summary>Builds the Manufacturer → Type → Model menu used by "+ Add model", right-click on the rack and "Set model".</summary>
public static class CatalogMenu
{
    public static List<object> Build(Action<CatalogModel> pick, string? currentId = null)
    {
        var list = new List<object>();
        foreach (var v in DeviceCatalog.Vendors)
        {
            var models = DeviceCatalog.All.Where(m => m.Vendor == v).ToList();
            if (models.Count == 0) continue;
            var types = new List<object>();
            foreach (var (kind, label) in DeviceCatalog.Types)
            {
                var ofType = models.Where(m => m.MenuType == kind).ToList();
                if (ofType.Count == 0) continue;
                types.Add(new MenuItem
                {
                    Header = $"{label}   ({ofType.Count})" + (ofType.Any(m => m.Id == currentId) ? "  ✓" : ""),
                    ItemsSource = ofType.Select(m =>
                    {
                        var mi = new MenuItem { Header = m.MenuHeader + (m.Id == currentId ? "  ✓" : ""), Command = new Cmd(() => pick(m)) };
                        return (object)mi;
                    }).ToList(),
                });
            }
            list.Add(new MenuItem { Header = $"{v}   ({models.Count})" + (models.Any(m => m.Id == currentId) ? "  ✓" : ""), ItemsSource = types });
        }
        return list;
    }

    private sealed class Cmd : System.Windows.Input.ICommand
    {
        private readonly Action _a;
        public Cmd(Action a) => _a = a;
        public event EventHandler? CanExecuteChanged { add { } remove { } }
        public bool CanExecute(object? parameter) => true;
        public void Execute(object? parameter) => _a();
    }
}
