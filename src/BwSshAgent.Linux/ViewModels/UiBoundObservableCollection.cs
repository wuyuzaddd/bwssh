using System.Collections.ObjectModel;
using BwSshAgent.Linux.Services;

namespace BwSshAgent.Linux.ViewModels;

/// <summary>ObservableCollection that fails closed when mutated off the UI dispatcher.</summary>
public sealed class UiBoundObservableCollection<T> : ObservableCollection<T>
{
    private readonly IUiDispatcher _ui;

    public UiBoundObservableCollection(IUiDispatcher ui)
    {
        _ui = ui;
    }

    protected override void InsertItem(int index, T item)
    {
        _ui.EnsureAccess();
        base.InsertItem(index, item);
    }

    protected override void RemoveItem(int index)
    {
        _ui.EnsureAccess();
        base.RemoveItem(index);
    }

    protected override void ClearItems()
    {
        _ui.EnsureAccess();
        base.ClearItems();
    }

    protected override void SetItem(int index, T item)
    {
        _ui.EnsureAccess();
        base.SetItem(index, item);
    }

    protected override void MoveItem(int oldIndex, int newIndex)
    {
        _ui.EnsureAccess();
        base.MoveItem(oldIndex, newIndex);
    }
}
