using System.ComponentModel;
using System.Runtime.CompilerServices;
using BwSshAgent.Linux.Services;

namespace BwSshAgent.Linux.ViewModels;

public abstract class ViewModelBase : INotifyPropertyChanged
{
    protected ViewModelBase(IUiDispatcher? uiDispatcher = null)
    {
        Ui = uiDispatcher ?? InlineUiDispatcher.Instance;
    }

    protected IUiDispatcher Ui { get; }

    public event PropertyChangedEventHandler? PropertyChanged;

    protected bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        Ui.EnsureAccess();
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        Ui.EnsureAccess();
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}
