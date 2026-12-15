using Avalonia.Threading;

namespace BwSshAgent.Linux.Services;

/// <summary>
/// Seam for marshaling all UI-bound ViewModel/collection/property updates onto
/// the GUI thread. Production uses <see cref="AvaloniaUiDispatcher"/>; headless
/// tests inject a recording dispatcher to assert that updates are marshaled.
/// </summary>
public interface IUiDispatcher
{
    bool CheckAccess();
    void Invoke(Action action);
    void Post(Action action);
    Task InvokeAsync(Action action);
    Task<T> InvokeAsync<T>(Func<T> action);
}

public static class UiDispatcherExtensions
{
    public static void EnsureAccess(this IUiDispatcher dispatcher)
    {
        if (!dispatcher.CheckAccess())
        {
            throw new InvalidOperationException(
                "UI-bound ViewModel state must only be updated through the UI dispatcher.");
        }
    }
}

/// <summary>Non-marshaling dispatcher used by quick unit tests/legacy constructors.</summary>
public sealed class InlineUiDispatcher : IUiDispatcher
{
    public static readonly InlineUiDispatcher Instance = new();

    private InlineUiDispatcher()
    {
    }

    public bool CheckAccess() => true;

    public void Invoke(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        action();
    }

    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        action();
    }

    public Task InvokeAsync(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        action();
        return Task.CompletedTask;
    }

    public Task<T> InvokeAsync<T>(Func<T> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        return Task.FromResult(action());
    }
}

/// <summary>Avalonia UI-thread dispatcher implementation.</summary>
public sealed class AvaloniaUiDispatcher : IUiDispatcher
{
    public static readonly AvaloniaUiDispatcher Instance = new();

    private AvaloniaUiDispatcher()
    {
    }

    public bool CheckAccess() => Dispatcher.UIThread.CheckAccess();

    public void Invoke(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (Dispatcher.UIThread.CheckAccess())
        {
            action();
            return;
        }
        Dispatcher.UIThread.InvokeAsync(action).GetAwaiter().GetResult();
    }

    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        Dispatcher.UIThread.Post(action);
    }

    public Task InvokeAsync(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (Dispatcher.UIThread.CheckAccess())
        {
            action();
            return Task.CompletedTask;
        }
        return InvokeOnUiAsync(action);
    }

    public Task<T> InvokeAsync<T>(Func<T> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (Dispatcher.UIThread.CheckAccess())
        {
            return Task.FromResult(action());
        }
        return InvokeOnUiAsync(action);
    }

    private static async Task InvokeOnUiAsync(Action action)
    {
        await Dispatcher.UIThread.InvokeAsync(action);
    }

    private static async Task<T> InvokeOnUiAsync<T>(Func<T> action)
    {
        return await Dispatcher.UIThread.InvokeAsync(action);
    }
}
