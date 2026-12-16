using Avalonia.Controls;
using Avalonia.Threading;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Views;

namespace BwSshAgent.Linux.Services;

/// <summary>
/// Modal no-echo PAM challenge dialog. The response is returned directly to
/// the in-memory auth RPC call and never written to disk, logs or UI state.
/// </summary>
public sealed class AvaloniaPasswordPrompt : IPasswordPrompt
{
    private readonly Func<Window?> _ownerProvider;

    public AvaloniaPasswordPrompt(Func<Window?> ownerProvider)
    {
        _ownerProvider = ownerProvider;
    }

    public async Task<PasswordPromptResult> PromptAsync(AuthChallenge challenge, CancellationToken cancellationToken = default)
    {
        if (!Dispatcher.UIThread.CheckAccess())
        {
            return await Dispatcher.UIThread.InvokeAsync(() => PromptAsync(challenge, cancellationToken));
        }

        cancellationToken.ThrowIfCancellationRequested();
        var owner = _ownerProvider();
        if (owner is null)
        {
            return new PasswordPromptResult(true, null);
        }
        var dialog = new PasswordPromptDialog(challenge);
        using var registration = cancellationToken.Register(() => Dispatcher.UIThread.Post(dialog.CancelFromCancellation));
        var result = await dialog.ShowDialog<string?>(owner);
        return result is null
            ? new PasswordPromptResult(true, null)
            : new PasswordPromptResult(false, result);
    }
}
