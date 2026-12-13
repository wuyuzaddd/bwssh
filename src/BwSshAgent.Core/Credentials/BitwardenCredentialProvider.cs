using BwSshAgent.Core.Security;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Credentials;

/// <summary>
/// Exposes a <see cref="VaultSession"/> through <see cref="ICredentialProvider"/>.
/// This is a pure adapter: every member forwards to the session with the same semantics.
/// </summary>
public sealed class BitwardenCredentialProvider : ICredentialProvider
{
    private readonly VaultSession _session;

    public BitwardenCredentialProvider(VaultSession session)
    {
        _session = session;
        _session.Unlocked += OnUnlocked;
        _session.LockedOrLoggedOut += OnLockedOrLoggedOut;
    }

    public VaultSession Session => _session;

    public event Action? Unlocked;

    public event Action? LockedOrLoggedOut;

    public CredentialState State => _session.State switch
    {
        VaultState.Unlocked => CredentialState.Unlocked,
        VaultState.Locked => CredentialState.Locked,
        _ => CredentialState.LoggedOut,
    };

    public bool HasEverUnlocked => _session.HasEverUnlocked;

    public IReadOnlyList<PublicKeyEntry> PublicKeys => _session.PublicKeys;

    public bool RequiresLocalApproval => true;

    public PublicKeyEntry? FindPublicKey(ReadOnlySpan<byte> blob) => _session.FindPublicKey(blob);

    public byte[]? Sign(string keyId, ReadOnlySpan<byte> data, uint flags) => _session.Sign(keyId, data, flags);

    public Task PrepareAsync(AgentClient client, CancellationToken ct) => Task.CompletedTask;

    public async Task<bool> WaitForReadyAsync(TimeSpan timeout, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Handler() => tcs.TrySetResult();
        Unlocked += Handler;
        try
        {
            // Re-check after subscribing so an unlock between the caller's check and this call is not missed.
            if (State == CredentialState.Unlocked)
            {
                return true;
            }
            await tcs.Task.WaitAsync(timeout, ct);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        finally
        {
            Unlocked -= Handler;
        }
    }

    private void OnUnlocked() => Unlocked?.Invoke();

    private void OnLockedOrLoggedOut() => LockedOrLoggedOut?.Invoke();
}
