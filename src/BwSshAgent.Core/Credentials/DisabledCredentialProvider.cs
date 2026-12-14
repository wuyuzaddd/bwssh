using BwSshAgent.Core.Security;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Credentials;

/// <summary>
/// Fail-closed backend used when the configured mode is unknown or its configuration is invalid.
/// It never lists or signs anything, and it never silently falls back to another backend.
/// </summary>
public sealed class DisabledCredentialProvider : ICredentialProvider
{
    public static readonly DisabledCredentialProvider Instance = new();

    private DisabledCredentialProvider()
    {
    }

    public CredentialState State => CredentialState.LoggedOut;

    public bool HasEverUnlocked => false;

    public IReadOnlyList<PublicKeyEntry> PublicKeys => [];

    public bool RequiresLocalApproval => true;

    public PublicKeyEntry? FindPublicKey(ReadOnlySpan<byte> blob) => null;

    public byte[]? Sign(string keyId, ReadOnlySpan<byte> data, uint flags) => null;

    public Task PrepareAsync(AgentClient client, CancellationToken ct) => Task.CompletedTask;

    public Task<bool> WaitForReadyAsync(TimeSpan timeout, CancellationToken ct) => Task.FromResult(false);

    public event Action? Unlocked
    {
        add { }
        remove { }
    }

    public event Action? LockedOrLoggedOut
    {
        add { }
        remove { }
    }
}
