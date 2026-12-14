using BwSshAgent.Core.Security;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Credentials;

/// <summary>Lock state shared by every credential backend.</summary>
public enum CredentialState
{
    LoggedOut,
    Locked,
    Unlocked,
}

/// <summary>
/// The surface <see cref="Approval.AgentService"/> needs from a credential backend.
/// Implementations own their key material and must be thread-safe: agent requests arrive on thread-pool threads.
/// </summary>
public interface ICredentialProvider
{
    CredentialState State { get; }

    /// <summary>True once this profile has held usable key material, even if it is locked now.</summary>
    bool HasEverUnlocked { get; }

    IReadOnlyList<PublicKeyEntry> PublicKeys { get; }

    /// <summary>
    /// False when the backend already authorized this sign operation (CA-mode certificates are approved
    /// on the CA side), so <see cref="Approval.AgentService"/> must not show a local prompt.
    /// </summary>
    bool RequiresLocalApproval { get; }

    /// <summary>
    /// True when signing is authorized by a CA-issued certificate. This is a capability signal for
    /// wording and behaviour; it is deliberately independent of <see cref="RequiresLocalApproval"/>.
    /// </summary>
    bool UsesCaCertificates => false;

    PublicKeyEntry? FindPublicKey(ReadOnlySpan<byte> blob);

    /// <summary>Returns the signature blob, or null when the key is unavailable or the provider is locked.</summary>
    byte[]? Sign(string keyId, ReadOnlySpan<byte> data, uint flags);

    /// <summary>
    /// Optional pre-request work for a client (a CA provider issues or renews the identity here).
    /// The Bitwarden provider has nothing to do.
    /// </summary>
    Task PrepareAsync(AgentClient client, CancellationToken ct);

    /// <summary>Waits until the provider can serve list/sign requests, or the timeout elapses.</summary>
    Task<bool> WaitForReadyAsync(TimeSpan timeout, CancellationToken ct);

    /// <summary>Raised when the provider becomes ready to sign.</summary>
    event Action? Unlocked;

    /// <summary>Raised when the provider is locked or logged out.</summary>
    event Action? LockedOrLoggedOut;
}
