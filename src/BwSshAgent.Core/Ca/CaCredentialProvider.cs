using System.Collections.Concurrent;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// CA-mode credential provider. It owns ephemeral Ed25519 keys and certificates only; no private key is
/// ever persisted. Issuance is single-flight per target/principal set, polling stops on the contract's
/// terminal states, and lock/token-expiry/401 all fail closed with no signing.
/// </summary>
public sealed class CaCredentialProvider : ICredentialProvider, IDisposable
{
    private readonly CaMdmProfile _profile;
    private readonly CaTargetSet _targets;
    private readonly Func<CaDeviceIdentity, CaClient> _clientFactory;
    private readonly Func<IReadOnlyList<ProcessNode>, CaSshContext?> _contextResolver;
    private readonly Action<string>? _diagnostics;
    private readonly TimeSpan _pollTimeout;
    private readonly TimeProvider _time;
    private readonly EphemeralKeyBroker _broker;
    private readonly ConcurrentDictionary<string, Lazy<Task<EphemeralIdentity?>>> _inflight = new();
    private readonly Lock _gate = new();
    private readonly string? _clientVersion;
    private CaDeviceIdentity? _identity;
    private CaClient? _client;
    private bool _locked;
    private bool _needsEnrollment;
    private bool _disposed;
    private string? _lastError;

    public CaCredentialProvider(
        DeviceIdentityStore store,
        CaMdmProfile profile,
        CaTargetSet targets,
        Func<CaDeviceIdentity, CaClient> clientFactory,
        Func<IReadOnlyList<ProcessNode>, CaSshContext?>? contextResolver = null,
        TimeProvider? timeProvider = null,
        Action<string>? diagnostics = null,
        TimeSpan? pollTimeout = null,
        string? clientVersion = null)
    {
        _profile = profile;
        _targets = targets;
        _clientFactory = clientFactory;
        _contextResolver = contextResolver ?? CaProcessContext.TryResolve;
        _time = timeProvider ?? TimeProvider.System;
        _diagnostics = diagnostics;
        _pollTimeout = pollTimeout ?? TimeSpan.FromMinutes(5);
        _clientVersion = clientVersion;
        _identity = store.LoadIdentity();
        _broker = new EphemeralKeyBroker(() => _identity?.DeviceUuid, _time);
    }

    public event Action? Unlocked;
    public event Action? LockedOrLoggedOut;

    /// <summary>True when MDM must re-enroll (no identity, expired token, or CA rejected the token).</summary>
    public bool EnrollmentRequired
    {
        get
        {
            if (_identity == null || _needsEnrollment)
            {
                return true;
            }
            return _identity.TokenExpired(_time.GetUtcNow());
        }
    }

    /// <summary>Last safe-to-display issuance error (never contains key material or tokens).</summary>
    public string? LastError => _lastError;

    public string? DeviceUuid => _identity?.DeviceUuid;

    /// <summary>Server-decided approval capability from the enroll response.</summary>
    public bool ApprovalCapable => _identity?.ApprovalCapable ?? false;

    public CredentialState State
    {
        get
        {
            if (_disposed || EnrollmentRequired)
            {
                return CredentialState.LoggedOut;
            }
            return _locked ? CredentialState.Locked : CredentialState.Unlocked;
        }
    }

    public bool HasEverUnlocked => _identity != null;

    public IReadOnlyList<PublicKeyEntry> PublicKeys
    {
        get
        {
            if (State != CredentialState.Unlocked)
            {
                return [];
            }
            return [.. _broker.Active().Select(Describe)];
        }
    }

    public PublicKeyEntry? FindPublicKey(ReadOnlySpan<byte> blob)
    {
        if (State != CredentialState.Unlocked)
        {
            return null;
        }
        var identity = _broker.FindByCertificateBlob(blob);
        return identity == null ? null : Describe(identity);
    }

    public byte[]? Sign(string keyId, ReadOnlySpan<byte> data, uint flags)
    {
        if (State != CredentialState.Unlocked)
        {
            return null;
        }
        return _broker.Sign(keyId, data, flags);
    }

    /// <summary>
    /// Issues (or reuses) a certificate for the ssh destination in the process chain.
    /// Expected policy/availability failures are recorded in <see cref="LastError"/>; 401/403 fail closed.
    /// </summary>
    public async Task PrepareAsync(AgentClient client, CancellationToken ct)
    {
        if (State != CredentialState.Unlocked || _identity == null)
        {
            return;
        }
        CaSshContext? ssh;
        try
        {
            ssh = _contextResolver(client.Chain);
        }
        catch (Exception ex)
        {
            // Process inspection is best-effort; a failure must not break the agent request path.
            RecordError($"SSH context could not be resolved ({ex.GetType().Name}).");
            return;
        }
        if (ssh == null)
        {
            return;
        }

        CaTarget target;
        IReadOnlyList<string> principals;
        try
        {
            target = _targets.Resolve(ssh.Host, ssh.Port, ssh.ViaTransportHop);
            principals = CaProvenance.Principals(_profile, ssh, target);
        }
        catch (CaTargetUnknownException ex)
        {
            RecordError(ex.Message);
            return;
        }
        catch (CaException ex)
        {
            RecordError(ex.Message);
            return;
        }

        var cacheKey = CacheKey(target, principals, ssh.ViaTransportHop);
        if (TryReuse(cacheKey))
        {
            return;
        }

        var lazy = _inflight.GetOrAdd(
            cacheKey,
            _ => new Lazy<Task<EphemeralIdentity?>>(() => IssueWithTimeoutAsync(ssh, target, principals, cacheKey)));
        try
        {
            await lazy.Value.WaitAsync(ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // The agent request went away; the shared issuance continues in the background.
        }
        finally
        {
            if (lazy.IsValueCreated && lazy.Value.IsCompleted)
            {
                _inflight.TryRemove(new KeyValuePair<string, Lazy<Task<EphemeralIdentity?>>>(cacheKey, lazy));
            }
        }
    }

    /// <summary>Clears the locked state (T77 calls this after the app-level unlock).</summary>
    public void Unlock()
    {
        lock (_gate)
        {
            if (_identity == null || EnrollmentRequired)
            {
                return;
            }
            var wasLocked = _locked;
            _locked = false;
            if (wasLocked)
            {
                Unlocked?.Invoke();
            }
        }
    }

    /// <summary>Lock/logout: destroys all keys and certificates immediately; signing returns null.</summary>
    public void Lock()
    {
        lock (_gate)
        {
            if (_locked)
            {
                return;
            }
            _locked = true;
            _broker.DestroyAll();
            DisposeClient();
        }
        LockedOrLoggedOut?.Invoke();
    }

    public async Task<bool> WaitForReadyAsync(TimeSpan timeout, CancellationToken ct)
    {
        if (State == CredentialState.Unlocked)
        {
            return true;
        }
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Handler() => tcs.TrySetResult();
        Unlocked += Handler;
        try
        {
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

    /// <summary>Drops expired identities and reports whether signing is currently possible.</summary>
    public int ExpireDue() => _broker.ExpireDue();

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _broker.Dispose();
            DisposeClient();
            _identity?.Clear();
        }
    }

    private async Task<EphemeralIdentity?> IssueWithTimeoutAsync(
        CaSshContext ssh,
        CaTarget target,
        IReadOnlyList<string> principals,
        string cacheKey)
    {
        using var cts = new CancellationTokenSource(_pollTimeout);
        try
        {
            return await IssueAsync(ssh, target, principals, cacheKey, cts.Token);
        }
        catch (OperationCanceledException)
        {
            RecordError($"Certificate issuance timed out for target {target.Hostname}.");
            return null;
        }
        catch (CaAuthenticationException ex)
        {
            OnAuthenticationRejected(ex.Message);
            return null;
        }
        catch (CaIssuanceException ex)
        {
            RecordError($"Certificate request for {target.Hostname} ended with {ex.StatusCode}.");
            return null;
        }
        catch (CaException ex)
        {
            RecordError($"Certificate issuance for {target.Hostname} failed: {ex.Message}");
            return null;
        }
    }

    private async Task<EphemeralIdentity?> IssueAsync(
        CaSshContext ssh,
        CaTarget target,
        IReadOnlyList<string> principals,
        string cacheKey,
        CancellationToken ct)
    {
        var identity = _identity ?? throw new CaAuthenticationException(
            "Device is not enrolled.", System.Net.HttpStatusCode.Unauthorized, null);
        if (identity.TokenExpired(_time.GetUtcNow()))
        {
            OnAuthenticationRejected("The device token has expired; MDM must re-enroll this device.");
            return null;
        }

        var client = GetClient(identity);
        var audit = CaProvenance.Build(
            _profile, identity.DeviceUuid, identity.Hostname, identity.Platform, ssh, target);
        var ttl = CaPolicy.ClampTtl(_profile.TtlSeconds);
        var key = _broker.Begin();
        var installed = false;
        try
        {
            var request = new CaCertificateRequestBody
            {
                PublicKey = key.PublicKeyLine,
                PublicKeyFingerprintSha256 = key.Fingerprint,
                TtlSeconds = ttl,
                Principals = principals,
                Audit = audit,
                Client = new CaClientInfo { Component = "bwssh", Version = _clientVersion },
            };
            var idempotencyKey = Guid.NewGuid().ToString("N");
            var receipt = await client.RequestCertificateAsync(
                request, identity.DeviceToken, idempotencyKey, ct);
            var status = await PollUntilDoneAsync(client, receipt, identity.DeviceToken, ct);

            var issued = status.Certificate
                         ?? throw new CaProtocolException("ISSUED status has no certificate.");
            if (issued.CertificateType != CaPolicy.UserCertificateType)
            {
                throw new CaProtocolException("The CA returned a non-user certificate.");
            }
            if (issued.CertificatePurpose is { } purpose && purpose != "STANDARD")
            {
                throw new CaProtocolException($"Unexpected certificate purpose '{purpose}'.");
            }
            var metadata = new CaIssuanceMetadata(
                target.Uuid, target.Hostname, principals, audit.ConnectionMode, audit.TransportHopUuid);
            var installedIdentity = _broker.Install(key, issued.Certificate, metadata, ttl);
            installed = true;

            if (!string.Equals(installedIdentity.Certificate.KeyId, issued.KeyId, StringComparison.Ordinal))
            {
                _broker.Destroy(installedIdentity.KeyId);
                throw new CaProtocolException("Issued certificate key_id does not match the response.");
            }
            if (!string.Equals(installedIdentity.Certificate.Fingerprint, issued.FingerprintSha256,
                    StringComparison.Ordinal))
            {
                _broker.Destroy(installedIdentity.KeyId);
                throw new CaProtocolException("Issued certificate fingerprint does not match the response.");
            }
            var drift = (installedIdentity.Certificate.ValidBefore - issued.ValidBefore).Duration();
            if (drift > TimeSpan.FromSeconds(2))
            {
                _broker.Destroy(installedIdentity.KeyId);
                throw new CaProtocolException("Issued certificate validity does not match the response.");
            }
            if (!installedIdentity.Certificate.Principals
                    .OrderBy(p => p, StringComparer.Ordinal)
                    .SequenceEqual(issued.Principals.OrderBy(p => p, StringComparer.Ordinal)))
            {
                _broker.Destroy(installedIdentity.KeyId);
                throw new CaProtocolException("Issued certificate principals do not match the response.");
            }
            _lastError = null;
            _diagnostics?.Invoke($"CA issued a certificate for target {target.Hostname}.");
            return installedIdentity;
        }
        finally
        {
            if (!installed)
            {
                key.Dispose();
            }
        }
    }

    private async Task<CaCertificateStatus> PollUntilDoneAsync(
        CaClient client,
        CaCertificateReceipt receipt,
        string deviceToken,
        CancellationToken ct)
    {
        var deadline = _time.GetUtcNow() + _pollTimeout;
        if (receipt.ExpiresAt < deadline)
        {
            deadline = receipt.ExpiresAt + TimeSpan.FromSeconds(30);
        }
        string? etag = null;
        var first = true;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            if (!first && _time.GetUtcNow() >= deadline)
            {
                throw new CaIssuanceException(CaRequestStatus.Expired, null, null);
            }
            first = false;

            var result = await client.PollCertificateAsync(
                receipt.RequestId, deviceToken, etag, CaPolicy.MaxPollWaitSeconds, ct);
            if (!result.NotModified)
            {
                var status = result.Status
                             ?? throw new CaProtocolException("Certificate poll returned no status.");
                etag = result.ETag;
                if (status.Status == CaRequestStatus.Issued)
                {
                    return status;
                }
                if (CaRequestStatus.IsTerminal(status.Status))
                {
                    throw new CaIssuanceException(status.Status, status.Failure, status.Decision);
                }
                var delay = TimeSpan.FromSeconds(Math.Clamp(status.PollAfterSeconds ?? 1, 0, 30));
                if (delay < TimeSpan.FromMilliseconds(250))
                {
                    delay = TimeSpan.FromMilliseconds(250);
                }
                await Task.Delay(delay, _time, ct);
                continue;
            }

            // 304: the server long-polled and the revision did not change.
            if (_time.GetUtcNow() >= deadline)
            {
                throw new CaIssuanceException(CaRequestStatus.Expired, null, null);
            }
        }
    }

    private bool TryReuse(string cacheKey)
    {
        var now = _time.GetUtcNow();
        foreach (var identity in _broker.Active())
        {
            if (CacheKey(identity.Metadata) == cacheKey &&
                identity.ValidBefore - now > TimeSpan.FromSeconds(60))
            {
                return true;
            }
        }
        return false;
    }

    private CaClient GetClient(CaDeviceIdentity identity)
    {
        lock (_gate)
        {
            return _client ??= _clientFactory(identity);
        }
    }

    private void OnAuthenticationRejected(string message)
    {
        lock (_gate)
        {
            _needsEnrollment = true;
            _broker.DestroyAll();
            DisposeClient();
        }
        RecordError("CA rejected the device credentials; re-enrollment is required.");
        _diagnostics?.Invoke(message);
        LockedOrLoggedOut?.Invoke();
    }

    private void RecordError(string message)
    {
        _lastError = message;
        _diagnostics?.Invoke(message);
    }

    private void DisposeClient()
    {
        _client?.Dispose();
        _client = null;
    }

    private static string CacheKey(CaTarget target, IReadOnlyList<string> principals, bool viaHop) =>
        string.Join('\u001f',
            target.Uuid,
            viaHop ? CaProvenance.ViaTransportHop : CaProvenance.Direct,
            string.Join(',', principals.OrderBy(p => p, StringComparer.Ordinal)));

    private static string CacheKey(CaIssuanceMetadata metadata) =>
        string.Join('\u001f',
            metadata.TargetUuid,
            metadata.ConnectionMode,
            string.Join(',', metadata.Principals.OrderBy(p => p, StringComparer.Ordinal)));

    private static PublicKeyEntry Describe(EphemeralIdentity identity) =>
        identity.ToPublicKeyEntry($"CA {identity.Metadata.TargetHostname}");
}
