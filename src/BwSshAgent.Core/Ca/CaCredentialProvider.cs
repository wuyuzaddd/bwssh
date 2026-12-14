using System.Collections.Concurrent;
using System.Security.Cryptography;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Ca;

/// <summary>What the CA provider is doing now; the UI renders this as an InfoBar (S9 basic UX).</summary>
public enum CaRunPhase
{
    Idle,
    Issuing,
    Issued,
    Denied,
    Expired,
    Failed,
    EnrollmentRequired,
}

public sealed record CaRunStatus(CaRunPhase Phase, string? Message, DateTimeOffset? ValidBefore = null);

/// <summary>
/// CA-mode credential provider. It owns ephemeral Ed25519 keys and certificates only; no private key is
/// ever persisted. Issuance is single-flight per target/principal set, polling stops on the contract's
/// terminal states, and lock/token-expiry/401 all fail closed with no signing.
/// </summary>
public sealed class CaCredentialProvider : ICredentialProvider, IDisposable
{
    private readonly CaMdmProfile _profile;
    private readonly CaTargetSet _targets;
    private readonly DeviceIdentityStore _store;
    private readonly Func<CaDeviceIdentity, CaClient> _clientFactory;
    private readonly Func<IReadOnlyList<ProcessNode>, CaSshContext?> _contextResolver;
    private readonly Action<string>? _diagnostics;
    private readonly TimeSpan _pollTimeout;
    private readonly TimeProvider _time;
    private readonly EphemeralKeyBroker _broker;
    private readonly ConcurrentDictionary<string, Lazy<Task<EphemeralIdentity?>>> _inflight = new();
    private readonly Lock _gate = new();
    private readonly SemaphoreSlim _reloadGate = new(1, 1);
    private readonly HashSet<Task> _inflightFlushes = new();
    private readonly HashSet<ActiveRequest> _activeRequests = new();
    private readonly string? _clientVersion;
    private readonly ISecretProtector? _auditProtector;
    private readonly bool _auditPlainText;
    private CaDeviceIdentity? _identity;
    private CaClient? _client;
    private CaAuditPipeline? _audit;
    private long _epoch;
    private bool _locked;
    private bool _needsEnrollment;
    private bool _disposed;
    private string? _lastError;
    private volatile CaRunStatus _status = new(CaRunPhase.Idle, null);

    /// <summary>Test seam: runs after all response checks and immediately before the final publish gate.</summary>
    internal Action? BeforePublish { get; set; }

    public CaCredentialProvider(
        DeviceIdentityStore store,
        CaMdmProfile profile,
        CaTargetSet targets,
        Func<CaDeviceIdentity, CaClient> clientFactory,
        Func<IReadOnlyList<ProcessNode>, CaSshContext?>? contextResolver = null,
        TimeProvider? timeProvider = null,
        Action<string>? diagnostics = null,
        TimeSpan? pollTimeout = null,
        string? clientVersion = null,
        ISecretProtector? auditProtector = null,
        bool auditPlainText = false)
    {
        _profile = profile;
        _targets = targets;
        _store = store;
        _clientFactory = clientFactory;
        _contextResolver = contextResolver ?? CaProcessContext.TryResolve;
        _time = timeProvider ?? TimeProvider.System;
        _diagnostics = diagnostics;
        _pollTimeout = pollTimeout ?? TimeSpan.FromMinutes(5);
        _clientVersion = clientVersion;
        _auditProtector = auditProtector;
        _auditPlainText = auditPlainText;
        _identity = store.LoadIdentity();
        _broker = new EphemeralKeyBroker(() => _identity?.DeviceUuid, _time);
        _audit = CreateAudit(_identity);
    }

    public event Action? Unlocked;
    public event Action? LockedOrLoggedOut;

    /// <summary>Raised whenever <see cref="Status"/> changes; subscribers must marshal to the UI thread.</summary>
    public event Action? StatusChanged;

    /// <summary>Current issuance phase for the UI (waiting / issued / denied / expired / failed).</summary>
    public CaRunStatus Status => _status;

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

    /// <summary>Local audit outbox in use, or null when the device key cannot sign batches.</summary>
    public CaAuditOutbox? AuditOutbox => SnapshotAudit()?.Outbox;

    /// <summary>Exposes the in-memory broker so tests can assert that failed issuance releases keys.</summary>
    internal EphemeralKeyBroker Broker => _broker;

    /// <summary>Number of shared issuances still tracked; lets tests prove the continuation removed its entry.</summary>
    internal int InflightCount => _inflight.Count;

    /// <summary>Drains buffered audit events, bounded by <paramref name="timeout"/>.</summary>
    public Task<CaAuditUploadResult?> FlushAuditAsync(TimeSpan timeout, CancellationToken ct = default)
    {
        Task<CaAuditUploadResult?> task;
        lock (_gate)
        {
            var audit = _audit;
            if (audit == null)
            {
                return Task.FromResult<CaAuditUploadResult?>(null);
            }
            // Register while holding the gate so ReloadIdentityAsync() can never miss a flush that was
            // started against the pipeline it is about to dispose.
            task = audit.FlushAsync(timeout, ct);
            _inflightFlushes.Add(task);
        }
        return AwaitAndRemoveAsync(task);
    }

    private async Task<CaAuditUploadResult?> AwaitAndRemoveAsync(Task<CaAuditUploadResult?> task)
    {
        try
        {
            return await task.ConfigureAwait(false);
        }
        finally
        {
            lock (_gate)
            {
                _inflightFlushes.Remove(task);
            }
        }
    }

    /// <summary>Drops expired buffered events and trims the local rejection log.</summary>
    public int CleanupAudit() => SnapshotAudit()?.Cleanup() ?? 0;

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

    public bool RequiresLocalApproval => false;

    public bool UsesCaCertificates => true;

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
        _ = FlushAuditAsync(TimeSpan.FromSeconds(10), CancellationToken.None);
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
            _ => CreateInflight(cacheKey, ssh, target, principals));
        try
        {
            await lazy.Value.WaitAsync(ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // The agent request went away; the shared issuance continues in the background and its
            // continuation removes the cache entry when it completes.
        }
    }

    /// <summary>
    /// Starts one shared issuance and schedules its removal from <see cref="_inflight"/> when it finishes.
    /// The entry is removed by key comparison so a newer issuance for the same key is never evicted.
    /// </summary>
    private Lazy<Task<EphemeralIdentity?>> CreateInflight(
        string cacheKey,
        CaSshContext ssh,
        CaTarget target,
        IReadOnlyList<string> principals)
    {
        var epoch = Volatile.Read(ref _epoch);
        Lazy<Task<EphemeralIdentity?>>? lazy = null;
        lazy = new Lazy<Task<EphemeralIdentity?>>(() =>
        {
            var task = IssueWithTimeoutAsync(ssh, target, principals, epoch);
            _ = task.ContinueWith(
                _ => _inflight.TryRemove(
                    new KeyValuePair<string, Lazy<Task<EphemeralIdentity?>>>(cacheKey, lazy!)),
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            return task;
        });
        return lazy;
    }

    /// <summary>Clears the locked state (the app-level unlock action calls this).</summary>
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
            _lastError = null;
            if (wasLocked)
            {
                Unlocked?.Invoke();
            }
        }
        SetStatus(CaRunPhase.Idle, null);
    }

    /// <summary>
    /// Re-reads the protected device identity after enrollment and clears the lock/error state.
    /// Returns false when the store still has no usable identity or the provider was disposed.
    /// The old audit pipeline stays reachable until the new one exists; the returned task is bounded by
    /// the flush timeout so a hung upload cannot block enrollment or the UI forever.
    /// </summary>
    public async Task<bool> ReloadIdentityAsync()
    {
        await _reloadGate.WaitAsync().ConfigureAwait(false);
        try
        {
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
            CaAuditPipeline? previous;
            Task[] pending;
            List<Func<CaAuditEvent>> cancellations;
            long epoch;
            lock (_gate)
            {
                _epoch++;
                epoch = _epoch;
                _inflight.Clear();
                _broker.DestroyAll();
                DisposeClient();
                // Deliberately keep _audit pointing at the old pipeline while we wait: requests that
                // are finishing (or terminal events we are about to record) must never see a null
                // pipeline and silently drop their audit trail.
                previous = _audit;
                cancellations = TakeCancellationsLocked(
                    "provider reloaded while waiting for the CA approval");
                pending = [.. _inflightFlushes];
            }

            // Close every acknowledged request on the old pipeline before it disappears, then await the
            // in-flight uploads outside the gate. ClearBatch(batchId) fences the remaining tail so a
            // straggler cannot delete the new pipeline's marker.
            RecordCancellations(previous, cancellations);
            await WaitForInFlightFlushesAsync(previous, pending, Remaining(deadline))
                .ConfigureAwait(false);

            CaDeviceIdentity? identity;
            bool unlocked;
            bool disposedNow;
            lock (_gate)
            {
                if (_disposed)
                {
                    disposedNow = true;
                    identity = null;
                    unlocked = false;
                    cancellations = [];
                }
                else
                {
                    disposedNow = false;
                    // A request may have registered while the old flush was awaited. Close it too before
                    // swapping, so its terminal event still lands on the pipeline that can persist it.
                    cancellations = TakeCancellationsLocked(
                        "provider reloaded while waiting for the CA approval");
                    identity = _store.LoadIdentity();
                    _audit = CreateAudit(identity);
                    _identity = identity;
                    _needsEnrollment = identity == null;
                    // Lock() may have run while the old flush was awaited. Only clear the lock when the
                    // epoch is unchanged and nobody locked in the meantime; otherwise keep it locked and
                    // do not fire Unlocked (the UI would otherwise show a session that cannot sign).
                    var stillCurrent = epoch == _epoch && !_locked;
                    if (stillCurrent)
                    {
                        _locked = false;
                        _lastError = null;
                    }
                    unlocked = identity != null && stillCurrent;
                }
            }
            RecordCancellations(previous, cancellations);
            await WaitForInFlightFlushesAsync(previous, [], Remaining(deadline))
                .ConfigureAwait(false);
            previous?.Dispose();
            if (disposedNow || identity == null)
            {
                return false;
            }
            if (unlocked)
            {
                SetStatus(CaRunPhase.Idle, null);
                Unlocked?.Invoke();
            }
            return true;
        }
        finally
        {
            _reloadGate.Release();
        }
    }

    private static TimeSpan Remaining(DateTime deadline)
    {
        var remaining = deadline - DateTime.UtcNow;
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    /// <summary>
    /// Terminalizes every request that has already recorded REQUEST_RECEIVED. Runs under <see cref="_gate"/>
    /// and returns the cancel-event builders so they can be recorded on the pipeline that is still
    /// current (never one that is about to be swapped out mid-flight).
    /// </summary>
    private List<Func<CaAuditEvent>> TakeCancellationsLocked(string reason)
    {
        var builds = new List<Func<CaAuditEvent>>();
        foreach (var active in _activeRequests)
        {
            if (!active.Lifecycle.TryFinish())
            {
                continue;
            }
            var captured = active;
            builds.Add(() => captured.Cancel(reason));
        }
        _activeRequests.Clear();
        return builds;
    }

    private void RecordCancellations(
        CaAuditPipeline? pipeline, IReadOnlyList<Func<CaAuditEvent>> cancellations)
    {
        if (pipeline == null || cancellations.Count == 0)
        {
            return;
        }
        foreach (var build in cancellations)
        {
            try
            {
                pipeline.Record(build());
            }
            catch (Exception ex) when (ex is CaException or InvalidOperationException or
                                           CryptographicException or ObjectDisposedException)
            {
                _diagnostics?.Invoke("Audit cancellation was not recorded: " +
                    CaRedaction.Redact(ex.Message));
            }
        }
    }

    private static async Task WaitForInFlightFlushesAsync(
        CaAuditPipeline? pipeline, Task[] pending, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        var tasks = new List<Task>(pending);
        if (pipeline != null)
        {
            var remaining = deadline - DateTime.UtcNow;
            if (remaining > TimeSpan.Zero)
            {
                tasks.Add(pipeline.FlushAsync(remaining));
            }
        }
        foreach (var task in tasks)
        {
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                return;
            }
            try
            {
                await task.WaitAsync(remaining).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // A failed/cancelled flush is surfaced through its own caller; disposal continues.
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
            _epoch++;
            _inflight.Clear();
            _broker.DestroyAll();
            DisposeClient();
        }
        SetStatus(CaRunPhase.Idle, null);
        LockedOrLoggedOut?.Invoke();
        _ = FlushAuditAsync(TimeSpan.FromSeconds(3), CancellationToken.None);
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
    public int ExpireDue()
    {
        var expired = _broker.ExpireDue();
        if (expired > 0)
        {
            SetStatus(CaRunPhase.Expired,
                L.T("证书已过期，将在下一次 SSH 连接时自动重新签发。",
                    "The certificate expired; the next SSH connection will request a new one."));
        }
        CleanupAudit();
        _ = FlushAuditAsync(TimeSpan.FromSeconds(5), CancellationToken.None);
        return expired;
    }

    public void Dispose()
    {
        CaAuditPipeline? previous;
        List<Func<CaAuditEvent>> cancellations;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _epoch++;
            _inflight.Clear();
            _broker.Dispose();
            DisposeClient();
            previous = _audit;
            _audit = null;
            // Close acknowledged requests before the audit pipeline goes away. Relying on the background
            // poll abort is too late: the poll may resume after the outbox/signer were disposed.
            cancellations = TakeCancellationsLocked(
                "provider shutdown while waiting for the CA approval");
            _identity?.Clear();
        }
        // Record on the still-valid old pipeline, then dispose it. Record() is no-throw by contract.
        RecordCancellations(previous, cancellations);
        previous?.Dispose();
    }

    private async Task<EphemeralIdentity?> IssueWithTimeoutAsync(
        CaSshContext ssh,
        CaTarget target,
        IReadOnlyList<string> principals,
        long epoch)
    {
        using var cts = new CancellationTokenSource(_pollTimeout);
        if (!IsStale(epoch))
        {
            SetStatus(CaRunPhase.Issuing,
                L.T($"正在向 CA 申请 {target.Hostname} 的证书，请稍候…",
                    $"Requesting a certificate for {target.Hostname} from the CA…"));
        }
        try
        {
            return await IssueAsync(ssh, target, principals, epoch, cts.Token);
        }
        catch (OperationCanceledException)
        {
            if (!IsStale(epoch))
            {
                RecordError(L.T($"为 {target.Hostname} 申请证书超时。", $"Certificate issuance timed out for target {target.Hostname}."));
            }
            return null;
        }
        catch (CaAuthenticationException ex)
        {
            OnAuthenticationRejected(ex.Message, epoch);
            return null;
        }
        catch (CaIssuanceException ex)
        {
            if (!IsStale(epoch))
            {
                RecordError(
                    L.T($"为 {target.Hostname} 的证书请求以 {ex.StatusCode} 结束。",
                        $"Certificate request for {target.Hostname} ended with {ex.StatusCode}."),
                    ex.StatusCode switch
                    {
                        CaRequestStatus.Denied => CaRunPhase.Denied,
                        CaRequestStatus.Expired => CaRunPhase.Expired,
                        _ => CaRunPhase.Failed,
                    });
            }
            return null;
        }
        catch (CaException ex)
        {
            if (!IsStale(epoch))
            {
                RecordError(L.T($"为 {target.Hostname} 申请证书失败：", $"Certificate issuance for {target.Hostname} failed: ") + ex.Message);
            }
            return null;
        }
        catch (ObjectDisposedException)
        {
            // Lock()/Reload() disposed the HTTP client or broker while this request was in flight.
            if (!IsStale(epoch))
            {
                RecordError(L.T($"为 {target.Hostname} 申请证书失败：", $"Certificate issuance for {target.Hostname} failed: ") +
                    "the CA client was disposed.");
            }
            return null;
        }
        catch (InvalidOperationException) when (IsStale(epoch))
        {
            return null;
        }
    }

    private async Task<EphemeralIdentity?> IssueAsync(
        CaSshContext ssh,
        CaTarget target,
        IReadOnlyList<string> principals,
        long epoch,
        CancellationToken ct)
    {
        if (IsStale(epoch))
        {
            return null;
        }
        var identity = _identity ?? throw new CaAuthenticationException(
            "Device is not enrolled.", System.Net.HttpStatusCode.Unauthorized, null);
        if (identity.TokenExpired(_time.GetUtcNow()))
        {
            OnAuthenticationRejected("The device token has expired; MDM must re-enroll this device.", epoch);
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
            // The connection-triggered request is now acknowledged by the CA: record its real request_id.
            RecordAudit(() => CaAuditEventFactory.RequestReceived(
                audit, receipt.RequestId, principals, ttl, _time.GetUtcNow()));
            // REQUEST_RECEIVED is now on disk. Every later path - success, denial, timeout, or Lock()
            // /Reload()/Dispose() landing during the poll or the publish window - must close the
            // request exactly once with a terminal event. The per-request lifecycle is guarded by
            // _gate so the publish window and the poll-abort path cannot both terminalize it.
            var lifecycle = new RequestLifecycle();
            var active = new ActiveRequest(lifecycle, reason => CaAuditEventFactory.RequestCancelled(
                audit, receipt.RequestId, principals, ttl, _time.GetUtcNow(), reason));
            lock (_gate)
            {
                _activeRequests.Add(active);
            }
            bool Finish(Func<CaAuditEvent> build)
            {
                if (!TryFinishRequest(active, build))
                {
                    return false;
                }
                FlushAuditSoon();
                return true;
            }
            try
            {
                CaCertificateStatus status;
                try
                {
                    status = await PollUntilDoneAsync(client, receipt, identity.DeviceToken, ct);
                }
                catch (CaIssuanceException ex)
                {
                    Finish(() => TerminalEvent(audit, receipt.RequestId, principals, ttl, ex));
                    throw;
                }
                catch (OperationCanceledException)
                {
                    Finish(() => IsReset(epoch)
                        ? CaAuditEventFactory.RequestCancelled(
                            audit, receipt.RequestId, principals, ttl, _time.GetUtcNow(),
                            "provider locked or reset while waiting for the CA approval")
                        : CaAuditEventFactory.IssuanceTimedOut(
                            audit, receipt.RequestId, principals, ttl, _time.GetUtcNow()));
                    throw;
                }
                catch (Exception)
                {
                    // Poll failures other than a CA terminal status include ObjectDisposedException /
                    // HttpRequestException when Lock() disposes the client mid-flight; never leave the
                    // acknowledged request dangling.
                    Finish(() => IsReset(epoch)
                        ? CaAuditEventFactory.RequestCancelled(
                            audit, receipt.RequestId, principals, ttl, _time.GetUtcNow(),
                            "provider locked or reset while waiting for the CA approval")
                        : CaAuditEventFactory.IssuanceFailed(
                            audit, receipt.RequestId, principals, ttl, _time.GetUtcNow(),
                            "issuance failed: the certificate poll did not complete"));
                    throw;
                }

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

                // Lock/Reload may have destroyed broker material between Begin() and here. Never publish
                // a certificate that a concurrent Lock() has already invalidated.
                var reset = false;
                lock (_gate)
                {
                    if (IsReset(epoch))
                    {
                        _broker.Destroy(installedIdentity.KeyId);
                        reset = true;
                    }
                }
                if (reset)
                {
                    Finish(() => CaAuditEventFactory.RequestCancelled(
                        audit, receipt.RequestId, principals, ttl, _time.GetUtcNow(),
                        "provider locked or reset while the certificate was being issued"));
                    throw new CaProtocolException(
                        "The provider was locked or reset while the certificate was being issued.");
                }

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
                BeforePublish?.Invoke();
                // Re-check under the provider gate immediately before publishing. A Lock() that lands in
                // the install->publish window must never leave a certificate_issued audit event or an
                // Issued status behind; destroy the just-installed key/certificate and return silently.
                var cancelled = false;
                lock (_gate)
                {
                    if (IsReset(epoch))
                    {
                        _broker.Destroy(installedIdentity.KeyId);
                        cancelled = true;
                    }
                    else
                    {
                        _lastError = null;
                        _diagnostics?.Invoke($"CA issued a certificate for target {target.Hostname}.");
                        TryFinishRequest(active, () => CaAuditEventFactory.CertificateIssued(
                            audit, receipt.RequestId, issued, ttl, _time.GetUtcNow()));
                        SetStatus(CaRunPhase.Issued,
                            L.T($"已为 {target.Hostname} 签发证书，有效期至 {installedIdentity.ValidBefore.LocalDateTime:yyyy-MM-dd HH:mm:ss}。",
                                $"Issued a certificate for {target.Hostname}, valid until {installedIdentity.ValidBefore.LocalDateTime:yyyy-MM-dd HH:mm:ss}."),
                            installedIdentity.ValidBefore);
                    }
                }
                if (cancelled)
                {
                    // The request_received event is already recorded; close it instead of leaving a
                    // dangling request when Lock() wins the install->publish window.
                    Finish(() => CaAuditEventFactory.RequestCancelled(
                        audit, receipt.RequestId, principals, ttl, _time.GetUtcNow(),
                        "provider locked while publishing the certificate"));
                    return null;
                }
                FlushAuditSoon();
                return installedIdentity;
            }
            finally
            {
                // Any path that has not terminated the request above (install/validation failure, a
                // Lock() during install, or an unexpected protocol error) closes it exactly once.
                Finish(() => IsReset(epoch)
                    ? CaAuditEventFactory.RequestCancelled(
                        audit, receipt.RequestId, principals, ttl, _time.GetUtcNow(),
                        "provider locked or reset while the certificate was being issued")
                    : CaAuditEventFactory.IssuanceFailed(
                        audit, receipt.RequestId, principals, ttl, _time.GetUtcNow(),
                        "issuance failed"));
            }
        }
        finally
        {
            if (!installed)
            {
                // Install() already removes a key it rejected; this covers every earlier failure too and
                // keeps the broker's pending-key dictionary bounded across repeated failed issuance.
                _broker.Destroy(key.KeyId);
            }
        }
    }

    private CaAuditPipeline? SnapshotAudit()
    {
        lock (_gate)
        {
            return _audit;
        }
    }

    private void FlushAuditSoon() =>
        _ = FlushAuditAsync(TimeSpan.FromSeconds(20), CancellationToken.None);

    private void RecordAudit(Func<CaAuditEvent> build, bool flush = true)
    {
        var pipeline = SnapshotAudit();
        if (pipeline == null)
        {
            return;
        }
        try
        {
            if (pipeline.Record(build()) && flush)
            {
                _ = FlushAuditAsync(TimeSpan.FromSeconds(20), CancellationToken.None);
            }
        }
        catch (Exception ex) when (ex is CaException or InvalidOperationException or CryptographicException)
        {
            _diagnostics?.Invoke("Audit event was not recorded: " + CaRedaction.Redact(ex.Message));
        }
    }

    /// <summary>
    /// Records the one terminal audit event for an acknowledged request. The per-request
    /// <see cref="RequestLifecycle"/> makes this idempotent, so a reload/shutdown pass, a poll abort and
    /// the publish-window cancellation can never both close the same request.
    /// </summary>
    private bool TryFinishRequest(ActiveRequest active, Func<CaAuditEvent> build)
    {
        lock (_gate)
        {
            if (!active.Lifecycle.TryFinish())
            {
                return false;
            }
            _activeRequests.Remove(active);
        }
        RecordAudit(build, flush: false);
        return true;
    }

    private CaAuditEvent TerminalEvent(
        CaAuditContext audit,
        string requestId,
        IReadOnlyList<string> principals,
        int ttl,
        CaIssuanceException ex) =>
        ex.StatusCode switch
        {
            CaRequestStatus.Denied => CaAuditEventFactory.IssuanceFailed(
                audit, requestId, principals, ttl, _time.GetUtcNow(),
                "request denied" + (ex.Decision?.Reason is { } reason
                    ? ": " + reason
                    : ex.Decision?.ApproverAccount is { } approver ? " by " + approver : "")),
            CaRequestStatus.Expired => CaAuditEventFactory.RequestExpired(
                audit, requestId, principals, ttl, _time.GetUtcNow()),
            CaRequestStatus.Cancelled => CaAuditEventFactory.RequestCancelled(
                audit, requestId, principals, ttl, _time.GetUtcNow(), "request cancelled"),
            CaRequestStatus.Failed => CaAuditEventFactory.IssuanceFailed(
                audit, requestId, principals, ttl, _time.GetUtcNow(),
                ex.Failure is { } failure ? $"{failure.Code}: {failure.Message}" : "issuance failed"),
            _ => CaAuditEventFactory.IssuanceFailed(
                audit, requestId, principals, ttl, _time.GetUtcNow(), "issuance failed: " + ex.StatusCode),
        };

    private CaAuditPipeline? CreateAudit(CaDeviceIdentity? identity)
    {
        if (identity == null || string.IsNullOrEmpty(identity.DeviceToken))
        {
            return null;
        }
        try
        {
            return new CaAuditPipeline(new CaAuditPipelineOptions
            {
                Directory = Path.Combine(_store.DirectoryPath, "audit-outbox"),
                Identity = identity,
                ClientFactory = () => _clientFactory(identity),
                Time = _time,
                Diagnostics = _diagnostics,
                Protector = _auditProtector,
                PlainText = _auditPlainText,
                Unauthorized = () => OnAuthenticationRejected(
                    "The CA rejected the device credentials during audit upload."),
            });
        }
        catch (Exception ex) when (ex is CaException or CryptographicException or
                                       IOException or UnauthorizedAccessException)
        {
            _diagnostics?.Invoke("CA audit outbox is unavailable: " + CaRedaction.Redact(ex.Message));
            return null;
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

    private void OnAuthenticationRejected(string message, long? epoch = null)
    {
        lock (_gate)
        {
            if (epoch is { } expected && IsStale(expected))
            {
                return;
            }
            _epoch++;
            _inflight.Clear();
            _needsEnrollment = true;
            _broker.DestroyAll();
            DisposeClient();
        }
        _lastError = L.T("CA 拒绝了设备凭据，需要重新注册。", "CA rejected the device credentials; re-enrollment is required.");
        _diagnostics?.Invoke(message);
        SetStatus(CaRunPhase.EnrollmentRequired, _lastError);
        LockedOrLoggedOut?.Invoke();
    }

    private bool IsStale(long epoch) => Volatile.Read(ref _epoch) != epoch;

    /// <summary>True when this issuance must not publish because the provider was locked/reset.</summary>
    private bool IsReset(long epoch)
    {
        lock (_gate)
        {
            return _disposed || _locked || IsStale(epoch);
        }
    }

    /// <summary>Per-request terminal-event latch; <see cref="TryFinish"/> runs under the provider gate.</summary>
    private sealed class RequestLifecycle
    {
        private bool _finished;

        public bool TryFinish()
        {
            if (_finished)
            {
                return false;
            }
            _finished = true;
            return true;
        }
    }

    /// <summary>
    /// An acknowledged request that still needs a terminal event. Registered under the provider gate so
    /// reload/shutdown can close it on the current pipeline instead of losing it when the poll aborts.
    /// </summary>
    private sealed class ActiveRequest(RequestLifecycle lifecycle, Func<string, CaAuditEvent> cancel)
    {
        public RequestLifecycle Lifecycle { get; } = lifecycle;

        public CaAuditEvent Cancel(string reason) => cancel(reason);
    }

    private void RecordError(string message, CaRunPhase phase = CaRunPhase.Failed)
    {
        _lastError = message;
        _diagnostics?.Invoke(message);
        SetStatus(phase, message);
    }

    private void SetStatus(CaRunPhase phase, string? message, DateTimeOffset? validBefore = null)
    {
        _status = new CaRunStatus(phase, message, validBefore);
        StatusChanged?.Invoke();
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
