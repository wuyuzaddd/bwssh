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
public sealed class CaCredentialProvider : ICredentialProvider, IBreakGlassAgentSink, IDisposable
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
    private readonly LocalGrantService? _localGrants;
    private BreakGlassInstalledIdentity? _breakGlass;
    private CaDeviceIdentity? _identity;
    private CaClient? _client;
    private CaAuditPipeline? _audit;
    private long _epoch;
    private long _identityEpoch;
    // Bumped under _gate every time Unlocked is published. A reload captures it before draining so a
    // lock/unlock cycle that already notified during that drain is not announced a second time.
    private long _unlockGeneration;
    private int _auditGenerations;
    private bool _locked;
    private bool _reloading;
    private bool _needsEnrollment;
    private bool _disposed;
    private string? _lastError;
    private volatile CaRunStatus _status = new(CaRunPhase.Idle, null);
    // Mirrors whether the published status currently asks for re-enrollment, so the reload swap never
    // has to read a partially synchronized status object to decide what to clear.
    private volatile bool _enrollmentRequiredPublished;

    /// <summary>Test seam: runs after all response checks and immediately before the final publish gate.</summary>
    internal Action? BeforePublish { get; set; }

    /// <summary>Test seam: runs after the CA acknowledged a request and before it is registered for audit.</summary>
    internal Action? BeforeRegisterActive { get; set; }

    /// <summary>Test seam: lets a test fail audit pipeline creation without touching real storage.</summary>
    internal Func<CaDeviceIdentity, CaAuditPipeline?>? AuditFactoryForTest { get; set; }

    /// <summary>Test seam: lets a test make the cancellation-event factory throw under the provider gate.</summary>
    internal Func<string, CaAuditEvent>? ActiveRequestCancelFactoryForTest { get; set; }

    /// <summary>Bounded drain before an identity reload swaps the audit pipeline; test seam.</summary>
    internal TimeSpan ReloadDrainTimeout { get; set; } = TimeSpan.FromSeconds(5);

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
        bool auditPlainText = false,
        LocalGrantService? localGrants = null)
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
        _localGrants = localGrants;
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
    public bool EnrollmentRequired => !IsIdentityUsable(_identity);

    /// <summary>
    /// Single identity-usability predicate: the identity must exist, must not have been invalidated
    /// by a CA rejection, and its device token must not be expired. Every usability decision (state,
    /// reload messaging, issuance) uses this so an expired token can never be reported as usable.
    /// </summary>
    private bool IsIdentityUsable(CaDeviceIdentity? identity) =>
        identity != null && !_needsEnrollment && !identity.TokenExpired(_time.GetUtcNow());

    /// <summary>Last safe-to-display issuance error (never contains key material or tokens).</summary>
    public string? LastError => _lastError;

    public string? DeviceUuid => _identity?.DeviceUuid;

    /// <summary>Local audit outbox in use, or null when the device key cannot sign batches.</summary>
    public CaAuditOutbox? AuditOutbox => SnapshotAudit()?.Outbox;

    /// <summary>Exposes the in-memory broker so tests can assert that failed issuance releases keys.</summary>
    internal EphemeralKeyBroker Broker => _broker;

    /// <summary>Number of shared issuances still tracked; lets tests prove the continuation removed its entry.</summary>
    internal int InflightCount => _inflight.Count;

    /// <summary>Number of acknowledged requests still awaiting their terminal audit event.</summary>
    internal int ActiveRequestCount
    {
        get
        {
            lock (_gate)
            {
                return _activeRequests.Count;
            }
        }
    }

    /// <summary>Number of audit pipelines created so far; lets tests prove reload drains before swapping.</summary>
    internal int AuditPipelineGenerations => Volatile.Read(ref _auditGenerations);

    /// <summary>Drains buffered audit events, bounded by <paramref name="timeout"/>.</summary>
    public Task<CaAuditUploadResult?> FlushAuditAsync(TimeSpan timeout, CancellationToken ct = default)
    {
        Task<CaAuditUploadResult?> task;
        lock (_gate)
        {
            var audit = _audit;
            if (audit == null || _reloading)
            {
                // Reload must drain the old pipeline before creating the new one; a flush started
                // during the drain would make the old uploader race the replacement's inflight marker.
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
            var now = _time.GetUtcNow();
            BreakGlassInstalledIdentity? breakGlass;
            lock (_gate)
            {
                breakGlass = _breakGlass;
            }
            var keys = _broker.Active().Select(Describe).ToList();
            if (breakGlass != null && !breakGlass.IsExpired(now))
            {
                keys.Add(breakGlass.ToPublicKeyEntry());
            }
            return keys;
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
        if (identity != null)
        {
            return Describe(identity);
        }
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            if (_breakGlass is { } breakGlass && !breakGlass.IsExpired(now) &&
                breakGlass.CertificateBlob.AsSpan().SequenceEqual(blob))
            {
                return breakGlass.ToPublicKeyEntry();
            }
        }
        return null;
    }

    public byte[]? Sign(string keyId, ReadOnlySpan<byte> data, uint flags)
    {
        if (State != CredentialState.Unlocked)
        {
            return null;
        }
        lock (_gate)
        {
            if (_breakGlass is { } breakGlass &&
                string.Equals(breakGlass.KeyId, keyId, StringComparison.Ordinal))
            {
                return breakGlass.IsExpired(_time.GetUtcNow())
                    ? null
                    : breakGlass.Sign(data, flags);
            }
        }
        return _broker.Sign(keyId, data, flags);
    }

    /// <summary>Installs the activated cached BreakGlass certificate as an additional agent identity.</summary>
    public void InstallBreakGlassIdentity(BreakGlassInstalledIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        lock (_gate)
        {
            if (_disposed || _locked)
            {
                identity.Dispose();
                throw new CaBreakGlassException(
                    "The BreakGlass identity cannot be installed while the provider is locked or disposed.",
                    "provider_unavailable");
            }
            _breakGlass?.Dispose();
            _breakGlass = identity;
        }
        StatusChanged?.Invoke();
    }

    public void ClearBreakGlassIdentity()
    {
        bool changed;
        lock (_gate)
        {
            changed = _breakGlass != null;
            _breakGlass?.Dispose();
            _breakGlass = null;
        }
        if (changed)
        {
            StatusChanged?.Invoke();
        }
    }

    /// <summary>Appends an audit event (for example a BreakGlass activation) to the shared pipeline.</summary>
    public bool RecordAuditEvent(CaAuditEvent e)
    {
        var pipeline = SnapshotAudit();
        return pipeline != null && pipeline.Record(e);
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

        var processIdentity = client.Chain.Count > 0
            ? ProcessInfo.GrantTarget(client.Chain).Identity
            : null;
        var lazy = _inflight.GetOrAdd(
            cacheKey,
            _ => CreateInflight(cacheKey, ssh, target, principals, processIdentity));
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
        IReadOnlyList<string> principals,
        string? processIdentity)
    {
        var epoch = Volatile.Read(ref _epoch);
        Lazy<Task<EphemeralIdentity?>>? lazy = null;
        lazy = new Lazy<Task<EphemeralIdentity?>>(() =>
        {
            var task = IssueWithTimeoutAsync(ssh, target, principals, processIdentity, epoch);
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
            if (_identity == null || EnrollmentRequired || !_locked)
            {
                // Already unlocked (for example a duplicate toast action) is a no-op: it must not
                // bump the key generation, drop an in-flight issuance, or clear a reload-drain error.
                return;
            }
            _epoch++;
            _inflight.Clear();
            _locked = false;
            _lastError = null;
            _unlockGeneration++;
            Unlocked?.Invoke();
        }
        SetStatus(CaRunPhase.Idle, null);
    }

    /// <summary>
    /// Re-reads the protected device identity after enrollment and clears the lock/error state.
    /// Returns false when the store still has no usable identity or the provider was disposed.
    /// The old audit pipeline is terminalized, drained and quiesced before its replacement is created,
    /// so an old uploader can never resume the new pipeline's in-flight marker. The wait is bounded by
    /// the flush timeout so a hung upload cannot block enrollment or the UI forever.
    /// </summary>
    public async Task<bool> ReloadIdentityAsync()
    {
        await _reloadGate.WaitAsync().ConfigureAwait(false);
        try
        {
            var deadline = DateTime.UtcNow + ReloadDrainTimeout;
            CaAuditPipeline? previous;
            Task[] pending;
            long epoch;
            long identityEpoch;
            long unlockGeneration;
            lock (_gate)
            {
                _epoch++;
                epoch = _epoch;
                identityEpoch = _identityEpoch;
                unlockGeneration = _unlockGeneration;
                _reloading = true;
                // Keep the broker, client and identity intact until the old uploader is proven
                // quiescent: a timed-out reload must be able to keep using the old identity.
                // Keep _audit pointing at the old pipeline while it drains. Every acknowledged request
                // is terminalized here, under the same gate, so its received/terminal pair can never
                // straddle a pipeline swap.
                previous = _audit;
                TerminalizeActiveRequestsLocked("provider reloaded while waiting for the CA approval");
                pending = [.. _inflightFlushes];
            }

            // Drain the old pipeline *before* the replacement exists. FlushAuditAsync() is a no-op
            // while _reloading, so no new uploader can start on the old outbox after this point.
            var drained = await WaitForInFlightFlushesAsync(previous, pending, Remaining(deadline))
                .ConfigureAwait(false);
            if (!drained)
            {
                // Never create a second pipeline while the old uploader may still own inflight.json:
                // the new pipeline would resume the marker with a different device key. Fail the
                // reload and keep the old identity/pipeline usable unless a drain-time 401 already
                // invalidated that identity.
                var keptMessage = L.T(
                    "无法切换 CA 身份：上一次审计上传尚未完成，已保留当前身份，请稍后重试。",
                    "Could not switch the CA identity: the previous audit upload did not finish. The current identity was kept; try again later.");
                var invalidatedMessage = L.T(
                    "无法切换 CA 身份：上一次审计上传尚未完成，当前身份已失效。",
                    "Could not switch the CA identity: the previous audit upload did not finish and the current identity is no longer usable.");
                bool loggedOut;
                lock (_gate)
                {
                    _reloading = false;
                    _inflight.Clear();
                    _diagnostics?.Invoke(
                        "CA identity reload aborted: the previous audit upload did not drain in time.");
                    loggedOut = FailReloadLocked(keptMessage, invalidatedMessage);
                }
                if (loggedOut)
                {
                    LockedOrLoggedOut?.Invoke();
                }
                return false;
            }

            CaDeviceIdentity? identity;
            bool unlocked;
            bool disposedNow;
            bool reloadSucceeded;
            bool swapped = false;
            bool notifyLoggedOut = false;
            lock (_gate)
            {
                if (_disposed)
                {
                    disposedNow = true;
                    identity = null;
                    reloadSucceeded = false;
                    swapped = true;
                    _reloading = false;
                }
                else
                {
                    disposedNow = false;
                    // Defensive: registrations that arrived during the drain were closed immediately
                    // because the epoch is stale, but never swap with a tracked request outstanding.
                    TerminalizeActiveRequestsLocked(
                        "provider reloaded while waiting for the CA approval");
                    identity = _store.LoadIdentity();
                    var identityMissingMessage = L.T(
                        "注册完成，但无法读取新的设备身份；请重新注册。",
                        "Enrollment completed, but the new device identity could not be read; re-enrollment is required.");
                    var identityExpiredMessage = L.T(
                        "注册完成，但设备身份令牌已过期；请重新注册。",
                        "Enrollment completed, but the device identity token has expired; re-enrollment is required.");
                    // A successful swap gets a fresh identity generation even when the token text did
                    // not change: the replacement pipeline must not inherit callbacks from the old one.
                    var nextIdentityEpoch = _identityEpoch + 1;
                    var replacement = CreateAudit(identity, nextIdentityEpoch);
                    if (identity != null && replacement == null)
                    {
                        // Fail closed at reload time (rather than succeeding and aborting every later
                        // Prepare). Keep the drained old pipeline and identity usable until the
                        // audit directory is repaired, unless a drain-time 401 already invalidated it.
                        var keptMessage = L.T(
                            "无法切换 CA 身份：审计通道不可用，已保留当前身份，请检查审计目录后重试。",
                            "Could not switch the CA identity: the audit pipeline is unavailable. The current identity was kept; check the audit directory and try again.");
                        var invalidatedMessage = L.T(
                            "无法切换 CA 身份：审计通道不可用，当前身份已失效。",
                            "Could not switch the CA identity: the audit pipeline is unavailable and the current identity is no longer usable.");
                        // The reloaded copy is discarded, so its mTLS private key must not linger.
                        identity.Clear();
                        _reloading = false;
                        _diagnostics?.Invoke(
                            "CA identity reload aborted: the audit pipeline is unavailable.");
                        // Set the error unconditionally (like the identity-null path): a Lock/Unlock
                        // that raced the drain must not leave an unrelated stale error visible.
                        notifyLoggedOut = FailReloadLocked(keptMessage, invalidatedMessage);
                        reloadSucceeded = false;
                    }
                    else
                    {
                        swapped = true;
                        var hadIdentity = _identity != null;
                        // Lock()/Unlock() may have run while the old flush was awaited, and an audit
                        // 401 may have invalidated the *old* identity generation during the drain.
                        // A lock keeps the provider locked; a drain-time 401 is dropped by
                        // PublishAuthenticationRejected and only ever reaches the caller that reports
                        // the reload's own failure. Unlock() already notified the user for this drain,
                        // so the swap must not publish a duplicate Unlocked for the same transition.
                        var rejectedDuringDrain = _identityEpoch != identityEpoch;
                        var alreadyNotified = _unlockGeneration != unlockGeneration;
                        _identityEpoch = nextIdentityEpoch;
                        _inflight.Clear();
                        _broker.DestroyAll();
                        _breakGlass?.Dispose();
                        _breakGlass = null;
                        DisposeClient();
                        _identity?.Clear();
                        _identity = identity;
                        _audit = replacement;
                        _needsEnrollment = identity == null;
                        var identityUsable = IsIdentityUsable(identity);
                        var enrollmentWasPublished = _enrollmentRequiredPublished;
                        var stillCurrent = (epoch == _epoch || rejectedDuringDrain) && !_locked;
                        // A Lock() that raced the drain keeps the provider locked; the swapped identity
                        // is authoritative for everything else: an unrelated earlier error (or a
                        // superseded drain-time 401) must never stay visible, and a readable, unexpired
                        // identity is never reported as "re-enrollment required", not even while locked.
                        _lastError = identity == null
                            ? identityMissingMessage
                            : !identityUsable
                                ? identityExpiredMessage
                                : null;
                        unlocked = identityUsable && stillCurrent && !alreadyNotified;
                        // Clear the drain phase before publishing state: a subscriber may start an
                        // issuance from Unlocked and must not see a rejected audit flush or stale epoch.
                        _reloading = false;
                        if (unlocked)
                        {
                            // The decision above was made under this gate and nothing can re-lock between
                            // it and the event, so a reload cannot publish Unlocked after a later Lock().
                            _unlockGeneration++;
                            SetStatus(CaRunPhase.Idle, null);
                            Unlocked?.Invoke();
                        }
                        else if (identity != null && !identityUsable)
                        {
                            // A readable identity with an expired token cannot sign: report the same
                            // re-enrollment phase a published 401 would instead of leaving a stale
                            // Issued/Idle status next to LoggedOut state.
                            SetStatus(CaRunPhase.EnrollmentRequired, identityExpiredMessage);
                            notifyLoggedOut = hadIdentity && !_locked && !enrollmentWasPublished;
                        }
                        else if (identity != null && _enrollmentRequiredPublished)
                        {
                            // A rejection that arrived before the reload started, or while locked,
                            // described an identity this swap has already replaced.
                            SetStatus(CaRunPhase.Idle, null);
                        }
                        else if (identity == null)
                        {
                            // No readable identity means the provider cannot sign at all: report the same
                            // phase a published 401 would, and tell subscribers the keys are gone unless
                            // Lock() already did that for this cycle.
                            SetStatus(CaRunPhase.EnrollmentRequired, identityMissingMessage);
                            notifyLoggedOut = hadIdentity && !_locked;
                        }
                        reloadSucceeded = identityUsable;
                    }
                }
            }
            if (notifyLoggedOut)
            {
                LockedOrLoggedOut?.Invoke();
            }
            // Drain and quiesce completed before the swap; the old pipeline has no uploader left. On a
            // failed reload the old pipeline stays current and must not be disposed.
            if (swapped)
            {
                previous?.Dispose();
            }
            if (disposedNow || !reloadSucceeded)
            {
                return false;
            }
            return true;
        }
        finally
        {
            lock (_gate)
            {
                _reloading = false;
            }
            _reloadGate.Release();
        }
    }

    private static TimeSpan Remaining(DateTime deadline)
    {
        var remaining = deadline - DateTime.UtcNow;
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    /// <summary>User-facing reason shared by every path that requires re-enrollment.</summary>
    private static string ReenrollmentRejection => L.T(
        "CA 拒绝了设备凭据，需要重新注册。",
        "CA rejected the device credentials; re-enrollment is required.");

    /// <summary>User-facing reason when the device token expired on its own.</summary>
    private static string TokenExpiredReenrollment => L.T(
        "设备令牌已过期，需要重新注册。",
        "The device token has expired; re-enrollment is required.");

    /// <summary>
    /// Publishes a failed identity reload. When the loaded identity is not usable
    /// (<see cref="IsIdentityUsable"/>), the reload must not claim it was kept: the message and phase
    /// say re-enrollment is required, using the specific reason (rejected credentials or an expired
    /// token), exactly like a published 401 would. Returns true when the caller must raise
    /// <see cref="LockedOrLoggedOut"/> after releasing the gate.
    /// </summary>
    private bool FailReloadLocked(string keptMessage, string invalidatedMessage)
    {
        if (IsIdentityUsable(_identity))
        {
            _lastError = keptMessage;
            SetStatus(CaRunPhase.Failed, keptMessage);
            return false;
        }

        string failure;
        if (_identity == null)
        {
            failure = L.T(
                "无法切换 CA 身份：本机没有可用的设备身份，请重新注册。",
                "Could not switch the CA identity: there is no usable device identity; re-enrollment is required.");
        }
        else if (_needsEnrollment)
        {
            // With an identity still loaded, _needsEnrollment can only come from InvalidateIdentityLocked:
            // the device credentials were rejected, so append the rejection reason instead of a retry hint.
            failure = invalidatedMessage + " " + ReenrollmentRejection;
        }
        else
        {
            // The identity exists and was not rejected, so the only remaining reason it is unusable is
            // an expired device token. "The identity was kept; try again later" would be a lie.
            failure = L.T("无法切换 CA 身份：", "Could not switch the CA identity: ") +
                TokenExpiredReenrollment;
        }

        // A rejection published before the reload already notified subscribers; a 401 dropped during
        // this drain did not, so this failure is then the only notification. Capture the marker before
        // SetStatus flips it for the status being published here.
        var alreadyPublished = _enrollmentRequiredPublished;
        _lastError = failure;
        SetStatus(CaRunPhase.EnrollmentRequired, failure);
        return !_locked && !alreadyPublished;
    }

    /// <summary>
    /// Terminalizes every acknowledged request under <see cref="_gate"/>, writing the terminal event on
    /// the pipeline that is still current before the request is forgotten. A reload/shutdown therefore
    /// cannot leave a REQUEST_RECEIVED behind that the next pipeline can no longer close.
    /// </summary>
    private void TerminalizeActiveRequestsLocked(string reason)
    {
        var pipeline = _audit;
        foreach (var active in _activeRequests)
        {
            if (!active.Lifecycle.TryFinish())
            {
                continue;
            }
            if (pipeline != null)
            {
                TryRecordLocked(pipeline, () => active.Cancel(reason));
            }
        }
        _activeRequests.Clear();
    }

    /// <summary>
    /// Waits for every flush registered against the old pipeline plus one final drain. Returns false
    /// when the deadline expires, which means the old uploader may still write inflight.json: callers
    /// must not swap in a replacement pipeline in that case. A task that finished by the deadline is
    /// not a timeout, even when no budget is left to await it.
    /// </summary>
    internal static async Task<bool> WaitForInFlightFlushesAsync(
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
                if (task.IsCompleted)
                {
                    continue;
                }
                return false;
            }
            try
            {
                await task.WaitAsync(remaining).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                return false;
            }
            catch (Exception)
            {
                // A failed/cancelled flush is surfaced through its own caller; disposal continues.
            }
        }
        return true;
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
            _breakGlass?.Dispose();
            _breakGlass = null;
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
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _epoch++;
            _identityEpoch++;
            _inflight.Clear();
            _broker.Dispose();
            _breakGlass?.Dispose();
            _breakGlass = null;
            DisposeClient();
            previous = _audit;
            // Close acknowledged requests on the still-current pipeline before detaching it. The
            // received/terminal pair is written while holding the gate, so a poll abort can never
            // append a terminal event after the pipeline is gone.
            TerminalizeActiveRequestsLocked(
                "provider shutdown while waiting for the CA approval");
            _audit = null;
            _identity?.Clear();
        }
        previous?.Dispose();
    }

    private async Task<EphemeralIdentity?> IssueWithTimeoutAsync(
        CaSshContext ssh,
        CaTarget target,
        IReadOnlyList<string> principals,
        string? processIdentity,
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
            return await IssueAsync(ssh, target, principals, processIdentity, epoch, cts.Token);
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
        string? processIdentity,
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
            CaLocalGrant? localGrant = null;
            if (_localGrants != null && principals.Count == 1 && !string.IsNullOrEmpty(processIdentity))
            {
                // Auto-sign is only a presetting of LocalGrant: when enabled and re-authenticated,
                // mint/reuse a grant bound to this exact device, process instance, target, principal
                // and ephemeral public-key fingerprint. Otherwise no local_grant is sent.
                try
                {
                    localGrant = _localGrants.TryGetOrCreateAutoSignGrant(new LocalGrantScope(
                        identity.DeviceUuid,
                        processIdentity,
                        target.Uuid,
                        principals[0],
                        key.Fingerprint));
                }
                catch (CaException ex)
                {
                    // A malformed process identity must not block the ordinary CA approval path.
                    _diagnostics?.Invoke("LocalGrant was not attached: " + ex.Message);
                    localGrant = null;
                }
            }
            var request = new CaCertificateRequestBody
            {
                PublicKey = key.PublicKeyLine,
                PublicKeyFingerprintSha256 = key.Fingerprint,
                TtlSeconds = ttl,
                Principals = principals,
                Audit = audit,
                LocalGrant = localGrant,
                Client = new CaClientInfo { Component = "bwssh", Version = _clientVersion },
            };
            var idempotencyKey = Guid.NewGuid().ToString("N");
            var receipt = await client.RequestCertificateAsync(
                request, identity.DeviceToken, idempotencyKey, ct);
            BeforeRegisterActive?.Invoke();
            // Register the acknowledged request and append REQUEST_RECEIVED inside the same provider
            // gate. A reload/shutdown either sees a fully registered request (and terminalizes it) or
            // arrives before registration, in which case this stale request is closed immediately on
            // the current pipeline instead of leaving a dangling REQUEST_RECEIVED behind.
            var active = RegisterActiveRequest(
                audit, receipt.RequestId, principals, ttl, epoch, out var aborted,
                out var auditUnavailable);
            if (auditUnavailable)
            {
                throw new CaAuditException(
                    "The certificate request was aborted because its audit record could not be written.");
            }
            if (aborted)
            {
                throw new CaProtocolException(
                    "The provider was locked or reloaded before the certificate request could be tracked.");
            }
            if (active != null)
            {
                FlushAuditSoon();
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

    /// <summary>
    /// Registers an acknowledged CA request and records REQUEST_RECEIVED while holding <see cref="_gate"/>.
    /// If the provider was locked/reloaded before registration, both received and terminal events are
    /// written here on the current pipeline and the caller aborts; otherwise the request is tracked for
    /// exactly one later terminal event.
    /// </summary>
    private ActiveRequest? RegisterActiveRequest(
        CaAuditContext audit,
        string requestId,
        IReadOnlyList<string> principals,
        int ttl,
        long epoch,
        out bool aborted,
        out bool auditUnavailable)
    {
        aborted = false;
        auditUnavailable = false;
        lock (_gate)
        {
            var pipeline = _audit;
            if (pipeline == null)
            {
                // Without a pipeline REQUEST_RECEIVED cannot be recorded. Continue polling/installing
                // would create an unaudited certificate, so fail this request closed.
                aborted = IsResetLocked(epoch);
                auditUnavailable = !aborted;
                return null;
            }
            var active = new ActiveRequest(new RequestLifecycle(),
                ActiveRequestCancelFactoryForTest ?? (reason =>
                    CaAuditEventFactory.RequestCancelled(
                        audit, requestId, principals, ttl, _time.GetUtcNow(), reason)));
            if (IsResetLocked(epoch))
            {
                aborted = true;
                if (TryRecordLocked(pipeline, () => CaAuditEventFactory.RequestReceived(
                        audit, requestId, principals, ttl, _time.GetUtcNow())))
                {
                    TryRecordLocked(pipeline, () => active.Cancel(
                        "provider locked or reloaded before the request was tracked"));
                }
                return null;
            }
            _activeRequests.Add(active);
            if (!TryRecordLocked(pipeline, () => CaAuditEventFactory.RequestReceived(
                    audit, requestId, principals, ttl, _time.GetUtcNow())))
            {
                // No half-registered request: the caller aborts without polling or installing, and
                // the terminal latch is never left behind in _activeRequests.
                _activeRequests.Remove(active);
                auditUnavailable = true;
                return null;
            }
            return active;
        }
    }

    /// <summary>Records on the pipeline that was current under <see cref="_gate"/>; never throws.</summary>
    private bool TryRecordLocked(CaAuditPipeline pipeline, Func<CaAuditEvent> build)
    {
        try
        {
            // The event factory also runs inside the try: a throwing factory must not escape while
            // the provider gate is held (for example from Lock()/ReloadIdentityAsync()).
            return pipeline.Record(build());
        }
        catch (Exception ex)
        {
            _diagnostics?.Invoke("Audit event was not recorded: " + CaRedaction.Redact(ex.Message));
            return false;
        }
    }

    /// <summary>
    /// Records the one terminal audit event for an acknowledged request while still holding
    /// <see cref="_gate"/>, then removes it from the active set. The per-request
    /// <see cref="RequestLifecycle"/> makes this idempotent, so a reload/shutdown pass, a poll abort and
    /// the publish-window cancellation can never both close the same request.
    /// </summary>
    private bool TryFinishRequest(ActiveRequest? active, Func<CaAuditEvent> build)
    {
        if (active == null)
        {
            return false;
        }
        lock (_gate)
        {
            if (!active.Lifecycle.TryFinish())
            {
                return false;
            }
            var pipeline = _audit;
            if (pipeline != null)
            {
                TryRecordLocked(pipeline, build);
            }
            _activeRequests.Remove(active);
            return true;
        }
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

    private CaAuditPipeline? CreateAudit(CaDeviceIdentity? identity, long? identityEpoch = null)
    {
        if (identity == null || string.IsNullOrEmpty(identity.DeviceToken))
        {
            return null;
        }
        if (AuditFactoryForTest is { } factory)
        {
            return factory(identity);
        }
        try
        {
            // A 401 from this pipeline is only about the identity generation that created it. Lock /
            // unlock must not stale it (the device token is unchanged), while a later reload or
            // dispose does: that old uploader no longer speaks for the current identity.
            var epoch = identityEpoch ?? Volatile.Read(ref _identityEpoch);
            var pipeline = new CaAuditPipeline(new CaAuditPipelineOptions
            {
                Directory = Path.Combine(_store.DirectoryPath, "audit-outbox"),
                Identity = identity,
                ClientFactory = () => _clientFactory(identity),
                Time = _time,
                Diagnostics = _diagnostics,
                Protector = _auditProtector,
                PlainText = _auditPlainText,
                Unauthorized = () => OnAuthenticationRejectedFromAudit(
                    "The CA rejected the device credentials during audit upload.", epoch),
            });
            Interlocked.Increment(ref _auditGenerations);
            return pipeline;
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
        long identityEpoch;
        lock (_gate)
        {
            if (epoch is { } expected && IsStale(expected))
            {
                DropRejection(
                    "CA device credentials were rejected after the provider was locked or reloaded;",
                    message);
                return;
            }
            InvalidateIdentityLocked();
            identityEpoch = _identityEpoch;
        }
        PublishAuthenticationRejected(message, identityEpoch);
    }

    /// <summary>
    /// Audit-upload 401. Only the pipeline created for the current identity generation may force
    /// re-enrollment; a pipeline retained across a lock/unlock keeps the same identity and must still
    /// report a genuine 401.
    /// </summary>
    private void OnAuthenticationRejectedFromAudit(string message, long identityEpoch)
    {
        long invalidatedEpoch;
        lock (_gate)
        {
            if (identityEpoch != _identityEpoch)
            {
                DropRejection(
                    "CA device credentials were rejected after the identity was replaced;",
                    message);
                return;
            }
            InvalidateIdentityLocked();
            invalidatedEpoch = _identityEpoch;
        }
        PublishAuthenticationRejected(message, invalidatedEpoch);
    }

    /// <summary>
    /// Records a CA rejection that was superseded before it could be published. The rejection stays
    /// traceable in diagnostics, but it must never overwrite the state of a newer identity generation.
    /// </summary>
    private void DropRejection(string reason, string message) =>
        _diagnostics?.Invoke(reason + " the superseded rejection was not published. " + message);

    private void InvalidateIdentityLocked()
    {
        _epoch++;
        _identityEpoch++;
        _inflight.Clear();
        _needsEnrollment = true;
        _broker.DestroyAll();
        DisposeClient();
    }

    /// <summary>
    /// Publishes the re-enrollment state for the identity generation that was just invalidated. The
    /// publish is dropped when a reload installed a newer generation while this 401 was in flight, or
    /// when the reload is still draining: that reload owns the next publish and already supersedes the
    /// rejected identity. A dropped publish is still written to diagnostics so the CA rejection stays
    /// traceable, but it can never make a fresh identity look like it needs re-enrollment.
    /// </summary>
    private void PublishAuthenticationRejected(string message, long invalidatedEpoch)
    {
        var rejection = ReenrollmentRejection;
        string? dropped = null;
        lock (_gate)
        {
            if (_disposed)
            {
                dropped = "CA device credentials were rejected after the provider was disposed;";
            }
            else if (invalidatedEpoch != _identityEpoch)
            {
                dropped = "CA device credentials were rejected after the identity was replaced;";
            }
            else if (_reloading)
            {
                dropped = "CA device credentials were rejected while the identity was reloading;";
            }
            else
            {
                _lastError = rejection;
                // Publish under the gate: the reload swap publishes Idle under the same gate, so the two
                // state transitions can never be reordered relative to each other.
                SetStatus(CaRunPhase.EnrollmentRequired, rejection);
            }
        }
        if (dropped != null)
        {
            DropRejection(dropped, message);
            return;
        }
        _diagnostics?.Invoke(message);
        LockedOrLoggedOut?.Invoke();
    }

    private bool IsStale(long epoch) => Volatile.Read(ref _epoch) != epoch;

    /// <summary>True when this issuance must not publish because the provider was locked/reset.</summary>
    private bool IsReset(long epoch)
    {
        lock (_gate)
        {
            return IsResetLocked(epoch);
        }
    }

    private bool IsResetLocked(long epoch) =>
        _disposed || _locked || _reloading || IsStale(epoch);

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
        // Keep the explicit re-enrollment marker in step with the phase it describes so the reload swap
        // never has to read the status object to decide whether a rejection is still published.
        _enrollmentRequiredPublished = phase == CaRunPhase.EnrollmentRequired;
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
