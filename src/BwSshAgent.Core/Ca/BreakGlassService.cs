using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using BwSshAgent.Core.Ssh;
using Org.BouncyCastle.Crypto.Parameters;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// Owns the dedicated emergency Ed25519 key, the protected cached BreakGlass certificate/metadata,
/// online issuance/renewal/entitlement refresh, 6h auto-renewal, 24h local re-authentication gate and
/// the offline activation orchestration with single BREAK_GLASS_ACTIVATION audit events.
/// Offline activation never contacts the CA; only the existing protected cache is used.
/// </summary>
public sealed class BreakGlassService : IBreakGlassService, IDisposable
{
    private readonly BreakGlassStore _store;
    private readonly Func<CaDeviceIdentity?> _identityLoader;
    private readonly CaMdmProfile _profile;
    private readonly CaTargetSet _targets;
    private readonly Func<CaDeviceIdentity, CaClient> _clientFactory;
    private readonly IBreakGlassReauthGate _reauthGate;
    private readonly IBreakGlassAgentSink? _agentSink;
    private readonly Func<CaAuditEvent, bool>? _auditRecorder;
    private readonly Func<TimeSpan, CancellationToken, Task>? _auditFlusher;
    private readonly TimeProvider _time;
    private readonly Action<string>? _diagnostics;
    private readonly SemaphoreSlim _operationGate = new(1, 1);
    private readonly Lock _stateLock = new();
    private readonly Lock _pendingClearLock = new();
    private readonly CancellationTokenSource _disposeCts = new();
    private BreakGlassCacheRecord? _record;
    private int _clearEpoch;
    private int _pauseGeneration;
    private bool _suspended;
    private bool _disposed;
    private bool _quarantinePending;
    private bool _pendingClearWorkerRunning;
    private string? _lastError;
    private string? _lastClearReason;
    private const string ClearPendingMessage =
        "BreakGlass cache access is quarantined pending clear cleanup.";
    private const string ClearTimeoutMessage =
        "Timed out waiting to clear the BreakGlass cache; cache access is quarantined until cleanup completes.";
    private const string ClearBlockedMessage =
        "The BreakGlass cache is quarantined pending clear cleanup and could not be cleared completely.";

    /// <summary>Bounded wait for ClearAsync to acquire the operation gate; testable.</summary>
    internal TimeSpan ClearWaitTimeout { get; set; } = TimeSpan.FromSeconds(15);

    public BreakGlassService(
        BreakGlassStore store,
        Func<CaDeviceIdentity?> identityLoader,
        CaMdmProfile profile,
        CaTargetSet targets,
        Func<CaDeviceIdentity, CaClient> clientFactory,
        IBreakGlassReauthGate reauthGate,
        IBreakGlassAgentSink? agentSink = null,
        Func<CaAuditEvent, bool>? auditRecorder = null,
        Func<TimeSpan, CancellationToken, Task>? auditFlusher = null,
        TimeProvider? timeProvider = null,
        Action<string>? diagnostics = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _identityLoader = identityLoader ?? throw new ArgumentNullException(nameof(identityLoader));
        _profile = profile ?? throw new ArgumentNullException(nameof(profile));
        _targets = targets ?? throw new ArgumentNullException(nameof(targets));
        _clientFactory = clientFactory ?? throw new ArgumentNullException(nameof(clientFactory));
        _reauthGate = reauthGate ?? throw new ArgumentNullException(nameof(reauthGate));
        _agentSink = agentSink;
        _auditRecorder = auditRecorder;
        _auditFlusher = auditFlusher;
        _time = timeProvider ?? TimeProvider.System;
        _diagnostics = diagnostics;
        if (_store.ClearPendingMarkerExists)
        {
            _quarantinePending = true;
            _record = null;
            _suspended = true;
            _lastError = ClearPendingMessage;
            if (!TryCompletePendingClear(out _))
            {
                _diagnostics?.Invoke("BreakGlass pending clear cleanup failed during startup.");
            }
        }
        else
        {
            _record = _store.Load();
        }
    }

    public event Action? Changed;

    public bool RequiresReauth
    {
        get
        {
            lock (_stateLock)
            {
                return IsReauthRequiredLocked(_time.GetUtcNow().ToUniversalTime());
            }
        }
    }

    public bool IsSuspended
    {
        get
        {
            lock (_stateLock)
            {
                return _suspended;
            }
        }
    }

    public bool IsQuarantined
    {
        get
        {
            lock (_stateLock)
            {
                return _quarantinePending;
            }
        }
    }

    public string? LastError
    {
        get
        {
            lock (_stateLock)
            {
                return _lastError;
            }
        }
    }

    public string? LastClearReason
    {
        get
        {
            lock (_stateLock)
            {
                return _lastClearReason;
            }
        }
    }

    public BreakGlassStatus Status => BuildStatus();

    public BreakGlassStatus BuildStatus()
    {
        lock (_stateLock)
        {
            var record = _record;
            var now = _time.GetUtcNow().ToUniversalTime();
            if (record == null || !record.HasMetadata)
            {
                return new BreakGlassStatus(
                    false, null, null, null, null, null, null, null, null, [],
                    null, null, null, null, null, null, null, false, false, _suspended, _lastError);
            }
            var requiresReauth = IsReauthRequiredLocked(now);
            return new BreakGlassStatus(
                true,
                record.EntitlementId,
                CaBreakGlassValidation.EffectiveStatus(record, now),
                record.EntitlementNotBefore,
                record.EntitlementNotAfter,
                record.EntitlementRevokedAt,
                record.EntitlementRevocationReason,
                record.TargetUuid,
                record.TargetHostname,
                record.Principals ?? [],
                record.RequestId,
                record.CachedCertificateSerial,
                record.PublicKeyFingerprintSha256,
                record.ValidAfter,
                record.ValidBefore,
                record.LastRenewalAt,
                record.LastReauthAt,
                record.HasExecutableCache && now < record.ValidBefore,
                requiresReauth,
                _suspended || requiresReauth,
                _lastError);
        }
    }

    /// <summary>
    /// First BreakGlass cache issuance or manual renewal. Requires explicit confirmation and a fresh
    /// local re-authentication, fetches the entitlement with the device token, sends
    /// POST /v1/certificates with certificate_purpose=BREAK_GLASS_CACHE and the dedicated emergency
    /// key, polls until ISSUED, validates the issued certificate and atomically replaces the cache.
    /// </summary>
    public async Task<BreakGlassStatus> RequestCacheAsync(
        BreakGlassCacheRequest request,
        bool confirmed,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        await EnsurePendingClearCompletedAsync(ct).ConfigureAwait(false);
        if (!CaBreakGlassValidation.IsEntitlementId(request.EntitlementId))
        {
            throw CaBreakGlassErrors.Invalid(
                "BreakGlass entitlement_id is invalid.", "invalid_entitlement_id");
        }
        if (request.TtlSeconds is < CaPolicy.BreakGlassMinTtlSeconds or > CaPolicy.BreakGlassMaxTtlSeconds)
        {
            throw CaBreakGlassErrors.Invalid(
                $"BreakGlass TTL must be between {CaPolicy.BreakGlassMinTtlSeconds} and {CaPolicy.BreakGlassMaxTtlSeconds} seconds.",
                "invalid_ttl");
        }
        if (string.IsNullOrWhiteSpace(request.TargetHost))
        {
            throw CaBreakGlassErrors.Invalid("A BreakGlass target is required.", "invalid_target");
        }
        if (!confirmed)
        {
            throw CaBreakGlassErrors.Invalid(
                "BreakGlass cache issuance requires explicit confirmation.",
                "confirmation_required");
        }

        var waitEpoch = CaptureEpochBeforeWait();
        await _operationGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var epoch = VerifyWaitEpoch(waitEpoch);
            int pauseGeneration;
            lock (_stateLock)
            {
                pauseGeneration = _pauseGeneration;
            }
            var identity = RequireIdentity();
            var target = ResolveTarget(request.TargetHost);
            var principal = ResolvePrincipal(request.Principal, target);
            var audit = BuildAuditContext(identity, target, principal);

            var proof = await ReauthenticateOrThrowAsync(BreakGlassReauthPurposes.RequestCache, ct)
                .ConfigureAwait(false);
            EnsureEpochCurrent(epoch);
            var entitlement = await FetchEntitlementAsync(identity, request.EntitlementId, ct)
                .ConfigureAwait(false);
            EnsureEpochCurrent(epoch);
            ValidateEntitlementForRequest(entitlement, identity, target);

            using var key = LoadOrCreateEmergencyKey();
            var issued = await RequestAndPollAsync(
                identity,
                request.EntitlementId,
                key,
                [principal],
                request.TtlSeconds,
                audit,
                ct).ConfigureAwait(false);
            EnsureEpochCurrent(epoch);
            var now = _time.GetUtcNow().ToUniversalTime();
            var parsed = ValidateIssuedCache(issued.Issued, key, request.EntitlementId, [principal], entitlement, now);
            var record = BuildRecord(
                issued.RequestId,
                issued.Issued,
                parsed,
                entitlement,
                target,
                principal,
                audit,
                key,
                proof,
                request.TtlSeconds,
                now,
                previous: null);
            SaveAndSwap(record, epoch);
            lock (_stateLock)
            {
                if (_pauseGeneration == pauseGeneration)
                {
                    _suspended = false;
                }
                _lastError = null;
            }
            RaiseChanged();
            return BuildStatus();
        }
        catch (CaBreakGlassException)
        {
            throw;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (CaException ex)
        {
            throw CaBreakGlassErrors.FromCaException(ex);
        }
        finally
        {
            _operationGate.Release();
        }
    }

    /// <summary>Re-authenticates locally and refreshes last_reauth_at, resuming auto-renewal.</summary>
    public async Task<DateTimeOffset> ReauthenticateAsync(CancellationToken ct = default)
    {
        await EnsurePendingClearCompletedAsync(ct).ConfigureAwait(false);
        var waitEpoch = CaptureEpochBeforeWait();
        await _operationGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var epoch = VerifyWaitEpoch(waitEpoch);
            BreakGlassCacheRecord? record;
            int pauseGeneration;
            lock (_stateLock)
            {
                record = _record;
                pauseGeneration = _pauseGeneration;
            }
            if (record == null || !record.HasMetadata)
            {
                throw CaBreakGlassErrors.Invalid(
                    "No BreakGlass cache metadata is available.", "no_cache_metadata");
            }
            var proof = await ReauthenticateOrThrowAsync(BreakGlassReauthPurposes.Reauthenticate, ct)
                .ConfigureAwait(false);
            EnsureEpochCurrent(epoch);
            var updated = record with { LastReauthAt = proof.AuthenticatedAt };
            SaveAndSwap(updated, epoch);
            lock (_stateLock)
            {
                if (_pauseGeneration == pauseGeneration)
                {
                    _suspended = false;
                }
                _lastError = null;
            }
            RaiseChanged();
            return proof.AuthenticatedAt;
        }
        catch (CaBreakGlassException)
        {
            throw;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (CaException ex)
        {
            throw CaBreakGlassErrors.FromCaException(ex);
        }
        finally
        {
            _operationGate.Release();
        }
    }

    /// <summary>
    /// 6-hour automatic renewal. Runs only with an executable cache, while not locked/suspended/cleared,
    /// with last_reauth_at younger than 24h and an ACTIVE entitlement; failures keep the old cache and
    /// set a bounded retry backoff.
    /// </summary>
    public async Task<BreakGlassRenewalResult> RenewIfDueAsync(CancellationToken ct = default)
    {
        await EnsurePendingClearCompletedAsync(ct).ConfigureAwait(false);
        var waitEpoch = CaptureEpochBeforeWait();
        if (!_operationGate.Wait(0, ct))
        {
            return new BreakGlassRenewalResult(false, false, "busy", null);
        }
        try
        {
            var epoch = VerifyWaitEpoch(waitEpoch);
            BreakGlassCacheRecord? record;
            bool suspended;
            lock (_stateLock)
            {
                record = _record;
                suspended = _suspended;
            }
            if (record == null || !record.HasMetadata)
            {
                return new BreakGlassRenewalResult(false, false, "no_cache", null);
            }
            var now = _time.GetUtcNow().ToUniversalTime();
            var status = CaBreakGlassValidation.EffectiveStatus(record, now);
            if (status == CaBreakGlassConstants.StatusRevoked)
            {
                return new BreakGlassRenewalResult(false, false, "revoked", CaBreakGlassConstants.FailureEntitlementRevoked);
            }
            if (status == CaBreakGlassConstants.StatusExpired)
            {
                return new BreakGlassRenewalResult(false, false, "expired", CaBreakGlassConstants.FailureEntitlementExpired);
            }
            if (status != CaBreakGlassConstants.StatusActive)
            {
                return new BreakGlassRenewalResult(false, false, "not_active", CaBreakGlassConstants.FailureEntitlementNotActive);
            }
            if (suspended)
            {
                return new BreakGlassRenewalResult(false, false, "paused", null);
            }
            if (IsReauthRequired(record, now))
            {
                return new BreakGlassRenewalResult(false, false, "reauth_required",
                    "BreakGlass local re-authentication is required before automatic renewal.");
            }
            if (record.NextRenewalAttemptAt is { } next && now < next)
            {
                return new BreakGlassRenewalResult(false, false, "backoff", null);
            }
            if (record.LastRenewalAt is { } last &&
                now < last + CaBreakGlassConstants.RenewalInterval)
            {
                return new BreakGlassRenewalResult(false, false, "not_due", null);
            }
            if (!record.HasExecutableCache)
            {
                return new BreakGlassRenewalResult(false, false, "cache_unavailable",
                    CaBreakGlassConstants.FailureCacheUnavailable);
            }

            CaDeviceIdentity identity;
            try
            {
                identity = RequireIdentity();
            }
            catch (CaBreakGlassException ex)
            {
                _diagnostics?.Invoke("BreakGlass renewal skipped: " + ex.ErrorCode);
                return new BreakGlassRenewalResult(true, false, "failed", ex.Message);
            }

            CaBreakGlassEntitlement entitlement;
            try
            {
                entitlement = await FetchEntitlementAsync(identity, record.EntitlementId!, ct)
                    .ConfigureAwait(false);
                EnsureEpochCurrent(epoch);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (CaBreakGlassException ex) when (ex.ProblemCode == CaProblemCodes.BreakGlassEntitlementRevoked)
            {
                ApplyCodeRevocation(record, epoch);
                return new BreakGlassRenewalResult(true, false, "revoked",
                    CaBreakGlassConstants.FailureEntitlementRevoked);
            }
            catch (CaBreakGlassException ex) when (ex.ProblemCode == CaProblemCodes.BreakGlassEntitlementExpired)
            {
                var expired = record with
                {
                    EntitlementStatus = CaBreakGlassConstants.StatusExpired,
                };
                TrySaveAndSwap(expired, epoch);
                return new BreakGlassRenewalResult(true, false, "expired",
                    CaBreakGlassConstants.FailureEntitlementExpired);
            }
            catch (CaBreakGlassException ex)
            {
                return await RecordRenewalFailureAsync(record, epoch, now, ex.Message, ct)
                    .ConfigureAwait(false);
            }
            catch (CaException ex)
            {
                return await RecordRenewalFailureAsync(record, epoch, now, SafeCaError(ex), ct)
                    .ConfigureAwait(false);
            }

            var refreshedNow = _time.GetUtcNow().ToUniversalTime();
            var refreshedStatus = CaBreakGlassValidation.EffectiveStatus(entitlement, refreshedNow);
            if (refreshedStatus == CaBreakGlassConstants.StatusRevoked)
            {
                ApplyRevoked(record, entitlement, epoch);
                RaiseChanged();
                return new BreakGlassRenewalResult(true, false, "revoked",
                    CaBreakGlassConstants.FailureEntitlementRevoked);
            }
            if (refreshedStatus == CaBreakGlassConstants.StatusExpired)
            {
                var expired = record with
                {
                    EntitlementStatus = CaBreakGlassConstants.StatusExpired,
                    EntitlementNotBefore = entitlement.NotBefore.ToUniversalTime(),
                    EntitlementNotAfter = entitlement.NotAfter.ToUniversalTime(),
                };
                TrySaveAndSwap(expired, epoch);
                RaiseChanged();
                return new BreakGlassRenewalResult(true, false, "expired",
                    CaBreakGlassConstants.FailureEntitlementExpired);
            }
            if (refreshedStatus != CaBreakGlassConstants.StatusActive)
            {
                var scheduled = record with
                {
                    EntitlementStatus = refreshedStatus,
                    EntitlementNotBefore = entitlement.NotBefore.ToUniversalTime(),
                    EntitlementNotAfter = entitlement.NotAfter.ToUniversalTime(),
                };
                TrySaveAndSwap(scheduled, epoch);
                RaiseChanged();
                return new BreakGlassRenewalResult(true, false, "not_active",
                    CaBreakGlassConstants.FailureEntitlementNotActive);
            }
            if (!entitlement.TargetUuids.Any(t =>
                    string.Equals(t, record.TargetUuid, StringComparison.OrdinalIgnoreCase)))
            {
                return await RecordRenewalFailureAsync(
                    record, epoch, refreshedNow, "The target is not allowed by this BreakGlass entitlement.", ct)
                    .ConfigureAwait(false);
            }

            try
            {
                using var key = LoadExistingKey(record);
                var principals = record.Principals ?? [];
                var audit = record.AuditContext
                            ?? throw new CaProtocolException("BreakGlass cache has no audit context.");
                var issued = await RequestAndPollAsync(
                    identity,
                    record.EntitlementId!,
                    key,
                    principals,
                    record.TtlSeconds,
                    audit,
                    ct).ConfigureAwait(false);
                EnsureEpochCurrent(epoch);
                var nowAfter = _time.GetUtcNow().ToUniversalTime();
                var parsed = ValidateIssuedCache(
                    issued.Issued, key, record.EntitlementId!, principals, entitlement, nowAfter);
                var updated = BuildRecord(
                    requestId: issued.RequestId,
                    issued: issued.Issued,
                    parsed: parsed,
                    entitlement: entitlement,
                    targetFromRecord: record,
                    audit: audit,
                    key: key,
                    proof: null,
                    requestedTtl: record.TtlSeconds,
                    now: nowAfter,
                    previous: record);
                SaveAndSwap(updated, epoch);
                lock (_stateLock)
                {
                    _lastError = null;
                }
                RaiseChanged();
                return new BreakGlassRenewalResult(true, true, "renewed", null);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (CaBreakGlassException ex)
            {
                return await RecordRenewalFailureAsync(record, epoch, now, ex.Message, ct)
                    .ConfigureAwait(false);
            }
            catch (CaException ex)
            {
                return await RecordRenewalFailureAsync(record, epoch, now, SafeCaError(ex), ct)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                           CryptographicException or InvalidOperationException)
            {
                return await RecordRenewalFailureAsync(record, epoch, now, "BreakGlass renewal failed.", ct)
                    .ConfigureAwait(false);
            }
        }
        finally
        {
            _operationGate.Release();
        }
    }

    /// <summary>
    /// Refreshes GET /v1/break-glass/entitlements/{id} with the device token. REVOKED clears the
    /// executable cache and agent entry (metadata is kept for truthful offline-activation failures);
    /// EXPIRED/SCHEDULED stop renewal.
    /// </summary>
    public async Task<BreakGlassStatus> RefreshEntitlementAsync(CancellationToken ct = default)
    {
        await EnsurePendingClearCompletedAsync(ct).ConfigureAwait(false);
        var waitEpoch = CaptureEpochBeforeWait();
        await _operationGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var epoch = VerifyWaitEpoch(waitEpoch);
            BreakGlassCacheRecord? record;
            lock (_stateLock)
            {
                record = _record;
            }
            if (record == null || !record.HasMetadata)
            {
                throw CaBreakGlassErrors.Invalid(
                    "No BreakGlass cache metadata is available.", "no_cache_metadata");
            }
            var identity = RequireIdentity();
            var entitlement = await FetchEntitlementAsync(identity, record.EntitlementId!, ct)
                .ConfigureAwait(false);
            EnsureEpochCurrent(epoch);
            if (!string.Equals(entitlement.SubjectUuid, identity.SubjectUuid, StringComparison.OrdinalIgnoreCase))
            {
                throw new CaBreakGlassException(
                    "BreakGlass entitlement does not belong to this device subject.",
                    "entitlement_subject_mismatch");
            }
            var now = _time.GetUtcNow().ToUniversalTime();
            var status = CaBreakGlassValidation.EffectiveStatus(entitlement, now);
            if (status == CaBreakGlassConstants.StatusRevoked)
            {
                ApplyRevoked(record, entitlement, epoch);
                RaiseChanged();
                return BuildStatus();
            }
            var updated = record with
            {
                EntitlementStatus = status,
                EntitlementNotBefore = entitlement.NotBefore.ToUniversalTime(),
                EntitlementNotAfter = entitlement.NotAfter.ToUniversalTime(),
                EntitlementRevokedAt = entitlement.RevokedAt?.ToUniversalTime(),
                EntitlementRevocationReason = entitlement.RevocationReason,
            };
            SaveAndSwap(updated, epoch);
            lock (_stateLock)
            {
                _lastError = null;
            }
            RaiseChanged();
            return BuildStatus();
        }
        catch (CaBreakGlassException)
        {
            throw;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (CaException ex)
        {
            throw CaBreakGlassErrors.FromCaException(ex);
        }
        finally
        {
            _operationGate.Release();
        }
    }

    /// <summary>
    /// Offline activation: validates the reason, explicit confirmation and fresh local re-authentication
    /// inside the service (the UI cannot spoof Reauthenticated), validates the last known entitlement
    /// state and cached certificate window, installs the cached key/certificate into the agent and
    /// records exactly one schema-valid BREAK_GLASS_ACTIVATION event (SUCCEEDED or FAILED).
    /// Invalid reasons or absent cache metadata return a stable error without writing an event.
    /// </summary>
    public async Task<BreakGlassActivationResult> ActivateOfflineAsync(
        string reason,
        bool confirmed,
        CancellationToken ct = default)
    {
        await EnsurePendingClearCompletedAsync(ct).ConfigureAwait(false);
        if (!CaBreakGlassValidation.IsSafeReason(reason))
        {
            throw CaBreakGlassErrors.Invalid(
                "Activation reason must be 1-1024 characters without NUL/CR/LF.",
                "invalid_reason");
        }
        var waitEpoch = CaptureEpochBeforeWait();
        await _operationGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var epoch = VerifyWaitEpoch(waitEpoch);
            BreakGlassCacheRecord? record;
            DateTimeOffset eventTime;
            int pauseGeneration;
            lock (_stateLock)
            {
                record = _record;
                eventTime = _time.GetUtcNow().ToUniversalTime();
                pauseGeneration = _pauseGeneration;
            }
            if (!HasActivationMetadata(record))
            {
                throw CaBreakGlassErrors.Invalid(
                    "No BreakGlass cache metadata is available.", "no_cache_metadata");
            }

            if (!confirmed)
            {
                return await RecordActivationFailureAsync(
                    record!, reason, reauthenticated: false, explicitConfirmed: false,
                    reauthMethod: null, CaBreakGlassConstants.FailureConfirmationDeclined,
                    eventTime, "confirmation_declined").ConfigureAwait(false);
            }

            var (proof, reauthFailure, cancelled) = await TryReauthenticateAsync(
                BreakGlassReauthPurposes.OfflineActivation, ct).ConfigureAwait(false);
            EnsureEpochCurrent(epoch);
            if (proof == null)
            {
                return await RecordActivationFailureAsync(
                    record!, reason, reauthenticated: false, explicitConfirmed: true,
                    reauthMethod: null,
                    reauthFailure ?? CaBreakGlassConstants.FailureReauthFailed,
                    eventTime, cancelled ? "reauth_cancelled" : "reauth_failed").ConfigureAwait(false);
            }

            var now = _time.GetUtcNow().ToUniversalTime();
            var cacheFailure = ValidateCacheForActivation(record!, now);
            if (cacheFailure != null)
            {
                return await RecordActivationFailureAsync(
                    record!, reason, reauthenticated: true, explicitConfirmed: true,
                    reauthMethod: proof.Method, cacheFailure,
                    eventTime, "cache_unavailable").ConfigureAwait(false);
            }

            EmergencyKeyMaterial? key = null;
            try
            {
                if (!TryLoadCacheKey(record!, out key, out var loadFailure))
                {
                    return await RecordActivationFailureAsync(
                        record!, reason, reauthenticated: true, explicitConfirmed: true,
                        reauthMethod: proof.Method,
                        loadFailure ?? CaBreakGlassConstants.FailureCacheInvalid,
                        eventTime, "cache_invalid").ConfigureAwait(false);
                }

                var updated = record! with { LastReauthAt = proof.AuthenticatedAt };
                EnsureEpochCurrent(epoch);
                try
                {
                    SaveAndSwap(updated, epoch);
                }
                catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException or
                                               CryptographicException)
                {
                    _diagnostics?.Invoke("BreakGlass activation persistence failed (" + ex.GetType().Name + ").");
                    return await RecordActivationFailureAsync(
                        record!, reason, reauthenticated: true, explicitConfirmed: true,
                        reauthMethod: proof.Method, CaBreakGlassConstants.FailurePersistFailed,
                        eventTime, "persist_failed").ConfigureAwait(false);
                }

                EnsureEpochCurrent(epoch);
                BreakGlassInstalledIdentity? installed = null;
                try
                {
                    installed = new BreakGlassInstalledIdentity(
                        key!.Seed, record!.CertificateLine!, record.EntitlementId!);
                    if (_agentSink != null)
                    {
                        lock (_stateLock)
                        {
                            ThrowIfDisposedLocked();
                            if (_clearEpoch != epoch || _quarantinePending)
                            {
                                throw new CaBreakGlassException(
                                    "BreakGlass state changed while the operation was in progress.",
                                    "state_changed");
                            }
                            _agentSink.InstallBreakGlassIdentity(installed);
                            installed = null; // ownership transferred to the sink
                        }
                    }
                    else
                    {
                        installed.Dispose();
                        installed = null;
                    }
                }
                catch (CaBreakGlassException)
                {
                    installed?.Dispose();
                    throw;
                }
                catch (Exception ex) when (ex is CaException or InvalidOperationException or
                                               ObjectDisposedException or CryptographicException)
                {
                    installed?.Dispose();
                    _diagnostics?.Invoke("BreakGlass activation install failed (" + ex.GetType().Name + ").");
                    return await RecordActivationFailureAsync(
                        record!, reason, reauthenticated: true, explicitConfirmed: true,
                        reauthMethod: proof.Method, CaBreakGlassConstants.FailureInstallFailed,
                        eventTime, "install_failed").ConfigureAwait(false);
                }

                EnsureEpochCurrent(epoch);
                var recordedAt = _time.GetUtcNow().ToUniversalTime();
                if (recordedAt < eventTime)
                {
                    recordedAt = eventTime;
                }
                var evt = CaAuditEventFactory.BreakGlassActivationSucceeded(
                    record!.AuditContext!,
                    record.RequestId!,
                    record.Principals!,
                    record.TtlSeconds,
                    record.EntitlementId!,
                    record.CachedCertificateSerial!,
                    record.PublicKeyFingerprintSha256!,
                    reason,
                    proof.Method,
                    eventTime,
                    recordedAt);
                var auditRecorded = RecordAudit(evt);
                if (!auditRecorded)
                {
                    try
                    {
                        _agentSink?.ClearBreakGlassIdentity();
                    }
                    catch (Exception ex)
                    {
                        _diagnostics?.Invoke("BreakGlass rollback failed (" + ex.GetType().Name + ").");
                    }
                    lock (_stateLock)
                    {
                        _lastError = "BreakGlass activation audit event could not be recorded.";
                    }
                    RaiseChanged();
                    return new BreakGlassActivationResult(
                        false, "audit_unavailable",
                        "BreakGlass activation audit event could not be recorded.", null, false);
                }
                FlushAuditSoon();
                lock (_stateLock)
                {
                    if (_pauseGeneration == pauseGeneration)
                    {
                        _suspended = false;
                    }
                    _lastError = null;
                }
                RaiseChanged();
                return new BreakGlassActivationResult(true, null, null, evt, true);
            }
            finally
            {
                key?.Dispose();
            }
        }
        catch (CaBreakGlassException)
        {
            throw;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (CaException ex)
        {
            throw CaBreakGlassErrors.FromCaException(ex);
        }
        finally
        {
            _operationGate.Release();
        }
    }

    /// <summary>
    /// Manual clear: awaits the async operation gate (cancellable, bounded by ClearWaitTimeout),
    /// serializes with request/renew/activation save+install, bumps the clear epoch and removes the
    /// emergency key, cache metadata/file and installed agent entry while holding the gate.
    /// </summary>
    public async Task<BreakGlassStatus> ClearAsync(CancellationToken ct = default) =>
        await ClearCoreAsync("manual_clear", ct).ConfigureAwait(false);

    /// <summary>Device revocation / clear_break_glass_cache path: same serialized async clear.</summary>
    public async Task<BreakGlassStatus> OnDeviceRevokedAsync(CancellationToken ct = default) =>
        await ClearCoreAsync("device_revoked", ct).ConfigureAwait(false);

    /// <summary>Synchronous compatibility wrapper for non-UI callers; UI paths must await ClearAsync.</summary>
    public void Clear() => ClearAsync(CancellationToken.None).GetAwaiter().GetResult();

    /// <summary>Synchronous compatibility wrapper for non-UI callers; async paths must await OnDeviceRevokedAsync.</summary>
    public void OnDeviceRevoked() => OnDeviceRevokedAsync(CancellationToken.None).GetAwaiter().GetResult();

    /// <summary>Lock/logout/suspend: clear in-memory auth state and pause renewal, keep protected cache.</summary>
    public void OnLocked() => Pause("lock");

    public void OnLoggedOut() => Pause("logout");

    public void OnSuspended() => Pause("suspend");

    public void OnUnlocked()
    {
        // The cache and last_reauth_at were preserved across lock/unlock; automatic renewal stays
        // paused until the user re-authenticates or successfully activates/renews.
        RaiseChanged();
    }

    public void OnResumed() => RaiseChanged();

    public async Task FlushAuditAsync(TimeSpan timeout, CancellationToken ct = default)
    {
        if (_auditFlusher != null)
        {
            await _auditFlusher(timeout, ct).ConfigureAwait(false);
        }
    }

    private void Pause(string reason)
    {
        lock (_stateLock)
        {
            _pauseGeneration++;
            _suspended = true;
            _lastClearReason = reason;
        }
        RaiseChanged();
    }

    private async Task<BreakGlassStatus> ClearCoreAsync(string reason, CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(ClearWaitTimeout);
        try
        {
            await _operationGate.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            QuarantineAfterClearTimeout(reason);
            SchedulePendingClearRetry();
            throw CaBreakGlassErrors.Invalid(ClearTimeoutMessage, "clear_timeout");
        }
        try
        {
            ThrowIfDisposed();
            Exception? failure = null;
            lock (_stateLock)
            {
                _clearEpoch++;
                _record = null;
                _lastError = null;
                _suspended = false;
                _lastClearReason = reason;
            }
            lock (_pendingClearLock)
            {
                try
                {
                    _store.Clear();
                }
                catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
                {
                    failure = ex;
                    _diagnostics?.Invoke("BreakGlass cache clear failed (" + ex.GetType().Name + ").");
                }
                try
                {
                    _agentSink?.ClearBreakGlassIdentity();
                }
                catch (Exception ex) when (ex is CaException or InvalidOperationException or ObjectDisposedException)
                {
                    failure ??= ex;
                    _diagnostics?.Invoke("BreakGlass agent clear failed (" + ex.GetType().Name + ").");
                }
                if (failure == null)
                {
                    try
                    {
                        _store.ClearPendingMarker();
                    }
                    catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
                    {
                        failure = ex;
                        _diagnostics?.Invoke(
                            "BreakGlass clear-pending marker clear failed (" + ex.GetType().Name + ").");
                    }
                }
            }
            if (failure == null)
            {
                lock (_stateLock)
                {
                    _quarantinePending = false;
                    _suspended = false;
                    _lastError = null;
                    _lastClearReason = reason;
                }
                RaiseChanged();
                return BuildStatus();
            }
            lock (_stateLock)
            {
                _quarantinePending = true;
                _suspended = true;
                _lastError = ClearBlockedMessage;
            }
            try
            {
                _store.SaveClearPendingMarker(reason);
            }
            catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
            {
                _diagnostics?.Invoke(
                    "BreakGlass clear-pending marker could not be saved (" + ex.GetType().Name + ").");
            }
            RaiseChanged();
            throw CaBreakGlassErrors.Invalid(
                "The BreakGlass cache could not be cleared completely.", "clear_failed");
        }
        finally
        {
            _operationGate.Release();
        }
    }

    private bool IsPendingClearPending()
    {
        lock (_stateLock)
        {
            if (_disposed)
            {
                return false;
            }
            if (_quarantinePending)
            {
                return true;
            }
        }
        return _store.ClearPendingMarkerExists;
    }

    private async Task EnsurePendingClearCompletedAsync(CancellationToken ct)
    {
        if (!IsPendingClearPending())
        {
            return;
        }
        await _operationGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (!IsPendingClearPending())
            {
                return;
            }
            lock (_stateLock)
            {
                _clearEpoch++;
                _record = null;
                _suspended = true;
                _quarantinePending = true;
                _lastError = ClearPendingMessage;
            }
            if (!TryCompletePendingClear(out _))
            {
                _diagnostics?.Invoke("BreakGlass pending clear cleanup failed; operations remain blocked.");
                RaiseChanged();
                throw CaBreakGlassErrors.Invalid(ClearBlockedMessage, "clear_failed");
            }
            RaiseChanged();
        }
        finally
        {
            _operationGate.Release();
        }
    }

    private bool TryCompletePendingClear(out Exception? failure)
    {
        lock (_pendingClearLock)
        {
            failure = null;
            try
            {
                _store.Clear();
            }
            catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
            {
                failure = ex;
                _diagnostics?.Invoke("BreakGlass pending cache clear failed (" + ex.GetType().Name + ").");
            }
            try
            {
                _agentSink?.ClearBreakGlassIdentity();
            }
            catch (Exception ex) when (ex is CaException or InvalidOperationException or ObjectDisposedException)
            {
                failure ??= ex;
                _diagnostics?.Invoke("BreakGlass pending agent clear failed (" + ex.GetType().Name + ").");
            }
            if (failure == null)
            {
                try
                {
                    _store.ClearPendingMarker();
                }
                catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
                {
                    failure = ex;
                    _diagnostics?.Invoke(
                        "BreakGlass clear-pending marker clear failed (" + ex.GetType().Name + ").");
                }
            }
            var cleared = failure == null;
            lock (_stateLock)
            {
                _record = null;
                _quarantinePending = !cleared;
                _suspended = !cleared;
                _lastError = cleared ? null : ClearBlockedMessage;
            }
            return cleared;
        }
    }

    private void QuarantineAfterClearTimeout(string reason)
    {
        lock (_stateLock)
        {
            _clearEpoch++;
            _record = null;
            _suspended = true;
            _quarantinePending = true;
            _lastError = ClearPendingMessage;
            _lastClearReason = reason;
        }
        try
        {
            _store.SaveClearPendingMarker(reason);
        }
        catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
        {
            _diagnostics?.Invoke(
                "BreakGlass clear-pending marker could not be saved (" + ex.GetType().Name + ").");
        }
        lock (_pendingClearLock)
        {
            try
            {
                _store.Clear();
            }
            catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
            {
                _diagnostics?.Invoke("BreakGlass quarantine cache clear failed (" + ex.GetType().Name + ").");
            }
            try
            {
                _agentSink?.ClearBreakGlassIdentity();
            }
            catch (Exception ex) when (ex is CaException or InvalidOperationException or ObjectDisposedException)
            {
                _diagnostics?.Invoke("BreakGlass quarantine agent clear failed (" + ex.GetType().Name + ").");
            }
        }
        _diagnostics?.Invoke("BreakGlass clear timed out: " + ClearTimeoutMessage);
        RaiseChanged();
    }

    private void SchedulePendingClearRetry()
    {
        lock (_stateLock)
        {
            if (_disposed || _pendingClearWorkerRunning)
            {
                return;
            }
            _pendingClearWorkerRunning = true;
        }
        _ = Task.Run(async () =>
        {
            try
            {
                var delay = TimeSpan.FromMilliseconds(50);
                while (true)
                {
                    await Task.Delay(delay, _disposeCts.Token).ConfigureAwait(false);
                    delay = TimeSpan.FromSeconds(1);
                    lock (_stateLock)
                    {
                        if (_disposed)
                        {
                            return;
                        }
                    }
                    if (!_store.ClearPendingMarkerExists)
                    {
                        return;
                    }
                    var entered = false;
                    try
                    {
                        await _operationGate.WaitAsync(_disposeCts.Token).ConfigureAwait(false);
                        entered = true;
                        lock (_stateLock)
                        {
                            if (_disposed)
                            {
                                return;
                            }
                            if (!_quarantinePending && !_store.ClearPendingMarkerExists)
                            {
                                return;
                            }
                            _clearEpoch++;
                            _record = null;
                            _suspended = true;
                            _quarantinePending = true;
                            _lastError = ClearPendingMessage;
                        }
                        var cleared = TryCompletePendingClear(out _);
                        RaiseChanged();
                        if (cleared)
                        {
                            return;
                        }
                    }
                    finally
                    {
                        if (entered)
                        {
                            _operationGate.Release();
                        }
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
            finally
            {
                lock (_stateLock)
                {
                    _pendingClearWorkerRunning = false;
                }
            }
        });
    }

    private int CaptureEpochBeforeWait()
    {
        lock (_stateLock)
        {
            ThrowIfDisposedLocked();
            return _clearEpoch;
        }
    }

    private int VerifyWaitEpoch(int waitEpoch)
    {
        lock (_stateLock)
        {
            ThrowIfDisposedLocked();
            if (_clearEpoch != waitEpoch)
            {
                throw new CaBreakGlassException(
                    "BreakGlass state changed while the operation was in progress.", "state_changed");
            }
            return _clearEpoch;
        }
    }

    private void EnsureEpochCurrent(int epoch)
    {
        lock (_stateLock)
        {
            ThrowIfDisposedLocked();
            if (_clearEpoch != epoch)
            {
                throw new CaBreakGlassException(
                    "BreakGlass state changed while the operation was in progress.", "state_changed");
            }
        }
    }

    private bool IsReauthRequiredLocked(DateTimeOffset now)
    {
        var record = _record;
        if (record == null || !record.HasMetadata)
        {
            return false;
        }
        return IsReauthRequired(record, now);
    }

    private static bool IsReauthRequired(BreakGlassCacheRecord record, DateTimeOffset now) =>
        record.LastReauthAt is null ||
        now - record.LastReauthAt.Value.ToUniversalTime() >= CaBreakGlassConstants.ReauthMaxAge;

    private CaDeviceIdentity RequireIdentity()
    {
        var identity = _identityLoader()
                       ?? throw new CaBreakGlassException(
                           "BreakGlass requires an enrolled device identity.", "not_enrolled");
        if (string.IsNullOrWhiteSpace(identity.DeviceToken))
        {
            throw new CaBreakGlassException(
                "BreakGlass requires a device token.", "not_enrolled");
        }
        return identity;
    }

    private CaTarget ResolveTarget(string targetHost)
    {
        try
        {
            return _targets.Resolve(targetHost, null, false);
        }
        catch (CaTargetUnknownException ex)
        {
            throw new CaBreakGlassException(ex.Message, "target_unknown");
        }
        catch (CaValidationException ex)
        {
            throw new CaBreakGlassException(ex.Message, "target_invalid");
        }
    }

    private string ResolvePrincipal(string? requested, CaTarget target)
    {
        var principal = !string.IsNullOrWhiteSpace(requested)
            ? CaPrincipal.Require(requested, "BreakGlass principal")
            : target.DefaultPrincipals?.FirstOrDefault()
              ?? _profile.DefaultPrincipals?.FirstOrDefault()
              ?? throw new CaBreakGlassException(
                  "A BreakGlass principal is required.", "invalid_principal");
        if (!CaPrincipal.IsValid(principal))
        {
            throw new CaBreakGlassException("The BreakGlass principal is invalid.", "invalid_principal");
        }
        return principal;
    }

    private CaAuditContext BuildAuditContext(CaDeviceIdentity identity, CaTarget target, string principal)
    {
        var ssh = new CaSshContext(target.Hostname, principal, null, null, "bwssh", "DECLARED");
        return CaProvenance.Build(
            _profile, identity.DeviceUuid, identity.Hostname, identity.Platform, ssh, target);
    }

    private async Task<BreakGlassReauthProof> ReauthenticateOrThrowAsync(string purpose, CancellationToken ct)
    {
        var (proof, failure, cancelled) = await TryReauthenticateAsync(purpose, ct).ConfigureAwait(false);
        if (proof != null)
        {
            return proof;
        }
        var reason = failure ?? CaBreakGlassConstants.FailureReauthFailed;
        if (cancelled)
        {
            throw new CaBreakGlassException(reason, "reauth_cancelled");
        }
        if (reason == CaBreakGlassConstants.FailureReauthStale)
        {
            throw new CaBreakGlassException(reason, "reauth_stale");
        }
        if (reason == CaBreakGlassConstants.FailureReauthMethodInvalid)
        {
            throw new CaBreakGlassException(reason, "reauth_invalid_method");
        }
        throw new CaBreakGlassException(reason, "reauth_failed");
    }

    private async Task<(BreakGlassReauthProof? Proof, string? FailureReason, bool Cancelled)>
        TryReauthenticateAsync(string purpose, CancellationToken ct)
    {
        BreakGlassReauthProof? proof;
        try
        {
            proof = await _reauthGate.ReauthenticateForBreakGlassAsync(purpose, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return (null, CaBreakGlassConstants.FailureReauthCancelled, true);
        }
        catch (Exception ex)
        {
            _diagnostics?.Invoke("BreakGlass local re-authentication failed (" + ex.GetType().Name + ").");
            return (null, CaBreakGlassConstants.FailureReauthFailed, false);
        }
        if (proof == null || proof.AuthenticatedAt == default)
        {
            return (null, CaBreakGlassConstants.FailureReauthStale, false);
        }
        if (!CaBreakGlassValidation.IsAllowedReauthMethod(proof.Method))
        {
            return (null, CaBreakGlassConstants.FailureReauthMethodInvalid, false);
        }
        var authenticatedAt = proof.AuthenticatedAt.ToUniversalTime();
        var now = _time.GetUtcNow().ToUniversalTime();
        if (authenticatedAt > now + TimeSpan.FromSeconds(30) ||
            now - authenticatedAt > CaBreakGlassConstants.FreshReauthMaxAge)
        {
            return (null, CaBreakGlassConstants.FailureReauthStale, false);
        }
        return (proof with { AuthenticatedAt = authenticatedAt }, null, false);
    }

    private async Task<CaBreakGlassEntitlement> FetchEntitlementAsync(
        CaDeviceIdentity identity,
        string entitlementId,
        CancellationToken ct)
    {
        using var client = _clientFactory(identity);
        try
        {
            var entitlement = await client.GetBreakGlassEntitlementAsync(
                entitlementId, identity.DeviceToken, ct).ConfigureAwait(false);
            if (!string.Equals(entitlement.SubjectUuid, identity.SubjectUuid, StringComparison.OrdinalIgnoreCase))
            {
                throw new CaBreakGlassException(
                    "BreakGlass entitlement does not belong to this device subject.",
                    "entitlement_subject_mismatch");
            }
            return entitlement;
        }
        catch (CaBreakGlassException)
        {
            throw;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (CaException ex)
        {
            throw CaBreakGlassErrors.FromCaException(ex);
        }
    }

    private void ValidateEntitlementForRequest(
        CaBreakGlassEntitlement entitlement,
        CaDeviceIdentity identity,
        CaTarget target)
    {
        if (!string.Equals(entitlement.SubjectUuid, identity.SubjectUuid, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaBreakGlassException(
                "BreakGlass entitlement does not belong to this device subject.",
                "entitlement_subject_mismatch");
        }
        var now = _time.GetUtcNow().ToUniversalTime();
        var status = CaBreakGlassValidation.EffectiveStatus(entitlement, now);
        switch (status)
        {
            case CaBreakGlassConstants.StatusRevoked:
                throw new CaBreakGlassException(
                    L.T("BreakGlass 授权已撤销。", "BreakGlass entitlement has been revoked."),
                    "entitlement_revoked", null, CaProblemCodes.BreakGlassEntitlementRevoked);
            case CaBreakGlassConstants.StatusExpired:
                throw new CaBreakGlassException(
                    L.T("BreakGlass 授权已过期。", "BreakGlass entitlement has expired."),
                    "entitlement_expired", null, CaProblemCodes.BreakGlassEntitlementExpired);
            case CaBreakGlassConstants.StatusScheduled:
            case CaBreakGlassConstants.StatusActive when now < entitlement.NotBefore:
                throw new CaBreakGlassException(
                    L.T("BreakGlass 授权尚未生效。", "BreakGlass entitlement is not yet active."),
                    "entitlement_not_active", null, CaProblemCodes.BreakGlassEntitlementInvalid);
        }
        if (status != CaBreakGlassConstants.StatusActive)
        {
            throw new CaBreakGlassException(
                L.T("BreakGlass 授权尚未生效。", "BreakGlass entitlement is not yet active."),
                "entitlement_not_active");
        }
        if (!entitlement.TargetUuids.Any(t =>
                string.Equals(t, target.Uuid, StringComparison.OrdinalIgnoreCase)))
        {
            throw new CaBreakGlassException(
                L.T("目标不在 BreakGlass 授权范围内。", "The target is not allowed by this BreakGlass entitlement."),
                "target_not_allowed", null, CaProblemCodes.BreakGlassTargetNotAllowed);
        }
    }

    private async Task<BreakGlassIssued> RequestAndPollAsync(
        CaDeviceIdentity identity,
        string entitlementId,
        EmergencyKeyMaterial key,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        CaAuditContext audit,
        CancellationToken ct)
    {
        using var client = _clientFactory(identity);
        var request = new CaCertificateRequestBody
        {
            PublicKey = key.PublicKeyLine,
            PublicKeyFingerprintSha256 = key.Fingerprint,
            CertificatePurpose = CaPolicy.BreakGlassCachePurpose,
            BreakGlassEntitlementId = entitlementId,
            TtlSeconds = ttlSeconds,
            Principals = principals,
            Audit = audit,
            CertificateOptions = new CaCertificateOptions
            {
                PermitPty = true,
                PermitPortForwarding = false,
                PermitAgentForwarding = false,
                PermitX11Forwarding = false,
            },
            Client = new CaClientInfo { Component = "bwssh" },
        };
        CaCertificateReceipt receipt;
        try
        {
            receipt = await client.RequestCertificateAsync(
                request, identity.DeviceToken, Guid.NewGuid().ToString("N"), ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (CaException ex)
        {
            throw CaBreakGlassErrors.FromCaException(ex);
        }
        var status = await PollUntilIssuedAsync(client, receipt, identity.DeviceToken, ct).ConfigureAwait(false);
        var issued = status.Certificate
                     ?? throw new CaBreakGlassException(
                         "The CA reported ISSUED without a certificate.", "protocol_error");
        return new BreakGlassIssued(receipt.RequestId, issued);
    }

    private async Task<CaCertificateStatus> PollUntilIssuedAsync(
        CaClient client,
        CaCertificateReceipt receipt,
        string deviceToken,
        CancellationToken ct)
    {
        var deadline = _time.GetUtcNow() + CaBreakGlassConstants.PollTimeout;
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
                throw new CaBreakGlassException(
                    "BreakGlass certificate request timed out.", "request_timeout");
            }
            first = false;
            CaPollResult result;
            try
            {
                result = await client.PollCertificateAsync(
                    receipt.RequestId, deviceToken, etag, CaPolicy.MaxPollWaitSeconds, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (CaException ex)
            {
                throw CaBreakGlassErrors.FromCaException(ex);
            }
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
                    var code = status.Failure?.Code;
                    throw new CaBreakGlassException(
                        L.T(
                            $"BreakGlass 证书请求以 {status.Status} 结束" + (code == null ? "。" : $"（{code}）。"),
                            $"BreakGlass certificate request ended with status {status.Status}" +
                            (code == null ? "." : $" ({code}).")),
                        "issuance_" + status.Status.ToLowerInvariant());
                }
                var delay = TimeSpan.FromSeconds(Math.Clamp(status.PollAfterSeconds ?? 1, 0, 30));
                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay, _time, ct).ConfigureAwait(false);
                }
                continue;
            }
            if (_time.GetUtcNow() >= deadline)
            {
                throw new CaBreakGlassException(
                    "BreakGlass certificate request timed out.", "request_timeout");
            }
        }
    }

    private OpenSshCertificate ValidateIssuedCache(
        CaIssuedCertificate issued,
        EmergencyKeyMaterial key,
        string entitlementId,
        IReadOnlyList<string> principals,
        CaBreakGlassEntitlement entitlement,
        DateTimeOffset now)
    {
        try
        {
            CaBreakGlassValidation.ValidateIssuedCertificate(issued);
            if (issued.CertificateType != CaPolicy.UserCertificateType)
            {
                throw new CaProtocolException("The CA returned a non-user certificate.");
            }
            if (issued.CertificatePurpose != CaPolicy.BreakGlassCachePurpose)
            {
                throw new CaProtocolException("The CA returned a non-BREAK_GLASS_CACHE certificate.");
            }
            if (!string.Equals(issued.BreakGlassEntitlementId, entitlementId, StringComparison.Ordinal))
            {
                throw new CaProtocolException("Issued certificate break_glass_entitlement_id does not match.");
            }
            var certificate = OpenSshCertificate.Parse(issued.Certificate);
            if (!certificate.KeyBlob.AsSpan().SequenceEqual(key.Key.PublicBlob))
            {
                throw new CaProtocolException("Issued certificate does not contain the emergency public key.");
            }
            if (!string.Equals(issued.Serial, certificate.Serial.ToString(CultureInfo.InvariantCulture),
                    StringComparison.Ordinal))
            {
                throw new CaProtocolException("Issued certificate serial does not match the certificate blob.");
            }
            if (!string.Equals(issued.KeyId, certificate.KeyId, StringComparison.Ordinal))
            {
                throw new CaProtocolException("Issued certificate key_id does not match the certificate blob.");
            }
            if (!string.Equals(issued.FingerprintSha256, certificate.Fingerprint, StringComparison.Ordinal))
            {
                throw new CaProtocolException("Issued certificate fingerprint does not match the certificate blob.");
            }
            if (Math.Abs((issued.ValidAfter.ToUniversalTime() - certificate.ValidAfter).TotalSeconds) > 1 ||
                Math.Abs((issued.ValidBefore.ToUniversalTime() - certificate.ValidBefore).TotalSeconds) > 1)
            {
                throw new CaProtocolException("Issued certificate validity does not match the certificate blob.");
            }
            if (certificate.ValidBefore <= certificate.ValidAfter)
            {
                throw new CaProtocolException("Issued certificate validity window is empty.");
            }
            if (certificate.ValidBefore <= now)
            {
                throw new CaProtocolException("Issued certificate is already expired.");
            }
            if (certificate.ValidAfter > now + TimeSpan.FromMinutes(2))
            {
                throw new CaProtocolException("Issued certificate is not valid yet.");
            }
            if (certificate.ValidBefore > entitlement.NotAfter + TimeSpan.FromSeconds(1))
            {
                throw new CaProtocolException("Issued certificate exceeds the entitlement window.");
            }
            if (certificate.Principals.Count != principals.Count ||
                !certificate.Principals.OrderBy(p => p, StringComparer.Ordinal)
                    .SequenceEqual(principals.OrderBy(p => p, StringComparer.Ordinal)))
            {
                throw new CaProtocolException("Issued certificate principals do not match the request.");
            }
            if (issued.Principals.Count != principals.Count ||
                !issued.Principals.OrderBy(p => p, StringComparer.Ordinal)
                    .SequenceEqual(principals.OrderBy(p => p, StringComparer.Ordinal)))
            {
                throw new CaProtocolException("Issued certificate response principals do not match the request.");
            }
            return certificate;
        }
        catch (CaProtocolException ex)
        {
            throw new CaBreakGlassException(
                L.T("CA 返回的 BreakGlass 缓存证书校验失败。", "The CA returned an invalid BreakGlass cache certificate."),
                "certificate_invalid", inner: ex);
        }
    }

    private BreakGlassCacheRecord BuildRecord(
        string requestId,
        CaIssuedCertificate issued,
        OpenSshCertificate parsed,
        CaBreakGlassEntitlement entitlement,
        CaTarget? target = null,
        string? principal = null,
        CaAuditContext? audit = null,
        EmergencyKeyMaterial? key = null,
        BreakGlassReauthProof? proof = null,
        int requestedTtl = CaPolicy.BreakGlassDefaultTtlSeconds,
        DateTimeOffset now = default,
        BreakGlassCacheRecord? previous = null,
        BreakGlassCacheRecord? targetFromRecord = null)
    {
        if (now == default)
        {
            now = _time.GetUtcNow().ToUniversalTime();
        }
        audit ??= targetFromRecord?.AuditContext ?? throw new CaProtocolException("Missing audit context.");
        var keyMaterial = key ?? throw new CaProtocolException("Missing BreakGlass key material.");
        var principals = targetFromRecord?.Principals ?? [principal!];
        var effectiveTtl = (int)Math.Round((parsed.ValidBefore - parsed.ValidAfter).TotalSeconds);
        if (effectiveTtl is < CaPolicy.BreakGlassMinTtlSeconds or > CaPolicy.BreakGlassMaxTtlSeconds)
        {
            effectiveTtl = requestedTtl;
        }
        return new BreakGlassCacheRecord
        {
            Version = 1,
            KeySeedBase64 = Convert.ToBase64String(keyMaterial.Seed),
            AuditContext = audit,
            TargetUuid = targetFromRecord?.TargetUuid ?? target?.Uuid ?? audit.TargetUuid,
            TargetHostname = targetFromRecord?.TargetHostname ?? target?.Hostname ?? audit.TargetHostname,
            TargetIp = targetFromRecord?.TargetIp ?? target?.Ip ?? audit.TargetIp,
            Principals = [.. principals],
            TtlSeconds = effectiveTtl,
            EntitlementId = entitlement.EntitlementId,
            EntitlementStatus = CaBreakGlassValidation.EffectiveStatus(entitlement, now),
            EntitlementNotBefore = entitlement.NotBefore.ToUniversalTime(),
            EntitlementNotAfter = entitlement.NotAfter.ToUniversalTime(),
            EntitlementRevokedAt = entitlement.RevokedAt?.ToUniversalTime(),
            EntitlementRevocationReason = entitlement.RevocationReason,
            RequestId = requestId,
            CachedCertificateSerial = parsed.Serial.ToString(CultureInfo.InvariantCulture),
            CertificateLine = issued.Certificate,
            KeyId = issued.KeyId,
            CaKeyId = issued.CaKeyId,
            ValidAfter = parsed.ValidAfter.ToUniversalTime(),
            ValidBefore = parsed.ValidBefore.ToUniversalTime(),
            IssuedAt = issued.IssuedAt.ToUniversalTime(),
            CertificateFingerprintSha256 = issued.FingerprintSha256,
            PublicKeyFingerprintSha256 = keyMaterial.Fingerprint,
            LastRenewalAt = now,
            LastReauthAt = proof?.AuthenticatedAt ?? previous?.LastReauthAt,
            NextRenewalAttemptAt = null,
            RenewalFailures = 0,
            CacheInvalidationReason = null,
        };
    }

    private EmergencyKeyMaterial LoadOrCreateEmergencyKey()
    {
        BreakGlassCacheRecord? existing;
        lock (_stateLock)
        {
            existing = _record;
        }
        if (existing is { KeySeedBase64: { Length: > 0 } })
        {
            return LoadExistingKey(existing);
        }
        return EmergencyKeyMaterial.CreateNew();
    }

    private static EmergencyKeyMaterial LoadExistingKey(BreakGlassCacheRecord record)
    {
        if (string.IsNullOrEmpty(record.KeySeedBase64))
        {
            throw new CaBreakGlassException(
                CaBreakGlassConstants.FailureCacheUnavailable, "cache_unavailable");
        }
        byte[] seed;
        try
        {
            seed = Convert.FromBase64String(record.KeySeedBase64);
        }
        catch (FormatException)
        {
            throw new CaBreakGlassException(
                CaBreakGlassConstants.FailureCacheInvalid, "cache_invalid");
        }
        if (seed.Length != 32)
        {
            CryptographicOperations.ZeroMemory(seed);
            throw new CaBreakGlassException(
                CaBreakGlassConstants.FailureCacheInvalid, "cache_invalid");
        }
        try
        {
            var material = EmergencyKeyMaterial.FromSeed(seed);
            if (!string.IsNullOrEmpty(record.PublicKeyFingerprintSha256) &&
                !string.Equals(record.PublicKeyFingerprintSha256, material.Fingerprint, StringComparison.Ordinal))
            {
                material.Dispose();
                throw new CaBreakGlassException(
                    CaBreakGlassConstants.FailureCacheInvalid, "cache_invalid");
            }
            return material;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    private bool TryLoadCacheKey(
        BreakGlassCacheRecord record,
        out EmergencyKeyMaterial? material,
        out string? failure)
    {
        material = null;
        failure = null;
        if (!record.HasExecutableCache || string.IsNullOrEmpty(record.CertificateLine))
        {
            failure = CaBreakGlassConstants.FailureCacheUnavailable;
            return false;
        }
        try
        {
            var loaded = LoadExistingKey(record);
            try
            {
                var cert = OpenSshCertificate.Parse(record.CertificateLine);
                if (!cert.KeyBlob.AsSpan().SequenceEqual(loaded.Key.PublicBlob) ||
                    !string.Equals(cert.Serial.ToString(CultureInfo.InvariantCulture),
                        record.CachedCertificateSerial, StringComparison.Ordinal) ||
                    !string.Equals(cert.Fingerprint, record.CertificateFingerprintSha256,
                        StringComparison.Ordinal) ||
                    record.Principals is not { Count: > 0 } ||
                    cert.Principals.Count != record.Principals.Count ||
                    !cert.Principals.OrderBy(p => p, StringComparer.Ordinal)
                        .SequenceEqual(record.Principals.OrderBy(p => p, StringComparer.Ordinal)))
                {
                    loaded.Dispose();
                    failure = CaBreakGlassConstants.FailureCacheInvalid;
                    return false;
                }
                material = loaded;
                return true;
            }
            catch (CaProtocolException)
            {
                loaded.Dispose();
                failure = CaBreakGlassConstants.FailureCacheInvalid;
                return false;
            }
        }
        catch (CaBreakGlassException ex)
        {
            failure = ex.ErrorCode == "cache_unavailable"
                ? CaBreakGlassConstants.FailureCacheUnavailable
                : CaBreakGlassConstants.FailureCacheInvalid;
            return false;
        }
    }

    private static string? ValidateCacheForActivation(BreakGlassCacheRecord record, DateTimeOffset now)
    {
        var status = CaBreakGlassValidation.EffectiveStatus(record, now);
        if (status == CaBreakGlassConstants.StatusRevoked)
        {
            return CaBreakGlassConstants.FailureEntitlementRevoked;
        }
        if (status == CaBreakGlassConstants.StatusExpired)
        {
            return CaBreakGlassConstants.FailureEntitlementExpired;
        }
        if (status != CaBreakGlassConstants.StatusActive)
        {
            return CaBreakGlassConstants.FailureEntitlementNotActive;
        }
        if (!record.HasExecutableCache)
        {
            return CaBreakGlassConstants.FailureCacheUnavailable;
        }
        if (now >= record.ValidBefore)
        {
            return CaBreakGlassConstants.FailureCertificateExpired;
        }
        if (now < record.ValidAfter)
        {
            return CaBreakGlassConstants.FailureCertificateNotYetValid;
        }
        return null;
    }

    private static bool HasActivationMetadata(BreakGlassCacheRecord? record) =>
        record != null && record.HasMetadata &&
        record.AuditContext != null &&
        record.Principals is { Count: > 0 } &&
        !string.IsNullOrEmpty(record.RequestId) &&
        !string.IsNullOrEmpty(record.CertificateFingerprintSha256) &&
        !string.IsNullOrEmpty(record.PublicKeyFingerprintSha256) &&
        CaAuditEventRules.IsUuid(record.RequestId) &&
        CaBreakGlassValidation.IsEntitlementId(record.EntitlementId) &&
        CaAuditEventRules.IsCertificateSerial(record.CachedCertificateSerial) &&
        CaAuditEventRules.IsFingerprint(record.CertificateFingerprintSha256) &&
        CaAuditEventRules.IsFingerprint(record.PublicKeyFingerprintSha256);

    private async Task<BreakGlassActivationResult> RecordActivationFailureAsync(
        BreakGlassCacheRecord record,
        string reason,
        bool reauthenticated,
        bool explicitConfirmed,
        string? reauthMethod,
        string failureReason,
        DateTimeOffset eventTime,
        string failureCode)
    {
        var recordedAt = _time.GetUtcNow().ToUniversalTime();
        if (recordedAt < eventTime)
        {
            recordedAt = eventTime;
        }
        var safeFailure = SanitizeReason(failureReason, "BreakGlass activation failed");
        CaAuditEvent evt;
        try
        {
            evt = CaAuditEventFactory.BreakGlassActivationFailed(
                record.AuditContext!,
                record.RequestId!,
                record.Principals!,
                record.TtlSeconds,
                record.EntitlementId!,
                record.CachedCertificateSerial!,
                record.PublicKeyFingerprintSha256!,
                reason,
                reauthenticated,
                explicitConfirmed,
                reauthenticated ? reauthMethod : null,
                safeFailure,
                eventTime,
                recordedAt);
        }
        catch (Exception ex) when (ex is CaException or ArgumentException)
        {
            _diagnostics?.Invoke("BreakGlass failure audit event could not be built (" + ex.GetType().Name + ").");
            lock (_stateLock)
            {
                _lastError = safeFailure;
            }
            RaiseChanged();
            return new BreakGlassActivationResult(false, failureCode, safeFailure, null, false);
        }
        var auditRecorded = RecordAudit(evt);
        if (auditRecorded)
        {
            FlushAuditSoon();
        }
        lock (_stateLock)
        {
            _lastError = safeFailure;
        }
        RaiseChanged();
        return new BreakGlassActivationResult(false, failureCode, safeFailure, evt, auditRecorded);
    }

    private async Task<BreakGlassRenewalResult> RecordRenewalFailureAsync(
        BreakGlassCacheRecord record,
        int epoch,
        DateTimeOffset now,
        string error,
        CancellationToken ct)
    {
        _ = ct;
        var safeError = SanitizeReason(error, "BreakGlass automatic renewal failed.");
        lock (_stateLock)
        {
            if (_disposed || _clearEpoch != epoch)
            {
                return new BreakGlassRenewalResult(true, false, "cleared", null);
            }
        }
        var failures = record.RenewalFailures + 1;
        var updated = record with
        {
            RenewalFailures = failures,
            NextRenewalAttemptAt = now + CalculateBackoff(failures),
        };
        try
        {
            SaveAndSwap(updated, epoch);
        }
        catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
        {
            _diagnostics?.Invoke("BreakGlass renewal backoff could not be saved (" + ex.GetType().Name + ").");
        }
        lock (_stateLock)
        {
            if (_clearEpoch == epoch)
            {
                _lastError = safeError;
            }
        }
        RaiseChanged();
        return new BreakGlassRenewalResult(true, false, "failed", safeError);
    }

    private void ApplyRevoked(BreakGlassCacheRecord record, CaBreakGlassEntitlement entitlement, int epoch)
    {
        var updated = record with
        {
            EntitlementStatus = CaBreakGlassConstants.StatusRevoked,
            EntitlementNotBefore = entitlement.NotBefore.ToUniversalTime(),
            EntitlementNotAfter = entitlement.NotAfter.ToUniversalTime(),
            EntitlementRevokedAt = entitlement.RevokedAt?.ToUniversalTime()
                                   ?? _time.GetUtcNow().ToUniversalTime(),
            EntitlementRevocationReason = entitlement.RevocationReason ?? "revoked",
            KeySeedBase64 = null,
            CertificateLine = null,
            CacheInvalidationReason = "entitlement_revoked",
            NextRenewalAttemptAt = null,
        };
        SaveAndSwap(updated, epoch);
        try
        {
            _agentSink?.ClearBreakGlassIdentity();
        }
        catch (Exception ex) when (ex is CaException or InvalidOperationException or ObjectDisposedException)
        {
            _diagnostics?.Invoke("BreakGlass agent clear failed (" + ex.GetType().Name + ").");
        }
        lock (_stateLock)
        {
            _lastError = null;
        }
    }

    private void ApplyCodeRevocation(BreakGlassCacheRecord record, int epoch)
    {
        var updated = record with
        {
            EntitlementStatus = CaBreakGlassConstants.StatusRevoked,
            EntitlementRevokedAt = _time.GetUtcNow().ToUniversalTime(),
            EntitlementRevocationReason = "revoked",
            KeySeedBase64 = null,
            CertificateLine = null,
            CacheInvalidationReason = "entitlement_revoked",
            NextRenewalAttemptAt = null,
        };
        TrySaveAndSwap(updated, epoch);
        try
        {
            _agentSink?.ClearBreakGlassIdentity();
        }
        catch (Exception ex) when (ex is CaException or InvalidOperationException or ObjectDisposedException)
        {
            _diagnostics?.Invoke("BreakGlass agent clear failed (" + ex.GetType().Name + ").");
        }
        RaiseChanged();
    }

    private void SaveAndSwap(BreakGlassCacheRecord record, int epoch)
    {
        lock (_stateLock)
        {
            ThrowIfDisposedLocked();
            if (_clearEpoch != epoch)
            {
                throw new CaBreakGlassException(
                    "BreakGlass state changed while the operation was in progress.", "state_changed");
            }
            if (_quarantinePending)
            {
                throw CaBreakGlassErrors.Invalid(ClearBlockedMessage, "state_changed");
            }
            _store.Save(record);
            _record = record;
        }
    }

    private void TrySaveAndSwap(BreakGlassCacheRecord record, int epoch)
    {
        try
        {
            SaveAndSwap(record, epoch);
        }
        catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
        {
            _diagnostics?.Invoke("BreakGlass cache update failed (" + ex.GetType().Name + ").");
        }
    }

    private bool RecordAudit(CaAuditEvent evt)
    {
        try
        {
            CaAuditEventValidator.Validate(evt);
            return _auditRecorder?.Invoke(evt) ?? false;
        }
        catch (Exception ex) when (ex is CaException or ArgumentException)
        {
            _diagnostics?.Invoke("BreakGlass audit event was rejected (" + ex.GetType().Name + ").");
            return false;
        }
    }

    private void FlushAuditSoon()
    {
        if (_auditFlusher != null)
        {
            _ = FlushAuditBestEffortAsync();
        }
    }

    private async Task FlushAuditBestEffortAsync()
    {
        try
        {
            await _auditFlusher!(TimeSpan.FromSeconds(20), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _diagnostics?.Invoke("BreakGlass audit flush did not finish (" + ex.GetType().Name + ").");
        }
    }

    private static TimeSpan CalculateBackoff(int failures)
    {
        var exponent = Math.Clamp(failures - 1, 0, 10);
        var milliseconds = CaBreakGlassConstants.MinRenewalBackoff.TotalMilliseconds *
                           Math.Pow(2, exponent);
        return TimeSpan.FromMilliseconds(Math.Min(milliseconds, CaBreakGlassConstants.MaxRenewalBackoff.TotalMilliseconds));
    }

    private static string SafeCaError(CaException ex) => ex switch
    {
        CaBreakGlassException breakGlass => breakGlass.Message,
        CaAuthenticationException => "The CA rejected the device credentials.",
        CaTransientException => "The CA is temporarily unavailable.",
        CaProtocolException => "The CA response violated the contract.",
        _ => "BreakGlass request failed.",
    };

    private static string SanitizeReason(string? value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }
        var builder = new System.Text.StringBuilder(Math.Min(value.Length, 1024));
        var codePoints = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (codePoints >= CaBreakGlassValidation.MaxReasonLength)
            {
                break;
            }
            if (rune.Value is '\x00' or '\r' or '\n')
            {
                builder.Append(' ');
            }
            else
            {
                builder.Append(rune.ToString());
            }
            codePoints++;
        }
        var sanitized = builder.ToString().Trim();
        return sanitized.Length == 0 ? fallback : sanitized;
    }

    private void RaiseChanged() => Changed?.Invoke();

    private void ThrowIfDisposed()
    {
        lock (_stateLock)
        {
            ThrowIfDisposedLocked();
        }
    }

    private void ThrowIfDisposedLocked()
    {
        if (_disposed)
        {
            throw new CaBreakGlassException("The BreakGlass service is disposed.", "disposed");
        }
    }

    public void Dispose()
    {
        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _clearEpoch++;
        }
        try
        {
            _disposeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private sealed class EmergencyKeyMaterial : IDisposable
    {
        private EmergencyKeyMaterial(byte[] seed, Ed25519SshKey key)
        {
            Seed = seed;
            Key = key;
        }

        public byte[] Seed { get; }
        public Ed25519SshKey Key { get; }
        public string PublicKeyLine => Key.PublicKeyLine("");
        public string Fingerprint => Key.Fingerprint;

        public static EmergencyKeyMaterial CreateNew()
        {
            var seed = RandomNumberGenerator.GetBytes(32);
            try
            {
                var publicKey = new Ed25519PrivateKeyParameters(seed, 0).GeneratePublicKey().GetEncoded();
                return new EmergencyKeyMaterial(seed, new Ed25519SshKey(seed, publicKey));
            }
            catch
            {
                CryptographicOperations.ZeroMemory(seed);
                throw;
            }
        }

        public static EmergencyKeyMaterial FromSeed(byte[] seed)
        {
            var copy = seed.ToArray();
            try
            {
                var publicKey = new Ed25519PrivateKeyParameters(copy, 0).GeneratePublicKey().GetEncoded();
                return new EmergencyKeyMaterial(copy, new Ed25519SshKey(copy, publicKey));
            }
            catch
            {
                CryptographicOperations.ZeroMemory(copy);
                throw;
            }
        }

        public void Dispose()
        {
            Key.Dispose();
            CryptographicOperations.ZeroMemory(Seed);
        }
    }

    private sealed record BreakGlassIssued(string RequestId, CaIssuedCertificate Issued);
}
