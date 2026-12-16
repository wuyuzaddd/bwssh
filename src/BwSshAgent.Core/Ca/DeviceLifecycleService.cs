namespace BwSshAgent.Core.Ca;

/// <summary>
/// Reads the enrolled device's contract v1.5.0 lifecycle status and immutable event stream with its device
/// token + mTLS. It never writes heartbeat/status/events: v1 has no heartbeat endpoint and the
/// lifecycle stream is read-only for the client.
/// </summary>
public sealed class CaDeviceLifecycleService
{
    public const int PageSize = 50;

    private readonly Func<CaDeviceIdentity?> _identityLoader;
    private readonly Func<CaDeviceIdentity, CaClient> _clientFactory;
    private readonly TimeProvider _time;
    private readonly Action<string>? _diagnostics;
    private readonly LocalGrantService? _localGrants;
    private readonly BreakGlassService? _breakGlass;
    private readonly HashSet<string> _requestedCursors = new(StringComparer.Ordinal);
    private CaDeviceStatus? _status;
    private CaDeviceLifecycleAssessment? _assessment;
    private IReadOnlyList<CaDeviceLifecycleEvent> _events = [];
    private string? _nextCursor;
    private DateTimeOffset? _serverTime;
    private string? _lastError;

    public CaDeviceLifecycleService(
        DeviceIdentityStore store,
        Func<CaDeviceIdentity, CaClient> clientFactory,
        TimeProvider? timeProvider = null,
        Action<string>? diagnostics = null,
        LocalGrantService? localGrants = null,
        BreakGlassService? breakGlass = null)
        : this(store.LoadIdentity, clientFactory, timeProvider, diagnostics, localGrants, breakGlass)
    {
    }

    public CaDeviceLifecycleService(
        Func<CaDeviceIdentity?> identityLoader,
        Func<CaDeviceIdentity, CaClient> clientFactory,
        TimeProvider? timeProvider = null,
        Action<string>? diagnostics = null,
        LocalGrantService? localGrants = null,
        BreakGlassService? breakGlass = null)
    {
        _identityLoader = identityLoader ?? throw new ArgumentNullException(nameof(identityLoader));
        _clientFactory = clientFactory ?? throw new ArgumentNullException(nameof(clientFactory));
        _time = timeProvider ?? TimeProvider.System;
        _diagnostics = diagnostics;
        _localGrants = localGrants;
        _breakGlass = breakGlass;
    }

    public CaDeviceStatus? Status => _status;
    public CaDeviceLifecycleAssessment? Assessment => _assessment;
    public IReadOnlyList<CaDeviceLifecycleEvent> Events => _events;
    public string? NextCursor => _nextCursor;
    public DateTimeOffset? ServerTime => _serverTime;
    public string? LastError => _lastError;
    public bool HasMoreEvents => !string.IsNullOrEmpty(_nextCursor);
    public bool? ApprovalCapable => _status?.ApprovalCapable;
    public bool IsApprovalEnabled => _assessment?.ApprovalEnabled ?? false;

    public event Action? Changed;

    /// <summary>Refreshes GET /v1/devices/{device_uuid} and re-evaluates the server thresholds.</summary>
    public async Task<CaDeviceStatus> RefreshStatusAsync(CancellationToken ct = default)
    {
        try
        {
            var identity = Identity();
            using var client = _clientFactory(identity);
            var status = await client.GetDeviceStatusAsync(
                identity.DeviceUuid, identity.DeviceToken, ct).ConfigureAwait(false);
            string? clearError = null;
            if (status.RevokedAt.HasValue || status.ApprovalRevokedAt.HasValue)
            {
                // Device revocation or approval-capability revocation invalidates any local auto-sign
                // grant on every status poll, not just on re-enrollment. A store clear failure must
                // not block the revoked status update itself.
                try
                {
                    _localGrants?.OnDeviceRevoked();
                }
                catch (Exception ex)
                {
                    clearError = CaDeviceLifecycleErrors.Describe(ex);
                    _diagnostics?.Invoke(
                        "Failed to clear LocalGrants after device revocation: " + clearError);
                }
                if (status.RevokedAt.HasValue)
                {
                    try
                    {
                        if (_breakGlass != null)
                        {
                            await _breakGlass.OnDeviceRevokedAsync(ct).ConfigureAwait(false);
                        }
                    }
                    catch (Exception ex)
                    {
                        clearError ??= CaDeviceLifecycleErrors.Describe(ex);
                        _diagnostics?.Invoke(
                            "Failed to clear BreakGlass cache after device revocation: " +
                            CaDeviceLifecycleErrors.Describe(ex));
                    }
                }
            }
            _status = status;
            _assessment = CaDeviceLifecycleEvaluator.Evaluate(status, _time.GetUtcNow());
            _serverTime = _assessment.EvaluatedAt;
            _lastError = clearError;
            Changed?.Invoke();
            return status;
        }
        catch (CaException ex)
        {
            _lastError = CaDeviceLifecycleErrors.Describe(ex);
            Changed?.Invoke();
            throw;
        }
    }

    /// <summary>Refreshes the first page of GET /v1/devices/{device_uuid}/events.</summary>
    public async Task<CaDeviceLifecycleEventPage> RefreshEventsAsync(CancellationToken ct = default)
    {
        try
        {
            var identity = Identity();
            var page = await FetchEventsAsync(identity, null, PageSize, ct).ConfigureAwait(false);
            _requestedCursors.Clear();
            _events = page.Items.ToList();
            _nextCursor = page.NextCursor;
            _serverTime = page.ServerTime;
            _lastError = null;
            Changed?.Invoke();
            return page;
        }
        catch (CaException ex)
        {
            _lastError = CaDeviceLifecycleErrors.Describe(ex);
            Changed?.Invoke();
            throw;
        }
    }

    /// <summary>Follows next_cursor to append one read-only page; dedupes event IDs and rejects cursor loops.</summary>
    public async Task<CaDeviceLifecycleEventPage?> LoadMoreEventsAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_nextCursor))
        {
            return null;
        }
        var cursor = _nextCursor;
        try
        {
            if (_requestedCursors.Contains(cursor))
            {
                throw new CaProtocolException("Device lifecycle event list repeated a next_cursor.");
            }
            var identity = Identity();
            var page = await FetchEventsAsync(identity, cursor, PageSize, ct).ConfigureAwait(false);
            if (page.NextCursor is { } next &&
                (string.Equals(next, cursor, StringComparison.Ordinal) || _requestedCursors.Contains(next)))
            {
                throw new CaProtocolException("Device lifecycle event list repeated a next_cursor.");
            }
            // Only remember the cursor after the page was fetched and validated so a failed
            // Load more can retry the same cursor instead of being poisoned.
            _requestedCursors.Add(cursor);
            var combined = _events.ToList();
            var seen = combined.Select(e => e.EventId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var item in page.Items)
            {
                if (seen.Add(item.EventId))
                {
                    combined.Add(item);
                }
            }
            _events = combined;
            _nextCursor = page.NextCursor;
            _serverTime = page.ServerTime;
            _lastError = null;
            Changed?.Invoke();
            return page;
        }
        catch (CaException ex)
        {
            _lastError = CaDeviceLifecycleErrors.Describe(ex);
            Changed?.Invoke();
            throw;
        }
    }

    /// <summary>Refreshes status and the first event page; the event stream remains read-only.</summary>
    public async Task RefreshAsync(CancellationToken ct = default)
    {
        await RefreshStatusAsync(ct).ConfigureAwait(false);
        await RefreshEventsAsync(ct).ConfigureAwait(false);
    }

    private async Task<CaDeviceLifecycleEventPage> FetchEventsAsync(
        CaDeviceIdentity identity,
        string? cursor,
        int limit,
        CancellationToken ct)
    {
        using var client = _clientFactory(identity);
        return await client.ListDeviceEventsAsync(
            identity.DeviceUuid, identity.DeviceToken, cursor, limit, ct).ConfigureAwait(false);
    }

    private CaDeviceIdentity Identity()
    {
        var identity = _identityLoader()
            ?? throw new CaDeviceLifecycleException(
                "This device is not enrolled. Enroll it before reading device lifecycle status.");
        if (string.IsNullOrWhiteSpace(identity.DeviceToken))
        {
            throw new CaDeviceLifecycleException("This device identity has no device token.");
        }
        return identity;
    }
}
