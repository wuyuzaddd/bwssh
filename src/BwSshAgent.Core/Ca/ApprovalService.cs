using System.Net;

namespace BwSshAgent.Core.Ca;

/// <summary>Local Windows Hello gate executed immediately before a decision is signed and sent.</summary>
public interface IApprovalLocalGate
{
    Task<DateTimeOffset> AuthenticateAsync(
        string requestId,
        long expectedRevision,
        string decision,
        CancellationToken ct = default);
}

/// <summary>Aggregated pending inbox state; poll_after_seconds comes from the server response.</summary>
public sealed record CaApprovalSnapshot(
    IReadOnlyList<CaPendingApproval> Items,
    string? NextCursor,
    DateTimeOffset ServerTime,
    int PollAfterSeconds);

/// <summary>
/// Coordinates the approval inbox: follows next_cursor pages, reloads details by revision, invokes the
/// Windows Hello gate before signing with the enrolled device key, and submits WINDOWS_HELLO decisions.
/// It deliberately has no audit pipeline: approval/grant audit is produced only by the CA.
/// </summary>
public sealed class CaApprovalService
{
    public const int MaxPages = 100;
    public const int PageSize = 50;

    private readonly Func<CaDeviceIdentity?> _identityLoader;
    private readonly CaMdmProfile _profile;
    private readonly Func<CaDeviceIdentity, CaClient> _clientFactory;
    private readonly IApproverTokenProvider _tokenProvider;
    private readonly IApprovalLocalGate _gate;
    private readonly TimeProvider _time;
    private readonly Action<string>? _diagnostics;
    private IReadOnlyList<CaPendingApproval> _pending = [];
    private string? _nextCursor;
    private DateTimeOffset? _serverTime;
    private DateTimeOffset _serverTimeSeenAt;
    private int _pollAfterSeconds = 5;
    private string? _lastError;

    public CaApprovalService(
        DeviceIdentityStore store,
        CaMdmProfile profile,
        Func<CaDeviceIdentity, CaClient> clientFactory,
        IApproverTokenProvider tokenProvider,
        IApprovalLocalGate gate,
        TimeProvider? timeProvider = null,
        Action<string>? diagnostics = null)
        : this(store.LoadIdentity, profile, clientFactory, tokenProvider, gate, timeProvider, diagnostics)
    {
    }

    public CaApprovalService(
        Func<CaDeviceIdentity?> identityLoader,
        CaMdmProfile profile,
        Func<CaDeviceIdentity, CaClient> clientFactory,
        IApproverTokenProvider tokenProvider,
        IApprovalLocalGate gate,
        TimeProvider? timeProvider = null,
        Action<string>? diagnostics = null)
    {
        _identityLoader = identityLoader ?? throw new ArgumentNullException(nameof(identityLoader));
        _profile = profile ?? throw new ArgumentNullException(nameof(profile));
        _clientFactory = clientFactory ?? throw new ArgumentNullException(nameof(clientFactory));
        _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
        _gate = gate ?? throw new ArgumentNullException(nameof(gate));
        _time = timeProvider ?? TimeProvider.System;
        _diagnostics = diagnostics;
    }

    public IReadOnlyList<CaPendingApproval> Pending => _pending;
    public string? NextCursor => _nextCursor;
    public DateTimeOffset? ServerTime => _serverTime;

    /// <summary>
    /// Current time on the CA clock: the last <c>server_time</c> plus local elapsed time. Used only for
    /// the Approval Fallback countdown; the CA still enforces the fallback window.
    /// </summary>
    public DateTimeOffset ServerAlignedNow => _serverTime is { } serverTime
        ? serverTime + (_time.GetUtcNow() - _serverTimeSeenAt)
        : _time.GetUtcNow();

    public int PollAfterSeconds => _pollAfterSeconds;
    public string? LastError => _lastError;

    public event Action? Changed;

    /// <summary>
    /// Fetches every pending page by following next_cursor, stores the latest poll_after_seconds and
    /// server_time, and raises Changed. A repeated cursor or >100 pages fails closed as a protocol error.
    /// </summary>
    public async Task<CaApprovalSnapshot> RefreshAsync(CancellationToken ct = default)
    {
        try
        {
            var (identity, token) = await GetAuthorizedAsync(ct).ConfigureAwait(false);
            using var client = _clientFactory(identity);
            var items = new List<CaPendingApproval>();
            var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenCursors = new HashSet<string>(StringComparer.Ordinal);
            string? cursor = null;
            var poll = 5;
            var serverTime = _time.GetUtcNow();
            for (var pageNumber = 0; ; pageNumber++)
            {
                if (pageNumber >= MaxPages)
                {
                    throw new CaProtocolException("Pending approval pagination exceeded the page limit.");
                }
                var page = await client.ListPendingApprovalsAsync(token.Value, cursor, PageSize, ct)
                    .ConfigureAwait(false);
                foreach (var item in page.Items)
                {
                    if (seenIds.Add(item.RequestId))
                    {
                        items.Add(item);
                    }
                }
                poll = page.PollAfterSeconds;
                serverTime = page.ServerTime;
                cursor = page.NextCursor;
                if (cursor == null)
                {
                    break;
                }
                if (!seenCursors.Add(cursor))
                {
                    throw new CaProtocolException("Pending approval list repeated a next_cursor.");
                }
            }
            _pending = items;
            _nextCursor = null;
            _serverTime = serverTime;
            _serverTimeSeenAt = _time.GetUtcNow();
            _pollAfterSeconds = poll;
            _lastError = null;
            Changed?.Invoke();
            return new CaApprovalSnapshot(_pending, _nextCursor, serverTime, poll);
        }
        catch (CaException ex)
        {
            _lastError = CaApprovalErrors.Describe(ex);
            Changed?.Invoke();
            throw;
        }
    }

    /// <summary>Loads one detail and updates its cached revision; 409 triggers a list refresh and rethrows.</summary>
    public async Task<CaPendingApproval> GetDetailAsync(string requestId, CancellationToken ct = default)
    {
        try
        {
            var (identity, token) = await GetAuthorizedAsync(ct).ConfigureAwait(false);
            using var client = _clientFactory(identity);
            var detail = await client.GetPendingApprovalAsync(requestId, token.Value, ct).ConfigureAwait(false);
            UpdateCached(detail);
            _lastError = null;
            Changed?.Invoke();
            return detail;
        }
        catch (CaApprovalConflictException ex)
        {
            _lastError = CaApprovalErrors.Describe(ex);
            await TryRefreshAfterConflictAsync(ct).ConfigureAwait(false);
            throw;
        }
        catch (CaException ex)
        {
            _lastError = CaApprovalErrors.Describe(ex);
            Changed?.Invoke();
            throw;
        }
    }

    /// <summary>
    /// Gates on Windows Hello, signs the canonical payload with the enrolled device key, and submits an
    /// APPROVE/DENY decision with Idempotency-Key. LOCAL_GRANT is never constructed or sent.
    /// </summary>
    public async Task<CaApprovalDecisionResponse> DecideAsync(
        string requestId,
        long expectedRevision,
        string decision,
        string? reason,
        CancellationToken ct = default,
        bool rememberedEnabled = false,
        string? rememberedScope = null,
        int? rememberedTtlSeconds = null)
    {
        if (!Guid.TryParseExact(requestId, "D", out _))
        {
            throw new CaValidationException("request_id must be a canonical UUID.");
        }
        if (expectedRevision < 0)
        {
            throw new CaValidationException("expected_revision must not be negative.");
        }
        if (decision is not (CaApprovalDecisions.Approve or CaApprovalDecisions.Deny))
        {
            throw new CaValidationException("decision must be APPROVE or DENY.");
        }
        if (reason is { Length: > 1024 })
        {
            throw new CaValidationException("reason must be at most 1024 characters.");
        }
        if (decision == CaApprovalDecisions.Deny && string.IsNullOrWhiteSpace(reason))
        {
            throw new CaValidationException("A reason is required to deny an approval.");
        }
        if (rememberedEnabled && rememberedScope is not null &&
            rememberedScope is not ("APP_ONLY" or "APP_AND_TARGET" or "TARGET_ONLY"))
        {
            throw new CaValidationException("remembered_authorization.scope is invalid.");
        }
        if (rememberedEnabled && rememberedTtlSeconds is { } rememberedTtl &&
            rememberedTtl is < 60 or > 86400)
        {
            throw new CaValidationException("remembered_authorization.ttl_seconds must be 60-86400.");
        }

        try
        {
            var (identity, token) = await GetAuthorizedAsync(ct).ConfigureAwait(false);
            DateTimeOffset authenticatedAt;
            try
            {
                authenticatedAt = await _gate.AuthenticateAsync(
                    requestId, expectedRevision, decision, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (CaApprovalGateException ex)
            {
                throw new CaApprovalGateException(ex.Message, ex);
            }
            catch (Exception ex) when (ex is Security.HelloException or InvalidOperationException or
                                           UnauthorizedAccessException or TimeoutException)
            {
                throw new CaApprovalGateException(
                    "Windows Hello verification failed: " + ex.Message, ex);
            }
            if (authenticatedAt == default)
            {
                authenticatedAt = _time.GetUtcNow();
            }

            var request = new CaApprovalDecisionRequest
            {
                Decision = decision,
                ExpectedRevision = expectedRevision,
                Reason = string.IsNullOrWhiteSpace(reason) ? null : reason.Trim(),
                Approver = new CaApproverIdentity
                {
                    Account = token.Subject,
                    DeviceUuid = identity.DeviceUuid,
                    Hostname = identity.Hostname,
                    Ip = _profile.InitiatorIp,
                    AuthMethod = CaApprovalDecisions.AuthMethodWindowsHello,
                    AuthenticatedAt = authenticatedAt,
                    Assertion = CaApprovalAssertion.Sign(identity, requestId, expectedRevision, decision),
                },
                RememberedAuthorization = rememberedEnabled
                    ? new CaRememberedAuthorizationChoice
                    {
                        Enabled = true,
                        Scope = rememberedScope ?? "APP_AND_TARGET",
                        TtlSeconds = rememberedTtlSeconds ?? 3600,
                    }
                    : null,
            };
            CaApprovalValidation.ValidateDecisionRequest(request);

            CaApprovalDecisionResponse response;
            using (var client = _clientFactory(identity))
            {
                response = await client.DecideApprovalAsync(
                    requestId,
                    request,
                    token.Value,
                    Guid.NewGuid().ToString("N"),
                    ct).ConfigureAwait(false);
            }
            _lastError = null;
            _pending = _pending.Where(p =>
                !string.Equals(p.RequestId, requestId, StringComparison.OrdinalIgnoreCase)).ToList();
            Changed?.Invoke();

            // Decision succeeded: refresh the list state; a refresh failure must not turn a committed
            // decision into an error, but it is surfaced through LastError/diagnostics.
            try
            {
                await RefreshAsync(ct).ConfigureAwait(false);
            }
            catch (CaException ex)
            {
                _diagnostics?.Invoke("Approval inbox refresh after decision failed: " +
                                     CaApprovalErrors.Describe(ex));
            }
            return response;
        }
        catch (CaApprovalConflictException ex)
        {
            _lastError = CaApprovalErrors.Describe(ex);
            await TryRefreshAfterConflictAsync(ct).ConfigureAwait(false);
            throw;
        }
        catch (CaException ex)
        {
            _lastError = CaApprovalErrors.Describe(ex);
            Changed?.Invoke();
            throw;
        }
    }

    private async Task<(CaDeviceIdentity Identity, CaApproverToken Token)> GetAuthorizedAsync(CancellationToken ct)
    {
        var identity = _identityLoader()
            ?? throw new CaApprovalException(
                "This device is not enrolled. Re-enroll it before using the approval inbox.");
        if (!CaApprovalClientTypes.IsGui(identity.ClientType))
        {
            throw new CaApprovalCapabilityException(
                $"Client type {identity.ClientType} cannot fetch or decide approvals; only a GUI Client may approve.",
                nonGui: true);
        }
        if (!identity.ApprovalCapable)
        {
            throw new CaApprovalCapabilityException(
                "This device is not approval-capable (approval_capable=false); it cannot fetch or decide approvals.",
                nonGui: false);
        }
        var token = await _tokenProvider.GetTokenAsync(identity, ct).ConfigureAwait(false);
        ValidateToken(token, identity);
        return (identity, token);
    }

    private void ValidateToken(CaApproverToken token, CaDeviceIdentity identity)
    {
        if (token == null)
        {
            throw new CaApprovalException("The approver token provider returned no token.");
        }
        if (!string.Equals(token.DeviceUuid, identity.DeviceUuid, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaApprovalException("The approver token is bound to a different device UUID.");
        }
        var fingerprint = identity.GetMtlsCertificateSha256();
        var tokenFingerprint = token.DeviceMtlsFingerprintSha256;
        if (string.IsNullOrWhiteSpace(tokenFingerprint) ||
            tokenFingerprint.Length != 64 ||
            !tokenFingerprint.All(Uri.IsHexDigit) ||
            !string.Equals(tokenFingerprint, fingerprint, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaApprovalException("The approver token is not bound to this device's mTLS certificate.");
        }
        if (token.ExpiresAt <= _time.GetUtcNow())
        {
            throw new CaApprovalException("The approver token has expired.");
        }
    }

    private void UpdateCached(CaPendingApproval detail)
    {
        var list = _pending.ToList();
        var index = list.FindIndex(p =>
            string.Equals(p.RequestId, detail.RequestId, StringComparison.OrdinalIgnoreCase));
        if (index >= 0)
        {
            list[index] = detail;
        }
        else
        {
            list.Add(detail);
        }
        _pending = list;
    }

    private async Task TryRefreshAfterConflictAsync(CancellationToken ct)
    {
        try
        {
            await RefreshAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _diagnostics?.Invoke("Approval inbox refresh after 409 failed: " + CaApprovalErrors.Describe(ex));
            Changed?.Invoke();
        }
    }
}

/// <summary>UI-safe error wording. Exceptions never include bearer tokens or key material.</summary>
public static class CaApprovalErrors
{
    public static string Describe(Exception ex) => ex switch
    {
        CaApprovalConflictException conflict when IsSingleDevice(conflict.Problem) =>
            L.T("Single-Device Mode 仅允许 1 名审批人（409）：", "Single-Device Mode allows exactly one approver (409): ") +
            (conflict.Problem?.Describe() ?? conflict.Message),
        CaApprovalConflictException conflict when IsTwoPerson(conflict.Problem) =>
            L.T("双人审批未满足（409）：", "Two-person approval is not satisfied (409): ") +
            (conflict.Problem?.Describe() ?? conflict.Message),
        CaApprovalConflictException conflict when conflict.AlreadyDecided =>
            L.T("该申请已被处理或过期（409），列表已刷新。",
                "This request was already decided or expired (409); the inbox was refreshed."),
        CaApprovalConflictException =>
            L.T("申请已变化（409），已刷新到最新 revision。",
                "The request changed (409); refreshed to the latest revision."),
        CaApprovalAuthorizationException { Unauthorized: true } =>
            L.T("审批令牌无效或已过期（401），请重新获取短时审批令牌。",
                "The approver token was rejected or expired (401); obtain a fresh short-lived token."),
        CaApprovalAuthorizationException { Forbidden: true } auth when IsSingleDevice(auth.Problem) =>
            L.T("Single-Device Mode 仅允许 1 名审批人（403）：", "Single-Device Mode allows exactly one approver (403): ") +
            (auth.Problem?.Describe() ?? auth.Message),
        CaApprovalAuthorizationException { Forbidden: true } auth when IsTwoPerson(auth.Problem) =>
            L.T("双人审批未满足（403）：", "Two-person approval is not satisfied (403): ") +
            (auth.Problem?.Describe() ?? auth.Message),
        CaApprovalAuthorizationException { Forbidden: true } auth when IsRouting(auth.Problem) =>
            L.T("审批路由或资格被拒绝（403）：", "Approval routing or eligibility was denied (403): ") +
            (auth.Problem?.Describe() ?? auth.Message),
        CaApprovalAuthorizationException { Forbidden: true } auth =>
            L.T("没有审批权限或断言被拒绝（403）：", "Approval is not permitted (403): ") +
            (auth.Problem?.Describe() ?? auth.Message),
        CaApprovalCapabilityException { NonGui: true } =>
            L.T("只有 GUI Client 可以拉取或决策审批；本设备不是 GUI Client。",
                "Only a GUI Client can fetch or decide approvals; this device is not a GUI Client."),
        CaApprovalCapabilityException =>
            L.T("本设备不是支持审批的设备（approval_capable=false），无法拉取或决策审批。",
                "This device is not approval-capable (approval_capable=false); it cannot fetch or decide approvals."),
        CaApprovalTimeoutException =>
            L.T("审批请求超时或 CA 不可达，请刷新后重试。",
                "The approval request timed out or the CA was unreachable; refresh and retry."),
        CaApprovalGateException gate => gate.Message,
        CaApprovalException approval when IsSingleDevice(approval.Problem) =>
            L.T("Single-Device Mode 仅允许 1 名审批人；服务端拒绝：",
                "Single-Device Mode allows exactly one approver; the CA rejected: ") +
            (approval.Problem?.Describe() ?? approval.Message),
        CaApprovalException approval when IsTwoPerson(approval.Problem) =>
            L.T("双人审批未满足（需要不同 Subject，且至少一人非发起人）；服务端拒绝：",
                "Two-person approval is not satisfied (distinct Subjects and at least one non-initiator required); the CA rejected: ") +
            (approval.Problem?.Describe() ?? approval.Message),
        CaApprovalException approval when IsRouting(approval.Problem) =>
            L.T("审批路由或资格被拒绝：", "Approval routing or eligibility was denied: ") +
            (approval.Problem?.Describe() ?? approval.Message),
        CaApprovalException approval => approval.Message,
        CaTransientException transient => L.T("CA 暂时不可用：", "The CA is temporarily unavailable: ") + transient.Message,
        CaAuthenticationException auth =>
            L.T("认证失败（", "Authentication failed (") + (int)auth.StatusCode + "): " + auth.Message,
        CaProblemException problem => L.T("CA 返回错误：", "The CA returned an error: ") + problem.Problem.Describe(),
        CaConfigurationException config => config.Message,
        CaProtocolException protocol => L.T("CA 响应不符合契约：", "The CA response violated the contract: ") + protocol.Message,
        CaException ca => ca.Message,
        _ => L.T("审批操作失败。", "The approval operation failed."),
    };

    private static bool IsSingleDevice(CaProblem? problem) =>
        ProblemMatches(problem,
            "SINGLE_DEVICE_REQUIRES_EXACTLY_ONE_APPROVAL",
            "SINGLE_DEVICE_APPROVALS_CAPPED",
            "SINGLE_DEVICE_EXCEPTION",
            "single-device",
            "single_device");

    private static bool IsTwoPerson(CaProblem? problem) =>
        ProblemMatches(problem,
            "TWO_PERSON_REQUIRES_SECOND_APPROVER",
            "TWO_PERSON",
            "second approver",
            "two-person",
            "non-initiator",
            "different subject");

    private static bool IsRouting(CaProblem? problem) =>
        ProblemMatches(problem,
            "APPROVAL_ROUTING_DENIED",
            "APPROVER_ROUTING_DENIED",
            "routing",
            "routed",
            "fallback",
            "exclusive approval window",
            "approval is routed",
            "first approval must come");

    private static bool ProblemMatches(CaProblem? problem, params string[] tokens)
    {
        var code = problem?.Code;
        if (!string.IsNullOrEmpty(code) &&
            tokens.Any(token => string.Equals(code, token, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }
        var detail = problem?.Detail;
        return !string.IsNullOrEmpty(detail) &&
               tokens.Any(token => detail.Contains(token, StringComparison.OrdinalIgnoreCase));
    }
}

internal static class CaApprovalClientTypes
{
    public static bool IsGui(string? clientType) =>
        clientType is "WINDOWS_GUI" or "LINUX_GUI" or "ANDROID_GUI";
}
