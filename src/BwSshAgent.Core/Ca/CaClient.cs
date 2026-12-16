using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// HTTP client for the v1.5.0 CA API. Every call is mTLS + Bearer device token (enrollment uses the
/// one-time token), carries an Idempotency-Key and parses RFC 9457 problems. 401/403 fail closed: they
/// raise <see cref="CaAuthenticationException"/> and are never retried, because the contract has no
/// refresh endpoint (MDM must re-issue a one-time token and re-enroll the device).
/// </summary>
public sealed class CaClient : IDisposable
{
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(30);

    /// <summary>Upper bound for any CA response body; larger replies are a protocol error.</summary>
    internal const int MaxResponseBytes = 1 << 20;
    private static readonly JsonSerializerOptions BreakGlassJson = new(CaJson.Options)
    {
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
    };
    private readonly CaClientOptions _options;
    private readonly HttpClient _http;
    private readonly TimeProvider _time;

    public CaClient(CaClientOptions options, TimeProvider? timeProvider = null)
        : this(options, CaTlsHandlerFactory.Create(options), timeProvider)
    {
    }

    /// <summary>Test seam: supplies a fake transport. Production callers use the public constructor.</summary>
    internal CaClient(CaClientOptions options, HttpMessageHandler handler, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(handler);
        if (options.BaseUri.Scheme != Uri.UriSchemeHttps)
        {
            throw new CaConfigurationException("The CA base URL must use https.");
        }
        if (!string.IsNullOrEmpty(options.BaseUri.UserInfo))
        {
            throw new CaConfigurationException("The CA base URL must not embed credentials.");
        }
        _options = options;
        _time = timeProvider ?? TimeProvider.System;
        // Relative API paths must append to a path-prefixed base URL instead of replacing its last segment.
        var baseUri = options.BaseUri.AbsoluteUri.EndsWith('/')
            ? options.BaseUri
            : new Uri(options.BaseUri.AbsoluteUri + "/");
        _http = new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = baseUri,
            Timeout = options.RequestTimeout,
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("bwssh-ca/1.0");
        _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
    }

    /// <summary>POST /v1/devices/enroll with the one-time enrollment token.</summary>
    public async Task<CaDeviceEnrollmentResponse> EnrollAsync(
        CaDeviceEnrollmentRequest request,
        string enrollmentToken,
        string idempotencyKey,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(enrollmentToken))
        {
            throw new CaValidationException("An enrollment token is required.");
        }
        var bytes = Serialize(request, "enrollment request");
        var reply = await SendAsync(
            () => JsonRequest(HttpMethod.Post, "v1/devices/enroll", bytes,
                Authorization(enrollmentToken), Idempotency(idempotencyKey)),
            "enroll",
            ct);

        var response = Deserialize<CaDeviceEnrollmentResponse>(reply, "enrollment response");
        ValidateEnrollment(response, request);
        return response;
    }

    /// <summary>POST /v1/certificates; returns the 202 receipt to poll.</summary>
    public async Task<CaCertificateReceipt> RequestCertificateAsync(
        CaCertificateRequestBody request,
        string deviceToken,
        string idempotencyKey,
        CancellationToken ct)
    {
        ValidateCertificateRequest(request);
        var bytes = Serialize(request, "certificate request");
        var reply = await SendAsync(
            () => JsonRequest(HttpMethod.Post, "v1/certificates", bytes,
                Authorization(deviceToken), Idempotency(idempotencyKey)),
            "certificate request",
            ct);

        var receipt = Deserialize<CaCertificateReceipt>(reply, "certificate receipt");
        RequireUuid(receipt.RequestId, "receipt.request_id");
        if (receipt.Status != CaRequestStatus.Pending)
        {
            throw new CaProtocolException("Certificate receipt is not PENDING.");
        }
        if (receipt.Revision < 0 || receipt.PollAfterSeconds is < 0 or > 300)
        {
            throw new CaProtocolException("Certificate receipt has invalid revision/poll delay.");
        }
        // The poll URL must address the same request; we never follow it to another host.
        if (!receipt.PollUrl.StartsWith("/v1/certificates/", StringComparison.Ordinal) ||
            !receipt.PollUrl.EndsWith(receipt.RequestId, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaProtocolException("Certificate receipt poll_url does not match request_id.");
        }
        return receipt;
    }

    /// <summary>POST /v1/audit/events with a signed batch; 202 returns the stored receipt.</summary>
    public async Task<CaAuditBatchReceipt> UploadAuditBatchAsync(
        CaAuditEventBatch batch,
        string deviceToken,
        string idempotencyKey,
        CancellationToken ct)
    {
        if (batch.Events.Count is < 1 or > CaAuditUploader.MaxBatchEvents)
        {
            throw new CaValidationException(
                $"An audit batch must contain 1-{CaAuditUploader.MaxBatchEvents} events.");
        }
        if (!CaAuditEventRules.IsUuid(batch.BatchId) || !CaAuditEventRules.IsUuid(batch.DeviceUuid))
        {
            throw new CaValidationException("Audit batch_id and device_uuid must be canonical UUIDs.");
        }
        if (batch.Signature.KeyId != batch.DeviceUuid)
        {
            throw new CaValidationException("Audit batch signature key_id must equal device_uuid.");
        }
        var bytes = JsonSerializer.SerializeToUtf8Bytes(batch, CaAuditJson.Options);
        var reply = await SendAsync(
            () => JsonRequest(HttpMethod.Post, "v1/audit/events", bytes,
                Authorization(deviceToken), Idempotency(idempotencyKey)),
            "audit upload",
            ct);

        var receipt = Deserialize<CaAuditBatchReceipt>(reply, "audit batch receipt");
        if (!string.Equals(receipt.BatchId, batch.BatchId, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaProtocolException("Audit batch receipt batch_id does not match the request.");
        }
        if (receipt.Accepted < 0 || receipt.Duplicates < 0 || receipt.Rejected is null ||
            receipt.Rejected.Count > batch.Events.Count)
        {
            throw new CaProtocolException("Audit batch receipt counters are invalid.");
        }
        if (receipt.Accepted + receipt.Duplicates + receipt.Rejected.Count != batch.Events.Count)
        {
            throw new CaProtocolException(
                "Audit batch receipt does not account for every event in the batch.");
        }
        var ids = batch.Events.Select(e => e.EventId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var rejected in receipt.Rejected)
        {
            if (!ids.Contains(rejected.EventId) || string.IsNullOrEmpty(rejected.Code) ||
                rejected.Message is null ||
                CaBreakGlassValidation.CodePointCount(rejected.Message) > CaAuditEventRules.MaxRejectionMessage)
            {
                throw new CaProtocolException("Audit batch receipt contains an invalid rejection.");
            }
        }
        return receipt;
    }

    /// <summary>GET /v1/certificates/{id} with optional long-poll and If-None-Match.</summary>
    public async Task<CaPollResult> PollCertificateAsync(
        string requestId,
        string deviceToken,
        string? etag,
        int waitSeconds,
        CancellationToken ct)
    {
        RequireUuid(requestId, "request_id");
        var wait = Math.Clamp(waitSeconds, 0, CaPolicy.MaxPollWaitSeconds);
        var path = $"v1/certificates/{requestId}?wait_seconds={wait}";
        var reply = await SendAsync(
            () =>
            {
                var request = new HttpRequestMessage(HttpMethod.Get, path);
                request.Headers.Authorization = new AuthenticationHeaderValue(
                    "Bearer", Authorization(deviceToken));
                if (!string.IsNullOrEmpty(etag))
                {
                    request.Headers.TryAddWithoutValidation("If-None-Match", etag);
                }
                return request;
            },
            "certificate poll",
            ct);

        if (reply.StatusCode == HttpStatusCode.NotModified)
        {
            return new CaPollResult(null, etag);
        }

        var status = Deserialize<CaCertificateStatus>(reply, "certificate status");
        RequireUuid(status.RequestId, "status.request_id");
        if (!string.Equals(status.RequestId, requestId, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaProtocolException("Certificate status request_id does not match the polled request.");
        }
        if (!IsKnownStatus(status.Status))
        {
            throw new CaProtocolException($"Unknown certificate status '{status.Status}'.");
        }
        if (status.Status == CaRequestStatus.Issued && status.Certificate == null)
        {
            throw new CaProtocolException("ISSUED status has no certificate.");
        }
        if (status.Certificate != null)
        {
            CaBreakGlassValidation.ValidateIssuedCertificate(status.Certificate);
        }
        return new CaPollResult(status, reply.ETag);
    }

    /// <summary>GET /v1/approvals/pending with approver token + mTLS; cursor/limit are validated locally.</summary>
    public Task<CaPendingApprovalList> ListPendingApprovalsAsync(
        string approverToken,
        CancellationToken ct) =>
        ListPendingApprovalsAsync(approverToken, null, 50, ct);

    public async Task<CaPendingApprovalList> ListPendingApprovalsAsync(
        string approverToken,
        string? cursor,
        int limit,
        CancellationToken ct,
        string? targetUuid = null,
        string? appContext = null,
        string? connectionMode = null,
        string? riskLevel = null)
    {
        var token = Authorization(approverToken);
        if (limit is < 1 or > 100)
        {
            throw new CaValidationException("limit must be between 1 and 100.");
        }
        if (cursor is { Length: > 512 })
        {
            throw new CaValidationException("cursor must be at most 512 characters.");
        }
        var query = new List<string> { "limit=" + limit };
        void Add(string name, string? value)
        {
            if (!string.IsNullOrEmpty(value)) query.Add(name + "=" + Uri.EscapeDataString(value));
        }
        Add("cursor", cursor);
        Add("target_uuid", targetUuid);
        Add("app_context", appContext);
        Add("connection_mode", connectionMode);
        Add("risk_level", riskLevel);
        var path = "v1/approvals/pending?" + string.Join('&', query);
        try
        {
            var reply = await SendAsync(
                () => GetRequest(path, token),
                "pending approvals",
                ct);
            var list = DeserializeApproval<CaPendingApprovalList>(reply, "pending approval list");
            CaApprovalValidation.ValidateList(list);
            return list;
        }
        catch (CaAuthenticationException ex)
        {
            throw ApprovalAuthorization(ex);
        }
        catch (CaProblemException ex) when (ex.StatusCode == HttpStatusCode.Conflict)
        {
            throw new CaApprovalConflictException(ex.Problem,
                "The approval request changed (409 Conflict). Refresh the inbox.");
        }
        catch (CaProblemException ex)
        {
            throw ApprovalProblem(ex);
        }
        catch (CaTransientException ex)
        {
            throw ApprovalTransient(ex);
        }
    }

    /// <summary>GET /v1/approvals/{request_id} with approver token + mTLS.</summary>
    public async Task<CaPendingApproval> GetPendingApprovalAsync(
        string requestId,
        string approverToken,
        CancellationToken ct)
    {
        RequireUuid(requestId, "request_id");
        var token = Authorization(approverToken);
        try
        {
            var reply = await SendAsync(
                () => GetRequest($"v1/approvals/{requestId}", token),
                "pending approval detail",
                ct);
            var detail = DeserializeApproval<CaPendingApproval>(reply, "pending approval detail");
            CaApprovalValidation.ValidatePending(detail);
            if (!string.Equals(detail.RequestId, requestId, StringComparison.OrdinalIgnoreCase))
            {
                throw new CaProtocolException("Approval detail request_id does not match the requested id.");
            }
            return detail;
        }
        catch (CaAuthenticationException ex)
        {
            throw ApprovalAuthorization(ex);
        }
        catch (CaProblemException ex) when (ex.StatusCode == HttpStatusCode.Conflict)
        {
            throw new CaApprovalConflictException(ex.Problem,
                "The approval request is no longer pending (409 Conflict). Refreshing the inbox.");
        }
        catch (CaProblemException ex)
        {
            throw ApprovalProblem(ex);
        }
        catch (CaTransientException ex)
        {
            throw ApprovalTransient(ex);
        }
    }

    /// <summary>POST /v1/approvals/{request_id}/decision with approver token + mTLS and Idempotency-Key.</summary>
    public async Task<CaApprovalDecisionResponse> DecideApprovalAsync(
        string requestId,
        CaApprovalDecisionRequest request,
        string approverToken,
        string idempotencyKey,
        CancellationToken ct)
    {
        RequireUuid(requestId, "request_id");
        var token = Authorization(approverToken);
        var key = Idempotency(idempotencyKey);
        CaApprovalValidation.ValidateDecisionRequest(request);
        var bytes = Serialize(request, "approval decision");
        try
        {
            var reply = await SendAsync(
                () => JsonRequest(
                    HttpMethod.Post,
                    $"v1/approvals/{requestId}/decision",
                    bytes,
                    token,
                    key),
                "approval decision",
                ct);
            var response = DeserializeApproval<CaApprovalDecisionResponse>(reply, "approval decision response");
            CaApprovalValidation.ValidateDecisionResponse(response, requestId);
            return response;
        }
        catch (CaAuthenticationException ex)
        {
            throw ApprovalAuthorization(ex);
        }
        catch (CaProblemException ex) when (ex.StatusCode == HttpStatusCode.Conflict)
        {
            throw new CaApprovalConflictException(ex.Problem,
                "The approval request changed (409 Conflict). Refresh and review the current revision.");
        }
        catch (CaProblemException ex)
        {
            throw ApprovalProblem(ex);
        }
        catch (CaTransientException ex)
        {
            throw ApprovalTransient(ex);
        }
    }

    /// <summary>GET /v1/devices/{device_uuid} with device token + mTLS (client must be bound to the device cert).</summary>
    public async Task<CaDeviceStatus> GetDeviceStatusAsync(
        string deviceUuid,
        string deviceToken,
        CancellationToken ct)
    {
        RequireUuid(deviceUuid, "device_uuid");
        var token = Authorization(deviceToken);
        var reply = await SendAsync(
            () => GetRequest($"v1/devices/{deviceUuid}", token),
            "device status",
            ct);
        var status = DeserializeLifecycle<CaDeviceStatus>(reply, "device status");
        CaDeviceLifecycleValidation.ValidateStatus(status);
        if (!string.Equals(status.DeviceUuid, deviceUuid, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaProtocolException("Device status device_uuid does not match the requested device.");
        }
        return status;
    }

    /// <summary>GET /v1/break-glass/entitlements/{entitlement_id} with device token + mTLS (Subject self-read).</summary>
    public async Task<CaBreakGlassEntitlement> GetBreakGlassEntitlementAsync(
        string entitlementId,
        string deviceToken,
        CancellationToken ct)
    {
        if (!CaBreakGlassValidation.IsEntitlementId(entitlementId))
        {
            throw new CaValidationException("entitlement_id is invalid.");
        }
        var token = Authorization(deviceToken);
        var reply = await SendAsync(
            () => GetRequest($"v1/break-glass/entitlements/{entitlementId}", token),
            "BreakGlass entitlement",
            ct);
        var entitlement = DeserializeBreakGlass<CaBreakGlassEntitlement>(reply, "BreakGlass entitlement");
        CaBreakGlassValidation.ValidateEntitlement(entitlement);
        if (!string.Equals(entitlement.EntitlementId, entitlementId, StringComparison.Ordinal))
        {
            throw new CaProtocolException("BreakGlass entitlement_id does not match the requested id.");
        }
        return entitlement;
    }

    /// <summary>GET /v1/devices/{device_uuid}/events with device token + mTLS and cursor pagination.</summary>
    public async Task<CaDeviceLifecycleEventPage> ListDeviceEventsAsync(
        string deviceUuid,
        string deviceToken,
        string? cursor,
        int limit,
        CancellationToken ct)
    {
        RequireUuid(deviceUuid, "device_uuid");
        var token = Authorization(deviceToken);
        if (limit is < CaDeviceLifecycleValidation.MinLimit or > CaDeviceLifecycleValidation.MaxLimit)
        {
            throw new CaValidationException("limit must be between 1 and 200.");
        }
        if (cursor is { Length: > 512 })
        {
            throw new CaValidationException("cursor must be at most 512 characters.");
        }
        var query = new List<string> { "limit=" + limit };
        if (!string.IsNullOrEmpty(cursor))
        {
            query.Add("cursor=" + Uri.EscapeDataString(cursor));
        }
        var path = $"v1/devices/{deviceUuid}/events?" + string.Join('&', query);
        var reply = await SendAsync(
            () => GetRequest(path, token),
            "device lifecycle events",
            ct);
        var page = DeserializeLifecycle<CaDeviceLifecycleEventPage>(reply, "device lifecycle event list");
        CaDeviceLifecycleValidation.ValidateEventPage(page, deviceUuid);
        return page;
    }

    private static HttpRequestMessage GetRequest(string path, string approverToken)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", approverToken);
        request.Headers.TryAddWithoutValidation("X-Request-ID", Guid.NewGuid().ToString("N"));
        return request;
    }

    private static CaApprovalAuthorizationException ApprovalAuthorization(CaAuthenticationException ex)
    {
        var problem = ex.Problem;
        var message = ex.StatusCode == HttpStatusCode.Unauthorized
            ? "The approver token was rejected or expired (401 Unauthorized). Obtain a fresh short-lived token."
            : "Approval is not permitted (403 Forbidden): " + (problem?.Describe() ?? "no permission.");
        return new CaApprovalAuthorizationException(ex.StatusCode, problem, message);
    }

    private static CaApprovalException ApprovalProblem(CaProblemException ex)
    {
        var prefix = ex.StatusCode switch
        {
            HttpStatusCode.Forbidden => "Approval is not permitted (403 Forbidden): ",
            HttpStatusCode.NotFound => "The approval request was not found (404): ",
            HttpStatusCode.Gone => "The approval request expired (410 Gone): ",
            HttpStatusCode.UnprocessableEntity => "The approval decision was rejected (422): ",
            HttpStatusCode.BadRequest => "The approval request was malformed (400): ",
            _ => $"The CA rejected the approval request ({(int)ex.StatusCode}): ",
        };
        return new CaApprovalException(prefix + ex.Problem.Describe(), ex.Problem, ex.StatusCode, ex);
    }

    private static CaException ApprovalTransient(CaTransientException ex)
    {
        if (ex.InnerException is OperationCanceledException or TimeoutException ||
            ex.Message.Contains("timed out", StringComparison.OrdinalIgnoreCase))
        {
            return new CaApprovalTimeoutException(
                "The approval request timed out or the CA was unreachable. Refresh and try again.", ex);
        }
        return ex;
    }

    private async Task<CaReply> SendAsync(
        Func<HttpRequestMessage> requestFactory,
        string operation,
        CancellationToken ct)
    {
        var attempt = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var request = requestFactory();
                using var response = await _http.SendAsync(
                    request, HttpCompletionOption.ResponseHeadersRead, ct);
                var status = response.StatusCode;
                var etag = response.Headers.ETag?.ToString();

                if (status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                {
                    var problem = await ReadProblemAsync(response, ct);
                    throw new CaAuthenticationException(
                        problem?.Describe() ?? $"CA rejected the device token ({(int)status}).",
                        status,
                        problem);
                }

                if (status == HttpStatusCode.NotModified)
                {
                    return new CaReply(status, [], etag);
                }

                if (!response.IsSuccessStatusCode)
                {
                    var problem = await ReadProblemAsync(response, ct);
                    var retryAfter = RetryAfter(response, problem);
                    var message = problem?.Describe() ?? $"CA returned HTTP {(int)status} for {operation}.";
                    if (status is HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable)
                    {
                        if (attempt < _options.MaxRetries)
                        {
                            _options.Diagnostics?.Invoke($"CA {operation}: transient {(int)status}, retrying.");
                            attempt++;
                            await DelayAsync(retryAfter ?? Backoff(attempt), ct);
                            continue;
                        }
                        throw new CaTransientException(message, retryAfter ?? Backoff(attempt));
                    }
                    throw new CaProblemException(problem ?? Synthetic(status), status);
                }

                var body = await ReadBoundedBodyAsync(response, operation, ct);
                return new CaReply(status, body, etag);
            }
            catch (CaException)
            {
                throw;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (TaskCanceledException ex)
            {
                if (attempt >= _options.MaxRetries)
                {
                    throw new CaTransientException($"CA {operation} timed out.", Backoff(attempt), ex);
                }
                attempt++;
                await DelayAsync(Backoff(attempt), ct);
            }
            catch (HttpRequestException ex)
            {
                if (attempt >= _options.MaxRetries)
                {
                    throw new CaTransientException($"CA {operation} is unreachable.", Backoff(attempt), ex);
                }
                _options.Diagnostics?.Invoke($"CA {operation}: transport failure, retrying.");
                attempt++;
                await DelayAsync(Backoff(attempt), ct);
            }
        }
    }

    private static HttpRequestMessage JsonRequest(
        HttpMethod method,
        string path,
        byte[] body,
        string authorization,
        string idempotencyKey)
    {
        var request = new HttpRequestMessage(method, path)
        {
            Content = new ByteArrayContent(body),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", authorization);
        request.Headers.TryAddWithoutValidation("Idempotency-Key", idempotencyKey);
        request.Headers.TryAddWithoutValidation("X-Request-ID", Guid.NewGuid().ToString("N"));
        return request;
    }

    private static string Authorization(string token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new CaValidationException("A bearer token is required.");
        }
        if (!CaTokenRules.IsBearerSafe(token))
        {
            // The header can only carry visible ASCII; accepting a token here would fail later in the
            // transport with an error that does not tell the operator what to fix.
            throw new CaValidationException(
                "A bearer token must contain only printable ASCII characters (0x21-0x7E).");
        }
        return token;
    }

    private static string Idempotency(string key)
    {
        if (string.IsNullOrEmpty(key) || key.Length is < 16 or > 128 ||
            !key.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or ':' or '-'))
        {
            throw new CaValidationException("Idempotency-Key must be 16-128 characters of [A-Za-z0-9._:-].");
        }
        return key;
    }

    private static byte[] Serialize<T>(T value, string what)
    {
        try
        {
            return JsonSerializer.SerializeToUtf8Bytes(value, CaJson.Options);
        }
        catch (JsonException)
        {
            throw new CaValidationException($"The {what} could not be serialized.");
        }
    }

    private static T Deserialize<T>(CaReply reply, string what)
    {
        try
        {
            return JsonSerializer.Deserialize<T>(reply.Body, CaJson.Options)
                   ?? throw new CaProtocolException($"CA returned an empty {what}.");
        }
        catch (JsonException ex)
        {
            throw new CaProtocolException($"CA returned a malformed {what}.", ex);
        }
    }

    private static T DeserializeApproval<T>(CaReply reply, string what)
    {
        try
        {
            return JsonSerializer.Deserialize<T>(reply.Body, CaApprovalJson.Options)
                   ?? throw new CaProtocolException($"CA returned an empty {what}.");
        }
        catch (JsonException ex)
        {
            throw new CaProtocolException($"CA returned a malformed {what}.", ex);
        }
    }

    private static T DeserializeLifecycle<T>(CaReply reply, string what)
    {
        try
        {
            return JsonSerializer.Deserialize<T>(reply.Body, CaDeviceLifecycleJson.Options)
                   ?? throw new CaProtocolException($"CA returned an empty {what}.");
        }
        catch (JsonException ex)
        {
            throw new CaProtocolException($"CA returned a malformed {what}.", ex);
        }
    }

    private static T DeserializeBreakGlass<T>(CaReply reply, string what)
    {
        try
        {
            return JsonSerializer.Deserialize<T>(reply.Body, BreakGlassJson)
                   ?? throw new CaProtocolException($"CA returned an empty {what}.");
        }
        catch (JsonException ex)
        {
            throw new CaProtocolException($"CA returned a malformed {what}.", ex);
        }
    }

    private static bool IsKnownStatus(string status) => status is
        CaRequestStatus.Pending or CaRequestStatus.Approved or CaRequestStatus.Issued or
        CaRequestStatus.Denied or CaRequestStatus.Expired or CaRequestStatus.Cancelled or
        CaRequestStatus.Failed;

    private static void ValidateEnrollment(CaDeviceEnrollmentResponse response, CaDeviceEnrollmentRequest request)
    {
        RequireUuid(response.DeviceUuid, "enrollment.device_uuid");
        if (!string.Equals(response.DeviceUuid, request.DeviceUuid, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaProtocolException("Enrollment response device_uuid does not match the request.");
        }
        if (response.ClientType != request.ClientType)
        {
            throw new CaProtocolException("Enrollment response client_type does not match the request.");
        }
        if (!response.MtlsCertificatePem.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal) ||
            !response.MtlsCertificatePem.Contains("END CERTIFICATE", StringComparison.Ordinal))
        {
            throw new CaProtocolException("Enrollment response mTLS certificate is not PEM.");
        }
        if (response.MtlsCaChainPem.Count is 0 or > 4 ||
            response.MtlsCaChainPem.Any(p => !p.Contains("CERTIFICATE", StringComparison.Ordinal)))
        {
            throw new CaProtocolException("Enrollment response mTLS CA chain is malformed.");
        }
        if (string.IsNullOrWhiteSpace(response.DeviceToken) ||
            !CaTokenRules.IsValidTokenLength(response.DeviceToken) ||
            !CaTokenRules.IsBearerSafe(response.DeviceToken))
        {
            throw new CaProtocolException("Enrollment response device_token is malformed.");
        }
        if (response.TokenExpiresAt <= response.RegisteredAt)
        {
            throw new CaProtocolException("Enrollment response token expiry is not after registration.");
        }
    }

    private static void ValidateCertificateRequest(CaCertificateRequestBody request)
    {
        if (string.IsNullOrWhiteSpace(request.PublicKey) ||
            request.PublicKey.Length is < 32 or > 4096 ||
            request.PublicKey.Contains('\n') || request.PublicKey.Contains('\r'))
        {
            throw new CaValidationException("public_key must be a single-line OpenSSH public key.");
        }
        var purpose = request.CertificatePurpose ?? CaPolicy.StandardPurpose;
        if (purpose is not (CaPolicy.StandardPurpose or CaPolicy.BreakGlassCachePurpose))
        {
            throw new CaValidationException("certificate_purpose must be STANDARD or BREAK_GLASS_CACHE.");
        }
        if (request.BreakGlassEntitlementId != null &&
            !CaBreakGlassValidation.IsEntitlementId(request.BreakGlassEntitlementId))
        {
            throw new CaValidationException("break_glass_entitlement_id is invalid.");
        }
        if (purpose == CaPolicy.BreakGlassCachePurpose)
        {
            if (request.BreakGlassEntitlementId == null)
            {
                throw new CaValidationException(
                    "BREAK_GLASS_CACHE requires break_glass_entitlement_id.");
            }
            if (request.TtlSeconds is < CaPolicy.BreakGlassMinTtlSeconds or > CaPolicy.BreakGlassMaxTtlSeconds)
            {
                throw new CaValidationException(
                    $"BREAK_GLASS_CACHE ttl_seconds must be between {CaPolicy.BreakGlassMinTtlSeconds} and {CaPolicy.BreakGlassMaxTtlSeconds}.");
            }
            if (request.Principals is not { Count: 1 })
            {
                throw new CaValidationException("BREAK_GLASS_CACHE principals must contain exactly 1 entry.");
            }
            if (request.CertificateOptions is { } options &&
                (options.PermitPortForwarding == true || options.PermitAgentForwarding == true ||
                 options.PermitX11Forwarding == true))
            {
                throw new CaValidationException(
                    "BREAK_GLASS_CACHE must not request port, agent or X11 forwarding.");
            }
        }
        else
        {
            if (request.BreakGlassEntitlementId != null)
            {
                throw new CaValidationException(
                    "break_glass_entitlement_id is only valid for BREAK_GLASS_CACHE.");
            }
            if (request.TtlSeconds is < CaPolicy.MinTtlSeconds or > CaPolicy.MaxTtlSeconds)
            {
                throw new CaValidationException(
                    $"ttl_seconds must be between {CaPolicy.MinTtlSeconds} and {CaPolicy.MaxTtlSeconds}.");
            }
            if (request.Principals is not { Count: > 0 and <= CaPolicy.MaxPrincipals })
            {
                throw new CaValidationException("principals must contain 1-16 entries.");
            }
        }
        _ = CaPrincipal.RequireList(request.Principals, "principals");
        var audit = request.Audit
                    ?? throw new CaValidationException("audit context is required.");
        RequireUuid(audit.SubjectUuid, "audit.Subject_UUID");
        RequireUuid(audit.InitiatorUuid, "audit.Initiator_UUID");
        RequireUuid(audit.TargetUuid, "audit.Target_UUID");
        if (audit.ConnectionMode is not (CaProvenance.Direct or CaProvenance.ViaTransportHop))
        {
            throw new CaValidationException("audit.ConnectionMode is invalid.");
        }
        if (string.IsNullOrWhiteSpace(audit.SubjectAccount) || string.IsNullOrWhiteSpace(audit.TargetIp) ||
            string.IsNullOrWhiteSpace(audit.InitiatorIp) || string.IsNullOrWhiteSpace(audit.TargetHostname) ||
            string.IsNullOrWhiteSpace(audit.InitiatorHostname) || string.IsNullOrWhiteSpace(audit.AppContext) ||
            string.IsNullOrWhiteSpace(audit.AppContextSource))
        {
            throw new CaValidationException("audit context is missing required provenance fields.");
        }
        if (audit.SubjectType is not ("HUMAN" or "SERVICE"))
        {
            throw new CaValidationException("audit.Subject_Type must be HUMAN or SERVICE.");
        }
        if (audit.SubjectType == "SERVICE" && string.IsNullOrEmpty(audit.SubjectOwnerUuid))
        {
            throw new CaValidationException("SERVICE subjects require Subject_Owner_UUID.");
        }
        if (audit.SubjectType == "HUMAN" && !string.IsNullOrEmpty(audit.SubjectOwnerUuid))
        {
            throw new CaValidationException("HUMAN subjects must not carry Subject_Owner_UUID.");
        }
        if (audit.ConnectionMode == CaProvenance.ViaTransportHop)
        {
            if (audit.TransportHopUuid is null || audit.TransportHopHostname is null || audit.TransportHopIp is null)
            {
                throw new CaValidationException("VIA_TRANSPORT_HOP requires transport hop identity.");
            }
            RequireUuid(audit.TransportHopUuid, "audit.TransportHop_UUID");
        }
        if (audit.ConnectionMode == CaProvenance.Direct &&
            (audit.TransportHopUuid != null || audit.TransportHopHostname != null || audit.TransportHopIp != null ||
             audit.TransportHopSessionId != null))
        {
            throw new CaValidationException("DIRECT must not carry transport hop fields.");
        }
        if (request.LocalGrant != null)
        {
            CaLocalGrantRules.ValidateForRequest(request.LocalGrant, request);
        }
    }

    private static void RequireUuid(string? value, string field)
    {
        if (string.IsNullOrEmpty(value) || !Guid.TryParseExact(value, "D", out _))
        {
            throw new CaProtocolException($"{field} is not a canonical UUID.");
        }
    }

    private static async Task<byte[]> ReadBoundedBodyAsync(
        HttpResponseMessage response,
        string operation,
        CancellationToken ct)
    {
        var length = response.Content.Headers.ContentLength;
        if (length is { } declared && declared > MaxResponseBytes)
        {
            throw new CaProtocolException(
                $"CA {operation} response is larger than the {MaxResponseBytes}-byte limit.");
        }
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, ct);
            if (read == 0)
            {
                return buffer.ToArray();
            }
            if (buffer.Length + read > MaxResponseBytes)
            {
                throw new CaProtocolException(
                    $"CA {operation} response is larger than the {MaxResponseBytes}-byte limit.");
            }
            buffer.Write(chunk, 0, read);
        }
    }

    private static async Task<CaProblem?> ReadProblemAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            var body = await ReadBoundedBodyAsync(response, "problem", ct);
            return CaProblemReader.TryParse(body);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static TimeSpan? RetryAfter(HttpResponseMessage response, CaProblem? problem)
    {
        if (response.Headers.RetryAfter?.Delta is { } delta && delta <= MaxRetryDelay)
        {
            return delta;
        }
        if (problem?.RetryAfterSeconds is { } seconds)
        {
            return TimeSpan.FromSeconds(Math.Clamp(seconds, 0, (int)MaxRetryDelay.TotalSeconds));
        }
        return null;
    }

    private static TimeSpan Backoff(int attempt) =>
        TimeSpan.FromMilliseconds(Math.Min(4000, 250 * Math.Pow(2, attempt)));

    private async Task DelayAsync(TimeSpan delay, CancellationToken ct)
    {
        if (delay > TimeSpan.Zero)
        {
            await Task.Delay(delay, _time, ct);
        }
    }

    private static CaProblem Synthetic(HttpStatusCode status) => new()
    {
        Status = (int)status,
        Title = status.ToString(),
        Code = status is HttpStatusCode.Unauthorized ? CaProblemCodes.Unauthenticated
            : status is HttpStatusCode.Forbidden ? CaProblemCodes.Forbidden
            : null,
    };

    public void Dispose()
    {
        _http.Dispose();
        if (_options.OwnsClientCertificate)
        {
            _options.ClientCertificate?.Dispose();
        }
    }

    private sealed record CaReply(HttpStatusCode StatusCode, byte[] Body, string? ETag);
}

/// <summary>Factory helpers so AppHost/T77 does not have to remember client-certificate ownership.</summary>
public static class CaClients
{
    /// <summary>mTLS client factory for an enrolled identity (the certificate is owned by the client).</summary>
    public static Func<CaDeviceIdentity, CaClient> CreateDeviceFactory(CaClientOptions options) =>
        identity => new CaClient(options.WithClientCertificate(identity.CreateClientCertificate()));
}
