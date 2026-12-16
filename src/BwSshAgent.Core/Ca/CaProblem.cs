using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

public static class CaProblemCodes
{
    public const string Unauthenticated = "UNAUTHENTICATED";
    public const string Forbidden = "FORBIDDEN";
    public const string DeviceMismatch = "DEVICE_MISMATCH";
    public const string ValidationFailed = "VALIDATION_FAILED";
    public const string TtlOutOfPolicy = "TTL_OUT_OF_POLICY";
    public const string IdempotencyConflict = "IDEMPOTENCY_CONFLICT";
    public const string RequestNotFound = "REQUEST_NOT_FOUND";
    public const string RequestExpired = "REQUEST_EXPIRED";
    public const string RateLimited = "RATE_LIMITED";
    public const string ServiceUnavailable = "SERVICE_UNAVAILABLE";
    public const string BreakGlassEntitlementNotFound = "BREAK_GLASS_ENTITLEMENT_NOT_FOUND";
    public const string BreakGlassEntitlementAlreadyRevoked = "BREAK_GLASS_ENTITLEMENT_ALREADY_REVOKED";
    public const string BreakGlassEntitlementInvalid = "BREAK_GLASS_ENTITLEMENT_INVALID";
    public const string BreakGlassEntitlementExpired = "BREAK_GLASS_ENTITLEMENT_EXPIRED";
    public const string BreakGlassEntitlementRevoked = "BREAK_GLASS_ENTITLEMENT_REVOKED";
    public const string BreakGlassTargetNotAllowed = "BREAK_GLASS_TARGET_NOT_ALLOWED";
}

/// <summary>RFC 9457 <c>application/problem+json</c> envelope (contract <c>schemas/problem.schema.json</c>).</summary>
public sealed class CaProblem
{
    [JsonPropertyName("type")]
    public string? Type { get; init; }

    [JsonPropertyName("title")]
    public string? Title { get; init; }

    [JsonPropertyName("status")]
    public int Status { get; init; }

    [JsonPropertyName("detail")]
    public string? Detail { get; init; }

    [JsonPropertyName("instance")]
    public string? Instance { get; init; }

    [JsonPropertyName("code")]
    public string? Code { get; init; }

    [JsonPropertyName("request_id")]
    public string? RequestId { get; init; }

    [JsonPropertyName("retry_after_seconds")]
    public int? RetryAfterSeconds { get; init; }

    /// <summary>Never contains tokens or key material; safe for logs and UI.</summary>
    public string Describe() =>
        $"{Code ?? "HTTP_" + Status}: {Detail ?? Title ?? "request failed"}" +
        (string.IsNullOrEmpty(RequestId) ? "" : $" (request {RequestId})");
}

/// <summary>Base exception for every CA call failure. Messages are safe to log.</summary>
public class CaException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>Malformed or contract-violating response. Never retried.</summary>
public sealed class CaProtocolException(string message, Exception? inner = null) : CaException(message, inner);

/// <summary>
/// The local audit pipeline could not record a required event. Issuance fails closed rather than
/// polling or installing a certificate that would have no audit trail.
/// </summary>
public sealed class CaAuditException(string message, Exception? inner = null) : CaException(message, inner);

/// <summary>The CA answered with an RFC 9457 problem document.</summary>
public class CaProblemException(CaProblem problem, HttpStatusCode status)
    : CaException(problem.Describe())
{
    public CaProblem Problem { get; } = problem;
    public HttpStatusCode StatusCode { get; } = status;
    public string? Code => Problem.Code;
    public string? RequestId => Problem.RequestId;
    public int? RetryAfterSeconds => Problem.RetryAfterSeconds;
}

/// <summary>
/// 401/403: fail closed. The contract has no token refresh endpoint; the device must be re-enrolled by MDM
/// with a fresh one-time token. Callers must not retry and must not cache a rejected device token.
/// </summary>
public sealed class CaAuthenticationException(string message, HttpStatusCode status, CaProblem? problem)
    : CaException(message)
{
    public HttpStatusCode StatusCode { get; } = status;
    public CaProblem? Problem { get; } = problem;
    public bool RequiresEnrollment => true;
}

/// <summary>The CA reached a terminal non-issued state (DENIED/EXPIRED/FAILED/CANCELLED).</summary>
public sealed class CaIssuanceException(string status, CaIssuanceFailure? failure, CaDecisionSummary? decision)
    : CaException($"Certificate request ended with status {status}" +
                  (failure == null ? "." : $": {failure.Code}."))
{
    public string StatusCode { get; } = status;
    public CaIssuanceFailure? Failure { get; } = failure;
    public CaDecisionSummary? Decision { get; } = decision;
    public bool IsDenied => StatusCode == CaRequestStatus.Denied;
}

/// <summary>429/503/network failure. Retried within the same idempotency key only.</summary>
public sealed class CaTransientException(string message, TimeSpan retryAfter, Exception? inner = null)
    : CaException(message, inner)
{
    public TimeSpan RetryAfter { get; } = retryAfter;
}

internal static class CaProblemReader
{
    private const int MaxProblemBytes = 16 * 1024;

    public static CaProblem? TryParse(byte[]? body)
    {
        if (body == null || body.Length == 0 || body.Length > MaxProblemBytes)
        {
            return null;
        }
        try
        {
            return JsonSerializer.Deserialize<CaProblem>(body, CaJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
