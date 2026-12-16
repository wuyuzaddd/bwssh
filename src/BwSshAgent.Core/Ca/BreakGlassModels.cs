using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Ssh;
using Org.BouncyCastle.Crypto.Parameters;

namespace BwSshAgent.Core.Ca;

/// <summary>Stable contract constants for contract v1.5.0 BreakGlass.</summary>
public static class CaBreakGlassConstants
{
    public const string PurposeBreakGlassCache = "BREAK_GLASS_CACHE";
    public const string StatusScheduled = "SCHEDULED";
    public const string StatusActive = "ACTIVE";
    public const string StatusExpired = "EXPIRED";
    public const string StatusRevoked = "REVOKED";
    public const string ActivationResultSucceeded = "SUCCEEDED";
    public const string ActivationResultFailed = "FAILED";
    public const string ActivationModeOffline = "OFFLINE";
    public const string RequestOriginBreakGlass = "BREAK_GLASS";
    public const string ReauthMethodWindowsHello = "WINDOWS_HELLO";
    public const string FailureConfirmationDeclined = "explicit confirmation declined";
    public const string FailureReauthFailed = "local re-authentication failed";
    public const string FailureReauthCancelled = "local re-authentication cancelled";
    public const string FailureReauthStale = "local re-authentication returned a stale proof";
    public const string FailureReauthMethodInvalid = "local re-authentication method is invalid";
    public const string FailureEntitlementRevoked = "BreakGlass entitlement was revoked";
    public const string FailureEntitlementExpired = "BreakGlass entitlement has expired";
    public const string FailureEntitlementNotActive = "BreakGlass entitlement is not active";
    public const string FailureCertificateExpired = "cached certificate has expired";
    public const string FailureCertificateNotYetValid = "cached certificate is not yet valid";
    public const string FailureCacheUnavailable = "cached BreakGlass key material is unavailable";
    public const string FailureCacheInvalid = "cached certificate failed validation";
    public const string FailurePersistFailed = "failed to persist re-authentication state";
    public const string FailureInstallFailed = "failed to install cached certificate into the agent";

    public static readonly TimeSpan RenewalInterval = TimeSpan.FromHours(6);
    public static readonly TimeSpan ReauthMaxAge = TimeSpan.FromHours(24);
    public static readonly TimeSpan FreshReauthMaxAge = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan MinRenewalBackoff = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan MaxRenewalBackoff = TimeSpan.FromHours(1);
    public static readonly TimeSpan PollTimeout = TimeSpan.FromMinutes(2);
}

public static class BreakGlassReauthPurposes
{
    public const string RequestCache = "break_glass_request";
    public const string ManualRenewal = "break_glass_renew";
    public const string OfflineActivation = "break_glass_activate";
    public const string Reauthenticate = "break_glass_reauth";
}

/// <summary>Contract v1.5.0 GET /v1/break-glass/entitlements/{entitlement_id} response.</summary>
public sealed record CaBreakGlassEntitlement
{
    [JsonPropertyName("entitlement_id")]
    public required string EntitlementId { get; init; }

    [JsonPropertyName("subject_uuid")]
    public required string SubjectUuid { get; init; }

    [JsonPropertyName("target_uuids")]
    public required IReadOnlyList<string> TargetUuids { get; init; }

    [JsonPropertyName("ttl_seconds")]
    public required int TtlSeconds { get; init; }

    [JsonPropertyName("not_before")]
    public required DateTimeOffset NotBefore { get; init; }

    [JsonPropertyName("not_after")]
    public required DateTimeOffset NotAfter { get; init; }

    [JsonPropertyName("approved_by")]
    public required string ApprovedBy { get; init; }

    [JsonPropertyName("reason")]
    public required string Reason { get; init; }

    [JsonPropertyName("status")]
    public required string Status { get; init; }

    [JsonPropertyName("created_at")]
    public required DateTimeOffset CreatedAt { get; init; }

    [JsonPropertyName("revoked_at")]
    public DateTimeOffset? RevokedAt { get; init; }

    [JsonPropertyName("revocation_reason")]
    public string? RevocationReason { get; init; }
}

public static partial class CaBreakGlassValidation
{
    public const int MaxReasonLength = 1024;
    public const int MaxEntitlementIdLength = 128;
    public const int MaxTargets = 5;
    public const long MaxEntitlementWindowSeconds = 15L * 24 * 3600;

    private static readonly HashSet<string> AuthMethods = new(StringComparer.Ordinal)
        { "WINDOWS_HELLO", "FIDO2", "TPM", "PASSWORD", "SSO", "LOCAL_GRANT" };
    private static readonly HashSet<string> EntitlementStatuses = new(StringComparer.Ordinal)
        { "SCHEDULED", "ACTIVE", "EXPIRED", "REVOKED" };

    [GeneratedRegex(@"^[A-Za-z0-9._:-]{1,128}$")]
    private static partial Regex EntitlementIdPattern();

    public static bool IsEntitlementId(string? value) =>
        value != null && value.Length is >= 1 and <= MaxEntitlementIdLength && EntitlementIdPattern().IsMatch(value);

    public static bool IsSafeReason(string? value)
    {
        if (value == null || value.Length == 0 ||
            value.IndexOfAny(['\x00', '\r', '\n']) >= 0)
        {
            return false;
        }
        var codePoints = 0;
        foreach (var _ in value.EnumerateRunes())
        {
            codePoints++;
            if (codePoints > MaxReasonLength)
            {
                return false;
            }
        }
        return codePoints is >= 1 and <= MaxReasonLength;
    }

    public static int CodePointCount(string? value)
    {
        if (value == null)
        {
            return 0;
        }
        var count = 0;
        foreach (var _ in value.EnumerateRunes())
        {
            count++;
        }
        return count;
    }

    public static bool IsAllowedReauthMethod(string? method) =>
        method != null && AuthMethods.Contains(method) && method != "LOCAL_GRANT";

    public static void ValidateEntitlement(CaBreakGlassEntitlement? entitlement)
    {
        if (entitlement is null)
        {
            throw new CaProtocolException("CA returned an empty BreakGlass entitlement.");
        }
        if (!IsEntitlementId(entitlement.EntitlementId))
        {
            throw new CaProtocolException("BreakGlass entitlement_id is invalid.");
        }
        if (!CaAuditEventRules.IsUuid(entitlement.SubjectUuid))
        {
            throw new CaProtocolException("BreakGlass entitlement subject_uuid is invalid.");
        }
        if (entitlement.TargetUuids is not { Count: >= 1 and <= MaxTargets })
        {
            throw new CaProtocolException("BreakGlass entitlement target_uuids must contain 1-5 entries.");
        }
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in entitlement.TargetUuids)
        {
            if (!CaAuditEventRules.IsUuid(target) || !seen.Add(target))
            {
                throw new CaProtocolException("BreakGlass entitlement target_uuids contains an invalid or duplicate UUID.");
            }
        }
        if (entitlement.TtlSeconds is < CaPolicy.BreakGlassMinTtlSeconds or > CaPolicy.BreakGlassMaxTtlSeconds)
        {
            throw new CaProtocolException("BreakGlass entitlement ttl_seconds is out of range.");
        }
        if (entitlement.NotBefore == default || entitlement.NotAfter == default || entitlement.CreatedAt == default)
        {
            throw new CaProtocolException("BreakGlass entitlement timestamps are missing.");
        }
        var window = entitlement.NotAfter - entitlement.NotBefore;
        if (window <= TimeSpan.Zero || window > TimeSpan.FromSeconds(MaxEntitlementWindowSeconds))
        {
            throw new CaProtocolException("BreakGlass entitlement window is invalid.");
        }
        if (string.IsNullOrEmpty(entitlement.ApprovedBy) || CodePointCount(entitlement.ApprovedBy) > 256 ||
            !IsSafeReason(entitlement.ApprovedBy))
        {
            throw new CaProtocolException("BreakGlass entitlement approved_by is invalid.");
        }
        if (!IsSafeReason(entitlement.Reason))
        {
            throw new CaProtocolException("BreakGlass entitlement reason is invalid.");
        }
        if (!EntitlementStatuses.Contains(entitlement.Status))
        {
            throw new CaProtocolException("BreakGlass entitlement status is invalid.");
        }
        if (entitlement.Status == CaBreakGlassConstants.StatusRevoked)
        {
            if (entitlement.RevokedAt is null || !IsSafeReason(entitlement.RevocationReason))
            {
                throw new CaProtocolException("Revoked BreakGlass entitlement requires revoked_at and revocation_reason.");
            }
        }
        else if (entitlement.RevokedAt is not null || entitlement.RevocationReason is not null)
        {
            throw new CaProtocolException("Non-revoked BreakGlass entitlement must not carry revocation fields.");
        }
    }

    public static void ValidateIssuedCertificate(CaIssuedCertificate? issued)
    {
        if (issued is null)
        {
            throw new CaProtocolException("CA returned an empty IssuedCertificate.");
        }
        if (string.IsNullOrEmpty(issued.Certificate) || string.IsNullOrEmpty(issued.Serial) ||
            string.IsNullOrEmpty(issued.KeyId) || string.IsNullOrEmpty(issued.FingerprintSha256) ||
            issued.Principals is not { Count: > 0 })
        {
            throw new CaProtocolException("IssuedCertificate is missing required fields.");
        }
        if (!CaAuditEventRules.IsCertificateSerial(issued.Serial))
        {
            throw new CaProtocolException("IssuedCertificate serial is invalid.");
        }
        if (issued.CertificatePurpose is not null and not ("STANDARD" or "BREAK_GLASS_CACHE"))
        {
            throw new CaProtocolException("IssuedCertificate certificate_purpose is invalid.");
        }
        if (issued.CertificatePurpose == CaBreakGlassConstants.PurposeBreakGlassCache)
        {
            if (!IsEntitlementId(issued.BreakGlassEntitlementId))
            {
                throw new CaProtocolException("BREAK_GLASS_CACHE certificate requires break_glass_entitlement_id.");
            }
        }
        else if (issued.BreakGlassEntitlementId is not null)
        {
            throw new CaProtocolException("break_glass_entitlement_id is only valid for BREAK_GLASS_CACHE.");
        }
    }

    /// <summary>Derives the contract status from revocation, time and the entitlement window.</summary>
    public static string EffectiveStatus(CaBreakGlassEntitlement entitlement, DateTimeOffset now)
    {
        if (entitlement.RevokedAt is not null ||
            entitlement.Status == CaBreakGlassConstants.StatusRevoked)
        {
            return CaBreakGlassConstants.StatusRevoked;
        }
        if (entitlement.Status == CaBreakGlassConstants.StatusExpired ||
            now >= entitlement.NotAfter)
        {
            return CaBreakGlassConstants.StatusExpired;
        }
        if (entitlement.Status == CaBreakGlassConstants.StatusScheduled ||
            now < entitlement.NotBefore)
        {
            return CaBreakGlassConstants.StatusScheduled;
        }
        return CaBreakGlassConstants.StatusActive;
    }

    internal static string EffectiveStatus(BreakGlassCacheRecord record, DateTimeOffset now)
    {
        if (record.EntitlementRevokedAt is not null ||
            record.EntitlementStatus == CaBreakGlassConstants.StatusRevoked)
        {
            return CaBreakGlassConstants.StatusRevoked;
        }
        if (record.EntitlementStatus == CaBreakGlassConstants.StatusExpired ||
            now >= record.EntitlementNotAfter)
        {
            return CaBreakGlassConstants.StatusExpired;
        }
        if (record.EntitlementStatus == CaBreakGlassConstants.StatusScheduled ||
            now < record.EntitlementNotBefore)
        {
            return CaBreakGlassConstants.StatusScheduled;
        }
        return CaBreakGlassConstants.StatusActive;
    }


}

/// <summary>Safe-to-display BreakGlass failure. Messages never include tokens, key material or raw CA details.</summary>
public sealed class CaBreakGlassException : CaException
{
    public CaBreakGlassException(
        string message,
        string errorCode,
        HttpStatusCode? statusCode = null,
        string? problemCode = null,
        Exception? inner = null)
        : base(message, inner)
    {
        ErrorCode = errorCode;
        StatusCode = statusCode;
        ProblemCode = problemCode;
    }

    public string ErrorCode { get; }
    public HttpStatusCode? StatusCode { get; }
    public string? ProblemCode { get; }
}

public static class CaBreakGlassErrors
{
    public static CaBreakGlassException Invalid(string message, string code = "break_glass_invalid") =>
        new(message, code);

    public static CaBreakGlassException FromProblem(CaProblemException ex)
    {
        var problemCode = ex.Code;
        var message = problemCode switch
        {
            "BREAK_GLASS_ENTITLEMENT_NOT_FOUND" => L.T(
                "BreakGlass 授权不存在或不属于当前设备。",
                "BreakGlass entitlement was not found or does not belong to this device."),
            "BREAK_GLASS_ENTITLEMENT_ALREADY_REVOKED" => L.T(
                "BreakGlass 授权已撤销。",
                "BreakGlass entitlement is already revoked."),
            "BREAK_GLASS_ENTITLEMENT_INVALID" => L.T(
                "BreakGlass 授权无效或尚未生效。",
                "BreakGlass entitlement is invalid or not yet active."),
            "BREAK_GLASS_ENTITLEMENT_EXPIRED" => L.T(
                "BreakGlass 授权已过期。",
                "BreakGlass entitlement has expired."),
            "BREAK_GLASS_ENTITLEMENT_REVOKED" => L.T(
                "BreakGlass 授权已撤销。",
                "BreakGlass entitlement has been revoked."),
            "BREAK_GLASS_TARGET_NOT_ALLOWED" => L.T(
                "目标不在 BreakGlass 授权范围内。",
                "The target is not allowed by this BreakGlass entitlement."),
            "UNAUTHENTICATED" => L.T(
                "设备认证失败，需要重新注册。",
                "Device authentication failed; re-enrollment is required."),
            "FORBIDDEN" => L.T(
                "当前设备或主体无权使用该 BreakGlass 授权。",
                "This device or subject is not permitted to use this BreakGlass entitlement."),
            "DEVICE_MISMATCH" => L.T(
                "设备身份不匹配。",
                "The device identity does not match."),
            "VALIDATION_FAILED" => L.T(
                "CA 拒绝了 BreakGlass 请求（参数或状态无效）。",
                "The CA rejected the BreakGlass request (validation failed)."),
            "TTL_OUT_OF_POLICY" => L.T(
                "请求的 TTL 不符合 CA 策略。",
                "The requested TTL is outside CA policy."),
            "RATE_LIMITED" => L.T(
                "CA 请求过于频繁，请稍后重试。",
                "The CA is rate-limiting requests; try again later."),
            "SERVICE_UNAVAILABLE" => L.T(
                "CA 暂时不可用，请稍后重试。",
                "The CA is temporarily unavailable; try again later."),
            _ => L.T(
                $"BreakGlass 请求失败（{problemCode ?? "HTTP_" + (int)ex.StatusCode}）。",
                $"The BreakGlass request failed ({problemCode ?? "HTTP_" + (int)ex.StatusCode})."),
        };
        return new CaBreakGlassException(
            message, problemCode ?? "HTTP_" + (int)ex.StatusCode, ex.StatusCode, problemCode, ex);
    }

    public static CaBreakGlassException FromCaException(CaException ex) => ex switch
    {
        CaBreakGlassException breakGlass => breakGlass,
        CaProblemException problem => FromProblem(problem),
        CaAuthenticationException auth => new CaBreakGlassException(
            L.T("设备认证失败，需要重新注册。", "Device authentication failed; re-enrollment is required."),
            "authentication_failed", auth.StatusCode, auth.Problem?.Code, auth),
        CaTransientException transient => new CaBreakGlassException(
            L.T("CA 暂时不可用，请稍后重试。", "The CA is temporarily unavailable; try again later."),
            "ca_unavailable", inner: transient),
        CaProtocolException protocol => new CaBreakGlassException(
            L.T("CA 响应不符合契约。", "The CA response violated the contract."),
            "protocol_error", inner: protocol),
        _ => new CaBreakGlassException(ex.Message, "break_glass_failed", inner: ex),
    };
}

/// <summary>Testable BreakGlass service surface used by UI presenters and host wiring.</summary>
public interface IBreakGlassService
{
    BreakGlassStatus Status { get; }
    bool RequiresReauth { get; }
    bool IsSuspended { get; }
    string? LastError { get; }
    string? LastClearReason { get; }
    event Action? Changed;

    Task<BreakGlassStatus> RequestCacheAsync(
        BreakGlassCacheRequest request, bool confirmed, CancellationToken ct = default);
    Task<DateTimeOffset> ReauthenticateAsync(CancellationToken ct = default);
    Task<BreakGlassRenewalResult> RenewIfDueAsync(CancellationToken ct = default);
    Task<BreakGlassStatus> RefreshEntitlementAsync(CancellationToken ct = default);
    Task<BreakGlassActivationResult> ActivateOfflineAsync(
        string reason, bool confirmed, CancellationToken ct = default);
    Task<BreakGlassStatus> ClearAsync(CancellationToken ct = default);
    Task<BreakGlassStatus> OnDeviceRevokedAsync(CancellationToken ct = default);

    void OnLocked();
    void OnLoggedOut();
    void OnSuspended();
    void OnUnlocked();
    void OnResumed();
}

/// <summary>Windows Hello (or test double) re-authentication for BreakGlass operations.</summary>
public interface IBreakGlassReauthGate
{
    Task<BreakGlassReauthProof> ReauthenticateForBreakGlassAsync(string purpose, CancellationToken ct = default);
}

public sealed record BreakGlassReauthProof(DateTimeOffset AuthenticatedAt, string Method);

/// <summary>Installs or clears the activated cached emergency certificate in the local agent provider.</summary>
public interface IBreakGlassAgentSink
{
    void InstallBreakGlassIdentity(BreakGlassInstalledIdentity identity);
    void ClearBreakGlassIdentity();
}

/// <summary>
/// Dedicated emergency Ed25519 key plus its cached OpenSSH certificate, bound to the agent only after a
/// successful offline activation. The seed never leaves memory except inside the protected store blob.
/// </summary>
public sealed class BreakGlassInstalledIdentity : IDisposable
{
    private readonly Ed25519SshKey _key;
    private readonly byte[] _seedCopy;
    private bool _disposed;

    internal BreakGlassInstalledIdentity(
        ReadOnlySpan<byte> seed,
        string certificateLine,
        string entitlementId)
    {
        if (seed.Length != 32)
        {
            throw new CaValidationException("BreakGlass key seed must be 32 bytes.");
        }
        if (!CaBreakGlassValidation.IsEntitlementId(entitlementId))
        {
            throw new CaValidationException("BreakGlass entitlement_id is invalid.");
        }
        Certificate = OpenSshCertificate.Parse(certificateLine);
        _seedCopy = seed.ToArray();
        var publicKey = new Ed25519PrivateKeyParameters(seed.ToArray(), 0).GeneratePublicKey().GetEncoded();
        _key = new Ed25519SshKey(_seedCopy, publicKey);
        if (!Certificate.KeyBlob.AsSpan().SequenceEqual(_key.PublicBlob))
        {
            _key.Dispose();
            CryptographicOperations.ZeroMemory(_seedCopy);
            throw new CaProtocolException("BreakGlass cached certificate does not contain the emergency public key.");
        }
        EntitlementId = entitlementId;
        KeyId = "breakglass:" + entitlementId;
    }

    internal OpenSshCertificate Certificate { get; }
    public string EntitlementId { get; }
    public string KeyId { get; }
    public byte[] CertificateBlob => Certificate.Blob;
    public string CertificateBlobBase64 => Convert.ToBase64String(Certificate.Blob);
    public string CertificateType => Certificate.CertificateType;
    public string Fingerprint => Certificate.Fingerprint;
    public string PublicKeyFingerprint => _key.Fingerprint;
    public DateTimeOffset ValidAfter => Certificate.ValidAfter;
    public DateTimeOffset ValidBefore => Certificate.ValidBefore;
    public int EffectiveTtlSeconds => (int)Math.Round((Certificate.ValidBefore - Certificate.ValidAfter).TotalSeconds);

    public bool IsExpired(DateTimeOffset now) => now >= Certificate.ValidBefore;

    public byte[] Sign(ReadOnlySpan<byte> data, uint flags)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _key.Sign(data, flags);
    }

    public PublicKeyEntry ToPublicKeyEntry() => new()
    {
        CipherId = KeyId,
        Name = "BreakGlass " + EntitlementId,
        KeyType = Certificate.CertificateType,
        BlobBase64 = CertificateBlobBase64,
        Fingerprint = Certificate.Fingerprint,
        CertificateValidBefore = Certificate.ValidBefore,
    };

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        _key.Dispose();
        CryptographicOperations.ZeroMemory(_seedCopy);
    }
}

/// <summary>Protected cache metadata stored in the single DPAPI/protector blob. Never exposed to UI.</summary>
internal sealed record BreakGlassCacheRecord
{
    [JsonPropertyName("version")]
    public int Version { get; init; } = 1;

    [JsonPropertyName("key_seed_base64")]
    public string? KeySeedBase64 { get; init; }

    [JsonPropertyName("audit_context")]
    public CaAuditContext? AuditContext { get; init; }

    [JsonPropertyName("target_uuid")]
    public string? TargetUuid { get; init; }

    [JsonPropertyName("target_hostname")]
    public string? TargetHostname { get; init; }

    [JsonPropertyName("target_ip")]
    public string? TargetIp { get; init; }

    [JsonPropertyName("principals")]
    public List<string>? Principals { get; init; }

    [JsonPropertyName("ttl_seconds")]
    public int TtlSeconds { get; init; }

    [JsonPropertyName("entitlement_id")]
    public string? EntitlementId { get; init; }

    [JsonPropertyName("entitlement_status")]
    public string? EntitlementStatus { get; init; }

    [JsonPropertyName("entitlement_not_before")]
    public DateTimeOffset EntitlementNotBefore { get; init; }

    [JsonPropertyName("entitlement_not_after")]
    public DateTimeOffset EntitlementNotAfter { get; init; }

    [JsonPropertyName("entitlement_revoked_at")]
    public DateTimeOffset? EntitlementRevokedAt { get; init; }

    [JsonPropertyName("entitlement_revocation_reason")]
    public string? EntitlementRevocationReason { get; init; }

    [JsonPropertyName("request_id")]
    public string? RequestId { get; init; }

    [JsonPropertyName("certificate_serial")]
    public string? CachedCertificateSerial { get; init; }

    [JsonPropertyName("certificate")]
    public string? CertificateLine { get; init; }

    [JsonPropertyName("key_id")]
    public string? KeyId { get; init; }

    [JsonPropertyName("ca_key_id")]
    public string? CaKeyId { get; init; }

    [JsonPropertyName("valid_after")]
    public DateTimeOffset ValidAfter { get; init; }

    [JsonPropertyName("valid_before")]
    public DateTimeOffset ValidBefore { get; init; }

    [JsonPropertyName("issued_at")]
    public DateTimeOffset IssuedAt { get; init; }

    [JsonPropertyName("certificate_fingerprint_sha256")]
    public string? CertificateFingerprintSha256 { get; init; }

    [JsonPropertyName("public_key_fingerprint_sha256")]
    public string? PublicKeyFingerprintSha256 { get; init; }

    [JsonPropertyName("last_renewal_at")]
    public DateTimeOffset? LastRenewalAt { get; init; }

    [JsonPropertyName("last_reauth_at")]
    public DateTimeOffset? LastReauthAt { get; init; }

    [JsonPropertyName("next_renewal_attempt_at")]
    public DateTimeOffset? NextRenewalAttemptAt { get; init; }

    [JsonPropertyName("renewal_failures")]
    public int RenewalFailures { get; init; }

    [JsonPropertyName("cache_invalidation_reason")]
    public string? CacheInvalidationReason { get; init; }

    [JsonIgnore]
    public bool HasExecutableCache =>
        !string.IsNullOrEmpty(KeySeedBase64) && !string.IsNullOrEmpty(CertificateLine);

    [JsonIgnore]
    public bool HasMetadata =>
        !string.IsNullOrEmpty(EntitlementId) && !string.IsNullOrEmpty(CachedCertificateSerial);
}

/// <summary>Parameters for the first BreakGlass cache issuance or a manual renewal.</summary>
public sealed record BreakGlassCacheRequest(
    string EntitlementId,
    string TargetHost,
    string? Principal,
    int TtlSeconds = CaPolicy.BreakGlassDefaultTtlSeconds);

/// <summary>UI-safe BreakGlass state; contains metadata only, never key material or certificate blobs.</summary>
public sealed record BreakGlassStatus(
    bool HasCache,
    string? EntitlementId,
    string? EntitlementStatus,
    DateTimeOffset? EntitlementNotBefore,
    DateTimeOffset? EntitlementNotAfter,
    DateTimeOffset? EntitlementRevokedAt,
    string? EntitlementRevocationReason,
    string? TargetUuid,
    string? TargetHostname,
    IReadOnlyList<string> Principals,
    string? RequestId,
    string? CachedCertificateSerial,
    string? PublicKeyFingerprintSha256,
    DateTimeOffset? ValidAfter,
    DateTimeOffset? ValidBefore,
    DateTimeOffset? LastRenewalAt,
    DateTimeOffset? LastReauthenticationAt,
    bool ExecutableCacheAvailable,
    bool RequiresReauth,
    bool AutoRenewalPaused,
    string? LastError);

public sealed record BreakGlassActivationResult(
    bool Succeeded,
    string? FailureCode,
    string? FailureReason,
    CaAuditEvent? AuditEvent,
    bool AuditRecorded);

public sealed record BreakGlassRenewalResult(
    bool Attempted,
    bool Renewed,
    string Outcome,
    string? Error);
