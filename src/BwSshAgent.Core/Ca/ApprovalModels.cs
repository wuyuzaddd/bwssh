using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace BwSshAgent.Core.Ca;

/// <summary>Contract v1.5.0 approval decisions. LOCAL_GRANT is CA-only and is never accepted here.</summary>
public static class CaApprovalDecisions
{
    public const string Approve = "APPROVE";
    public const string Deny = "DENY";
    public const string AuthMethodWindowsHello = "WINDOWS_HELLO";
}

/// <summary>Errors the approval UI can show without exposing tokens, keys or raw protocol bodies.</summary>
public class CaApprovalException : CaException
{
    public CaApprovalException(string message, Exception? inner = null) : base(message, inner)
    {
    }

    public CaApprovalException(string message, CaProblem? problem, HttpStatusCode? statusCode, Exception? inner = null)
        : base(message, inner)
    {
        Problem = problem;
        StatusCode = statusCode;
    }

    public CaProblem? Problem { get; }
    public HttpStatusCode? StatusCode { get; }
    public string? Code => Problem?.Code;
}

/// <summary>The local device cannot use the approval inbox: non-GUI Client or approval_capable=false.</summary>
public sealed class CaApprovalCapabilityException(string message, bool nonGui)
    : CaException(message)
{
    public bool NonGui { get; } = nonGui;
}

public sealed class CaApprovalGateException(string message, Exception? inner = null) : CaException(message, inner);

public sealed class CaApprovalTimeoutException(string message, Exception? inner = null) : CaException(message, inner);

/// <summary>409 on a pending detail or decision: the request changed or was already decided. Callers refresh.</summary>
public sealed class CaApprovalConflictException(CaProblem? problem, string message)
    : CaException(message)
{
    public CaProblem? Problem { get; } = problem;
    public string? Code => Problem?.Code;
    public string? RequestId => Problem?.RequestId;
    public bool AlreadyDecided => string.Equals(Code, "APPROVAL_ALREADY_DECIDED", StringComparison.Ordinal);
}

/// <summary>401/403 from an approval endpoint; distinguishes token rejection from missing permission.</summary>
public sealed class CaApprovalAuthorizationException(HttpStatusCode statusCode, CaProblem? problem, string message)
    : CaException(message)
{
    public HttpStatusCode StatusCode { get; } = statusCode;
    public CaProblem? Problem { get; } = problem;
    public string? Code => Problem?.Code;
    public bool Unauthorized => StatusCode == HttpStatusCode.Unauthorized;
    public bool Forbidden => StatusCode == HttpStatusCode.Forbidden;
    public bool AssertionRequired => string.Equals(Code, "ASSERTION_REQUIRED", StringComparison.Ordinal);
}

internal static class CaApprovalJson
{
    public static readonly System.Text.Json.JsonSerializerOptions Options = new(CaJson.Options)
    {
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
    };
}

public sealed class CaPendingApprovalList
{
    [JsonPropertyName("items")]
    public required IReadOnlyList<CaPendingApproval> Items { get; init; }

    [JsonPropertyName("next_cursor")]
    public required string? NextCursor { get; init; }

    [JsonPropertyName("server_time")]
    public required DateTimeOffset ServerTime { get; init; }

    [JsonPropertyName("poll_after_seconds")]
    public required int PollAfterSeconds { get; init; }
}

public sealed class CaPendingApproval
{
    [JsonPropertyName("request_id")]
    public required string RequestId { get; init; }

    [JsonPropertyName("revision")]
    public required long Revision { get; init; }

    [JsonPropertyName("status")]
    public required string Status { get; init; }

    [JsonPropertyName("created_at")]
    public required DateTimeOffset CreatedAt { get; init; }

    [JsonPropertyName("expires_at")]
    public required DateTimeOffset ExpiresAt { get; init; }

    [JsonPropertyName("requested_ttl_seconds")]
    public required int RequestedTtlSeconds { get; init; }

    [JsonPropertyName("certificate_purpose")]
    public required string CertificatePurpose { get; init; }

    [JsonPropertyName("effective_ttl_seconds")]
    public int? EffectiveTtlSeconds { get; init; }

    [JsonPropertyName("connection_mode")]
    public required string ConnectionMode { get; init; }

    [JsonPropertyName("subject")]
    public required CaSubjectRef Subject { get; init; }

    [JsonPropertyName("approver_device_uuid")]
    public string? ApproverDeviceUuid { get; init; }

    [JsonPropertyName("approval_fallback_at")]
    public DateTimeOffset? ApprovalFallbackAt { get; init; }

    [JsonPropertyName("initiator")]
    public required CaDeviceRef Initiator { get; init; }

    [JsonPropertyName("target")]
    public required CaDeviceRef Target { get; init; }

    [JsonPropertyName("transport_hop")]
    public CaDeviceRef? TransportHop { get; init; }

    [JsonPropertyName("initiator_account")]
    public string? InitiatorAccount { get; init; }

    [JsonPropertyName("app_context")]
    public required string AppContext { get; init; }

    [JsonPropertyName("app_context_source")]
    public required string AppContextSource { get; init; }

    [JsonPropertyName("principals")]
    public required IReadOnlyList<string> Principals { get; init; }

    [JsonPropertyName("public_key")]
    public required CaPublicKeySummary PublicKey { get; init; }

    [JsonPropertyName("risk")]
    public required CaRiskAssessment Risk { get; init; }

    [JsonPropertyName("attestation_verified")]
    public required bool AttestationVerified { get; init; }

    [JsonPropertyName("policy_id")]
    public string? PolicyId { get; init; }

    [JsonPropertyName("policy_reasons")]
    public IReadOnlyList<string>? PolicyReasons { get; init; }

    [JsonPropertyName("remembered_authorization")]
    public CaRememberedAuthorizationHint? RememberedAuthorization { get; init; }
}

public sealed class CaSubjectRef
{
    [JsonPropertyName("subject_uuid")]
    public required string SubjectUuid { get; init; }

    [JsonPropertyName("subject_account")]
    public required string SubjectAccount { get; init; }

    [JsonPropertyName("subject_type")]
    public required string SubjectType { get; init; }

    [JsonPropertyName("display_name")]
    public string? DisplayName { get; init; }

    [JsonPropertyName("owner_subject_uuid")]
    public string? OwnerSubjectUuid { get; init; }
}

public sealed class CaDeviceRef
{
    [JsonPropertyName("device_uuid")]
    public required string DeviceUuid { get; init; }

    [JsonPropertyName("hostname")]
    public required string Hostname { get; init; }

    [JsonPropertyName("ip")]
    public required string Ip { get; init; }

    [JsonPropertyName("platform")]
    public string? Platform { get; init; }

    [JsonPropertyName("client_type")]
    public string? ClientType { get; init; }

    [JsonPropertyName("approval_capable")]
    public bool? ApprovalCapable { get; init; }
}

public sealed class CaPublicKeySummary
{
    [JsonPropertyName("algorithm")]
    public required string Algorithm { get; init; }

    [JsonPropertyName("fingerprint_sha256")]
    public required string FingerprintSha256 { get; init; }

    [JsonPropertyName("comment")]
    public string? Comment { get; init; }
}

public sealed class CaRiskAssessment
{
    [JsonPropertyName("level")]
    public required string Level { get; init; }

    [JsonPropertyName("flags")]
    public required IReadOnlyList<string> Flags { get; init; }
}

public sealed class CaRememberedAuthorizationHint
{
    [JsonPropertyName("matched")]
    public required bool Matched { get; init; }

    [JsonPropertyName("scope")]
    public string? Scope { get; init; }
}

public sealed class CaApprovalDecisionRequest
{
    [JsonPropertyName("decision")]
    public required string Decision { get; init; }

    [JsonPropertyName("expected_revision")]
    public required long ExpectedRevision { get; init; }

    [JsonPropertyName("reason")]
    public string? Reason { get; init; }

    [JsonPropertyName("approver")]
    public required CaApproverIdentity Approver { get; init; }

    [JsonPropertyName("remembered_authorization")]
    public CaRememberedAuthorizationChoice? RememberedAuthorization { get; init; }
}

public sealed class CaApproverIdentity
{
    [JsonPropertyName("account")]
    public required string Account { get; init; }

    [JsonPropertyName("device_uuid")]
    public required string DeviceUuid { get; init; }

    [JsonPropertyName("hostname")]
    public required string Hostname { get; init; }

    [JsonPropertyName("ip")]
    public required string Ip { get; init; }

    [JsonPropertyName("auth_method")]
    public required string AuthMethod { get; init; }

    [JsonPropertyName("authenticated_at")]
    public required DateTimeOffset AuthenticatedAt { get; init; }

    [JsonPropertyName("assertion")]
    public string? Assertion { get; init; }
}

public sealed class CaRememberedAuthorizationChoice
{
    [JsonPropertyName("enabled")]
    public required bool Enabled { get; init; }

    [JsonPropertyName("scope")]
    public string? Scope { get; init; }

    [JsonPropertyName("ttl_seconds")]
    public int? TtlSeconds { get; init; }
}

public sealed class CaApprovalDecisionResponse
{
    [JsonPropertyName("request_id")]
    public required string RequestId { get; init; }

    [JsonPropertyName("status")]
    public required string Status { get; init; }

    [JsonPropertyName("revision")]
    public required long Revision { get; init; }

    [JsonPropertyName("decided_at")]
    public required DateTimeOffset DecidedAt { get; init; }

    [JsonPropertyName("decided_by")]
    public string? DecidedBy { get; init; }

    [JsonPropertyName("certificate_ready")]
    public required bool CertificateReady { get; init; }

    [JsonPropertyName("poll_after_seconds")]
    public int? PollAfterSeconds { get; init; }
}

/// <summary>
/// Canonical approval assertion: base64 signature over UTF-8
/// <c>request_id + "\n" + decimal(expected_revision) + "\n" + decision</c>.
/// Windows enrolls an ECDSA P-256 device key (the same key CA verifies in
/// internal/approvalassert), so the signature is ASN.1 DER over SHA-256(payload).
/// </summary>
public static class CaApprovalAssertion
{
    public const string Algorithm = "ECDSA_P256";

    public static byte[] CanonicalPayload(string requestId, long expectedRevision, string decision) =>
        Encoding.UTF8.GetBytes(
            requestId + "\n" + expectedRevision.ToString(CultureInfo.InvariantCulture) + "\n" + decision);

    public static string Sign(
        CaDeviceIdentity identity,
        string requestId,
        long expectedRevision,
        string decision)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!Guid.TryParseExact(requestId, "D", out _))
        {
            throw new CaValidationException("request_id must be a canonical UUID.");
        }
        if (decision is not (CaApprovalDecisions.Approve or CaApprovalDecisions.Deny))
        {
            throw new CaValidationException("decision must be APPROVE or DENY.");
        }
        if (expectedRevision < 0)
        {
            throw new CaValidationException("expected_revision must not be negative.");
        }
        using var certificate = identity.CreateClientCertificate();
        using var key = certificate.GetECDsaPrivateKey()
                        ?? throw new CaConfigurationException("The enrolled device key is not an ECDSA private key.");
        if (key.KeySize != 256)
        {
            throw new CaConfigurationException("The enrolled device key is not ECDSA P-256.");
        }
        var payload = CanonicalPayload(requestId, expectedRevision, decision);
        var signature = key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return Convert.ToBase64String(signature);
    }
}

internal static class CaApprovalValidation
{
    private static readonly Regex FingerprintPattern = new(
        "^SHA256:[A-Za-z0-9+/]{43}=?$", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly HashSet<string> AppContexts = new(StringComparer.Ordinal)
    {
        "DECLARED", "PROCESS_TREE", "UNAVAILABLE",
    };

    private static readonly HashSet<string> RiskLevels = new(StringComparer.Ordinal)
    {
        "LOW", "MEDIUM", "HIGH", "CRITICAL",
    };

    private static readonly HashSet<string> RiskFlags = new(StringComparer.Ordinal)
    {
        "APP_CONTEXT_UNAVAILABLE", "UNKNOWN_APP_CONTEXT", "FIRST_SEEN_TARGET",
        "SOURCE_IP_MISMATCH", "IP_AMBIGUOUS", "TTL_ABOVE_POLICY_DEFAULT",
        "ATTESTATION_MISSING", "PUBLIC_KEY_REUSED", "UNUSUAL_TIME_OF_DAY",
    };

    private static readonly HashSet<string> PublicKeyAlgorithms = new(StringComparer.Ordinal)
    {
        "ssh-ed25519", "ecdsa-sha2-nistp256",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    };

    private static readonly HashSet<string> RememberedScopes = new(StringComparer.Ordinal)
    {
        "APP_ONLY", "APP_AND_TARGET", "TARGET_ONLY",
    };

    private static CaProtocolException Protocol(string message) => new(message);

    private static CaValidationException Invalid(string message) => new(message);

    public static void ValidateList(CaPendingApprovalList list)
    {
        if (list.Items is null || list.Items.Count > 100)
        {
            throw Protocol("Pending approval list has an invalid item count.");
        }
        if (list.NextCursor is { Length: > 512 })
        {
            throw Protocol("Pending approval list next_cursor is too long.");
        }
        if (list.ServerTime == default)
        {
            throw Protocol("Pending approval list server_time is missing.");
        }
        if (list.PollAfterSeconds is < 1 or > 60)
        {
            throw Protocol("Pending approval list poll_after_seconds is outside 1-60.");
        }
        foreach (var item in list.Items)
        {
            ValidatePending(item);
        }
    }

    public static void ValidatePending(CaPendingApproval? p)
    {
        if (p is null)
        {
            throw Protocol("Pending approval item is null.");
        }
        RequireUuid(p.RequestId, "request_id");
        if (p.Revision < 0)
        {
            throw Protocol("Pending approval revision is negative.");
        }
        if (p.Status != CaRequestStatus.Pending)
        {
            throw Protocol("Pending approval status is not PENDING.");
        }
        if (p.CreatedAt == default || p.ExpiresAt == default)
        {
            throw Protocol("Pending approval timestamps are missing.");
        }
        if (p.RequestedTtlSeconds is < 60 or > 604800)
        {
            throw Protocol("Pending approval requested_ttl_seconds is invalid.");
        }
        if (p.EffectiveTtlSeconds is { } effective && effective is < 60 or > 604800)
        {
            throw Protocol("Pending approval effective_ttl_seconds is invalid.");
        }
        if (p.CertificatePurpose is not ("STANDARD" or "BREAK_GLASS_CACHE"))
        {
            throw Protocol("Pending approval certificate_purpose is invalid.");
        }
        if (p.ConnectionMode is not ("DIRECT" or "VIA_TRANSPORT_HOP"))
        {
            throw Protocol("Pending approval connection_mode is invalid.");
        }
        if (p.ConnectionMode == "VIA_TRANSPORT_HOP" && p.TransportHop is null)
        {
            throw Protocol("VIA_TRANSPORT_HOP approval has no transport_hop.");
        }
        if (p.ConnectionMode == "DIRECT" && p.TransportHop is not null)
        {
            throw Protocol("DIRECT approval carries a transport_hop.");
        }
        if (p.ApproverDeviceUuid is not null)
        {
            RequireUuid(p.ApproverDeviceUuid, "approver_device_uuid");
        }
        ValidateSubject(p.Subject);
        ValidateDevice(p.Initiator, "initiator");
        ValidateDevice(p.Target, "target");
        if (p.TransportHop is not null)
        {
            ValidateDevice(p.TransportHop, "transport_hop");
        }
        if (p.InitiatorAccount is { Length: > 256 })
        {
            throw Protocol("Pending approval initiator_account is too long.");
        }
        if (string.IsNullOrEmpty(p.AppContext) || p.AppContext.Length > 64 ||
            !Regex.IsMatch(p.AppContext, "^[a-z0-9][a-z0-9._-]{0,63}$", RegexOptions.CultureInvariant))
        {
            throw Protocol("Pending approval app_context is invalid.");
        }
        if (!AppContexts.Contains(p.AppContextSource))
        {
            throw Protocol("Pending approval app_context_source is invalid.");
        }
        if (p.Principals is null || p.Principals.Count is < 1 or > 16)
        {
            throw Protocol("Pending approval principals must contain 1-16 entries.");
        }
        foreach (var principal in p.Principals)
        {
            if (!CaPrincipal.IsValid(principal))
            {
                throw Protocol("Pending approval contains an invalid principal.");
            }
        }
        if (p.PublicKey is null)
        {
            throw Protocol("Pending approval public_key is missing.");
        }
        if (!PublicKeyAlgorithms.Contains(p.PublicKey.Algorithm))
        {
            throw Protocol("Pending approval public_key algorithm is invalid.");
        }
        if (string.IsNullOrEmpty(p.PublicKey.FingerprintSha256) ||
            !FingerprintPattern.IsMatch(p.PublicKey.FingerprintSha256))
        {
            throw Protocol("Pending approval public_key fingerprint is invalid.");
        }
        if (p.PublicKey.Comment is { Length: > 256 })
        {
            throw Protocol("Pending approval public_key comment is too long.");
        }
        if (p.Risk is null)
        {
            throw Protocol("Pending approval risk is missing.");
        }
        if (!RiskLevels.Contains(p.Risk.Level))
        {
            throw Protocol("Pending approval risk level is invalid.");
        }
        if (p.Risk.Flags is null || p.Risk.Flags.Count > 32 ||
            p.Risk.Flags.Any(f => !RiskFlags.Contains(f)) ||
            p.Risk.Flags.Distinct(StringComparer.Ordinal).Count() != p.Risk.Flags.Count)
        {
            throw Protocol("Pending approval risk flags are invalid.");
        }
        if (p.PolicyId is { Length: > 128 })
        {
            throw Protocol("Pending approval policy_id is too long.");
        }
        if (p.PolicyReasons is { } reasons)
        {
            if (reasons.Count > 32 || reasons.Any(r => r is null || r.Length > 256))
            {
                throw Protocol("Pending approval policy_reasons are invalid.");
            }
        }
        if (p.RememberedAuthorization is { } remembered)
        {
            if (remembered.Scope is not null && !RememberedScopes.Contains(remembered.Scope))
            {
                throw Protocol("Pending approval remembered_authorization scope is invalid.");
            }
        }
    }

    private static void ValidateSubject(CaSubjectRef? subject)
    {
        if (subject is null)
        {
            throw Protocol("Pending approval subject is missing.");
        }
        RequireUuid(subject.SubjectUuid, "subject.subject_uuid");
        if (string.IsNullOrWhiteSpace(subject.SubjectAccount) || subject.SubjectAccount.Length > 256)
        {
            throw Protocol("Pending approval subject_account is invalid.");
        }
        if (subject.SubjectType is not ("HUMAN" or "SERVICE"))
        {
            throw Protocol("Pending approval subject_type is invalid.");
        }
        if (subject.SubjectType == "SERVICE" && string.IsNullOrEmpty(subject.OwnerSubjectUuid))
        {
            throw Protocol("SERVICE approval subject requires owner_subject_uuid.");
        }
        if (subject.SubjectType == "HUMAN" && !string.IsNullOrEmpty(subject.OwnerSubjectUuid))
        {
            throw Protocol("HUMAN approval subject must not carry owner_subject_uuid.");
        }
        if (!string.IsNullOrEmpty(subject.OwnerSubjectUuid))
        {
            RequireUuid(subject.OwnerSubjectUuid, "subject.owner_subject_uuid");
        }
        if (subject.DisplayName is { Length: > 256 })
        {
            throw Protocol("Pending approval display_name is too long.");
        }
    }

    private static void ValidateDevice(CaDeviceRef? device, string field)
    {
        if (device is null)
        {
            throw Protocol($"Pending approval {field} is missing.");
        }
        RequireUuid(device.DeviceUuid, field + ".device_uuid");
        if (!CaHostname.IsValid(device.Hostname))
        {
            throw Protocol($"Pending approval {field} hostname is invalid.");
        }
        if (!IPAddress.TryParse(device.Ip, out _))
        {
            throw Protocol($"Pending approval {field} ip is invalid.");
        }
        if (device.Platform is not null && device.Platform is not ("LINUX" or "WINDOWS" or "MACOS" or "OTHER"))
        {
            throw Protocol($"Pending approval {field} platform is invalid.");
        }
        if (device.ClientType is not null &&
            device.ClientType is not ("WINDOWS_GUI" or "LINUX_GUI" or "LINUX_HEADLESS" or "ANDROID_GUI"))
        {
            throw Protocol($"Pending approval {field} client_type is invalid.");
        }
    }

    public static void ValidateDecisionRequest(CaApprovalDecisionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Decision is not (CaApprovalDecisions.Approve or CaApprovalDecisions.Deny))
        {
            throw Invalid("decision must be APPROVE or DENY.");
        }
        if (request.ExpectedRevision < 0)
        {
            throw Invalid("expected_revision must not be negative.");
        }
        if (request.Reason is { Length: > 1024 })
        {
            throw Invalid("reason must be at most 1024 characters.");
        }
        if (request.Decision == CaApprovalDecisions.Deny && string.IsNullOrWhiteSpace(request.Reason))
        {
            throw Invalid("A reason is required to deny an approval.");
        }
        var approver = request.Approver ?? throw Invalid("approver is required.");
        if (string.IsNullOrWhiteSpace(approver.Account) || approver.Account.Length > 256)
        {
            throw Invalid("approver.account is invalid.");
        }
        if (!Guid.TryParseExact(approver.DeviceUuid, "D", out _))
        {
            throw Invalid("approver.device_uuid must be a canonical UUID.");
        }
        if (!CaHostname.IsValid(approver.Hostname))
        {
            throw Invalid("approver.hostname is invalid.");
        }
        if (!IPAddress.TryParse(approver.Ip, out _))
        {
            throw Invalid("approver.ip is invalid.");
        }
        if (approver.AuthMethod == "LOCAL_GRANT")
        {
            throw Invalid("approver.auth_method must not be LOCAL_GRANT; clients never send LOCAL_GRANT.");
        }
        if (approver.AuthMethod != CaApprovalDecisions.AuthMethodWindowsHello)
        {
            throw Invalid("approver.auth_method must be WINDOWS_HELLO.");
        }
        if (approver.AuthenticatedAt == default)
        {
            throw Invalid("approver.authenticated_at is required.");
        }
        if (string.IsNullOrEmpty(approver.Assertion))
        {
            throw Invalid("approver.assertion is required.");
        }
        if (approver.Assertion.Length is < 16 or > 32768)
        {
            throw Invalid("approver.assertion length is invalid.");
        }
        try
        {
            var bytes = Convert.FromBase64String(approver.Assertion);
            if (bytes.Length == 0)
            {
                throw new FormatException();
            }
        }
        catch (FormatException)
        {
            throw Invalid("approver.assertion must be valid base64.");
        }
        if (request.RememberedAuthorization is { } remembered)
        {
            if (remembered.Scope is not null && !RememberedScopes.Contains(remembered.Scope))
            {
                throw Invalid("remembered_authorization.scope is invalid.");
            }
            if (remembered.TtlSeconds is { } ttl && ttl is < 60 or > 86400)
            {
                throw Invalid("remembered_authorization.ttl_seconds must be 60-86400.");
            }
        }
    }

    public static void ValidateDecisionResponse(CaApprovalDecisionResponse response, string requestId)
    {
        ArgumentNullException.ThrowIfNull(response);
        RequireUuid(response.RequestId, "decision.request_id");
        if (!string.Equals(response.RequestId, requestId, StringComparison.OrdinalIgnoreCase))
        {
            throw Protocol("Decision response request_id does not match the request.");
        }
        if (response.Status is not ("APPROVED" or "DENIED" or "ISSUED"))
        {
            throw Protocol("Decision response status is invalid.");
        }
        if (response.Revision < 0 || response.DecidedAt == default)
        {
            throw Protocol("Decision response revision/decided_at is invalid.");
        }
        if (response.PollAfterSeconds is { } poll && poll is < 0 or > 300)
        {
            throw Protocol("Decision response poll_after_seconds is outside 0-300.");
        }
        if (response.DecidedBy is { Length: > 256 })
        {
            throw Protocol("Decision response decided_by is too long.");
        }
    }

    private static void RequireUuid(string? value, string field)
    {
        if (string.IsNullOrEmpty(value) || !Guid.TryParseExact(value, "D", out _))
        {
            throw Protocol($"{field} is not a canonical UUID.");
        }
    }
}
