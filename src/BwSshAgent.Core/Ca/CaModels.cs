using System.Text.Json;
using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

/// <summary>Wire models for the SSH short-lived certificate contract v1.5.0 (CA mode).</summary>
/// <remarks>
/// Device UUIDs are audit/API metadata only. They must never be copied into certificate principals,
/// the certificate KeyID or the identity comment (see <see cref="CaCredentialProvider"/>).
/// </remarks>
public static class CaJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Strips a UTF-8 BOM before parsing; digests are still computed over the raw bytes.</summary>
    public static ReadOnlySpan<byte> StripUtf8Bom(ReadOnlySpan<byte> json) =>
        json.StartsWith("\uFEFF"u8) ? json[3..] : json;

    /// <summary>Strips a UTF-8 BOM character from an already-decoded file (for example a manifest).</summary>
    public static string StripBom(string text) =>
        text.Length > 0 && text[0] == '\uFEFF' ? text[1..] : text;
}

public sealed class CaDeviceEnrollmentRequest
{
    [JsonPropertyName("device_uuid")]
    public required string DeviceUuid { get; init; }

    [JsonPropertyName("hostname")]
    public required string Hostname { get; init; }

    [JsonPropertyName("platform")]
    public required string Platform { get; init; }

    [JsonPropertyName("client_type")]
    public required string ClientType { get; init; }

    [JsonPropertyName("subject_uuid")]
    public required string SubjectUuid { get; init; }

    [JsonPropertyName("subject_account")]
    public required string SubjectAccount { get; init; }

    [JsonPropertyName("csr_pem")]
    public required string CsrPem { get; init; }

    [JsonPropertyName("os_version")]
    public string? OsVersion { get; init; }
}

public sealed class CaDeviceEnrollmentResponse
{
    [JsonPropertyName("device_uuid")]
    public required string DeviceUuid { get; init; }

    [JsonPropertyName("client_type")]
    public required string ClientType { get; init; }

    [JsonPropertyName("approval_capable")]
    public required bool ApprovalCapable { get; init; }

    [JsonPropertyName("mtls_certificate_pem")]
    public required string MtlsCertificatePem { get; init; }

    [JsonPropertyName("mtls_ca_chain_pem")]
    public required List<string> MtlsCaChainPem { get; init; }

    [JsonPropertyName("device_token")]
    public required string DeviceToken { get; init; }

    [JsonPropertyName("token_expires_at")]
    public required DateTimeOffset TokenExpiresAt { get; init; }

    [JsonPropertyName("registered_at")]
    public required DateTimeOffset RegisteredAt { get; init; }
}

public sealed class CaCertificateRequestBody
{
    [JsonPropertyName("public_key")]
    public required string PublicKey { get; init; }

    [JsonPropertyName("public_key_fingerprint_sha256")]
    public string? PublicKeyFingerprintSha256 { get; init; }

    [JsonPropertyName("certificate_purpose")]
    public string? CertificatePurpose { get; init; }

    [JsonPropertyName("break_glass_entitlement_id")]
    public string? BreakGlassEntitlementId { get; init; }

    [JsonPropertyName("ttl_seconds")]
    public int TtlSeconds { get; init; } = CaPolicy.DefaultTtlSeconds;

    [JsonPropertyName("principals")]
    public required IReadOnlyList<string> Principals { get; init; }

    [JsonPropertyName("audit")]
    public required CaAuditContext Audit { get; init; }

    [JsonPropertyName("certificate_options")]
    public CaCertificateOptions? CertificateOptions { get; init; }

    [JsonPropertyName("local_grant")]
    public CaLocalGrant? LocalGrant { get; init; }

    [JsonPropertyName("client")]
    public CaClientInfo? Client { get; init; }
}

/// <summary>Optional OpenSSH certificate extensions requested by the client.</summary>
public sealed class CaCertificateOptions
{
    [JsonPropertyName("force_command")]
    public string? ForceCommand { get; init; }

    [JsonPropertyName("source_address")]
    public IReadOnlyList<string>? SourceAddress { get; init; }

    [JsonPropertyName("permit_pty")]
    public bool? PermitPty { get; init; }

    [JsonPropertyName("permit_port_forwarding")]
    public bool? PermitPortForwarding { get; init; }

    [JsonPropertyName("permit_agent_forwarding")]
    public bool? PermitAgentForwarding { get; init; }

    [JsonPropertyName("permit_x11_forwarding")]
    public bool? PermitX11Forwarding { get; init; }
}

public sealed class CaClientInfo
{
    [JsonPropertyName("component")]
    public string Component { get; init; } = "bwssh";

    [JsonPropertyName("version")]
    public string? Version { get; init; }

    [JsonPropertyName("os")]
    public string? Os { get; init; }
}

/// <summary>
/// Audit context exactly as defined by <c>schemas/audit-context.schema.json</c>.
/// Every field is derived from the authenticated device, the MDM profile, MDM targets or the process
/// chain; nothing here may be guessed (<see cref="CaProvenance"/> enforces the invariants).
/// </summary>
public sealed class CaAuditContext
{
    [JsonPropertyName("ConnectionMode")]
    public required string ConnectionMode { get; init; }

    [JsonPropertyName("Subject_UUID")]
    public required string SubjectUuid { get; init; }

    [JsonPropertyName("Subject_Account")]
    public required string SubjectAccount { get; init; }

    [JsonPropertyName("Subject_Type")]
    public required string SubjectType { get; init; }

    [JsonPropertyName("Subject_Owner_UUID")]
    public string? SubjectOwnerUuid { get; init; }

    [JsonPropertyName("Approver_Device_UUID")]
    public string? ApproverDeviceUuid { get; init; }

    [JsonPropertyName("Initiator_UUID")]
    public required string InitiatorUuid { get; init; }

    [JsonPropertyName("Initiator_Hostname")]
    public required string InitiatorHostname { get; init; }

    [JsonPropertyName("Initiator_IP")]
    public required string InitiatorIp { get; init; }

    [JsonPropertyName("Initiator_Platform")]
    public string? InitiatorPlatform { get; init; }

    [JsonPropertyName("Initiator_Account")]
    public string? InitiatorAccount { get; init; }

    [JsonPropertyName("Target_UUID")]
    public required string TargetUuid { get; init; }

    [JsonPropertyName("Target_Hostname")]
    public required string TargetHostname { get; init; }

    [JsonPropertyName("Target_IP")]
    public required string TargetIp { get; init; }

    [JsonPropertyName("App_Context")]
    public required string AppContext { get; init; }

    [JsonPropertyName("App_Context_Source")]
    public required string AppContextSource { get; init; }

    [JsonPropertyName("TransportHop_UUID")]
    public string? TransportHopUuid { get; init; }

    [JsonPropertyName("TransportHop_Hostname")]
    public string? TransportHopHostname { get; init; }

    [JsonPropertyName("TransportHop_IP")]
    public string? TransportHopIp { get; init; }

    [JsonPropertyName("TransportHop_Session_ID")]
    public string? TransportHopSessionId { get; init; }
}

public sealed class CaCertificateReceipt
{
    [JsonPropertyName("request_id")]
    public required string RequestId { get; init; }

    [JsonPropertyName("status")]
    public required string Status { get; init; }

    [JsonPropertyName("revision")]
    public required long Revision { get; init; }

    [JsonPropertyName("created_at")]
    public required DateTimeOffset CreatedAt { get; init; }

    [JsonPropertyName("expires_at")]
    public required DateTimeOffset ExpiresAt { get; init; }

    [JsonPropertyName("poll_after_seconds")]
    public required int PollAfterSeconds { get; init; }

    [JsonPropertyName("poll_url")]
    public required string PollUrl { get; init; }
}

public sealed class CaCertificateStatus
{
    [JsonPropertyName("request_id")]
    public required string RequestId { get; init; }

    [JsonPropertyName("status")]
    public required string Status { get; init; }

    [JsonPropertyName("revision")]
    public required long Revision { get; init; }

    [JsonPropertyName("created_at")]
    public required DateTimeOffset CreatedAt { get; init; }

    [JsonPropertyName("updated_at")]
    public required DateTimeOffset UpdatedAt { get; init; }

    [JsonPropertyName("expires_at")]
    public required DateTimeOffset ExpiresAt { get; init; }

    [JsonPropertyName("poll_after_seconds")]
    public int? PollAfterSeconds { get; init; }

    [JsonPropertyName("decision")]
    public CaDecisionSummary? Decision { get; init; }

    [JsonPropertyName("certificate")]
    public CaIssuedCertificate? Certificate { get; init; }

    [JsonPropertyName("failure")]
    public CaIssuanceFailure? Failure { get; init; }

    public bool IsTerminal => CaRequestStatus.IsTerminal(Status);
}

public sealed class CaDecisionSummary
{
    [JsonPropertyName("decision")]
    public required string Decision { get; init; }

    [JsonPropertyName("decided_at")]
    public required DateTimeOffset DecidedAt { get; init; }

    [JsonPropertyName("approver_account")]
    public string? ApproverAccount { get; init; }

    [JsonPropertyName("reason")]
    public string? Reason { get; init; }
}

public sealed class CaIssuanceFailure
{
    [JsonPropertyName("code")]
    public required string Code { get; init; }

    [JsonPropertyName("message")]
    public required string Message { get; init; }

    [JsonPropertyName("retryable")]
    public required bool Retryable { get; init; }
}

public sealed class CaIssuedCertificate
{
    [JsonPropertyName("certificate")]
    public required string Certificate { get; init; }

    [JsonPropertyName("ca_key_id")]
    public required string CaKeyId { get; init; }

    [JsonPropertyName("serial")]
    public required string Serial { get; init; }

    [JsonPropertyName("key_id")]
    public required string KeyId { get; init; }

    [JsonPropertyName("principals")]
    public required IReadOnlyList<string> Principals { get; init; }

    [JsonPropertyName("valid_after")]
    public required DateTimeOffset ValidAfter { get; init; }

    [JsonPropertyName("valid_before")]
    public required DateTimeOffset ValidBefore { get; init; }

    [JsonPropertyName("fingerprint_sha256")]
    public required string FingerprintSha256 { get; init; }

    [JsonPropertyName("certificate_type")]
    public required string CertificateType { get; init; }

    [JsonPropertyName("certificate_purpose")]
    public string? CertificatePurpose { get; init; }

    [JsonPropertyName("break_glass_entitlement_id")]
    public string? BreakGlassEntitlementId { get; init; }

    [JsonPropertyName("issued_at")]
    public required DateTimeOffset IssuedAt { get; init; }
}

/// <summary>Contract status values and lifecycle helpers.</summary>
public static class CaRequestStatus
{
    public const string Pending = "PENDING";
    public const string Approved = "APPROVED";
    public const string Issued = "ISSUED";
    public const string Denied = "DENIED";
    public const string Expired = "EXPIRED";
    public const string Cancelled = "CANCELLED";
    public const string Failed = "FAILED";

    /// <summary>ISSUED/DENIED/EXPIRED/FAILED/CANCELLED end polling; APPROVED keeps polling.</summary>
    public static bool IsTerminal(string status) => status switch
    {
        Issued or Denied or Expired or Cancelled or Failed => true,
        _ => false,
    };
}

/// <summary>Response of one poll. <see cref="NotModified"/> means the server answered 304.</summary>
public sealed record CaPollResult(CaCertificateStatus? Status, string? ETag)
{
    public bool NotModified => Status == null;
}

public static class CaPolicy
{
    public const int DefaultTtlSeconds = 300;
    public const int MinTtlSeconds = 60;
    public const int MaxTtlSeconds = 3600;
    public const int MaxPrincipals = 16;
    public const int MaxPollWaitSeconds = 25;
    public const string UserCertificateType = "user";
    public const string StandardPurpose = "STANDARD";
    public const string BreakGlassCachePurpose = "BREAK_GLASS_CACHE";
    public const int BreakGlassDefaultTtlSeconds = 86400;
    public const int BreakGlassMinTtlSeconds = 300;
    public const int BreakGlassMaxTtlSeconds = 604800;

    /// <summary>TTL defaults to 300s and is clamped to the STANDARD contract window (60-3600s).</summary>
    public static int ClampTtl(int? requested) =>
        Math.Clamp(requested ?? DefaultTtlSeconds, MinTtlSeconds, MaxTtlSeconds);

    public static int ClampBreakGlassTtl(int? requested) =>
        Math.Clamp(requested ?? BreakGlassDefaultTtlSeconds, BreakGlassMinTtlSeconds, BreakGlassMaxTtlSeconds);
}
