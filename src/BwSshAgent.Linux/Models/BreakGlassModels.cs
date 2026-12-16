using System.Text.Json.Serialization;

namespace BwSshAgent.Linux.Models;

/// <summary>Non-secret cached BreakGlass entitlement snapshot from the daemon.</summary>
public sealed class BreakGlassEntitlementView
{
    [JsonPropertyName("entitlement_id")]
    public string EntitlementId { get; init; } = "";

    [JsonPropertyName("subject_uuid")]
    public string SubjectUuid { get; init; } = "";

    [JsonPropertyName("not_before")]
    public DateTimeOffset NotBefore { get; init; }

    [JsonPropertyName("not_after")]
    public DateTimeOffset NotAfter { get; init; }

    [JsonPropertyName("ttl_seconds")]
    public int TtlSeconds { get; init; }

    [JsonPropertyName("target_uuids")]
    public IReadOnlyList<string> TargetUuids { get; init; } = [];

    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    [JsonPropertyName("last_refreshed_at")]
    public DateTimeOffset? LastRefreshedAt { get; init; }

    [JsonPropertyName("source")]
    public string? Source { get; init; }

    [JsonPropertyName("enabled")]
    public bool Enabled { get; init; }
}

/// <summary>
/// Result of breakglass.status, request, renew, reauth and clear. Contains only
/// non-secret metadata; never private keys, tokens or certificate material.
/// </summary>
public sealed class BreakGlassStatusResult
{
    [JsonPropertyName("initialized")]
    public bool Initialized { get; init; }

    [JsonPropertyName("cached")]
    public bool Cached { get; init; }

    [JsonPropertyName("entitlement")]
    public BreakGlassEntitlementView? Entitlement { get; init; }

    [JsonPropertyName("target_uuid")]
    public string? TargetUuid { get; init; }

    [JsonPropertyName("target_hostname")]
    public string? TargetHostname { get; init; }

    [JsonPropertyName("target_ip")]
    public string? TargetIp { get; init; }

    [JsonPropertyName("principal")]
    public string? Principal { get; init; }

    [JsonPropertyName("request_id")]
    public string? RequestId { get; init; }

    [JsonPropertyName("serial")]
    public string? Serial { get; init; }

    [JsonPropertyName("public_key_fingerprint_sha256")]
    public string? PublicKeyFingerprintSha256 { get; init; }

    [JsonPropertyName("valid_after")]
    public DateTimeOffset? ValidAfter { get; init; }

    [JsonPropertyName("valid_before")]
    public DateTimeOffset? ValidBefore { get; init; }

    [JsonPropertyName("issued_at")]
    public DateTimeOffset? IssuedAt { get; init; }

    [JsonPropertyName("last_renewed_at")]
    public DateTimeOffset? LastRenewedAt { get; init; }

    [JsonPropertyName("next_renewal_at")]
    public DateTimeOffset? NextRenewalAt { get; init; }

    [JsonPropertyName("last_reauth_at")]
    public DateTimeOffset? LastReauthAt { get; init; }

    [JsonPropertyName("reauth_required")]
    public bool ReauthRequired { get; init; }

    [JsonPropertyName("last_error")]
    public string? LastError { get; init; }

    [JsonPropertyName("now")]
    public DateTimeOffset Now { get; init; }
}

public sealed class BreakGlassStatusParams
{
}

public sealed class BreakGlassRequestParams
{
    [JsonPropertyName("entitlement_id")]
    public string EntitlementId { get; init; } = "";

    [JsonPropertyName("target_uuid")]
    public string TargetUuid { get; init; } = "";

    [JsonPropertyName("target_hostname")]
    public string TargetHostname { get; init; } = "";

    [JsonPropertyName("target_ip")]
    public string TargetIp { get; init; } = "";

    [JsonPropertyName("principal")]
    public string Principal { get; init; } = "";

    [JsonPropertyName("ttl_seconds")]
    public int TtlSeconds { get; init; }

    [JsonPropertyName("confirmed")]
    public bool Confirmed { get; init; }
}

public sealed class BreakGlassRenewParams
{
    [JsonPropertyName("confirmed")]
    public bool Confirmed { get; init; }
}

public sealed class BreakGlassReauthParams
{
}

public sealed class BreakGlassActivateParams
{
    [JsonPropertyName("reason")]
    public string Reason { get; init; } = "";

    [JsonPropertyName("confirmed")]
    public bool Confirmed { get; init; }
}

public sealed class BreakGlassActivationResultParams
{
    [JsonPropertyName("activation_id")]
    public string ActivationId { get; init; } = "";
}

public sealed class BreakGlassClearParams
{
}

/// <summary>
/// Result of breakglass.activate (start) and breakglass.activation_result.
/// Never contains private keys, tokens or certificate PEM/OpenSSH lines.
/// </summary>
public sealed class BreakGlassActivationResult
{
    [JsonPropertyName("activation_id")]
    public string ActivationId { get; init; } = "";

    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    [JsonPropertyName("error")]
    public string? Error { get; init; }

    [JsonPropertyName("auth_id")]
    public string? AuthId { get; init; }

    [JsonPropertyName("challenge")]
    public AuthChallenge? Challenge { get; init; }

    [JsonPropertyName("auth_method")]
    public string? AuthMethod { get; init; }

    [JsonPropertyName("agent_socket")]
    public string? AgentSocket { get; init; }

    [JsonPropertyName("certificate_file")]
    public string? CertificateFile { get; init; }

    [JsonPropertyName("certificate_serial")]
    public string? CertificateSerial { get; init; }

    [JsonPropertyName("valid_after")]
    public DateTimeOffset? ValidAfter { get; init; }

    [JsonPropertyName("valid_before")]
    public DateTimeOffset? ValidBefore { get; init; }

    [JsonPropertyName("public_key_fingerprint_sha256")]
    public string? PublicKeyFingerprintSha256 { get; init; }
}
