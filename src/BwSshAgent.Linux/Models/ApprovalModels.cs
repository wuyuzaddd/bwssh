using System.Text.Json.Serialization;

namespace BwSshAgent.Linux.Models;

public sealed class ApprovalSubjectRef
{
    [JsonPropertyName("subject_uuid")]
    public string SubjectUuid { get; init; } = "";

    [JsonPropertyName("subject_account")]
    public string SubjectAccount { get; init; } = "";

    [JsonPropertyName("subject_type")]
    public string SubjectType { get; init; } = "";

    [JsonPropertyName("display_name")]
    public string? DisplayName { get; init; }

    [JsonPropertyName("owner_subject_uuid")]
    public string? OwnerSubjectUuid { get; init; }
}

public sealed class ApprovalDeviceRef
{
    [JsonPropertyName("device_uuid")]
    public string DeviceUuid { get; init; } = "";

    [JsonPropertyName("hostname")]
    public string Hostname { get; init; } = "";

    [JsonPropertyName("ip")]
    public string Ip { get; init; } = "";

    [JsonPropertyName("platform")]
    public string? Platform { get; init; }

    [JsonPropertyName("client_type")]
    public string? ClientType { get; init; }

    [JsonPropertyName("approval_capable")]
    public bool? ApprovalCapable { get; init; }
}

public sealed class ApprovalRiskAssessment
{
    [JsonPropertyName("level")]
    public string Level { get; init; } = "";

    [JsonPropertyName("flags")]
    public IReadOnlyList<string> Flags { get; init; } = [];
}

public sealed class ApprovalPublicKeySummary
{
    [JsonPropertyName("algorithm")]
    public string Algorithm { get; init; } = "";

    [JsonPropertyName("fingerprint_sha256")]
    public string FingerprintSha256 { get; init; } = "";

    [JsonPropertyName("comment")]
    public string? Comment { get; init; }
}

public sealed class RememberedAuthorizationHint
{
    [JsonPropertyName("matched")]
    public bool Matched { get; init; }

    [JsonPropertyName("scope")]
    public string? Scope { get; init; }
}

public sealed class RememberedAuthorizationChoice
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; init; }

    [JsonPropertyName("scope")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Scope { get; init; }

    [JsonPropertyName("ttl_seconds")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public int TtlSeconds { get; init; }
}

public sealed class ApprovalRoutingView
{
    [JsonPropertyName("approver_device_uuid")]
    public string? ApproverDeviceUuid { get; init; }

    [JsonPropertyName("approval_fallback_at")]
    public DateTimeOffset? ApprovalFallbackAt { get; init; }

    [JsonPropertyName("has_designated_approver_device")]
    public bool HasDesignatedApproverDevice { get; init; }

    [JsonPropertyName("designated_device_is_local")]
    public bool DesignatedDeviceIsLocal { get; init; }

    [JsonPropertyName("fallback_phase")]
    public string FallbackPhase { get; init; } = "";

    [JsonPropertyName("fallback_remaining_seconds")]
    public int FallbackRemainingSeconds { get; init; }

    [JsonPropertyName("approver_device_text")]
    public string ApproverDeviceText { get; init; } = "";

    [JsonPropertyName("fallback_text")]
    public string FallbackText { get; init; } = "";
}

public class ApprovalItem
{
    [JsonPropertyName("request_id")]
    public string RequestId { get; init; } = "";

    [JsonPropertyName("revision")]
    public int Revision { get; init; }

    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    [JsonPropertyName("created_at")]
    public DateTimeOffset CreatedAt { get; init; }

    [JsonPropertyName("expires_at")]
    public DateTimeOffset ExpiresAt { get; init; }

    [JsonPropertyName("requested_ttl_seconds")]
    public int RequestedTtlSeconds { get; init; }

    [JsonPropertyName("effective_ttl_seconds")]
    public int? EffectiveTtlSeconds { get; init; }

    [JsonPropertyName("certificate_purpose")]
    public string CertificatePurpose { get; init; } = "";

    [JsonPropertyName("connection_mode")]
    public string ConnectionMode { get; init; } = "";

    [JsonPropertyName("subject")]
    public ApprovalSubjectRef Subject { get; init; } = new();

    [JsonPropertyName("approver_device_uuid")]
    public string? ApproverDeviceUuid { get; init; }

    [JsonPropertyName("approval_fallback_at")]
    public DateTimeOffset? ApprovalFallbackAt { get; init; }

    [JsonPropertyName("initiator")]
    public ApprovalDeviceRef Initiator { get; init; } = new();

    [JsonPropertyName("target")]
    public ApprovalDeviceRef Target { get; init; } = new();

    [JsonPropertyName("transport_hop")]
    public ApprovalDeviceRef? TransportHop { get; init; }

    [JsonPropertyName("initiator_account")]
    public string? InitiatorAccount { get; init; }

    [JsonPropertyName("app_context")]
    public string AppContext { get; init; } = "";

    [JsonPropertyName("app_context_source")]
    public string AppContextSource { get; init; } = "";

    [JsonPropertyName("principals")]
    public IReadOnlyList<string> Principals { get; init; } = [];

    [JsonPropertyName("public_key")]
    public ApprovalPublicKeySummary PublicKey { get; init; } = new();

    [JsonPropertyName("risk")]
    public ApprovalRiskAssessment Risk { get; init; } = new();

    [JsonPropertyName("attestation_verified")]
    public bool AttestationVerified { get; init; }

    [JsonPropertyName("policy_id")]
    public string? PolicyId { get; init; }

    [JsonPropertyName("policy_reasons")]
    public IReadOnlyList<string> PolicyReasons { get; init; } = [];

    [JsonPropertyName("remembered_authorization")]
    public RememberedAuthorizationHint? RememberedAuthorization { get; init; }

    [JsonPropertyName("routing")]
    public ApprovalRoutingView Routing { get; init; } = new();
}

public sealed class ApprovalPendingResult
{
    [JsonPropertyName("items")]
    public IReadOnlyList<ApprovalItem> Items { get; init; } = [];

    [JsonPropertyName("next_cursor")]
    public string? NextCursor { get; init; }

    [JsonPropertyName("server_time")]
    public DateTimeOffset ServerTime { get; init; }

    [JsonPropertyName("poll_after_seconds")]
    public int PollAfterSeconds { get; init; }

    [JsonPropertyName("server_aligned_now")]
    public DateTimeOffset ServerAlignedNow { get; init; }
}

public sealed class ApprovalDetailResult : ApprovalItem
{
    [JsonPropertyName("server_time")]
    public DateTimeOffset ServerTime { get; init; }

    [JsonPropertyName("server_aligned_now")]
    public DateTimeOffset ServerAlignedNow { get; init; }
}

public sealed class ApprovalDecisionResponse
{
    [JsonPropertyName("request_id")]
    public string RequestId { get; init; } = "";

    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    [JsonPropertyName("revision")]
    public int Revision { get; init; }

    [JsonPropertyName("decided_at")]
    public DateTimeOffset DecidedAt { get; init; }

    [JsonPropertyName("decided_by")]
    public string? DecidedBy { get; init; }

    [JsonPropertyName("certificate_ready")]
    public bool CertificateReady { get; init; }

    [JsonPropertyName("poll_after_seconds")]
    public int PollAfterSeconds { get; init; }
}

public sealed class ApprovalPendingParams
{
    [JsonPropertyName("limit")]
    public int Limit { get; init; } = 50;

    [JsonPropertyName("cursor")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Cursor { get; init; }

    [JsonPropertyName("target_uuid")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TargetUuid { get; init; }

    [JsonPropertyName("app_context")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AppContext { get; init; }

    [JsonPropertyName("connection_mode")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ConnectionMode { get; init; }

    [JsonPropertyName("risk_level")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RiskLevel { get; init; }
}

public sealed class ApprovalDetailParams
{
    [JsonPropertyName("request_id")]
    public string RequestId { get; init; } = "";
}

public sealed class ApprovalDecisionParams
{
    [JsonPropertyName("request_id")]
    public string RequestId { get; init; } = "";

    [JsonPropertyName("decision")]
    public string Decision { get; init; } = "";

    [JsonPropertyName("expected_revision")]
    public int ExpectedRevision { get; init; }

    [JsonPropertyName("reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Reason { get; init; }

    [JsonPropertyName("remembered_authorization")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public RememberedAuthorizationChoice? RememberedAuthorization { get; init; }

    [JsonPropertyName("idempotency_key")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? IdempotencyKey { get; init; }
}
