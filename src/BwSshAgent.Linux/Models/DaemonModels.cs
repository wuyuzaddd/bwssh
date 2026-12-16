using System.Text.Json.Serialization;

namespace BwSshAgent.Linux.Models;

/// <summary>Result of daemon.status (read-only, non-secret metadata).</summary>
public sealed class DaemonStatus
{
    [JsonPropertyName("pid")]
    public int Pid { get; init; }

    [JsonPropertyName("uid")]
    public int Uid { get; init; }

    [JsonPropertyName("version")]
    public string Version { get; init; } = "";

    [JsonPropertyName("contract_version")]
    public string ContractVersion { get; init; } = "";

    [JsonPropertyName("socket")]
    public string Socket { get; init; } = "";

    [JsonPropertyName("config_path")]
    public string ConfigPath { get; init; } = "";

    [JsonPropertyName("state_dir")]
    public string StateDir { get; init; } = "";

    [JsonPropertyName("audit_dir")]
    public string AuditDir { get; init; } = "";

    [JsonPropertyName("started_at")]
    public DateTimeOffset StartedAt { get; init; }
}

/// <summary>Result of trust.status.</summary>
public sealed class TrustStatusResult
{
    [JsonPropertyName("available")]
    public bool Available { get; init; }

    [JsonPropertyName("status_file")]
    public string StatusFile { get; init; } = "";

    [JsonPropertyName("reason")]
    public string? Reason { get; init; }

    [JsonPropertyName("status")]
    public TrustStatus? Status { get; init; }
}

public sealed class TrustStatus
{
    [JsonPropertyName("schema_version")]
    public string SchemaVersion { get; init; } = "";

    [JsonPropertyName("synced_at")]
    public DateTimeOffset SyncedAt { get; init; }

    [JsonPropertyName("result")]
    public string Result { get; init; } = "";

    [JsonPropertyName("error")]
    public string? Error { get; init; }

    [JsonPropertyName("bundle_version")]
    public int BundleVersion { get; init; }

    [JsonPropertyName("bundle_etag")]
    public string BundleEtag { get; init; } = "";

    [JsonPropertyName("key_fingerprints")]
    public IReadOnlyList<TrustKeyFingerprint> KeyFingerprints { get; init; } = [];

    [JsonPropertyName("krl_version")]
    public int KrlVersion { get; init; }

    [JsonPropertyName("krl_etag")]
    public string KrlEtag { get; init; } = "";
}

public sealed class TrustKeyFingerprint
{
    [JsonPropertyName("key_id")]
    public string KeyId { get; init; } = "";

    [JsonPropertyName("fingerprint_sha256")]
    public string FingerprintSha256 { get; init; } = "";
}

/// <summary>Result of device.status: contract DeviceStatus plus server-threshold assessments.</summary>
public sealed class DeviceStatus
{
    [JsonPropertyName("device_uuid")]
    public string DeviceUuid { get; init; } = "";

    [JsonPropertyName("subject_uuid")]
    public string SubjectUuid { get; init; } = "";

    [JsonPropertyName("subject_account")]
    public string? SubjectAccount { get; init; }

    [JsonPropertyName("client_type")]
    public string ClientType { get; init; } = "";

    [JsonPropertyName("platform")]
    public string Platform { get; init; } = "";

    [JsonPropertyName("hostname")]
    public string Hostname { get; init; } = "";

    [JsonPropertyName("approval_capable")]
    public bool ApprovalCapable { get; init; }

    [JsonPropertyName("approval_revoked_at")]
    public DateTimeOffset? ApprovalRevokedAt { get; init; }

    [JsonPropertyName("last_seen_at")]
    public DateTimeOffset? LastSeenAt { get; init; }

    [JsonPropertyName("last_approval_at")]
    public DateTimeOffset? LastApprovalAt { get; init; }

    [JsonPropertyName("revoked_at")]
    public DateTimeOffset? RevokedAt { get; init; }

    [JsonPropertyName("revocation_reason")]
    public string? RevocationReason { get; init; }

    [JsonPropertyName("revision")]
    public int Revision { get; init; }

    [JsonPropertyName("created_at")]
    public DateTimeOffset CreatedAt { get; init; }

    [JsonPropertyName("updated_at")]
    public DateTimeOffset UpdatedAt { get; init; }

    [JsonPropertyName("approval_idle_revoke_after_seconds")]
    public int ApprovalIdleRevokeAfterSeconds { get; init; }

    [JsonPropertyName("heartbeat_idle_revoke_after_seconds")]
    public int HeartbeatIdleRevokeAfterSeconds { get; init; }

    [JsonPropertyName("evaluated_at")]
    public DateTimeOffset EvaluatedAt { get; init; }

    [JsonPropertyName("revoked")]
    public bool Revoked { get; init; }

    [JsonPropertyName("approval_revoked")]
    public bool ApprovalRevoked { get; init; }

    [JsonPropertyName("approval_idle")]
    public ThresholdAssessment? ApprovalIdle { get; init; }

    [JsonPropertyName("activity_idle")]
    public ThresholdAssessment? ActivityIdle { get; init; }

    [JsonPropertyName("approval_enabled")]
    public bool? ApprovalEnabled { get; init; }

    [JsonPropertyName("reassign_approval_device")]
    public bool ReassignApprovalDevice { get; init; }

    [JsonPropertyName("approval_disabled_reason")]
    public string? ApprovalDisabledReason { get; init; }
}

public sealed class ThresholdAssessment
{
    [JsonPropertyName("threshold_seconds")]
    public int ThresholdSeconds { get; init; }

    [JsonPropertyName("baseline")]
    public DateTimeOffset Baseline { get; init; }

    [JsonPropertyName("last_observed_at")]
    public DateTimeOffset? LastObservedAt { get; init; }

    [JsonPropertyName("deadline")]
    public DateTimeOffset Deadline { get; init; }

    [JsonPropertyName("used_created_at_fallback")]
    public bool UsedCreatedAtFallback { get; init; }

    [JsonPropertyName("last_observed_at_unknown")]
    public bool LastObservedAtUnknown { get; init; }

    [JsonPropertyName("elapsed_seconds")]
    public long ElapsedSeconds { get; init; }

    [JsonPropertyName("remaining_seconds")]
    public long RemainingSeconds { get; init; }

    [JsonPropertyName("level")]
    public string Level { get; init; } = "";

    [JsonPropertyName("expired")]
    public bool Expired { get; init; }

    [JsonPropertyName("approaching")]
    public bool Approaching { get; init; }
}
