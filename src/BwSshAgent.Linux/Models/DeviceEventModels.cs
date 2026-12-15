using System.Text.Json.Serialization;

namespace BwSshAgent.Linux.Models;

public sealed class DeviceLifecycleEvent
{
    [JsonPropertyName("SchemaVersion")]
    public string SchemaVersion { get; init; } = "";

    [JsonPropertyName("EventID")]
    public string EventId { get; init; } = "";

    [JsonPropertyName("DeviceUUID")]
    public string DeviceUuid { get; init; } = "";

    [JsonPropertyName("SubjectUUID")]
    public string SubjectUuid { get; init; } = "";

    [JsonPropertyName("EventType")]
    public string EventType { get; init; } = "";

    [JsonPropertyName("Actor")]
    public string Actor { get; init; } = "";

    [JsonPropertyName("Reason")]
    public string Reason { get; init; } = "";

    [JsonPropertyName("EventTime")]
    public DateTimeOffset EventTime { get; init; }

    [JsonPropertyName("RecordedAt")]
    public DateTimeOffset RecordedAt { get; init; }

    [JsonPropertyName("RequestID")]
    public string? RequestId { get; init; }

    [JsonPropertyName("Details")]
    public DeviceLifecycleEventDetails? Details { get; init; }
}

public sealed class DeviceLifecycleEventDetails
{
    [JsonPropertyName("client_type")]
    public string? ClientType { get; init; }

    [JsonPropertyName("platform")]
    public string? Platform { get; init; }

    [JsonPropertyName("hostname")]
    public string? Hostname { get; init; }

    [JsonPropertyName("approval_capable")]
    public bool? ApprovalCapable { get; init; }

    [JsonPropertyName("approver_token_ttl_seconds")]
    public int? ApproverTokenTtlSeconds { get; init; }

    [JsonPropertyName("last_seen_at")]
    public DateTimeOffset? LastSeenAt { get; init; }

    [JsonPropertyName("last_approval_at")]
    public DateTimeOffset? LastApprovalAt { get; init; }

    [JsonPropertyName("approval_revoked_at")]
    public DateTimeOffset? ApprovalRevokedAt { get; init; }

    [JsonPropertyName("revocation_reason")]
    public string? RevocationReason { get; init; }

    [JsonPropertyName("revoked_by")]
    public string? RevokedBy { get; init; }
}

public sealed class DeviceLifecycleEventList
{
    [JsonPropertyName("items")]
    public IReadOnlyList<DeviceLifecycleEvent> Items { get; init; } = [];

    [JsonPropertyName("next_cursor")]
    public string? NextCursor { get; init; }

    [JsonPropertyName("server_time")]
    public DateTimeOffset ServerTime { get; init; }
}

public sealed class DeviceEventsParams
{
    [JsonPropertyName("cursor")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Cursor { get; init; }

    [JsonPropertyName("limit")]
    public int Limit { get; init; } = 50;
}
