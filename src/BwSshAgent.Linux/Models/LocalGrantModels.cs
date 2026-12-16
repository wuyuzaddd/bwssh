using System.Text.Json.Serialization;

namespace BwSshAgent.Linux.Models;

public sealed class LocalGrantStatus
{
    [JsonPropertyName("auto_sign_enabled")]
    public bool AutoSignEnabled { get; init; }

    [JsonPropertyName("requires_reauth")]
    public bool RequiresReauth { get; init; }

    [JsonPropertyName("reauthenticated")]
    public bool Reauthenticated { get; init; }

    [JsonPropertyName("ttl_minutes")]
    public int TtlMinutes { get; init; }

    [JsonPropertyName("default_ttl_minutes")]
    public int DefaultTtlMinutes { get; init; }

    [JsonPropertyName("min_ttl_minutes")]
    public int MinTtlMinutes { get; init; }

    [JsonPropertyName("max_ttl_minutes")]
    public int MaxTtlMinutes { get; init; }

    [JsonPropertyName("active_grant_count")]
    public int ActiveGrantCount { get; init; }

    [JsonPropertyName("reauthenticated_at")]
    public DateTimeOffset? ReauthenticatedAt { get; init; }

    [JsonPropertyName("last_reauth_purpose")]
    public string? LastReauthPurpose { get; init; }

    [JsonPropertyName("last_clear_reason")]
    public string? LastClearReason { get; init; }

    [JsonPropertyName("last_clear_at")]
    public DateTimeOffset? LastClearAt { get; init; }

    [JsonPropertyName("store_path")]
    public string? StorePath { get; init; }
}

/// <summary>Non-secret LocalGrant metadata. Signature material is never in RPC results.</summary>
public sealed class LocalGrantView
{
    [JsonPropertyName("grant_id")]
    public string GrantId { get; init; } = "";

    [JsonPropertyName("device_uuid")]
    public string DeviceUuid { get; init; } = "";

    [JsonPropertyName("process_identity")]
    public string ProcessIdentity { get; init; } = "";

    [JsonPropertyName("target_uuid")]
    public string TargetUuid { get; init; } = "";

    [JsonPropertyName("principal")]
    public string Principal { get; init; } = "";

    [JsonPropertyName("public_key_fingerprint_sha256")]
    public string PublicKeyFingerprintSha256 { get; init; } = "";

    [JsonPropertyName("issued_at")]
    public DateTimeOffset IssuedAt { get; init; }

    [JsonPropertyName("expires_at")]
    public DateTimeOffset ExpiresAt { get; init; }

    [JsonPropertyName("signature_key_id")]
    public string? SignatureKeyId { get; init; }
}

public sealed class LocalGrantStatusResult
{
    [JsonPropertyName("status")]
    public LocalGrantStatus Status { get; init; } = new();

    [JsonPropertyName("grant")]
    public LocalGrantView? Grant { get; init; }

    [JsonPropertyName("now")]
    public DateTimeOffset Now { get; init; }
}

public sealed class LocalGrantListResult
{
    [JsonPropertyName("grants")]
    public IReadOnlyList<LocalGrantView> Grants { get; init; } = [];

    [JsonPropertyName("count")]
    public int Count { get; init; }

    [JsonPropertyName("now")]
    public DateTimeOffset Now { get; init; }
}

public sealed class LocalGrantEnableResult
{
    [JsonPropertyName("status")]
    public LocalGrantStatus Status { get; init; } = new();

    [JsonPropertyName("reauthenticated_at")]
    public DateTimeOffset ReauthenticatedAt { get; init; }
}

public sealed class LocalGrantReauthResult
{
    [JsonPropertyName("status")]
    public LocalGrantStatus Status { get; init; } = new();

    [JsonPropertyName("purpose")]
    public string Purpose { get; init; } = "";

    [JsonPropertyName("reauthenticated_at")]
    public DateTimeOffset? ReauthenticatedAt { get; init; }
}

public sealed class LocalGrantClearResult
{
    [JsonPropertyName("status")]
    public LocalGrantStatus Status { get; init; } = new();

    [JsonPropertyName("cleared_grants")]
    public int ClearedGrants { get; init; }

    [JsonPropertyName("now")]
    public DateTimeOffset Now { get; init; }
}

public sealed class LocalGrantGetParams
{
    [JsonPropertyName("grant_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? GrantId { get; init; }
}

public sealed class LocalGrantEnableParams
{
    [JsonPropertyName("confirmed")]
    public bool Confirmed { get; init; }

    [JsonPropertyName("ttl_minutes")]
    public int TtlMinutes { get; init; }
}

public sealed class LocalGrantReauthParams
{
    [JsonPropertyName("purpose")]
    public string Purpose { get; init; } = "manual";
}

public sealed class LocalGrantClearParams
{
    [JsonPropertyName("disable_auto_sign")]
    public bool DisableAutoSign { get; init; }
}
