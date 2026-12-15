using System.Text.Json.Serialization;

namespace BwSshAgent.Linux.Models;

public sealed class AuthChallenge
{
    [JsonPropertyName("prompt")]
    public string Prompt { get; init; } = "";

    [JsonPropertyName("echo")]
    public bool Echo { get; init; }
}

public sealed class AuthResult
{
    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    [JsonPropertyName("auth_id")]
    public string? AuthId { get; init; }

    [JsonPropertyName("challenge")]
    public AuthChallenge? Challenge { get; init; }

    [JsonPropertyName("auth_method")]
    public string? AuthMethod { get; init; }

    [JsonPropertyName("authenticated")]
    public bool Authenticated { get; init; }

    [JsonPropertyName("expires_at")]
    public DateTimeOffset? ExpiresAt { get; init; }
}

public sealed class AuthRespondParams
{
    [JsonPropertyName("auth_id")]
    public string AuthId { get; init; } = "";

    [JsonPropertyName("response")]
    public string Response { get; init; } = "";
}

public sealed class AuthCancelParams
{
    [JsonPropertyName("auth_id")]
    public string AuthId { get; init; } = "";
}

public sealed class AuthStatusResult
{
    [JsonPropertyName("uid")]
    public int Uid { get; init; }

    [JsonPropertyName("locked")]
    public bool Locked { get; init; }

    [JsonPropertyName("authenticated")]
    public bool Authenticated { get; init; }

    [JsonPropertyName("authenticated_at")]
    public DateTimeOffset? AuthenticatedAt { get; init; }

    [JsonPropertyName("suspended")]
    public bool Suspended { get; init; }

    [JsonPropertyName("reason")]
    public string? Reason { get; init; }

    [JsonPropertyName("auth_method")]
    public string? AuthMethod { get; init; }

    [JsonPropertyName("sessions")]
    public IReadOnlyList<SessionLockStatus> Sessions { get; init; } = [];
}

public sealed class SessionLockStatus
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    [JsonPropertyName("uid")]
    public int Uid { get; init; }

    [JsonPropertyName("locked")]
    public bool Locked { get; init; }

    [JsonPropertyName("idle")]
    public bool Idle { get; init; }

    [JsonPropertyName("updated_at")]
    public DateTimeOffset UpdatedAt { get; init; }
}
