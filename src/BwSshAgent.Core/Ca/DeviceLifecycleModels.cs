using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

/// <summary>Contract v1.4.0 DeviceStatus returned by GET /v1/devices/{device_uuid}.</summary>
public sealed record CaDeviceStatus
{
    [JsonPropertyName("device_uuid")]
    public required string DeviceUuid { get; init; }

    [JsonPropertyName("subject_uuid")]
    public required string SubjectUuid { get; init; }

    [JsonPropertyName("subject_account")]
    public string? SubjectAccount { get; init; }

    [JsonPropertyName("client_type")]
    public required string ClientType { get; init; }

    [JsonPropertyName("platform")]
    public required string Platform { get; init; }

    [JsonPropertyName("hostname")]
    public required string Hostname { get; init; }

    [JsonPropertyName("approval_capable")]
    public required bool ApprovalCapable { get; init; }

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
    public required long Revision { get; init; }

    [JsonPropertyName("created_at")]
    public required DateTimeOffset CreatedAt { get; init; }

    [JsonPropertyName("updated_at")]
    public required DateTimeOffset UpdatedAt { get; init; }

    [JsonPropertyName("approval_idle_revoke_after_seconds")]
    public required long ApprovalIdleRevokeAfterSeconds { get; init; }

    [JsonPropertyName("heartbeat_idle_revoke_after_seconds")]
    public required long HeartbeatIdleRevokeAfterSeconds { get; init; }

    [JsonIgnore]
    public TimeSpan ApprovalIdleThreshold => TimeSpan.FromSeconds(ApprovalIdleRevokeAfterSeconds);

    [JsonIgnore]
    public TimeSpan ActivityIdleThreshold => TimeSpan.FromSeconds(HeartbeatIdleRevokeAfterSeconds);
}

/// <summary>Contract v1.4.0 DeviceLifecycleEvent (separate stream from certificate AuditEvent).</summary>
public sealed record CaDeviceLifecycleEvent
{
    [JsonPropertyName("SchemaVersion")]
    public required string SchemaVersion { get; init; }

    [JsonPropertyName("EventID")]
    public required string EventId { get; init; }

    [JsonPropertyName("DeviceUUID")]
    public required string DeviceUuid { get; init; }

    [JsonPropertyName("SubjectUUID")]
    public required string SubjectUuid { get; init; }

    [JsonPropertyName("EventType")]
    public required string EventType { get; init; }

    [JsonPropertyName("Actor")]
    public required string Actor { get; init; }

    [JsonPropertyName("Reason")]
    public required string Reason { get; init; }

    [JsonPropertyName("EventTime")]
    public required DateTimeOffset EventTime { get; init; }

    [JsonPropertyName("RecordedAt")]
    public required DateTimeOffset RecordedAt { get; init; }

    [JsonPropertyName("RequestID")]
    public string? RequestId { get; init; }

    [JsonPropertyName("Details")]
    public CaDeviceLifecycleEventDetails? Details { get; init; }
}

/// <summary>Strict optional details object from the DeviceLifecycleEvent schema.</summary>
public sealed record CaDeviceLifecycleEventDetails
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
    public long? ApproverTokenTtlSeconds { get; init; }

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

/// <summary>Response envelope for GET /v1/devices/{device_uuid}/events (newest first).</summary>
public sealed record CaDeviceLifecycleEventPage
{
    [JsonPropertyName("items")]
    public required IReadOnlyList<CaDeviceLifecycleEvent> Items { get; init; }

    [JsonPropertyName("next_cursor")]
    public string? NextCursor { get; init; }

    [JsonPropertyName("server_time")]
    public required DateTimeOffset ServerTime { get; init; }
}

internal static class CaDeviceLifecycleJson
{
    public static readonly System.Text.Json.JsonSerializerOptions Options = new(CaJson.Options)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };
}

internal static class CaDeviceLifecycleValidation
{
    public const long MaxIdleSeconds = 315_537_897_599;
    public const int MaxPageItems = 200;
    public const int MinLimit = 1;
    public const int MaxLimit = 200;

    public static void ValidateStatus(CaDeviceStatus? status)
    {
        if (status is null)
        {
            throw new CaProtocolException("CA returned an empty device status.");
        }
        RequireUuid(status.DeviceUuid, "device_uuid");
        RequireUuid(status.SubjectUuid, "subject_uuid");
        if (status.SubjectAccount is { Length: > 256 })
        {
            throw new CaProtocolException("Device status subject_account is too long.");
        }
        if (status.ClientType is not ("WINDOWS_GUI" or "LINUX_GUI" or "LINUX_HEADLESS" or "ANDROID_GUI"))
        {
            throw new CaProtocolException("Device status client_type is invalid.");
        }
        if (status.Platform is not ("LINUX" or "WINDOWS" or "MACOS" or "OTHER"))
        {
            throw new CaProtocolException("Device status platform is invalid.");
        }
        if (!CaHostname.IsValid(status.Hostname))
        {
            throw new CaProtocolException("Device status hostname is invalid.");
        }
        RequireTimestamp(status.CreatedAt, "created_at");
        RequireTimestamp(status.UpdatedAt, "updated_at");
        RequireOptionalTimestamp(status.ApprovalRevokedAt, "approval_revoked_at");
        RequireOptionalTimestamp(status.LastSeenAt, "last_seen_at");
        RequireOptionalTimestamp(status.LastApprovalAt, "last_approval_at");
        RequireOptionalTimestamp(status.RevokedAt, "revoked_at");
        if (status.RevocationReason is { Length: > 1024 })
        {
            throw new CaProtocolException("Device status revocation_reason is too long.");
        }
        if (status.Revision < 0)
        {
            throw new CaProtocolException("Device status revision is negative.");
        }
        if (status.ApprovalIdleRevokeAfterSeconds is < 0 or > MaxIdleSeconds ||
            status.HeartbeatIdleRevokeAfterSeconds is < 0 or > MaxIdleSeconds)
        {
            throw new CaProtocolException("Device status idle revoke thresholds are invalid.");
        }
    }

    public static void ValidateEventPage(CaDeviceLifecycleEventPage? page, string expectedDeviceUuid)
    {
        if (page is null)
        {
            throw new CaProtocolException("CA returned an empty device lifecycle event list.");
        }
        if (page.Items is null || page.Items.Count > MaxPageItems)
        {
            throw new CaProtocolException("Device lifecycle event list has an invalid item count.");
        }
        if (page.NextCursor is { Length: > 512 })
        {
            throw new CaProtocolException("Device lifecycle event list next_cursor is too long.");
        }
        RequireTimestamp(page.ServerTime, "server_time");
        foreach (var item in page.Items)
        {
            ValidateEvent(item, expectedDeviceUuid);
        }
    }

    public static void ValidateEvent(CaDeviceLifecycleEvent? evt, string expectedDeviceUuid)
    {
        if (evt is null)
        {
            throw new CaProtocolException("Device lifecycle event is null.");
        }
        if (evt.SchemaVersion != "1.0")
        {
            throw new CaProtocolException("Device lifecycle event SchemaVersion is not 1.0.");
        }
        RequireUuid(evt.EventId, "EventID");
        RequireUuid(evt.DeviceUuid, "DeviceUUID");
        RequireUuid(evt.SubjectUuid, "SubjectUUID");
        if (!string.Equals(evt.DeviceUuid, expectedDeviceUuid, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaProtocolException("Device lifecycle event DeviceUUID does not match the requested device.");
        }
        if (evt.EventType is not ("DEVICE_ENROLLED" or "DEVICE_REVOKED" or "APPROVAL_CAPABILITY_REVOKED"))
        {
            throw new CaProtocolException("Device lifecycle event EventType is invalid.");
        }
        RequireSafeText(evt.Actor, 256, "Actor");
        RequireSafeText(evt.Reason, 1024, "Reason");
        RequireTimestamp(evt.EventTime, "EventTime");
        RequireTimestamp(evt.RecordedAt, "RecordedAt");
        if (evt.RequestId is not null)
        {
            RequireUuid(evt.RequestId, "RequestID");
        }
        if (evt.Details is { } details)
        {
            ValidateDetails(details);
        }
    }

    private static void ValidateDetails(CaDeviceLifecycleEventDetails details)
    {
        if (details.ClientType is not null &&
            details.ClientType is not ("WINDOWS_GUI" or "LINUX_GUI" or "LINUX_HEADLESS" or "ANDROID_GUI"))
        {
            throw new CaProtocolException("Device lifecycle event details.client_type is invalid.");
        }
        if (details.Platform is not null &&
            details.Platform is not ("LINUX" or "WINDOWS" or "MACOS" or "OTHER"))
        {
            throw new CaProtocolException("Device lifecycle event details.platform is invalid.");
        }
        if (details.Hostname is not null && !CaHostname.IsValid(details.Hostname))
        {
            throw new CaProtocolException("Device lifecycle event details.hostname is invalid.");
        }
        if (details.ApproverTokenTtlSeconds is { } ttl && ttl is < 0 or > 604800)
        {
            throw new CaProtocolException("Device lifecycle event details.approver_token_ttl_seconds is invalid.");
        }
        RequireOptionalTimestamp(details.LastSeenAt, "Details.last_seen_at");
        RequireOptionalTimestamp(details.LastApprovalAt, "Details.last_approval_at");
        RequireOptionalTimestamp(details.ApprovalRevokedAt, "Details.approval_revoked_at");
        if (details.RevocationReason is { Length: > 1024 })
        {
            throw new CaProtocolException("Device lifecycle event details.revocation_reason is too long.");
        }
        if (details.RevokedBy is { Length: > 256 })
        {
            throw new CaProtocolException("Device lifecycle event details.revoked_by is too long.");
        }
    }

    public static void RequireUuid(string? value, string field)
    {
        if (string.IsNullOrEmpty(value) || !Guid.TryParseExact(value, "D", out _))
        {
            throw new CaProtocolException($"{field} is not a canonical UUID.");
        }
    }

    private static void RequireTimestamp(DateTimeOffset value, string field)
    {
        if (value == default)
        {
            throw new CaProtocolException($"{field} is missing.");
        }
    }

    private static void RequireOptionalTimestamp(DateTimeOffset? value, string field)
    {
        if (value is { } timestamp && timestamp == default)
        {
            throw new CaProtocolException($"{field} is invalid.");
        }
    }

    private static void RequireSafeText(string? value, int maxLength, string field)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength ||
            value.IndexOfAny(['\0', '\r', '\n']) >= 0)
        {
            throw new CaProtocolException($"Device lifecycle event {field} is invalid.");
        }
    }
}

public sealed class CaDeviceLifecycleException(string message, Exception? inner = null) : CaException(message, inner);

public enum CaIdlePromptLevel
{
    None,
    Approaching,
    Expired,
}

public sealed record CaIdleThresholdAssessment(
    TimeSpan Threshold,
    DateTimeOffset? LastObservedAt,
    DateTimeOffset Baseline,
    bool UsedCreatedAtFallback,
    bool LastObservedAtUnknown,
    TimeSpan Elapsed,
    TimeSpan Remaining,
    CaIdlePromptLevel Level)
{
    public bool IsExpired => Level == CaIdlePromptLevel.Expired;
    public bool IsApproaching => Level == CaIdlePromptLevel.Approaching;
}

public sealed record CaDeviceLifecycleAssessment(
    CaDeviceStatus Status,
    DateTimeOffset EvaluatedAt,
    CaIdleThresholdAssessment ApprovalIdle,
    CaIdleThresholdAssessment ActivityIdle,
    bool ApprovalEnabled,
    bool DeviceRevoked,
    bool ApprovalCapabilityRevoked,
    bool ReassignApprovalDevice,
    string? ApprovalDisabledReason);

/// <summary>
/// Applies the server-provided idle thresholds to the device status. A null last_seen_at or
/// last_approval_at falls back to created_at and is marked unknown/fallback. Exactly at a threshold
/// (elapsed &gt;= threshold) counts as expired. There is no heartbeat endpoint in v1; activity is
/// reported through last_seen_at.
/// </summary>
public static class CaDeviceLifecycleEvaluator
{
    public static readonly TimeSpan ApproachingWindow = TimeSpan.FromDays(7);

    public static CaDeviceLifecycleAssessment Evaluate(CaDeviceStatus status, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(status);
        var approvalIdle = Assess(
            status.LastApprovalAt,
            status.CreatedAt,
            status.ApprovalIdleThreshold,
            now);
        var activityIdle = Assess(
            status.LastSeenAt,
            status.CreatedAt,
            status.ActivityIdleThreshold,
            now);
        var deviceRevoked = status.RevokedAt.HasValue;
        var capabilityRevoked = status.ApprovalRevokedAt.HasValue;
        var approvalEnabled = status.ApprovalCapable && !deviceRevoked && !capabilityRevoked;
        var disabledReason = approvalEnabled ? null : CaDeviceLifecycleCopy.ApprovalDisabledReason(status);
        var reassign = !approvalEnabled ||
                       approvalIdle.Level != CaIdlePromptLevel.None ||
                       activityIdle.Level != CaIdlePromptLevel.None;
        return new CaDeviceLifecycleAssessment(
            status,
            now,
            approvalIdle,
            activityIdle,
            approvalEnabled,
            deviceRevoked,
            capabilityRevoked,
            reassign,
            disabledReason);
    }

    private static CaIdleThresholdAssessment Assess(
        DateTimeOffset? lastObserved,
        DateTimeOffset createdAt,
        TimeSpan threshold,
        DateTimeOffset now)
    {
        var unknown = lastObserved is null;
        var baseline = lastObserved ?? createdAt;
        var elapsed = now - baseline;
        if (elapsed < TimeSpan.Zero)
        {
            elapsed = TimeSpan.Zero;
        }
        var remaining = threshold - elapsed;
        CaIdlePromptLevel level;
        if (elapsed >= threshold)
        {
            level = CaIdlePromptLevel.Expired;
            remaining = TimeSpan.Zero;
        }
        else if (remaining <= ApproachingWindow)
        {
            level = CaIdlePromptLevel.Approaching;
        }
        else
        {
            level = CaIdlePromptLevel.None;
        }
        return new CaIdleThresholdAssessment(
            threshold,
            lastObserved,
            baseline,
            unknown,
            unknown,
            elapsed,
            remaining,
            level);
    }
}

/// <summary>UI-safe lifecycle wording and read-only event descriptions (never tokens or key material).</summary>
public static class CaDeviceLifecycleCopy
{
    public static string? ApprovalDisabledReason(CaDeviceLifecycleAssessment assessment, CaDeviceStatus status) =>
        assessment.ApprovalDisabledReason ?? ApprovalDisabledReason(status);

    public static string? ApprovalDisabledReason(CaDeviceStatus status)
    {
        if (status.ApprovalCapable && status.RevokedAt is null && status.ApprovalRevokedAt is null)
        {
            return null;
        }
        var reason = string.IsNullOrWhiteSpace(status.RevocationReason)
            ? L.T("未提供原因", "no reason provided")
            : status.RevocationReason;
        if (status.RevokedAt is { } revokedAt)
        {
            return L.T(
                $"设备已于 {revokedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss} 撤销，审批入口已禁用：{reason}。请重新指定审批设备。",
                $"Device was revoked at {revokedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss}; approval entry is disabled: {reason}. Re-designate an approval device.");
        }
        if (status.ApprovalRevokedAt is { } approvalRevokedAt)
        {
            return L.T(
                $"审批能力已于 {approvalRevokedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss} 撤销，审批入口已禁用：{reason}。请重新指定审批设备。",
                $"Approval capability was revoked at {approvalRevokedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss}; approval entry is disabled: {reason}. Re-designate an approval device.");
        }
        return L.T(
            $"服务器状态 approval_capable=false，审批入口已禁用：{reason}。请重新指定审批设备。",
            $"Server status approval_capable=false: approval entry is disabled: {reason}. Re-designate an approval device.");
    }

    public static string Prompt(CaDeviceLifecycleAssessment assessment, CaDeviceStatus status)
    {
        if (!assessment.ReassignApprovalDevice)
        {
            return "";
        }
        var parts = new List<string>();
        if (!assessment.ApprovalEnabled)
        {
            parts.Add(ApprovalDisabledReason(assessment, status) ?? CaUiCopy.DeviceReassignApprovalPrompt);
        }
        AddIdlePrompt(parts, assessment.ApprovalIdle, status.ApprovalIdleRevokeAfterSeconds,
            "无审批", "no approval");
        AddIdlePrompt(parts, assessment.ActivityIdle, status.HeartbeatIdleRevokeAfterSeconds,
            "无认证活动（last_seen_at）", "no authentication activity (last_seen_at)");
        parts.Add(CaUiCopy.DeviceReassignApprovalPrompt);
        return string.Join(" ", parts);
    }

    private static void AddIdlePrompt(
        List<string> parts,
        CaIdleThresholdAssessment idle,
        long thresholdSeconds,
        string zhSubject,
        string enSubject)
    {
        if (idle.Level == CaIdlePromptLevel.None)
        {
            return;
        }
        var threshold = DescribeDuration(TimeSpan.FromSeconds(thresholdSeconds));
        var levelZh = idle.IsExpired ? "已达到/超过阈值" : "接近阈值";
        var levelEn = idle.IsExpired ? "reached/exceeded" : "approaching";
        parts.Add(L.T(
            $"{zhSubject}：{levelZh}（阈值 {threshold}，已过 {DescribeDuration(idle.Elapsed)}）。",
            $"{enSubject}: {levelEn} (threshold {threshold}, elapsed {DescribeDuration(idle.Elapsed)})."));
    }

    public static string DescribeEvent(CaDeviceLifecycleEvent evt)
    {
        var parts = new List<string>
        {
            evt.EventType,
            evt.EventTime.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss"),
            evt.Actor,
        };
        if (!string.IsNullOrWhiteSpace(evt.Reason))
        {
            parts.Add(evt.Reason);
        }
        if (evt.Details is { } details)
        {
            if (!string.IsNullOrWhiteSpace(details.ClientType)) parts.Add(details.ClientType);
            if (!string.IsNullOrWhiteSpace(details.Platform)) parts.Add(details.Platform);
            if (!string.IsNullOrWhiteSpace(details.Hostname)) parts.Add(details.Hostname);
            if (details.ApprovalCapable is { } capable) parts.Add("approval_capable=" + (capable ? "true" : "false"));
            if (!string.IsNullOrWhiteSpace(details.RevokedBy)) parts.Add("revoked_by=" + details.RevokedBy);
            if (!string.IsNullOrWhiteSpace(details.RevocationReason)) parts.Add(details.RevocationReason);
        }
        return string.Join(" · ", parts);
    }

    public static string FormatTimestamp(DateTimeOffset? value, bool unknownFallback = false) =>
        value is { } timestamp
            ? timestamp.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss")
            : L.T(unknownFallback ? "未知（按创建时间计算）" : "未知", unknownFallback ? "unknown (using created_at)" : "unknown");

    public static string DescribeDuration(TimeSpan duration)
    {
        if (duration.TotalDays >= 1)
        {
            return L.T($"{duration.TotalDays:0.#} 天", $"{duration.TotalDays:0.#} days");
        }
        if (duration.TotalHours >= 1)
        {
            return L.T($"{duration.TotalHours:0.#} 小时", $"{duration.TotalHours:0.#} hours");
        }
        return L.T($"{duration.TotalMinutes:0.#} 分钟", $"{duration.TotalMinutes:0.#} minutes");
    }
}

public static class CaDeviceLifecycleErrors
{
    public static string Describe(Exception ex) => ex switch
    {
        CaAuthenticationException auth =>
            L.T("设备认证失败（", "Device authentication failed (") +
            (int)auth.StatusCode + "): " + auth.Message,
        CaTransientException transient =>
            L.T("CA 暂时不可用：", "The CA is temporarily unavailable: ") + transient.Message,
        CaProblemException problem =>
            L.T("CA 返回错误：", "The CA returned an error: ") + problem.Problem.Describe(),
        CaProtocolException protocol =>
            L.T("CA 响应不符合契约：", "The CA response violated the contract: ") + protocol.Message,
        CaDeviceLifecycleException lifecycle => lifecycle.Message,
        CaException ca => ca.Message,
        _ => L.T("设备生命周期操作失败。", "The device lifecycle operation failed."),
    };
}
