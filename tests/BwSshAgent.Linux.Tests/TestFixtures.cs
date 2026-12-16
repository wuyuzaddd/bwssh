using System.Text.Json;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Services;

namespace BwSshAgent.Linux.Tests;

internal sealed class FakePasswordPrompt : IPasswordPrompt
{
    public List<AuthChallenge> Challenges { get; } = [];
    public Queue<PasswordPromptResult> Responses { get; } = new();

    public Task<PasswordPromptResult> PromptAsync(AuthChallenge challenge, CancellationToken cancellationToken = default)
    {
        Challenges.Add(challenge);
        return Task.FromResult(Responses.Count > 0
            ? Responses.Dequeue()
            : new PasswordPromptResult(false, "correct horse battery staple"));
    }
}

/// <summary>
/// Strict recording UI dispatcher for headless tests. Callbacks execute under a
/// dispatcher scope (serialized) so CheckAccess/EnsureAccess fails if a
/// ViewModel writes bound state directly from a ConfigureAwait(false)
/// continuation thread instead of marshaling through the dispatcher.
/// </summary>
internal sealed class RecordingUiDispatcher : IUiDispatcher
{
    private readonly int _uiThreadId = Environment.CurrentManagedThreadId;
    private readonly object _runGate = new();
    private readonly ThreadLocal<int> _depth = new(() => 0);
    private int _invocationCount;
    private int _postCount;

    public int InvocationCount => Volatile.Read(ref _invocationCount);
    public int PostCount => Volatile.Read(ref _postCount);
    public int TotalCount => InvocationCount + PostCount;

    public bool CheckAccess() =>
        Environment.CurrentManagedThreadId == _uiThreadId || _depth.Value > 0;

    public void Invoke(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        Interlocked.Increment(ref _invocationCount);
        Run(action);
    }

    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        Interlocked.Increment(ref _postCount);
        Run(action);
    }

    public Task InvokeAsync(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        Interlocked.Increment(ref _invocationCount);
        Run(action);
        return Task.CompletedTask;
    }

    public Task<T> InvokeAsync<T>(Func<T> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        Interlocked.Increment(ref _invocationCount);
        return Task.FromResult(Run(action));
    }

    private void Run(Action action)
    {
        lock (_runGate)
        {
            _depth.Value++;
            try
            {
                action();
            }
            finally
            {
                _depth.Value--;
            }
        }
    }

    private T Run<T>(Func<T> action)
    {
        lock (_runGate)
        {
            _depth.Value++;
            try
            {
                return action();
            }
            finally
            {
                _depth.Value--;
            }
        }
    }
}

internal sealed class RecordingNotificationSink : INotificationSink
{
    private readonly object _gate = new();
    private readonly List<AppNotification> _notifications = [];

    public IReadOnlyList<AppNotification> Notifications
    {
        get
        {
            lock (_gate)
            {
                return _notifications.ToArray();
            }
        }
    }

    public void Notify(AppNotification notification)
    {
        lock (_gate)
        {
            _notifications.Add(notification);
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _notifications.Clear();
        }
    }
}

internal static class TestJson
{
    public const string RequestId = "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123";
    public const string RequestId2 = "7f9619ff-8b86-4c8f-a3f5-2b7c1e9d0456";
    public const string TargetId = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    public const string DeviceId = "0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b";
    public const string GrantId = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b";

    public static JsonElement Json(string json) => JsonDocument.Parse(json).RootElement.Clone();

    public static JsonElement ApprovalItemJson(
        string requestId = RequestId,
        int revision = 3,
        string subjectAccount = "bob@corp.example.com",
        string riskLevel = "HIGH",
        bool rememberMatched = true,
        string appContext = "vscode",
        string fallbackPhase = "WAITING",
        int remainingSeconds = 15,
        string approverText = "Approval routing: Approver Device 0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b (this device)") => Json($$"""
    {
      "request_id": "{{requestId}}",
      "revision": {{revision}},
      "status": "PENDING",
      "created_at": "2026-12-15T08:00:01Z",
      "expires_at": "2026-12-15T08:02:01Z",
      "requested_ttl_seconds": 300,
      "effective_ttl_seconds": 240,
      "certificate_purpose": "STANDARD",
      "connection_mode": "VIA_TRANSPORT_HOP",
      "subject": {
        "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
        "subject_account": "{{subjectAccount}}",
        "subject_type": "HUMAN",
        "display_name": "Bob"
      },
      "approver_device_uuid": "0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b",
      "approval_fallback_at": "2026-12-15T08:00:16Z",
      "initiator": {
        "device_uuid": "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
        "hostname": "win-bob-01.corp.example.com",
        "ip": "10.10.20.15",
        "platform": "WINDOWS",
        "client_type": "WINDOWS_GUI",
        "approval_capable": true
      },
      "target": {
        "device_uuid": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
        "hostname": "prod-db-01",
        "ip": "10.0.30.8"
      },
      "transport_hop": {
        "device_uuid": "1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d",
        "hostname": "bastion-a",
        "ip": "10.0.40.5",
        "platform": "LINUX"
      },
      "initiator_account": "CORP\\bob",
      "app_context": "{{appContext}}",
      "app_context_source": "DECLARED",
      "principals": ["bob", "deploy"],
      "public_key": {
        "algorithm": "ssh-ed25519",
        "fingerprint_sha256": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
        "comment": "bob@win-bob-01"
      },
      "risk": {
        "level": "{{riskLevel}}",
        "flags": ["FIRST_SEEN_TARGET", "UNUSUAL_TIME_OF_DAY"]
      },
      "attestation_verified": true,
      "policy_id": "sshca-prod-v3",
      "policy_reasons": ["principal allowed", "target in prod"],
      "remembered_authorization": {
        "matched": {{(rememberMatched ? "true" : "false")}},
        "scope": "APP_AND_TARGET"
      },
      "routing": {
        "approver_device_uuid": "0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b",
        "approval_fallback_at": "2026-12-15T08:00:16Z",
        "has_designated_approver_device": true,
        "designated_device_is_local": true,
        "fallback_phase": "{{fallbackPhase}}",
        "fallback_remaining_seconds": {{remainingSeconds}},
        "approver_device_text": "{{approverText}}",
        "fallback_text": "Approval Fallback: opens to other GUI Clients of the same Subject in {{remainingSeconds}}s (2026-12-15T08:00:16Z)"
      }
    }
    """);

    public static JsonElement ApprovalDetailJson(
        string requestId = RequestId,
        int revision = 3) => Json($$"""
    {
      "request_id": "{{requestId}}",
      "revision": {{revision}},
      "status": "PENDING",
      "created_at": "2026-12-15T08:00:01Z",
      "expires_at": "2026-12-15T08:02:01Z",
      "requested_ttl_seconds": 300,
      "certificate_purpose": "STANDARD",
      "connection_mode": "DIRECT",
      "subject": {
        "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
        "subject_account": "bob@corp.example.com",
        "subject_type": "HUMAN"
      },
      "approver_device_uuid": null,
      "approval_fallback_at": null,
      "initiator": {
        "device_uuid": "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
        "hostname": "win-bob-01.corp.example.com",
        "ip": "10.10.20.15"
      },
      "target": {
        "device_uuid": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
        "hostname": "prod-db-01",
        "ip": "10.0.30.8"
      },
      "transport_hop": null,
      "initiator_account": "CORP\\bob",
      "app_context": "ssh",
      "app_context_source": "PROCESS_TREE",
      "principals": ["bob"],
      "public_key": {
        "algorithm": "ssh-ed25519",
        "fingerprint_sha256": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
      },
      "risk": {
        "level": "LOW",
        "flags": []
      },
      "attestation_verified": false,
      "remembered_authorization": {
        "matched": false,
        "scope": "APP_ONLY"
      },
      "routing": {
        "approver_device_uuid": null,
        "approval_fallback_at": null,
        "has_designated_approver_device": false,
        "designated_device_is_local": false,
        "fallback_phase": "NOT_SCHEDULED",
        "fallback_remaining_seconds": 0,
        "approver_device_text": "Approval routing: no Approver Device designated (self-approve default / pending routing)",
        "fallback_text": "Approval Fallback: not scheduled by the CA (approval_fallback_at is null)"
      },
      "server_time": "2026-12-15T08:00:05Z",
      "server_aligned_now": "2026-12-15T08:00:05Z"
    }
    """);

    public static JsonElement ApprovalPendingJson(
        JsonElement[]? items = null,
        string? nextCursor = null,
        int pollAfterSeconds = 2)
    {
        var itemJson = string.Join(",", (items ?? [ApprovalItemJson()]).Select(item => item.GetRawText()));
        var cursorJson = nextCursor is null ? "null" : JsonSerializer.Serialize(nextCursor);
        return Json($$"""
        {
          "items": [{{itemJson}}],
          "next_cursor": {{cursorJson}},
          "server_time": "2026-12-15T08:00:05Z",
          "poll_after_seconds": {{pollAfterSeconds}},
          "server_aligned_now": "2026-12-15T08:00:05Z"
        }
        """);
    }

    public static JsonElement DecisionResponseJson(string requestId = RequestId, string status = "APPROVED") => Json($$"""
    {
      "request_id": "{{requestId}}",
      "status": "{{status}}",
      "revision": 4,
      "decided_at": "2026-12-15T08:01:00Z",
      "decided_by": "bob@corp.example.com",
      "certificate_ready": true,
      "poll_after_seconds": 0
    }
    """);

    public static JsonElement DeviceStatusJson(
        bool approvalCapable = true,
        bool revoked = false,
        bool approvalRevoked = false,
        string? revocationReason = null,
        int approvalThresholdSeconds = 5184000,
        int heartbeatThresholdSeconds = 2592000,
        string approvalIdleLevel = "NONE",
        string activityIdleLevel = "NONE",
        bool approvalIdleApproaching = false,
        bool approvalIdleExpired = false,
        bool activityIdleApproaching = false,
        bool activityIdleExpired = false,
        string? approvalDisabledReason = null,
        bool? approvalEnabled = true,
        bool omitApprovalEnabled = false) => Json($$"""
    {
      "device_uuid": "{{DeviceId}}",
      "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
      "subject_account": "bob@corp.example.com",
      "client_type": "LINUX_GUI",
      "platform": "LINUX",
      "hostname": "bob-laptop.corp.example.com",
      "approval_capable": {{(approvalCapable ? "true" : "false")}},
      "last_seen_at": "2026-12-15T07:00:00Z",
      "last_approval_at": "2026-12-10T07:00:00Z",
      "revision": 3,
      "created_at": "2026-11-01T08:00:00Z",
      "updated_at": "2026-12-15T08:00:00Z",
      "approval_idle_revoke_after_seconds": {{approvalThresholdSeconds}},
      "heartbeat_idle_revoke_after_seconds": {{heartbeatThresholdSeconds}},
      "evaluated_at": "2026-12-15T08:00:00Z",
      "revoked": {{(revoked ? "true" : "false")}},
      "approval_revoked": {{(approvalRevoked ? "true" : "false")}},
      "revocation_reason": {{(revocationReason is null ? "null" : JsonSerializer.Serialize(revocationReason))}},
      "approval_idle": {
        "threshold_seconds": {{approvalThresholdSeconds}},
        "baseline": "2026-12-10T07:00:00Z",
        "deadline": "2027-02-08T07:00:00Z",
        "used_created_at_fallback": false,
        "last_observed_at_unknown": false,
        "elapsed_seconds": 432000,
        "remaining_seconds": 4752000,
        "level": "{{approvalIdleLevel}}",
        "expired": {{(approvalIdleExpired ? "true" : "false")}},
        "approaching": {{(approvalIdleApproaching ? "true" : "false")}}
      },
      "activity_idle": {
        "threshold_seconds": {{heartbeatThresholdSeconds}},
        "baseline": "2026-12-15T07:00:00Z",
        "deadline": "2027-01-14T07:00:00Z",
        "used_created_at_fallback": false,
        "last_observed_at_unknown": false,
        "elapsed_seconds": 3600,
        "remaining_seconds": 2588400,
        "level": "{{activityIdleLevel}}",
        "expired": {{(activityIdleExpired ? "true" : "false")}},
        "approaching": {{(activityIdleApproaching ? "true" : "false")}}
      },
      {{(omitApprovalEnabled ? "" : $"\"approval_enabled\": {(approvalEnabled switch { true => "true", false => "false", null => "null" })},")}}
      "reassign_approval_device": {{(approvalCapable && !revoked && !approvalRevoked ? "false" : "true")}},
      "approval_disabled_reason": {{(approvalDisabledReason is null ? "null" : JsonSerializer.Serialize(approvalDisabledReason))}}
    }
    """);

    public static JsonElement DaemonStatusJson(int uid = 1000) => Json($$"""
    {
      "pid": 1234,
      "uid": {{uid}},
      "version": "0.1.0-dev",
      "contract_version": "v1.5.0",
      "socket": "/run/user/1000/ssh-ca/daemon.sock",
      "config_path": "/home/bob/.config/ssh-ca/config.json",
      "state_dir": "/home/bob/.local/state/ssh-ca",
      "audit_dir": "/home/bob/.local/state/ssh-ca/audit",
      "started_at": "2026-12-15T08:00:00Z"
    }
    """);

    public static JsonElement TrustStatusJson() => Json("""
    {
      "available": true,
      "status_file": "/var/lib/ssh-ca/trust/status/status.json",
      "status": {
        "schema_version": "1.0",
        "synced_at": "2026-12-15T08:00:00Z",
        "result": "SUCCESS",
        "bundle_version": 42,
        "bundle_etag": "\"bundle-42\"",
        "key_fingerprints": [{"key_id":"ca-2026-01","fingerprint_sha256":"SHA256:abc123"}],
        "krl_version": 7,
        "krl_etag": "\"krl-7\""
      }
    }
    """);

    public static JsonElement LocalGrantStatusJson(
        bool autoSignEnabled = false,
        bool requiresReauth = true,
        bool reauthenticated = false,
        int ttlMinutes = 15,
        int activeGrantCount = 1,
        string? lastClearReason = null,
        DateTimeOffset? lastClearAt = null,
        DateTimeOffset? now = null) => Json($$"""
    {
      "status": {
        "auto_sign_enabled": {{(autoSignEnabled ? "true" : "false")}},
        "requires_reauth": {{(requiresReauth ? "true" : "false")}},
        "reauthenticated": {{(reauthenticated ? "true" : "false")}},
        "ttl_minutes": {{ttlMinutes}},
        "default_ttl_minutes": 15,
        "min_ttl_minutes": 1,
        "max_ttl_minutes": 1440,
        "active_grant_count": {{activeGrantCount}},
        "reauthenticated_at": {{(reauthenticated ? "\"2026-12-15T08:00:00Z\"" : "null")}},
        "last_reauth_purpose": {{(reauthenticated ? "\"enable_auto_sign\"" : "null")}},
        "last_clear_reason": {{(lastClearReason is null ? "null" : JsonSerializer.Serialize(lastClearReason))}},
        "last_clear_at": {{(lastClearAt is null ? "null" : JsonSerializer.Serialize(lastClearAt.Value.ToString("O")))}},
        "store_path": "/run/user/1000/ssh-ca/local-grants.json"
      },
      "now": "{{(now ?? DateTimeOffset.Parse("2026-12-15T08:00:05Z")).ToString("O")}}"
    }
    """);

    public static JsonElement LocalGrantViewJson(
        string grantId = GrantId,
        string principal = "deploy",
        string targetUuid = TargetId) => Json($$"""
    {
      "grant_id": "{{grantId}}",
      "device_uuid": "{{DeviceId}}",
      "process_identity": "uid=1000|exe=/usr/bin/ssh-ca|pid=4242|start=123456",
      "target_uuid": "{{targetUuid}}",
      "principal": "{{principal}}",
      "public_key_fingerprint_sha256": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
      "issued_at": "2026-12-15T08:00:00Z",
      "expires_at": "2026-12-15T08:15:00Z",
      "signature_key_id": "{{DeviceId}}",
      "signature": "SHOULD_NOT_BE_DISPLAYED_SIGNATURE_SECRET"
    }
    """);

    public static JsonElement LocalGrantListJson(JsonElement[]? grants = null)
    {
        var grantJson = string.Join(",", (grants ?? [LocalGrantViewJson()]).Select(g => g.GetRawText()));
        return Json($$"""
        {
          "grants": [{{grantJson}}],
          "count": {{(grants?.Length ?? 1)}},
          "now": "2026-12-15T08:00:05Z"
        }
        """);
    }

    public static JsonElement LocalGrantStatusResultWithGrant(
        string? lastClearReason = null,
        DateTimeOffset? lastClearAt = null,
        DateTimeOffset? now = null)
    {
        var status = LocalGrantStatusJson(lastClearReason: lastClearReason, lastClearAt: lastClearAt, now: now);
        return Json($$"""
        {
          "status": {{status.GetProperty("status").GetRawText()}},
          "grant": {{LocalGrantViewJson().GetRawText()}},
          "now": {{status.GetProperty("now").GetRawText()}}
        }
        """);
    }

    public static JsonElement LocalGrantClearJson() => Json("""
    {
      "status": {
        "auto_sign_enabled": false,
        "requires_reauth": true,
        "reauthenticated": false,
        "ttl_minutes": 15,
        "default_ttl_minutes": 15,
        "min_ttl_minutes": 1,
        "max_ttl_minutes": 1440,
        "active_grant_count": 0,
        "last_clear_reason": "manual_revoke",
        "last_clear_at": "2026-12-15T08:00:05Z",
        "store_path": "/run/user/1000/ssh-ca/local-grants.json"
      },
      "cleared_grants": 1,
      "now": "2026-12-15T08:00:05Z"
    }
    """);

    public static JsonElement DeviceEventsJson(JsonElement[]? items = null, string? nextCursor = null)
    {
        var itemJson = string.Join(",", (items ?? [DeviceEventJson()]).Select(i => i.GetRawText()));
        var cursorJson = nextCursor is null ? "null" : JsonSerializer.Serialize(nextCursor);
        return Json($$"""
        {
          "items": [{{itemJson}}],
          "next_cursor": {{cursorJson}},
          "server_time": "2026-12-15T08:00:05Z"
        }
        """);
    }

    public static JsonElement DeviceEventJson(
        string eventId = "e5f6a7b8-c9d0-4e1f-9a2b-3c4d5e6f7081",
        string eventType = "DEVICE_ENROLLED",
        string reason = "Initial device enrollment via MDM one-time token") => Json($$"""
    {
      "SchemaVersion": "1.0",
      "EventID": "{{eventId}}",
      "DeviceUUID": "{{DeviceId}}",
      "SubjectUUID": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
      "EventType": "{{eventType}}",
      "Actor": "mdm:cmdb-sync",
      "Reason": "{{reason}}",
      "EventTime": "2026-12-15T08:00:00Z",
      "RecordedAt": "2026-12-15T08:00:00Z",
      "Details": {
        "client_type": "LINUX_GUI",
        "platform": "LINUX",
        "hostname": "bob-laptop.corp.example.com",
        "approval_capable": true
      }
    }
    """);

    public const string BreakGlassEntitlementId = "bge-2026-12-15-001";

    public static JsonElement BreakGlassStatusJson(
        bool initialized = true,
        bool cached = true,
        string entitlementStatus = "ACTIVE",
        string? source = "CA_GET",
        string? lastError = null,
        bool reauthRequired = false,
        DateTimeOffset? validBefore = null,
        DateTimeOffset? now = null,
        string? targetUuid = TargetId,
        string? targetHostname = "prod-db-01",
        string? targetIp = "10.0.30.8",
        string? principal = "alice",
        string? requestId = RequestId,
        string? serial = "1844674407370955162",
        string? fingerprint = "SHA256:bwsshBreakGlassFingerprint",
        string? entitlementId = BreakGlassEntitlementId,
        bool includeEntitlement = true,
        bool omitValidBefore = false)
    {
        var nowValue = now ?? DateTimeOffset.Parse("2026-12-15T08:05:00Z");
        var validBeforeValue = validBefore ?? DateTimeOffset.Parse("2026-12-16T08:00:00Z");
        var reauthRequiredValue = reauthRequired || (!initialized && !cached);
        var entitlementJson = "";
        if (initialized && includeEntitlement)
        {
            var enabled = string.Equals(entitlementStatus, "ACTIVE", StringComparison.OrdinalIgnoreCase);
            entitlementJson = $$"""
              "entitlement": {
                "entitlement_id": {{JsonSerializer.Serialize(entitlementId ?? BreakGlassEntitlementId)}},
                "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
                "not_before": "2026-12-15T00:00:00Z",
                "not_after": "2026-12-20T00:00:00Z",
                "ttl_seconds": 604800,
                "target_uuids": [{{JsonSerializer.Serialize(targetUuid ?? TargetId)}}],
                "status": {{JsonSerializer.Serialize(entitlementStatus)}},
                "last_refreshed_at": "2026-12-15T08:00:00Z",
                "source": {{(source is null ? "null" : JsonSerializer.Serialize(source))}},
                "enabled": {{(enabled ? "true" : "false")}}
              },
            """;
        }
        var metadataJson = "";
        if (initialized || cached)
        {
            metadataJson = $$"""
              "target_uuid": {{(targetUuid is null ? "null" : JsonSerializer.Serialize(targetUuid))}},
              "target_hostname": {{(targetHostname is null ? "null" : JsonSerializer.Serialize(targetHostname))}},
              "target_ip": {{(targetIp is null ? "null" : JsonSerializer.Serialize(targetIp))}},
              "principal": {{(principal is null ? "null" : JsonSerializer.Serialize(principal))}},
              "request_id": {{(requestId is null ? "null" : JsonSerializer.Serialize(requestId))}},
              "serial": {{(serial is null ? "null" : JsonSerializer.Serialize(serial))}},
              "public_key_fingerprint_sha256": {{(fingerprint is null ? "null" : JsonSerializer.Serialize(fingerprint))}},
              "valid_after": "2026-12-15T07:59:00Z",
              {{(omitValidBefore ? "" : $"\"valid_before\": {JsonSerializer.Serialize(validBeforeValue.ToString("O"))},")}}
              "issued_at": "2026-12-15T08:00:00Z",
              "last_renewed_at": "2026-12-15T08:00:00Z",
              "next_renewal_at": "2026-12-15T14:00:00Z",
              "last_reauth_at": {{(reauthRequiredValue ? "null" : "\"2026-12-15T08:00:00Z\"")}},
            """;
        }
        return Json($$"""
        {
          "initialized": {{(initialized ? "true" : "false")}},
          "cached": {{(cached ? "true" : "false")}},
          {{entitlementJson}}
          {{metadataJson}}
          "reauth_required": {{(reauthRequiredValue ? "true" : "false")}},
          {{(lastError is null ? "" : $"\"last_error\": {JsonSerializer.Serialize(lastError)},")}}
          "now": {{JsonSerializer.Serialize(nowValue.ToString("O"))}}
        }
        """);
    }

    public static JsonElement? Param(FakeRequest request, string name)
    {
        if (request.Params is { } parameters &&
            parameters.TryGetProperty(name, out var value))
        {
            return value;
        }
        return null;
    }
}
