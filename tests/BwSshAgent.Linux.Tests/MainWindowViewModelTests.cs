using System.Text.Json;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Tests;

public sealed class MainWindowViewModelTests
{
    private static JsonElement Json(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static readonly JsonElement DaemonStatusJson = Json("""
    {
      "pid": 1234,
      "uid": 1000,
      "version": "0.1.0-dev",
      "contract_version": "v1.5.0",
      "socket": "/run/user/1000/ssh-ca/daemon.sock",
      "config_path": "/home/alice/.config/ssh-ca/config.json",
      "state_dir": "/home/alice/.local/state/ssh-ca",
      "audit_dir": "/home/alice/.local/state/ssh-ca/audit",
      "started_at": "2026-12-15T08:00:00Z"
    }
    """);

    private static readonly JsonElement DeviceStatusJson = Json("""
    {
      "device_uuid": "0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b",
      "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
      "subject_account": "alice@corp.example.com",
      "client_type": "LINUX_GUI",
      "platform": "LINUX",
      "hostname": "alice-laptop.corp.example.com",
      "approval_capable": true,
      "last_seen_at": "2026-12-15T07:00:00Z",
      "last_approval_at": "2026-12-10T07:00:00Z",
      "revision": 3,
      "created_at": "2026-11-01T08:00:00Z",
      "updated_at": "2026-12-15T08:00:00Z",
      "approval_idle_revoke_after_seconds": 5184000,
      "heartbeat_idle_revoke_after_seconds": 2592000,
      "evaluated_at": "2026-12-15T08:00:00Z",
      "revoked": false,
      "approval_revoked": false,
      "approval_idle": {
        "threshold_seconds": 5184000,
        "baseline": "2026-12-10T07:00:00Z",
        "deadline": "2027-02-08T07:00:00Z",
        "used_created_at_fallback": false,
        "last_observed_at_unknown": false,
        "elapsed_seconds": 432000,
        "remaining_seconds": 4752000,
        "level": "NONE",
        "expired": false,
        "approaching": false
      },
      "activity_idle": {
        "threshold_seconds": 2592000,
        "baseline": "2026-12-15T07:00:00Z",
        "deadline": "2027-01-14T07:00:00Z",
        "used_created_at_fallback": false,
        "last_observed_at_unknown": false,
        "elapsed_seconds": 3600,
        "remaining_seconds": 2588400,
        "level": "NONE",
        "expired": false,
        "approaching": false
      },
      "approval_enabled": true,
      "reassign_approval_device": false
    }
    """);

    private static readonly JsonElement TrustStatusJson = Json("""
    {
      "available": true,
      "status_file": "/var/lib/ssh-ca/trust/status/status.json",
      "status": {
        "schema_version": "1.0",
        "synced_at": "2026-12-15T08:00:00Z",
        "result": "SUCCESS",
        "bundle_version": 42,
        "bundle_etag": "\"bundle-42\"",
        "key_fingerprints": [
          {"key_id": "ca-2026-01", "fingerprint_sha256": "SHA256:abc123"}
        ],
        "krl_version": 7,
        "krl_etag": "\"krl-7\""
      }
    }
    """);

    private static MainWindowViewModel CreateViewModel(FakeDaemon daemon, string osUser = "alice")
    {
        var client = new DaemonRpcClient(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));
        return new MainWindowViewModel(client, osUser, () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"));
    }

    private static FakeDaemon HealthyDaemon(Func<string, JsonElement?, FakeReply?>? overrides = null) =>
        new((method, parameters) =>
        {
            if (overrides?.Invoke(method, parameters) is { } custom)
            {
                return custom;
            }
            return method switch
            {
                "daemon.status" => FakeReply.Result(DaemonStatusJson),
                "device.status" => FakeReply.Result(DeviceStatusJson),
                "trust.status" => FakeReply.Result(TrustStatusJson),
                "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
                _ => FakeReply.Error(-32601, "unknown method " + method),
            };
        });

    [Fact]
    public async Task RefreshAsync_populates_daemon_os_user_device_subject_thresholds_and_trust()
    {
        await using var daemon = HealthyDaemon();
        var vm = CreateViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("Running", vm.DaemonStateText);
        Assert.Contains("0.1.0-dev", vm.DaemonDetailText);
        Assert.Contains("v1.5.0", vm.DaemonDetailText);
        Assert.Equal("alice (uid 1000)", vm.OsUserText);
        Assert.Equal("Registered", vm.DeviceStateText);
        Assert.Equal("alice@corp.example.com (c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f)", vm.SubjectText);
        Assert.Equal("0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b", vm.DeviceUuidText);
        Assert.Equal("Yes", vm.ApprovalCapableText);
        Assert.Contains("60-day", vm.ApprovalIdleStatusText);
        Assert.Contains("NONE", vm.ApprovalIdleStatusText);
        Assert.Contains("30-day", vm.ActivityIdleStatusText);
        Assert.Contains("NONE", vm.ActivityIdleStatusText);
        Assert.Equal("Available", vm.TrustStateText);
        Assert.Contains("SUCCESS", vm.TrustResultText);
        Assert.Contains("42", vm.BundleText);
        Assert.Contains("ca-2026-01", vm.CaKeyFingerprintsText);
        Assert.Contains("SHA256:abc123", vm.CaKeyFingerprintsText);
        Assert.Contains("7", vm.KrlText);
        Assert.Equal("2026-12-15 08:00:05 UTC", vm.LastRefreshedText);
    }

    [Fact]
    public async Task RefreshAsync_shows_unregistered_state_when_this_os_user_has_no_identity()
    {
        await using var daemon = HealthyDaemon((method, _) =>
            method == "device.status"
                ? FakeReply.Error(-32000, "this OS user is not enrolled; run: ssh-ca enroll")
                : null);
        var vm = CreateViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("Running", vm.DaemonStateText);
        Assert.Equal("alice (uid 1000)", vm.OsUserText);
        Assert.Equal("Not registered", vm.DeviceStateText);
        Assert.Equal("—", vm.SubjectText);
        Assert.Equal("—", vm.DeviceUuidText);
        Assert.Equal("—", vm.ApprovalCapableText);
        Assert.Contains("ssh-ca enroll", vm.DeviceHintText);
        Assert.Empty(vm.DeviceErrorText);
        Assert.Equal("Available", vm.TrustStateText);
    }

    [Fact]
    public async Task RefreshAsync_shows_daemon_unavailable_state_and_start_hint()
    {
        var missingSocket = Path.Combine(Path.GetTempPath(), $"bwssh-missing-{Guid.NewGuid():N}.sock");
        var client = new DaemonRpcClient(new DaemonClientOptions(
            missingSocket,
            TimeSpan.FromMilliseconds(200),
            TimeSpan.FromMilliseconds(500)));
        var vm = new MainWindowViewModel(client, "alice", () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"));

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("Unavailable", vm.DaemonStateText);
        Assert.Contains("systemctl --user start ssh-ca-daemon.service", vm.DaemonDetailText);
        Assert.Contains("alice", vm.OsUserText);
        Assert.Contains("uid unknown", vm.OsUserText);
        Assert.Equal("Unavailable", vm.DeviceStateText);
        Assert.Equal("Unavailable", vm.TrustStateText);
    }

    [Fact]
    public async Task RefreshAsync_displays_trust_unavailable_without_failing_device_status()
    {
        await using var daemon = HealthyDaemon((method, _) =>
            method == "trust.status"
                ? FakeReply.Result(Json("""
                  {"available":false,"status_file":"/var/lib/ssh-ca/trust/status/status.json","reason":"trust status has not been written yet"}
                  """))
                : null);
        var vm = CreateViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("Unavailable", vm.TrustStateText);
        Assert.Contains("trust status has not been written yet", vm.TrustResultText);
        Assert.Equal("Registered", vm.DeviceStateText);
        Assert.Equal("—", vm.CaKeyFingerprintsText);
    }

    [Theory]
    [InlineData(-32001, "Authorization error (401)")]
    [InlineData(-32003, "Access denied (403)")]
    [InlineData(-32004, "Device not found (404)")]
    public async Task RefreshAsync_maps_device_rpc_errors(int rpcCode, string expectedLabel)
    {
        await using var daemon = HealthyDaemon((method, _) =>
            method == "device.status"
                ? FakeReply.Error(rpcCode, "device status failed (HTTP 401): sanitized; re-enroll")
                : null);
        var vm = CreateViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("Error", vm.DeviceStateText);
        Assert.Contains(expectedLabel, vm.DeviceErrorText);
        Assert.Contains("sanitized", vm.DeviceErrorText);
    }

    [Fact]
    public async Task RefreshAsync_warns_when_daemon_contract_major_is_unsupported()
    {
        var status = Json("""
        {
          "pid": 1234,
          "uid": 1000,
          "version": "9.0.0",
          "contract_version": "v2.0.0",
          "socket": "/run/user/1000/ssh-ca/daemon.sock",
          "config_path": "/home/alice/.config/ssh-ca/config.json",
          "state_dir": "/home/alice/.local/state/ssh-ca",
          "audit_dir": "/home/alice/.local/state/ssh-ca/audit",
          "started_at": "2026-12-15T08:00:00Z"
        }
        """);
        await using var daemon = HealthyDaemon((method, _) =>
            method == "daemon.status" ? FakeReply.Result(status) : null);
        var vm = CreateViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("Running", vm.DaemonStateText);
        Assert.Contains("unsupported", vm.ContractWarningText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("v2.0.0", vm.ContractWarningText);
    }

    [Fact]
    public async Task RefreshAsync_handles_timeout_and_protocol_errors_as_daemon_error()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Hang());
        var client = new DaemonRpcClient(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(200),
            TimeSpan.FromMilliseconds(150)));
        var vm = new MainWindowViewModel(client, "alice", () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"));

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("Unavailable", vm.DaemonStateText);
        Assert.Contains("timed out", vm.DaemonDetailText, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("Unavailable", vm.DeviceStateText);
    }

    [Fact]
    public async Task RefreshAsync_exposes_approaching_and_expired_threshold_levels()
    {
        var device = Json("""
        {
          "device_uuid": "0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b",
          "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
          "client_type": "LINUX_GUI",
          "platform": "LINUX",
          "hostname": "host",
          "approval_capable": false,
          "revision": 1,
          "created_at": "2026-01-01T00:00:00Z",
          "updated_at": "2026-12-15T08:00:00Z",
          "approval_idle_revoke_after_seconds": 5184000,
          "heartbeat_idle_revoke_after_seconds": 2592000,
          "evaluated_at": "2026-12-15T08:00:00Z",
          "revoked": false,
          "approval_revoked": false,
          "approval_idle": {
            "threshold_seconds": 5184000,
            "baseline": "2026-01-01T00:00:00Z",
            "deadline": "2026-03-02T00:00:00Z",
            "used_created_at_fallback": true,
            "last_observed_at_unknown": true,
            "elapsed_seconds": 30000000,
            "remaining_seconds": 0,
            "level": "EXPIRED",
            "expired": true,
            "approaching": false
          },
          "activity_idle": {
            "threshold_seconds": 2592000,
            "baseline": "2026-11-20T00:00:00Z",
            "deadline": "2026-12-20T00:00:00Z",
            "used_created_at_fallback": false,
            "last_observed_at_unknown": false,
            "elapsed_seconds": 2100000,
            "remaining_seconds": 492000,
            "level": "APPROACHING",
            "expired": false,
            "approaching": true
          },
          "approval_enabled": false,
          "reassign_approval_device": true,
          "approval_disabled_reason": "server reports approval_capable=false"
        }
        """);
        await using var daemon = HealthyDaemon((method, _) =>
            method == "device.status" ? FakeReply.Result(device) : null);
        var vm = CreateViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("No", vm.ApprovalCapableText);
        Assert.Contains("EXPIRED", vm.ApprovalIdleStatusText);
        Assert.Contains("created_at fallback", vm.ApprovalIdleStatusText);
        Assert.Contains("APPROACHING", vm.ActivityIdleStatusText);
        Assert.Contains("approval_capable=false", vm.ApprovalDisabledReasonText);
    }

    [Theory]
    [InlineData(false, null, false)]
    [InlineData(false, "policy disabled", false)]
    [InlineData(true, "stale reason", true)]
    [InlineData(null, null, true)]
    [InlineData(null, "disabled by server", false)]
    public async Task RefreshAsync_honors_nullable_approval_enabled_three_state_semantics(
        bool? approvalEnabled,
        string? reason,
        bool expectedEnabled)
    {
        var status = TestJson.DeviceStatusJson(
            approvalCapable: true,
            approvalEnabled: approvalEnabled,
            approvalDisabledReason: reason);
        await using var daemon = HealthyDaemon((method, _) =>
            method == "device.status" ? FakeReply.Result(status) : null);
        var vm = CreateViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(expectedEnabled, vm.Approval.ApprovalEntryEnabled);
    }

    [Fact]
    public async Task RefreshAsync_allows_missing_approval_enabled_field_without_reason()
    {
        var status = TestJson.DeviceStatusJson(
            approvalCapable: true,
            approvalDisabledReason: null,
            omitApprovalEnabled: true);
        await using var daemon = HealthyDaemon((method, _) =>
            method == "device.status" ? FakeReply.Result(status) : null);
        var vm = CreateViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.True(vm.Approval.ApprovalEntryEnabled);
    }

    [Fact]
    public async Task RefreshAsync_disables_approval_when_explicit_false_has_no_reason_and_sends_no_approval_rpc()
    {
        var status = TestJson.DeviceStatusJson(
            approvalCapable: true,
            approvalEnabled: false,
            approvalDisabledReason: null);
        await using var daemon = HealthyDaemon((method, _) =>
            method == "device.status" ? FakeReply.Result(status) : null);
        var vm = CreateViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.False(vm.Approval.ApprovalEntryEnabled);
        Assert.Contains("approval_enabled=false", vm.Approval.ApprovalEntryExplanation);
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "approval.pending");
    }

    [Fact]
    public async Task Source_does_not_reference_device_secret_or_token_storage()
    {
        var testFile = ThisFile();
        var repoRoot = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(testFile)!, "..", ".."));
        var sourceRoot = Path.Combine(repoRoot, "src", "BwSshAgent.Linux");
        var files = Directory.GetFiles(sourceRoot, "*.cs", SearchOption.AllDirectories)
            .Concat(Directory.GetFiles(sourceRoot, "*.axaml", SearchOption.AllDirectories))
            .Where(file =>
            {
                var relative = Path.GetRelativePath(sourceRoot, file);
                return !relative.StartsWith("bin/", StringComparison.Ordinal) &&
                       !relative.StartsWith("obj/", StringComparison.Ordinal);
            });
        var forbidden = new[]
        {
            "device-token",
            "device.key",
            "ca-bundle.pem",
            "identity.json",
            "identity/device",
            "id_rsa",
            "X509Certificate2",
            "Authorization: Bearer",
            "enrollment_token",
        };
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            foreach (var needle in forbidden)
            {
                Assert.DoesNotContain(needle, text, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    private static string ThisFile([System.Runtime.CompilerServices.CallerFilePath] string path = "") => path;
}
