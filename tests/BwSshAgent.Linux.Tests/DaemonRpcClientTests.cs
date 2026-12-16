using System.Diagnostics;
using System.Text;
using System.Text.Json;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;

namespace BwSshAgent.Linux.Tests;

public sealed class DaemonRpcClientTests
{
    private static DaemonClientOptions FastOptions(string socketPath, int requestMs = 3000, int connectMs = 1000) =>
        new(socketPath, TimeSpan.FromMilliseconds(connectMs), TimeSpan.FromMilliseconds(requestMs));

    [Fact]
    public async Task CallAsync_sends_newline_delimited_json_rpc_and_decodes_daemon_status()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "daemon.status" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["pid"] = 1234,
                ["uid"] = 1000,
                ["version"] = "0.1.0-dev",
                ["contract_version"] = "v1.5.0",
                ["socket"] = "/run/user/1000/ssh-ca/daemon.sock",
                ["config_path"] = "/home/alice/.config/ssh-ca/config.json",
                ["state_dir"] = "/home/alice/.local/state/ssh-ca",
                ["audit_dir"] = "/home/alice/.local/state/ssh-ca/audit",
                ["started_at"] = "2026-12-15T08:00:00Z",
            }),
            _ => FakeReply.Error(-32601, "unknown method " + method),
        });
        await using var client = new DaemonRpcClient(FastOptions(daemon.SocketPath));

        var status = await client.CallAsync<DaemonStatus>("daemon.status", null, CancellationToken.None);

        Assert.Equal(1234, status.Pid);
        Assert.Equal(1000, status.Uid);
        Assert.Equal("0.1.0-dev", status.Version);
        Assert.Equal("v1.5.0", status.ContractVersion);
        Assert.Equal("/run/user/1000/ssh-ca/daemon.sock", status.Socket);
        Assert.Equal(DateTimeOffset.Parse("2026-12-15T08:00:00Z"), status.StartedAt);

        var request = Assert.Single(daemon.Requests);
        Assert.Equal("daemon.status", request.Method);
        Assert.Contains("\"jsonrpc\":\"2.0\"", request.RawLine);
        Assert.Contains("\"id\":1", request.RawLine);
        Assert.DoesNotContain("\n", request.RawLine);
    }

    [Fact]
    public async Task CallAsync_decodes_full_device_status_with_thresholds()
    {
        const string deviceJson = """
        {
          "device_uuid": "0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b",
          "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
          "subject_account": "alice@corp.example.com",
          "client_type": "LINUX_GUI",
          "platform": "LINUX",
          "hostname": "alice-laptop.corp.example.com",
          "approval_capable": true,
          "approval_revoked_at": null,
          "last_seen_at": "2026-12-15T07:00:00Z",
          "last_approval_at": null,
          "revoked_at": null,
          "revocation_reason": null,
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
            "baseline": "2026-11-01T08:00:00Z",
            "last_observed_at": null,
            "deadline": "2026-12-31T08:00:00Z",
            "used_created_at_fallback": true,
            "last_observed_at_unknown": true,
            "elapsed_seconds": 1900800,
            "remaining_seconds": 3283200,
            "level": "NONE",
            "expired": false,
            "approaching": false
          },
          "activity_idle": {
            "threshold_seconds": 2592000,
            "baseline": "2026-12-15T07:00:00Z",
            "last_observed_at": "2026-12-15T07:00:00Z",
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
        """;
        await using var daemon = new FakeDaemon((method, _) =>
            method == "device.status" ? FakeReply.Result(JsonDocument.Parse(deviceJson).RootElement) : FakeReply.Error(-32601, "unknown"));
        await using var client = new DaemonRpcClient(FastOptions(daemon.SocketPath));

        var status = await client.CallAsync<DeviceStatus>("device.status", null, CancellationToken.None);

        Assert.Equal("0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b", status.DeviceUuid);
        Assert.Equal("c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f", status.SubjectUuid);
        Assert.Equal("alice@corp.example.com", status.SubjectAccount);
        Assert.True(status.ApprovalCapable);
        Assert.Equal(5184000, status.ApprovalIdleRevokeAfterSeconds);
        Assert.Equal(2592000, status.HeartbeatIdleRevokeAfterSeconds);
        Assert.NotNull(status.ApprovalIdle);
        Assert.Equal("NONE", status.ApprovalIdle!.Level);
        Assert.Equal(5184000, status.ApprovalIdle.ThresholdSeconds);
        Assert.True(status.ApprovalIdle.LastObservedAtUnknown);
        Assert.NotNull(status.ActivityIdle);
        Assert.Equal("NONE", status.ActivityIdle!.Level);
        Assert.True(status.ApprovalEnabled);
    }

    [Theory]
    [InlineData(-32700, DaemonRpcErrorKind.ParseError)]
    [InlineData(-32600, DaemonRpcErrorKind.InvalidRequest)]
    [InlineData(-32601, DaemonRpcErrorKind.MethodNotFound)]
    [InlineData(-32602, DaemonRpcErrorKind.InvalidParams)]
    [InlineData(-32603, DaemonRpcErrorKind.InternalError)]
    [InlineData(-32000, DaemonRpcErrorKind.Unavailable)]
    [InlineData(-32001, DaemonRpcErrorKind.Unauthorized)]
    [InlineData(-32003, DaemonRpcErrorKind.Forbidden)]
    [InlineData(-32004, DaemonRpcErrorKind.NotFound)]
    [InlineData(-32099, DaemonRpcErrorKind.Unknown)]
    public async Task CallAsync_maps_json_rpc_error_codes(int code, DaemonRpcErrorKind expected)
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Error(code, "sanitized message"));
        await using var client = new DaemonRpcClient(FastOptions(daemon.SocketPath));

        var ex = await Assert.ThrowsAsync<DaemonRpcException>(() =>
            client.CallAsync<DaemonStatus>("daemon.status", null, CancellationToken.None));

        Assert.Equal(DaemonErrorKind.Rpc, ex.Kind);
        Assert.Equal(code, ex.RpcCode);
        Assert.Equal(expected, ex.RpcErrorKind);
        Assert.Equal("sanitized message", ex.Message);
    }

    [Theory]
    [InlineData(-32010, DaemonRpcErrorKind.AuthFailed)]
    [InlineData(-32011, DaemonRpcErrorKind.AuthCancelled)]
    [InlineData(-32012, DaemonRpcErrorKind.AuthTimeout)]
    [InlineData(-32013, DaemonRpcErrorKind.AuthRateLimited)]
    [InlineData(-32014, DaemonRpcErrorKind.AuthBackoff)]
    [InlineData(-32015, DaemonRpcErrorKind.AuthHelperUnavailable)]
    [InlineData(-32016, DaemonRpcErrorKind.AuthInvalidState)]
    [InlineData(-32017, DaemonRpcErrorKind.AuthError)]
    [InlineData(-32020, DaemonRpcErrorKind.ApprovalReauthRequired)]
    [InlineData(-32021, DaemonRpcErrorKind.ApprovalConflict)]
    [InlineData(-32022, DaemonRpcErrorKind.ApprovalTimeout)]
    [InlineData(-32030, DaemonRpcErrorKind.LocalGrantReauthRequired)]
    [InlineData(-32031, DaemonRpcErrorKind.BreakGlassReauthRequired)]
    [InlineData(-32032, DaemonRpcErrorKind.BreakGlassInvalidRequest)]
    [InlineData(-32033, DaemonRpcErrorKind.BreakGlassUnavailable)]
    [InlineData(-32034, DaemonRpcErrorKind.BreakGlassNoCache)]
    public async Task CallAsync_maps_approval_localgrant_and_pam_error_codes(int code, DaemonRpcErrorKind expected)
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Error(code, "sanitized message"));
        await using var client = new DaemonRpcClient(FastOptions(daemon.SocketPath));

        var ex = await Assert.ThrowsAsync<DaemonRpcException>(() =>
            client.CallAsync<DaemonStatus>("approval.pending", null, CancellationToken.None));

        Assert.Equal(DaemonErrorKind.Rpc, ex.Kind);
        Assert.Equal(code, ex.RpcCode);
        Assert.Equal(expected, ex.RpcErrorKind);
    }

    [Fact]
    public async Task CallAsync_maps_missing_socket_to_connection_failed()
    {
        var socket = Path.Combine(Path.GetTempPath(), $"bwssh-missing-{Guid.NewGuid():N}.sock");
        await using var client = new DaemonRpcClient(FastOptions(socket, connectMs: 300));

        var ex = await Assert.ThrowsAsync<DaemonRpcException>(() =>
            client.CallAsync<DaemonStatus>("daemon.status", null, CancellationToken.None));

        Assert.Equal(DaemonErrorKind.ConnectionFailed, ex.Kind);
        Assert.Contains(socket, ex.Message);
    }

    [Fact]
    public async Task CallAsync_maps_request_timeout()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Hang());
        await using var client = new DaemonRpcClient(FastOptions(daemon.SocketPath, requestMs: 150));

        var stopwatch = Stopwatch.StartNew();
        var ex = await Assert.ThrowsAsync<DaemonRpcException>(() =>
            client.CallAsync<DaemonStatus>("daemon.status", null, CancellationToken.None));

        Assert.Equal(DaemonErrorKind.Timeout, ex.Kind);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(3));
    }

    [Fact]
    public async Task CallAsync_maps_server_disconnect()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Close());
        await using var client = new DaemonRpcClient(FastOptions(daemon.SocketPath));

        var ex = await Assert.ThrowsAsync<DaemonRpcException>(() =>
            client.CallAsync<DaemonStatus>("daemon.status", null, CancellationToken.None));

        Assert.Equal(DaemonErrorKind.Disconnected, ex.Kind);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"jsonrpc\":\"1.0\",\"id\":1,\"result\":{}}")]
    [InlineData("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}")]
    [InlineData("{\"jsonrpc\":\"2.0\",\"id\":1}")]
    [InlineData("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"wrong shape\"}")]
    public async Task CallAsync_maps_malformed_or_mismatched_response_to_protocol_error(string raw)
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Raw(raw));
        await using var client = new DaemonRpcClient(FastOptions(daemon.SocketPath));

        var ex = await Assert.ThrowsAsync<DaemonRpcException>(() =>
            client.CallAsync<DaemonStatus>("daemon.status", null, CancellationToken.None));

        Assert.Equal(DaemonErrorKind.Protocol, ex.Kind);
    }

    [Fact]
    public async Task CallAsync_rejects_oversized_response_line()
    {
        var huge = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"" + new string('x', 70 * 1024) + "\"}";
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Raw(huge));
        await using var client = new DaemonRpcClient(FastOptions(daemon.SocketPath));

        var ex = await Assert.ThrowsAsync<DaemonRpcException>(() =>
            client.CallAsync<DaemonStatus>("daemon.status", null, CancellationToken.None));

        Assert.Equal(DaemonErrorKind.Protocol, ex.Kind);
    }

    [Fact]
    public async Task CallAsync_propagates_caller_cancellation()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Hang());
        await using var client = new DaemonRpcClient(FastOptions(daemon.SocketPath, requestMs: 5000));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.CallAsync<DaemonStatus>("daemon.status", null, cts.Token));
    }
}
