using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Tests;

public sealed class BreakGlassViewModelTests
{
    private const string EntitlementId = TestJson.BreakGlassEntitlementId;
    private const string TargetHostname = "prod-db-01";
    private const string TargetIp = "10.0.30.8";
    private const string Principal = "alice";

    private static (BreakGlassViewModel Vm, FakePasswordPrompt Prompt, RecordingNotificationSink Sink) Create(
        FakeDaemon daemon,
        FakePasswordPrompt? prompt = null,
        RecordingNotificationSink? sink = null,
        Func<DateTimeOffset>? utcNow = null,
        Func<TimeSpan, CancellationToken, Task>? pollDelay = null,
        TimeSpan? activationResultTimeout = null,
        TimeSpan? activationPollInitialDelay = null,
        TimeSpan? activationPollMaxDelay = null)
    {
        var client = new DaemonRpcClient(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));
        var passwordPrompt = prompt ?? new FakePasswordPrompt();
        var notifications = sink ?? new RecordingNotificationSink();
        var vm = new BreakGlassViewModel(
            client,
            passwordPrompt,
            notifications,
            utcNow ?? (() => DateTimeOffset.Parse("2026-12-15T08:00:05Z")),
            InlineUiDispatcher.Instance,
            pollDelay ?? ((_, _) => Task.CompletedTask),
            activationResultTimeout,
            activationPollInitialDelay,
            activationPollMaxDelay);
        return (vm, passwordPrompt, notifications);
    }

    private static FakeReply Challenge(string authId = "auth-1") => FakeReply.Result(new Dictionary<string, object?>
    {
        ["status"] = "CHALLENGE",
        ["auth_id"] = authId,
        ["challenge"] = new Dictionary<string, object?> { ["prompt"] = "Password: ", ["echo"] = false },
        ["authenticated"] = false,
    });

    private static FakeReply AuthSuccess() => FakeReply.Result(new Dictionary<string, object?>
    {
        ["status"] = "SUCCESS",
        ["auth_method"] = "PASSWORD",
        ["authenticated"] = true,
    });

    private static FakeReply ActivationStart(
        string activationId = "act-1",
        string authId = "auth-1") => FakeReply.Result(new Dictionary<string, object?>
        {
            ["activation_id"] = activationId,
            ["status"] = "PENDING",
            ["auth_id"] = authId,
            ["challenge"] = new Dictionary<string, object?> { ["prompt"] = "Password: ", ["echo"] = false },
            ["auth_method"] = "PASSWORD",
        });

    private static FakeReply ActivationSucceeded(string activationId = "act-1") => FakeReply.Result(new Dictionary<string, object?>
    {
        ["activation_id"] = activationId,
        ["status"] = "SUCCEEDED",
        ["auth_method"] = "PASSWORD",
        ["agent_socket"] = "/run/user/1000/ssh-ca/agent.sock",
        ["certificate_file"] = "/run/user/1000/ssh-ca/ssh-ca-cert-xxxx/id_ed25519-cert.pub",
        ["certificate_serial"] = "1844674407370955162",
        ["valid_after"] = "2026-12-15T07:59:00Z",
        ["valid_before"] = "2026-12-16T08:00:00Z",
        ["public_key_fingerprint_sha256"] = "SHA256:bwsshBreakGlassFingerprint",
    });

    private static FakeReply ActivationFailed(string activationId = "act-1", string error = "PAM authentication failed") =>
        FakeReply.Result(new Dictionary<string, object?>
        {
            ["activation_id"] = activationId,
            ["status"] = "FAILED",
            ["error"] = error,
        });

    private static string AllVisibleText(BreakGlassViewModel vm, RecordingNotificationSink sink) =>
        string.Join("\n",
            vm.StateText,
            vm.ErrorText,
            vm.StatusMessageText,
            vm.LastActionText,
            vm.AlertText,
            vm.CacheStateText,
            vm.InitializedText,
            vm.CachedText,
            vm.EntitlementIdText,
            vm.EntitlementStatusText,
            vm.EntitlementWindowText,
            vm.EntitlementSourceText,
            vm.EntitlementEnabledText,
            vm.SubjectUuidText,
            vm.TargetUuidsText,
            vm.TargetText,
            vm.TargetUuidText,
            vm.TargetHostnameText,
            vm.TargetIpText,
            vm.PrincipalText,
            vm.RequestIdText,
            vm.SerialText,
            vm.FingerprintText,
            vm.ValidityText,
            vm.IssuedAtText,
            vm.LastRenewedText,
            vm.NextRenewalText,
            vm.LastReauthText,
            vm.ReauthRequiredText,
            vm.LastErrorText,
            vm.ActivationStatusText,
            vm.ActivationAgentSocketText,
            vm.ActivationCertificateFileText,
            vm.ActivationSerialText,
            vm.ActivationValidityText,
            vm.ActivationFingerprintText,
            vm.ActivationFailureText,
            string.Join("\n", sink.Notifications.Select(n => n.Title + "\n" + n.Message)));

    [Fact]
    public async Task Refresh_displays_status_entitlement_cache_times_and_reauth_fields_without_secrets()
    {
        var status = TestJson.Json($$"""
        {
          "initialized": true,
          "cached": true,
          "entitlement": {
            "entitlement_id": "{{EntitlementId}}",
            "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
            "not_before": "2026-12-15T00:00:00Z",
            "not_after": "2026-12-20T00:00:00Z",
            "ttl_seconds": 604800,
            "target_uuids": ["{{TestJson.TargetId}}"],
            "status": "ACTIVE",
            "last_refreshed_at": "2026-12-15T08:00:00Z",
            "source": "CA_GET",
            "enabled": true
          },
          "target_uuid": "{{TestJson.TargetId}}",
          "target_hostname": "{{TargetHostname}}",
          "target_ip": "{{TargetIp}}",
          "principal": "{{Principal}}",
          "request_id": "{{TestJson.RequestId}}",
          "serial": "1844674407370955162",
          "public_key_fingerprint_sha256": "SHA256:bwsshBreakGlassFingerprint",
          "valid_after": "2026-12-15T07:59:00Z",
          "valid_before": "2026-12-16T08:00:00Z",
          "issued_at": "2026-12-15T08:00:00Z",
          "last_renewed_at": "2026-12-15T08:00:00Z",
          "next_renewal_at": "2026-12-15T14:00:00Z",
          "last_reauth_at": "2026-12-15T08:00:00Z",
          "reauth_required": false,
          "last_error": "",
          "now": "2026-12-15T08:05:00Z",
          "private_key": "SHOULD_NOT_BE_DISPLAYED_PRIVATE_KEY",
          "certificate": "SHOULD_NOT_BE_DISPLAYED_CERTIFICATE_LINE",
          "token": "SHOULD_NOT_BE_DISPLAYED_TOKEN"
        }
        """);
        await using var daemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(status)
            : FakeReply.Error(-32601, "unknown " + method));
        var (vm, prompt, sink) = Create(daemon);

        Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));

        var statusRequest = Assert.Single(daemon.Requests);
        Assert.Equal("breakglass.status", statusRequest.Method);
        Assert.Equal("Ready", vm.StateText);
        Assert.Equal("Valid", vm.CacheStateText);
        Assert.Equal("Yes", vm.InitializedText);
        Assert.Equal("Yes", vm.CachedText);
        Assert.Equal(EntitlementId, vm.EntitlementIdText);
        Assert.Equal("ACTIVE", vm.EntitlementStatusText);
        Assert.Contains("2026-12-15 00:00:00 UTC", vm.EntitlementWindowText);
        Assert.Contains("2026-12-20 00:00:00 UTC", vm.EntitlementWindowText);
        Assert.Contains("604800s", vm.EntitlementWindowText);
        Assert.Contains("CA_GET", vm.EntitlementSourceText);
        Assert.Equal("Yes", vm.EntitlementEnabledText);
        Assert.Contains(TestJson.TargetId, vm.TargetUuidsText);
        Assert.Contains(TargetHostname, vm.TargetText);
        Assert.Contains(TestJson.TargetId, vm.TargetText);
        Assert.Contains(TargetIp, vm.TargetText);
        Assert.Equal(Principal, vm.PrincipalText);
        Assert.Equal(TestJson.RequestId, vm.RequestIdText);
        Assert.Equal("1844674407370955162", vm.SerialText);
        Assert.Equal("SHA256:bwsshBreakGlassFingerprint", vm.FingerprintText);
        Assert.Contains("2026-12-15 07:59:00 UTC", vm.ValidityText);
        Assert.Contains("2026-12-16 08:00:00 UTC", vm.ValidityText);
        Assert.Contains("2026-12-15 08:00:00 UTC", vm.IssuedAtText);
        Assert.Contains("2026-12-15 08:00:00 UTC", vm.LastRenewedText);
        Assert.Contains("2026-12-15 14:00:00 UTC", vm.NextRenewalText);
        Assert.Contains("2026-12-15 08:00:00 UTC", vm.LastReauthText);
        Assert.Contains("No", vm.ReauthRequiredText);
        Assert.Equal("—", vm.LastErrorText);
        Assert.True(vm.RequestEnabled);
        Assert.True(vm.RenewEnabled);
        Assert.True(vm.ReauthEnabled);
        Assert.True(vm.ActivateEnabled);
        Assert.True(vm.ClearEnabled);
        Assert.Empty(prompt.Challenges);
        var visible = AllVisibleText(vm, sink);
        Assert.DoesNotContain("SHOULD_NOT_BE_DISPLAYED_PRIVATE_KEY", visible);
        Assert.DoesNotContain("SHOULD_NOT_BE_DISPLAYED_CERTIFICATE_LINE", visible);
        Assert.DoesNotContain("SHOULD_NOT_BE_DISPLAYED_TOKEN", visible);
    }

    [Fact]
    public async Task Refresh_shows_no_cache_expired_revoked_reauth_required_and_last_error_states()
    {
        await using (var noCacheDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(TestJson.BreakGlassStatusJson(initialized: false, cached: false))
            : FakeReply.Error(-32601, "unknown")))
        {
            var (vm, _, _) = Create(noCacheDaemon);
            Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
            Assert.Equal("No BreakGlass cache", vm.StateText);
            Assert.Equal("No cache", vm.CacheStateText);
            Assert.Equal("No", vm.InitializedText);
            Assert.Equal("No", vm.CachedText);
            Assert.True(vm.RequestEnabled);
            Assert.False(vm.RenewEnabled);
            Assert.False(vm.ActivateEnabled);
            Assert.False(vm.ReauthEnabled);
            Assert.Contains("PAM re-authentication required", vm.ReauthRequiredText);
        }

        await using (var expiredDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(TestJson.BreakGlassStatusJson(
                initialized: true,
                cached: true,
                entitlementStatus: "EXPIRED",
                reauthRequired: true,
                lastError: "BreakGlass entitlement expired",
                validBefore: DateTimeOffset.Parse("2026-12-14T08:00:00Z")))
            : FakeReply.Error(-32601, "unknown")))
        {
            var (vm, _, _) = Create(expiredDaemon);
            Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
            Assert.Equal("Expired", vm.StateText);
            Assert.Equal("Expired", vm.CacheStateText);
            Assert.Contains("expired", vm.AlertText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("BreakGlass entitlement expired", vm.LastErrorText);
            Assert.Contains("Yes", vm.ReauthRequiredText);
            Assert.False(vm.RenewEnabled);
            Assert.False(vm.ActivateEnabled);
        }

        await using (var revokedDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(TestJson.BreakGlassStatusJson(
                initialized: true,
                cached: false,
                entitlementStatus: "REVOKED"))
            : FakeReply.Error(-32601, "unknown")))
        {
            var (vm, _, _) = Create(revokedDaemon);
            Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
            Assert.Equal("Revoked", vm.StateText);
            Assert.Equal("Revoked", vm.CacheStateText);
            Assert.Contains("revoked", vm.AlertText, StringComparison.OrdinalIgnoreCase);
            Assert.False(vm.RenewEnabled);
            Assert.False(vm.ActivateEnabled);
        }
    }

    [Fact]
    public async Task Refresh_maps_daemon_rpc_and_transport_errors_safely()
    {
        await using var rpcDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Error(-32033, "BreakGlass cache is unavailable")
            : FakeReply.Error(-32601, "unknown"));
        var (vm, _, _) = Create(rpcDaemon);
        Assert.False(await vm.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Equal("Error", vm.StateText);
        Assert.Contains("-32033", vm.ErrorText);
        Assert.Contains("unavailable", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.False(vm.RequestEnabled);
        Assert.False(vm.RenewEnabled);
        Assert.False(vm.ActivateEnabled);

        var missingSocket = Path.Combine(Path.GetTempPath(), $"bwssh-missing-bg-{Guid.NewGuid():N}.sock");
        var client = new DaemonRpcClient(new DaemonClientOptions(
            missingSocket,
            TimeSpan.FromMilliseconds(200),
            TimeSpan.FromMilliseconds(500)));
        var transportVm = new BreakGlassViewModel(
            client,
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"));
        Assert.False(await transportVm.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Equal("Unavailable", transportVm.StateText);
        Assert.Contains("daemon unavailable", transportVm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.False(transportVm.RequestEnabled);
        Assert.False(transportVm.ClearEnabled);
    }

    [Fact]
    public async Task Request_validates_confirmation_fields_and_ttl_before_pam_or_rpc()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Error(-32601, "should not be called"));
        var (vm, prompt, _) = Create(daemon);

        Assert.False(await vm.RequestAsync(
            EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, Principal,
            BreakGlassViewModel.DefaultTtlSeconds, confirmed: false,
            TestContext.Current.CancellationToken));
        Assert.Contains("explicit secondary confirmation", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(daemon.Requests);
        Assert.Empty(prompt.Challenges);

        Assert.False(await vm.RequestAsync(
            EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, Principal,
            299, confirmed: true,
            TestContext.Current.CancellationToken));
        Assert.Contains("between 300 and 604800", vm.ErrorText);
        Assert.Empty(daemon.Requests);
        Assert.Empty(prompt.Challenges);

        Assert.False(await vm.RequestAsync(
            EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, Principal,
            604801, confirmed: true,
            TestContext.Current.CancellationToken));
        Assert.Contains("between 300 and 604800", vm.ErrorText);
        Assert.Empty(daemon.Requests);
        Assert.Empty(prompt.Challenges);

        Assert.False(await vm.RequestAsync(
            "", TestJson.TargetId, TargetHostname, TargetIp, Principal,
            BreakGlassViewModel.DefaultTtlSeconds, confirmed: true,
            TestContext.Current.CancellationToken));
        Assert.Contains("requires entitlement_id", vm.ErrorText);
        Assert.Empty(daemon.Requests);
        Assert.Empty(prompt.Challenges);
    }

    [Fact]
    public async Task Request_validates_full_field_formats_before_pam_or_rpc_and_resets_confirmations()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Error(-32601, "should not be called"));
        var (vm, prompt, _) = Create(daemon);
        var token = TestContext.Current.CancellationToken;
        var invalidCases = new (string Entitlement, string TargetUuid, string Host, string Ip, string Principal)[]
        {
            ("bad/id", TestJson.TargetId, TargetHostname, TargetIp, Principal),
            (new string('a', 129), TestJson.TargetId, TargetHostname, TargetIp, Principal),
            (EntitlementId, "not-a-uuid", TargetHostname, TargetIp, Principal),
            (EntitlementId, TestJson.TargetId, "-bad host", TargetIp, Principal),
            (EntitlementId, TestJson.TargetId, TargetHostname, "not-an-ip", Principal),
            (EntitlementId, TestJson.TargetId, TargetHostname, "10.0.30.8/24", Principal),
            (EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, "bad principal"),
            (EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, TestJson.TargetId),
        };
        foreach (var c in invalidCases)
        {
            vm.RequestConfirmed = true;
            vm.ActivationConfirmed = true;
            Assert.False(await vm.RequestAsync(
                c.Entitlement, c.TargetUuid, c.Host, c.Ip, c.Principal,
                BreakGlassViewModel.DefaultTtlSeconds, confirmed: true, token));
            Assert.Contains("field is invalid", vm.ErrorText);
            Assert.False(vm.RequestConfirmed);
            Assert.False(vm.ActivationConfirmed);
            Assert.Empty(daemon.Requests);
            Assert.Empty(prompt.Challenges);
        }
    }

    [Fact]
    public async Task Request_uses_pam_then_exact_rpc_params_updates_status_and_never_leaks_secret()
    {
        const string secret = "breakglass-request-secret-123";
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        await using var daemon = new FakeDaemon((method, parameters) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => AuthSuccess(),
            "breakglass.request" => FakeReply.Result(TestJson.BreakGlassStatusJson(
                serial: "1844674407370955169",
                source: "CA_GET")),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, sink) = Create(daemon, prompt);
        vm.RequestConfirmed = true;
        vm.ActivationConfirmed = true;

        Assert.True(await vm.RequestAsync(
            EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, Principal,
            3600, confirmed: true,
            TestContext.Current.CancellationToken));
        Assert.False(vm.RequestConfirmed);
        Assert.False(vm.ActivationConfirmed);

        Assert.Equal(["auth.start", "auth.respond", "breakglass.request"],
            daemon.Requests.Select(r => r.Method).ToArray());
        var request = daemon.Requests.Single(r => r.Method == "breakglass.request");
        Assert.Equal(EntitlementId, TestJson.Param(request, "entitlement_id")!.Value.GetString());
        Assert.Equal(TestJson.TargetId, TestJson.Param(request, "target_uuid")!.Value.GetString());
        Assert.Equal(TargetHostname, TestJson.Param(request, "target_hostname")!.Value.GetString());
        Assert.Equal(TargetIp, TestJson.Param(request, "target_ip")!.Value.GetString());
        Assert.Equal(Principal, TestJson.Param(request, "principal")!.Value.GetString());
        Assert.Equal(3600, TestJson.Param(request, "ttl_seconds")!.Value.GetInt32());
        Assert.True(TestJson.Param(request, "confirmed")!.Value.GetBoolean());
        var respond = daemon.Requests.Single(r => r.Method == "auth.respond");
        Assert.Equal("auth-1", TestJson.Param(respond, "auth_id")!.Value.GetString());
        Assert.Equal(secret, TestJson.Param(respond, "response")!.Value.GetString());
        Assert.False(prompt.Challenges[0].Echo);
        Assert.Equal("Ready", vm.StateText);
        Assert.Contains("1844674407370955169", vm.SerialText);
        Assert.Contains("requested", vm.LastActionText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass cache requested" && n.Severity == NotificationSeverity.Success);
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
        Assert.DoesNotContain(secret, AllVisibleText(vm, sink));

        Assert.True(await vm.RequestAsync(
            EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, Principal,
            0, confirmed: true,
            TestContext.Current.CancellationToken));
        var defaultTtlRequest = daemon.Requests.Last(r => r.Method == "breakglass.request");
        Assert.Equal(BreakGlassViewModel.DefaultTtlSeconds, TestJson.Param(defaultTtlRequest, "ttl_seconds")!.Value.GetInt32());
    }

    [Fact]
    public async Task Request_pam_cancel_failure_and_daemon_errors_do_not_send_request_or_forge_audit()
    {
        var cancelledPrompt = new FakePasswordPrompt();
        cancelledPrompt.Responses.Enqueue(new PasswordPromptResult(true, null));
        await using (var cancelDaemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.cancel" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["status"] = "CANCELLED",
                ["authenticated"] = false,
            }),
            _ => FakeReply.Error(-32601, "unknown " + method),
        }))
        {
            var (vm, _, sink) = Create(cancelDaemon, cancelledPrompt);
            Assert.False(await vm.RequestAsync(
                EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, Principal,
                BreakGlassViewModel.DefaultTtlSeconds, confirmed: true,
                TestContext.Current.CancellationToken));
            Assert.Equal(["auth.start", "auth.cancel"], cancelDaemon.Requests.Select(r => r.Method).ToArray());
            Assert.Contains("cancelled", vm.StatusMessageText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(sink.Notifications, n => n.Severity == NotificationSeverity.Warning);
            Assert.DoesNotContain(cancelDaemon.Requests, r => r.Method == "breakglass.request");
        }

        await using (var failDaemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => FakeReply.Error(-32010, "local authentication failed"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        }))
        {
            var (vm, _, sink) = Create(failDaemon);
            Assert.False(await vm.RequestAsync(
                EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, Principal,
                BreakGlassViewModel.DefaultTtlSeconds, confirmed: true,
                TestContext.Current.CancellationToken));
            Assert.Contains("PAM authentication failed", vm.ErrorText);
            Assert.DoesNotContain(failDaemon.Requests, r => r.Method == "breakglass.request");
            Assert.Contains(sink.Notifications, n => n.Severity == NotificationSeverity.Error);
        }
    }

    [Theory]
    [InlineData(-32031, "PAM re-authentication required", "re-authentication required")]
    [InlineData(-32032, "BreakGlass request rejected", "invalid BreakGlass request")]
    [InlineData(-32033, "CA is unavailable", "unavailable")]
    [InlineData(-32034, "no BreakGlass cache metadata is available", "no BreakGlass cache metadata")]
    public async Task Request_maps_stable_breakglass_error_codes(int code, string daemonMessage, string expected)
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => AuthSuccess(),
            "breakglass.request" => FakeReply.Error(code, daemonMessage),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, sink) = Create(daemon);
        Assert.False(await vm.RequestAsync(
            EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, Principal,
            BreakGlassViewModel.DefaultTtlSeconds, confirmed: true,
            TestContext.Current.CancellationToken));
        Assert.Contains(code.ToString(), vm.ErrorText);
        Assert.Contains(expected, vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(daemonMessage, vm.ErrorText);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass request failed" && n.Severity == NotificationSeverity.Error);
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Renew_requires_confirmation_uses_pam_calls_rpc_with_confirmed_true_and_maps_errors()
    {
        const string secret = "breakglass-renew-secret";
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => AuthSuccess(),
            "breakglass.renew" => FakeReply.Result(TestJson.BreakGlassStatusJson(
                serial: "1844674407370955170")),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        var (vm, _, sink) = Create(daemon, prompt);

        Assert.False(await vm.RenewAsync(confirmed: false, TestContext.Current.CancellationToken));
        Assert.Contains("explicit confirmation", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(daemon.Requests);
        Assert.Empty(prompt.Challenges);

        vm.RequestConfirmed = true;
        vm.ActivationConfirmed = true;
        Assert.True(await vm.RenewAsync(confirmed: true, TestContext.Current.CancellationToken));
        Assert.False(vm.RequestConfirmed);
        Assert.False(vm.ActivationConfirmed);
        Assert.Equal(["auth.start", "auth.respond", "breakglass.renew"],
            daemon.Requests.Select(r => r.Method).ToArray());
        var renew = daemon.Requests.Single(r => r.Method == "breakglass.renew");
        Assert.True(TestJson.Param(renew, "confirmed")!.Value.GetBoolean());
        Assert.Contains("1844674407370955170", vm.SerialText);
        Assert.Contains("renewed", vm.LastActionText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass cache renewed" && n.Severity == NotificationSeverity.Success);
        Assert.DoesNotContain(secret, AllVisibleText(vm, sink));
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));

        await using var noCacheDaemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => AuthSuccess(),
            "breakglass.renew" => FakeReply.Error(-32034, "no cached BreakGlass certificate is available for renewal"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (noCacheVm, _, _) = Create(noCacheDaemon);
        Assert.False(await noCacheVm.RenewAsync(confirmed: true, TestContext.Current.CancellationToken));
        Assert.Contains("-32034", noCacheVm.ErrorText);
        Assert.Contains("no BreakGlass cache metadata", noCacheVm.ErrorText);
    }

    [Fact]
    public async Task Reauth_uses_pam_then_rpc_and_updates_reauth_required_state()
    {
        const string secret = "breakglass-reauth-secret";
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => AuthSuccess(),
            "breakglass.reauth" => FakeReply.Result(TestJson.BreakGlassStatusJson(reauthRequired: false)),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        var (vm, _, sink) = Create(daemon, prompt);

        Assert.True(await vm.ReauthenticateAsync(TestContext.Current.CancellationToken));
        Assert.Equal(["auth.start", "auth.respond", "breakglass.reauth"],
            daemon.Requests.Select(r => r.Method).ToArray());
        var reauth = daemon.Requests.Single(r => r.Method == "breakglass.reauth");
        Assert.NotNull(reauth.Params);
        Assert.Equal("No", vm.ReauthRequiredText);
        Assert.Contains("re-authentication recorded", vm.LastActionText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass re-authenticated");
        Assert.DoesNotContain(secret, AllVisibleText(vm, sink));
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("line\nbreak")]
    [InlineData("carriage\rreturn")]
    [InlineData("nul\0byte")]
    public async Task Activate_invalid_reason_blocks_before_pam_or_rpc(string? reason)
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Error(-32601, "should not be called"));
        var (vm, prompt, sink) = Create(daemon);
        vm.RequestConfirmed = true;
        vm.ActivationConfirmed = true;

        Assert.False(await vm.ActivateAsync(reason, confirmed: true, TestContext.Current.CancellationToken));
        Assert.False(vm.RequestConfirmed);
        Assert.False(vm.ActivationConfirmed);
        Assert.Contains("Activation reason", vm.ErrorText);
        Assert.Empty(daemon.Requests);
        Assert.Empty(prompt.Challenges);
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
        Assert.Empty(sink.Notifications);
    }

    [Fact]
    public async Task Activate_reason_longer_than_1024_characters_blocks_before_rpc()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Error(-32601, "should not be called"));
        var (vm, prompt, _) = Create(daemon);
        var reason = new string('a', 1025);

        Assert.False(await vm.ActivateAsync(reason, confirmed: true, TestContext.Current.CancellationToken));
        Assert.Contains("Activation reason", vm.ErrorText);
        Assert.Empty(daemon.Requests);
        Assert.Empty(prompt.Challenges);
    }

    [Fact]
    public async Task Activate_declined_confirmation_calls_daemon_with_confirmed_false_and_displays_failure()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
            "breakglass.activate" => FakeReply.Error(-32032, "BreakGlass activation requires explicit confirmation (confirmed=true)"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, prompt, sink) = Create(daemon);
        Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.True(vm.ActivateEnabled);
        vm.RequestConfirmed = true;
        vm.ActivationConfirmed = true;

        Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: false, TestContext.Current.CancellationToken));
        Assert.False(vm.RequestConfirmed);
        Assert.False(vm.ActivationConfirmed);

        var activate = daemon.Requests.Single(r => r.Method == "breakglass.activate");
        Assert.Equal("Primary CA outage", TestJson.Param(activate, "reason")!.Value.GetString());
        Assert.False(TestJson.Param(activate, "confirmed")!.Value.GetBoolean());
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("auth.", StringComparison.Ordinal));
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
        Assert.Empty(prompt.Challenges);
        Assert.Equal("FAILED", vm.ActivationStatusText);
        Assert.Contains("explicit confirmation", vm.ActivationFailureText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("-32032", vm.ErrorText);
        Assert.Contains("does not write audit events", vm.StatusMessageText);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass activation failed" && n.Severity == NotificationSeverity.Error);
    }

    [Theory]
    [InlineData(-32031, "PAM re-authentication required", "re-authentication required")]
    [InlineData(-32032, "BreakGlass entitlement revoked", "invalid BreakGlass request")]
    [InlineData(-32033, "BreakGlass cache is unavailable", "unavailable")]
    [InlineData(-32034, "no BreakGlass cache metadata is available", "no BreakGlass cache metadata")]
    public async Task Activate_daemon_errors_are_mapped_without_pam_or_forged_audit(
        int code,
        string daemonMessage,
        string expected)
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.activate" => FakeReply.Error(code, daemonMessage),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, prompt, sink) = Create(daemon);

        Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
        Assert.Contains(code.ToString(), vm.ErrorText);
        Assert.Contains(expected, vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(daemonMessage, vm.ErrorText);
        Assert.Empty(prompt.Challenges);
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("auth.", StringComparison.Ordinal));
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
        Assert.Equal("FAILED", vm.ActivationStatusText);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass activation failed" && n.Severity == NotificationSeverity.Error);
    }

    [Fact]
    public async Task Activate_no_cache_daemon_error_is_displayed_without_event_or_forgery()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson(initialized: false, cached: false)),
            "breakglass.activate" => FakeReply.Error(-32034, "no BreakGlass cache metadata is available"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, sink) = Create(daemon);
        Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Equal("No BreakGlass cache", vm.StateText);

        Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: false, TestContext.Current.CancellationToken));
        var activate = daemon.Requests.Single(r => r.Method == "breakglass.activate");
        Assert.False(TestJson.Param(activate, "confirmed")!.Value.GetBoolean());
        Assert.Contains("-32034", vm.ErrorText);
        Assert.Contains("no BreakGlass cache metadata", vm.ErrorText);
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass activation failed");
    }

    [Fact]
    public async Task Activate_pending_flow_polls_activation_result_and_displays_agent_certificate_info_without_secret()
    {
        const string secret = "breakglass-activate-secret-789";
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        var resultCalls = 0;
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.activate" => ActivationStart(),
            "auth.respond" => AuthSuccess(),
            "breakglass.activation_result" => Interlocked.Increment(ref resultCalls) == 1
                ? FakeReply.Result(new Dictionary<string, object?>
                {
                    ["activation_id"] = "act-1",
                    ["status"] = "PENDING",
                })
                : ActivationSucceeded(),
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, sink) = Create(daemon, prompt);
        vm.RequestConfirmed = true;
        vm.ActivationConfirmed = true;

        Assert.True(await vm.ActivateAsync("Primary CA outage; emergency maintenance", confirmed: true, TestContext.Current.CancellationToken));
        Assert.False(vm.RequestConfirmed);
        Assert.False(vm.ActivationConfirmed);

        Assert.Equal(["breakglass.activate", "auth.respond", "breakglass.activation_result", "breakglass.activation_result", "breakglass.status"],
            daemon.Requests.Select(r => r.Method).ToArray());
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "auth.start");
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
        var activate = daemon.Requests.Single(r => r.Method == "breakglass.activate");
        Assert.Equal("Primary CA outage; emergency maintenance", TestJson.Param(activate, "reason")!.Value.GetString());
        Assert.True(TestJson.Param(activate, "confirmed")!.Value.GetBoolean());
        var respond = daemon.Requests.Single(r => r.Method == "auth.respond");
        Assert.Equal("auth-1", TestJson.Param(respond, "auth_id")!.Value.GetString());
        Assert.Equal(secret, TestJson.Param(respond, "response")!.Value.GetString());
        Assert.False(prompt.Challenges[0].Echo);
        Assert.Equal("SUCCEEDED", vm.ActivationStatusText);
        Assert.Equal("/run/user/1000/ssh-ca/agent.sock", vm.ActivationAgentSocketText);
        Assert.Equal("/run/user/1000/ssh-ca/ssh-ca-cert-xxxx/id_ed25519-cert.pub", vm.ActivationCertificateFileText);
        Assert.Equal("1844674407370955162", vm.ActivationSerialText);
        Assert.Contains("2026-12-15 07:59:00 UTC", vm.ActivationValidityText);
        Assert.Contains("2026-12-16 08:00:00 UTC", vm.ActivationValidityText);
        Assert.Equal("SHA256:bwsshBreakGlassFingerprint", vm.ActivationFingerprintText);
        Assert.Equal("", vm.ActivationFailureText);
        Assert.Contains("succeeded", vm.LastActionText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("daemon recorded", vm.StatusMessageText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass activation succeeded" && n.Severity == NotificationSeverity.Success);
        Assert.DoesNotContain(secret, AllVisibleText(vm, sink));
    }

    [Fact]
    public async Task Activate_pam_cancel_calls_auth_cancel_queries_result_refreshes_status_and_reports_cancellation()
    {
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(true, null));
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.activate" => ActivationStart(),
            "auth.cancel" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["status"] = "CANCELLED",
                ["authenticated"] = false,
            }),
            "breakglass.activation_result" => ActivationFailed(error: "PAM authentication cancelled"),
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, sink) = Create(daemon, prompt);
        vm.RequestConfirmed = true;
        vm.ActivationConfirmed = true;

        Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
        Assert.False(vm.RequestConfirmed);
        Assert.False(vm.ActivationConfirmed);

        Assert.Contains(daemon.Requests, r => r.Method == "auth.cancel");
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "auth.respond");
        Assert.Contains(daemon.Requests, r => r.Method == "breakglass.activation_result");
        Assert.Contains(daemon.Requests, r => r.Method == "breakglass.status");
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
        var cancel = daemon.Requests.Single(r => r.Method == "auth.cancel");
        Assert.Equal("auth-1", TestJson.Param(cancel, "auth_id")!.Value.GetString());
        Assert.Equal("FAILED", vm.ActivationStatusText);
        Assert.Contains("PAM authentication cancelled", vm.ActivationFailureText);
        Assert.Contains("PAM authentication cancelled", vm.ErrorText);
        Assert.Contains("does not write audit events", vm.StatusMessageText);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass activation cancelled" && n.Severity == NotificationSeverity.Warning);
    }

    [Fact]
    public async Task Activate_pam_failure_queries_activation_result_and_displays_failed_reason()
    {
        const string secret = "breakglass-activate-bad-secret";
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.activate" => ActivationStart(),
            "auth.respond" => FakeReply.Error(-32010, "local authentication failed"),
            "breakglass.activation_result" => ActivationFailed(error: "PAM authentication failed"),
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, sink) = Create(daemon, prompt);
        vm.RequestConfirmed = true;
        vm.ActivationConfirmed = true;

        Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
        Assert.False(vm.RequestConfirmed);
        Assert.False(vm.ActivationConfirmed);
        Assert.Contains(daemon.Requests, r => r.Method == "breakglass.activation_result");
        Assert.Contains(daemon.Requests, r => r.Method == "breakglass.status");
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
        Assert.Equal("FAILED", vm.ActivationStatusText);
        Assert.Contains("PAM authentication failed", vm.ActivationFailureText);
        Assert.Contains("PAM authentication failed", vm.ErrorText);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass activation failed" && n.Severity == NotificationSeverity.Error);
        Assert.DoesNotContain(secret, AllVisibleText(vm, sink));
    }

    [Fact]
    public async Task Activate_entitlement_inactive_and_device_revoked_show_alerts_and_disable_actions()
    {
        await using (var revokedDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(TestJson.BreakGlassStatusJson(initialized: true, cached: false, entitlementStatus: "REVOKED"))
            : FakeReply.Error(-32601, "unknown")))
        {
            var (vm, prompt, _) = Create(revokedDaemon);
            Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
            Assert.Contains("revoked", vm.AlertText, StringComparison.OrdinalIgnoreCase);
            Assert.False(vm.RenewEnabled);
            Assert.False(vm.ActivateEnabled);
            var before = revokedDaemon.Requests.Count;
            Assert.False(await vm.RenewAsync(confirmed: true, TestContext.Current.CancellationToken));
            Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
            Assert.Equal(before, revokedDaemon.Requests.Count);
            Assert.Empty(prompt.Challenges);
        }

        await using (var expiredDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(TestJson.BreakGlassStatusJson(initialized: true, cached: true, entitlementStatus: "EXPIRED"))
            : FakeReply.Error(-32601, "unknown")))
        {
            var (vm, _, _) = Create(expiredDaemon);
            Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
            Assert.Contains("expired", vm.AlertText, StringComparison.OrdinalIgnoreCase);
            Assert.False(vm.RenewEnabled);
            Assert.False(vm.ActivateEnabled);
        }

        await using var healthyDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(TestJson.BreakGlassStatusJson())
            : FakeReply.Error(-32601, "unknown"));
        var (healthyVm, healthyPrompt, _) = Create(healthyDaemon);
        Assert.True(await healthyVm.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.True(healthyVm.ActivateEnabled);
        healthyVm.SetDeviceRevoked(true, "lost laptop");
        Assert.True(healthyVm.IsDeviceRevoked);
        Assert.Contains("Device revoked", healthyVm.AlertText);
        Assert.Contains("lost laptop", healthyVm.AlertText);
        Assert.Equal("Disabled", healthyVm.StateText);
        Assert.Equal("Disabled (device revoked)", healthyVm.CacheStateText);
        Assert.False(healthyVm.RequestEnabled);
        Assert.False(healthyVm.RenewEnabled);
        Assert.False(healthyVm.ReauthEnabled);
        Assert.False(healthyVm.ActivateEnabled);
        Assert.True(healthyVm.ClearEnabled);
        Assert.False(await healthyVm.RequestAsync(
            EntitlementId, TestJson.TargetId, TargetHostname, TargetIp, Principal,
            BreakGlassViewModel.DefaultTtlSeconds, confirmed: true,
            TestContext.Current.CancellationToken));
        Assert.Contains("Device revoked", healthyVm.ErrorText);
        Assert.Empty(healthyPrompt.Challenges);
        healthyVm.SetDeviceRevoked(false, null);
        Assert.Equal("", healthyVm.AlertText);
        Assert.True(healthyVm.ActivateEnabled);
    }

    [Fact]
    public async Task Activate_disabled_for_expired_or_not_yet_valid_cached_certificate_with_warning()
    {
        await using (var expiredCertDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(TestJson.BreakGlassStatusJson(
                initialized: true,
                cached: true,
                entitlementStatus: "ACTIVE",
                validBefore: DateTimeOffset.Parse("2026-12-15T07:00:00Z")))
            : FakeReply.Error(-32601, "unknown")))
        {
            var (vm, prompt, _) = Create(expiredCertDaemon);
            Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
            Assert.Equal("Expired", vm.CacheStateText);
            Assert.Contains("expired", vm.AlertText, StringComparison.OrdinalIgnoreCase);
            Assert.True(vm.RenewEnabled == false);
            Assert.False(vm.ActivateEnabled);
            var before = expiredCertDaemon.Requests.Count;
            Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
            Assert.Equal(before, expiredCertDaemon.Requests.Count);
            Assert.Empty(prompt.Challenges);
        }

        await using (var notYetValidDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(TestJson.BreakGlassStatusJson(
                initialized: true,
                cached: true,
                entitlementStatus: "ACTIVE",
                now: DateTimeOffset.Parse("2026-12-15T07:00:00Z")))
            : FakeReply.Error(-32601, "unknown")))
        {
            var (vm, prompt, _) = Create(notYetValidDaemon);
            Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
            Assert.Equal("Not yet valid", vm.CacheStateText);
            Assert.Contains("not valid yet", vm.AlertText, StringComparison.OrdinalIgnoreCase);
            Assert.False(vm.RenewEnabled);
            Assert.False(vm.ActivateEnabled);
            var before = notYetValidDaemon.Requests.Count;
            Assert.False(await vm.RenewAsync(confirmed: true, TestContext.Current.CancellationToken));
            Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
            Assert.Equal(before, notYetValidDaemon.Requests.Count);
            Assert.Empty(prompt.Challenges);
        }

        await using (var scheduledDaemon = new FakeDaemon((method, _) => method == "breakglass.status"
            ? FakeReply.Result(TestJson.BreakGlassStatusJson(
                initialized: true,
                cached: true,
                entitlementStatus: "SCHEDULED"))
            : FakeReply.Error(-32601, "unknown")))
        {
            var (vm, prompt, _) = Create(scheduledDaemon);
            Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
            Assert.Contains("not active", vm.AlertText, StringComparison.OrdinalIgnoreCase);
            Assert.False(vm.RenewEnabled);
            Assert.False(vm.ActivateEnabled);
            var before = scheduledDaemon.Requests.Count;
            Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
            Assert.Equal(before, scheduledDaemon.Requests.Count);
            Assert.Empty(prompt.Challenges);
        }
    }

    [Fact]
    public async Task Renew_disabled_for_non_executable_cache_before_pam_or_rpc()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson(
                initialized: true,
                cached: true,
                entitlementStatus: "ACTIVE",
                omitValidBefore: true)),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, prompt, _) = Create(daemon);
        Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.False(vm.RenewEnabled);
        Assert.False(vm.ActivateEnabled);
        var before = daemon.Requests.Count;
        Assert.False(await vm.RenewAsync(confirmed: true, TestContext.Current.CancellationToken));
        Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
        Assert.Equal(before, daemon.Requests.Count);
        Assert.Empty(prompt.Challenges);
        Assert.Contains("disabled", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Activate_poll_waits_through_slow_pending_past_old_limit_and_succeeds()
    {
        const string secret = "breakglass-slow-success-secret";
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        var now = DateTimeOffset.Parse("2026-12-15T08:00:05Z");
        var resultCalls = 0;
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.activate" => ActivationStart(),
            "auth.respond" => AuthSuccess(),
            "breakglass.activation_result" => Interlocked.Increment(ref resultCalls) <= 25
                ? FakeReply.Result(new Dictionary<string, object?>
                {
                    ["activation_id"] = "act-1",
                    ["status"] = "PENDING",
                })
                : ActivationSucceeded(),
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        Task Delay(TimeSpan delay, CancellationToken _)
        {
            now += delay;
            return Task.CompletedTask;
        }
        var (vm, _, sink) = Create(
            daemon,
            prompt,
            utcNow: () => now,
            pollDelay: Delay,
            activationResultTimeout: TimeSpan.FromSeconds(5),
            activationPollInitialDelay: TimeSpan.FromMilliseconds(1),
            activationPollMaxDelay: TimeSpan.FromMilliseconds(2));

        Assert.True(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
        Assert.True(resultCalls >= 26);
        Assert.Equal("SUCCEEDED", vm.ActivationStatusText);
        Assert.Equal("", vm.ActivationFailureText);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass activation succeeded");
        Assert.DoesNotContain(secret, AllVisibleText(vm, sink));
    }

    [Fact]
    public async Task Activate_poll_reports_slow_failure_and_explicit_timeout_without_marking_pending_failed()
    {
        var now = DateTimeOffset.Parse("2026-12-15T08:00:05Z");
        var failCalls = 0;
        await using (var failDaemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.activate" => ActivationStart(),
            "auth.respond" => AuthSuccess(),
            "breakglass.activation_result" => Interlocked.Increment(ref failCalls) <= 3
                ? FakeReply.Result(new Dictionary<string, object?>
                {
                    ["activation_id"] = "act-1",
                    ["status"] = "PENDING",
                })
                : ActivationFailed(error: "PAM authentication failed"),
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
            _ => FakeReply.Error(-32601, "unknown " + method),
        }))
        {
            Task Delay(TimeSpan delay, CancellationToken _)
            {
                now += delay;
                return Task.CompletedTask;
            }
            var (vm, _, sink) = Create(
                failDaemon,
                utcNow: () => now,
                pollDelay: Delay,
                activationResultTimeout: TimeSpan.FromSeconds(5),
                activationPollInitialDelay: TimeSpan.FromMilliseconds(1),
                activationPollMaxDelay: TimeSpan.FromMilliseconds(2));
            Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
            Assert.True(failCalls >= 4);
            Assert.Equal("FAILED", vm.ActivationStatusText);
            Assert.Contains("PAM authentication failed", vm.ActivationFailureText);
            Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass activation failed");
        }

        var timeoutNow = DateTimeOffset.Parse("2026-12-15T08:00:05Z");
        var pendingCalls = 0;
        await using (var pendingDaemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.activate" => ActivationStart(),
            "auth.respond" => AuthSuccess(),
            "breakglass.activation_result" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["activation_id"] = "act-1",
                ["status"] = "PENDING",
            }),
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
            _ => FakeReply.Error(-32601, "unknown " + method),
        }))
        {
            Task Delay(TimeSpan delay, CancellationToken _)
            {
                timeoutNow += delay;
                return Task.CompletedTask;
            }
            var (vm, _, sink) = Create(
                pendingDaemon,
                utcNow: () => timeoutNow,
                pollDelay: Delay,
                activationResultTimeout: TimeSpan.FromMilliseconds(250),
                activationPollInitialDelay: TimeSpan.FromMilliseconds(100),
                activationPollMaxDelay: TimeSpan.FromMilliseconds(100));
            Assert.False(await vm.ActivateAsync("Primary CA outage", confirmed: true, TestContext.Current.CancellationToken));
            pendingCalls = pendingDaemon.Requests.Count(r => r.Method == "breakglass.activation_result");
            Assert.True(pendingCalls >= 2);
            Assert.Equal("TIMEOUT", vm.ActivationStatusText);
            Assert.Contains("Timed out", vm.ActivationFailureText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("status PENDING", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("status PENDING", vm.ActivationFailureText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass activation timed out");
            Assert.NotEqual("FAILED", vm.ActivationStatusText);
        }
    }

    [Fact]
    public async Task Clear_calls_daemon_clear_refreshes_to_no_cache_and_notifies()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
            "breakglass.clear" => FakeReply.Result(TestJson.BreakGlassStatusJson(initialized: false, cached: false)),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, prompt, sink) = Create(daemon);
        Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Equal("Ready", vm.StateText);

        Assert.True(await vm.ClearAsync(TestContext.Current.CancellationToken));

        var clear = daemon.Requests.Single(r => r.Method == "breakglass.clear");
        Assert.NotNull(clear.Params);
        Assert.Empty(prompt.Challenges);
        Assert.Equal("No BreakGlass cache", vm.StateText);
        Assert.Equal("No cache", vm.CacheStateText);
        Assert.Equal("No", vm.InitializedText);
        Assert.Equal("No", vm.CachedText);
        Assert.Equal("—", vm.ActivationStatusText);
        Assert.Contains("Cleared BreakGlass", vm.LastActionText);
        Assert.Contains(sink.Notifications, n => n.Title == "BreakGlass cache cleared" && n.Severity == NotificationSeverity.Warning);
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task PollStatus_updates_fields_and_stale_poll_does_not_overwrite_action_result()
    {
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        var statusCalls = 0;
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "breakglass.status")
            {
                var call = Interlocked.Increment(ref statusCalls);
                if (call == 1)
                {
                    pollEntered.Set();
                    releasePoll.Wait(TimeSpan.FromSeconds(5));
                    return FakeReply.Result(TestJson.BreakGlassStatusJson(reauthRequired: true));
                }
                return FakeReply.Result(TestJson.BreakGlassStatusJson(reauthRequired: false));
            }
            if (method == "auth.start") return Challenge();
            if (method == "auth.respond") return AuthSuccess();
            if (method == "breakglass.reauth") return FakeReply.Result(TestJson.BreakGlassStatusJson(reauthRequired: false));
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var (vm, _, _) = Create(daemon);
        var token = TestContext.Current.CancellationToken;

        var pollTask = vm.PollStatusAsync(token);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), token));
        Assert.True(await vm.ReauthenticateAsync(token));
        Assert.Contains("re-authentication recorded", vm.LastActionText, StringComparison.OrdinalIgnoreCase);
        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.Equal("No", vm.ReauthRequiredText);
        Assert.Contains("re-authentication recorded", vm.LastActionText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Source_has_no_direct_ca_network_file_access_or_client_audit_forgery()
    {
        var sourceRoot = Path.GetFullPath(Path.Combine(ThisFile(), "..", "..", "..", "src", "BwSshAgent.Linux"));
        var files = Directory.GetFiles(sourceRoot, "BreakGlass*.cs", SearchOption.AllDirectories);
        Assert.NotEmpty(files);
        var forbidden = new[]
        {
            "HttpClient",
            "WebRequest",
            "WebClient",
            "System.Net.Http",
            "Socket(",
            "File.",
            "Directory.",
            "Environment.GetFolderPath",
            "Process.Start",
            "/v1/break-glass",
            "/v1/certificates",
            "\"audit.",
            "\"approval.",
            "\"localgrant.",
            "APPROVAL_GRANTED",
            "APPROVAL_DENIED",
            "LOCAL_GRANT",
            "BREAK_GLASS_ACTIVATION\":",
        };
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            foreach (var needle in forbidden)
            {
                Assert.DoesNotContain(needle, text, StringComparison.Ordinal);
            }
        }
        var axaml = File.ReadAllText(Path.Combine(sourceRoot, "MainWindow.axaml"));
        Assert.Contains("BreakGlass", axaml);
        Assert.Contains("BreakGlass.AlertText", axaml);
        Assert.Contains("BreakGlass.RequestEnabled", axaml);
        Assert.Contains("BreakGlass.ActivateEnabled", axaml);
        Assert.DoesNotContain("HttpClient", axaml);
    }

    private static string ThisFile([System.Runtime.CompilerServices.CallerFilePath] string path = "") => path;
}
