using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Tests;

public sealed class LocalGrantViewModelTests
{
    private static (LocalGrantViewModel Vm, FakePasswordPrompt Prompt, RecordingNotificationSink Sink) Create(
        FakeDaemon daemon,
        FakePasswordPrompt? prompt = null,
        RecordingNotificationSink? sink = null)
    {
        var client = new DaemonRpcClient(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));
        var passwordPrompt = prompt ?? new FakePasswordPrompt();
        var notifications = sink ?? new RecordingNotificationSink();
        var vm = new LocalGrantViewModel(
            client,
            passwordPrompt,
            notifications,
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"));
        return (vm, passwordPrompt, notifications);
    }

    private static FakeReply Challenge() => FakeReply.Result(new Dictionary<string, object?>
    {
        ["status"] = "CHALLENGE",
        ["auth_id"] = "auth-1",
        ["challenge"] = new Dictionary<string, object?> { ["prompt"] = "Password: ", ["echo"] = false },
        ["authenticated"] = false,
    });

    private static FakeReply AuthSuccess() => FakeReply.Result(new Dictionary<string, object?>
    {
        ["status"] = "SUCCESS",
        ["auth_method"] = "PASSWORD",
        ["authenticated"] = true,
    });

    private static FakeReply EnableResult(bool enabled = true) => FakeReply.Result(new Dictionary<string, object?>
    {
        ["status"] = new Dictionary<string, object?>
        {
            ["auto_sign_enabled"] = enabled,
            ["requires_reauth"] = false,
            ["reauthenticated"] = true,
            ["ttl_minutes"] = 20,
            ["default_ttl_minutes"] = 15,
            ["min_ttl_minutes"] = 1,
            ["max_ttl_minutes"] = 1440,
            ["active_grant_count"] = 0,
            ["reauthenticated_at"] = "2026-12-15T08:00:05Z",
            ["last_reauth_purpose"] = "enable_auto_sign",
            ["store_path"] = "/run/user/1000/ssh-ca/local-grants.json",
        },
        ["reauthenticated_at"] = "2026-12-15T08:00:05Z",
    });

    [Fact]
    public async Task Refresh_displays_scope_status_ttl_runtime_only_and_lock_hint_without_signature_secret()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "localgrant.list" => FakeReply.Result(TestJson.LocalGrantListJson()),
            "localgrant.status" => FakeReply.Result(TestJson.LocalGrantStatusJson(
                autoSignEnabled: false,
                requiresReauth: true,
                activeGrantCount: 1,
                lastClearReason: "lock",
                lastClearAt: DateTimeOffset.Parse("2026-12-15T07:59:00Z"))),
            _ => FakeReply.Error(-32601, "unknown"),
        });
        var (vm, _, _) = Create(daemon);

        Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
        var grant = Assert.Single(vm.Grants);
        Assert.Equal(TestJson.GrantId, grant.GrantId);
        Assert.Contains("device " + TestJson.DeviceId, grant.ScopeText);
        Assert.Contains("process uid=1000", grant.ScopeText);
        Assert.Contains("target " + TestJson.TargetId, grant.ScopeText);
        Assert.Contains("principal deploy", grant.ScopeText);
        Assert.Contains("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", grant.ScopeText);
        Assert.Contains("2026-12-15 08:15:00 UTC", grant.ExpiresText);
        Assert.Equal("14m 55s", grant.RemainingText);
        Assert.DoesNotContain("SHOULD_NOT_BE_DISPLAYED_SIGNATURE_SECRET", grant.ScopeText);
        Assert.DoesNotContain("SHOULD_NOT_BE_DISPLAYED_SIGNATURE_SECRET", grant.SummaryText);
        Assert.Equal("Disabled", vm.AutoSignStatusText);
        Assert.Contains("PAM re-authentication required", vm.ReauthStatusText);
        Assert.Contains("default 15 min", vm.TtlText);
        Assert.Contains("1–1440 min", vm.TtlText);
        Assert.Contains("1 active", vm.ActiveGrantCountText);
        Assert.Contains("lock", vm.LastClearText);
        Assert.Contains("Screen lock cleared LocalGrants", vm.ClearReasonHintText);
        Assert.Contains("runtime-only", vm.RuntimeOnlyNotice);
        Assert.Contains("永久批准 ≠ 永久证书", vm.PermanentApprovalNotice);
        Assert.Contains("local-grants.json", vm.StorePathText);
        Assert.DoesNotContain("SHOULD_NOT_BE_DISPLAYED_SIGNATURE_SECRET", vm.ErrorText);
        Assert.DoesNotContain("SHOULD_NOT_BE_DISPLAYED_SIGNATURE_SECRET", vm.StatusMessageText);
    }

    [Fact]
    public async Task Enable_requires_explicit_secondary_confirmation_and_valid_ttl_before_pam_or_rpc()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Error(-32601, "should not be called"));
        var (vm, prompt, _) = Create(daemon);

        Assert.False(await vm.EnableAutoSignAsync(15, confirmed: false, reenable: false, TestContext.Current.CancellationToken));
        Assert.Contains("explicit secondary confirmation", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(daemon.Requests);
        Assert.Empty(prompt.Challenges);

        Assert.False(await vm.EnableAutoSignAsync(1441, confirmed: true, reenable: false, TestContext.Current.CancellationToken));
        Assert.Contains("between 1 and 1440", vm.ErrorText);
        Assert.Empty(daemon.Requests);
        Assert.Empty(prompt.Challenges);
    }

    [Fact]
    public async Task Enable_reenable_and_reauth_use_pam_then_daemon_rpc_and_never_leak_secret()
    {
        const string secret = "pam-secret-456";
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        await using var daemon = new FakeDaemon((method, parameters) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => AuthSuccess(),
            "localgrant.enable" => EnableResult(),
            "localgrant.reenable" => EnableResult(),
            "localgrant.reauth" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["status"] = new Dictionary<string, object?>
                {
                    ["auto_sign_enabled"] = true,
                    ["requires_reauth"] = false,
                    ["reauthenticated"] = true,
                    ["ttl_minutes"] = 15,
                    ["default_ttl_minutes"] = 15,
                    ["min_ttl_minutes"] = 1,
                    ["max_ttl_minutes"] = 1440,
                    ["active_grant_count"] = 0,
                    ["reauthenticated_at"] = "2026-12-15T08:00:05Z",
                    ["last_reauth_purpose"] = "unlock",
                },
                ["purpose"] = "unlock",
                ["reauthenticated_at"] = "2026-12-15T08:00:05Z",
            }),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, sink) = Create(daemon, prompt);

        Assert.True(await vm.EnableAutoSignAsync(20, confirmed: true, reenable: false, TestContext.Current.CancellationToken));
        Assert.Equal("localgrant.enable", daemon.Requests[^1].Method);
        var enableParams = daemon.Requests[^1];
        Assert.True(TestJson.Param(enableParams, "confirmed")!.Value.GetBoolean());
        Assert.Equal(20, TestJson.Param(enableParams, "ttl_minutes")!.Value.GetInt32());
        Assert.Contains("Enabled", vm.LastActionText);
        Assert.Contains("永久批准 ≠ 永久证书", vm.StatusMessageText);
        Assert.False(prompt.Challenges[0].Echo);

        Assert.True(await vm.EnableAutoSignAsync(20, confirmed: true, reenable: true, TestContext.Current.CancellationToken));
        Assert.Equal("localgrant.reenable", daemon.Requests[^1].Method);

        Assert.True(await vm.ReauthenticateAsync("unlock", TestContext.Current.CancellationToken));
        Assert.Equal("localgrant.reauth", daemon.Requests[^1].Method);
        Assert.Equal("unlock", TestJson.Param(daemon.Requests[^1], "purpose")!.Value.GetString());
        Assert.Contains("Re-authenticated", vm.LastActionText);
        Assert.Equal(3, sink.Notifications.Count);
        Assert.DoesNotContain(secret, vm.ErrorText);
        Assert.DoesNotContain(secret, vm.StatusMessageText);
        Assert.DoesNotContain(secret, vm.LastActionText);
        Assert.DoesNotContain(sink.Notifications, n => n.Message.Contains(secret, StringComparison.Ordinal));
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Enable_pam_cancel_and_failure_do_not_change_auto_sign()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.cancel" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["status"] = "CANCELLED",
                ["authenticated"] = false,
            }),
            "auth.respond" => FakeReply.Error(-32010, "local authentication failed"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });

        var cancelledPrompt = new FakePasswordPrompt();
        cancelledPrompt.Responses.Enqueue(new PasswordPromptResult(true, null));
        var (vmCancel, _, _) = Create(daemon, cancelledPrompt);
        Assert.False(await vmCancel.EnableAutoSignAsync(15, confirmed: true, reenable: false, TestContext.Current.CancellationToken));
        Assert.Contains("cancelled", vmCancel.StatusMessageText, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(["auth.start", "auth.cancel"], daemon.Requests.Select(r => r.Method).ToArray());

        await using var failDaemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => FakeReply.Error(-32010, "local authentication failed"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vmFail, _, _) = Create(failDaemon);
        Assert.False(await vmFail.EnableAutoSignAsync(15, confirmed: true, reenable: false, TestContext.Current.CancellationToken));
        Assert.Contains("PAM authentication failed", vmFail.ErrorText);
        Assert.DoesNotContain(failDaemon.Requests, r => r.Method.StartsWith("localgrant.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Clear_removes_grants_reports_cleared_count_and_requires_reauth_hint()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "localgrant.list" => FakeReply.Result(TestJson.LocalGrantListJson()),
            "localgrant.status" => FakeReply.Result(TestJson.LocalGrantStatusJson(autoSignEnabled: true, requiresReauth: false, reauthenticated: true)),
            "localgrant.clear" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["status"] = new Dictionary<string, object?>
                {
                    ["auto_sign_enabled"] = false,
                    ["requires_reauth"] = true,
                    ["reauthenticated"] = false,
                    ["ttl_minutes"] = 15,
                    ["default_ttl_minutes"] = 15,
                    ["min_ttl_minutes"] = 1,
                    ["max_ttl_minutes"] = 1440,
                    ["active_grant_count"] = 0,
                    ["last_clear_reason"] = "manual_revoke",
                    ["last_clear_at"] = "2026-12-15T08:00:05Z",
                    ["store_path"] = "/run/user/1000/ssh-ca/local-grants.json",
                },
                ["cleared_grants"] = 2,
                ["now"] = "2026-12-15T08:00:05Z",
            }),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, prompt, sink) = Create(daemon);
        Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Single(vm.Grants);

        Assert.True(await vm.ClearAsync(disableAutoSign: true, TestContext.Current.CancellationToken));
        Assert.Empty(vm.Grants);
        var clear = daemon.Requests.Single(r => r.Method == "localgrant.clear");
        Assert.True(TestJson.Param(clear, "disable_auto_sign")!.Value.GetBoolean());
        Assert.Empty(prompt.Challenges);
        Assert.Contains("Cleared 2 LocalGrant", vm.LastActionText);
        Assert.Contains("disabled auto-sign", vm.LastActionText);
        Assert.Contains("PAM re-authentication is required", vm.LastActionText);
        Assert.Equal("Disabled", vm.AutoSignStatusText);
        Assert.Contains("manually cleared", vm.ClearReasonHintText);
        Assert.Contains("runtime-only", vm.StatusMessageText);
        Assert.Contains(sink.Notifications, n => n.Title == "LocalGrants cleared" && n.Severity == NotificationSeverity.Warning);
    }

    [Fact]
    public async Task GetGrant_queries_localgrant_get_and_displays_selected_scope()
    {
        var status = TestJson.LocalGrantStatusJson(autoSignEnabled: true, requiresReauth: false, reauthenticated: true, activeGrantCount: 1);
        var getResult = TestJson.Json($$"""
        {
          "status": {{status.GetProperty("status").GetRawText()}},
          "grant": {{TestJson.LocalGrantViewJson().GetRawText()}},
          "now": "2026-12-15T08:00:05Z"
        }
        """);
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "localgrant.get" => FakeReply.Result(getResult),
            _ => FakeReply.Error(-32601, "unknown"),
        });
        var (vm, _, _) = Create(daemon);

        Assert.True(await vm.GetGrantAsync(TestJson.GrantId, TestContext.Current.CancellationToken));
        var get = daemon.Requests.Single(r => r.Method == "localgrant.get");
        Assert.Equal(TestJson.GrantId, TestJson.Param(get, "grant_id")!.Value.GetString());
        Assert.NotNull(vm.SelectedGrant);
        Assert.Equal(TestJson.GrantId, vm.SelectedGrant!.GrantId);
        Assert.Contains("principal deploy", vm.SelectedGrant.ScopeText);
        Assert.Contains("expires 2026-12-15 08:15:00 UTC", vm.SelectedGrantText);
        Assert.DoesNotContain("SHOULD_NOT_BE_DISPLAYED_SIGNATURE_SECRET", vm.SelectedGrantText);
        Assert.DoesNotContain("SHOULD_NOT_BE_DISPLAYED_SIGNATURE_SECRET", vm.StatusMessageText);
    }

    [Fact]
    public async Task Reauth_32030_is_reported_clearly_and_device_revocation_hint_is_shown()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => AuthSuccess(),
            "localgrant.enable" => FakeReply.Error(-32030, "PAM re-authentication with PASSWORD is required before enabling LocalGrant auto-sign"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, _) = Create(daemon);
        Assert.False(await vm.EnableAutoSignAsync(15, confirmed: true, reenable: false, TestContext.Current.CancellationToken));
        Assert.Contains("-32030", vm.ErrorText);
        Assert.Contains("PAM re-authentication", vm.ErrorText);

        vm.SetDeviceRevocationHint(revoked: true, approvalRevoked: false, reason: "lost device");
        Assert.Contains("Device revoked", vm.DeviceInvalidationHintText);
        Assert.Contains("lost device", vm.DeviceInvalidationHintText);
        Assert.Contains("LocalGrants cleared", vm.DeviceInvalidationHintText);

        vm.SetDeviceRevocationHint(revoked: false, approvalRevoked: true, reason: null);
        Assert.Contains("Approval capability revoked", vm.DeviceInvalidationHintText);

        vm.SetDeviceRevocationHint(false, false, null);
        Assert.Equal("", vm.DeviceInvalidationHintText);
    }

    [Fact]
    public async Task Invalid_reauth_purpose_is_rejected_before_rpc()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Error(-32601, "should not be called"));
        var (vm, _, _) = Create(daemon);
        Assert.False(await vm.ReauthenticateAsync("bogus", TestContext.Current.CancellationToken));
        Assert.Contains("manual, unlock or resume", vm.ErrorText);
        Assert.Empty(daemon.Requests);
    }
    [Fact]
    public async Task Stale_status_poll_during_enable_does_not_overwrite_enable_result()
    {
        using var authEntered = new ManualResetEventSlim(false);
        using var releaseAuth = new ManualResetEventSlim(false);
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "localgrant.status")
            {
                pollEntered.Set();
                releasePoll.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: false,
                    requiresReauth: true,
                    reauthenticated: false,
                    activeGrantCount: 1));
            }
            if (method == "auth.start")
            {
                authEntered.Set();
                releaseAuth.Wait(TimeSpan.FromSeconds(5));
                return Challenge();
            }
            if (method == "auth.respond")
            {
                return AuthSuccess();
            }
            if (method == "localgrant.enable")
            {
                return EnableResult(enabled: true);
            }
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var (vm, _, _) = Create(daemon);
        var token = TestContext.Current.CancellationToken;

        var enableTask = vm.EnableAutoSignAsync(20, confirmed: true, reenable: false, token);
        Assert.True(authEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        var pollTask = vm.PollStatusAsync(token);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));

        releaseAuth.Set();
        Assert.True(await enableTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.True(vm.AutoSignEnabled);
        Assert.Equal("Enabled", vm.AutoSignStatusText);
        Assert.Contains("current 20 min", vm.TtlText);
        Assert.Contains("0 active", vm.ActiveGrantCountText);

        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.True(vm.AutoSignEnabled);
        Assert.Equal("Enabled", vm.AutoSignStatusText);
        Assert.Contains("current 20 min", vm.TtlText);
        Assert.Contains("0 active", vm.ActiveGrantCountText);
        Assert.Equal("", vm.ClearReasonHintText);
        Assert.DoesNotContain("PAM re-authentication required", vm.ReauthStatusText);
    }

    [Fact]
    public async Task Stale_status_poll_during_reauth_does_not_overwrite_reauth_result()
    {
        using var authEntered = new ManualResetEventSlim(false);
        using var releaseAuth = new ManualResetEventSlim(false);
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "localgrant.status")
            {
                pollEntered.Set();
                releasePoll.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: true,
                    requiresReauth: true,
                    reauthenticated: false,
                    activeGrantCount: 1));
            }
            if (method == "auth.start")
            {
                authEntered.Set();
                releaseAuth.Wait(TimeSpan.FromSeconds(5));
                return Challenge();
            }
            if (method == "auth.respond")
            {
                return AuthSuccess();
            }
            if (method == "localgrant.reauth")
            {
                var status = TestJson.LocalGrantStatusJson(
                    autoSignEnabled: true,
                    requiresReauth: false,
                    reauthenticated: true,
                    activeGrantCount: 1);
                return FakeReply.Result(TestJson.Json($$"""
                {
                  "status": {{status.GetProperty("status").GetRawText()}},
                  "purpose": "unlock",
                  "reauthenticated_at": "2026-12-15T08:00:05Z"
                }
                """));
            }
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var (vm, _, _) = Create(daemon);
        var token = TestContext.Current.CancellationToken;

        var reauthTask = vm.ReauthenticateAsync("unlock", token);
        Assert.True(authEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        var pollTask = vm.PollStatusAsync(token);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));

        releaseAuth.Set();
        Assert.True(await reauthTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.Contains("recently authenticated", vm.ReauthStatusText);
        Assert.Contains("Re-authenticated LocalGrant", vm.LastActionText);

        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.Contains("recently authenticated", vm.ReauthStatusText);
        Assert.DoesNotContain("PAM re-authentication required", vm.ReauthStatusText);
        Assert.Contains("Re-authenticated LocalGrant", vm.LastActionText);
    }

    [Fact]
    public async Task Stale_status_poll_during_clear_does_not_overwrite_clear_result()
    {
        using var clearEntered = new ManualResetEventSlim(false);
        using var releaseClear = new ManualResetEventSlim(false);
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        var statusCalls = 0;
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "localgrant.list")
            {
                return FakeReply.Result(TestJson.LocalGrantListJson());
            }
            if (method == "localgrant.status")
            {
                var call = Interlocked.Increment(ref statusCalls);
                if (call == 1)
                {
                    return FakeReply.Result(TestJson.LocalGrantStatusJson(
                        autoSignEnabled: true,
                        requiresReauth: false,
                        reauthenticated: true,
                        activeGrantCount: 1));
                }
                pollEntered.Set();
                releasePoll.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: true,
                    requiresReauth: false,
                    reauthenticated: true,
                    activeGrantCount: 1));
            }
            if (method == "localgrant.clear")
            {
                clearEntered.Set();
                releaseClear.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.LocalGrantClearJson());
            }
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var (vm, _, _) = Create(daemon);
        var token = TestContext.Current.CancellationToken;
        Assert.True(await vm.RefreshAsync(token));
        Assert.Single(vm.Grants);

        var clearTask = vm.ClearAsync(disableAutoSign: true, token);
        Assert.True(clearEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        var pollTask = vm.PollStatusAsync(token);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));

        releaseClear.Set();
        Assert.True(await clearTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.False(vm.AutoSignEnabled);
        Assert.Equal("Disabled", vm.AutoSignStatusText);
        Assert.Equal("0 active", vm.ActiveGrantCountText);

        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.Empty(vm.Grants);
        Assert.False(vm.AutoSignEnabled);
        Assert.Equal("Disabled", vm.AutoSignStatusText);
        Assert.Equal("0 active", vm.ActiveGrantCountText);
        Assert.Contains("manually cleared", vm.ClearReasonHintText);
        Assert.Contains("manual_revoke", vm.LastClearText);
    }

    [Fact]
    public async Task Poll_started_before_manual_refresh_does_not_overwrite_revocation_status()
    {
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        var statusCalls = 0;
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "localgrant.list")
            {
                return FakeReply.Result(TestJson.LocalGrantListJson([]));
            }
            if (method == "localgrant.status")
            {
                var call = Interlocked.Increment(ref statusCalls);
                if (call == 1)
                {
                    pollEntered.Set();
                    releasePoll.Wait(TimeSpan.FromSeconds(5));
                    return FakeReply.Result(TestJson.LocalGrantStatusJson(
                        autoSignEnabled: true,
                        requiresReauth: false,
                        reauthenticated: true,
                        activeGrantCount: 1));
                }
                return FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: false,
                    requiresReauth: true,
                    reauthenticated: false,
                    activeGrantCount: 0,
                    lastClearReason: "device_revoked",
                    lastClearAt: DateTimeOffset.Parse("2026-12-15T08:00:05Z")));
            }
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var (vm, _, _) = Create(daemon);
        var token = TestContext.Current.CancellationToken;

        var pollTask = vm.PollStatusAsync(token);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.True(await vm.RefreshAsync(token));
        Assert.False(vm.AutoSignEnabled);
        Assert.Contains("Device or approval-capability revocation", vm.ClearReasonHintText);

        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.False(vm.AutoSignEnabled);
        Assert.Equal("Disabled", vm.AutoSignStatusText);
        Assert.Equal("0 active", vm.ActiveGrantCountText);
        Assert.Contains("Device or approval-capability revocation", vm.ClearReasonHintText);
        Assert.Contains("device_revoked", vm.LastClearText);
    }

    [Fact]
    public async Task Concurrent_status_loads_do_not_clear_is_loading_early()
    {
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        using var refreshEntered = new ManualResetEventSlim(false);
        using var releaseRefresh = new ManualResetEventSlim(false);
        var statusCalls = 0;
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "localgrant.list")
            {
                return FakeReply.Result(TestJson.LocalGrantListJson());
            }
            if (method == "localgrant.status")
            {
                var call = Interlocked.Increment(ref statusCalls);
                if (call == 1)
                {
                    pollEntered.Set();
                    releasePoll.Wait(TimeSpan.FromSeconds(5));
                }
                else if (call == 2)
                {
                    refreshEntered.Set();
                    releaseRefresh.Wait(TimeSpan.FromSeconds(5));
                }
                return FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: true,
                    requiresReauth: false,
                    reauthenticated: true,
                    activeGrantCount: 1));
            }
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var (vm, _, _) = Create(daemon);
        var token = TestContext.Current.CancellationToken;

        var pollTask = vm.PollStatusAsync(token);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.True(vm.IsLoading);
        var refreshTask = vm.RefreshAsync(token);
        Assert.True(refreshEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.True(vm.IsLoading);

        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.True(vm.IsLoading);
        releaseRefresh.Set();
        Assert.True(await refreshTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.False(vm.IsLoading);
    }

    [Fact]
    public async Task Stale_status_poll_during_device_revocation_does_not_overwrite_revocation_hint()
    {
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "localgrant.status")
            {
                pollEntered.Set();
                releasePoll.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: true,
                    requiresReauth: false,
                    reauthenticated: true,
                    activeGrantCount: 1));
            }
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var (vm, _, _) = Create(daemon);
        var token = TestContext.Current.CancellationToken;

        var pollTask = vm.PollStatusAsync(token);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        vm.SetDeviceRevocationHint(revoked: true, approvalRevoked: false, reason: "lost device");
        Assert.Contains("Device revoked", vm.DeviceInvalidationHintText);
        Assert.Contains("lost device", vm.DeviceInvalidationHintText);

        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.Contains("Device revoked", vm.DeviceInvalidationHintText);
        Assert.Contains("lost device", vm.DeviceInvalidationHintText);
    }

}
