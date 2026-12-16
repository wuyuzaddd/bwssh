using System.Text.Json;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Tests;

public sealed class ApprovalViewModelTests
{
    private static (ApprovalViewModel Vm, FakePasswordPrompt Prompt, RecordingNotificationSink Sink) Create(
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
        var vm = new ApprovalViewModel(client, passwordPrompt, notifications);
        vm.SetDeviceGate(true, "");
        return (vm, passwordPrompt, notifications);
    }

    private static FakeReply AuthChallengeReply(string authId = "auth-1") =>
        FakeReply.Result(new Dictionary<string, object?>
        {
            ["status"] = "CHALLENGE",
            ["auth_id"] = authId,
            ["challenge"] = new Dictionary<string, object?> { ["prompt"] = "Password: ", ["echo"] = false },
            ["authenticated"] = false,
        });

    private static FakeReply AuthSuccessReply() =>
        FakeReply.Result(new Dictionary<string, object?>
        {
            ["status"] = "SUCCESS",
            ["auth_method"] = "PASSWORD",
            ["authenticated"] = true,
        });

    private static FakeDaemon DecisionDaemon(
        FakeReply decisionReply,
        Action<FakeRequest>? onRequest = null,
        Func<FakeReply>? decisionReplyFactory = null,
        int pendingCalls = 0)
    {
        var pendingCount = 0;
        return new FakeDaemon((method, parameters) =>
        {
            var reply = method switch
            {
                "approval.pending" => Interlocked.Increment(ref pendingCount) > pendingCalls
                    ? FakeReply.Error(-32601, "unexpected pending call")
                    : FakeReply.Result(TestJson.ApprovalPendingJson()),
                "approval.detail" => FakeReply.Result(TestJson.ApprovalDetailJson()),
                "auth.start" => AuthChallengeReply(),
                "auth.respond" => AuthSuccessReply(),
                "auth.cancel" => FakeReply.Result(new Dictionary<string, object?>
                {
                    ["status"] = "CANCELLED",
                    ["authenticated"] = false,
                }),
                "approval.decide" => decisionReplyFactory?.Invoke() ?? decisionReply,
                _ => FakeReply.Error(-32601, "unknown method " + method),
            };
            return reply;
        });
    }

    [Fact]
    public async Task RefreshPending_displays_all_required_fields_and_notifies_only_new_requests()
    {
        var first = TestJson.ApprovalPendingJson([TestJson.ApprovalItemJson()]);
        var second = TestJson.ApprovalPendingJson(
            [TestJson.ApprovalItemJson(), TestJson.ApprovalItemJson(requestId: TestJson.RequestId2, revision: 7)]);
        var calls = 0;
        await using var daemon = new FakeDaemon((method, _) => method == "approval.pending"
            ? FakeReply.Result(Interlocked.Increment(ref calls) == 1 ? first : second)
            : FakeReply.Error(-32601, "unknown"));
        var (vm, _, sink) = Create(daemon);

        Assert.True(await vm.RefreshPendingAsync(TestContext.Current.CancellationToken));
        var item = Assert.Single(vm.Approvals);
        Assert.Contains("bob@corp.example.com", item.SubjectText);
        Assert.Contains("c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f", item.SubjectText);
        Assert.Contains("win-bob-01.corp.example.com", item.InitiatorText);
        Assert.Contains("10.10.20.15", item.InitiatorText);
        Assert.Contains("CORP\\bob", item.InitiatorText);
        Assert.Contains("prod-db-01", item.TargetText);
        Assert.Contains("10.0.30.8", item.TargetText);
        Assert.Contains("bastion-a", item.TransportHopText);
        Assert.Contains("10.0.40.5", item.TransportHopText);
        Assert.Contains("vscode", item.AppContextText);
        Assert.Contains("DECLARED", item.AppContextText);
        Assert.Contains("HIGH", item.RiskText);
        Assert.Contains("FIRST_SEEN_TARGET", item.RiskText);
        Assert.Equal("Revision 3", item.RevisionText);
        Assert.Contains("2026-12-15 08:02:01 UTC", item.ExpiresText);
        Assert.Contains("matched", item.RememberedAuthorizationText);
        Assert.Contains("APP_AND_TARGET", item.RememberedAuthorizationText);
        Assert.Contains("(this device)", item.RoutingText);
        Assert.Contains("opens to other GUI Clients of the same Subject", item.FallbackText);
        Assert.Contains("15s", item.FallbackText);
        Assert.Equal("WAITING", item.FallbackPhase);
        Assert.Equal(15, item.FallbackRemainingSeconds);
        Assert.Contains("永久批准 ≠ 永久证书", vm.PermanentApprovalNotice);
        Assert.Equal(2, vm.PollAfterSeconds);
        Assert.Null(vm.NextCursor);
        Assert.Single(sink.Notifications);
        Assert.Equal("New approval request", sink.Notifications[0].Title);

        Assert.True(await vm.RefreshPendingAsync(TestContext.Current.CancellationToken));
        Assert.Equal(2, vm.Approvals.Count);
        Assert.Equal(2, sink.Notifications.Count);
        Assert.Contains(TestJson.RequestId2, sink.Notifications[1].Message);
    }

    [Fact]
    public async Task PollOnce_follows_poll_after_seconds_and_next_cursor_and_refreshes_after_last_page()
    {
        var page1 = TestJson.ApprovalPendingJson([TestJson.ApprovalItemJson()], nextCursor: "cursor-1", pollAfterSeconds: 2);
        var page2 = TestJson.ApprovalPendingJson(
            [TestJson.ApprovalItemJson(requestId: TestJson.RequestId2)],
            nextCursor: null,
            pollAfterSeconds: 7);
        var page3 = TestJson.ApprovalPendingJson([TestJson.ApprovalItemJson()], nextCursor: null, pollAfterSeconds: 3);
        var calls = 0;
        await using var daemon = new FakeDaemon((method, _) => method == "approval.pending"
            ? FakeReply.Result(Interlocked.Increment(ref calls) switch { 1 => page1, 2 => page2, _ => page3 })
            : FakeReply.Error(-32601, "unknown"));
        var (vm, _, _) = Create(daemon);

        Assert.True(await vm.RefreshPendingAsync(TestContext.Current.CancellationToken));
        Assert.Equal("cursor-1", vm.NextCursor);
        Assert.Equal(2, vm.PollAfterSeconds);

        Assert.True(await vm.PollOnceAsync(TestContext.Current.CancellationToken));
        Assert.Equal(7, vm.PollAfterSeconds);
        Assert.Null(vm.NextCursor);
        Assert.Equal(2, vm.Approvals.Count);

        Assert.True(await vm.PollOnceAsync(TestContext.Current.CancellationToken));
        Assert.Equal(3, vm.PollAfterSeconds);
        Assert.Single(vm.Approvals);

        var pendingRequests = daemon.Requests.Where(r => r.Method == "approval.pending").ToArray();
        Assert.Equal(3, pendingRequests.Length);
        Assert.Null(TestJson.Param(pendingRequests[0], "cursor"));
        Assert.Equal("cursor-1", TestJson.Param(pendingRequests[1], "cursor")!.Value.GetString());
        Assert.Null(TestJson.Param(pendingRequests[2], "cursor"));
        Assert.Equal(50, TestJson.Param(pendingRequests[0], "limit")!.Value.GetInt32());
    }

    [Fact]
    public async Task SelectAsync_loads_detail_fields_and_409_refreshes_the_pending_list()
    {
        var detailCalls = 0;
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "approval.pending" => FakeReply.Result(TestJson.ApprovalPendingJson()),
            "approval.detail" => Interlocked.Increment(ref detailCalls) == 1
                ? FakeReply.Result(TestJson.ApprovalDetailJson())
                : FakeReply.Error(-32021, "Approval request is no longer pending (HTTP 409)"),
            _ => FakeReply.Error(-32601, "unknown"),
        });
        var (vm, _, _) = Create(daemon);

        Assert.True(await vm.SelectAsync(TestJson.RequestId, TestContext.Current.CancellationToken));
        var detail = Assert.IsType<ApprovalItemViewModel>(vm.SelectedApproval);
        Assert.Contains("bob@corp.example.com", detail.SubjectText);
        Assert.Contains("None (DIRECT)", detail.TransportHopText);
        Assert.Contains("ssh", detail.AppContextText);
        Assert.Contains("PROCESS_TREE", detail.AppContextText);
        Assert.Contains("LOW", detail.RiskText);
        Assert.Contains("not matched", detail.RememberedAuthorizationText);
        Assert.Contains("not scheduled", detail.FallbackText);
        Assert.Equal("NOT_SCHEDULED", detail.FallbackPhase);
        Assert.Equal("Revision 3", detail.RevisionText);
        Assert.Contains("2026-12-15 08:02:01 UTC", detail.ExpiresText);

        Assert.False(await vm.SelectAsync(TestJson.RequestId, TestContext.Current.CancellationToken));
        Assert.Null(vm.SelectedApproval);
        Assert.Contains("409", vm.DetailErrorText);
        Assert.Contains("refresh", vm.DetailErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(daemon.Requests, r => r.Method == "approval.pending");
    }

    [Fact]
    public async Task Approve_reauthenticates_with_no_echo_pam_sends_decision_and_notifies_without_leaking_secret()
    {
        const string secret = "super-secret-password-123";
        await using var daemon = DecisionDaemon(FakeReply.Result(TestJson.DecisionResponseJson()));
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(false, secret));
        var (vm, _, sink) = Create(daemon, prompt);

        var remembered = new RememberedAuthorizationChoice
        {
            Enabled = true,
            Scope = "APP_ONLY",
            TtlSeconds = 600,
        };
        Assert.True(await vm.ApproveAsync(
            TestJson.RequestId,
            3,
            "CHG-20261215-001",
            remembered,
            TestContext.Current.CancellationToken));

        var methods = daemon.Requests.Select(r => r.Method).ToArray();
        Assert.Equal(["auth.start", "auth.respond", "approval.decide"], methods);
        var challenge = Assert.Single(prompt.Challenges);
        Assert.False(challenge.Echo);
        Assert.Equal("Password: ", challenge.Prompt);
        var respond = daemon.Requests.Single(r => r.Method == "auth.respond");
        Assert.Equal("auth-1", TestJson.Param(respond, "auth_id")!.Value.GetString());
        Assert.Equal(secret, TestJson.Param(respond, "response")!.Value.GetString());
        var decide = daemon.Requests.Single(r => r.Method == "approval.decide");
        Assert.Equal(TestJson.RequestId, TestJson.Param(decide, "request_id")!.Value.GetString());
        Assert.Equal("APPROVE", TestJson.Param(decide, "decision")!.Value.GetString());
        Assert.Equal(3, TestJson.Param(decide, "expected_revision")!.Value.GetInt32());
        Assert.Equal("CHG-20261215-001", TestJson.Param(decide, "reason")!.Value.GetString());
        var rememberedParam = TestJson.Param(decide, "remembered_authorization")!.Value;
        Assert.True(rememberedParam.GetProperty("enabled").GetBoolean());
        Assert.Equal("APP_ONLY", rememberedParam.GetProperty("scope").GetString());
        Assert.Equal(600, rememberedParam.GetProperty("ttl_seconds").GetInt32());
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
        Assert.DoesNotContain("LOCAL_GRANT", decide.RawLine);
        Assert.Contains("APPROVED", vm.LastDecisionText);
        Assert.Contains("certificate ready", vm.LastDecisionText);
        Assert.Empty(vm.Approvals);
        Assert.Single(sink.Notifications);
        Assert.Equal("Approval decided", sink.Notifications[0].Title);
        Assert.DoesNotContain(secret, vm.ErrorText);
        Assert.DoesNotContain(secret, vm.StatusMessageText);
        Assert.DoesNotContain(secret, vm.LastDecisionText);
        Assert.DoesNotContain(secret, sink.Notifications[0].Message);
    }

    [Fact]
    public async Task Deny_requires_reason_and_sends_deny_without_remembered_authorization()
    {
        await using var daemon = DecisionDaemon(FakeReply.Result(TestJson.DecisionResponseJson(status: "DENIED")));
        var (vm, _, sink) = Create(daemon);

        Assert.False(await vm.DenyAsync(TestJson.RequestId, 3, "   ", TestContext.Current.CancellationToken));
        Assert.Contains("reason is required", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(daemon.Requests);

        Assert.True(await vm.DenyAsync(TestJson.RequestId, 3, "not covered by change", TestContext.Current.CancellationToken));
        var decide = daemon.Requests.Single(r => r.Method == "approval.decide");
        Assert.Equal("DENY", TestJson.Param(decide, "decision")!.Value.GetString());
        Assert.Equal("not covered by change", TestJson.Param(decide, "reason")!.Value.GetString());
        Assert.Null(TestJson.Param(decide, "remembered_authorization"));
        Assert.Contains("DENIED", vm.LastDecisionText);
        Assert.Contains(sink.Notifications, n => n.Title == "Approval denied");
        Assert.DoesNotContain(daemon.Requests, r => r.Method.StartsWith("audit.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Pam_cancel_cancels_challenge_and_never_sends_decision()
    {
        await using var daemon = DecisionDaemon(FakeReply.Result(TestJson.DecisionResponseJson()));
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(true, null));
        var (vm, _, sink) = Create(daemon, prompt);

        Assert.False(await vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken));
        Assert.Equal(["auth.start", "auth.cancel"], daemon.Requests.Select(r => r.Method).ToArray());
        Assert.Contains("cancelled", vm.StatusMessageText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("no decision was sent", vm.StatusMessageText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("cancelled", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "approval.decide");
        Assert.Contains(sink.Notifications, n => n.Severity == NotificationSeverity.Warning);
    }

    [Fact]
    public async Task Pam_failure_timeout_and_helper_unavailable_leave_decision_unsent_with_clear_messages()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => AuthChallengeReply(),
            "auth.respond" => FakeReply.Error(-32010, "local authentication failed"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, _) = Create(daemon);
        Assert.False(await vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken));
        Assert.Contains("PAM authentication failed", vm.ErrorText);
        Assert.Contains("no decision was sent", vm.StatusMessageText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "approval.decide");

        await using var timeoutDaemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => FakeReply.Error(-32012, "local authentication timed out"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (timeoutVm, _, _) = Create(timeoutDaemon);
        Assert.False(await timeoutVm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken));
        Assert.Contains("timed out", timeoutVm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(timeoutDaemon.Requests, r => r.Method == "approval.decide");

        await using var helperDown = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => FakeReply.Error(-32015, "PAM helper is unavailable"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (helperVm, _, _) = Create(helperDown);
        Assert.False(await helperVm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken));
        Assert.Contains("PAM helper is unavailable", helperVm.ErrorText);
        Assert.Contains("systemctl status ssh-ca-pam-helper.service", helperVm.ErrorText);
        Assert.DoesNotContain(helperDown.Requests, r => r.Method == "approval.decide");
    }

    [Theory]
    [InlineData("Approval routing or fallback denied (HTTP 403): exclusive approval window", "Approval routing/fallback denied (403)")]
    [InlineData("Single-Device Mode allows exactly one approver (HTTP 403)", "Single-Device Mode")]
    [InlineData("Two-person approval rules rejected this decision (HTTP 403)", "Two-person approval")]
    public async Task Decide_403_classifies_routing_fallback_single_device_and_two_person(
        string daemonMessage,
        string expected)
    {
        await using var daemon = DecisionDaemon(FakeReply.Error(-32003, daemonMessage));
        var (vm, _, sink) = Create(daemon);

        Assert.False(await vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken));
        Assert.Contains(expected, vm.ErrorText);
        Assert.Contains("403", vm.ErrorText);
        Assert.Contains(sink.Notifications, n => n.Title == "Approval decision failed" && n.Severity == NotificationSeverity.Error);
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "approval.pending");
    }

    [Fact]
    public async Task Decide_409_conflict_refreshes_pending_and_reselected_detail()
    {
        var pendingCalls = 0;
        var detailCalls = 0;
        await using var daemon = new FakeDaemon((method, parameters) => method switch
        {
            "approval.pending" => FakeReply.Result(Interlocked.Increment(ref pendingCalls) == 1
                ? TestJson.ApprovalPendingJson()
                : TestJson.ApprovalPendingJson([TestJson.ApprovalItemJson(revision: 4)])),
            "approval.detail" => FakeReply.Result(TestJson.ApprovalDetailJson(revision: Interlocked.Increment(ref detailCalls) == 1 ? 3 : 4)),
            "auth.start" => AuthChallengeReply(),
            "auth.respond" => AuthSuccessReply(),
            "approval.decide" => FakeReply.Error(-32021, "Approval revision conflict (HTTP 409): stale revision"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, _) = Create(daemon);
        Assert.True(await vm.RefreshPendingAsync(TestContext.Current.CancellationToken));
        Assert.True(await vm.SelectAsync(TestJson.RequestId, TestContext.Current.CancellationToken));
        Assert.Equal(3, vm.SelectedApproval!.Revision);

        Assert.False(await vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken));
        Assert.Contains("409", vm.ErrorText);
        Assert.Contains("refresh", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.True(pendingCalls >= 2);
        Assert.True(detailCalls >= 2);
        Assert.Contains(vm.Approvals, i => i.Revision == 4);
        Assert.Equal(4, vm.SelectedApproval?.Revision);
    }

    [Theory]
    [InlineData("Single-Device Mode allows one approver (HTTP 409)", "Single-Device Mode")]
    [InlineData("Two-person approval requires a second approver (HTTP 409)", "Two-person approval")]
    [InlineData("Approval routing or fallback denied (HTTP 409): exclusive window", "Approval routing/fallback denied (409)")]
    public void DescribeDecisionError_classifies_409_policy_messages(string daemonMessage, string expected)
    {
        var ex = new DaemonRpcException(
            DaemonErrorKind.Rpc,
            daemonMessage,
            rpcCode: -32021,
            rpcErrorKind: DaemonRpcErrorKind.ApprovalConflict);

        var text = ApprovalViewModel.DescribeDecisionError(ex);

        Assert.Contains(expected, text);
        Assert.Contains("409", text);
        Assert.Contains("refresh", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Decide_timeout_notifies_and_refreshes_without_retrying_decision()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "approval.pending" => FakeReply.Result(TestJson.ApprovalPendingJson()),
            "auth.start" => AuthChallengeReply(),
            "auth.respond" => AuthSuccessReply(),
            "approval.decide" => FakeReply.Error(-32022, "approval decision timed out: the CA did not respond in time"),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var (vm, _, sink) = Create(daemon);
        Assert.True(await vm.RefreshPendingAsync(TestContext.Current.CancellationToken));
        var before = daemon.Requests.Count(r => r.Method == "approval.pending");

        Assert.False(await vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken));
        Assert.Contains("timed out", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("outcome unknown", vm.StatusMessageText, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(before + 1, daemon.Requests.Count(r => r.Method == "approval.pending"));
        Assert.Single(daemon.Requests, r => r.Method == "approval.decide");
        Assert.Contains(sink.Notifications, n => n.Title == "Approval decision timed out");
    }

    [Fact]
    public async Task SetDeviceGate_false_disables_approval_and_explains_without_rpc()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Error(-32601, "should not be called"));
        var (vm, _, _) = Create(daemon);
        vm.SetDeviceGate(false, "Approval entry disabled: approval_capable=false.");

        Assert.False(vm.ApprovalEntryEnabled);
        Assert.Contains("approval_capable=false", vm.ApprovalEntryExplanation);
        Assert.False(await vm.RefreshPendingAsync(TestContext.Current.CancellationToken));
        Assert.False(await vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken));
        Assert.Empty(daemon.Requests);
    }

    [Fact]
    public void Source_does_not_emit_client_audit_or_store_secrets()
    {
        var sourceRoot = Path.GetFullPath(Path.Combine(ThisFile(), "..", "..", "..", "src", "BwSshAgent.Linux"));
        var files = Directory.GetFiles(sourceRoot, "*.cs", SearchOption.AllDirectories)
            .Concat(Directory.GetFiles(sourceRoot, "*.axaml", SearchOption.AllDirectories))
            .Where(file =>
            {
                var relative = Path.GetRelativePath(sourceRoot, file);
                return !relative.StartsWith("bin/", StringComparison.Ordinal) &&
                       !relative.StartsWith("obj/", StringComparison.Ordinal);
            })
            .ToArray();
        var forbidden = new[]
        {
            "audit.upload",
            "audit.event",
            "APPROVAL_GRANTED",
            "APPROVAL_DENIED",
            "APPROVAL_ROUTING_DENIED",
            "LOCAL_GRANT_AUDIT",
            "Console.WriteLine(response",
            "File.WriteAllText(secret",
        };
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            foreach (var needle in forbidden)
            {
                Assert.DoesNotContain(needle, text, StringComparison.Ordinal);
            }
        }
    }

    private static string ThisFile([System.Runtime.CompilerServices.CallerFilePath] string path = "") => path;
}
