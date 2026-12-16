using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Tests;

public sealed class ConcurrencyTests
{
    private static DaemonRpcClient Client(FakeDaemon daemon) =>
        new(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(5000)));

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

    private static FakeReply EnableResult() => FakeReply.Result(new Dictionary<string, object?>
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
            ["last_reauth_purpose"] = "enable_auto_sign",
            ["store_path"] = "/run/user/1000/ssh-ca/local-grants.json",
        },
        ["reauthenticated_at"] = "2026-12-15T08:00:05Z",
    });

    [Fact]
    public async Task Background_poll_keeps_approval_enabled_and_stale_poll_does_not_drop_decision()
    {
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        var pendingCalls = 0;
        await using var controlled = new FakeDaemon((method, _) =>
        {
            if (method == "approval.pending")
            {
                var call = Interlocked.Increment(ref pendingCalls);
                if (call == 2)
                {
                    pollEntered.Set();
                    releasePoll.Wait(TimeSpan.FromSeconds(5));
                }
                return FakeReply.Result(TestJson.ApprovalPendingJson(
                    [TestJson.ApprovalItemJson()],
                    pollAfterSeconds: 2));
            }
            return method switch
            {
                "approval.detail" => FakeReply.Result(TestJson.ApprovalDetailJson()),
                "auth.start" => Challenge(),
                "auth.respond" => AuthSuccess(),
                "approval.decide" => FakeReply.Result(TestJson.DecisionResponseJson()),
                _ => FakeReply.Error(-32601, "unknown " + method),
            };
        });
        var ui = new RecordingUiDispatcher();
        var vm = new ApprovalViewModel(Client(controlled), new FakePasswordPrompt(), new RecordingNotificationSink(), ui);
        vm.SetDeviceGate(true, "");
        Assert.True(await vm.RefreshPendingAsync(TestContext.Current.CancellationToken));
        Assert.True(await vm.SelectAsync(TestJson.RequestId, TestContext.Current.CancellationToken));
        Assert.True(vm.CanDecide);

        var pollTask = vm.PollOnceAsync(TestContext.Current.CancellationToken);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.True(vm.IsLoading);
        Assert.False(vm.IsActionBusy);
        Assert.True(vm.CanDecide);
        Assert.True(vm.ApprovalEntryEnabled);

        Assert.True(await vm.ApproveAsync(
            TestJson.RequestId,
            3,
            null,
            null,
            TestContext.Current.CancellationToken));
        Assert.Contains("APPROVED", vm.LastDecisionText);
        Assert.False(vm.IsActionBusy);
        Assert.Empty(vm.Approvals);

        releasePoll.Set();
        await pollTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        Assert.Empty(vm.Approvals);
        Assert.Contains("APPROVED", vm.LastDecisionText);
        Assert.False(vm.IsLoading);
        Assert.True(ui.InvocationCount > 0);
    }

    [Fact]
    public async Task Poll_started_during_pam_returns_after_pam_success_without_readding_decided_request()
    {
        using var authEntered = new ManualResetEventSlim(false);
        using var releaseAuth = new ManualResetEventSlim(false);
        using var decideEntered = new ManualResetEventSlim(false);
        using var releaseDecide = new ManualResetEventSlim(false);
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "approval.pending")
            {
                pollEntered.Set();
                releasePoll.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.ApprovalPendingJson(
                    [TestJson.ApprovalItemJson()],
                    pollAfterSeconds: 2));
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
            if (method == "approval.decide")
            {
                decideEntered.Set();
                releaseDecide.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.DecisionResponseJson());
            }
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var vm = new ApprovalViewModel(
            Client(daemon),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            new RecordingUiDispatcher());
        vm.SetDeviceGate(true, "");

        var approveTask = vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken);
        Assert.True(authEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        var pollTask = vm.PollOnceAsync(TestContext.Current.CancellationToken);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));

        releaseAuth.Set();
        Assert.True(decideEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.Empty(vm.Approvals);

        releaseDecide.Set();
        Assert.True(await approveTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.Empty(vm.Approvals);
        Assert.Contains("APPROVED", vm.LastDecisionText);
    }

    [Fact]
    public async Task Poll_started_during_decide_returns_after_decision_without_readding_decided_request()
    {
        using var decideEntered = new ManualResetEventSlim(false);
        using var releaseDecide = new ManualResetEventSlim(false);
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "approval.pending")
            {
                pollEntered.Set();
                releasePoll.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.ApprovalPendingJson(
                    [TestJson.ApprovalItemJson()],
                    pollAfterSeconds: 2));
            }
            if (method == "auth.start")
            {
                return Challenge();
            }
            if (method == "auth.respond")
            {
                return AuthSuccess();
            }
            if (method == "approval.decide")
            {
                decideEntered.Set();
                releaseDecide.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.DecisionResponseJson());
            }
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var vm = new ApprovalViewModel(
            Client(daemon),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            new RecordingUiDispatcher());
        vm.SetDeviceGate(true, "");

        var approveTask = vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken);
        Assert.True(decideEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        var pollTask = vm.PollOnceAsync(TestContext.Current.CancellationToken);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));

        releaseDecide.Set();
        Assert.True(await approveTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.Empty(vm.Approvals);

        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.Empty(vm.Approvals);
        Assert.Contains("APPROVED", vm.LastDecisionText);
    }

    [Fact]
    public async Task Poll_started_before_pam_returns_during_pam_without_applying_stale_pending_list()
    {
        using var authEntered = new ManualResetEventSlim(false);
        using var releaseAuth = new ManualResetEventSlim(false);
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "approval.pending")
            {
                pollEntered.Set();
                releasePoll.Wait(TimeSpan.FromSeconds(5));
                return FakeReply.Result(TestJson.ApprovalPendingJson(
                    [TestJson.ApprovalItemJson()],
                    pollAfterSeconds: 2));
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
            if (method == "approval.decide")
            {
                return FakeReply.Result(TestJson.DecisionResponseJson());
            }
            return FakeReply.Error(-32601, "unknown " + method);
        });
        var vm = new ApprovalViewModel(
            Client(daemon),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            new RecordingUiDispatcher());
        vm.SetDeviceGate(true, "");

        var pollTask = vm.PollOnceAsync(TestContext.Current.CancellationToken);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        var approveTask = vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken);
        Assert.True(authEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));

        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.Empty(vm.Approvals);

        releaseAuth.Set();
        Assert.True(await approveTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.Empty(vm.Approvals);
        Assert.Contains("APPROVED", vm.LastDecisionText);
    }

    [Fact]
    public async Task Concurrent_approve_is_rejected_while_action_gate_is_busy()
    {
        using var authEntered = new ManualResetEventSlim(false);
        using var releaseAuth = new ManualResetEventSlim(false);
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "auth.start")
            {
                authEntered.Set();
                releaseAuth.Wait(TimeSpan.FromSeconds(5));
                return Challenge();
            }
            return method switch
            {
                "auth.respond" => AuthSuccess(),
                "approval.decide" => FakeReply.Result(TestJson.DecisionResponseJson()),
                _ => FakeReply.Error(-32601, "unknown " + method),
            };
        });
        var ui = new RecordingUiDispatcher();
        var vm = new ApprovalViewModel(Client(daemon), new FakePasswordPrompt(), new RecordingNotificationSink(), ui);
        vm.SetDeviceGate(true, "");

        var first = vm.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken);
        Assert.True(authEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.True(vm.IsActionBusy);
        Assert.False(vm.CanDecide);

        Assert.False(await vm.ApproveAsync(
            TestJson.RequestId,
            3,
            null,
            null,
            TestContext.Current.CancellationToken));
        Assert.Contains("already in progress", vm.ErrorText, StringComparison.OrdinalIgnoreCase);

        releaseAuth.Set();
        Assert.True(await first.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.False(vm.IsActionBusy);
        Assert.Equal(1, daemon.Requests.Count(r => r.Method == "auth.start"));
        Assert.Equal(1, daemon.Requests.Count(r => r.Method == "approval.decide"));
    }

    [Fact]
    public async Task Background_localgrant_poll_keeps_action_buttons_enabled_and_mutations_are_gated()
    {
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        using var authEntered = new ManualResetEventSlim(false);
        using var releaseAuth = new ManualResetEventSlim(false);
        var statusCalls = 0;
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method == "localgrant.status")
            {
                if (Interlocked.Increment(ref statusCalls) == 1)
                {
                    pollEntered.Set();
                    releasePoll.Wait(TimeSpan.FromSeconds(5));
                }
                return FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: true,
                    requiresReauth: false,
                    reauthenticated: true,
                    activeGrantCount: 1));
            }
            if (method == "auth.start")
            {
                authEntered.Set();
                releaseAuth.Wait(TimeSpan.FromSeconds(5));
                return Challenge();
            }
            return method switch
            {
                "auth.respond" => AuthSuccess(),
                "localgrant.enable" => EnableResult(),
                "localgrant.clear" => FakeReply.Result(TestJson.LocalGrantClearJson()),
                _ => FakeReply.Error(-32601, "unknown " + method),
            };
        });
        var ui = new RecordingUiDispatcher();
        var vm = new LocalGrantViewModel(
            Client(daemon),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            ui);

        var pollTask = vm.PollStatusAsync(TestContext.Current.CancellationToken);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.True(vm.IsLoading);
        Assert.False(vm.IsActionBusy);
        Assert.True(vm.ActionButtonsEnabled);

        var enableTask = vm.EnableAutoSignAsync(15, confirmed: true, reenable: false, TestContext.Current.CancellationToken);
        Assert.True(authEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.True(vm.IsActionBusy);
        Assert.False(vm.ActionButtonsEnabled);
        Assert.False(await vm.ClearAsync(disableAutoSign: false, TestContext.Current.CancellationToken));
        Assert.Contains("already in progress", vm.ErrorText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "localgrant.clear");

        releaseAuth.Set();
        Assert.True(await enableTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        Assert.False(vm.IsActionBusy);
        Assert.True(vm.ActionButtonsEnabled);
        Assert.Equal(1, daemon.Requests.Count(r => r.Method == "localgrant.enable"));
    }

    [Fact]
    public void All_async_void_window_handlers_have_try_catch_and_polling_uses_poller_lifecycle()
    {
        var sourceRoot = Path.GetFullPath(Path.Combine(ThisFile(), "..", "..", "..", "src", "BwSshAgent.Linux"));
        var codeBehind = File.ReadAllText(Path.Combine(sourceRoot, "MainWindow.axaml.cs"));
        var segments = codeBehind.Split("async void ");
        Assert.True(segments.Length > 1);
        foreach (var raw in segments.Skip(1))
        {
            var body = raw[..Math.Min(raw.Length, raw.IndexOf("private ", StringComparison.Ordinal) is var p && p > 0 ? p : raw.Length)];
            Assert.Contains("try", body);
            Assert.Contains("catch", body);
        }
        Assert.DoesNotContain("_pollCts", codeBehind, StringComparison.Ordinal);
        Assert.Contains("_poller.Start()", codeBehind);
        Assert.Contains("_poller.Close()", codeBehind);
        Assert.DoesNotContain("ConfigureAwait(false)", File.ReadAllText(Path.Combine(sourceRoot, "MainWindow.axaml.cs")), StringComparison.Ordinal);
    }

    private static string ThisFile([System.Runtime.CompilerServices.CallerFilePath] string path = "") => path;
}
