using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Tests;

public sealed class T130LocalGrantRegressionTests
{
    private sealed class ThrowingInvokeUiDispatcher : IUiDispatcher
    {
        public bool CheckAccess() => true;

        public void Invoke(Action action) =>
            throw new InvalidOperationException("blocking UI.Invoke must not be used by LocalGrant loading paths");

        public void Post(Action action) => action();

        public Task InvokeAsync(Action action)
        {
            action();
            return Task.CompletedTask;
        }

        public Task<T> InvokeAsync<T>(Func<T> action) => Task.FromResult(action());
    }

    private sealed class BlockingNotificationSink : INotificationSink
    {
        public ManualResetEventSlim Entered { get; } = new(false);
        public ManualResetEventSlim Release { get; } = new(false);

        public void Notify(AppNotification notification)
        {
            Entered.Set();
            Release.Wait(TimeSpan.FromSeconds(5));
        }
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

    private static DaemonRpcClient Client(FakeDaemon daemon) =>
        new(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));

    [Fact]
    public async Task Load_paths_do_not_call_blocking_ui_invoke()
    {
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "localgrant.list" => FakeReply.Result(TestJson.LocalGrantListJson()),
            "localgrant.status" => FakeReply.Result(TestJson.LocalGrantStatusJson(
                autoSignEnabled: true,
                requiresReauth: false,
                reauthenticated: true)),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var vm = new LocalGrantViewModel(
            Client(daemon),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            new ThrowingInvokeUiDispatcher());
        var token = TestContext.Current.CancellationToken;

        Assert.True(await vm.RefreshAsync(token));
        Assert.True(await vm.PollStatusAsync(token));
    }

    [Fact]
    public async Task Poll_started_before_enable_rpc_completes_cannot_overwrite_result_after_ui_apply()
    {
        using var enableEntered = new ManualResetEventSlim(false);
        using var releaseEnable = new ManualResetEventSlim(false);
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => Challenge(),
            "auth.respond" => AuthSuccess(),
            "localgrant.enable" => RunBlocked(enableEntered, releaseEnable, () => EnableResult(enabled: true)),
            "localgrant.status" => RunBlocked(pollEntered, releasePoll, () => FakeReply.Result(
                TestJson.LocalGrantStatusJson(
                    autoSignEnabled: false,
                    requiresReauth: true,
                    reauthenticated: false,
                    activeGrantCount: 1))),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var sink = new BlockingNotificationSink();
        var vm = new LocalGrantViewModel(
            Client(daemon),
            new FakePasswordPrompt(),
            sink,
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            InlineUiDispatcher.Instance);
        var token = TestContext.Current.CancellationToken;

        var enableTask = vm.EnableAutoSignAsync(20, confirmed: true, reenable: false, token);
        Assert.True(enableEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        var pollTask = vm.PollStatusAsync(token);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));

        releaseEnable.Set();
        Assert.True(sink.Entered.Wait(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken));
        releasePoll.Set();
        Assert.True(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), token));

        // The poll was started before the enable RPC completed; it must not
        // replace the action result even while the action is still inside Notify.
        Assert.True(vm.AutoSignEnabled);
        Assert.Equal("Enabled", vm.AutoSignStatusText);
        Assert.Contains("current 20 min", vm.TtlText);
        Assert.Contains("0 active", vm.ActiveGrantCountText);

        sink.Release.Set();
        Assert.True(await enableTask.WaitAsync(TimeSpan.FromSeconds(3), token));
    }

    private static FakeReply RunBlocked(
        ManualResetEventSlim entered,
        ManualResetEventSlim release,
        Func<FakeReply> response)
    {
        entered.Set();
        release.Wait(TimeSpan.FromSeconds(5));
        return response();
    }

    [Fact]
    public async Task Fresh_localgrant_rpc_failure_returns_false()
    {
        await using var daemon = new FakeDaemon((method, _) => FakeReply.Error(-32601, "daemon down: " + method));
        var vm = new LocalGrantViewModel(
            Client(daemon),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            InlineUiDispatcher.Instance);
        var token = TestContext.Current.CancellationToken;

        Assert.False(await vm.RefreshAsync(token));
        Assert.False(await vm.PollStatusAsync(token));
        Assert.Equal("Error", vm.StateText);
        Assert.NotEqual("", vm.ErrorText);
    }

    [Fact]
    public async Task Stale_localgrant_status_failure_returns_false_without_error_state()
    {
        using var pollEntered = new ManualResetEventSlim(false);
        using var releasePoll = new ManualResetEventSlim(false);
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "localgrant.status" => RunBlocked(pollEntered, releasePoll, () => FakeReply.Error(-32601, "daemon down")),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });
        var vm = new LocalGrantViewModel(
            Client(daemon),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            InlineUiDispatcher.Instance);
        var token = TestContext.Current.CancellationToken;

        var pollTask = vm.PollStatusAsync(token);
        Assert.True(pollEntered.Wait(TimeSpan.FromSeconds(3), token));
        vm.SetDeviceRevocationHint(revoked: true, approvalRevoked: false, reason: "lost device");
        releasePoll.Set();
        Assert.False(await pollTask.WaitAsync(TimeSpan.FromSeconds(3), token));
        Assert.DoesNotContain("daemon down", vm.ErrorText);
    }

}
