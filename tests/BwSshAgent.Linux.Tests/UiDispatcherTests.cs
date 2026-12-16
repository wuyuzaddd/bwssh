using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Tests;

public sealed class UiDispatcherTests
{
    private static DaemonRpcClient Client(FakeDaemon daemon) =>
        new(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));

    private static FakeDaemon FullDaemon() =>
        new((method, _) => method switch
        {
            "daemon.status" => FakeReply.Result(TestJson.DaemonStatusJson()),
            "device.status" => FakeReply.Result(TestJson.DeviceStatusJson()),
            "trust.status" => FakeReply.Result(TestJson.TrustStatusJson()),
            "device.events" => FakeReply.Result(TestJson.DeviceEventsJson()),
            "approval.pending" => FakeReply.Result(TestJson.ApprovalPendingJson([TestJson.ApprovalItemJson()])),
            "approval.detail" => FakeReply.Result(TestJson.ApprovalDetailJson()),
            "approval.decide" => FakeReply.Result(TestJson.DecisionResponseJson()),
            "auth.start" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["status"] = "CHALLENGE",
                ["auth_id"] = "auth-1",
                ["challenge"] = new Dictionary<string, object?> { ["prompt"] = "Password: ", ["echo"] = false },
                ["authenticated"] = false,
            }),
            "auth.respond" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["status"] = "SUCCESS",
                ["auth_method"] = "PASSWORD",
                ["authenticated"] = true,
            }),
            "localgrant.list" => FakeReply.Result(TestJson.LocalGrantListJson()),
            "localgrant.status" => FakeReply.Result(TestJson.LocalGrantStatusJson()),
            "localgrant.get" => FakeReply.Result(TestJson.LocalGrantStatusResultWithGrant()),
            "localgrant.clear" => FakeReply.Result(TestJson.LocalGrantClearJson()),
            "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
            _ => FakeReply.Error(-32601, "unknown " + method),
        });

    [Fact]
    public async Task MainWindow_refresh_and_poll_marshal_all_bound_updates_through_injected_dispatcher()
    {
        var ui = new RecordingUiDispatcher();
        await using var daemon = FullDaemon();
        var vm = new MainWindowViewModel(
            Client(daemon),
            "alice",
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            ui);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);
        var afterRefresh = ui.InvocationCount;
        Assert.True(afterRefresh > 0);
        Assert.Equal("Running", vm.DaemonStateText);
        Assert.Equal("Registered", vm.DeviceStateText);
        Assert.Single(vm.Approval.Approvals);
        Assert.Single(vm.LocalGrants.Grants);

        Assert.True(await vm.PollLiveStateAsync(TestContext.Current.CancellationToken));
        Assert.True(ui.InvocationCount > afterRefresh);
        Assert.Equal("Registered", vm.DeviceStateText);
    }

    [Fact]
    public async Task Approval_pam_localgrant_and_events_updates_use_injected_dispatcher()
    {
        var ui = new RecordingUiDispatcher();
        await using var daemon = FullDaemon();
        var prompt = new FakePasswordPrompt();
        prompt.Responses.Enqueue(new PasswordPromptResult(false, "secret"));
        var approval = new ApprovalViewModel(Client(daemon), prompt, new RecordingNotificationSink(), ui);
        approval.SetDeviceGate(true, "");

        Assert.True(await approval.RefreshPendingAsync(TestContext.Current.CancellationToken));
        Assert.True(await approval.SelectAsync(TestJson.RequestId, TestContext.Current.CancellationToken));
        Assert.True(await approval.ApproveAsync(TestJson.RequestId, 3, null, null, TestContext.Current.CancellationToken));
        Assert.True(ui.TotalCount > 0);

        var beforeEvents = ui.TotalCount;
        var events = new DeviceEventsViewModel(Client(daemon), ui);
        Assert.True(await events.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.True(ui.TotalCount > beforeEvents);

        var beforeGrants = ui.TotalCount;
        var grants = new LocalGrantViewModel(
            Client(daemon),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            ui);
        Assert.True(await grants.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.True(await grants.ClearAsync(disableAutoSign: false, TestContext.Current.CancellationToken));
        Assert.True(ui.TotalCount > beforeGrants);
    }

    [Fact]
    public async Task Pam_reauth_prompt_invocation_is_marshaled_through_dispatcher()
    {
        var ui = new RecordingUiDispatcher();
        await using var daemon = new FakeDaemon((method, _) => method switch
        {
            "auth.start" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["status"] = "CHALLENGE",
                ["auth_id"] = "auth-1",
                ["challenge"] = new Dictionary<string, object?> { ["prompt"] = "Password: ", ["echo"] = false },
                ["authenticated"] = false,
            }),
            "auth.respond" => FakeReply.Result(new Dictionary<string, object?>
            {
                ["status"] = "SUCCESS",
                ["auth_method"] = "PASSWORD",
                ["authenticated"] = true,
            }),
            _ => FakeReply.Error(-32601, "unknown"),
        });
        var prompt = new DispatchAssertingPrompt(ui);
        var pam = new PamReauthService(Client(daemon), ui);

        var outcome = await pam.ReauthenticateAsync(prompt, TestContext.Current.CancellationToken);

        Assert.True(outcome.IsSuccess);
        Assert.True(prompt.InvokedOnDispatcher);
        Assert.True(ui.InvocationCount > 0);
        Assert.DoesNotContain("secret", outcome.Message);
    }

    private sealed class DispatchAssertingPrompt : IPasswordPrompt
    {
        private readonly IUiDispatcher _ui;

        public DispatchAssertingPrompt(IUiDispatcher ui) => _ui = ui;

        public bool InvokedOnDispatcher { get; private set; }

        public Task<PasswordPromptResult> PromptAsync(AuthChallenge challenge, CancellationToken cancellationToken = default)
        {
            InvokedOnDispatcher = _ui.CheckAccess();
            return Task.FromResult(new PasswordPromptResult(false, "secret"));
        }
    }
}
