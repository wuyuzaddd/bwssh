using System.Text.Json;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Tests;

public sealed class DeviceLifecycleTests
{
    private static MainWindowViewModel CreateMainViewModel(
        FakeDaemon daemon,
        RecordingNotificationSink? sink = null)
    {
        var client = new DaemonRpcClient(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));
        return new MainWindowViewModel(
            client,
            "bob",
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            new FakePasswordPrompt(),
            sink ?? new RecordingNotificationSink());
    }

    private static FakeDaemon FullDaemon(
        JsonElement? deviceStatus = null,
        JsonElement? deviceEvents = null,
        JsonElement? approvalPending = null,
        Action<string, JsonElement?>? observer = null) =>
        new((method, parameters) =>
        {
            observer?.Invoke(method, parameters);
            return method switch
            {
                "daemon.status" => FakeReply.Result(TestJson.DaemonStatusJson()),
                "device.status" => FakeReply.Result(deviceStatus ?? TestJson.DeviceStatusJson()),
                "device.events" => FakeReply.Result(deviceEvents ?? TestJson.DeviceEventsJson()),
                "trust.status" => FakeReply.Result(TestJson.TrustStatusJson()),
                "localgrant.list" => FakeReply.Result(TestJson.LocalGrantListJson()),
                "localgrant.status" => FakeReply.Result(TestJson.LocalGrantStatusJson()),
                "approval.pending" => FakeReply.Result(approvalPending ?? TestJson.ApprovalPendingJson([])),
                "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
                _ => FakeReply.Error(-32601, "unknown " + method),
            };
        });

    [Fact]
    public async Task DeviceEvents_refresh_and_paginate_and_show_empty_state()
    {
        var page1 = TestJson.DeviceEventsJson(
            [TestJson.DeviceEventJson()],
            nextCursor: "events-cursor-1");
        var page2 = TestJson.DeviceEventsJson(
            [TestJson.DeviceEventJson(eventId: "e5f6a7b8-c9d0-4e1f-9a2b-3c4d5e6f7082", eventType: "DEVICE_REVOKED", reason: "lost laptop")],
            nextCursor: null);
        var calls = 0;
        await using var daemon = new FakeDaemon((method, _) =>
        {
            if (method != "device.events")
            {
                return FakeReply.Error(-32601, "unknown");
            }
            return FakeReply.Result(Interlocked.Increment(ref calls) == 1 ? page1 : page2);
        });
        var client = new DaemonRpcClient(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));
        var vm = new DeviceEventsViewModel(client);

        Assert.True(await vm.RefreshAsync(TestContext.Current.CancellationToken));
        var item = Assert.Single(vm.Events);
        Assert.Equal("DEVICE_ENROLLED", item.EventType);
        Assert.Equal("mdm:cmdb-sync", item.Actor);
        Assert.Contains("Initial device enrollment", item.Reason);
        Assert.Contains("client_type=LINUX_GUI", item.DetailsText);
        Assert.Contains("approval_capable=true", item.DetailsText);
        Assert.Equal("events-cursor-1", vm.NextCursor);
        Assert.True(vm.HasMore);
        Assert.Equal("Ready", vm.StateText);

        Assert.True(await vm.LoadMoreAsync(TestContext.Current.CancellationToken));
        Assert.Equal(2, vm.Events.Count);
        Assert.Equal("DEVICE_REVOKED", vm.Events[1].EventType);
        Assert.Null(vm.NextCursor);
        Assert.False(vm.HasMore);
        var requests = daemon.Requests.Where(r => r.Method == "device.events").ToArray();
        Assert.Null(TestJson.Param(requests[0], "cursor"));
        Assert.Equal("events-cursor-1", TestJson.Param(requests[1], "cursor")!.Value.GetString());
        Assert.Equal(50, TestJson.Param(requests[0], "limit")!.Value.GetInt32());

        await using var emptyDaemon = new FakeDaemon((method, _) =>
            method == "device.events"
                ? FakeReply.Result(TestJson.DeviceEventsJson([]))
                : FakeReply.Error(-32601, "unknown"));
        var emptyClient = new DaemonRpcClient(new DaemonClientOptions(
            emptyDaemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));
        var emptyVm = new DeviceEventsViewModel(emptyClient);
        Assert.True(await emptyVm.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Empty(emptyVm.Events);
        Assert.Equal("No device lifecycle events.", emptyVm.StateText);
    }

    [Fact]
    public async Task Refresh_shows_lifecycle_history_and_uses_server_thresholds_without_60_30_hardcoding()
    {
        var status = TestJson.DeviceStatusJson(
            approvalThresholdSeconds: 172800,
            heartbeatThresholdSeconds: 259200,
            approvalIdleLevel: "APPROACHING",
            activityIdleLevel: "EXPIRED",
            approvalIdleApproaching: true,
            activityIdleExpired: true);
        var events = TestJson.DeviceEventsJson(
        [
            TestJson.DeviceEventJson(),
            TestJson.DeviceEventJson(
                eventId: "e5f6a7b8-c9d0-4e1f-9a2b-3c4d5e6f7083",
                eventType: "APPROVAL_CAPABILITY_REVOKED",
                reason: "admin revoked approval capability"),
        ]);
        var sink = new RecordingNotificationSink();
        await using var daemon = FullDaemon(status, events);
        var vm = CreateMainViewModel(daemon, sink);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("Registered", vm.DeviceStateText);
        Assert.Contains("2-day", vm.DeviceLifecycleAlertText);
        Assert.Contains("3-day", vm.DeviceLifecycleAlertText);
        Assert.DoesNotContain("60-day", vm.DeviceLifecycleAlertText);
        Assert.DoesNotContain("30-day", vm.DeviceLifecycleAlertText);
        Assert.Contains("APPROACHING", vm.DeviceLifecycleAlertText);
        Assert.Contains("EXPIRED", vm.DeviceLifecycleAlertText);
        Assert.Contains("no heartbeat endpoint", vm.DeviceLifecycleAlertText);
        Assert.Equal(2, vm.DeviceEvents.Events.Count);
        Assert.Contains("APPROVAL_CAPABILITY_REVOKED", vm.DeviceEvents.Events[1].EventType);
        Assert.Contains(sink.Notifications, n => n.Title == "Device lifecycle warning" && n.Message.Contains("2-day"));
    }

    [Fact]
    public async Task Device_revoked_and_approval_revoked_disable_approval_entry_and_show_hints()
    {
        var revokedStatus = TestJson.DeviceStatusJson(
            approvalCapable: true,
            revoked: true,
            revocationReason: "lost device",
            approvalDisabledReason: "device revoked: lost device");
        var sink = new RecordingNotificationSink();
        await using var daemon = FullDaemon(revokedStatus);
        var vm = CreateMainViewModel(daemon, sink);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.False(vm.Approval.ApprovalEntryEnabled);
        Assert.Contains("device revoked", vm.Approval.ApprovalEntryExplanation, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("lost device", vm.DeviceLifecycleAlertText);
        Assert.Contains("Device revoked", vm.DeviceLifecycleAlertText);
        Assert.Contains("Device revoked", vm.LocalGrants.DeviceInvalidationHintText);
        Assert.Contains("lost device", vm.LocalGrants.DeviceInvalidationHintText);
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "approval.pending");
        Assert.Contains(sink.Notifications, n => n.Title == "Device revoked" && n.Severity == NotificationSeverity.Error);

        var approvalRevoked = TestJson.DeviceStatusJson(
            approvalCapable: false,
            approvalRevoked: true,
            revocationReason: "capability revoked by admin",
            approvalDisabledReason: "approval capability revoked: capability revoked by admin");
        await using var daemon2 = FullDaemon(approvalRevoked);
        var vm2 = CreateMainViewModel(daemon2);
        await vm2.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.False(vm2.Approval.ApprovalEntryEnabled);
        Assert.Contains("approval capability revoked", vm2.Approval.ApprovalEntryExplanation, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Approval capability revoked", vm2.LocalGrants.DeviceInvalidationHintText);
        Assert.DoesNotContain(daemon2.Requests, r => r.Method == "approval.pending");
    }

    [Fact]
    public async Task Approval_capable_false_disables_approval_entry_with_explanation_and_no_approval_rpc()
    {
        var status = TestJson.DeviceStatusJson(
            approvalCapable: false,
            approvalDisabledReason: "server reports approval_capable=false");
        await using var daemon = FullDaemon(status);
        var vm = CreateMainViewModel(daemon);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("No", vm.ApprovalCapableText);
        Assert.False(vm.Approval.ApprovalEntryEnabled);
        Assert.Contains("approval_capable=false", vm.Approval.ApprovalEntryExplanation);
        Assert.Contains("server reports approval_capable=false", vm.Approval.ApprovalEntryExplanation);
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "approval.pending");
        Assert.True(vm.DeviceEvents.Events.Count == 1);
    }

    [Fact]
    public async Task Healthy_refresh_loads_approval_inbox_localgrants_events_and_notifies_new_approval()
    {
        var sink = new RecordingNotificationSink();
        await using var daemon = FullDaemon(
            deviceStatus: TestJson.DeviceStatusJson(),
            deviceEvents: TestJson.DeviceEventsJson([]),
            approvalPending: TestJson.ApprovalPendingJson([TestJson.ApprovalItemJson()]));
        var vm = CreateMainViewModel(daemon, sink);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.True(vm.Approval.ApprovalEntryEnabled);
        Assert.Single(vm.Approval.Approvals);
        Assert.Single(vm.LocalGrants.Grants);
        Assert.Empty(vm.DeviceEvents.Events);
        Assert.Equal("No device lifecycle events.", vm.DeviceEvents.StateText);
        Assert.Contains(sink.Notifications, n => n.Title == "New approval request");
        Assert.Contains(daemon.Requests, r => r.Method == "approval.pending");
        Assert.Contains(daemon.Requests, r => r.Method == "localgrant.list");
        Assert.Contains(daemon.Requests, r => r.Method == "device.events");
    }
}
