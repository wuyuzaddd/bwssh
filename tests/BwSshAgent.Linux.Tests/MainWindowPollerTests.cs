using System.Text.Json;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Tests;

public sealed class MainWindowPollerTests
{
    private static MainWindowViewModel CreateViewModel(FakeDaemon daemon, IUiDispatcher? ui = null)
    {
        var client = new DaemonRpcClient(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));
        return new MainWindowViewModel(
            client,
            "alice",
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            ui ?? new RecordingUiDispatcher());
    }

    private static FakeDaemon FullDaemon(
        Func<string, JsonElement?, FakeReply?>? overrides = null,
        Action<string, JsonElement?>? observer = null) =>
        new((method, parameters) =>
        {
            observer?.Invoke(method, parameters);
            if (overrides?.Invoke(method, parameters) is { } custom)
            {
                return custom;
            }
            return method switch
            {
                "daemon.status" => FakeReply.Result(TestJson.DaemonStatusJson()),
                "device.status" => FakeReply.Result(TestJson.DeviceStatusJson()),
                "trust.status" => FakeReply.Result(TestJson.TrustStatusJson()),
                "device.events" => FakeReply.Result(TestJson.DeviceEventsJson([])),
                "approval.pending" => FakeReply.Result(TestJson.ApprovalPendingJson([], pollAfterSeconds: 2)),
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
                "localgrant.status" => FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: true,
                    requiresReauth: false,
                    reauthenticated: true,
                    activeGrantCount: 1)),
                "breakglass.status" => FakeReply.Result(TestJson.BreakGlassStatusJson()),
                _ => FakeReply.Error(-32601, "unknown " + method),
            };
        });

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMs = 4000)
    {
        var deadline = DateTimeOffset.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition())
        {
            if (DateTimeOffset.UtcNow >= deadline)
            {
                throw new TimeoutException("condition was not met before timeout");
            }
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }
    }

    [Fact]
    public async Task Start_after_close_does_not_launch_and_no_rpc_before_start()
    {
        await using var daemon = FullDaemon();
        var vm = CreateViewModel(daemon);
        var poller = new MainWindowPoller(vm, statusInterval: TimeSpan.FromMilliseconds(25));

        await Task.Delay(60, TestContext.Current.CancellationToken);
        Assert.Empty(daemon.Requests);
        Assert.False(poller.IsActive);

        poller.Close();
        poller.Start();
        await Task.Delay(80, TestContext.Current.CancellationToken);

        Assert.Empty(daemon.Requests);
        Assert.False(poller.IsActive);
        Assert.True(poller.IsClosed);
    }

    [Fact]
    public async Task Start_creates_loop_then_close_cancels_and_no_rpc_after_close()
    {
        await using var daemon = FullDaemon();
        var vm = CreateViewModel(daemon);
        var poller = new MainWindowPoller(vm, statusInterval: TimeSpan.FromMilliseconds(30));

        poller.Start();
        var secondStart = poller.Completion;
        poller.Start();
        Assert.Same(secondStart, poller.Completion);
        await WaitUntilAsync(() => daemon.Requests.Count(r => r.Method == "device.status") >= 2);
        Assert.True(poller.IsActive);

        await poller.CloseAsync().WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
        var countAtClose = daemon.Requests.Count;
        await Task.Delay(120, TestContext.Current.CancellationToken);

        Assert.False(poller.IsActive);
        Assert.Equal(countAtClose, daemon.Requests.Count);
        Assert.DoesNotContain(daemon.Requests, r => r.Method == "approval.decide");
    }

    [Fact]
    public async Task Close_during_initial_refresh_cancels_without_further_polls()
    {
        await using var daemon = new FakeDaemon((_, _) => FakeReply.Hang());
        var vm = CreateViewModel(daemon);
        var poller = new MainWindowPoller(vm, statusInterval: TimeSpan.FromMilliseconds(25));

        poller.Start();
        await WaitUntilAsync(() => daemon.Requests.Count >= 1);
        await poller.CloseAsync().WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        var countAtClose = daemon.Requests.Count;
        await Task.Delay(100, TestContext.Current.CancellationToken);

        Assert.Equal(countAtClose, daemon.Requests.Count);
        Assert.False(poller.IsActive);
    }

    [Fact]
    public async Task Status_poll_errors_back_off_from_5s_to_30s()
    {
        const string clockBase = "2026-12-15T08:00:05Z";
        var clock = DateTimeOffset.Parse(clockBase);
        var delays = new List<TimeSpan>();
        var statusTimes = new List<DateTimeOffset>();
        MainWindowPoller? poller = null;
        var statusCalls = 0;
        await using var daemon = new FakeDaemon((method, _) =>
        {
            switch (method)
            {
                case "daemon.status":
                    return FakeReply.Result(TestJson.DaemonStatusJson());
                case "device.status":
                    return FakeReply.Result(TestJson.DeviceStatusJson());
                case "trust.status":
                    return FakeReply.Result(TestJson.TrustStatusJson());
                case "device.events":
                    return FakeReply.Result(TestJson.DeviceEventsJson([]));
                case "approval.pending":
                    return FakeReply.Result(TestJson.ApprovalPendingJson([], pollAfterSeconds: 60));
                case "localgrant.list":
                    return FakeReply.Result(TestJson.LocalGrantListJson());
                case "localgrant.status":
                    lock (statusTimes)
                    {
                        statusTimes.Add(clock);
                    }
                    var call = Interlocked.Increment(ref statusCalls);
                    if (call >= 6)
                    {
                        poller?.Close();
                    }
                    return FakeReply.Error(-32000, "daemon status unavailable");
                default:
                    return FakeReply.Error(-32601, "unknown " + method);
            }
        });
        var vm = CreateViewModel(daemon);
        poller = new MainWindowPoller(
            vm,
            statusInterval: TimeSpan.FromSeconds(5),
            initialBackoff: TimeSpan.FromSeconds(5),
            maxBackoff: TimeSpan.FromSeconds(30),
            delay: (duration, _) =>
            {
                delays.Add(duration);
                clock += duration;
                return Task.CompletedTask;
            },
            utcNow: () => clock);

        poller.Start();
        await poller.Completion.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.Equal(6, statusCalls);
        Assert.Equal(6, statusTimes.Count);
        var statusGaps = statusTimes.Zip(statusTimes.Skip(1), (a, b) => b - a).ToArray();
        Assert.Equal(
            [
                TimeSpan.FromSeconds(5),
                TimeSpan.FromSeconds(5),
                TimeSpan.FromSeconds(10),
                TimeSpan.FromSeconds(20),
                TimeSpan.FromSeconds(30),
            ],
            statusGaps);
        Assert.Contains(TimeSpan.FromSeconds(5), delays);
    }

    [Fact]
    public async Task Auto_refresh_reflects_lock_clear_and_device_revocation_without_manual_refresh()
    {
        var mode = 0;
        await using var daemon = FullDaemon((method, _) =>
        {
            if (method == "localgrant.status" && mode == 1)
            {
                return FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: false,
                    requiresReauth: true,
                    reauthenticated: false,
                    activeGrantCount: 0,
                    lastClearReason: "lock",
                    lastClearAt: DateTimeOffset.Parse("2026-12-15T08:00:10Z")));
            }
            if (method == "device.status" && mode == 1)
            {
                return FakeReply.Result(TestJson.DeviceStatusJson(
                    approvalCapable: true,
                    revoked: true,
                    revocationReason: "lost laptop",
                    approvalDisabledReason: "device revoked: lost laptop"));
            }
            return null;
        });
        var vm = CreateViewModel(daemon);
        var poller = new MainWindowPoller(
            vm,
            statusInterval: TimeSpan.FromMilliseconds(30),
            initialBackoff: TimeSpan.FromMilliseconds(30),
            maxBackoff: TimeSpan.FromMilliseconds(90));
        poller.Start();
        try
        {
            await WaitUntilAsync(() => vm.DeviceStateText == "Registered" && vm.LocalGrants.Grants.Count == 1);

            mode = 1;
            await WaitUntilAsync(() =>
                vm.LocalGrants.Grants.Count == 0 &&
                vm.DeviceLifecycleAlertText.Contains("Device revoked", StringComparison.Ordinal) &&
                vm.LocalGrants.DeviceInvalidationHintText.Contains("lost laptop", StringComparison.Ordinal) &&
                !vm.Approval.ApprovalEntryEnabled &&
                vm.LocalGrants.ClearReasonHintText.Contains("Screen lock cleared LocalGrants", StringComparison.Ordinal));

            Assert.Contains("lost laptop", vm.DeviceLifecycleAlertText);
            Assert.Contains("Screen lock cleared", vm.LocalGrants.ClearReasonHintText);
        }
        finally
        {
            await poller.CloseAsync().WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
        }
    }

    [Fact]
    public async Task Auto_refresh_prunes_expired_grants_without_manual_refresh()
    {
        var mode = 0;
        await using var daemon = FullDaemon((method, _) =>
        {
            if (method == "localgrant.status" && mode == 1)
            {
                return FakeReply.Result(TestJson.LocalGrantStatusJson(
                    autoSignEnabled: true,
                    requiresReauth: false,
                    reauthenticated: true,
                    activeGrantCount: 1,
                    now: DateTimeOffset.Parse("2026-12-15T09:00:00Z")));
            }
            return null;
        });
        var vm = CreateViewModel(daemon);
        var poller = new MainWindowPoller(
            vm,
            statusInterval: TimeSpan.FromMilliseconds(30),
            initialBackoff: TimeSpan.FromMilliseconds(30),
            maxBackoff: TimeSpan.FromMilliseconds(90));
        poller.Start();
        try
        {
            await WaitUntilAsync(() => vm.DeviceStateText == "Registered" && vm.LocalGrants.Grants.Count == 1);
            mode = 1;
            await WaitUntilAsync(() =>
                vm.LocalGrants.Grants.Count == 0 && vm.LocalGrants.StateText == "No active LocalGrants");
        }
        finally
        {
            await poller.CloseAsync().WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
        }
    }

    [Fact]
    public async Task Auto_refresh_reflects_break_glass_revocation_without_manual_refresh()
    {
        var mode = 0;
        await using var daemon = FullDaemon((method, _) =>
        {
            if (method == "breakglass.status" && mode == 1)
            {
                return FakeReply.Result(TestJson.BreakGlassStatusJson(
                    initialized: true,
                    cached: false,
                    entitlementStatus: "REVOKED"));
            }
            return null;
        });
        var vm = CreateViewModel(daemon);
        var poller = new MainWindowPoller(
            vm,
            statusInterval: TimeSpan.FromMilliseconds(30),
            initialBackoff: TimeSpan.FromMilliseconds(30),
            maxBackoff: TimeSpan.FromMilliseconds(90));
        poller.Start();
        try
        {
            await WaitUntilAsync(() => vm.DeviceStateText == "Registered" && vm.BreakGlass.StateText == "Ready");
            mode = 1;
            await WaitUntilAsync(() =>
                vm.BreakGlass.StateText == "Revoked" &&
                vm.BreakGlass.AlertText.Contains("revoked", StringComparison.OrdinalIgnoreCase) &&
                !vm.BreakGlass.RenewEnabled &&
                !vm.BreakGlass.ActivateEnabled);
        }
        finally
        {
            await poller.CloseAsync().WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
        }
    }

    [Fact]
    public async Task Auto_refresh_polls_approvals_per_poll_after_seconds_without_manual_refresh()
    {
        var clock = DateTimeOffset.Parse("2026-12-15T08:00:05Z");
        var delays = new List<TimeSpan>();
        MainWindowPoller? poller = null;
        var pendingCalls = 0;
        await using var daemon = FullDaemon((method, _) =>
        {
            if (method != "approval.pending")
            {
                return null;
            }
            var call = Interlocked.Increment(ref pendingCalls);
            return FakeReply.Result(call == 1
                ? TestJson.ApprovalPendingJson([], pollAfterSeconds: 1)
                : TestJson.ApprovalPendingJson([TestJson.ApprovalItemJson()], pollAfterSeconds: 1));
        });
        var vm = CreateViewModel(daemon);
        poller = new MainWindowPoller(
            vm,
            statusInterval: TimeSpan.FromSeconds(5),
            initialBackoff: TimeSpan.FromSeconds(5),
            maxBackoff: TimeSpan.FromSeconds(30),
            delay: (duration, _) =>
            {
                delays.Add(duration);
                clock += duration;
                if (clock >= DateTimeOffset.Parse("2026-12-15T08:00:07Z"))
                {
                    poller?.Close();
                }
                return Task.CompletedTask;
            },
            utcNow: () => clock);

        poller.Start();
        await poller.Completion.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.Single(vm.Approval.Approvals);
        Assert.True(pendingCalls >= 2);
        Assert.Equal(TimeSpan.FromSeconds(1), delays[0]);
    }

    [Fact]
    public async Task Action_completion_triggers_immediate_refresh_without_waiting_for_poll_interval()
    {
        var pendingCalls = 0;
        await using var daemon = FullDaemon((method, _) =>
        {
            if (method == "approval.pending")
            {
                return FakeReply.Result(Interlocked.Increment(ref pendingCalls) == 1
                    ? TestJson.ApprovalPendingJson([TestJson.ApprovalItemJson()], pollAfterSeconds: 60)
                    : TestJson.ApprovalPendingJson([], pollAfterSeconds: 60));
            }
            return null;
        });
        var vm = CreateViewModel(daemon);
        var poller = new MainWindowPoller(
            vm,
            statusInterval: TimeSpan.FromHours(1),
            initialBackoff: TimeSpan.FromSeconds(5),
            maxBackoff: TimeSpan.FromSeconds(30));
        poller.Start();
        try
        {
            await WaitUntilAsync(() => vm.DeviceStateText == "Registered" && vm.Approval.Approvals.Count == 1);
            var before = daemon.Requests.Count(r => r.Method == "device.status");

            Assert.True(await vm.Approval.ApproveAsync(
                TestJson.RequestId,
                3,
                null,
                null,
                TestContext.Current.CancellationToken));

            await WaitUntilAsync(() => daemon.Requests.Count(r => r.Method == "device.status") > before, timeoutMs: 3000);
            Assert.Contains(daemon.Requests, r => r.Method == "localgrant.status");
        }
        finally
        {
            await poller.CloseAsync().WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
        }
    }
    [Fact]
    public async Task Initial_refresh_failure_uses_backoff_and_retries()
    {
        var clock = DateTimeOffset.Parse("2026-12-15T08:00:05Z");
        var delays = new List<TimeSpan>();
        MainWindowPoller? poller = null;
        var daemonStatusCalls = 0;
        await using var daemon = FullDaemon((method, _) =>
        {
            if (method == "daemon.status" &&
                Interlocked.Increment(ref daemonStatusCalls) == 1)
            {
                return FakeReply.Error(-32000, "daemon status unavailable");
            }
            return null;
        });
        var vm = CreateViewModel(daemon);
        poller = new MainWindowPoller(
            vm,
            statusInterval: TimeSpan.FromSeconds(100),
            initialBackoff: TimeSpan.FromSeconds(5),
            maxBackoff: TimeSpan.FromSeconds(30),
            delay: (duration, _) =>
            {
                delays.Add(duration);
                clock += duration;
                if (delays.Count >= 2)
                {
                    poller?.Close();
                }
                return Task.CompletedTask;
            },
            utcNow: () => clock);

        poller.Start();
        await poller.Completion.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.Equal(1, daemonStatusCalls);
        Assert.Contains(daemon.Requests, r => r.Method == "device.status");
        Assert.Equal(TimeSpan.FromSeconds(5), delays[0]);
        Assert.True(delays.Count >= 2);
    }

    [Fact]
    public async Task Unexpected_refresh_and_poll_exceptions_are_retried_without_terminating_the_loop()
    {
        await using var daemon = FullDaemon();
        var inner = new DaemonRpcClient(new DaemonClientOptions(
            daemon.SocketPath,
            TimeSpan.FromMilliseconds(500),
            TimeSpan.FromMilliseconds(3000)));
        var client = new FaultInjectingRpcClient(inner, daemonStatusThrows: 1, deviceStatusThrows: 1);
        var vm = new MainWindowViewModel(
            client,
            "alice",
            () => DateTimeOffset.Parse("2026-12-15T08:00:05Z"),
            new FakePasswordPrompt(),
            new RecordingNotificationSink(),
            new RecordingUiDispatcher());
        var poller = new MainWindowPoller(
            vm,
            statusInterval: TimeSpan.FromMilliseconds(20),
            initialBackoff: TimeSpan.FromMilliseconds(20),
            maxBackoff: TimeSpan.FromMilliseconds(60));
        poller.Start();
        try
        {
            await WaitUntilAsync(() => vm.DeviceStateText == "Registered", timeoutMs: 4000);
            Assert.True(poller.IsActive);
            Assert.True(daemon.Requests.Count(r => r.Method == "device.status") >= 1);
        }
        finally
        {
            await poller.CloseAsync().WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
        }
    }

    private sealed class FaultInjectingRpcClient : IDaemonRpcClient
    {
        private readonly IDaemonRpcClient _inner;
        private int _daemonStatusThrowsRemaining;
        private int _deviceStatusThrowsRemaining;

        public FaultInjectingRpcClient(
            IDaemonRpcClient inner,
            int daemonStatusThrows,
            int deviceStatusThrows)
        {
            _inner = inner;
            _daemonStatusThrowsRemaining = daemonStatusThrows;
            _deviceStatusThrowsRemaining = deviceStatusThrows;
        }

        public string SocketPath => _inner.SocketPath;

        public Task<T> CallAsync<T>(
            string method,
            object? parameters,
            CancellationToken cancellationToken = default)
        {
            if (typeof(T) == typeof(DaemonStatus) && Consume(ref _daemonStatusThrowsRemaining))
            {
                throw new InvalidOperationException("injected unexpected daemon.status failure");
            }
            if (typeof(T) == typeof(DeviceStatus) && Consume(ref _deviceStatusThrowsRemaining))
            {
                throw new InvalidOperationException("injected unexpected device.status failure");
            }
            return _inner.CallAsync<T>(method, parameters, cancellationToken);
        }

        private static bool Consume(ref int remaining)
        {
            while (true)
            {
                var value = Volatile.Read(ref remaining);
                if (value <= 0)
                {
                    return false;
                }
                if (Interlocked.CompareExchange(ref remaining, value - 1, value) == value)
                {
                    return true;
                }
            }
        }
    }

}
