using BwSshAgent.Core;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

public class BreakGlassUiPresenterTests
{
    private const string EntitlementId = "bge-2026-12-15-001";
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private static BreakGlassStatus MakeStatus(
        bool hasCache = true,
        string entitlementStatus = "ACTIVE",
        bool executable = true,
        bool autoPaused = false,
        string? lastError = null,
        DateTimeOffset? lastRenewal = null) =>
        new(
            HasCache: hasCache,
            EntitlementId: hasCache ? EntitlementId : null,
            EntitlementStatus: hasCache ? entitlementStatus : null,
            EntitlementNotBefore: hasCache ? DateTimeOffset.Parse("2026-12-15T00:00:00Z") : null,
            EntitlementNotAfter: hasCache ? DateTimeOffset.Parse("2026-12-20T00:00:00Z") : null,
            EntitlementRevokedAt: entitlementStatus == "REVOKED"
                ? DateTimeOffset.Parse("2026-12-15T09:00:00Z")
                : null,
            EntitlementRevocationReason: entitlementStatus == "REVOKED" ? "Primary CA restored" : null,
            TargetUuid: hasCache ? CaTestData.TargetUuid : null,
            TargetHostname: hasCache ? "prod-db-01" : null,
            Principals: hasCache ? new[] { "deploy" } : Array.Empty<string>(),
            RequestId: hasCache ? AuditTestSupport.RequestId : null,
            CachedCertificateSerial: hasCache ? "1000" : null,
            PublicKeyFingerprintSha256: hasCache ? Fingerprint : null,
            ValidAfter: hasCache ? DateTimeOffset.Parse("2026-12-15T07:59:00Z") : null,
            ValidBefore: hasCache ? DateTimeOffset.Parse("2026-12-16T08:00:00Z") : null,
            LastRenewalAt: lastRenewal,
            LastReauthenticationAt: hasCache ? DateTimeOffset.Parse("2026-12-15T08:00:00Z") : null,
            ExecutableCacheAvailable: hasCache && executable,
            RequiresReauth: false,
            AutoRenewalPaused: autoPaused,
            LastError: lastError);

    private static BreakGlassCacheRequest Request() =>
        new(EntitlementId, "prod-db-01", "deploy");

    private sealed class FakeBreakGlassService : IBreakGlassService
    {
        public BreakGlassStatus Status { get; set; } = MakeStatus();
        public bool RequiresReauth { get; set; }
        public bool IsSuspended { get; set; }
        public string? LastError { get; set; }
        public string? LastClearReason { get; set; }

        public event Action? Changed;

        public Func<CancellationToken, Task<BreakGlassStatus>>? RefreshHandler { get; set; }
        public Func<BreakGlassCacheRequest, bool, CancellationToken, Task<BreakGlassStatus>>? RequestHandler { get; set; }
        public Func<CancellationToken, Task<DateTimeOffset>>? ReauthHandler { get; set; }
        public Func<CancellationToken, Task<BreakGlassStatus>>? ClearHandler { get; set; }
        public Func<CancellationToken, Task<BreakGlassStatus>>? RevokeHandler { get; set; }
        public Func<string, bool, CancellationToken, Task<BreakGlassActivationResult>>? ActivateHandler { get; set; }
        public Func<CancellationToken, Task<BreakGlassRenewalResult>>? RenewHandler { get; set; }

        public int RefreshCalls { get; private set; }
        public int RequestCalls { get; private set; }
        public int ReauthCalls { get; private set; }
        public int ClearCalls { get; private set; }
        public int RevokeCalls { get; private set; }
        public int ActivateCalls { get; private set; }
        public int RenewCalls { get; private set; }
        public List<string> WireCalls { get; } = [];

        public void RaiseChanged() => Changed?.Invoke();

        public Task<BreakGlassStatus> RequestCacheAsync(
            BreakGlassCacheRequest request, bool confirmed, CancellationToken ct = default)
        {
            RequestCalls++;
            WireCalls.Add("request");
            return RequestHandler?.Invoke(request, confirmed, ct) ?? Task.FromResult(Status);
        }

        public Task<DateTimeOffset> ReauthenticateAsync(CancellationToken ct = default)
        {
            ReauthCalls++;
            WireCalls.Add("reauth");
            return ReauthHandler?.Invoke(ct) ?? Task.FromResult(DateTimeOffset.UtcNow);
        }

        public Task<BreakGlassRenewalResult> RenewIfDueAsync(CancellationToken ct = default)
        {
            RenewCalls++;
            WireCalls.Add("renew");
            return RenewHandler?.Invoke(ct) ?? Task.FromResult(new BreakGlassRenewalResult(false, false, "not_due", null));
        }

        public Task<BreakGlassStatus> RefreshEntitlementAsync(CancellationToken ct = default)
        {
            RefreshCalls++;
            WireCalls.Add("refresh");
            return RefreshHandler?.Invoke(ct) ?? Task.FromResult(Status);
        }

        public Task<BreakGlassActivationResult> ActivateOfflineAsync(
            string reason, bool confirmed, CancellationToken ct = default)
        {
            ActivateCalls++;
            WireCalls.Add("activate:" + confirmed);
            return ActivateHandler?.Invoke(reason, confirmed, ct)
                   ?? Task.FromResult(new BreakGlassActivationResult(
                       false, "confirmation_declined", CaBreakGlassConstants.FailureConfirmationDeclined, null, true));
        }

        public Task<BreakGlassStatus> ClearAsync(CancellationToken ct = default)
        {
            ClearCalls++;
            WireCalls.Add("clear");
            return ClearHandler?.Invoke(ct) ?? Task.FromResult(MakeStatus(hasCache: false));
        }

        public Task<BreakGlassStatus> OnDeviceRevokedAsync(CancellationToken ct = default)
        {
            RevokeCalls++;
            WireCalls.Add("device_revoked");
            return RevokeHandler?.Invoke(ct) ?? Task.FromResult(MakeStatus(hasCache: false));
        }

        public void OnLocked()
        {
            WireCalls.Add("lock");
            IsSuspended = true;
            Status = Status with { AutoRenewalPaused = true };
            LastClearReason = "lock";
            RaiseChanged();
        }

        public void OnLoggedOut()
        {
            WireCalls.Add("logout");
            IsSuspended = true;
            Status = Status with { AutoRenewalPaused = true };
            LastClearReason = "logout";
            RaiseChanged();
        }

        public void OnSuspended()
        {
            WireCalls.Add("suspend");
            IsSuspended = true;
            Status = Status with { AutoRenewalPaused = true };
            LastClearReason = "suspend";
            RaiseChanged();
        }

        public void OnUnlocked()
        {
            WireCalls.Add("unlock");
            RaiseChanged();
        }

        public void OnResumed()
        {
            WireCalls.Add("resume");
            RaiseChanged();
        }
    }

    [Fact]
    public async Task PresenterProjectsStatusAndSanitizesInfoBarErrors()
    {
        var fake = new FakeBreakGlassService
        {
            Status = MakeStatus(lastError: "BreakGlass entitlement expired"),
        };
        using var presenter = new BreakGlassPresenter(fake);
        var ct = TestContext.Current.CancellationToken;

        Assert.True(presenter.ServiceAvailable);
        Assert.Contains(EntitlementId, presenter.StatusText);
        Assert.Contains("1000", presenter.CacheText);
        Assert.Contains("entitlement expired", presenter.ErrorText);
        Assert.True(presenter.CanActivate);
        Assert.True(presenter.CanClear);
        Assert.True(presenter.CanRequest);

        fake.RequestHandler = (_, _, _) =>
            Task.FromException<BreakGlassStatus>(new Exception("secret-token-123"));
        Assert.False(await presenter.RequestCacheAsync(Request(), confirmed: true, ct));
        Assert.Equal(BreakGlassNoticeSeverity.Error, presenter.NoticeSeverity);
        Assert.NotNull(presenter.NoticeMessage);
        Assert.DoesNotContain("secret-token-123", presenter.NoticeMessage!);
        Assert.Equal(L.T("BreakGlass 操作失败。", "The BreakGlass operation failed."), presenter.NoticeMessage);

        fake.RefreshHandler = _ =>
            Task.FromException<BreakGlassStatus>(new CaBreakGlassException("line1\r\nline2\u0000end", "test"));
        Assert.False(await presenter.RefreshEntitlementAsync(ct));
        Assert.Equal(BreakGlassNoticeSeverity.Error, presenter.NoticeSeverity);
        Assert.Contains("line1 line2 end", presenter.NoticeMessage!);
        Assert.DoesNotContain("\r", presenter.NoticeMessage!);
        Assert.DoesNotContain("\n", presenter.NoticeMessage!);
        Assert.DoesNotContain("\u0000", presenter.NoticeMessage!);
    }

    [Fact]
    public async Task PresenterBusyGatingDisablesClearAndActivateDuringOtherActions()
    {
        var activateEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var activateGate = new TaskCompletionSource<BreakGlassActivationResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var fake = new FakeBreakGlassService();
        fake.ActivateHandler = (_, _, _) =>
        {
            activateEntered.TrySetResult();
            return activateGate.Task;
        };
        using var presenter = new BreakGlassPresenter(fake);
        var ct = TestContext.Current.CancellationToken;

        var activation = presenter.ActivateOfflineAsync("Primary CA outage", confirmed: true, ct);
        await activateEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(presenter.IsActivateBusy);
        Assert.False(presenter.CanClear);
        Assert.False(presenter.CanActivate);
        Assert.False(presenter.CanRequest);
        Assert.False(await presenter.ClearAsync(ct));
        Assert.Equal(0, fake.ClearCalls);
        Assert.Equal(BreakGlassNoticeSeverity.Warning, presenter.NoticeSeverity);
        Assert.False(await presenter.RequestCacheAsync(Request(), confirmed: true, ct));
        Assert.Equal(0, fake.RequestCalls);

        activateGate.SetResult(new BreakGlassActivationResult(true, null, null, null, true));
        Assert.True(await activation.WaitAsync(TimeSpan.FromSeconds(5), ct));
        Assert.False(presenter.IsActivateBusy);
        Assert.True(presenter.CanClear);
        Assert.True(presenter.CanActivate);

        var clearEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var clearGate = new TaskCompletionSource<BreakGlassStatus>(TaskCreationOptions.RunContinuationsAsynchronously);
        fake.ClearHandler = _ =>
        {
            clearEntered.TrySetResult();
            return clearGate.Task;
        };
        var clear = presenter.ClearAsync(ct);
        await clearEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(presenter.IsClearBusy);
        Assert.False(presenter.CanActivate);
        Assert.False(await presenter.ActivateOfflineAsync("Primary CA outage", confirmed: true, ct));
        Assert.Equal(1, fake.ActivateCalls);
        Assert.False(presenter.CanRequest);
        Assert.False(await presenter.RequestCacheAsync(Request(), confirmed: true, ct));
        Assert.Equal(1, fake.RequestCalls);

        clearGate.SetResult(MakeStatus(hasCache: false));
        Assert.True(await clear.WaitAsync(TimeSpan.FromSeconds(5), ct));
        Assert.False(presenter.IsClearBusy);
    }

    [Fact]
    public async Task PresenterResetsBothConfirmationsAfterEveryRequestAndActivationAttempt()
    {
        var fake = new FakeBreakGlassService();
        using var presenter = new BreakGlassPresenter(fake);
        var ct = TestContext.Current.CancellationToken;

        fake.RequestHandler = (_, _, _) => Task.FromResult(MakeStatus());
        presenter.RequestConfirmed = true;
        presenter.ActivateConfirmed = true;
        Assert.True(await presenter.RequestCacheAsync(Request(), confirmed: true, ct));
        Assert.False(presenter.RequestConfirmed);
        Assert.False(presenter.ActivateConfirmed);

        fake.RequestHandler = (_, _, _) =>
            Task.FromException<BreakGlassStatus>(new CaBreakGlassException("denied", "denied"));
        presenter.RequestConfirmed = true;
        presenter.ActivateConfirmed = true;
        Assert.False(await presenter.RequestCacheAsync(Request(), confirmed: true, ct));
        Assert.False(presenter.RequestConfirmed);
        Assert.False(presenter.ActivateConfirmed);

        using (var requestCts = new CancellationTokenSource())
        {
            fake.RequestHandler = (_, _, token) =>
            {
                requestCts.Cancel();
                return Task.FromCanceled<BreakGlassStatus>(token);
            };
            presenter.RequestConfirmed = true;
            presenter.ActivateConfirmed = true;
            Assert.False(await presenter.RequestCacheAsync(Request(), confirmed: true, requestCts.Token));
            Assert.False(presenter.RequestConfirmed);
            Assert.False(presenter.ActivateConfirmed);
        }

        fake.ActivateHandler = (_, _, _) => Task.FromResult(
            new BreakGlassActivationResult(true, null, null, null, true));
        presenter.RequestConfirmed = true;
        presenter.ActivateConfirmed = true;
        Assert.True(await presenter.ActivateOfflineAsync("Primary CA outage", confirmed: true, ct));
        Assert.False(presenter.RequestConfirmed);
        Assert.False(presenter.ActivateConfirmed);

        var activateCallsBefore = fake.ActivateCalls;
        fake.ActivateHandler = (_, confirmed, _) => Task.FromResult(
            new BreakGlassActivationResult(
                false, "confirmation_declined", CaBreakGlassConstants.FailureConfirmationDeclined, null, true));
        presenter.RequestConfirmed = true;
        presenter.ActivateConfirmed = true;
        Assert.False(await presenter.ActivateOfflineAsync("Primary CA outage", confirmed: false, ct));
        Assert.Equal(activateCallsBefore + 1, fake.ActivateCalls);
        Assert.False(presenter.RequestConfirmed);
        Assert.False(presenter.ActivateConfirmed);

        using (var activateCts = new CancellationTokenSource())
        {
            fake.ActivateHandler = (_, _, token) =>
            {
                activateCts.Cancel();
                return Task.FromCanceled<BreakGlassActivationResult>(token);
            };
            presenter.RequestConfirmed = true;
            presenter.ActivateConfirmed = true;
            Assert.False(await presenter.ActivateOfflineAsync("Primary CA outage", confirmed: true, activateCts.Token));
            Assert.False(presenter.RequestConfirmed);
            Assert.False(presenter.ActivateConfirmed);
        }
    }

    [Fact]
    public async Task PresenterDisablesActivationForRevokedExpiredInactiveAndUnavailableCache()
    {
        var ct = TestContext.Current.CancellationToken;
        var cases = new[]
        {
            (MakeStatus(entitlementStatus: "REVOKED"), L.T("已撤销", "revoked")),
            (MakeStatus(entitlementStatus: "EXPIRED"), L.T("已过期", "expired")),
            (MakeStatus(entitlementStatus: "SCHEDULED"), L.T("未处于有效状态", "not active")),
            (MakeStatus(executable: false), L.T("不可执行或已过期", "expired or unavailable")),
        };
        foreach (var (status, keyword) in cases)
        {
            var fake = new FakeBreakGlassService { Status = status };
            using var presenter = new BreakGlassPresenter(fake);
            Assert.False(presenter.CanActivate);
            Assert.False(string.IsNullOrWhiteSpace(presenter.ActivationGateWarning));
            Assert.Contains(keyword, presenter.ActivationGateWarning, StringComparison.OrdinalIgnoreCase);
            Assert.False(await presenter.ActivateOfflineAsync("Primary CA outage", confirmed: true, ct));
            Assert.Equal(0, fake.ActivateCalls);
            Assert.Equal(BreakGlassNoticeSeverity.Warning, presenter.NoticeSeverity);
        }

        var healthyFake = new FakeBreakGlassService();
        using (var healthy = new BreakGlassPresenter(healthyFake))
        {
            Assert.True(healthy.CanActivate);
            Assert.Equal("", healthy.ActivationGateWarning);
            Assert.False(await healthy.ActivateOfflineAsync("bad\nreason", confirmed: true, ct));
            Assert.Equal(0, healthyFake.ActivateCalls);
            Assert.Equal(BreakGlassNoticeSeverity.Warning, healthy.NoticeSeverity);
        }

        var emptyFake = new FakeBreakGlassService { Status = MakeStatus(hasCache: false) };
        using var empty = new BreakGlassPresenter(emptyFake);
        Assert.False(empty.CanActivate);
        Assert.Equal("", empty.ActivationGateWarning);
    }

    [Fact]
    public async Task PresenterReflectsManualRenewalAndAutoRenewalPausedRunningState()
    {
        var oldRenewal = DateTimeOffset.Parse("2026-12-15T08:00:00Z");
        var newRenewal = DateTimeOffset.Parse("2026-12-15T14:00:00Z");
        var fake = new FakeBreakGlassService
        {
            Status = MakeStatus(autoPaused: true, lastRenewal: oldRenewal),
        };
        using var presenter = new BreakGlassPresenter(fake);
        var ct = TestContext.Current.CancellationToken;

        Assert.Contains(L.T("已暂停", "paused"), presenter.TimesText);
        Assert.Contains(oldRenewal.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"), presenter.TimesText);

        fake.RequestHandler = (_, _, _) =>
        {
            fake.Status = MakeStatus(autoPaused: false, lastRenewal: newRenewal);
            fake.RaiseChanged();
            return Task.FromResult(fake.Status);
        };
        Assert.True(await presenter.RequestCacheAsync(Request(), confirmed: true, ct));
        Assert.Contains(L.T("运行中", "running"), presenter.TimesText);
        Assert.Contains(newRenewal.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"), presenter.TimesText);

        fake.OnLocked();
        Assert.True(fake.IsSuspended);
        Assert.Contains(L.T("已暂停", "paused"), presenter.TimesText);
        fake.OnUnlocked();
        Assert.True(fake.IsSuspended);
        Assert.Contains(L.T("已暂停", "paused"), presenter.TimesText);

        fake.ReauthHandler = _ =>
        {
            fake.IsSuspended = false;
            fake.Status = fake.Status with { AutoRenewalPaused = false };
            fake.RaiseChanged();
            return Task.FromResult(DateTimeOffset.Parse("2026-12-15T14:05:00Z"));
        };
        Assert.True(await presenter.ReauthenticateAsync(ct));
        Assert.Contains(L.T("运行中", "running"), presenter.TimesText);
    }

    [Fact]
    public async Task HostCoordinatorWiresSessionLifecycleRevocationAndTimer()
    {
        var fake = new FakeBreakGlassService();
        var coordinator = new BreakGlassHostCoordinator(fake);
        var ct = TestContext.Current.CancellationToken;

        coordinator.OnSessionLocked();
        coordinator.OnSessionSuspended();
        coordinator.OnSessionUnlocked();
        coordinator.OnSessionResumed();
        coordinator.OnLoggedOut();
        await coordinator.OnDeviceRevokedAsync(ct);
        await coordinator.OnEnrollmentCompletedAsync(ct);
        _ = await coordinator.RenewIfDueAsync(ct);

        Assert.Equal(
            ["lock", "suspend", "unlock", "resume", "logout", "device_revoked", "device_revoked", "renew"],
            fake.WireCalls);
        Assert.Equal(2, fake.RevokeCalls);
        Assert.Equal(1, fake.RenewCalls);
        Assert.True(fake.IsSuspended);
    }
}
