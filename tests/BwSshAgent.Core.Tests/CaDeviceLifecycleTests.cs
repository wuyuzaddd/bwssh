using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// T119: Windows device lifecycle status, server-provided 60/30-day thresholds, null-time fallback,
/// revoked/approval-capability-disabled refresh and paginated read-only event history.
/// </summary>
public class CaDeviceLifecycleTests
{
    private sealed record Recorded(
        string Method,
        string PathAndQuery,
        Dictionary<string, string> Headers,
        string Body);

    private sealed class LifecycleHandler : HttpMessageHandler
    {
        public List<Recorded> Requests { get; } = [];
        public Func<Recorded, HttpResponseMessage> Respond { get; set; } =
            _ => new HttpResponseMessage(HttpStatusCode.OK);

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var body = request.Content == null
                ? ""
                : await request.Content.ReadAsStringAsync(cancellationToken);
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var header in request.Headers)
            {
                headers[header.Key] = string.Join(",", header.Value);
            }
            var recorded = new Recorded(
                request.Method.Method,
                request.RequestUri!.PathAndQuery,
                headers,
                body);
            Requests.Add(recorded);
            return Respond(recorded);
        }
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class FixedReauthGate : ILocalGrantReauthGate
    {
        public Task<DateTimeOffset> ReauthenticateAsync(string purpose, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(DateTimeOffset.UtcNow);
        }
    }

    private sealed class Fixture : IDisposable
    {
        public required CaTempDirectory Dir { get; init; }
        public required CaTrustBundle Trust { get; init; }
        public required CaDeviceIdentity Identity { get; init; }
        public required LifecycleHandler Handler { get; init; }
        public required FixedTime Time { get; init; }
        public required CaDeviceLifecycleService Service { get; init; }
        public required List<string> Diagnostics { get; init; }
        public LocalGrantService? LocalGrants { get; init; }
        public CaDeleteBlock? DeleteBlock { get; init; }

        public void Dispose()
        {
            LocalGrants?.Dispose();
            Trust.Dispose();
            Dir.Dispose();
        }
    }

    private static readonly DateTimeOffset Now = new(2026, 12, 15, 8, 0, 0, TimeSpan.Zero);
    private const long SixtyDays = 60 * 24 * 3600;
    private const long ThirtyDays = 30 * 24 * 3600;

    private static Fixture CreateFixture(bool withLocalGrants = false)
    {
        var dir = new CaTempDirectory();
        var trust = AuditTestSupport.Trust();
        var identity = AuditTestSupport.Identity();
        var handler = new LifecycleHandler();
        var time = new FixedTime(Now);
        var options = new CaClientOptions
        {
            BaseUri = new Uri("https://ca.test"),
            Trust = trust,
            MaxRetries = 0,
        };
        LocalGrantService? localGrants = null;
        CaDeleteBlock? deleteBlock = null;
        if (withLocalGrants)
        {
            deleteBlock = new CaDeleteBlock();
            var grantStore = new LocalGrantStore(
                Path.Combine(dir.Path, "grants"), new TestSecretProtector(), time, deleteBlock.Delete);
            localGrants = new LocalGrantService(grantStore, () => identity, new FixedReauthGate(), time);
        }
        var diagnostics = new List<string>();
        var service = new CaDeviceLifecycleService(
            () => identity,
            id => new CaClient(options.WithClientCertificate(id.CreateClientCertificate()), handler),
            time,
            diagnostics.Add,
            localGrants);
        return new Fixture
        {
            Dir = dir,
            Trust = trust,
            Identity = identity,
            Handler = handler,
            Time = time,
            Service = service,
            Diagnostics = diagnostics,
            LocalGrants = localGrants,
            DeleteBlock = deleteBlock,
        };
    }

    [Fact]
    public async Task StatusParsesNullableFieldsAndServerThresholds()
    {
        using var fixture = CreateFixture();
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery == $"/v1/devices/{fixture.Identity.DeviceUuid}")
            {
                return Json(HttpStatusCode.OK, StatusNode(
                    approvalCapable: true,
                    lastSeenAt: null,
                    lastApprovalAt: null,
                    approvalRevokedAt: null,
                    revokedAt: null,
                    revocationReason: null,
                    revision: 7,
                    approvalIdle: 7200,
                    heartbeatIdle: 1800,
                    subjectAccount: null));
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var status = await fixture.Service.RefreshStatusAsync(TestContext.Current.CancellationToken);

        Assert.Equal(fixture.Identity.DeviceUuid, status.DeviceUuid);
        Assert.Equal(CaTestData.SubjectUuid, status.SubjectUuid);
        Assert.Null(status.SubjectAccount);
        Assert.Equal("WINDOWS_GUI", status.ClientType);
        Assert.Equal("WINDOWS", status.Platform);
        Assert.Equal("win-alice-01", status.Hostname);
        Assert.True(status.ApprovalCapable);
        Assert.Null(status.LastSeenAt);
        Assert.Null(status.LastApprovalAt);
        Assert.Null(status.ApprovalRevokedAt);
        Assert.Null(status.RevokedAt);
        Assert.Null(status.RevocationReason);
        Assert.Equal(7, status.Revision);
        Assert.Equal(TimeSpan.FromSeconds(7200), status.ApprovalIdleThreshold);
        Assert.Equal(TimeSpan.FromSeconds(1800), status.ActivityIdleThreshold);
        Assert.Equal(Now, fixture.Service.ServerTime!.Value);
        Assert.NotNull(fixture.Service.Assessment);
        Assert.True(fixture.Service.Assessment!.ApprovalEnabled);

        var request = Assert.Single(fixture.Handler.Requests);
        Assert.Equal("GET", request.Method);
        Assert.Equal($"Bearer {fixture.Identity.DeviceToken}", request.Headers["Authorization"]);
    }

    [Fact]
    public void ExactlyAtThresholdCountsExpiredAndApproachingUsesServerThreshold()
    {
        var status = Status(
            createdAt: Now.AddDays(-60),
            lastSeenAt: Now.AddDays(-30),
            lastApprovalAt: Now.AddDays(-60),
            approvalIdleSeconds: SixtyDays,
            heartbeatIdleSeconds: ThirtyDays);

        var atBoundary = CaDeviceLifecycleEvaluator.Evaluate(status, Now);
        Assert.Equal(CaIdlePromptLevel.Expired, atBoundary.ApprovalIdle.Level);
        Assert.Equal(CaIdlePromptLevel.Expired, atBoundary.ActivityIdle.Level);
        Assert.True(atBoundary.ApprovalIdle.IsExpired);
        Assert.True(atBoundary.ActivityIdle.IsExpired);
        Assert.True(atBoundary.ReassignApprovalDevice);

        var justBefore = status with
        {
            LastSeenAt = Now.AddDays(-30).AddSeconds(1),
            LastApprovalAt = Now.AddDays(-60).AddSeconds(1),
        };
        var before = CaDeviceLifecycleEvaluator.Evaluate(justBefore, Now);
        Assert.False(before.ApprovalIdle.IsExpired);
        Assert.False(before.ActivityIdle.IsExpired);

        // The server-provided thresholds drive the prompts, not hard-coded 60/30 day values.
        var custom = Status(
            createdAt: Now.AddHours(-3),
            lastSeenAt: Now.AddHours(-3),
            lastApprovalAt: Now.AddHours(-3),
            approvalIdleSeconds: 7200,
            heartbeatIdleSeconds: 7200);
        var customAtBoundary = CaDeviceLifecycleEvaluator.Evaluate(custom, Now);
        Assert.True(customAtBoundary.ApprovalIdle.IsExpired);
        Assert.True(customAtBoundary.ActivityIdle.IsExpired);

        // Within the approaching (prompt) window, but not yet expired.
        var near = Status(
            createdAt: Now.AddDays(-60).AddDays(3),
            lastSeenAt: Now.AddDays(-30).AddDays(3),
            lastApprovalAt: Now.AddDays(-60).AddDays(3),
            approvalIdleSeconds: SixtyDays,
            heartbeatIdleSeconds: ThirtyDays);
        var nearResult = CaDeviceLifecycleEvaluator.Evaluate(near, Now);
        Assert.Equal(CaIdlePromptLevel.Approaching, nearResult.ApprovalIdle.Level);
        Assert.Equal(CaIdlePromptLevel.Approaching, nearResult.ActivityIdle.Level);
        Assert.False(nearResult.ApprovalIdle.IsExpired);
        Assert.False(nearResult.ActivityIdle.IsExpired);
        Assert.True(nearResult.ReassignApprovalDevice);
    }

    [Fact]
    public void NullTimesFallbackToCreatedAtAndAreMarkedUnknown()
    {
        var status = Status(
            createdAt: Now.AddDays(-61),
            lastSeenAt: null,
            lastApprovalAt: null,
            approvalIdleSeconds: SixtyDays,
            heartbeatIdleSeconds: ThirtyDays);

        var assessment = CaDeviceLifecycleEvaluator.Evaluate(status, Now);

        Assert.Equal(Now.AddDays(-61), assessment.ApprovalIdle.Baseline);
        Assert.Equal(Now.AddDays(-61), assessment.ActivityIdle.Baseline);
        Assert.True(assessment.ApprovalIdle.UsedCreatedAtFallback);
        Assert.True(assessment.ActivityIdle.UsedCreatedAtFallback);
        Assert.True(assessment.ApprovalIdle.LastObservedAtUnknown);
        Assert.True(assessment.ActivityIdle.LastObservedAtUnknown);
        Assert.Equal(TimeSpan.FromDays(61), assessment.ApprovalIdle.Elapsed);
        Assert.Equal(TimeSpan.FromDays(61), assessment.ActivityIdle.Elapsed);
        Assert.True(assessment.ApprovalIdle.IsExpired);
        Assert.True(assessment.ActivityIdle.IsExpired);
    }

    [Fact]
    public void CapabilityDisabledAndRevokedExplainWhyApprovalEntryIsDisabled()
    {
        var capable = Status(
            approvable: true,
            createdAt: Now.AddHours(-1),
            lastSeenAt: Now.AddHours(-1),
            lastApprovalAt: Now.AddHours(-1));
        var enabled = CaDeviceLifecycleEvaluator.Evaluate(capable, Now);
        Assert.True(enabled.ApprovalEnabled);
        Assert.Null(enabled.ApprovalDisabledReason);
        Assert.False(enabled.ReassignApprovalDevice);
        Assert.Equal("", CaDeviceLifecycleCopy.Prompt(enabled, capable));

        var capabilityRevoked = Status(
            approvable: false,
            createdAt: Now.AddDays(-100),
            lastSeenAt: Now.AddDays(-100),
            lastApprovalAt: Now.AddDays(-100),
            approvalRevokedAt: Now.AddDays(-1),
            revocationReason: "approval idle revoke");
        var disabled = CaDeviceLifecycleEvaluator.Evaluate(capabilityRevoked, Now);
        Assert.False(disabled.ApprovalEnabled);
        Assert.True(disabled.ReassignApprovalDevice);
        var reason = CaDeviceLifecycleCopy.ApprovalDisabledReason(disabled, capabilityRevoked);
        Assert.NotNull(reason);
        Assert.True(reason!.Contains("审批", StringComparison.Ordinal) ||
                    reason.Contains("approval", StringComparison.OrdinalIgnoreCase), reason);
        Assert.True(reason.Contains("重新指定审批设备", StringComparison.Ordinal) ||
                    reason.Contains("re-designate", StringComparison.OrdinalIgnoreCase), reason);
        var prompt = CaUiCopy.DeviceReassignApprovalPrompt;
        Assert.True(prompt.Contains("已撤销", StringComparison.Ordinal) ||
                    prompt.Contains("revoked", StringComparison.OrdinalIgnoreCase), prompt);
        Assert.True(prompt.Contains("重新指定审批设备", StringComparison.Ordinal) ||
                    prompt.Contains("re-designate", StringComparison.OrdinalIgnoreCase), prompt);

        var deviceRevoked = Status(
            approvable: false,
            createdAt: Now.AddHours(-1),
            lastSeenAt: Now.AddHours(-1),
            lastApprovalAt: Now.AddHours(-1),
            revokedAt: Now.AddMinutes(-5),
            revocationReason: "lost laptop");
        var revoked = CaDeviceLifecycleEvaluator.Evaluate(deviceRevoked, Now);
        Assert.False(revoked.ApprovalEnabled);
        Assert.True(revoked.DeviceRevoked);
        var revokedReason = CaDeviceLifecycleCopy.ApprovalDisabledReason(revoked, deviceRevoked);
        Assert.NotNull(revokedReason);
        Assert.Contains("lost laptop", revokedReason);
        Assert.True(revokedReason.Contains("重新指定审批设备", StringComparison.Ordinal) ||
                    revokedReason.Contains("re-designate", StringComparison.OrdinalIgnoreCase), revokedReason);
    }

    [Fact]
    public async Task RefreshPicksUpRevocationAndNewRevision()
    {
        using var fixture = CreateFixture();
        var call = 0;
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery == $"/v1/devices/{fixture.Identity.DeviceUuid}")
            {
                call++;
                return call == 1
                    ? Json(HttpStatusCode.OK, StatusNode(
                        approvalCapable: true,
                        lastSeenAt: Now.AddMinutes(-10),
                        lastApprovalAt: Now.AddHours(-1),
                        approvalRevokedAt: null,
                        revokedAt: null,
                        revocationReason: null,
                        revision: 1,
                        approvalIdle: SixtyDays,
                        heartbeatIdle: ThirtyDays))
                    : Json(HttpStatusCode.OK, StatusNode(
                        approvalCapable: false,
                        lastSeenAt: Now.AddMinutes(-10),
                        lastApprovalAt: Now.AddHours(-1),
                        approvalRevokedAt: Now,
                        revokedAt: null,
                        revocationReason: "approval revoked by admin",
                        revision: 2,
                        approvalIdle: SixtyDays,
                        heartbeatIdle: ThirtyDays));
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var changed = 0;
        fixture.Service.Changed += () => changed++;
        await fixture.Service.RefreshStatusAsync(TestContext.Current.CancellationToken);
        Assert.True(fixture.Service.Assessment!.ApprovalEnabled);
        Assert.Equal(1, fixture.Service.Status!.Revision);

        fixture.Time.Now = Now.AddSeconds(5);
        var refreshed = await fixture.Service.RefreshStatusAsync(TestContext.Current.CancellationToken);
        Assert.Equal(2, refreshed.Revision);
        Assert.False(refreshed.ApprovalCapable);
        Assert.Equal(Now, refreshed.ApprovalRevokedAt!.Value);
        Assert.False(fixture.Service.Assessment!.ApprovalEnabled);
        Assert.True(fixture.Service.Assessment.ReassignApprovalDevice);
        Assert.Equal(2, call);
        Assert.True(changed >= 2);
    }

    [Fact]
    public async Task EventHistoryFollowsNextCursorAndKeepsSafeReadOnlyFields()
    {
        using var fixture = CreateFixture();
        var secondId = Guid.NewGuid().ToString("D");
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.StartsWith($"/v1/devices/{fixture.Identity.DeviceUuid}/events", StringComparison.Ordinal))
            {
                var second = request.PathAndQuery.Contains("cursor=page-2", StringComparison.Ordinal);
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(second
                        ? EventNode(secondId, "APPROVAL_CAPABILITY_REVOKED", "security-admin", "approval idle revoke",
                            new JsonObject
                            {
                                ["approval_capable"] = false,
                                ["approval_revoked_at"] = Now,
                                ["revocation_reason"] = "approval idle revoke",
                                ["revoked_by"] = "security-admin",
                            })
                        : EventNode(Guid.NewGuid().ToString("D"), "DEVICE_ENROLLED", "mdm:cmdb-sync", "Initial enrollment",
                            new JsonObject
                            {
                                ["client_type"] = "WINDOWS_GUI",
                                ["platform"] = "WINDOWS",
                                ["hostname"] = "win-alice-01",
                                ["approval_capable"] = true,
                                ["approver_token_ttl_seconds"] = 3600,
                            })),
                    ["next_cursor"] = second ? null : "page-2",
                    ["server_time"] = Now,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var page = await fixture.Service.RefreshEventsAsync(TestContext.Current.CancellationToken);

        Assert.Single(page.Items);
        Assert.Equal("page-2", page.NextCursor);
        Assert.True(fixture.Service.HasMoreEvents);
        var requests = fixture.Handler.Requests;
        var request = Assert.Single(requests);
        Assert.Contains($"/v1/devices/{fixture.Identity.DeviceUuid}/events", request.PathAndQuery);
        Assert.Contains("limit=50", request.PathAndQuery);
        Assert.Equal($"Bearer {fixture.Identity.DeviceToken}", request.Headers["Authorization"]);

        var more = await fixture.Service.LoadMoreEventsAsync(TestContext.Current.CancellationToken);
        Assert.NotNull(more);
        Assert.Equal(2, fixture.Service.Events.Count);
        Assert.Null(fixture.Service.NextCursor);
        Assert.False(fixture.Service.HasMoreEvents);
        var secondRequest = requests[1];
        Assert.Contains("cursor=page-2", secondRequest.PathAndQuery);

        var enrolled = fixture.Service.Events[0];
        Assert.Equal("DEVICE_ENROLLED", enrolled.EventType);
        Assert.Equal("mdm:cmdb-sync", enrolled.Actor);
        Assert.Equal("Initial enrollment", enrolled.Reason);
        Assert.Equal("1.0", enrolled.SchemaVersion);
        Assert.NotNull(enrolled.Details);
        Assert.Equal("WINDOWS", enrolled.Details!.Platform);
        Assert.Equal(3600L, enrolled.Details.ApproverTokenTtlSeconds!.Value);
        Assert.Equal("APPROVAL_CAPABILITY_REVOKED", fixture.Service.Events[1].EventType);
        Assert.False(fixture.Service.Events[1].Details!.ApprovalCapable!.Value);

        var safe = CaDeviceLifecycleCopy.DescribeEvent(enrolled);
        Assert.Contains("DEVICE_ENROLLED", safe);
        Assert.Contains("mdm:cmdb-sync", safe);
        Assert.DoesNotContain("RequestID", safe);
        Assert.DoesNotContain("token", safe, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task EmptyEventHistoryAndRepeatedCursorAreHandled()
    {
        using var fixture = CreateFixture();
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.StartsWith($"/v1/devices/{fixture.Identity.DeviceUuid}/events", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(),
                    ["next_cursor"] = null,
                    ["server_time"] = Now,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        await fixture.Service.RefreshEventsAsync(TestContext.Current.CancellationToken);
        Assert.Empty(fixture.Service.Events);
        Assert.False(fixture.Service.HasMoreEvents);
        Assert.Null(await fixture.Service.LoadMoreEventsAsync(TestContext.Current.CancellationToken));
        Assert.Single(fixture.Handler.Requests);

        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.Contains("cursor=", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(EventNode(Guid.NewGuid().ToString("D"),
                        "DEVICE_ENROLLED", "mdm", "again", new JsonObject())),
                    ["next_cursor"] = "same-cursor",
                    ["server_time"] = Now,
                });
            }
            return Json(HttpStatusCode.OK, new JsonObject
            {
                ["items"] = new JsonArray(EventNode(Guid.NewGuid().ToString("D"),
                    "DEVICE_ENROLLED", "mdm", "first", new JsonObject())),
                ["next_cursor"] = "same-cursor",
                ["server_time"] = Now,
            });
        };
        await fixture.Service.RefreshEventsAsync(TestContext.Current.CancellationToken);
        await Assert.ThrowsAsync<CaProtocolException>(() =>
            fixture.Service.LoadMoreEventsAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task UnknownFieldsAndSensitiveDetailsAreRejectedByStrictParsing()
    {
        using var fixture = CreateFixture();
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.StartsWith($"/v1/devices/{fixture.Identity.DeviceUuid}/events", StringComparison.Ordinal))
            {
                var node = EventNode(Guid.NewGuid().ToString("D"), "DEVICE_ENROLLED", "mdm", "enroll", new JsonObject());
                node["device_token"] = "secret-token";
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(node),
                    ["next_cursor"] = null,
                    ["server_time"] = Now,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        await Assert.ThrowsAsync<CaProtocolException>(() =>
            fixture.Service.RefreshEventsAsync(TestContext.Current.CancellationToken));

        // Status response with a missing required threshold is a protocol error, not a silent default.
        fixture.Handler.Respond = request =>
        {
            var node = StatusNode(true, Now, Now, null, null, null, 1, SixtyDays, ThirtyDays);
            node.Remove("approval_idle_revoke_after_seconds");
            return Json(HttpStatusCode.OK, node);
        };
        await Assert.ThrowsAsync<CaProtocolException>(() =>
            fixture.Service.RefreshStatusAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task DeviceStatusNotFoundAndAuthorizationErrorsAreSafe()
    {
        using var fixture = CreateFixture();
        fixture.Handler.Respond = _ => Problem(HttpStatusCode.NotFound, "NOT_FOUND", "device not found");
        var notFound = await Assert.ThrowsAsync<CaProblemException>(() =>
            fixture.Service.RefreshStatusAsync(TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.NotFound, notFound.StatusCode);
        var text = CaDeviceLifecycleErrors.Describe(notFound);
        Assert.DoesNotContain(fixture.Identity.DeviceToken, text, StringComparison.Ordinal);

        fixture.Handler.Respond = _ => Problem(HttpStatusCode.Unauthorized, "UNAUTHENTICATED", "token expired");
        var unauthorized = await Assert.ThrowsAsync<CaAuthenticationException>(() =>
            fixture.Service.RefreshEventsAsync(TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        var authText = CaDeviceLifecycleErrors.Describe(unauthorized);
        Assert.DoesNotContain(fixture.Identity.DeviceToken, authText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FailedLoadMoreDoesNotPoisonCursorAndRetrySucceeds()
    {
        using var fixture = CreateFixture();
        var firstId = Guid.NewGuid().ToString("D");
        var secondId = Guid.NewGuid().ToString("D");
        var thirdId = Guid.NewGuid().ToString("D");
        var loadMoreCalls = 0;
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.StartsWith($"/v1/devices/{fixture.Identity.DeviceUuid}/events", StringComparison.Ordinal))
            {
                if (request.PathAndQuery.Contains("cursor=page-2", StringComparison.Ordinal))
                {
                    loadMoreCalls++;
                    if (loadMoreCalls == 1)
                    {
                        return Json(HttpStatusCode.OK, new JsonObject
                        {
                            ["items"] = new JsonArray(EventNode(Guid.NewGuid().ToString("D"),
                                "NOT_A_DEVICE_EVENT", "mdm", "malformed", new JsonObject())),
                            ["next_cursor"] = null,
                            ["server_time"] = Now,
                        });
                    }
                    if (loadMoreCalls == 2)
                    {
                        throw new HttpRequestException("network offline");
                    }
                    return Json(HttpStatusCode.OK, new JsonObject
                    {
                        ["items"] = new JsonArray(EventNode(secondId, "DEVICE_ENROLLED", "mdm", "second", new JsonObject())),
                        ["next_cursor"] = "page-3",
                        ["server_time"] = Now,
                    });
                }
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(EventNode(firstId, "DEVICE_ENROLLED", "mdm", "first", new JsonObject())),
                    ["next_cursor"] = "page-2",
                    ["server_time"] = Now,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        await fixture.Service.RefreshEventsAsync(TestContext.Current.CancellationToken);
        Assert.Single(fixture.Service.Events);
        Assert.Equal("page-2", fixture.Service.NextCursor);

        await Assert.ThrowsAsync<CaProtocolException>(() =>
            fixture.Service.LoadMoreEventsAsync(TestContext.Current.CancellationToken));
        Assert.Single(fixture.Service.Events);
        Assert.Equal("page-2", fixture.Service.NextCursor);
        Assert.NotNull(fixture.Service.LastError);

        await Assert.ThrowsAsync<CaTransientException>(() =>
            fixture.Service.LoadMoreEventsAsync(TestContext.Current.CancellationToken));
        Assert.Single(fixture.Service.Events);
        Assert.Equal("page-2", fixture.Service.NextCursor);

        var more = await fixture.Service.LoadMoreEventsAsync(TestContext.Current.CancellationToken);
        Assert.NotNull(more);
        Assert.Equal(2, fixture.Service.Events.Count);
        Assert.Equal("page-3", fixture.Service.NextCursor);
        Assert.Null(fixture.Service.LastError);
        Assert.Equal(3, loadMoreCalls);

        // Refresh resets the requested-cursor set so the same cursor chain can be followed again.
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.Contains("cursor=page-2", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(EventNode(thirdId, "DEVICE_ENROLLED", "mdm", "third", new JsonObject())),
                    ["next_cursor"] = null,
                    ["server_time"] = Now,
                });
            }
            return Json(HttpStatusCode.OK, new JsonObject
            {
                ["items"] = new JsonArray(EventNode(firstId, "DEVICE_ENROLLED", "mdm", "first", new JsonObject())),
                ["next_cursor"] = "page-2",
                ["server_time"] = Now,
            });
        };
        await fixture.Service.RefreshEventsAsync(TestContext.Current.CancellationToken);
        Assert.Single(fixture.Service.Events);
        Assert.Equal("page-2", fixture.Service.NextCursor);
        var refreshedMore = await fixture.Service.LoadMoreEventsAsync(TestContext.Current.CancellationToken);
        Assert.NotNull(refreshedMore);
        Assert.Equal(2, fixture.Service.Events.Count);
        Assert.Null(fixture.Service.NextCursor);
    }

    [Fact]
    public async Task RevocationStatusRefreshClearsLocalGrantAndDisablesAutoSign()
    {
        foreach (var deviceRevoked in new[] { true, false })
        {
            using var fixture = CreateFixture(withLocalGrants: true);
            var grants = fixture.LocalGrants!;
            await grants.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
            var scope = new LocalGrantScope(
                fixture.Identity.DeviceUuid,
                @"C:\Program Files\App\app.exe|7|133800000000000000",
                CaTestData.TargetUuid,
                "deploy",
                "SHA256:" + new string('A', 43));
            Assert.NotNull(grants.TryGetOrCreateAutoSignGrant(scope));
            Assert.True(File.Exists(grants.StorePath));

            var call = 0;
            fixture.Handler.Respond = request =>
            {
                if (request.PathAndQuery == $"/v1/devices/{fixture.Identity.DeviceUuid}")
                {
                    call++;
                    return call == 1
                        ? Json(HttpStatusCode.OK, StatusNode(
                            approvalCapable: true,
                            lastSeenAt: Now.AddMinutes(-1),
                            lastApprovalAt: null,
                            approvalRevokedAt: null,
                            revokedAt: null,
                            revocationReason: null,
                            revision: 1,
                            approvalIdle: SixtyDays,
                            heartbeatIdle: ThirtyDays))
                        : Json(HttpStatusCode.OK, StatusNode(
                            approvalCapable: false,
                            lastSeenAt: Now.AddMinutes(-1),
                            lastApprovalAt: null,
                            approvalRevokedAt: deviceRevoked ? (DateTimeOffset?)null : Now,
                            revokedAt: deviceRevoked ? Now : (DateTimeOffset?)null,
                            revocationReason: deviceRevoked ? "device revoked" : "approval revoked",
                            revision: 2,
                            approvalIdle: SixtyDays,
                            heartbeatIdle: ThirtyDays));
                }
                return Json(HttpStatusCode.NotFound, new JsonObject());
            };

            await fixture.Service.RefreshStatusAsync(TestContext.Current.CancellationToken);
            Assert.True(grants.AutoSignEnabled);
            Assert.Equal(1, grants.ActiveGrantCount);
            Assert.True(File.Exists(grants.StorePath));

            await fixture.Service.RefreshStatusAsync(TestContext.Current.CancellationToken);
            Assert.False(grants.AutoSignEnabled);
            Assert.True(grants.RequiresReauth);
            Assert.Equal(0, grants.ActiveGrantCount);
            Assert.False(File.Exists(grants.StorePath));
            Assert.Equal("device_revoked", grants.LastClearReason);
            Assert.Null(grants.TryGetOrCreateAutoSignGrant(scope));
        }
    }

    [Fact]
    public async Task RevocationStatusRefreshContinuesWhenLocalGrantClearFails()
    {
        using var fixture = CreateFixture(withLocalGrants: true);
        var grants = fixture.LocalGrants!;
        await grants.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
        var scope = new LocalGrantScope(
            fixture.Identity.DeviceUuid,
            @"C:\Program Files\App\app.exe|7|133800000000000000",
            CaTestData.TargetUuid,
            "deploy",
            "SHA256:" + new string('A', 43));
        Assert.NotNull(grants.TryGetOrCreateAutoSignGrant(scope));
        Assert.True(File.Exists(grants.StorePath));

        var call = 0;
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery == $"/v1/devices/{fixture.Identity.DeviceUuid}")
            {
                call++;
                return call == 1
                    ? Json(HttpStatusCode.OK, StatusNode(
                        approvalCapable: true,
                        lastSeenAt: Now.AddMinutes(-1),
                        lastApprovalAt: null,
                        approvalRevokedAt: null,
                        revokedAt: null,
                        revocationReason: null,
                        revision: 1,
                        approvalIdle: SixtyDays,
                        heartbeatIdle: ThirtyDays))
                    : Json(HttpStatusCode.OK, StatusNode(
                        approvalCapable: false,
                        lastSeenAt: Now.AddMinutes(-1),
                        lastApprovalAt: null,
                        approvalRevokedAt: null,
                        revokedAt: Now,
                        revocationReason: "lost laptop",
                        revision: 2,
                        approvalIdle: SixtyDays,
                        heartbeatIdle: ThirtyDays));
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        await fixture.Service.RefreshStatusAsync(TestContext.Current.CancellationToken);
        Assert.True(grants.AutoSignEnabled);
        Assert.Equal(1, grants.ActiveGrantCount);
        Assert.Null(fixture.Service.LastError);

        var changed = 0;
        fixture.Service.Changed += () => changed++;
        CaDeviceStatus refreshed;
        using (fixture.DeleteBlock!.Block())
        {
            refreshed = await fixture.Service.RefreshStatusAsync(TestContext.Current.CancellationToken);
        }

        Assert.Equal(2, refreshed.Revision);
        Assert.NotNull(refreshed.RevokedAt);
        Assert.False(fixture.Service.Assessment!.ApprovalEnabled);
        Assert.True(fixture.Service.Assessment.DeviceRevoked);
        Assert.NotNull(fixture.Service.LastError);
        Assert.Contains(fixture.Diagnostics,
            message => message.Contains("LocalGrant", StringComparison.Ordinal));
        Assert.Equal(1, changed);
        Assert.False(grants.AutoSignEnabled);
        Assert.True(grants.RequiresReauth);
        Assert.Equal(0, grants.ActiveGrantCount);
        Assert.Null(grants.TryGetOrCreateAutoSignGrant(scope));
    }

    private static CaDeviceStatus Status(
        bool approvable = true,
        DateTimeOffset? createdAt = null,
        DateTimeOffset? lastSeenAt = null,
        DateTimeOffset? lastApprovalAt = null,
        DateTimeOffset? approvalRevokedAt = null,
        DateTimeOffset? revokedAt = null,
        string? revocationReason = null,
        long approvalIdleSeconds = SixtyDays,
        long heartbeatIdleSeconds = ThirtyDays)
    {
        var created = createdAt ?? Now.AddDays(-1);
        return new CaDeviceStatus
        {
            DeviceUuid = CaTestData.DeviceUuid,
            SubjectUuid = CaTestData.SubjectUuid,
            SubjectAccount = "alice@corp.example.com",
            ClientType = "WINDOWS_GUI",
            Platform = "WINDOWS",
            Hostname = "win-alice-01",
            ApprovalCapable = approvable,
            ApprovalRevokedAt = approvalRevokedAt,
            LastSeenAt = lastSeenAt,
            LastApprovalAt = lastApprovalAt,
            RevokedAt = revokedAt,
            RevocationReason = revocationReason,
            Revision = 1,
            CreatedAt = created,
            UpdatedAt = created,
            ApprovalIdleRevokeAfterSeconds = approvalIdleSeconds,
            HeartbeatIdleRevokeAfterSeconds = heartbeatIdleSeconds,
        };
    }

    private static JsonObject StatusNode(
        bool approvalCapable,
        DateTimeOffset? lastSeenAt,
        DateTimeOffset? lastApprovalAt,
        DateTimeOffset? approvalRevokedAt,
        DateTimeOffset? revokedAt,
        string? revocationReason,
        long revision,
        long approvalIdle,
        long heartbeatIdle,
        string? subjectAccount = "alice@corp.example.com")
    {
        return new JsonObject
        {
            ["device_uuid"] = CaTestData.DeviceUuid,
            ["subject_uuid"] = CaTestData.SubjectUuid,
            ["subject_account"] = subjectAccount is null ? null : JsonValue.Create(subjectAccount),
            ["client_type"] = "WINDOWS_GUI",
            ["platform"] = "WINDOWS",
            ["hostname"] = "win-alice-01",
            ["approval_capable"] = approvalCapable,
            ["approval_revoked_at"] = TimeNode(approvalRevokedAt),
            ["last_seen_at"] = TimeNode(lastSeenAt),
            ["last_approval_at"] = TimeNode(lastApprovalAt),
            ["revoked_at"] = TimeNode(revokedAt),
            ["revocation_reason"] = revocationReason is null ? null : JsonValue.Create(revocationReason),
            ["revision"] = revision,
            ["created_at"] = Now.AddDays(-1),
            ["updated_at"] = Now,
            ["approval_idle_revoke_after_seconds"] = approvalIdle,
            ["heartbeat_idle_revoke_after_seconds"] = heartbeatIdle,
        };
    }

    private static JsonNode? TimeNode(DateTimeOffset? value) =>
        value is { } timestamp ? JsonValue.Create(timestamp) : null;

    private static JsonObject EventNode(
        string eventId,
        string eventType,
        string actor,
        string reason,
        JsonObject details)
    {
        var node = new JsonObject
        {
            ["SchemaVersion"] = "1.0",
            ["EventID"] = eventId,
            ["DeviceUUID"] = CaTestData.DeviceUuid,
            ["SubjectUUID"] = CaTestData.SubjectUuid,
            ["EventType"] = eventType,
            ["Actor"] = actor,
            ["Reason"] = reason,
            ["EventTime"] = Now.AddMinutes(-5),
            ["RecordedAt"] = Now.AddMinutes(-5),
        };
        if (details.Count > 0)
        {
            node["Details"] = details;
        }
        return node;
    }

    private static HttpResponseMessage Json(HttpStatusCode status, JsonNode body) =>
        new(status)
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
        };

    private static HttpResponseMessage Problem(HttpStatusCode status, string code, string detail) =>
        new(status)
        {
            Content = new StringContent(new JsonObject
            {
                ["type"] = "about:blank",
                ["title"] = code,
                ["status"] = (int)status,
                ["code"] = code,
                ["detail"] = detail,
                ["request_id"] = "req-lifecycle",
            }.ToJsonString(), Encoding.UTF8, "application/problem+json"),
        };
}
