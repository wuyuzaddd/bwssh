using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// T137: contract v1.5.0 BreakGlass dedicated key/protected cache, online issuance/manual renewal,
/// 6h auto-renewal with backoff, 24h local re-authentication, entitlement/device revocation cleanup,
/// offline activation orchestration and single schema-valid BREAK_GLASS_ACTIVATION audit events.
/// </summary>
public class BreakGlassTests
{
    private const string EntitlementId = "bge-2026-12-15-001";

    private static string RepeatEmoji(int count)
    {
        var builder = new StringBuilder();
        for (var i = 0; i < count; i++)
        {
            builder.Append("😀");
        }
        return builder.ToString();
    }

    private sealed class FixedBreakGlassGate(MutableTimeProvider time) : IBreakGlassReauthGate
    {
        public int Calls { get; private set; }
        public string? LastPurpose { get; private set; }
        public Exception? Failure { get; set; }
        public string Method { get; set; } = CaBreakGlassConstants.ReauthMethodWindowsHello;
        public TimeSpan TimestampOffset { get; set; }
        public Action? OnReauthenticate { get; set; }
        public Func<string, CancellationToken, Task<BreakGlassReauthProof>>? AsyncHandler { get; set; }

        public async Task<BreakGlassReauthProof> ReauthenticateForBreakGlassAsync(
            string purpose, CancellationToken ct = default)
        {
            Calls++;
            LastPurpose = purpose;
            ct.ThrowIfCancellationRequested();
            OnReauthenticate?.Invoke();
            if (AsyncHandler != null)
            {
                return await AsyncHandler(purpose, ct).ConfigureAwait(false);
            }
            if (Failure != null)
            {
                throw Failure;
            }
            return new BreakGlassReauthProof(
                time.GetUtcNow() + TimestampOffset, Method);
        }
    }

    private sealed class FakeAgentSink : IBreakGlassAgentSink
    {
        public BreakGlassInstalledIdentity? Installed { get; private set; }
        public int InstallCalls { get; private set; }
        public int ClearCalls { get; private set; }
        public Exception? InstallFailure { get; set; }
        public Exception? ClearFailure { get; set; }

        public void InstallBreakGlassIdentity(BreakGlassInstalledIdentity identity)
        {
            if (InstallFailure != null)
            {
                identity.Dispose();
                throw InstallFailure;
            }
            Installed?.Dispose();
            Installed = identity;
            InstallCalls++;
        }

        public void ClearBreakGlassIdentity()
        {
            if (ClearFailure != null)
            {
                throw ClearFailure;
            }
            Installed?.Dispose();
            Installed = null;
            ClearCalls++;
        }
    }

    private sealed class Fixture : IDisposable
    {
        public required CaTempDirectory Dir { get; init; }
        public required FakeCaServer Ca { get; init; }
        public required DeviceIdentityStore Store { get; init; }
        public required CaDeviceIdentity Identity { get; init; }
        public required MutableTimeProvider Time { get; init; }
        public required TestSecretProtector Protector { get; init; }
        public required BreakGlassStore BreakGlassStore { get; init; }
        public required FixedBreakGlassGate Gate { get; init; }
        public required FakeAgentSink Sink { get; init; }
        public required CaAuditPipeline Pipeline { get; init; }
        public required BreakGlassService Service { get; init; }
        public required List<string> Diagnostics { get; init; }
        public DateTimeOffset Start { get; init; }

        public static async Task<Fixture> CreateAsync(bool autoFlush = false)
        {
            var dir = new CaTempDirectory();
            var ca = new FakeCaServer(dir.Path);
            var protector = new TestSecretProtector();
            var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), protector);
            var identity = await AuditTestSupport.EnrollAsync(ca, store);
            var time = new MutableTimeProvider();
            var start = time.GetUtcNow().ToUniversalTime();
            ca.BreakGlassEntitlement = Entitlement(time);
            var diagnostics = new List<string>();
            var pipeline = new CaAuditPipeline(new CaAuditPipelineOptions
            {
                Directory = Path.Combine(dir.Path, "outbox"),
                Identity = identity,
                ClientFactory = () => ca.CreateClient(identity),
                Time = time,
                Diagnostics = diagnostics.Add,
                PlainText = true,
                MaxAttempts = 1,
            });
            var bgStore = new BreakGlassStore(Path.Combine(dir.Path, "breakglass"), protector);
            var gate = new FixedBreakGlassGate(time);
            var sink = new FakeAgentSink();
            Func<TimeSpan, CancellationToken, Task>? flusher = autoFlush
                ? async (timeout, ct) => { await pipeline.FlushAsync(timeout, ct); }
                : null;
            var service = new BreakGlassService(
                bgStore,
                () => store.LoadIdentity(),
                CaTestData.Profile(),
                CaTestData.Targets(),
                ca.ClientFactory(),
                gate,
                sink,
                pipeline.Record,
                flusher,
                time,
                diagnostics.Add);
            return new Fixture
            {
                Dir = dir,
                Ca = ca,
                Store = store,
                Identity = identity,
                Time = time,
                Protector = protector,
                BreakGlassStore = bgStore,
                Gate = gate,
                Sink = sink,
                Pipeline = pipeline,
                Service = service,
                Diagnostics = diagnostics,
                Start = start,
            };
        }

        public BreakGlassCacheRequest DefaultRequest(int ttl = 86400) =>
            new(EntitlementId, "prod-db-01", "deploy", ttl);

        public IReadOnlyList<CaAuditEvent> Buffered() =>
            Pipeline.Outbox.Peek(CaAuditUploader.MaxBatchEvents);

        public void Dispose()
        {
            Service.Dispose();
            Pipeline.Dispose();
            Sink.ClearBreakGlassIdentity();
            Ca.Dispose();
            Identity.Clear();
            Dir.Dispose();
        }
    }

    private static CaBreakGlassEntitlement Entitlement(
        TimeProvider time,
        string status = CaBreakGlassConstants.StatusActive,
        int ttlSeconds = 86400,
        bool revoked = false)
    {
        var now = time.GetUtcNow().ToUniversalTime();
        return new CaBreakGlassEntitlement
        {
            EntitlementId = EntitlementId,
            SubjectUuid = CaTestData.SubjectUuid,
            TargetUuids = [CaTestData.TargetUuid],
            TtlSeconds = ttlSeconds,
            NotBefore = now.AddMinutes(-5),
            NotAfter = now.AddDays(5),
            ApprovedBy = "alice.admin@corp.example.com",
            Reason = "Regional CA outage contingency",
            Status = revoked ? CaBreakGlassConstants.StatusRevoked : status,
            CreatedAt = now.AddMinutes(-10),
            RevokedAt = revoked ? now.AddMinutes(-1) : null,
            RevocationReason = revoked ? "Primary CA restored" : null,
        };
    }

    [Fact]
    public async Task RequestCacheIssuesBreakGlassCertificateWithDedicatedKeyAndProtectedStorage()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;

        var status = await fixture.Service.RequestCacheAsync(
            fixture.DefaultRequest(), confirmed: true, ct);

        Assert.True(status.HasCache);
        Assert.Equal(EntitlementId, status.EntitlementId);
        Assert.Equal(CaBreakGlassConstants.StatusActive, status.EntitlementStatus);
        Assert.Equal(CaTestData.TargetUuid, status.TargetUuid);
        Assert.Equal("prod-db-01", status.TargetHostname);
        Assert.Equal(["deploy"], status.Principals);
        Assert.NotNull(status.RequestId);
        Assert.Equal("1000", status.CachedCertificateSerial);
        Assert.True(status.ExecutableCacheAvailable);
        Assert.False(status.RequiresReauth);
        Assert.NotNull(status.LastRenewalAt);
        Assert.NotNull(status.LastReauthenticationAt);
        Assert.Equal(1, fixture.Gate.Calls);
        Assert.Equal(BreakGlassReauthPurposes.RequestCache, fixture.Gate.LastPurpose);
        Assert.Null(fixture.Sink.Installed);

        var entitlementRequest = Assert.Single(
            fixture.Ca.Requests, r => r.Path.StartsWith("/v1/break-glass/entitlements/", StringComparison.Ordinal));
        Assert.Equal("GET", entitlementRequest.Method);
        Assert.Equal($"/v1/break-glass/entitlements/{EntitlementId}", entitlementRequest.Path);
        Assert.Equal("Bearer " + fixture.Identity.DeviceToken, entitlementRequest.Headers["Authorization"]);

        var certificateRequests = fixture.Ca.Requests.Where(r => r.Path == "/v1/certificates").ToList();
        var post = Assert.Single(certificateRequests);
        Assert.Equal("POST", post.Method);
        var body = JsonNode.Parse(post.Body)!;
        Assert.Equal(CaPolicy.BreakGlassCachePurpose, body["certificate_purpose"]!.GetValue<string>());
        Assert.Equal(EntitlementId, body["break_glass_entitlement_id"]!.GetValue<string>());
        Assert.Equal(86400, body["ttl_seconds"]!.GetValue<int>());
        Assert.Null(body["local_grant"]);
        Assert.Null(body["replaces_request_id"]);
        var principalsNode = body["principals"]!.AsArray();
        Assert.Single(principalsNode);
        Assert.Equal("deploy", principalsNode[0]!.GetValue<string>());
        Assert.Equal("bwssh", body["client"]!["component"]!.GetValue<string>());
        Assert.False(body["certificate_options"]!["permit_port_forwarding"]!.GetValue<bool>());
        Assert.False(body["certificate_options"]!["permit_agent_forwarding"]!.GetValue<bool>());
        Assert.False(body["certificate_options"]!["permit_x11_forwarding"]!.GetValue<bool>());
        var audit = body["audit"]!;
        Assert.Equal(CaTestData.SubjectUuid, audit["Subject_UUID"]!.GetValue<string>());
        Assert.Equal(fixture.Identity.DeviceUuid, audit["Initiator_UUID"]!.GetValue<string>());
        Assert.Equal(CaTestData.TargetUuid, audit["Target_UUID"]!.GetValue<string>());
        Assert.Equal("bwssh", audit["App_Context"]!.GetValue<string>());
        Assert.Equal("DECLARED", audit["App_Context_Source"]!.GetValue<string>());
        Assert.Contains(fixture.Ca.Requests, r =>
            r.Method == "GET" && r.Path.StartsWith("/v1/certificates/", StringComparison.Ordinal));
        var requestDto = JsonSerializer.Deserialize<CaCertificateRequestBody>(post.Body, CaJson.Options)!;
        AuditSchema.ValidateCertificateRequest(requestDto, CaJson.Options);

        var record = fixture.BreakGlassStore.Load()!;
        Assert.NotNull(record);
        Assert.True(record.HasExecutableCache);
        Assert.Equal("1000", record.CachedCertificateSerial);
        Assert.NotNull(record.KeySeedBase64);
        Assert.NotNull(record.AuditContext);
        Assert.Equal(record.PublicKeyFingerprintSha256, requestDto.PublicKeyFingerprintSha256);
        Assert.Equal(record.CachedCertificateSerial, record.CertificateLine is null
            ? null
            : OpenSshCertificate.Parse(record.CertificateLine).Serial.ToString());
        Assert.False(CaFileScan.DirectoryContainsText(fixture.BreakGlassStore.DirectoryPath,
            record.KeySeedBase64!));
        Assert.False(CaFileScan.DirectoryContainsText(fixture.BreakGlassStore.DirectoryPath,
            record.CertificateLine!));
        Assert.False(CaFileScan.DirectoryContainsText(fixture.BreakGlassStore.DirectoryPath,
            fixture.Identity.DeviceToken));
        Assert.False(CaFileScan.DirectoryContainsText(fixture.BreakGlassStore.DirectoryPath,
            "PRIVATE KEY"));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite,
                File.GetUnixFileMode(fixture.BreakGlassStore.FilePath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
                File.GetUnixFileMode(fixture.BreakGlassStore.DirectoryPath));
        }
        Assert.NotNull(fixture.Diagnostics);
    }

    [Fact]
    public async Task RequestCacheRequiresConfirmationFreshReauthAndNeverLocalGrant()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;

        var noConfirm = await Assert.ThrowsAsync<CaBreakGlassException>(() =>
            fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: false, ct));
        Assert.Equal("confirmation_required", noConfirm.ErrorCode);
        Assert.Equal(0, fixture.Gate.Calls);
        Assert.DoesNotContain(fixture.Ca.Requests, r => r.Path.StartsWith("/v1/break-glass", StringComparison.Ordinal) || r.Path.StartsWith("/v1/certificates", StringComparison.Ordinal));

        fixture.Gate.Failure = new CaApprovalGateException("cancelled");
        var failed = await Assert.ThrowsAsync<CaBreakGlassException>(() =>
            fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct));
        Assert.Equal("reauth_failed", failed.ErrorCode);
        Assert.Equal(1, fixture.Gate.Calls);
        Assert.DoesNotContain(fixture.Ca.Requests, r => r.Path.StartsWith("/v1/break-glass", StringComparison.Ordinal) || r.Path.StartsWith("/v1/certificates", StringComparison.Ordinal));

        fixture.Gate.Failure = null;
        fixture.Gate.Method = "LOCAL_GRANT";
        var localGrant = await Assert.ThrowsAsync<CaBreakGlassException>(() =>
            fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct));
        Assert.Equal("reauth_invalid_method", localGrant.ErrorCode);
        Assert.DoesNotContain(fixture.Ca.Requests, r => r.Path.StartsWith("/v1/break-glass", StringComparison.Ordinal) || r.Path.StartsWith("/v1/certificates", StringComparison.Ordinal));

        fixture.Gate.Method = "WINDOWS_HELLO";
        fixture.Gate.TimestampOffset = TimeSpan.FromMinutes(-6);
        var stale = await Assert.ThrowsAsync<CaBreakGlassException>(() =>
            fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct));
        Assert.Equal("reauth_stale", stale.ErrorCode);
        Assert.DoesNotContain(fixture.Ca.Requests, r => r.Path.StartsWith("/v1/break-glass", StringComparison.Ordinal) || r.Path.StartsWith("/v1/certificates", StringComparison.Ordinal));
        Assert.Empty(fixture.Buffered());
        Assert.False(fixture.BreakGlassStore.Exists);
    }

    [Fact]
    public async Task AutoRenewalRunsEverySixHoursAndFailureKeepsOldCacheWithBackoff()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        var oldRecord = fixture.BreakGlassStore.Load()!;
        var baselineRequests = fixture.Ca.Requests.Count;
        var baselineGateCalls = fixture.Gate.Calls;

        fixture.Time.Advance(TimeSpan.FromHours(5));
        var early = await fixture.Service.RenewIfDueAsync(ct);
        Assert.False(early.Renewed);
        Assert.Equal("not_due", early.Outcome);
        Assert.Equal(baselineRequests, fixture.Ca.Requests.Count);

        fixture.Time.Advance(TimeSpan.FromHours(1).Add(TimeSpan.FromSeconds(1)));
        fixture.Ca.CertificateRequestProblem = (HttpStatusCode.ServiceUnavailable, "SERVICE_UNAVAILABLE");
        var failed = await fixture.Service.RenewIfDueAsync(ct);
        Assert.True(failed.Attempted);
        Assert.False(failed.Renewed);
        Assert.Equal("failed", failed.Outcome);
        Assert.Equal(baselineGateCalls, fixture.Gate.Calls); // automatic renewal never prompts
        var preserved = fixture.BreakGlassStore.Load()!;
        Assert.Equal(oldRecord.CertificateLine, preserved.CertificateLine);
        Assert.Equal(oldRecord.KeySeedBase64, preserved.KeySeedBase64);
        Assert.Equal(oldRecord.CachedCertificateSerial, preserved.CachedCertificateSerial);
        Assert.Equal(oldRecord.LastRenewalAt, preserved.LastRenewalAt);
        Assert.Equal(1, preserved.RenewalFailures);
        Assert.NotNull(preserved.NextRenewalAttemptAt);
        Assert.True(preserved.NextRenewalAttemptAt > fixture.Time.GetUtcNow());

        var requestsAfterFailure = fixture.Ca.Requests.Count;
        var backoff = await fixture.Service.RenewIfDueAsync(ct);
        Assert.Equal("backoff", backoff.Outcome);
        Assert.Equal(requestsAfterFailure, fixture.Ca.Requests.Count);

        fixture.Time.Advance(TimeSpan.FromMinutes(5).Add(TimeSpan.FromSeconds(1)));
        fixture.Ca.CertificateRequestProblem = null;
        var renewed = await fixture.Service.RenewIfDueAsync(ct);
        Assert.True(renewed.Attempted);
        Assert.True(renewed.Renewed);
        Assert.Equal("renewed", renewed.Outcome);
        Assert.Equal(baselineGateCalls, fixture.Gate.Calls);
        var newRecord = fixture.BreakGlassStore.Load()!;
        Assert.Equal(oldRecord.KeySeedBase64, newRecord.KeySeedBase64);
        Assert.NotEqual(oldRecord.CachedCertificateSerial, newRecord.CachedCertificateSerial);
        Assert.Equal(0, newRecord.RenewalFailures);
        Assert.Null(newRecord.NextRenewalAttemptAt);
        Assert.True(newRecord.LastRenewalAt > oldRecord.LastRenewalAt);
        Assert.Equal(3, fixture.Ca.Requests.Count(r => r.Path == "/v1/certificates" && r.Method == "POST"));
        var lastRequest = JsonNode.Parse(
            fixture.Ca.Requests.Last(r => r.Path == "/v1/certificates").Body)!;
        Assert.Null(lastRequest["replaces_request_id"]);
        Assert.Equal(CaPolicy.BreakGlassCachePurpose, lastRequest["certificate_purpose"]!.GetValue<string>());
    }

    [Fact]
    public async Task TwentyFourHourReauthGatePausesRenewalAndPersistsAcrossRestart()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        var requestsBefore = fixture.Ca.Requests.Count;

        fixture.Time.Advance(TimeSpan.FromHours(24));
        Assert.True(fixture.Service.RequiresReauth);
        Assert.True(fixture.Service.Status.RequiresReauth);
        Assert.True(fixture.Service.Status.AutoRenewalPaused);
        var paused = await fixture.Service.RenewIfDueAsync(ct);
        Assert.False(paused.Attempted);
        Assert.Equal("reauth_required", paused.Outcome);
        Assert.Equal(requestsBefore, fixture.Ca.Requests.Count);
        Assert.False(fixture.Gate.Calls > 1);

        fixture.Time.Advance(TimeSpan.FromMinutes(1));
        var authenticatedAt = await fixture.Service.ReauthenticateAsync(ct);
        Assert.Equal(2, fixture.Gate.Calls);
        Assert.Equal(BreakGlassReauthPurposes.Reauthenticate, fixture.Gate.LastPurpose);
        Assert.False(fixture.Service.RequiresReauth);
        Assert.Equal(authenticatedAt, fixture.BreakGlassStore.Load()!.LastReauthAt);

        using var restarted = new BreakGlassService(
            fixture.BreakGlassStore,
            () => fixture.Store.LoadIdentity(),
            CaTestData.Profile(),
            CaTestData.Targets(),
            fixture.Ca.ClientFactory(),
            fixture.Gate);
        Assert.True(restarted.Status.HasCache);
        Assert.False(restarted.RequiresReauth);
        Assert.Equal(authenticatedAt, restarted.Status.LastReauthenticationAt);
    }

    [Fact]
    public async Task EntitlementRevocationClearsExecutableCacheAndAgentAndStopsRenewal()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        await fixture.Service.ActivateOfflineAsync("Emergency access", confirmed: true, ct);
        Assert.NotNull(fixture.Sink.Installed);

        fixture.Ca.BreakGlassEntitlement = Entitlement(fixture.Time, revoked: true);
        var status = await fixture.Service.RefreshEntitlementAsync(ct);

        Assert.True(status.HasCache);
        Assert.Equal(CaBreakGlassConstants.StatusRevoked, status.EntitlementStatus);
        Assert.False(status.ExecutableCacheAvailable);
        Assert.Null(fixture.Sink.Installed);
        Assert.True(fixture.Sink.ClearCalls > 0);
        var record = fixture.BreakGlassStore.Load()!;
        Assert.False(record.HasExecutableCache);
        Assert.Null(record.KeySeedBase64);
        Assert.Null(record.CertificateLine);
        Assert.NotNull(record.CachedCertificateSerial);
        Assert.Equal(CaBreakGlassConstants.StatusRevoked, record.EntitlementStatus);

        var requestsBefore = fixture.Ca.Requests.Count;
        fixture.Time.Advance(TimeSpan.FromHours(7));
        var renewal = await fixture.Service.RenewIfDueAsync(ct);
        Assert.Equal("revoked", renewal.Outcome);
        Assert.Equal(requestsBefore, fixture.Ca.Requests.Count);
    }

    [Fact]
    public async Task EntitlementExpiryStopsRenewalWithoutCrashing()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);

        fixture.Ca.BreakGlassEntitlement = Entitlement(
            fixture.Time, status: CaBreakGlassConstants.StatusExpired);
        var status = await fixture.Service.RefreshEntitlementAsync(ct);
        Assert.Equal(CaBreakGlassConstants.StatusExpired, status.EntitlementStatus);
        var requestsBefore = fixture.Ca.Requests.Count;
        fixture.Time.Advance(TimeSpan.FromHours(7));
        var renewal = await fixture.Service.RenewIfDueAsync(ct);
        Assert.Equal("expired", renewal.Outcome);
        Assert.Equal(requestsBefore, fixture.Ca.Requests.Count);
    }

    [Fact]
    public async Task LockSuspendLogoutPauseRenewalButRetainProtectedCache()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        fixture.Time.Advance(TimeSpan.FromHours(7));
        var requestsBefore = fixture.Ca.Requests.Count;

        fixture.Service.OnLocked();
        Assert.True(fixture.Service.Status.AutoRenewalPaused);
        var locked = await fixture.Service.RenewIfDueAsync(ct);
        Assert.Equal("paused", locked.Outcome);
        Assert.Equal(requestsBefore, fixture.Ca.Requests.Count);
        Assert.True(fixture.BreakGlassStore.Load()!.HasExecutableCache);

        fixture.Service.OnSuspended();
        Assert.Equal("paused", (await fixture.Service.RenewIfDueAsync(ct)).Outcome);
        fixture.Service.OnLoggedOut();
        Assert.Equal("paused", (await fixture.Service.RenewIfDueAsync(ct)).Outcome);
        Assert.Equal(requestsBefore, fixture.Ca.Requests.Count);
        Assert.True(fixture.Service.Status.HasCache);

        await fixture.Service.ReauthenticateAsync(ct);
        Assert.False(fixture.Service.IsSuspended);
        var renewed = await fixture.Service.RenewIfDueAsync(ct);
        Assert.Equal("renewed", renewed.Outcome);
    }

    [Fact]
    public async Task OfflineActivationSucceedsWithoutCaRecordsSingleEventAndUploadsBatch()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        var requestsBeforeActivation = fixture.Ca.Requests.Count;

        var result = await fixture.Service.ActivateOfflineAsync(
            "Primary CA outage; emergency maintenance access", confirmed: true, ct);

        Assert.True(result.Succeeded);
        Assert.True(result.AuditRecorded);
        Assert.Null(result.FailureReason);
        Assert.Equal(requestsBeforeActivation, fixture.Ca.Requests.Count); // offline: no CA calls
        Assert.NotNull(fixture.Sink.Installed);
        Assert.Equal(1, fixture.Sink.InstallCalls);
        Assert.NotNull(fixture.Sink.Installed!.ToPublicKeyEntry());
        Assert.NotNull(fixture.Service.Status.LastReauthenticationAt);

        var evt = Assert.IsType<CaAuditEvent>(result.AuditEvent);
        AuditSchema.ValidateEvent(evt);
        AuditGolden.AssertClientEventFields(evt);
        Assert.Equal(CaAuditEventTypes.BreakGlassActivation, evt.EventType);
        Assert.Equal(CaBreakGlassConstants.ActivationResultSucceeded, evt.ActivationResult);
        Assert.Equal(CaBreakGlassConstants.ActivationModeOffline, evt.ActivationMode);
        Assert.Equal(CaBreakGlassConstants.RequestOriginBreakGlass, evt.RequestOrigin);
        Assert.Equal(CaPolicy.BreakGlassCachePurpose, evt.CertificatePurpose);
        Assert.Equal(EntitlementId, evt.BreakGlassEntitlementId);
        Assert.Equal(fixture.BreakGlassStore.Load()!.RequestId, evt.RequestId);
        Assert.Equal(fixture.BreakGlassStore.Load()!.CachedCertificateSerial, evt.CachedCertificateSerial);
        Assert.Equal(fixture.BreakGlassStore.Load()!.PublicKeyFingerprintSha256,
            evt.PublicKeyFingerprintSha256);
        Assert.NotEqual(fixture.BreakGlassStore.Load()!.CertificateFingerprintSha256,
            evt.PublicKeyFingerprintSha256);
        Assert.Equal("Primary CA outage; emergency maintenance access", evt.ActivationReason);
        Assert.True(evt.Reauthenticated);
        Assert.True(evt.ExplicitConfirmed);
        Assert.Equal(CaBreakGlassConstants.ReauthMethodWindowsHello, evt.ReauthMethod);
        Assert.Null(evt.CertificateSerial);
        Assert.Null(evt.FailureReason);
        Assert.True(evt.EventTime <= evt.RecordedAt);
        Assert.Equal(
            AuditGolden.BreakGlassSucceededExpected,
            JsonNode.Parse(AuditSchema.Serialize(evt))!.AsObject()
                .Select(p => p.Key).OrderBy(k => k, StringComparer.Ordinal).ToList());
        Assert.DoesNotContain("LOCAL_GRANT", AuditSchema.Serialize(evt), StringComparison.Ordinal);

        var buffered = Assert.Single(fixture.Buffered());
        Assert.Equal(evt.EventId, buffered.EventId);

        // Historical EventTime is preserved while RecordedAt is the local write time and sent_at is upload time.
        fixture.Time.Advance(TimeSpan.FromMinutes(5));
        var upload = await fixture.Pipeline.FlushAsync(TimeSpan.FromSeconds(10), ct);
        Assert.NotNull(upload);
        var batch = Assert.Single(fixture.Ca.AuditBatches);
        AuditSchema.ValidateBatch(batch);
        Assert.True(fixture.Ca.AuditSignatureValid);
        var uploaded = Assert.Single(batch.Events);
        Assert.Equal(evt.EventTime, uploaded.EventTime);
        Assert.Equal(evt.RecordedAt, uploaded.RecordedAt);
        Assert.True(uploaded.EventTime <= uploaded.RecordedAt);
        Assert.True(uploaded.RecordedAt <= batch.SentAt);
        Assert.Empty(fixture.Buffered());

        // Replay after successful upload does not create a second event/batch.
        var replay = await fixture.Pipeline.FlushAsync(TimeSpan.FromSeconds(10), ct);
        Assert.NotNull(replay);
        Assert.Single(fixture.Ca.AuditBatches);
    }

    [Fact]
    public async Task OfflineActivationUsesHistoricalEventTimeDifferentFromRecordedAt()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);

        fixture.Gate.OnReauthenticate = () => fixture.Time.Advance(TimeSpan.FromSeconds(4));
        var result = await fixture.Service.ActivateOfflineAsync("Emergency access", true, ct);
        Assert.True(result.Succeeded);
        var evt = result.AuditEvent!;
        Assert.True(evt.EventTime < evt.RecordedAt);
        AuditSchema.ValidateEvent(evt);
        Assert.True(evt.RecordedAt <= evt.EventTime.AddSeconds(5));

        fixture.Time.Advance(TimeSpan.FromMinutes(3));
        await fixture.Pipeline.FlushAsync(TimeSpan.FromSeconds(10), ct);
        var batch = Assert.Single(fixture.Ca.AuditBatches);
        Assert.True(batch.Events[0].EventTime <= batch.Events[0].RecordedAt);
        Assert.True(batch.Events[0].RecordedAt <= batch.SentAt);
        AuditSchema.ValidateBatch(batch);
    }

    [Fact]
    public async Task OfflineActivationFailuresRecordSingleFailedEventWithTruthfulBooleans()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        fixture.Time.Advance(TimeSpan.FromSeconds(1));

        // Invalid reason and absent metadata return a stable error without writing a bad event.
        var invalidReason = await Assert.ThrowsAsync<CaBreakGlassException>(() =>
            fixture.Service.ActivateOfflineAsync("bad\nreason", confirmed: true, ct));
        Assert.Equal("invalid_reason", invalidReason.ErrorCode);
        Assert.Empty(fixture.Buffered());

        var declined = await fixture.Service.ActivateOfflineAsync(
            "Primary CA outage", confirmed: false, ct);
        Assert.False(declined.Succeeded);
        Assert.Equal("confirmation_declined", declined.FailureCode);
        Assert.False(declined.AuditEvent!.Reauthenticated);
        Assert.False(declined.AuditEvent.ExplicitConfirmed);
        Assert.Null(declined.AuditEvent.ReauthMethod);
        Assert.Equal(CaBreakGlassConstants.FailureConfirmationDeclined, declined.AuditEvent.FailureReason);
        Assert.Equal(fixture.BreakGlassStore.Load()!.PublicKeyFingerprintSha256,
            declined.AuditEvent.PublicKeyFingerprintSha256);
        AuditSchema.ValidateEvent(declined.AuditEvent);
        AuditGolden.AssertClientEventFields(declined.AuditEvent);
        Assert.Equal(
            AuditGolden.BreakGlassFailedExpected,
            JsonNode.Parse(AuditSchema.Serialize(declined.AuditEvent))!.AsObject()
                .Select(p => p.Key).OrderBy(k => k, StringComparer.Ordinal).ToList());
        Assert.Single(fixture.Buffered());

        // Reauth failure/cancel records FAILED with Reauthenticated=false and no Reauth_Method.
        fixture.Pipeline.Outbox.Remove(fixture.Buffered().Select(e => e.EventId).ToArray());
        fixture.Gate.Failure = new CaApprovalGateException("cancelled");
        var reauthFailed = await fixture.Service.ActivateOfflineAsync("Primary CA outage", true, ct);
        Assert.False(reauthFailed.Succeeded);
        Assert.Equal("reauth_failed", reauthFailed.FailureCode);
        Assert.False(reauthFailed.AuditEvent!.Reauthenticated);
        Assert.True(reauthFailed.AuditEvent.ExplicitConfirmed);
        Assert.Null(reauthFailed.AuditEvent.ReauthMethod);
        Assert.Equal(CaBreakGlassConstants.FailureReauthFailed, reauthFailed.AuditEvent.FailureReason);
        AuditSchema.ValidateEvent(reauthFailed.AuditEvent);
        AuditGolden.AssertClientEventFields(reauthFailed.AuditEvent);
        Assert.Single(fixture.Buffered());

        // Reauth cancellation also records a single FAILED event without Reauth_Method.
        fixture.Pipeline.Outbox.Remove(fixture.Buffered().Select(e => e.EventId).ToArray());
        fixture.Gate.Failure = new OperationCanceledException("cancelled");
        var cancelled = await fixture.Service.ActivateOfflineAsync("Primary CA outage", true, ct);
        Assert.False(cancelled.Succeeded);
        Assert.Equal("reauth_cancelled", cancelled.FailureCode);
        Assert.False(cancelled.AuditEvent!.Reauthenticated);
        Assert.Null(cancelled.AuditEvent.ReauthMethod);
        AuditSchema.ValidateEvent(cancelled.AuditEvent);
        Assert.Single(fixture.Buffered());
    }

    [Fact]
    public async Task OfflineActivationExpiredOrRevokedCacheRecordsFailedWithReauthMethod()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);

        fixture.Ca.BreakGlassEntitlement = Entitlement(fixture.Time, revoked: true);
        await fixture.Service.RefreshEntitlementAsync(ct);
        Assert.Empty(fixture.Buffered());

        var result = await fixture.Service.ActivateOfflineAsync("Primary CA outage", true, ct);
        Assert.False(result.Succeeded);
        Assert.Equal("cache_unavailable", result.FailureCode);
        Assert.True(result.AuditEvent!.Reauthenticated);
        Assert.True(result.AuditEvent.ExplicitConfirmed);
        Assert.Equal("WINDOWS_HELLO", result.AuditEvent.ReauthMethod);
        Assert.Equal(CaBreakGlassConstants.FailureEntitlementRevoked, result.AuditEvent.FailureReason);
        Assert.Equal(CaBreakGlassConstants.ActivationResultFailed, result.AuditEvent.ActivationResult);
        Assert.Equal(fixture.BreakGlassStore.Load()!.PublicKeyFingerprintSha256,
            result.AuditEvent.PublicKeyFingerprintSha256);
        Assert.NotNull(result.AuditEvent.CachedCertificateSerial);
        AuditSchema.ValidateEvent(result.AuditEvent);
        AuditGolden.AssertClientEventFields(result.AuditEvent);
        Assert.Single(fixture.Buffered());
        Assert.Null(fixture.Sink.Installed);

        // No cache metadata after Clear: stable error, no event.
        fixture.Pipeline.Outbox.Remove(fixture.Buffered().Select(e => e.EventId).ToArray());
        fixture.Service.Clear();
        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.Null(fixture.Sink.Installed);
        var noCache = await Assert.ThrowsAsync<CaBreakGlassException>(() =>
            fixture.Service.ActivateOfflineAsync("Primary CA outage", true, ct));
        Assert.Equal("no_cache_metadata", noCache.ErrorCode);
        Assert.Empty(fixture.Buffered());
    }

    [Fact]
    public async Task ExpiredCachedCertificateFailsActivationWithReauthMethod()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        fixture.Time.Advance(TimeSpan.FromHours(25));

        var result = await fixture.Service.ActivateOfflineAsync("Primary CA outage", true, ct);
        Assert.False(result.Succeeded);
        Assert.Equal(CaBreakGlassConstants.FailureCertificateExpired, result.AuditEvent!.FailureReason);
        Assert.True(result.AuditEvent.Reauthenticated);
        Assert.Equal("WINDOWS_HELLO", result.AuditEvent.ReauthMethod);
        AuditSchema.ValidateEvent(result.AuditEvent);
        AuditGolden.AssertClientEventFields(result.AuditEvent);
        Assert.Null(fixture.Sink.Installed);
        Assert.Single(fixture.Buffered());
    }

    [Fact]
    public async Task ClearWipesKeyCacheAndAgentAndDeviceRevocationRefreshDoesToo()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        await fixture.Service.ActivateOfflineAsync("Emergency access", true, ct);
        Assert.NotNull(fixture.Sink.Installed);
        Assert.True(fixture.BreakGlassStore.Exists);

        var clearCount = fixture.Sink.ClearCalls;
        fixture.Service.OnDeviceRevoked();
        Assert.False(fixture.Service.Status.HasCache);
        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.Null(fixture.Sink.Installed);
        Assert.True(fixture.Sink.ClearCalls > clearCount);
        Assert.Equal("device_revoked", fixture.Service.LastClearReason);
        Assert.False(CaFileScan.DirectoryContainsText(fixture.BreakGlassStore.DirectoryPath, "PRIVATE KEY"));
    }

    [Fact]
    public async Task DeviceLifecycleStatusRevocationClearsBreakGlassCache()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        Assert.True(fixture.BreakGlassStore.Exists);

        var now = fixture.Time.GetUtcNow();
        var statusNode = new JsonObject
        {
            ["device_uuid"] = fixture.Identity.DeviceUuid,
            ["subject_uuid"] = CaTestData.SubjectUuid,
            ["subject_account"] = "alice@corp.example.com",
            ["client_type"] = "WINDOWS_GUI",
            ["platform"] = "WINDOWS",
            ["hostname"] = "win-alice-01",
            ["approval_capable"] = false,
            ["approval_revoked_at"] = null,
            ["last_seen_at"] = null,
            ["last_approval_at"] = null,
            ["revoked_at"] = now,
            ["revocation_reason"] = "device revoked",
            ["revision"] = 2,
            ["created_at"] = now.AddDays(-1),
            ["updated_at"] = now,
            ["approval_idle_revoke_after_seconds"] = 5184000,
            ["heartbeat_idle_revoke_after_seconds"] = 2592000,
        };
        using var handler = new StaticHandler(_ =>
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(statusNode.ToJsonString(), Encoding.UTF8, "application/json"),
            });
        var lifecycle = new CaDeviceLifecycleService(
            () => fixture.Store.LoadIdentity(),
            id => new CaClient(
                fixture.Ca.BaseOptions().WithClientCertificate(id.CreateClientCertificate()), handler),
            fixture.Time,
            fixture.Diagnostics.Add,
            localGrants: null,
            breakGlass: fixture.Service);

        await lifecycle.RefreshStatusAsync(ct);

        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.False(fixture.Service.Status.HasCache);
        Assert.Null(fixture.Sink.Installed);
    }

    [Fact]
    public async Task StoreReplaceFailurePreservesOldCacheAndClearRemovesBlob()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        var old = fixture.BreakGlassStore.Load()!;

        var failing = new BreakGlassStore(
            fixture.BreakGlassStore.DirectoryPath,
            fixture.Protector,
            (source, destination) => throw new IOException("simulated replace failure"));
        Assert.Throws<CaConfigurationException>(() =>
            failing.Save(old with { CachedCertificateSerial = "999999" }));

        var preserved = fixture.BreakGlassStore.Load()!;
        Assert.Equal(old.CachedCertificateSerial, preserved.CachedCertificateSerial);
        Assert.Equal(old.CertificateLine, preserved.CertificateLine);
        Assert.Equal(old.KeySeedBase64, preserved.KeySeedBase64);
        Assert.False(File.Exists(failing.FilePath + ".tmp"));
        Assert.False(CaFileScan.DirectoryContainsText(
            fixture.BreakGlassStore.DirectoryPath, old.KeySeedBase64!));

        fixture.Service.Clear();
        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.Null(fixture.BreakGlassStore.Load());
    }

    [Fact]
    public async Task IssuedCachedCertificateInstallsIntoProviderAgentAndSigns()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        var record = fixture.BreakGlassStore.Load()!;
        var installed = new BreakGlassInstalledIdentity(
            Convert.FromBase64String(record.KeySeedBase64!),
            record.CertificateLine!,
            record.EntitlementId!);

        using var provider = new CaCredentialProvider(
            fixture.Store,
            CaTestData.Profile(),
            CaTestData.Targets(),
            fixture.Ca.ClientFactory(),
            timeProvider: fixture.Time,
            auditProtector: fixture.Protector);
        provider.InstallBreakGlassIdentity(installed);

        var entry = Assert.Single(provider.PublicKeys,
            k => k.CipherId.StartsWith("breakglass:", StringComparison.Ordinal));
        Assert.NotNull(provider.FindPublicKey(entry.Blob));
        var data = RandomNumberGenerator.GetBytes(48);
        var signature = provider.Sign(entry.CipherId, data, 0);
        Assert.NotNull(signature);
        var certificate = OpenSshCertificate.Parse(record.CertificateLine!);
        Assert.True(SshKeyUtil.Verify(certificate.KeyBlob, signature!, data));

        provider.ClearBreakGlassIdentity();
        Assert.Empty(provider.PublicKeys);
        Assert.Null(provider.FindPublicKey(entry.Blob));
    }

    [Fact]
    public async Task EntitlementProblemMappingIsReadableAndNeverLeaksServerDetailsOrSecrets()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        fixture.Ca.BreakGlassEntitlementProblem =
            (HttpStatusCode.NotFound, CaProblemCodes.BreakGlassEntitlementNotFound);

        var ex = await Assert.ThrowsAsync<CaBreakGlassException>(() =>
            fixture.Service.RefreshEntitlementAsync(ct));
        Assert.Equal(CaProblemCodes.BreakGlassEntitlementNotFound, ex.ProblemCode);
        Assert.DoesNotContain("entitlement rejected", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(fixture.Identity.DeviceToken, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void BreakGlassEntitlementValidationAndClientRequestRulesCoverV150()
    {
        var now = DateTimeOffset.UtcNow;
        var valid = new CaBreakGlassEntitlement
        {
            EntitlementId = EntitlementId,
            SubjectUuid = CaTestData.SubjectUuid,
            TargetUuids = [CaTestData.TargetUuid],
            TtlSeconds = 86400,
            NotBefore = now.AddMinutes(-1),
            NotAfter = now.AddDays(1),
            ApprovedBy = "alice.admin@corp.example.com",
            Reason = "outage",
            Status = CaBreakGlassConstants.StatusActive,
            CreatedAt = now,
        };
        CaBreakGlassValidation.ValidateEntitlement(valid);
        Assert.Throws<CaProtocolException>(() => CaBreakGlassValidation.ValidateEntitlement(
            new CaBreakGlassEntitlement
            {
                EntitlementId = "bad/id",
                SubjectUuid = valid.SubjectUuid,
                TargetUuids = valid.TargetUuids,
                TtlSeconds = valid.TtlSeconds,
                NotBefore = valid.NotBefore,
                NotAfter = valid.NotAfter,
                ApprovedBy = valid.ApprovedBy,
                Reason = valid.Reason,
                Status = valid.Status,
                CreatedAt = valid.CreatedAt,
            }));
        Assert.Throws<CaProtocolException>(() => CaBreakGlassValidation.ValidateEntitlement(
            valid with { Status = CaBreakGlassConstants.StatusRevoked }));
        Assert.Throws<CaProtocolException>(() => CaBreakGlassValidation.ValidateEntitlement(
            valid with { NotAfter = valid.NotBefore.AddDays(16) }));
        Assert.True(CaBreakGlassValidation.IsSafeReason("reason"));
        Assert.False(CaBreakGlassValidation.IsSafeReason(""));
        Assert.False(CaBreakGlassValidation.IsSafeReason(new string('x', 1025)));
        Assert.False(CaBreakGlassValidation.IsSafeReason("a\nb"));
        Assert.False(CaBreakGlassValidation.IsSafeReason("a\0b"));
        Assert.True(CaBreakGlassValidation.IsSafeReason(RepeatEmoji(1024)));
        Assert.False(CaBreakGlassValidation.IsSafeReason(RepeatEmoji(1025)));
        Assert.True(CaBreakGlassValidation.IsSafeReason(new string('a', 1023) + "😀"));
        Assert.False(CaBreakGlassValidation.IsSafeReason(new string('a', 1024) + "😀"));
        Assert.False(CaBreakGlassValidation.IsAllowedReauthMethod("LOCAL_GRANT"));
        Assert.True(CaBreakGlassValidation.IsAllowedReauthMethod("WINDOWS_HELLO"));

        var issued = new CaIssuedCertificate
        {
            Certificate = "cert",
            CaKeyId = "ca",
            Serial = "1",
            KeyId = "sshca:" + AuditTestSupport.RequestId,
            Principals = ["deploy"],
            ValidAfter = now,
            ValidBefore = now.AddHours(1),
            FingerprintSha256 = "SHA256:" + new string('A', 43),
            CertificateType = "user",
            CertificatePurpose = CaPolicy.BreakGlassCachePurpose,
            IssuedAt = now,
        };
        Assert.Throws<CaProtocolException>(() => CaBreakGlassValidation.ValidateIssuedCertificate(issued));
        var breakGlassIssued = new CaIssuedCertificate
        {
            Certificate = issued.Certificate,
            CaKeyId = issued.CaKeyId,
            Serial = issued.Serial,
            KeyId = issued.KeyId,
            Principals = issued.Principals,
            ValidAfter = issued.ValidAfter,
            ValidBefore = issued.ValidBefore,
            FingerprintSha256 = issued.FingerprintSha256,
            CertificateType = issued.CertificateType,
            CertificatePurpose = CaPolicy.BreakGlassCachePurpose,
            BreakGlassEntitlementId = EntitlementId,
            IssuedAt = issued.IssuedAt,
        };
        CaBreakGlassValidation.ValidateIssuedCertificate(breakGlassIssued);
        var invalidStandard = new CaIssuedCertificate
        {
            Certificate = issued.Certificate,
            CaKeyId = issued.CaKeyId,
            Serial = issued.Serial,
            KeyId = issued.KeyId,
            Principals = issued.Principals,
            ValidAfter = issued.ValidAfter,
            ValidBefore = issued.ValidBefore,
            FingerprintSha256 = issued.FingerprintSha256,
            CertificateType = issued.CertificateType,
            CertificatePurpose = CaPolicy.StandardPurpose,
            BreakGlassEntitlementId = EntitlementId,
            IssuedAt = issued.IssuedAt,
        };
        Assert.Throws<CaProtocolException>(() => CaBreakGlassValidation.ValidateIssuedCertificate(invalidStandard));
    }

    [Fact]
    public async Task ClearAsync_serializes_with_activation_and_leaves_no_cache_or_agent_resurrection()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);

        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Gate.AsyncHandler = async (_, _) =>
        {
            entered.TrySetResult();
            await release.Task.ConfigureAwait(false);
            return new BreakGlassReauthProof(fixture.Time.GetUtcNow(), CaBreakGlassConstants.ReauthMethodWindowsHello);
        };

        var activationTask = fixture.Service.ActivateOfflineAsync("Primary CA outage", confirmed: true, ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        var clearTask = fixture.Service.ClearAsync(ct);
        Assert.False(clearTask.IsCompleted);

        release.TrySetResult();
        var activation = await activationTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        var cleared = await clearTask.WaitAsync(TimeSpan.FromSeconds(5), ct);

        Assert.True(activation.Succeeded);
        Assert.False(cleared.HasCache);
        Assert.False(fixture.Service.Status.HasCache);
        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.Null(fixture.Sink.Installed);
    }

    [Fact]
    public async Task ClearAsync_waits_for_gate_and_waiting_request_fails_state_changed_without_saving()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Gate.AsyncHandler = async (_, _) =>
        {
            entered.TrySetResult();
            await release.Task.ConfigureAwait(false);
            return new BreakGlassReauthProof(fixture.Time.GetUtcNow(), CaBreakGlassConstants.ReauthMethodWindowsHello);
        };

        var first = fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        var clearTask = fixture.Service.ClearAsync(ct);
        await Task.Delay(25, ct);
        var waiting = fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        Assert.False(clearTask.IsCompleted);
        Assert.False(waiting.IsCompleted);

        release.TrySetResult();
        Assert.True((await first.WaitAsync(TimeSpan.FromSeconds(5), ct)).HasCache);
        var cleared = await clearTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.False(cleared.HasCache);

        var ex = await Assert.ThrowsAsync<CaBreakGlassException>(async () =>
            await waiting.WaitAsync(TimeSpan.FromSeconds(5), ct));
        Assert.Equal("state_changed", ex.ErrorCode);
        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.False(fixture.Service.Status.HasCache);
        Assert.Null(fixture.Sink.Installed);
    }

    [Fact]
    public async Task ClearAsync_can_timeout_and_be_cancelled_while_waiting_for_gate()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Gate.AsyncHandler = async (_, _) =>
        {
            entered.TrySetResult();
            await release.Task.ConfigureAwait(false);
            return new BreakGlassReauthProof(fixture.Time.GetUtcNow(), CaBreakGlassConstants.ReauthMethodWindowsHello);
        };
        var first = fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        fixture.Service.ClearWaitTimeout = TimeSpan.FromMilliseconds(50);
        var timeout = await Assert.ThrowsAsync<CaBreakGlassException>(() => fixture.Service.ClearAsync(ct));
        Assert.Equal("clear_timeout", timeout.ErrorCode);
        Assert.True(fixture.BreakGlassStore.ClearPendingMarkerExists);
        Assert.False(fixture.Service.Status.HasCache);

        using var cancelledCts = new CancellationTokenSource();
        cancelledCts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => fixture.Service.ClearAsync(cancelledCts.Token));

        release.TrySetResult();
        var firstFailure = await Assert.ThrowsAsync<CaBreakGlassException>(
            () => first.WaitAsync(TimeSpan.FromSeconds(5), ct));
        Assert.Equal("state_changed", firstFailure.ErrorCode);
        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.Null(fixture.Sink.Installed);
    }

    [Fact]
    public async Task ClearAsync_timeout_quarantines_cache_and_agent_and_blocks_until_final_cleanup()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        await fixture.Service.ActivateOfflineAsync("Emergency access", confirmed: true, ct);
        Assert.NotNull(fixture.Sink.Installed);
        var oldRecord = fixture.BreakGlassStore.Load()!;

        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Gate.AsyncHandler = async (_, _) =>
        {
            entered.TrySetResult();
            await release.Task.ConfigureAwait(false);
            return new BreakGlassReauthProof(fixture.Time.GetUtcNow(), CaBreakGlassConstants.ReauthMethodWindowsHello);
        };
        var inFlight = fixture.Service.ActivateOfflineAsync("Second activation", confirmed: true, ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        fixture.Service.ClearWaitTimeout = TimeSpan.FromMilliseconds(50);
        var timeout = await Assert.ThrowsAsync<CaBreakGlassException>(() => fixture.Service.ClearAsync(ct));
        Assert.Equal("clear_timeout", timeout.ErrorCode);
        Assert.True(fixture.BreakGlassStore.ClearPendingMarkerExists);
        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.Null(fixture.Sink.Installed);
        Assert.False(fixture.Service.Status.HasCache);
        Assert.Equal("manual_clear", fixture.Service.LastClearReason);
        Assert.Contains(fixture.Diagnostics, line => line.Contains("timed out", StringComparison.OrdinalIgnoreCase));

        // Simulate a crash/restart where a protected cache blob survived the timeout.
        fixture.BreakGlassStore.Save(oldRecord);
        Assert.True(fixture.BreakGlassStore.Exists);
        Assert.Null(fixture.BreakGlassStore.Load());

        fixture.Sink.ClearFailure = new InvalidOperationException("simulated agent clear failure");
        using var restarted = new BreakGlassService(
            fixture.BreakGlassStore,
            () => fixture.Store.LoadIdentity(),
            CaTestData.Profile(),
            CaTestData.Targets(),
            fixture.Ca.ClientFactory(),
            fixture.Gate,
            fixture.Sink,
            fixture.Pipeline.Record,
            null,
            fixture.Time,
            fixture.Diagnostics.Add);
        Assert.True(fixture.BreakGlassStore.ClearPendingMarkerExists);
        Assert.False(restarted.Status.HasCache);

        var blocked = await Assert.ThrowsAsync<CaBreakGlassException>(() =>
            restarted.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct));
        Assert.Equal("clear_failed", blocked.ErrorCode);
        Assert.True(fixture.BreakGlassStore.ClearPendingMarkerExists);
        Assert.False(restarted.Status.HasCache);

        fixture.Sink.ClearFailure = null;
        var cleared = await restarted.ClearAsync(ct);
        Assert.False(cleared.HasCache);
        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.False(fixture.BreakGlassStore.ClearPendingMarkerExists);
        Assert.Null(fixture.Sink.Installed);

        release.TrySetResult();
        var activationFailure = await Assert.ThrowsAsync<CaBreakGlassException>(
            () => inFlight.WaitAsync(TimeSpan.FromSeconds(5), ct));
        Assert.Equal("state_changed", activationFailure.ErrorCode);
        Assert.Null(fixture.Sink.Installed);
    }

    [Fact]
    public async Task BreakGlassService_startup_completes_pending_clear_and_removes_marker()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        await fixture.Service.ActivateOfflineAsync("Emergency access", confirmed: true, ct);
        Assert.NotNull(fixture.Sink.Installed);
        Assert.True(fixture.BreakGlassStore.Exists);
        fixture.BreakGlassStore.SaveClearPendingMarker("device_revoked");
        Assert.True(fixture.BreakGlassStore.ClearPendingMarkerExists);

        using var restarted = new BreakGlassService(
            fixture.BreakGlassStore,
            () => fixture.Store.LoadIdentity(),
            CaTestData.Profile(),
            CaTestData.Targets(),
            fixture.Ca.ClientFactory(),
            fixture.Gate,
            fixture.Sink,
            fixture.Pipeline.Record,
            null,
            fixture.Time,
            fixture.Diagnostics.Add);

        Assert.False(fixture.BreakGlassStore.ClearPendingMarkerExists);
        Assert.False(fixture.BreakGlassStore.Exists);
        Assert.Null(fixture.BreakGlassStore.Load());
        Assert.Null(fixture.Sink.Installed);
        Assert.False(restarted.Status.HasCache);

        fixture.Gate.AsyncHandler = null;
        var requested = await restarted.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        Assert.True(requested.HasCache);
        Assert.True(fixture.BreakGlassStore.Exists);
    }

    [Fact]
    public void ClearAsync_does_not_block_ui_synchronization_context_when_waiting_for_gate()
    {
        var fixture = Fixture.CreateAsync().GetAwaiter().GetResult();
        var ct = TestContext.Current.CancellationToken;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Gate.AsyncHandler = async (_, _) =>
        {
            entered.TrySetResult();
            await release.Task.ConfigureAwait(false);
            return new BreakGlassReauthProof(fixture.Time.GetUtcNow(), CaBreakGlassConstants.ReauthMethodWindowsHello);
        };
        var previous = SynchronizationContext.Current;
        var context = new QueueSynchronizationContext();
        try
        {
            SynchronizationContext.SetSynchronizationContext(context);
            var first = fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
            Assert.True(entered.Task.Wait(TimeSpan.FromSeconds(5), ct));

            var watchdog = Task.Run(async () =>
            {
                await Task.Delay(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                release.TrySetResult();
            });
            var stopwatch = System.Diagnostics.Stopwatch.StartNew();
            var clearTask = fixture.Service.ClearAsync(ct);
            Assert.False(clearTask.IsCompleted);
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(1));
            release.TrySetResult();
            context.DrainUntil(() => clearTask.IsCompleted, TimeSpan.FromSeconds(5));
            var cleared = clearTask.GetAwaiter().GetResult();
            context.DrainUntil(() => first.IsCompleted, TimeSpan.FromSeconds(5));
            Assert.False(cleared.HasCache);
            Assert.False(fixture.Service.Status.HasCache);
            Assert.False(fixture.BreakGlassStore.Exists);
            _ = watchdog;
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previous);
            fixture.Dispose();
        }
    }

    private sealed class QueueSynchronizationContext : SynchronizationContext
    {
        private readonly System.Collections.Concurrent.BlockingCollection<(SendOrPostCallback Callback, object? State)> _queue = new();

        public override void Post(SendOrPostCallback d, object? state) => _queue.Add((d, state));

        public override void Send(SendOrPostCallback d, object? state) => d(state);

        public void DrainUntil(Func<bool> condition, TimeSpan timeout)
        {
            var deadline = DateTime.UtcNow + timeout;
            while (!condition() && DateTime.UtcNow < deadline)
            {
                if (_queue.TryTake(out var item, 10))
                {
                    item.Callback(item.State);
                }
            }
        }
    }

    [Fact]
    public async Task LockDuringRequestKeepsAutoRenewalPausedAndRetainsProtectedCache()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Gate.AsyncHandler = async (_, _) =>
        {
            entered.TrySetResult();
            await release.Task.ConfigureAwait(false);
            return new BreakGlassReauthProof(fixture.Time.GetUtcNow(), CaBreakGlassConstants.ReauthMethodWindowsHello);
        };

        var request = fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        fixture.Service.OnLocked();
        release.TrySetResult();
        var status = await request.WaitAsync(TimeSpan.FromSeconds(5), ct);

        Assert.True(status.HasCache);
        Assert.True(fixture.Service.IsSuspended);
        Assert.True(fixture.Service.Status.AutoRenewalPaused);
        Assert.True(fixture.BreakGlassStore.Load()!.HasExecutableCache);
        fixture.Time.Advance(TimeSpan.FromHours(7));
        var requestsBefore = fixture.Ca.Requests.Count;
        Assert.Equal("paused", (await fixture.Service.RenewIfDueAsync(ct)).Outcome);
        Assert.Equal(requestsBefore, fixture.Ca.Requests.Count);
        fixture.Service.OnUnlocked();
        Assert.True(fixture.Service.IsSuspended);
    }

    [Fact]
    public async Task LockDuringActivationKeepsAutoRenewalPausedAndRetainsCache()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Gate.AsyncHandler = async (_, _) =>
        {
            entered.TrySetResult();
            await release.Task.ConfigureAwait(false);
            return new BreakGlassReauthProof(fixture.Time.GetUtcNow(), CaBreakGlassConstants.ReauthMethodWindowsHello);
        };
        var activation = fixture.Service.ActivateOfflineAsync("Primary CA outage", confirmed: true, ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        fixture.Service.OnSuspended();
        release.TrySetResult();
        var result = await activation.WaitAsync(TimeSpan.FromSeconds(5), ct);

        Assert.True(result.Succeeded);
        Assert.True(fixture.Service.IsSuspended);
        Assert.True(fixture.Service.Status.AutoRenewalPaused);
        Assert.True(fixture.BreakGlassStore.Load()!.HasExecutableCache);
        fixture.Time.Advance(TimeSpan.FromHours(7));
        var requestsBefore = fixture.Ca.Requests.Count;
        Assert.Equal("paused", (await fixture.Service.RenewIfDueAsync(ct)).Outcome);
        Assert.Equal(requestsBefore, fixture.Ca.Requests.Count);

        fixture.Gate.AsyncHandler = null;
        await fixture.Service.ReauthenticateAsync(ct);
        Assert.False(fixture.Service.IsSuspended);
    }

    [Fact]
    public async Task LockDuringRenewalKeepsAutoRenewalPaused()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        fixture.Time.Advance(TimeSpan.FromHours(7));
        using var entered = new ManualResetEventSlim(false);
        using var release = new ManualResetEventSlim(false);
        fixture.Ca.CertificateRequestEntered = entered;
        fixture.Ca.CertificateRequestGate = release;
        var renewalTask = fixture.Service.RenewIfDueAsync(ct);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(5), ct));
        fixture.Service.OnLocked();
        release.Set();
        var renewal = await renewalTask.WaitAsync(TimeSpan.FromSeconds(5), ct);

        Assert.True(renewal.Renewed);
        Assert.True(fixture.Service.IsSuspended);
        Assert.True(fixture.Service.Status.AutoRenewalPaused);
        Assert.True(fixture.BreakGlassStore.Load()!.HasExecutableCache);
    }

    [Fact]
    public async Task CallerCancellationDuringActivationRethrowsWithoutFailedAuditEvent()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var never = new TaskCompletionSource<BreakGlassReauthProof>();
        fixture.Gate.AsyncHandler = async (_, token) =>
        {
            entered.TrySetResult();
            return await never.Task.WaitAsync(token).ConfigureAwait(false);
        };
        using var cts = new CancellationTokenSource();
        var activationTask = fixture.Service.ActivateOfflineAsync("Primary CA outage", true, cts.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => activationTask.WaitAsync(TimeSpan.FromSeconds(5), ct));
        Assert.Empty(fixture.Buffered());
        Assert.Null(fixture.Sink.Installed);
        Assert.True(fixture.BreakGlassStore.Exists);
    }

    [Fact]
    public async Task UserCancelledReauthenticationRecordsTruthfulFailedAuditEvent()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        fixture.Gate.AsyncHandler = (_, _) =>
            Task.FromException<BreakGlassReauthProof>(new OperationCanceledException("user cancelled"));
        var result = await fixture.Service.ActivateOfflineAsync("Primary CA outage", true, ct);

        Assert.False(result.Succeeded);
        Assert.Equal("reauth_cancelled", result.FailureCode);
        Assert.True(result.AuditRecorded);
        var evt = Assert.Single(fixture.Buffered());
        Assert.Equal(CaBreakGlassConstants.ActivationResultFailed, evt.ActivationResult);
        Assert.False(evt.Reauthenticated);
        Assert.True(evt.ExplicitConfirmed);
        Assert.Null(evt.ReauthMethod);
        Assert.Equal(CaBreakGlassConstants.FailureReauthCancelled, evt.FailureReason);
        Assert.NotNull(evt.PublicKeyFingerprintSha256);
        Assert.Equal(fixture.BreakGlassStore.Load()!.PublicKeyFingerprintSha256, evt.PublicKeyFingerprintSha256);
        AuditSchema.ValidateEvent(evt);
    }

    [Fact]
    public void SafeReasonLengthCountsUnicodeCodePointsAndAuditValidatorRejectsControlsAndOverflow()
    {
        var emoji = RepeatEmoji(1024);
        var valid = AuditTestSupport.BreakGlassSucceededEvent() with { ActivationReason = emoji };
        CaAuditEventValidator.Validate(valid);
        AuditSchema.ValidateEvent(valid);
        var tooLong = valid with { ActivationReason = RepeatEmoji(1025) };
        Assert.ThrowsAny<CaException>(() => CaAuditEventValidator.Validate(tooLong));
        var mixed = valid with { ActivationReason = new string('a', 1023) + "😀" };
        CaAuditEventValidator.Validate(mixed);
        var mixedTooLong = valid with { ActivationReason = new string('a', 1024) + "😀" };
        Assert.ThrowsAny<CaException>(() => CaAuditEventValidator.Validate(mixedTooLong));
        var control = valid with { ActivationReason = "a\u0000b" };
        Assert.ThrowsAny<CaException>(() => CaAuditEventValidator.Validate(control));
        var failureControl = AuditTestSupport.BreakGlassFailedEvent() with { FailureReason = "a\rb" };
        Assert.ThrowsAny<CaException>(() => CaAuditEventValidator.Validate(failureControl));
        var failureEmoji = AuditTestSupport.BreakGlassFailedEvent() with { FailureReason = RepeatEmoji(1024) };
        CaAuditEventValidator.Validate(failureEmoji);
        var failureMixed = AuditTestSupport.BreakGlassFailedEvent() with
        {
            FailureReason = new string('a', 1023) + "😀",
        };
        CaAuditEventValidator.Validate(failureMixed);
        var failureTooLong = AuditTestSupport.BreakGlassFailedEvent() with { FailureReason = RepeatEmoji(1025) };
        Assert.ThrowsAny<CaException>(() => CaAuditEventValidator.Validate(failureTooLong));
    }

    [Fact]
    public async Task CredentialProviderPublicKeysAreSerializedWithConcurrentClearAndLock()
    {
        using var fixture = await Fixture.CreateAsync();
        var ct = TestContext.Current.CancellationToken;
        await fixture.Service.RequestCacheAsync(fixture.DefaultRequest(), confirmed: true, ct);
        var record = fixture.BreakGlassStore.Load()!;
        using var provider = new CaCredentialProvider(
            fixture.Store,
            CaTestData.Profile(),
            CaTestData.Targets(),
            fixture.Ca.ClientFactory(),
            timeProvider: fixture.Time,
            auditProtector: fixture.Protector);
        provider.InstallBreakGlassIdentity(new BreakGlassInstalledIdentity(
            Convert.FromBase64String(record.KeySeedBase64!),
            record.CertificateLine!,
            record.EntitlementId!));

        var errors = new System.Collections.Concurrent.ConcurrentBag<Exception>();
        var start = new ManualResetEventSlim(false);
        var readers = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            start.Wait(TimeSpan.FromSeconds(5), ct);
            try
            {
                for (var i = 0; i < 500; i++)
                {
                    _ = provider.PublicKeys.Count;
                }
            }
            catch (Exception ex)
            {
                errors.Add(ex);
            }
        })).ToArray();
        start.Set();
        provider.ClearBreakGlassIdentity();
        await Task.WhenAll(readers);
        Assert.Empty(errors);
        Assert.DoesNotContain(provider.PublicKeys,
            key => key.CipherId.StartsWith("breakglass:", StringComparison.Ordinal));

        provider.InstallBreakGlassIdentity(new BreakGlassInstalledIdentity(
            Convert.FromBase64String(record.KeySeedBase64!),
            record.CertificateLine!,
            record.EntitlementId!));
        var lockStart = new ManualResetEventSlim(false);
        var lockReaders = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            lockStart.Wait(TimeSpan.FromSeconds(5), ct);
            try
            {
                for (var i = 0; i < 500; i++)
                {
                    _ = provider.PublicKeys.Count;
                }
            }
            catch (Exception ex)
            {
                errors.Add(ex);
            }
        })).ToArray();
        lockStart.Set();
        provider.Lock();
        await Task.WhenAll(lockReaders);
        Assert.Empty(errors);
        Assert.Empty(provider.PublicKeys);
    }

    private sealed class StaticHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
