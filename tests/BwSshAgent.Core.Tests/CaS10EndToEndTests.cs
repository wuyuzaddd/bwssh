using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Approval;
using BwSshAgent.Core.Audit;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Settings;
using BwSshAgent.Core.Ssh;
using BwSshAgent.Core.Storage;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// T120 S10 acceptance: real loopback HTTPS CA with pinned TLS + mTLS, mock approver-token IdP,
/// approval inbox/decision -> issuance -> install -> agent sign, routing/fallback/single-device and
/// non-GUI rejections, LocalGrant auto-sign/lock/reauth with CA audit fields, device lifecycle prompts
/// and signed audit upload with no client-forged approval/grant events or secret leakage.
/// </summary>
public class CaS10EndToEndTests
{
    private sealed class FixedReauthGate : ILocalGrantReauthGate
    {
        public int Calls { get; private set; }
        public string? LastPurpose { get; private set; }

        public Task<DateTimeOffset> ReauthenticateAsync(string purpose, CancellationToken ct = default)
        {
            Calls++;
            LastPurpose = purpose;
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(DateTimeOffset.UtcNow);
        }
    }

    private sealed class FixedApprovalGate : IApprovalLocalGate
    {
        public int Calls { get; private set; }

        public Task<DateTimeOffset> AuthenticateAsync(
            string requestId,
            long expectedRevision,
            string decision,
            CancellationToken ct = default)
        {
            Calls++;
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(DateTimeOffset.UtcNow);
        }
    }

    private sealed class Harness : IAsyncDisposable
    {
        private Harness(
            CaTempDirectory dir,
            MockCaTlsServer server,
            CaTrustBundle trust,
            DeviceIdentityStore store,
            ISecretProtector protector,
            CaDeviceIdentity identity,
            CaClientOptions options,
            CaCredentialProvider provider,
            AgentService agent,
            LocalGrantStore? grantStore,
            LocalGrantService? grants,
            FixedReauthGate? reauthGate,
            AppSettings settings,
            List<string> diagnostics)
        {
            Dir = dir;
            Server = server;
            Trust = trust;
            Store = store;
            Protector = protector;
            Identity = identity;
            Options = options;
            Provider = provider;
            Agent = agent;
            GrantStore = grantStore;
            Grants = grants;
            ReauthGate = reauthGate;
            Settings = settings;
            Diagnostics = diagnostics;
        }

        public CaTempDirectory Dir { get; }
        public MockCaTlsServer Server { get; }
        public CaTrustBundle Trust { get; }
        public DeviceIdentityStore Store { get; }
        public ISecretProtector Protector { get; }
        public CaDeviceIdentity Identity { get; }
        public CaClientOptions Options { get; }
        public CaCredentialProvider Provider { get; }
        public AgentService Agent { get; }
        public LocalGrantStore? GrantStore { get; }
        public LocalGrantService? Grants { get; }
        public FixedReauthGate? ReauthGate { get; }
        public AppSettings Settings { get; }
        public List<string> Diagnostics { get; }
        public string ExpectedProcessIdentity { get; } =
            @"C:\Program Files\Microsoft VS Code\code.exe|4241|2";

        public AgentClient SshClient { get; } = new()
        {
            Pid = 4242,
            Chain =
            [
                new ProcessNode(4242, "ssh.exe", @"C:\Windows\System32\OpenSSH\ssh.exe", 3,
                    "ssh.exe alice@prod-db-01"),
                new ProcessNode(4241, "code.exe", @"C:\Program Files\Microsoft VS Code\code.exe", 2, "code"),
            ],
        };

        public CaClient CreateClient(CaDeviceIdentity identity) =>
            new(Options.WithClientCertificate(identity.CreateClientCertificate()));

        public static async Task<Harness> CreateAsync(
            Action<MockCaTlsServer>? configureServer = null,
            bool autoSign = false,
            TimeSpan? pollTimeout = null)
        {
            TestEnv.ResetAppData();
            var dir = new CaTempDirectory();
            var server = await MockCaTlsServer.StartAsync(dir);
            configureServer?.Invoke(server);
            var protector = OperatingSystem.IsWindows()
                ? (ISecretProtector)new DpapiSecretProtector()
                : new TestSecretProtector();
            var store = new DeviceIdentityStore(Path.Combine(dir.Path, "data"), protector);
            var pem = server.RootPem;
            var trust = CaTrustBundle.FromPem(
                pem, Convert.ToHexString(SHA256.HashData(pem)).ToLowerInvariant());
            var options = new CaClientOptions
            {
                BaseUri = new Uri(server.BaseUrl),
                Trust = trust,
                MaxRetries = 0,
            };
            CaDeviceIdentity identity;
            using (var enrollmentClient = new CaClient(new CaClientOptions
                   {
                       BaseUri = new Uri(server.EnrollmentBaseUrl),
                       Trust = trust,
                       MaxRetries = 0,
                   }))
            {
                identity = await new CaEnrollmentService(enrollmentClient, store).EnrollAsync(
                    CaTestData.Spec(),
                    new CaEnrollmentToken(server.EnrollmentToken, null, null),
                    TestContext.Current.CancellationToken);
            }

            LocalGrantStore? grantStore = null;
            LocalGrantService? grants = null;
            FixedReauthGate? reauthGate = null;
            if (autoSign)
            {
                grantStore = new LocalGrantStore(
                    Path.Combine(dir.Path, "grants"), protector);
                reauthGate = new FixedReauthGate();
                grants = new LocalGrantService(grantStore, () => store.LoadIdentity(), reauthGate)
                {
                    TtlMinutes = 15,
                };
                await grants.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
            }

            var diagnostics = new List<string>();
            var provider = new CaCredentialProvider(
                store,
                CaTestData.Profile(),
                CaTestData.Targets(),
                id => new CaClient(options.WithClientCertificate(id.CreateClientCertificate())),
                contextResolver: _ => CaTestData.DirectSsh(),
                diagnostics: diagnostics.Add,
                pollTimeout: pollTimeout ?? TimeSpan.FromSeconds(15),
                localGrants: grants,
                auditProtector: protector);
            var settings = new AppSettings { PromptMode = PromptMode.Always, ApprovalTimeoutSeconds = 15 };
            var agent = new AgentService(provider, () => settings, new AuditLog());
            return new Harness(
                dir, server, trust, store, protector, identity, options, provider, agent,
                grantStore, grants, reauthGate, settings, diagnostics);
        }

        public async Task<byte[]?> SignAsync(PublicKeyEntry entry, byte[] data)
        {
            try
            {
                return await Agent.SignAsync(
                    SshClient,
                    new SignRequest
                    {
                        KeyBlob = Convert.FromBase64String(entry.BlobBase64),
                        Data = data,
                        Kind = SignKind.SshAuth,
                    },
                    TestContext.Current.CancellationToken);
            }
            catch (DllNotFoundException)
            {
                Assert.False(OperatingSystem.IsWindows());
                return Provider.Sign(entry.CipherId, data, 0);
            }
        }

        public JsonNode LastCertificateRequest()
        {
            var body = Server.Requests.Last(r =>
                r.Method == "POST" && r.PathAndQuery == "/v1/certificates").Body;
            return JsonNode.Parse(body)!;
        }

        public async ValueTask DisposeAsync()
        {
            Provider.Dispose();
            Grants?.Dispose();
            Trust.Dispose();
            await Server.DisposeAsync();
            Dir.Dispose();
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, CancellationToken ct)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (!condition())
        {
            if (DateTimeOffset.UtcNow >= deadline)
            {
                throw new TimeoutException("condition was not met before the timeout");
            }
            await Task.Delay(25, ct);
        }
    }

    private static CaDeviceIdentity WithClientType(CaDeviceIdentity source, string clientType) => new()
    {
        DeviceUuid = source.DeviceUuid,
        Hostname = source.Hostname,
        Platform = source.Platform,
        ClientType = clientType,
        SubjectUuid = source.SubjectUuid,
        SubjectAccount = source.SubjectAccount,
        ApprovalCapable = source.ApprovalCapable,
        DeviceToken = source.DeviceToken,
        TokenExpiresAt = source.TokenExpiresAt,
        RegisteredAt = source.RegisteredAt,
        CaChainPem = source.CaChainPem,
        Pfx = source.Pfx.ToArray(),
    };

    private static void AssertClientAuditHasNoApprovalOrGrantEvents(Harness harness)
    {
        foreach (var batch in harness.Server.AuditBatches)
        {
            AuditSchema.ValidateBatch(batch);
        }
        var eventIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var batchIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var batch in harness.Server.AuditBatches)
        {
            Assert.True(batchIds.Add(batch.BatchId), "client audit batch IDs must be unique: " + batch.BatchId);
        }
        var events = harness.Server.AuditBatches.SelectMany(b => b.Events).ToList();
        foreach (var e in events)
        {
            AuditSchema.ValidateEvent(e);
            AuditGolden.AssertClientEventFields(e);
            Assert.True(eventIds.Add(e.EventId), "client audit event IDs must be unique");
            Assert.False(e.EventType.StartsWith("APPROVAL_", StringComparison.Ordinal),
                "clients must never emit approval/grant audit events: " + e.EventType);
            Assert.Null(e.ApproverUuid);
            Assert.Null(e.ApprovalMethod);
            Assert.Null(e.ApprovedAt);
            Assert.Null(e.GrantId);
            Assert.Null(e.GrantType);
            Assert.Null(e.LocalGrantStatus);
            Assert.Null(e.AutoSign);
            Assert.Null(e.ApprovalAssertionVerified);
            Assert.Null(e.ApprovalAuthenticatedAt);
            var wire = JsonSerializer.Serialize(e, CaAuditJson.Options);
            Assert.DoesNotContain("Grant_ID", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Grant_Type", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Local_Grant_Status", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Auto_Sign", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("LOCAL_GRANT", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("AUTO_SIGN", wire, StringComparison.Ordinal);
        }
        foreach (var raw in harness.Server.AuditRawBatches)
        {
            foreach (var forbidden in new[]
                     {
                         "APPROVAL_", "Grant_ID", "Grant_Type", "Local_Grant_Status", "Auto_Sign",
                         "Approval_Method", "LOCAL_GRANT", "AUTO_SIGN",
                     })
            {
                Assert.DoesNotContain(forbidden, raw, StringComparison.Ordinal);
            }
        }
        Assert.Empty(harness.Server.AuditVerificationErrors);
    }

    private static void AssertNoSecretMaterial(Harness harness, IEnumerable<string>? extraMarkers = null)
    {
        var roots = new List<string> { Path.Combine(harness.Dir.Path, "data") };
        if (harness.GrantStore is not null)
        {
            roots.Add(harness.GrantStore.DirectoryPath);
        }
        roots.Add(AppPaths.Root);
        var markers = new List<string>
        {
            "BEGIN OPENSSH PRIVATE KEY",
            "BEGIN PRIVATE KEY",
            "BEGIN ENCRYPTED PRIVATE KEY",
            harness.Identity.DeviceToken,
        };
        if (extraMarkers is not null)
        {
            markers.AddRange(extraMarkers.Where(m => !string.IsNullOrEmpty(m)));
        }
        foreach (var root in roots.Where(Directory.Exists))
        {
            foreach (var marker in markers)
            {
                Assert.False(CaFileScan.DirectoryContainsText(root, marker),
                    $"secret marker found under {root}");
            }
        }
        foreach (var line in harness.Diagnostics)
        {
            Assert.DoesNotContain(harness.Identity.DeviceToken, line, StringComparison.Ordinal);
            Assert.DoesNotContain("PRIVATE KEY", line, StringComparison.Ordinal);
        }
        if (extraMarkers is not null)
        {
            foreach (var line in harness.Diagnostics)
            {
                foreach (var marker in extraMarkers.Where(m => !string.IsNullOrEmpty(m)))
                {
                    Assert.DoesNotContain(marker, line, StringComparison.Ordinal);
                }
            }
        }
        foreach (var body in harness.Server.AuditRawBatches)
        {
            Assert.DoesNotContain(harness.Identity.DeviceToken, body, StringComparison.Ordinal);
            Assert.DoesNotContain("PRIVATE KEY", body, StringComparison.Ordinal);
        }
        var log = Path.Combine(AppPaths.Root, "app.log");
        if (File.Exists(log))
        {
            var text = File.ReadAllText(log);
            Assert.DoesNotContain(harness.Identity.DeviceToken, text, StringComparison.Ordinal);
            Assert.DoesNotContain("PRIVATE KEY", text, StringComparison.Ordinal);
        }
    }

    private static CaApprovalService CreateApprovalService(
        Harness harness,
        MockApproverIdp idp,
        FixedApprovalGate gate,
        Func<CaDeviceIdentity?>? identityLoader = null) =>
        new(
            identityLoader ?? (() => harness.Identity),
            CaTestData.Profile(),
            harness.CreateClient,
            idp,
            gate,
            diagnostics: _ => { });

    [Fact]
    public async Task ApprovalInboxApproveIssuesCertificateInstallsItAndAgentSigns()
    {
        await using var harness = await Harness.CreateAsync(server =>
            server.RequireApprovalForCertificates = true);
        using var idp = new MockApproverIdp();
        harness.Server.ApproverIdp = idp;
        var gate = new FixedApprovalGate();
        var approvals = CreateApprovalService(harness, idp, gate);
        var ct = TestContext.Current.CancellationToken;

        var issuance = harness.Agent.ListAsync(harness.SshClient, ct);
        await WaitUntilAsync(() => harness.Server.Requests.Any(r =>
            r.Method == "POST" && r.PathAndQuery == "/v1/certificates"), ct);

        var snapshot = await approvals.RefreshAsync(ct);
        var pending = Assert.Single(snapshot.Items);
        Assert.Equal(harness.Server.ApprovalRequestId, pending.RequestId);
        Assert.Equal(2, snapshot.PollAfterSeconds);
        var routing = CaApprovalRouting.Describe(
            pending, harness.Identity.DeviceUuid, approvals.ServerAlignedNow);
        Assert.True(routing.HasDesignatedApproverDevice);
        Assert.True(routing.DesignatedDeviceIsLocal);
        Assert.Equal(harness.Identity.DeviceUuid, routing.ApproverDeviceUuid);

        var detail = await approvals.GetDetailAsync(pending.RequestId, ct);
        Assert.Equal(pending.Revision, detail.Revision);
        var decision = await approvals.DecideAsync(
            pending.RequestId,
            pending.Revision,
            CaApprovalDecisions.Approve,
            "approved by E2E",
            ct);
        Assert.Equal("APPROVED", decision.Status);
        Assert.True(harness.Server.ApprovalDecided);
        Assert.True(harness.Server.ApprovalSignatureValid);
        Assert.Empty(harness.Server.ApprovalErrors);
        Assert.Equal(1, gate.Calls);
        Assert.True(idp.IssuedCount >= 1);

        var identities = await issuance;
        var agentIdentity = Assert.Single(identities);
        var entry = Assert.Single(harness.Provider.PublicKeys);
        Assert.Equal(entry.Blob, agentIdentity.Blob);
        Assert.EndsWith("-cert-v01@openssh.com", entry.KeyType);
        Assert.Equal(CaRunPhase.Issued, harness.Provider.Status.Phase);
        var certificate = OpenSshCertificate.Parse($"{entry.KeyType} {entry.BlobBase64}");
        Assert.Equal(["deploy"], certificate.Principals);
        Assert.DoesNotContain(harness.Identity.DeviceUuid, certificate.KeyId,
            StringComparison.OrdinalIgnoreCase);

        var data = RandomNumberGenerator.GetBytes(64);
        var signature = await harness.SignAsync(entry, data);
        Assert.NotNull(signature);
        Assert.True(SshKeyUtil.Verify(certificate.KeyBlob, signature!, data));

        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), ct);
        var clientEvents = harness.Server.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Equal(
            [CaAuditEventTypes.RequestReceived, CaAuditEventTypes.CertificateIssued],
            clientEvents.Select(e => e.EventType));
        AssertClientAuditHasNoApprovalOrGrantEvents(harness);

        Assert.Empty(harness.Server.CaAuditErrors);
        var caGrant = Assert.Single(harness.Server.CaAuditEvents,
            e => e.EventType == CaAuditEventTypes.ApprovalGranted);
        Assert.Equal("WINDOWS_HELLO", caGrant.ApprovalMethod);
        Assert.True(caGrant.ApprovalAssertionVerified);
        Assert.NotNull(caGrant.ApprovalAuthenticatedAt);
        Assert.Null(caGrant.AutoSign);
        Assert.Null(caGrant.GrantId);
        foreach (var e in harness.Server.CaAuditEvents)
        {
            AuditSchema.ValidateEvent(e);
        }
        AssertNoSecretMaterial(harness, idp.IssuedTokens);
    }

    [Fact]
    public async Task ApprovalDenyReturnsDeniedWithoutCertificate()
    {
        await using var harness = await Harness.CreateAsync(server =>
            server.RequireApprovalForCertificates = true);
        using var idp = new MockApproverIdp();
        harness.Server.ApproverIdp = idp;
        var gate = new FixedApprovalGate();
        var approvals = CreateApprovalService(harness, idp, gate);
        var ct = TestContext.Current.CancellationToken;

        var issuance = harness.Agent.ListAsync(harness.SshClient, ct);
        await WaitUntilAsync(() => harness.Server.Requests.Any(r =>
            r.Method == "POST" && r.PathAndQuery == "/v1/certificates"), ct);
        var pending = Assert.Single((await approvals.RefreshAsync(ct)).Items);
        var response = await approvals.DecideAsync(
            pending.RequestId, pending.Revision, CaApprovalDecisions.Deny, "not needed", ct);
        Assert.Equal("DENIED", response.Status);

        var identities = await issuance;
        Assert.Empty(identities);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(CaRunPhase.Denied, harness.Provider.Status.Phase);

        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), ct);
        var events = harness.Server.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Equal(
            [CaAuditEventTypes.RequestReceived, CaAuditEventTypes.IssuanceFailed],
            events.Select(e => e.EventType));
        Assert.Contains("denied", events[1].DecisionReason ?? "", StringComparison.OrdinalIgnoreCase);
        AssertClientAuditHasNoApprovalOrGrantEvents(harness);

        Assert.Empty(harness.Server.CaAuditErrors);
        var caDenied = Assert.Single(harness.Server.CaAuditEvents,
            e => e.EventType == CaAuditEventTypes.ApprovalDenied);
        Assert.Equal("not needed", caDenied.DecisionReason);
        Assert.Equal("WINDOWS_HELLO", caDenied.ApprovalMethod);
        foreach (var e in harness.Server.CaAuditEvents)
        {
            AuditSchema.ValidateEvent(e);
        }
        AssertNoSecretMaterial(harness, idp.IssuedTokens);
    }

    [Fact]
    public async Task ApprovalTimeoutFailsClosedWithoutCertificate()
    {
        await using var harness = await Harness.CreateAsync(
            server => server.RequireApprovalForCertificates = true,
            pollTimeout: TimeSpan.FromMilliseconds(1500));
        var ct = TestContext.Current.CancellationToken;

        var identities = await harness.Agent.ListAsync(harness.SshClient, ct).WaitAsync(
            TimeSpan.FromSeconds(10), ct);

        Assert.Empty(identities);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.NotNull(harness.Provider.LastError);
        Assert.True(
            harness.Provider.LastError!.Contains("超时", StringComparison.Ordinal) ||
            harness.Provider.LastError.Contains("timed out", StringComparison.OrdinalIgnoreCase),
            harness.Provider.LastError);
        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), ct);
        var events = harness.Server.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Equal(
            [CaAuditEventTypes.RequestReceived, CaAuditEventTypes.IssuanceFailed],
            events.Select(e => e.EventType));
        Assert.Contains("timed out", events[1].DecisionReason ?? "", StringComparison.OrdinalIgnoreCase);
        AssertClientAuditHasNoApprovalOrGrantEvents(harness);
        AssertNoSecretMaterial(harness);
    }

    [Fact]
    public async Task ApprovalConflicts409RefreshAndNeverIssueADuplicateDecision()
    {
        await using var harness = await Harness.CreateAsync(server =>
            server.RequireApprovalForCertificates = true);
        using var idp = new MockApproverIdp();
        harness.Server.ApproverIdp = idp;
        var gate = new FixedApprovalGate();
        var approvals = CreateApprovalService(harness, idp, gate);
        var ct = TestContext.Current.CancellationToken;

        var issuance = harness.Agent.ListAsync(harness.SshClient, ct);
        await WaitUntilAsync(() => harness.Server.Requests.Any(r =>
            r.Method == "POST" && r.PathAndQuery == "/v1/certificates"), ct);
        var pending = Assert.Single((await approvals.RefreshAsync(ct)).Items);

        var stale = await Assert.ThrowsAsync<CaApprovalConflictException>(() =>
            approvals.DecideAsync(
                pending.RequestId, pending.Revision + 1, CaApprovalDecisions.Approve, null, ct));
        Assert.False(stale.AlreadyDecided);
        Assert.Contains("409", CaApprovalErrors.Describe(stale), StringComparison.Ordinal);
        var afterStale = Assert.Single((await approvals.RefreshAsync(ct)).Items);
        Assert.Equal(pending.Revision, afterStale.Revision);

        var approved = await approvals.DecideAsync(
            afterStale.RequestId, afterStale.Revision, CaApprovalDecisions.Approve, null, ct);
        Assert.Equal("APPROVED", approved.Status);
        var duplicate = await Assert.ThrowsAsync<CaApprovalConflictException>(() =>
            approvals.DecideAsync(
                afterStale.RequestId, afterStale.Revision, CaApprovalDecisions.Approve, null, ct));
        Assert.True(duplicate.AlreadyDecided);
        Assert.Contains("409", CaApprovalErrors.Describe(duplicate), StringComparison.Ordinal);

        var identities = await issuance;
        Assert.Single(identities);
        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), ct);
        AssertClientAuditHasNoApprovalOrGrantEvents(harness);
        Assert.Equal(1, harness.Server.CaAuditEvents.Count(e =>
            e.EventType == CaAuditEventTypes.ApprovalGranted));
        AssertNoSecretMaterial(harness, idp.IssuedTokens);
    }

    [Fact]
    public async Task RoutingAndFifteenSecondApprovalFallbackGateDecisions()
    {
        var otherDevice = Guid.NewGuid().ToString("D");
        await using var harness = await Harness.CreateAsync(server =>
        {
            server.UseDesignatedApproverDevice = true;
            server.DesignatedApproverDeviceUuid = otherDevice;
            server.ApprovalFallbackAt = DateTimeOffset.UtcNow.AddSeconds(15);
            server.EnforceRoutingFallback = true;
        });
        using var idp = new MockApproverIdp();
        harness.Server.ApproverIdp = idp;
        var gate = new FixedApprovalGate();
        var approvals = CreateApprovalService(harness, idp, gate);
        var ct = TestContext.Current.CancellationToken;

        var pending = Assert.Single((await approvals.RefreshAsync(ct)).Items);
        var routing = CaApprovalRouting.Describe(
            pending, harness.Identity.DeviceUuid, approvals.ServerAlignedNow);
        Assert.True(routing.HasDesignatedApproverDevice);
        Assert.False(routing.DesignatedDeviceIsLocal);
        Assert.Equal(otherDevice, routing.ApproverDeviceUuid);
        Assert.Equal(CaApprovalFallbackPhase.Waiting, routing.FallbackPhase);
        Assert.InRange(routing.FallbackRemainingSeconds, 1, 15);
        Assert.Contains(otherDevice, routing.ApproverDeviceText);
        Assert.DoesNotContain("广播", routing.FallbackText);
        Assert.DoesNotContain("broadcast", routing.FallbackText, StringComparison.OrdinalIgnoreCase);

        var denied = await Assert.ThrowsAsync<CaApprovalAuthorizationException>(() =>
            approvals.DecideAsync(
                pending.RequestId, pending.Revision, CaApprovalDecisions.Approve, null, ct));
        Assert.True(denied.Forbidden);
        Assert.Equal("APPROVAL_ROUTING_DENIED", denied.Code);
        var copy = CaApprovalErrors.Describe(denied);
        Assert.True(copy.Contains("路由", StringComparison.Ordinal) ||
                    copy.Contains("routing", StringComparison.OrdinalIgnoreCase), copy);
        var caRouting = Assert.Single(harness.Server.CaAuditEvents,
            e => e.EventType == CaAuditEventTypes.ApprovalRoutingDenied);
        Assert.Equal("APPROVAL_FALLBACK_NOT_OPEN", caRouting.RoutingDenialReason);
        Assert.Null(caRouting.ApprovedAt);
        Assert.Null(caRouting.DecisionReason);
        Assert.Empty(harness.Server.CaAuditErrors);
        foreach (var e in harness.Server.CaAuditEvents)
        {
            AuditSchema.ValidateEvent(e);
        }
        Assert.Empty(harness.Server.AuditBatches);

        harness.Server.ApprovalFallbackAt = DateTimeOffset.UtcNow.AddSeconds(-1);
        var openPending = Assert.Single((await approvals.RefreshAsync(ct)).Items);
        var openRouting = CaApprovalRouting.Describe(
            openPending, harness.Identity.DeviceUuid, approvals.ServerAlignedNow);
        Assert.Equal(CaApprovalFallbackPhase.Open, openRouting.FallbackPhase);
        Assert.True(openRouting.IsFallbackOpen);
        var approved = await approvals.DecideAsync(
            openPending.RequestId, openPending.Revision, CaApprovalDecisions.Approve, null, ct);
        Assert.Equal("APPROVED", approved.Status);
        Assert.Equal(2, gate.Calls);
        AssertNoSecretMaterial(harness, idp.IssuedTokens);
    }

    [Fact]
    public async Task SingleDeviceServerRejections403And409AndNonGuiDenial()
    {
        await using (var harness = await Harness.CreateAsync())
        {
            using var idp = new MockApproverIdp();
            harness.Server.ApproverIdp = idp;
            var gate = new FixedApprovalGate();
            var approvals = CreateApprovalService(harness, idp, gate);
            var ct = TestContext.Current.CancellationToken;
            var pending = Assert.Single((await approvals.RefreshAsync(ct)).Items);

            harness.Server.DecisionProblemOverride = (
                403, "SINGLE_DEVICE_APPROVER_DENIED", "Single-Device Mode allows exactly one approver");
            var forbidden = await Assert.ThrowsAsync<CaApprovalAuthorizationException>(() =>
                approvals.DecideAsync(
                    pending.RequestId, pending.Revision, CaApprovalDecisions.Approve, null, ct));
            var forbiddenCopy = CaApprovalErrors.Describe(forbidden);
            Assert.Contains("Single-Device Mode", forbiddenCopy);
            Assert.Contains("403", forbiddenCopy);
            var decisionBody = JsonNode.Parse(harness.Server.Requests.Last(r =>
                r.Method == "POST" && r.PathAndQuery.EndsWith("/decision", StringComparison.Ordinal)).Body)!;
            Assert.Null(decisionBody["required_approvals"]);
            Assert.Null(decisionBody["single_device_mode"]);
            Assert.Equal("WINDOWS_HELLO", decisionBody["approver"]!["auth_method"]!.GetValue<string>());
            Assert.DoesNotContain("LOCAL_GRANT", decisionBody.ToJsonString(), StringComparison.Ordinal);

            harness.Server.DecisionProblemOverride = (
                409, "SINGLE_DEVICE_APPROVER_CONFLICT", "Single-Device Mode allows exactly one approver");
            var conflict = await Assert.ThrowsAsync<CaApprovalConflictException>(() =>
                approvals.DecideAsync(
                    pending.RequestId, pending.Revision, CaApprovalDecisions.Approve, null, ct));
            var conflictCopy = CaApprovalErrors.Describe(conflict);
            Assert.Contains("Single-Device Mode", conflictCopy);
            Assert.Contains("409", conflictCopy);

            harness.Server.DecisionProblemOverride = null;
            var retried = Assert.Single((await approvals.RefreshAsync(ct)).Items);
            var approved = await approvals.DecideAsync(
                retried.RequestId, retried.Revision, CaApprovalDecisions.Approve, null, ct);
            Assert.Equal("APPROVED", approved.Status);

            var nonGuiIdentity = WithClientType(harness.Identity, "LINUX_HEADLESS");
            var nonGui = CreateApprovalService(
                harness, idp, new FixedApprovalGate(), () => nonGuiIdentity);
            var before = harness.Server.Requests.Count;
            var nonGuiError = await Assert.ThrowsAsync<CaApprovalCapabilityException>(() =>
                nonGui.RefreshAsync(ct));
            Assert.True(nonGuiError.NonGui);
            Assert.Contains("GUI Client", CaApprovalErrors.Describe(nonGuiError));
            await Assert.ThrowsAsync<CaApprovalCapabilityException>(() =>
                nonGui.DecideAsync(
                    pending.RequestId, pending.Revision, CaApprovalDecisions.Approve, null, ct));
            Assert.Equal(before, harness.Server.Requests.Count);
        }

        await using (var notCapable = await Harness.CreateAsync(server =>
                     server.EnrollApprovalCapable = false))
        {
            using var idp = new MockApproverIdp();
            notCapable.Server.ApproverIdp = idp;
            var approvals = CreateApprovalService(notCapable, idp, new FixedApprovalGate());
            var ct = TestContext.Current.CancellationToken;
            var error = await Assert.ThrowsAsync<CaApprovalCapabilityException>(() =>
                approvals.RefreshAsync(ct));
            Assert.False(error.NonGui);
            Assert.Contains("approval_capable", CaApprovalErrors.Describe(error));
            Assert.DoesNotContain(notCapable.Server.Requests, r =>
                r.PathAndQuery.StartsWith("/v1/approvals/", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task LocalGrantAutoSignHitsMissesClearsOnLockAndRequiresReauth()
    {
        await using var harness = await Harness.CreateAsync(autoSign: true);
        var ct = TestContext.Current.CancellationToken;
        Assert.True(harness.Grants!.AutoSignEnabled);
        Assert.False(harness.Grants.RequiresReauth);

        var identities = await harness.Agent.ListAsync(harness.SshClient, ct);
        Assert.Single(identities);
        var entry1 = Assert.Single(harness.Provider.PublicKeys);
        var requestJson1 = harness.LastCertificateRequest();
        var grant1 = JsonSerializer.Deserialize<CaLocalGrant>(
            requestJson1["local_grant"]!.ToJsonString(), CaJson.Options)!;
        AuditSchema.ValidateLocalGrant(grant1, CaJson.Options);
        Assert.Equal(harness.Identity.DeviceUuid, grant1.DeviceUuid);
        Assert.Equal(harness.ExpectedProcessIdentity, grant1.ProcessIdentity);
        Assert.Equal(CaTestData.TargetUuid, grant1.TargetUuid);
        Assert.Equal("deploy", grant1.Principal);
        Assert.Equal(15, (grant1.ExpiresAt - grant1.IssuedAt).TotalMinutes);

        Assert.Empty(harness.Server.CaAuditErrors);
        var caAuto1 = Assert.Single(harness.Server.CaAuditEvents,
            e => e.EventType == CaAuditEventTypes.ApprovalGranted && e.AutoSign == true);
        Assert.Equal(grant1.GrantId, caAuto1.GrantId);
        Assert.Equal("LOCAL_GRANT", caAuto1.GrantType);
        Assert.Equal("VERIFIED", caAuto1.LocalGrantStatus);
        Assert.Equal("LOCAL_GRANT", caAuto1.ApprovalMethod);
        Assert.Equal(harness.Identity.DeviceUuid, caAuto1.ApproverDeviceUuid);
        Assert.Equal(CaTestData.SubjectUuid, caAuto1.ApproverUuid);
        Assert.Null(caAuto1.ApprovalAssertionVerified);
        Assert.Null(caAuto1.ApprovalAuthenticatedAt);
        AuditSchema.ValidateEvent(caAuto1);

        var scope = new LocalGrantScope(
            grant1.DeviceUuid,
            grant1.ProcessIdentity,
            grant1.TargetUuid,
            grant1.Principal,
            grant1.PublicKeyFingerprintSha256);
        var hit = harness.Grants.TryGetOrCreateAutoSignGrant(scope);
        Assert.NotNull(hit);
        Assert.Equal(grant1.GrantId, hit!.GrantId);
        Assert.Null(harness.GrantStore!.TryGet(scope with
        {
            ProcessIdentity = @"C:\Windows\System32\cmd.exe|7|2",
        }));
        var miss = harness.Grants.TryGetOrCreateAutoSignGrant(scope with
        {
            ProcessIdentity = @"C:\Windows\System32\cmd.exe|7|2",
        });
        Assert.NotNull(miss);
        Assert.NotEqual(grant1.GrantId, miss!.GrantId);

        // A fresh ephemeral key has a new fingerprint, so an old grant is never reused for it.
        harness.Provider.Broker.Destroy(entry1.CipherId);
        await harness.Agent.ListAsync(harness.SshClient, ct);
        var entry2 = Assert.Single(harness.Provider.PublicKeys);
        var requestJson2 = harness.LastCertificateRequest();
        var grant2 = JsonSerializer.Deserialize<CaLocalGrant>(
            requestJson2["local_grant"]!.ToJsonString(), CaJson.Options)!;
        Assert.NotEqual(grant1.GrantId, grant2.GrantId);
        Assert.NotEqual(grant1.PublicKeyFingerprintSha256, grant2.PublicKeyFingerprintSha256);
        Assert.Equal(2, harness.Server.CaAuditEvents.Count(e =>
            e.EventType == CaAuditEventTypes.ApprovalGranted && e.AutoSign == true));

        // Lock/screen-lock clears the protected grant file and disables auto-sign until re-auth.
        harness.Provider.Lock();
        harness.Grants.OnLocked();
        Assert.Equal(0, harness.Grants.ActiveGrantCount);
        Assert.False(File.Exists(harness.GrantStore.FilePath));
        Assert.True(harness.Grants.RequiresReauth);
        Assert.Null(harness.Grants.TryGetOrCreateAutoSignGrant(scope));

        harness.Provider.Unlock();
        harness.Grants.OnUnlocked();
        Assert.True(harness.Grants.RequiresReauth);
        var requestsBeforeNoGrant = harness.Server.Requests.Count(r =>
            r.Method == "POST" && r.PathAndQuery == "/v1/certificates");
        await harness.Agent.ListAsync(harness.SshClient, ct);
        Assert.Equal(requestsBeforeNoGrant + 1, harness.Server.Requests.Count(r =>
            r.Method == "POST" && r.PathAndQuery == "/v1/certificates"));
        Assert.Null(harness.LastCertificateRequest()["local_grant"]);
        Assert.Equal(2, harness.Server.CaAuditEvents.Count(e =>
            e.EventType == CaAuditEventTypes.ApprovalGranted && e.AutoSign == true));

        await harness.Grants.ReauthenticateAsync(LocalGrantReauthPurposes.Unlock, ct);
        Assert.False(harness.Grants.RequiresReauth);
        harness.Provider.Broker.Destroy(Assert.Single(harness.Provider.PublicKeys).CipherId);
        await harness.Agent.ListAsync(harness.SshClient, ct);
        var requestJson3 = harness.LastCertificateRequest();
        Assert.NotNull(requestJson3["local_grant"]);
        var grant3 = JsonSerializer.Deserialize<CaLocalGrant>(
            requestJson3["local_grant"]!.ToJsonString(), CaJson.Options)!;
        Assert.NotEqual(grant1.GrantId, grant3.GrantId);
        Assert.Equal(3, harness.Server.CaAuditEvents.Count(e =>
            e.EventType == CaAuditEventTypes.ApprovalGranted && e.AutoSign == true));
        Assert.Empty(harness.Server.CaAuditErrors);
        foreach (var e in harness.Server.CaAuditEvents)
        {
            AuditSchema.ValidateEvent(e);
        }

        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), ct);
        AssertClientAuditHasNoApprovalOrGrantEvents(harness);
        Assert.Equal(4, harness.Server.AuditBatches.SelectMany(b => b.Events)
            .Count(e => e.EventType == CaAuditEventTypes.CertificateIssued));
        AssertNoSecretMaterial(harness);
        Assert.False(CaFileScan.DirectoryContainsText(
            harness.GrantStore.DirectoryPath, grant1.GrantId));
        Assert.False(CaFileScan.DirectoryContainsText(
            harness.GrantStore.DirectoryPath, grant1.ProcessIdentity));
    }

    [Fact]
    public async Task LocalGrantRejectedByCaWritesRejectedStatusAndInstallsNothing()
    {
        await using var harness = await Harness.CreateAsync(autoSign: true);
        harness.Server.LocalGrantRejectionReason = "GRANT_POLICY_REJECTED";
        harness.Server.RejectLocalGrantOnce = true;
        var ct = TestContext.Current.CancellationToken;

        var identities = await harness.Agent.ListAsync(harness.SshClient, ct);

        Assert.Empty(identities);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(CaRunPhase.Failed, harness.Provider.Status.Phase);
        Assert.Contains("LOCAL_GRANT_REJECTED", harness.Provider.LastError ?? "");
        Assert.NotNull(harness.LastCertificateRequest()["local_grant"]);
        Assert.Empty(harness.Server.CaAuditErrors);
        var rejected = Assert.Single(harness.Server.CaAuditEvents,
            e => e.LocalGrantStatus is not null && e.LocalGrantStatus.StartsWith("REJECTED:", StringComparison.Ordinal));
        Assert.Equal("REJECTED:GRANT_POLICY_REJECTED", rejected.LocalGrantStatus);
        Assert.Equal(CaAuditEventTypes.IssuanceFailed, rejected.EventType);
        Assert.Equal("LOCAL_GRANT", rejected.GrantType);
        Assert.NotNull(rejected.GrantId);
        Assert.Null(rejected.AutoSign);
        AuditSchema.ValidateEvent(rejected);
        Assert.Equal("LOCAL_GRANT", rejected.GrantType);

        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Empty(harness.Server.AuditBatches);
        AssertNoSecretMaterial(harness);
    }

    [Fact]
    public async Task DeviceLifecycleStatusEventsAndSixtyThirtyDayPromptsOverRealMtls()
    {
        var now = DateTimeOffset.UtcNow;
        await using var harness = await Harness.CreateAsync(server =>
        {
            server.DeviceApprovalCapable = true;
            server.DeviceCreatedAt = now.AddDays(-100);
            server.LastSeenAt = null;
            server.LastApprovalAt = null;
            server.ApprovalIdleRevokeAfterSeconds = 60L * 24 * 3600;
            server.HeartbeatIdleRevokeAfterSeconds = 30L * 24 * 3600;
            server.DeviceRevision = 1;
        });
        var lifecycle = new CaDeviceLifecycleService(
            () => harness.Identity,
            harness.CreateClient,
            TimeProvider.System,
            _ => { });
        var ct = TestContext.Current.CancellationToken;

        var status = await lifecycle.RefreshStatusAsync(ct);
        AuditSchema.ValidateDeviceStatus(status);
        Assert.True(status.ApprovalCapable);
        Assert.Null(status.LastSeenAt);
        Assert.Null(status.LastApprovalAt);
        Assert.Equal(60L * 24 * 3600, status.ApprovalIdleRevokeAfterSeconds);
        Assert.Equal(30L * 24 * 3600, status.HeartbeatIdleRevokeAfterSeconds);
        var assessment = lifecycle.Assessment!;
        Assert.Equal(CaIdlePromptLevel.Expired, assessment.ApprovalIdle.Level);
        Assert.Equal(CaIdlePromptLevel.Expired, assessment.ActivityIdle.Level);
        Assert.True(assessment.ApprovalIdle.UsedCreatedAtFallback);
        Assert.True(assessment.ActivityIdle.UsedCreatedAtFallback);
        Assert.True(assessment.ReassignApprovalDevice);
        var prompt = CaDeviceLifecycleCopy.Prompt(assessment, status);
        Assert.Contains("60", prompt);
        Assert.Contains("30", prompt);
        Assert.True(prompt.Contains("重新指定审批设备", StringComparison.Ordinal) ||
                    prompt.Contains("re-designate", StringComparison.OrdinalIgnoreCase), prompt);

        harness.Server.LastApprovalAt = now.AddDays(-55);
        harness.Server.LastSeenAt = now.AddDays(-25);
        harness.Server.DeviceRevision = 2;
        var approachingStatus = await lifecycle.RefreshStatusAsync(ct);
        var approaching = lifecycle.Assessment!;
        Assert.Equal(CaIdlePromptLevel.Approaching, approaching.ApprovalIdle.Level);
        Assert.Equal(CaIdlePromptLevel.Approaching, approaching.ActivityIdle.Level);
        var approachingPrompt = CaDeviceLifecycleCopy.Prompt(approaching, approachingStatus);
        Assert.True(approachingPrompt.Contains("接近阈值", StringComparison.Ordinal) ||
                    approachingPrompt.Contains("approaching", StringComparison.OrdinalIgnoreCase),
            approachingPrompt);

        harness.Server.DeviceEventsPageSize = 1;
        harness.Server.AddDeviceEvent(
            "DEVICE_ENROLLED",
            "mdm:cmdb-sync",
            "Initial enrollment",
            new JsonObject
            {
                ["client_type"] = "WINDOWS_GUI",
                ["platform"] = "WINDOWS",
                ["hostname"] = "win-alice-01",
                ["approval_capable"] = true,
                ["approver_token_ttl_seconds"] = 300,
            },
            now.AddDays(-100));
        harness.Server.AddDeviceEvent(
            "APPROVAL_CAPABILITY_REVOKED",
            "security-admin",
            "approval idle revoke",
            new JsonObject
            {
                ["approval_capable"] = false,
                ["approval_revoked_at"] = now,
                ["revocation_reason"] = "approval idle revoke",
                ["revoked_by"] = "security-admin",
            },
            now.AddDays(-1));
        var page = await lifecycle.RefreshEventsAsync(ct);
        Assert.Single(page.Items);
        Assert.Equal("DEVICE_ENROLLED", page.Items[0].EventType);
        Assert.Equal("1", page.NextCursor);
        Assert.True(lifecycle.HasMoreEvents);
        AuditSchema.ValidateDeviceLifecycleEvent(page.Items[0]);
        var more = await lifecycle.LoadMoreEventsAsync(ct);
        Assert.NotNull(more);
        Assert.Equal(2, lifecycle.Events.Count);
        Assert.False(lifecycle.HasMoreEvents);
        Assert.Null(lifecycle.NextCursor);
        Assert.Equal("APPROVAL_CAPABILITY_REVOKED", lifecycle.Events[1].EventType);
        AuditSchema.ValidateDeviceLifecycleEvent(lifecycle.Events[1]);
        var described = CaDeviceLifecycleCopy.DescribeEvent(lifecycle.Events[1]);
        Assert.Contains("APPROVAL_CAPABILITY_REVOKED", described);
        Assert.DoesNotContain(harness.Identity.DeviceToken, described, StringComparison.Ordinal);

        harness.Server.DeviceApprovalCapable = false;
        harness.Server.ApprovalRevokedAt = now;
        harness.Server.DeviceRevocationReason = "approval idle revoke";
        harness.Server.DeviceRevision = 3;
        var revoked = await lifecycle.RefreshStatusAsync(ct);
        Assert.False(revoked.ApprovalCapable);
        Assert.False(lifecycle.Assessment!.ApprovalEnabled);
        Assert.True(lifecycle.Assessment.ReassignApprovalDevice);
        var disabledReason = CaDeviceLifecycleCopy.ApprovalDisabledReason(lifecycle.Assessment, revoked);
        Assert.NotNull(disabledReason);
        Assert.True(disabledReason!.Contains("重新指定审批设备", StringComparison.Ordinal) ||
                    disabledReason.Contains("re-designate", StringComparison.OrdinalIgnoreCase),
            disabledReason);

        var deviceRequests = harness.Server.Requests.Where(r =>
            r.PathAndQuery.StartsWith($"/v1/devices/{harness.Identity.DeviceUuid}", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(deviceRequests);
        foreach (var request in deviceRequests)
        {
            Assert.True(request.ClientCertificatePresented);
            Assert.Equal("Bearer " + harness.Identity.DeviceToken,
                MockCaTlsServer.Header(request.Headers, "Authorization"));
        }
        AssertNoSecretMaterial(harness);
    }
}
