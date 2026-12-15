using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Security;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// T116: Windows approval inbox, decision signing/assertion, Windows Hello gate, 409 refresh,
/// approver-token seam and the no-client-approval-audit / no-secret-leak rules.
/// </summary>
public class CaApprovalTests
{
    private sealed record Recorded(
        string Method,
        string PathAndQuery,
        Dictionary<string, string> Headers,
        string Body);

    private sealed class ApprovalHandler : HttpMessageHandler
    {
        public List<Recorded> Requests { get; } = [];
        public Func<Recorded, HttpResponseMessage> Respond { get; set; } = _ => new HttpResponseMessage(HttpStatusCode.OK);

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

    private sealed class FixedGate(DateTimeOffset authenticatedAt) : IApprovalLocalGate
    {
        public DateTimeOffset AuthenticatedAt { get; set; } = authenticatedAt;
        public Exception? Failure { get; set; }
        public int Calls { get; private set; }
        public (string RequestId, long Revision, string Decision)? LastCall { get; private set; }

        public Task<DateTimeOffset> AuthenticateAsync(
            string requestId,
            long expectedRevision,
            string decision,
            CancellationToken ct = default)
        {
            Calls++;
            LastCall = (requestId, expectedRevision, decision);
            return Failure != null
                ? Task.FromException<DateTimeOffset>(Failure)
                : Task.FromResult(AuthenticatedAt);
        }
    }

    private sealed class TestApproverTokenProvider(string jwt, TimeProvider? time = null) : IApproverTokenProvider
    {
        public int Calls { get; private set; }

        public Task<CaApproverToken> GetTokenAsync(CaDeviceIdentity identity, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(CaApproverToken.ParseJwt(jwt, identity, time));
        }
    }

    private sealed class Fixture : IDisposable
    {
        public required CaTempDirectory Dir { get; init; }
        public required CaTrustBundle Trust { get; init; }
        public required CaDeviceIdentity Identity { get; init; }
        public required ApprovalHandler Handler { get; init; }
        public required string Jwt { get; init; }
        public required TestApproverTokenProvider Tokens { get; init; }
        public required FixedGate Gate { get; init; }
        public required CaApprovalService Service { get; init; }
        public required MutableTimeProvider Time { get; init; }

        public void Dispose()
        {
            Trust.Dispose();
            Dir.Dispose();
        }
    }

    private const string RequestId = "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123";
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 8, 0, 9, TimeSpan.Zero);

    private static Fixture CreateFixture(string? jwt = null, Exception? gateFailure = null)
    {
        var dir = new CaTempDirectory();
        var trust = AuditTestSupport.Trust();
        var identity = AuditTestSupport.Identity();
        var handler = new ApprovalHandler();
        var time = new MutableTimeProvider();
        // MutableTimeProvider starts at real UtcNow; align the test clock to the fixture timestamp.
        time.Advance(Now - time.GetUtcNow());
        var token = jwt ?? MakeJwt(identity, time.GetUtcNow());
        var tokens = new TestApproverTokenProvider(token, time);
        var gate = new FixedGate(time.GetUtcNow()) { Failure = gateFailure };
        var options = new CaClientOptions
        {
            BaseUri = new Uri("https://ca.test"),
            Trust = trust,
            MaxRetries = 0,
        };
        var service = new CaApprovalService(
            () => identity,
            CaTestData.Profile(),
            id => new CaClient(options.WithClientCertificate(id.CreateClientCertificate()), handler),
            tokens,
            gate,
            time,
            _ => { });
        return new Fixture
        {
            Dir = dir,
            Trust = trust,
            Identity = identity,
            Handler = handler,
            Jwt = token,
            Tokens = tokens,
            Gate = gate,
            Service = service,
            Time = time,
        };
    }

    [Fact]
    public async Task ListFollowsNextCursorAndParsesEveryDisplayedField()
    {
        using var fixture = CreateFixture();
        var secondId = Guid.NewGuid().ToString("D");
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal))
            {
                var query = request.PathAndQuery.Contains("cursor=page-2", StringComparison.Ordinal);
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(query ? PendingNode(secondId, 2, "VIA_TRANSPORT_HOP") : PendingNode(RequestId, 1, "VIA_TRANSPORT_HOP")),
                    ["next_cursor"] = query ? null : "page-2",
                    ["server_time"] = Now,
                    ["poll_after_seconds"] = query ? 3 : 7,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var snapshot = await fixture.Service.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, snapshot.Items.Count);
        Assert.Equal(3, snapshot.PollAfterSeconds);
        Assert.Equal(Now, snapshot.ServerTime);
        Assert.Null(snapshot.NextCursor);
        var listRequests = fixture.Handler.Requests.Where(r => r.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, listRequests.Count);
        Assert.DoesNotContain("cursor=", listRequests[0].PathAndQuery);
        Assert.Contains("cursor=page-2", listRequests[1].PathAndQuery);
        Assert.Contains("limit=50", listRequests[0].PathAndQuery);
        Assert.All(listRequests, r => Assert.Equal("Bearer " + fixture.Jwt, r.Headers["Authorization"]));

        var p = snapshot.Items[0];
        Assert.Equal(RequestId, p.RequestId);
        Assert.Equal(1, p.Revision);
        Assert.Equal("PENDING", p.Status);
        Assert.Equal("VIA_TRANSPORT_HOP", p.ConnectionMode);
        Assert.Equal("alice@corp.example.com", p.Subject.SubjectAccount);
        Assert.Equal("win-alice-01", p.Initiator.Hostname);
        Assert.Equal("prod-db-01", p.Target.Hostname);
        Assert.NotNull(p.TransportHop);
        Assert.Equal("bastion-a", p.TransportHop!.Hostname);
        Assert.Equal("vscode", p.AppContext);
        Assert.Equal("PROCESS_TREE", p.AppContextSource);
        Assert.Equal(["deploy"], p.Principals);
        Assert.Equal("ssh-ed25519", p.PublicKey.Algorithm);
        Assert.Equal("SHA256:" + new string('A', 43), p.PublicKey.FingerprintSha256);
        Assert.Equal("MEDIUM", p.Risk.Level);
        Assert.Contains("FIRST_SEEN_TARGET", p.Risk.Flags);
        Assert.Equal(Now.AddMinutes(2), p.ExpiresAt);
        Assert.True(p.RememberedAuthorization!.Matched);
        Assert.Equal("APP_AND_TARGET", p.RememberedAuthorization.Scope);
    }

    [Fact]
    public async Task DetailParsesRevisionAndConflictRefreshesInbox()
    {
        using var fixture = CreateFixture();
        var detailCalls = 0;
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery == $"/v1/approvals/{RequestId}")
            {
                detailCalls++;
                if (detailCalls == 1)
                {
                    return Json(HttpStatusCode.OK, PendingNode(RequestId, 2, "DIRECT"));
                }
                return Problem(HttpStatusCode.Conflict, "APPROVAL_ALREADY_DECIDED", "already decided");
            }
            if (request.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(PendingNode(RequestId, 5, "DIRECT")),
                    ["next_cursor"] = null,
                    ["server_time"] = Now,
                    ["poll_after_seconds"] = 5,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var detail = await fixture.Service.GetDetailAsync(RequestId, TestContext.Current.CancellationToken);
        Assert.Equal(2, detail.Revision);
        Assert.Equal("DIRECT", detail.ConnectionMode);

        var conflict = await Assert.ThrowsAsync<CaApprovalConflictException>(() =>
            fixture.Service.GetDetailAsync(RequestId, TestContext.Current.CancellationToken));
        Assert.True(conflict.AlreadyDecided);
        Assert.Equal(5, Assert.Single(fixture.Service.Pending).Revision);
        Assert.Contains("/v1/approvals/pending", fixture.Handler.Requests.Last().PathAndQuery);
    }

    [Fact]
    public async Task DecisionSignsCanonicalPayloadWithDeviceKeyAndNeverSendsLocalGrant()
    {
        using var fixture = CreateFixture();
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(),
                    ["next_cursor"] = null,
                    ["server_time"] = Now,
                    ["poll_after_seconds"] = 4,
                });
            }
            if (request.PathAndQuery == $"/v1/approvals/{RequestId}/decision")
            {
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["request_id"] = RequestId,
                    ["status"] = "APPROVED",
                    ["revision"] = 5,
                    ["decided_at"] = Now,
                    ["decided_by"] = "CORP\\alice",
                    ["certificate_ready"] = false,
                    ["poll_after_seconds"] = 0,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var response = await fixture.Service.DecideAsync(
            RequestId, 4, CaApprovalDecisions.Approve, "change CHG-1",
            TestContext.Current.CancellationToken,
            rememberedEnabled: true,
            rememberedScope: "APP_AND_TARGET",
            rememberedTtlSeconds: 3600);

        Assert.Equal("APPROVED", response.Status);
        Assert.Equal(1, fixture.Gate.Calls);
        Assert.Equal((RequestId, 4L, "APPROVE"), fixture.Gate.LastCall);
        var decisionRequest = Assert.Single(fixture.Handler.Requests,
            r => r.PathAndQuery == $"/v1/approvals/{RequestId}/decision");
        Assert.Equal("Bearer " + fixture.Jwt, decisionRequest.Headers["Authorization"]);
        Assert.True(decisionRequest.Headers.TryGetValue("Idempotency-Key", out var idempotency));
        Assert.InRange(idempotency.Length, 16, 128);
        Assert.DoesNotContain("LOCAL_GRANT", decisionRequest.Body, StringComparison.Ordinal);

        var body = JsonNode.Parse(decisionRequest.Body)!;
        Assert.Equal("APPROVE", body["decision"]!.GetValue<string>());
        Assert.Equal(4, body["expected_revision"]!.GetValue<long>());
        Assert.Equal("change CHG-1", body["reason"]!.GetValue<string>());
        Assert.Equal("WINDOWS_HELLO", body["approver"]!["auth_method"]!.GetValue<string>());
        Assert.Equal("CORP\\alice", body["approver"]!["account"]!.GetValue<string>());
        Assert.Equal(fixture.Identity.DeviceUuid, body["approver"]!["device_uuid"]!.GetValue<string>());
        Assert.Equal(fixture.Identity.Hostname, body["approver"]!["hostname"]!.GetValue<string>());
        Assert.Equal("10.10.20.15", body["approver"]!["ip"]!.GetValue<string>());
        Assert.Equal(Now, body["approver"]!["authenticated_at"]!.GetValue<DateTimeOffset>());
        Assert.Equal(true, body["remembered_authorization"]!["enabled"]!.GetValue<bool>());
        Assert.Equal("APP_AND_TARGET", body["remembered_authorization"]!["scope"]!.GetValue<string>());
        Assert.NotEqual("LOCAL_GRANT", body["approver"]!["auth_method"]!.GetValue<string>());

        var assertion = body["approver"]!["assertion"]!.GetValue<string>();
        using var certificate = fixture.Identity.CreateClientCertificate();
        using var publicKey = certificate.GetECDsaPublicKey();
        Assert.NotNull(publicKey);
        var payload = CaApprovalAssertion.CanonicalPayload(RequestId, 4, "APPROVE");
        Assert.Equal($"{RequestId}\n4\nAPPROVE", Encoding.UTF8.GetString(payload));
        Assert.True(publicKey!.VerifyData(
            payload,
            Convert.FromBase64String(assertion),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence));

        // Post-decision list refresh happened; no approval audit was uploaded by the client.
        Assert.Contains(fixture.Handler.Requests, r =>
            r.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal));
        Assert.DoesNotContain(fixture.Handler.Requests, r => r.PathAndQuery.Contains("/v1/audit/events", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DenyRequiresReasonAndSignsDenyDecision()
    {
        using var fixture = CreateFixture();
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery == $"/v1/approvals/{RequestId}/decision")
            {
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["request_id"] = RequestId,
                    ["status"] = "DENIED",
                    ["revision"] = 6,
                    ["decided_at"] = Now,
                    ["certificate_ready"] = false,
                });
            }
            return Json(HttpStatusCode.OK, new JsonObject
            {
                ["items"] = new JsonArray(),
                ["next_cursor"] = null,
                ["server_time"] = Now,
                ["poll_after_seconds"] = 5,
            });
        };

        await Assert.ThrowsAsync<CaValidationException>(() =>
            fixture.Service.DecideAsync(RequestId, 5, CaApprovalDecisions.Deny, "  ",
                TestContext.Current.CancellationToken));
        Assert.Equal(0, fixture.Gate.Calls);
        Assert.Empty(fixture.Handler.Requests);

        var response = await fixture.Service.DecideAsync(
            RequestId, 5, CaApprovalDecisions.Deny, "not covered by change",
            TestContext.Current.CancellationToken);
        Assert.Equal("DENIED", response.Status);
        var decision = Assert.Single(fixture.Handler.Requests,
            r => r.PathAndQuery == $"/v1/approvals/{RequestId}/decision");
        var body = JsonNode.Parse(decision.Body)!;
        Assert.Equal("DENY", body["decision"]!.GetValue<string>());
        Assert.Equal("not covered by change", body["reason"]!.GetValue<string>());
        var assertion = body["approver"]!["assertion"]!.GetValue<string>();
        using var certificate = fixture.Identity.CreateClientCertificate();
        using var publicKey = certificate.GetECDsaPublicKey();
        Assert.True(publicKey!.VerifyData(
            CaApprovalAssertion.CanonicalPayload(RequestId, 5, "DENY"),
            Convert.FromBase64String(assertion),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence));
    }

    [Fact]
    public async Task HelloGateFailureStopsBeforeAnyDecisionIsSent()
    {
        using var fixture = CreateFixture(gateFailure: new HelloException("Windows Hello was cancelled."));
        fixture.Handler.Respond = _ => Json(HttpStatusCode.OK, new JsonObject());

        var ex = await Assert.ThrowsAsync<CaApprovalGateException>(() =>
            fixture.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                TestContext.Current.CancellationToken));

        Assert.Contains("Windows Hello", ex.Message, StringComparison.Ordinal);
        Assert.Equal(1, fixture.Gate.Calls);
        Assert.Empty(fixture.Handler.Requests);
        Assert.DoesNotContain(fixture.Jwt, ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(fixture.Jwt, fixture.Service.LastError ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public async Task DecisionConflict409RefreshesTheListAndSurfacesConflict()
    {
        using var fixture = CreateFixture();
        var decisionSeen = false;
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery == $"/v1/approvals/{RequestId}/decision")
            {
                decisionSeen = true;
                return Problem(HttpStatusCode.Conflict, "REVISION_CONFLICT", "expected_revision mismatch");
            }
            if (request.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal))
            {
                var revision = decisionSeen ? 9 : 1;
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(PendingNode(RequestId, revision, "DIRECT")),
                    ["next_cursor"] = null,
                    ["server_time"] = Now,
                    ["poll_after_seconds"] = 6,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var ex = await Assert.ThrowsAsync<CaApprovalConflictException>(() =>
            fixture.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                TestContext.Current.CancellationToken));
        Assert.Equal("REVISION_CONFLICT", ex.Code);
        Assert.Contains("409", CaApprovalErrors.Describe(ex));
        Assert.Equal(9, Assert.Single(fixture.Service.Pending).Revision);
        Assert.Contains(fixture.Handler.Requests, r => r.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ForbiddenAndTimeoutHaveClearErrorsWithoutSecrets()
    {
        using var fixture = CreateFixture();
        fixture.Handler.Respond = _ => Problem(HttpStatusCode.Forbidden, "ASSERTION_REQUIRED", "assertion required");
        var forbidden = await Assert.ThrowsAsync<CaApprovalAuthorizationException>(() =>
            fixture.Service.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.True(forbidden.Forbidden);
        Assert.Equal("ASSERTION_REQUIRED", forbidden.Code);
        Assert.Contains("403", CaApprovalErrors.Describe(forbidden));

        using var timeoutFixture = CreateFixture();
        timeoutFixture.Handler.Respond = _ => throw new TaskCanceledException("client timed out");
        var timeout = await Assert.ThrowsAsync<CaApprovalTimeoutException>(() =>
            timeoutFixture.Service.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Contains("timed out", timeout.Message, StringComparison.OrdinalIgnoreCase);
        var timeoutCopy = CaApprovalErrors.Describe(timeout);
        Assert.True(timeoutCopy.Contains("超时", StringComparison.Ordinal) ||
                    timeoutCopy.Contains("timed out", StringComparison.OrdinalIgnoreCase), timeoutCopy);

        foreach (var text in new[]
                 {
                     forbidden.Message, CaApprovalErrors.Describe(forbidden),
                     timeout.Message, CaApprovalErrors.Describe(timeout),
                     fixture.Service.LastError ?? "", timeoutFixture.Service.LastError ?? "",
                 })
        {
            Assert.DoesNotContain(fixture.Jwt, text, StringComparison.Ordinal);
            Assert.DoesNotContain("LOCAL_GRANT", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task LocalGrantDecisionIsRejectedClientSideBeforeAnyRequest()
    {
        using var fixture = CreateFixture();
        var request = new CaApprovalDecisionRequest
        {
            Decision = CaApprovalDecisions.Approve,
            ExpectedRevision = 1,
            Approver = new CaApproverIdentity
            {
                Account = "CORP\\alice",
                DeviceUuid = fixture.Identity.DeviceUuid,
                Hostname = fixture.Identity.Hostname,
                Ip = "10.10.20.15",
                AuthMethod = "LOCAL_GRANT",
                AuthenticatedAt = Now,
                Assertion = Convert.ToBase64String(new byte[64]),
            },
        };
        var options = new CaClientOptions
        {
            BaseUri = new Uri("https://ca.test"),
            Trust = fixture.Trust,
            MaxRetries = 0,
        };
        using var client = new CaClient(
            options.WithClientCertificate(fixture.Identity.CreateClientCertificate()),
            fixture.Handler);
        await Assert.ThrowsAsync<CaValidationException>(() =>
            client.DecideApprovalAsync(RequestId, request, fixture.Jwt,
                "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken));
        Assert.Empty(fixture.Handler.Requests);
    }

    [Fact]
    public async Task MdmProviderValidatesJwtClaimsAndNeverLogsOrPersistsTheToken()
    {
        using var fixture = CreateFixture();
        var now = Now;
        var good = MakeJwt(fixture.Identity, now, includeFingerprint: true);
        var provider = new MdmApproverTokenProvider(_ => Task.FromResult<string?>(good), new FixedTime(now));
        var token = await provider.GetTokenAsync(fixture.Identity, TestContext.Current.CancellationToken);
        Assert.Equal("CORP\\alice", token.Subject);
        Assert.Equal(fixture.Identity.DeviceUuid, token.DeviceUuid);
        Assert.Equal("sshca-approvals", token.Audience);
        Assert.Equal(fixture.Identity.GetMtlsCertificateSha256(), token.DeviceMtlsFingerprintSha256);
        Assert.Contains("WINDOWS_HELLO", token.Amr);
        Assert.DoesNotContain(good, token.ToString(), StringComparison.Ordinal);

        var wrongDevice = MakeJwt(fixture.Identity, now, deviceUuid: Guid.NewGuid().ToString("D"));
        await Assert.ThrowsAsync<CaApprovalException>(() =>
            new MdmApproverTokenProvider(_ => Task.FromResult<string?>(wrongDevice), new FixedTime(now))
                .GetTokenAsync(fixture.Identity, TestContext.Current.CancellationToken));
        var tooLong = MakeJwt(fixture.Identity, now, lifetime: TimeSpan.FromMinutes(6));
        await Assert.ThrowsAsync<CaApprovalException>(() =>
            new MdmApproverTokenProvider(_ => Task.FromResult<string?>(tooLong), new FixedTime(now))
                .GetTokenAsync(fixture.Identity, TestContext.Current.CancellationToken));
        var wrongAmr = MakeJwt(fixture.Identity, now, amr: "pwd");
        await Assert.ThrowsAsync<CaApprovalException>(() =>
            new MdmApproverTokenProvider(_ => Task.FromResult<string?>(wrongAmr), new FixedTime(now))
                .GetTokenAsync(fixture.Identity, TestContext.Current.CancellationToken));
        var expired = MakeJwt(fixture.Identity, now.AddMinutes(-10), lifetime: TimeSpan.FromMinutes(1));
        await Assert.ThrowsAsync<CaApprovalException>(() =>
            new MdmApproverTokenProvider(_ => Task.FromResult<string?>(expired), new FixedTime(now))
                .GetTokenAsync(fixture.Identity, TestContext.Current.CancellationToken));
        var wrongMtls = MakeJwt(fixture.Identity, now, includeFingerprint: true, fingerprint: new string('0', 64));
        var mismatch = await Assert.ThrowsAsync<CaApprovalException>(() =>
            new MdmApproverTokenProvider(_ => Task.FromResult<string?>(wrongMtls), new FixedTime(now))
                .GetTokenAsync(fixture.Identity, TestContext.Current.CancellationToken));
        Assert.DoesNotContain(wrongMtls, mismatch.Message, StringComparison.Ordinal);

        // No file is created by the provider in the fixture directory.
        Assert.Empty(Directory.GetFiles(fixture.Dir.Path, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public void ManifestSupportsApproverTokenFileOrEnvButNotBoth()
    {
        const string baseJson = """
        {
          "ca_base_url": "https://ca.corp.example.com",
          "tls_ca_bundle": "ca.pem",
          "tls_ca_bundle_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          "targets": "targets.json",
          "approver_token_file": "approver.jwt",
          "profile": {
            "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
            "subject_account": "alice@corp.example.com",
            "subject_type": "HUMAN",
            "initiator_ip": "10.10.20.15"
          }
        }
        """;
        var manifest = CaMdmManifest.Load(baseJson, "/mdm");
        Assert.EndsWith("approver.jwt", manifest.ApproverTokenFile);
        Assert.Null(manifest.ApproverTokenEnvironmentVariable);
        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.Load(
            baseJson.Replace("\"targets\": \"targets.json\",", "\"targets\": \"targets.json\", \"approver_token_env\": \"APPROVER_JWT\",", StringComparison.Ordinal),
            "/mdm"));
    }

    [Fact]
    public void UiCopyExplicitlySaysPermanentApprovalIsNotAPermanentCertificate()
    {
        var note = CaUiCopy.ApprovalPermanentNote;
        Assert.Contains("≠", note);
        Assert.True(note.Contains("永久批准", StringComparison.Ordinal) ||
                    note.Contains("Permanent approval", StringComparison.OrdinalIgnoreCase), note);
        Assert.True(note.Contains("永久证书", StringComparison.Ordinal) ||
                    note.Contains("permanent certificate", StringComparison.OrdinalIgnoreCase), note);
        var deny = CaUiCopy.ApprovalDenyReasonRequired;
        Assert.True(deny.Contains("原因", StringComparison.Ordinal) ||
                    deny.Contains("reason", StringComparison.OrdinalIgnoreCase), deny);
    }

    [Fact]
    public async Task RealMtlsEndToEndUsesTestApproverTokenProviderAndNoClientAudit()
    {
        using var dir = new CaTempDirectory();
        var server = await MockCaTlsServer.StartAsync(dir);
        await using (server)
        {
            var trust = CaTrustBundle.FromPem(
                server.RootPem,
                Convert.ToHexString(SHA256.HashData(server.RootPem)).ToLowerInvariant());
            try
            {
                var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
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
                var now = DateTimeOffset.UtcNow;
                var jwt = MakeJwt(identity, now);
                server.ApproverTokenOverride = jwt;
                var tokens = new TestApproverTokenProvider(jwt);
                var gate = new FixedGate(now);
                var service = new CaApprovalService(
                    () => store.LoadIdentity(),
                    CaTestData.Profile(),
                    id => new CaClient(options.WithClientCertificate(id.CreateClientCertificate())),
                    tokens,
                    gate,
                    diagnostics: _ => { });

                var snapshot = await service.RefreshAsync(TestContext.Current.CancellationToken);
                var pending = Assert.Single(snapshot.Items);
                Assert.Equal(server.ApprovalRequestId, pending.RequestId);
                Assert.Equal(2, snapshot.PollAfterSeconds);
                var detail = await service.GetDetailAsync(pending.RequestId, TestContext.Current.CancellationToken);
                Assert.Equal(pending.Revision, detail.Revision);

                var response = await service.DecideAsync(
                    pending.RequestId, pending.Revision, CaApprovalDecisions.Approve,
                    "approved by E2E", TestContext.Current.CancellationToken);
                Assert.Equal("APPROVED", response.Status);
                Assert.True(server.ApprovalDecided);
                Assert.True(server.ApprovalSignatureValid);
                Assert.Empty(server.ApprovalErrors);
                Assert.Equal(1, gate.Calls);
                Assert.Equal(4, tokens.Calls); // list, detail, decision and post-decision refresh
                Assert.Contains(server.Requests, r =>
                    r.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal));
                Assert.All(server.Requests.Where(r => r.PathAndQuery.Contains("/v1/approvals/", StringComparison.Ordinal)),
                    r => Assert.True(r.ClientCertificatePresented, r.PathAndQuery + " must present mTLS"));
                Assert.All(server.Requests.Where(r => r.PathAndQuery.Contains("/v1/approvals/", StringComparison.Ordinal)),
                    r => Assert.Equal("Bearer " + jwt, MockCaTlsServer.Header(r.Headers, "Authorization")));
                Assert.Empty(server.AuditBatches);
                Assert.DoesNotContain(server.Requests, r => r.PathAndQuery.Contains("/v1/audit/events", StringComparison.Ordinal));
                Assert.DoesNotContain(server.AuditRawBatches, body => body.Contains("APPROVAL_", StringComparison.Ordinal));
                Assert.False(CaFileScan.DirectoryContainsText(dir.Path, jwt));
            }
            finally
            {
                trust.Dispose();
            }
        }
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static string MakeJwt(
        CaDeviceIdentity identity,
        DateTimeOffset now,
        TimeSpan? lifetime = null,
        string amr = "WINDOWS_HELLO",
        string? deviceUuid = null,
        bool includeFingerprint = false,
        string? fingerprint = null,
        DateTimeOffset? authTime = null)
    {
        var auth = authTime ?? now;
        var exp = auth + (lifetime ?? TimeSpan.FromMinutes(5));
        var header = Base64Url(Encoding.UTF8.GetBytes("""{"alg":"RS256","typ":"JWT"}"""));
        var payload = new JsonObject
        {
            ["sub"] = "CORP\\alice",
            ["device_uuid"] = deviceUuid ?? identity.DeviceUuid,
            ["amr"] = new JsonArray(JsonValue.Create(amr)),
            ["auth_time"] = auth.ToUnixTimeSeconds(),
            ["aud"] = "sshca-approvals",
            ["exp"] = exp.ToUnixTimeSeconds(),
        };
        if (includeFingerprint)
        {
            payload["cnf"] = new JsonObject
            {
                ["mtls_fingerprint_sha256"] = fingerprint ?? identity.GetMtlsCertificateSha256(),
            };
        }
        var body = Base64Url(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        var signature = Base64Url(Encoding.UTF8.GetBytes("test-jwt-signature-not-verified-by-client"));
        return $"{header}.{body}.{signature}";
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static JsonObject PendingNode(string requestId, long revision, string connectionMode)
    {
        var node = new JsonObject
        {
            ["request_id"] = requestId,
            ["revision"] = revision,
            ["status"] = "PENDING",
            ["created_at"] = Now.AddSeconds(-1),
            ["expires_at"] = Now.AddMinutes(2),
            ["requested_ttl_seconds"] = 300,
            ["effective_ttl_seconds"] = 300,
            ["certificate_purpose"] = "STANDARD",
            ["connection_mode"] = connectionMode,
            ["subject"] = new JsonObject
            {
                ["subject_uuid"] = CaTestData.SubjectUuid,
                ["subject_account"] = "alice@corp.example.com",
                ["subject_type"] = "HUMAN",
                ["display_name"] = "Alice",
                ["owner_subject_uuid"] = null,
            },
            ["approver_device_uuid"] = CaTestData.DeviceUuid,
            ["initiator"] = new JsonObject
            {
                ["device_uuid"] = CaTestData.DeviceUuid,
                ["hostname"] = "win-alice-01",
                ["ip"] = "10.10.20.15",
                ["platform"] = "WINDOWS",
                ["client_type"] = "WINDOWS_GUI",
                ["approval_capable"] = true,
            },
            ["target"] = new JsonObject
            {
                ["device_uuid"] = CaTestData.TargetUuid,
                ["hostname"] = "prod-db-01",
                ["ip"] = "10.0.30.8",
            },
            ["transport_hop"] = connectionMode == "VIA_TRANSPORT_HOP"
                ? new JsonObject
                {
                    ["device_uuid"] = CaTestData.HopUuid,
                    ["hostname"] = "bastion-a",
                    ["ip"] = "10.0.40.5",
                    ["platform"] = "LINUX",
                }
                : null,
            ["initiator_account"] = "CORP\\alice",
            ["app_context"] = "vscode",
            ["app_context_source"] = "PROCESS_TREE",
            ["principals"] = new JsonArray(JsonValue.Create("deploy")),
            ["public_key"] = new JsonObject
            {
                ["algorithm"] = "ssh-ed25519",
                ["fingerprint_sha256"] = "SHA256:" + new string('A', 43),
                ["comment"] = "alice@win-alice-01",
            },
            ["risk"] = new JsonObject
            {
                ["level"] = "MEDIUM",
                ["flags"] = new JsonArray(JsonValue.Create("FIRST_SEEN_TARGET")),
            },
            ["attestation_verified"] = true,
            ["policy_id"] = "sshca-prod-v3",
            ["policy_reasons"] = new JsonArray(JsonValue.Create("principal allowed")),
            ["remembered_authorization"] = new JsonObject
            {
                ["matched"] = true,
                ["scope"] = "APP_AND_TARGET",
            },
        };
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
                ["request_id"] = "req-approval",
            }.ToJsonString(), Encoding.UTF8, "application/problem+json"),
        };
}
