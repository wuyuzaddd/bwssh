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

    private static Fixture CreateFixture(
        string? jwt = null,
        Exception? gateFailure = null,
        CaDeviceIdentity? identityOverride = null)
    {
        var dir = new CaTempDirectory();
        var trust = AuditTestSupport.Trust();
        var identity = identityOverride ?? AuditTestSupport.Identity();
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
        Assert.Equal(CaTestData.DeviceUuid, p.ApproverDeviceUuid);
        Assert.Equal(Now.AddSeconds(15), p.ApprovalFallbackAt);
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
        var good = MakeJwt(fixture.Identity, now);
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
        var wrongMtls = MakeJwt(fixture.Identity, now, fingerprint: new string('0', 64));
        var mismatch = await Assert.ThrowsAsync<CaApprovalException>(() =>
            new MdmApproverTokenProvider(_ => Task.FromResult<string?>(wrongMtls), new FixedTime(now))
                .GetTokenAsync(fixture.Identity, TestContext.Current.CancellationToken));
        Assert.DoesNotContain(wrongMtls, mismatch.Message, StringComparison.Ordinal);

        // No file is created by the provider in the fixture directory.
        Assert.Empty(Directory.GetFiles(fixture.Dir.Path, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task ApproverTokenRequiresTopLevelMtlsFingerprintClaim()
    {
        using var fixture = CreateFixture();
        var now = Now;
        var missing = MakeJwt(fixture.Identity, now, omitFingerprint: true);
        var empty = MakeJwt(fixture.Identity, now, fingerprint: " ");
        var invalid = MakeJwt(fixture.Identity, now, fingerprint: "not-a-sha256");
        var cnfOnly = MakeJwt(fixture.Identity, now, fingerprintInCnf: true);
        var mismatch = MakeJwt(fixture.Identity, now, fingerprint: new string('0', 64));
        foreach (var jwt in new[] { missing, empty, invalid, cnfOnly, mismatch })
        {
            var ex = await Assert.ThrowsAsync<CaApprovalException>(() =>
                new MdmApproverTokenProvider(_ => Task.FromResult<string?>(jwt), new FixedTime(now))
                    .GetTokenAsync(fixture.Identity, TestContext.Current.CancellationToken));
            Assert.DoesNotContain(jwt, ex.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(new string('0', 64), ex.Message, StringComparison.Ordinal);
        }

        var upper = MakeJwt(fixture.Identity, now,
            fingerprint: fixture.Identity.GetMtlsCertificateSha256().ToUpperInvariant());
        var token = await new MdmApproverTokenProvider(_ => Task.FromResult<string?>(upper), new FixedTime(now))
            .GetTokenAsync(fixture.Identity, TestContext.Current.CancellationToken);
        Assert.Equal(fixture.Identity.GetMtlsCertificateSha256(), token.DeviceMtlsFingerprintSha256);
    }

    [Fact]
    public async Task DirectPendingApprovalAcceptsOmittedTransportHop()
    {
        using var fixture = CreateFixture();
        var node = PendingNode(RequestId, 1, "DIRECT");
        var detailNode = PendingNode(RequestId, 1, "DIRECT");
        Assert.True(node.Remove("transport_hop"));
        Assert.True(detailNode.Remove("transport_hop"));
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery == $"/v1/approvals/{RequestId}")
            {
                return Json(HttpStatusCode.OK, detailNode);
            }
            if (request.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(node),
                    ["next_cursor"] = null,
                    ["server_time"] = Now,
                    ["poll_after_seconds"] = 5,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var snapshot = await fixture.Service.RefreshAsync(TestContext.Current.CancellationToken);
        var pending = Assert.Single(snapshot.Items);
        Assert.Equal("DIRECT", pending.ConnectionMode);
        Assert.Null(pending.TransportHop);

        var detail = await fixture.Service.GetDetailAsync(RequestId, TestContext.Current.CancellationToken);
        Assert.Equal("DIRECT", detail.ConnectionMode);
        Assert.Null(detail.TransportHop);
    }

    [Fact]
    public async Task PendingListRejectsDefaultServerTimeAndNullItem()
    {
        using var defaultTime = CreateFixture();
        defaultTime.Handler.Respond = _ => Json(HttpStatusCode.OK, new JsonObject
        {
            ["items"] = new JsonArray(PendingNode(RequestId, 1, "DIRECT")),
            ["next_cursor"] = null,
            ["server_time"] = DateTimeOffset.MinValue,
            ["poll_after_seconds"] = 5,
        });
        await Assert.ThrowsAsync<CaProtocolException>(() =>
            defaultTime.Service.RefreshAsync(TestContext.Current.CancellationToken));

        using var nullItem = CreateFixture();
        var items = new JsonArray();
        items.Add((JsonNode?)null);
        nullItem.Handler.Respond = _ => Json(HttpStatusCode.OK, new JsonObject
        {
            ["items"] = items,
            ["next_cursor"] = null,
            ["server_time"] = Now,
            ["poll_after_seconds"] = 5,
        });
        await Assert.ThrowsAsync<CaProtocolException>(() =>
            nullItem.Service.RefreshAsync(TestContext.Current.CancellationToken));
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
    public void RoutingDisplayShowsDesignatedDeviceAndFallbackTimestampWithoutBroadcastWording()
    {
        var pending = PendingFromNode(PendingNode(RequestId, 1, "DIRECT"));
        var view = CaApprovalRouting.Describe(pending, CaTestData.DeviceUuid, Now);

        Assert.True(view.HasDesignatedApproverDevice);
        Assert.True(view.DesignatedDeviceIsLocal);
        Assert.Contains(CaTestData.DeviceUuid, view.ApproverDeviceText, StringComparison.Ordinal);
        Assert.Contains("Approver Device", view.ApproverDeviceText, StringComparison.Ordinal);
        Assert.Contains("本机", view.ApproverDeviceText, StringComparison.Ordinal);
        Assert.Equal(CaApprovalFallbackPhase.Waiting, view.FallbackPhase);
        Assert.Equal(15, view.FallbackRemainingSeconds);
        Assert.Equal(Now.AddSeconds(15), view.ApprovalFallbackAt);
        Assert.Contains("Approval Fallback", view.FallbackText, StringComparison.Ordinal);
        Assert.Contains("2026-12-09 08:00:24 UTC", view.FallbackText, StringComparison.Ordinal);
        Assert.Contains("15", view.FallbackText, StringComparison.Ordinal);
        Assert.Contains("Subject", view.FallbackText, StringComparison.Ordinal);
        Assert.Contains("GUI Client", view.FallbackText, StringComparison.Ordinal);
        Assert.DoesNotContain("广播", view.FallbackText, StringComparison.Ordinal);
        Assert.DoesNotContain("broadcast", view.FallbackText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RoutingDisplayShowsSelfApprovePendingRoutingWhenNoDesignatedApprover()
    {
        var node = PendingNode(RequestId, 1, "DIRECT");
        node["approver_device_uuid"] = null;
        node["approval_fallback_at"] = null;
        var pending = PendingFromNode(node);

        var view = CaApprovalRouting.Describe(pending, CaTestData.DeviceUuid, Now);

        Assert.False(view.HasDesignatedApproverDevice);
        Assert.False(view.DesignatedDeviceIsLocal);
        Assert.Null(view.ApproverDeviceUuid);
        Assert.Null(view.ApprovalFallbackAt);
        Assert.Equal(CaApprovalFallbackPhase.NotScheduled, view.FallbackPhase);
        Assert.Contains("自己批自己", view.ApproverDeviceText, StringComparison.Ordinal);
        Assert.Contains("待路由", view.ApproverDeviceText, StringComparison.Ordinal);
        Assert.Contains("Approver Device", view.ApproverDeviceText, StringComparison.Ordinal);
        Assert.Contains("Approval Fallback", view.FallbackText, StringComparison.Ordinal);
        foreach (var text in new[] { view.ApproverDeviceText, view.FallbackText })
        {
            Assert.DoesNotContain("广播", text, StringComparison.Ordinal);
            Assert.DoesNotContain("broadcast", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task FallbackCountdownFollowsServerTimeAndOpensAtApprovalFallbackAt()
    {
        using var fixture = CreateFixture();
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = new JsonArray(PendingNode(RequestId, 1, "DIRECT")),
                    ["next_cursor"] = null,
                    ["server_time"] = Now,
                    ["poll_after_seconds"] = 5,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var snapshot = await fixture.Service.RefreshAsync(TestContext.Current.CancellationToken);
        var pending = Assert.Single(snapshot.Items);
        Assert.Equal(Now, fixture.Service.ServerAlignedNow);
        var waiting = CaApprovalRouting.Describe(pending, CaTestData.DeviceUuid, fixture.Service.ServerAlignedNow);
        Assert.Equal(CaApprovalFallbackPhase.Waiting, waiting.FallbackPhase);
        Assert.Equal(15, waiting.FallbackRemainingSeconds);

        fixture.Time.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(Now.AddSeconds(5), fixture.Service.ServerAlignedNow);
        var later = CaApprovalRouting.Describe(pending, CaTestData.DeviceUuid, fixture.Service.ServerAlignedNow);
        Assert.Equal(CaApprovalFallbackPhase.Waiting, later.FallbackPhase);
        Assert.Equal(10, later.FallbackRemainingSeconds);
        Assert.Contains("10", later.FallbackText, StringComparison.Ordinal);

        fixture.Time.Advance(TimeSpan.FromSeconds(10));
        var open = CaApprovalRouting.Describe(pending, CaTestData.DeviceUuid, fixture.Service.ServerAlignedNow);
        Assert.Equal(CaApprovalFallbackPhase.Open, open.FallbackPhase);
        Assert.Equal(0, open.FallbackRemainingSeconds);
        Assert.True(open.IsFallbackOpen);
        Assert.Contains("已开放", open.FallbackText, StringComparison.Ordinal);
        Assert.Contains("同一 Subject", open.FallbackText, StringComparison.Ordinal);
        Assert.Contains("其他 GUI Client", open.FallbackText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SameSubjectGuiCanSeeAndApproveOnlyAfterFallbackWindow()
    {
        using var fixture = CreateFixture();
        var otherDevice = Guid.NewGuid().ToString("D");
        var fallbackOpen = false;
        fixture.Handler.Respond = request =>
        {
            if (request.PathAndQuery.StartsWith("/v1/approvals/pending", StringComparison.Ordinal))
            {
                var node = PendingNode(RequestId, 1, "DIRECT");
                node["approver_device_uuid"] = otherDevice;
                node["approval_fallback_at"] = Now.AddSeconds(15);
                var items = new JsonArray();
                if (fallbackOpen)
                {
                    items.Add(node);
                }
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["items"] = items,
                    ["next_cursor"] = null,
                    ["server_time"] = fixture.Time.GetUtcNow(),
                    ["poll_after_seconds"] = 5,
                });
            }
            if (request.PathAndQuery == $"/v1/approvals/{RequestId}/decision")
            {
                if (!fallbackOpen)
                {
                    return Problem(HttpStatusCode.Forbidden, "FORBIDDEN",
                        "the routed approver still has an exclusive approval window");
                }
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["request_id"] = RequestId,
                    ["status"] = "APPROVED",
                    ["revision"] = 2,
                    ["decided_at"] = fixture.Time.GetUtcNow(),
                    ["decided_by"] = "CORP\\alice",
                    ["certificate_ready"] = false,
                    ["poll_after_seconds"] = 0,
                });
            }
            return Json(HttpStatusCode.NotFound, new JsonObject());
        };

        var before = await fixture.Service.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.Empty(before.Items);
        var early = await Assert.ThrowsAsync<CaApprovalAuthorizationException>(() =>
            fixture.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                TestContext.Current.CancellationToken));
        Assert.Contains("路由", CaApprovalErrors.Describe(early), StringComparison.Ordinal);

        fallbackOpen = true;
        fixture.Time.Advance(TimeSpan.FromSeconds(15));
        var after = await fixture.Service.RefreshAsync(TestContext.Current.CancellationToken);
        var pending = Assert.Single(after.Items);
        Assert.Equal(otherDevice, pending.ApproverDeviceUuid);
        var routing = CaApprovalRouting.Describe(pending, fixture.Identity.DeviceUuid, fixture.Service.ServerAlignedNow);
        Assert.False(routing.DesignatedDeviceIsLocal);
        Assert.True(routing.IsFallbackOpen);

        var response = await fixture.Service.DecideAsync(
            pending.RequestId, pending.Revision, CaApprovalDecisions.Approve, null,
            TestContext.Current.CancellationToken);
        Assert.Equal("APPROVED", response.Status);
        // The early routing attempt also went through Hello before the CA returned 403;
        // the post-fallback decision reuses the same gate + device-signature + idempotency path.
        Assert.Equal(2, fixture.Gate.Calls);
        var decision = fixture.Handler.Requests.Last(r =>
            r.PathAndQuery == $"/v1/approvals/{RequestId}/decision" && r.Body.Contains("\"APPROVE\"", StringComparison.Ordinal));
        Assert.True(decision.Headers.TryGetValue("Idempotency-Key", out _));
        var body = JsonNode.Parse(decision.Body)!;
        Assert.Equal("WINDOWS_HELLO", body["approver"]!["auth_method"]!.GetValue<string>());
        Assert.False(string.IsNullOrEmpty(body["approver"]!["assertion"]!.GetValue<string>()));
        Assert.DoesNotContain(fixture.Handler.Requests, r =>
            r.PathAndQuery.Contains("/v1/audit/events", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ForbiddenRoutingAndConflictErrorsShowClearMessages()
    {
        foreach (var detail in new[]
                 {
                     "approval is routed to another device",
                     "the routed approver still has an exclusive approval window",
                     "approval fallback is disabled by policy",
                     "cross-Subject approval routing is disabled by policy",
                 })
        {
            using var fixture = CreateFixture();
            fixture.Handler.Respond = _ => Problem(HttpStatusCode.Forbidden, "FORBIDDEN", detail);
            var ex = await Assert.ThrowsAsync<CaApprovalAuthorizationException>(() =>
                fixture.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                    TestContext.Current.CancellationToken));
            var copy = CaApprovalErrors.Describe(ex);
            Assert.Contains("403", copy, StringComparison.Ordinal);
            Assert.Contains("路由", copy, StringComparison.Ordinal);
            Assert.Contains(detail, copy, StringComparison.Ordinal);
        }

        using var conflictFixture = CreateFixture();
        conflictFixture.Handler.Respond = _ =>
            Problem(HttpStatusCode.Conflict, "APPROVAL_ALREADY_DECIDED", "request is no longer pending");
        var conflict = await Assert.ThrowsAsync<CaApprovalConflictException>(() =>
            conflictFixture.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                TestContext.Current.CancellationToken));
        var conflictCopy = CaApprovalErrors.Describe(conflict);
        Assert.Contains("409", conflictCopy, StringComparison.Ordinal);
        Assert.Contains("已", conflictCopy, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SingleDeviceAndTwoPersonServerErrorsShowClearMessagesAndNoInventedFields()
    {
        foreach (var (status, code, detail, expected) in new[]
                 {
                     (HttpStatusCode.UnprocessableEntity, "VALIDATION_FAILED", "single-device mode requires exactly one approver", "Single-Device Mode"),
                     (HttpStatusCode.UnprocessableEntity, "VALIDATION_FAILED", "second approver must be a different subject", "双人"),
                     (HttpStatusCode.UnprocessableEntity, "VALIDATION_FAILED", "two-person approval requires at least one non-initiator", "双人"),
                     (HttpStatusCode.Forbidden, "FORBIDDEN", "single-device mode requires exactly one approver", "Single-Device Mode"),
                     (HttpStatusCode.Forbidden, "FORBIDDEN", "second approver must be a different subject", "双人"),
                 })
        {
            using var fixture = CreateFixture();
            fixture.Handler.Respond = _ => Problem(status, code, detail);
            Exception thrown = status == HttpStatusCode.Forbidden
                ? await Assert.ThrowsAsync<CaApprovalAuthorizationException>(() =>
                    fixture.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                        TestContext.Current.CancellationToken))
                : await Assert.ThrowsAsync<CaApprovalException>(() =>
                    fixture.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                        TestContext.Current.CancellationToken));
            var ex = thrown;
            var copy = CaApprovalErrors.Describe(ex);
            Assert.Contains(expected, copy, StringComparison.Ordinal);
            Assert.Contains(detail, copy, StringComparison.Ordinal);
            var decision = Assert.Single(fixture.Handler.Requests,
                r => r.PathAndQuery == $"/v1/approvals/{RequestId}/decision");
            Assert.DoesNotContain("required_approvals", decision.Body, StringComparison.Ordinal);
            Assert.DoesNotContain("single_device_mode", decision.Body, StringComparison.Ordinal);
            Assert.DoesNotContain("LOCAL_GRANT", decision.Body, StringComparison.Ordinal);
        }

        // The CA can also surface second-approver / duplicate rules as 409; keep that copy explicit.
        using var conflictFixture = CreateFixture();
        conflictFixture.Handler.Respond = _ =>
            Problem(HttpStatusCode.Conflict, "APPROVAL_ALREADY_DECIDED", "second approver must be a different subject");
        var conflict = await Assert.ThrowsAsync<CaApprovalConflictException>(() =>
            conflictFixture.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                TestContext.Current.CancellationToken));
        var conflictCopy = CaApprovalErrors.Describe(conflict);
        Assert.Contains("409", conflictCopy, StringComparison.Ordinal);
        Assert.Contains("双人", conflictCopy, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NonGuiAndNonApprovalCapableDevicesCannotFetchOrDecide()
    {
        using var nonGui = CreateFixture(
            identityOverride: AuditTestSupport.Identity(clientType: "LINUX_HEADLESS", approvalCapable: true));
        var fetch = await Assert.ThrowsAsync<CaApprovalCapabilityException>(() =>
            nonGui.Service.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.True(fetch.NonGui);
        var fetchCopy = CaApprovalErrors.Describe(fetch);
        Assert.Contains("GUI Client", fetchCopy, StringComparison.Ordinal);
        var decide = await Assert.ThrowsAsync<CaApprovalCapabilityException>(() =>
            nonGui.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                TestContext.Current.CancellationToken));
        Assert.True(decide.NonGui);
        Assert.Empty(nonGui.Handler.Requests);
        Assert.Equal(0, nonGui.Gate.Calls);
        Assert.Equal(0, nonGui.Tokens.Calls);

        using var notCapable = CreateFixture(
            identityOverride: AuditTestSupport.Identity(approvalCapable: false));
        var notCapableError = await Assert.ThrowsAsync<CaApprovalCapabilityException>(() =>
            notCapable.Service.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.False(notCapableError.NonGui);
        var notCapableCopy = CaApprovalErrors.Describe(notCapableError);
        Assert.Contains("approval_capable", notCapableCopy, StringComparison.Ordinal);
        await Assert.ThrowsAsync<CaApprovalCapabilityException>(() =>
            notCapable.Service.DecideAsync(RequestId, 1, CaApprovalDecisions.Approve, null,
                TestContext.Current.CancellationToken));
        Assert.Empty(notCapable.Handler.Requests);
        Assert.Equal(0, notCapable.Gate.Calls);
        Assert.Equal(0, notCapable.Tokens.Calls);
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
        string? fingerprint = null,
        DateTimeOffset? authTime = null,
        bool omitFingerprint = false,
        bool fingerprintInCnf = false)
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
        if (!omitFingerprint)
        {
            var mtls = fingerprint ?? identity.GetMtlsCertificateSha256();
            if (fingerprintInCnf)
            {
                payload["cnf"] = new JsonObject
                {
                    ["mtls_fingerprint_sha256"] = mtls,
                };
            }
            else
            {
                payload["mtls_fingerprint_sha256"] = mtls;
            }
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
            ["approval_fallback_at"] = Now.AddSeconds(15),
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

    private static CaPendingApproval PendingFromNode(JsonNode node) =>
        JsonSerializer.Deserialize<CaPendingApproval>(node.ToJsonString(), CaApprovalJson.Options)
        ?? throw new InvalidOperationException("Pending approval fixture could not be parsed.");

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
