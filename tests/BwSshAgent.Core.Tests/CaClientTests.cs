using System.Net;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Tests;

public class CaClientTests
{
    private static CaDeviceEnrollmentRequest EnrollmentRequest(string deviceUuid = CaTestData.DeviceUuid)
    {
        var key = DeviceCsr.Create("win-alice-01");
        return new CaDeviceEnrollmentRequest
        {
            DeviceUuid = deviceUuid,
            Hostname = "win-alice-01",
            Platform = "WINDOWS",
            ClientType = "WINDOWS_GUI",
            SubjectUuid = CaTestData.SubjectUuid,
            SubjectAccount = "alice@corp.example.com",
            CsrPem = key.CsrPem,
        };
    }

    private static CaCertificateRequestBody CertificateRequest() => new()
    {
        PublicKey = SshKeyFactory.GenerateEd25519().PublicKeyLine("test"),
        TtlSeconds = 300,
        Principals = ["alice"],
        Audit = CaTestData.Audit(),
    };

    [Fact]
    public async Task NonAsciiBearerTokenIsRejectedBeforeAnyRequestIsSent()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path);
        using var client = ca.CreateClient();
        const string idempotency = "0123456789abcdef0123456789abcdef";
        var token = "令牌" + new string('密', 40);

        await Assert.ThrowsAsync<CaValidationException>(() =>
            client.EnrollAsync(EnrollmentRequest(), token, idempotency, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<CaValidationException>(() =>
            client.RequestCertificateAsync(CertificateRequest(), token, idempotency, TestContext.Current.CancellationToken));

        Assert.Empty(ca.Requests);
    }

    [Fact]
    public async Task EnrollmentRejectsANonAsciiDeviceTokenTheClientCannotSend()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path)
        {
            DeviceTokenOverride = "令牌" + new string('密', 40),
        };
        using var client = ca.CreateClient();

        await Assert.ThrowsAsync<CaProtocolException>(() =>
            client.EnrollAsync(EnrollmentRequest(), ca.EnrollmentToken, "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task EnrollSendsBearerOneTimeTokenAndIdempotencyKey()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path);
        using var client = ca.CreateClient();
        const string idempotency = "0123456789abcdef0123456789abcdef";

        var response = await client.EnrollAsync(EnrollmentRequest(), ca.EnrollmentToken, idempotency, TestContext.Current.CancellationToken);

        Assert.Equal(CaTestData.DeviceUuid, response.DeviceUuid);
        Assert.True(response.ApprovalCapable);
        var request = Assert.Single(ca.Requests);
        Assert.Equal("/v1/devices/enroll", request.Path);
        Assert.Equal("Bearer " + ca.EnrollmentToken, request.Headers["Authorization"]);
        Assert.Equal(idempotency, request.Headers["Idempotency-Key"]);
        var body = JsonNode.Parse(request.Body)!;
        Assert.Equal("WINDOWS_GUI", body["client_type"]!.GetValue<string>());
        Assert.Equal("WINDOWS", body["platform"]!.GetValue<string>());
        Assert.Equal(CaTestData.SubjectUuid, body["subject_uuid"]!.GetValue<string>());
        Assert.Contains("BEGIN CERTIFICATE REQUEST", body["csr_pem"]!.GetValue<string>());
        Assert.Null(body["subject_type"]); // not part of the enrollment schema
    }

    [Fact]
    public async Task EnrollRejectsMismatchedDeviceUuid()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path) { EnrollmentDeviceUuidOverride = Guid.NewGuid().ToString("D") };
        using var client = ca.CreateClient();
        await Assert.ThrowsAsync<CaProtocolException>(() =>
            client.EnrollAsync(EnrollmentRequest(), ca.EnrollmentToken, "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task CertificateRequestAndPollUseTheDeviceToken()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path);
        using var client = ca.CreateClient();
        const string token = "device-token-aaaaaaaaaaaaaaaaaaaaaaaa";

        var receipt = await client.RequestCertificateAsync(CertificateRequest(), token, "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken);
        Assert.Equal(CaRequestStatus.Pending, receipt.Status);
        Assert.StartsWith("/v1/certificates/", receipt.PollUrl);

        var poll = await client.PollCertificateAsync(receipt.RequestId, token, null, 5, TestContext.Current.CancellationToken);
        Assert.False(poll.NotModified);
        Assert.Equal(CaRequestStatus.Issued, poll.Status!.Status);
        Assert.NotNull(poll.Status.Certificate);
        Assert.Contains("Bearer " + token,
            ca.Requests.Single(r => r.Path == "/v1/certificates").Headers["Authorization"]);
        Assert.Contains("wait_seconds=5",
            ca.Requests.Last(r => r.Path.StartsWith("/v1/certificates/", StringComparison.Ordinal)).Path);
    }

    [Fact]
    public async Task PollHandles304WithoutBody()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path) { ReturnNotModified = true };
        using var client = ca.CreateClient();
        var receipt = await client.RequestCertificateAsync(CertificateRequest(), "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken);

        var first = await client.PollCertificateAsync(receipt.RequestId, "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", null, 0, TestContext.Current.CancellationToken);
        Assert.False(first.NotModified);
        var second = await client.PollCertificateAsync(receipt.RequestId, "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", first.ETag, 0, TestContext.Current.CancellationToken);
        Assert.True(second.NotModified);
    }

    [Fact]
    public async Task UnauthorizedFailsClosedWithoutRetrying()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path) { ForceUnauthorized = true };
        using var client = ca.CreateClient();
        var ex = await Assert.ThrowsAsync<CaAuthenticationException>(() =>
            client.PollCertificateAsync(Guid.NewGuid().ToString("D"), "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", null, 0, TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.Unauthorized, ex.StatusCode);
        Assert.True(ex.RequiresEnrollment);
        Assert.Equal("UNAUTHENTICATED", ex.Problem!.Code);
        Assert.Single(ca.Requests);
    }

    [Fact]
    public async Task ForbiddenIsAlsoTerminal()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path) { ForceForbidden = true };
        using var client = ca.CreateClient();
        var ex = await Assert.ThrowsAsync<CaAuthenticationException>(() =>
            client.RequestCertificateAsync(CertificateRequest(), "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.Forbidden, ex.StatusCode);
        Assert.Single(ca.Requests);
    }

    [Fact]
    public async Task ProblemDetailsAreParsed()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path)
        {
            CertificateRequestProblem = (HttpStatusCode.UnprocessableEntity, "TTL_OUT_OF_POLICY"),
        };
        using var client = ca.CreateClient();
        var ex = await Assert.ThrowsAsync<CaProblemException>(() =>
            client.RequestCertificateAsync(CertificateRequest(), "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken));
        Assert.Equal("TTL_OUT_OF_POLICY", ex.Code);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, ex.StatusCode);
        Assert.Equal("req-1", ex.RequestId);
        Assert.Single(ca.Requests);
    }

    [Fact]
    public async Task Transient503IsRetriedWithTheSameIdempotencyKey()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path) { TransientCertificateFailures = 1 };
        // MaxRetries defaults to 0 via CreateClient; construct one with a retry.
        using var retryClient = new CaClient(new CaClientOptions
        {
            BaseUri = new Uri("https://ca.test"),
            Trust = ca.TrustBundle(),
            MaxRetries = 1,
        }, ca.Handler);
        const string idempotency = "0123456789abcdef0123456789abcdef";
        var receipt = await retryClient.RequestCertificateAsync(CertificateRequest(), "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", idempotency, TestContext.Current.CancellationToken);
        Assert.Equal(CaRequestStatus.Pending, receipt.Status);
        var attempts = ca.Requests.Where(r => r.Path == "/v1/certificates").ToList();
        Assert.Equal(2, attempts.Count);
        Assert.All(attempts, r => Assert.Equal(idempotency, r.Headers["Idempotency-Key"]));
        Assert.Equal(2, ca.CertificateRequestCount); // the 503 and the retry both reached the CA
    }

    [Fact]
    public async Task DiagnosticsNeverContainTokens()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path) { TransientCertificateFailures = 1 };
        var diagnostics = new List<string>();
        using var client = new CaClient(new CaClientOptions
        {
            BaseUri = new Uri("https://ca.test"),
            Trust = ca.TrustBundle(),
            MaxRetries = 1,
            Diagnostics = diagnostics.Add,
        }, ca.Handler);
        const string deviceToken = "device-token-secret-aaaaaaaaaaaaaaaa";
        await client.RequestCertificateAsync(CertificateRequest(), deviceToken, "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken);
        Assert.NotEmpty(diagnostics);
        Assert.All(diagnostics, message => Assert.DoesNotContain(deviceToken, message));
        Assert.All(diagnostics, message => Assert.DoesNotContain(ca.EnrollmentToken, message));
    }

    [Fact]
    public async Task InvalidIdempotencyKeyIsRefusedBeforeAnyRequest()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path);
        using var client = ca.CreateClient();
        await Assert.ThrowsAsync<CaValidationException>(() =>
            client.RequestCertificateAsync(CertificateRequest(), "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", "short", TestContext.Current.CancellationToken));
        Assert.Empty(ca.Requests);
    }

    [Fact]
    public async Task RequestValidationRejectsUuidPrincipalsBeforeSending()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path);
        using var client = ca.CreateClient();
        var request = new CaCertificateRequestBody
        {
            PublicKey = SshKeyFactory.GenerateEd25519().PublicKeyLine("test"),
            TtlSeconds = 300,
            Principals = [CaTestData.DeviceUuid],
            Audit = CaTestData.Audit(),
        };
        await Assert.ThrowsAsync<CaValidationException>(() =>
            client.RequestCertificateAsync(request, "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken));
        Assert.Empty(ca.Requests);
    }

    [Fact]
    public async Task OversizedResponseIsAProtocolError()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path);
        using var client = new CaClient(new CaClientOptions
        {
            BaseUri = new Uri("https://ca.test"),
            Trust = ca.TrustBundle(),
            MaxRetries = 0,
        }, new AuditHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(new byte[CaClient.MaxResponseBytes + 1]),
        }));

        await Assert.ThrowsAsync<CaProtocolException>(() =>
            client.RequestCertificateAsync(CertificateRequest(), "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task OversizedChunkedResponseIsStoppedByTheStreamingLimit()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path);
        using var body = new NonSeekableZeroStream(CaClient.MaxResponseBytes + 4096);
        using var client = new CaClient(new CaClientOptions
        {
            BaseUri = new Uri("https://ca.test"),
            Trust = ca.TrustBundle(),
            MaxRetries = 0,
        }, new AuditHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            // No Content-Length: the response is only bounded by the streaming reader.
            Content = new StreamContent(body),
        }));

        await Assert.ThrowsAsync<CaProtocolException>(() =>
            client.RequestCertificateAsync(CertificateRequest(), "device-token-aaaaaaaaaaaaaaaaaaaaaaaa", "0123456789abcdef0123456789abcdef", TestContext.Current.CancellationToken));
        Assert.InRange(body.BytesRead, CaClient.MaxResponseBytes, CaClient.MaxResponseBytes + 16 * 1024);
    }

    [Fact]
    public async Task EnrollmentCertificateThatDoesNotMatchTheCsrIsAProtocolError()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path) { MismatchDeviceCertificate = true };
        var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
        using var client = ca.CreateClient();

        await Assert.ThrowsAsync<CaProtocolException>(() =>
            new CaEnrollmentService(client, store).EnrollAsync(CaTestData.Spec(), new CaEnrollmentToken(ca.EnrollmentToken, null, null), TestContext.Current.CancellationToken));

        Assert.False(store.HasIdentity);
    }
}

/// <summary>An endless-ish zero stream without a seekable length, so HttpClient cannot pre-buffer it.</summary>
internal sealed class NonSeekableZeroStream(long length) : Stream
{
    public long BytesRead { get; private set; }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        var remaining = length - BytesRead;
        if (remaining <= 0)
        {
            return 0;
        }
        var read = (int)Math.Min(count, remaining);
        Array.Clear(buffer, offset, read);
        BytesRead += read;
        return read;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
