using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

public class AuditUploaderTests
{
    private sealed class Harness : IAsyncDisposable
    {
        public required CaTempDirectory Dir { get; init; }
        public required CaTrustBundle Trust { get; init; }
        public required CaDeviceIdentity Identity { get; init; }
        public required CaAuditSigner Signer { get; init; }
        public required CaAuditOutbox Outbox { get; init; }

        public static Task<Harness> CreateAsync()
        {
            var dir = new CaTempDirectory();
            var identity = AuditTestSupport.Identity();
            var outbox = AuditTestSupport.CreateOutbox(dir, plainText: true);
            return Task.FromResult(new Harness
            {
                Dir = dir,
                Trust = AuditTestSupport.Trust(),
                Identity = identity,
                Signer = new CaAuditSigner(identity),
                Outbox = outbox,
            });
        }

        public CaClient Client(AuditHttpHandler handler) =>
            new(new CaClientOptions
            {
                BaseUri = new Uri("https://ca.test"),
                Trust = Trust,
                MaxRetries = 0,
            }, handler);

        public CaAuditUploader Uploader(
            CaClient client,
            int maxAttempts = 3,
            Func<TimeSpan, CancellationToken, Task>? sleep = null,
            int maxBatch = CaAuditUploader.MaxBatchEvents) =>
            new(new CaAuditUploaderOptions
            {
                Outbox = Outbox,
                ClientFactory = () => client,
                Signer = Signer,
                DeviceToken = Identity.DeviceToken,
                MaxAttempts = maxAttempts,
                MaxBatch = maxBatch,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromSeconds(10),
                Sleep = sleep ?? ((_, _) => Task.CompletedTask),
            });

        public ValueTask DisposeAsync()
        {
            Signer.Dispose();
            Outbox.Dispose();
            Trust.Dispose();
            Dir.Dispose();
            return ValueTask.CompletedTask;
        }

        public void Append(int count = 1)
        {
            Outbox.Append(Enumerable.Range(1, count).Select(i => AuditTestSupport.Event(i)).ToArray());
        }
    }

    private static HttpResponseMessage Accept(HttpRequestMessage request)
    {
        var node = JsonNode.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult())!;
        var count = node["events"]!.AsArray().Count;
        return Json(HttpStatusCode.Accepted, new JsonObject
        {
            ["batch_id"] = node["batch_id"]!.GetValue<string>(),
            ["accepted"] = count,
            ["duplicates"] = 0,
            ["rejected"] = new JsonArray(),
        });
    }

    private static HttpResponseMessage Problem(
        HttpStatusCode status,
        string code,
        int? retryAfterSeconds = null)
    {
        var response = Json(status, new JsonObject
        {
            ["type"] = "about:blank",
            ["title"] = code,
            ["status"] = (int)status,
            ["code"] = code,
            ["detail"] = "audit request rejected",
        });
        if (retryAfterSeconds is { } seconds)
        {
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(
                TimeSpan.FromSeconds(seconds));
        }
        return response;
    }

    private static HttpResponseMessage Json(HttpStatusCode status, JsonObject body) =>
        new(status)
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
        };

    [Fact]
    public async Task AcceptedBatchIsDeletedAndReceiptCounted()
    {
        await using var harness = await Harness.CreateAsync();
        harness.Append(2);
        var handler = new AuditHttpHandler(Accept);

        var result = await harness.Uploader(harness.Client(handler)).RunAsync(CancellationToken.None);

        Assert.Equal(1, result.Batches);
        Assert.Equal(2, result.Accepted);
        Assert.Equal(0, result.Rejected);
        Assert.Equal(0, harness.Outbox.Stats().Pending);
        Assert.Null(harness.Outbox.Inflight());
        var request = Assert.Single(handler.Requests);
        Assert.Equal("/v1/audit/events", request.Path);
        var body = JsonNode.Parse(request.Body)!;
        Assert.Equal(body["batch_id"]!.GetValue<string>(), request.Idempotency);
        Assert.Equal("ECDSA_P256", body["signature"]!["algorithm"]!.GetValue<string>());
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "VALIDATION_FAILED")]
    [InlineData(HttpStatusCode.UnprocessableEntity, "DUPLICATE")]
    public async Task PermanentRejectionIsRecordedWithoutRetry(HttpStatusCode status, string code)
    {
        await using var harness = await Harness.CreateAsync();
        harness.Append();
        var handler = new AuditHttpHandler(_ => Problem(status, code));

        var result = await harness.Uploader(harness.Client(handler)).RunAsync(CancellationToken.None);

        Assert.Single(handler.Requests);
        Assert.Equal(1, result.Rejected);
        Assert.Equal(0, harness.Outbox.Stats().Pending);
        var rejection = Assert.Single(harness.Outbox.Rejected());
        Assert.Equal(code, rejection.Code);
        Assert.Null(harness.Outbox.Inflight());
    }

    [Fact]
    public async Task PayloadTooLargeSplitsUntilEachBatchIsAccepted()
    {
        await using var harness = await Harness.CreateAsync();
        harness.Append(4);
        var handler = new AuditHttpHandler(request =>
        {
            var body = JsonNode.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult())!;
            return body["events"]!.AsArray().Count > 1
                ? Problem(HttpStatusCode.RequestEntityTooLarge, "PAYLOAD_TOO_LARGE")
                : Accept(request);
        });

        var result = await harness.Uploader(harness.Client(handler)).RunAsync(CancellationToken.None);

        Assert.Equal(4, result.Accepted);
        Assert.Equal(0, harness.Outbox.Stats().Pending);
        Assert.Equal(0, harness.Outbox.Stats().Rejected);
        Assert.Equal(7, handler.Requests.Count); // 1 + 2 + 4
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "UNAUTHENTICATED")]
    [InlineData(HttpStatusCode.Forbidden, "FORBIDDEN")]
    public async Task UnauthorizedFailsLoudlyAndKeepsEveryEvent(HttpStatusCode status, string code)
    {
        await using var harness = await Harness.CreateAsync();
        harness.Append();
        var handler = new AuditHttpHandler(_ => Problem(status, code));

        await Assert.ThrowsAsync<CaAuditUnauthorizedException>(
            () => harness.Uploader(harness.Client(handler)).RunAsync(CancellationToken.None));

        Assert.Equal(1, harness.Outbox.Stats().Pending);
        Assert.NotNull(harness.Outbox.Inflight());
    }

    [Fact]
    public async Task RetryAfterIsHonoredBeforeSuccess()
    {
        await using var harness = await Harness.CreateAsync();
        harness.Append();
        var calls = 0;
        var handler = new AuditHttpHandler(_ =>
            ++calls == 1
                ? Problem(HttpStatusCode.TooManyRequests, "RATE_LIMITED", retryAfterSeconds: 2)
                : Accept(_));
        var delays = new List<TimeSpan>();

        var result = await harness.Uploader(
            harness.Client(handler),
            sleep: (delay, _) =>
            {
                delays.Add(delay);
                return Task.CompletedTask;
            }).RunAsync(CancellationToken.None);

        Assert.Equal(1, result.Accepted);
        Assert.Equal(2, calls);
        Assert.Equal([TimeSpan.FromSeconds(2)], delays);
    }

    [Fact]
    public async Task ServerErrorsRetryWithBackoffThenKeepTheInflightMarker()
    {
        await using var harness = await Harness.CreateAsync();
        harness.Append();
        var handler = new AuditHttpHandler(_ =>
            Problem(HttpStatusCode.InternalServerError, "INTERNAL_ERROR"));
        var delays = new List<TimeSpan>();

        await Assert.ThrowsAsync<CaAuditTransientException>(() => harness.Uploader(
            harness.Client(handler),
            maxAttempts: 3,
            sleep: (delay, _) =>
            {
                delays.Add(delay);
                return Task.CompletedTask;
            }).RunAsync(CancellationToken.None));

        Assert.Equal(3, handler.Requests.Count);
        Assert.Equal(1, harness.Outbox.Stats().Pending);
        Assert.NotNull(harness.Outbox.Inflight());
        Assert.Equal(2, delays.Count);
        Assert.True(delays[1] > delays[0]);
    }

    [Fact]
    public async Task RestartReplaysTheIdenticalBatchBytes()
    {
        await using var harness = await Harness.CreateAsync();
        harness.Append(2);
        var firstHandler = new AuditHttpHandler(_ =>
            Problem(HttpStatusCode.ServiceUnavailable, "SERVICE_UNAVAILABLE"));

        await Assert.ThrowsAsync<CaAuditTransientException>(() =>
            harness.Uploader(harness.Client(firstHandler), maxAttempts: 1)
                .RunAsync(CancellationToken.None));
        var firstBody = Assert.Single(firstHandler.Requests).Body;
        var pinned = Assert.IsType<CaAuditBatchState>(harness.Outbox.Inflight());

        var secondHandler = new AuditHttpHandler(Accept);
        var result = await harness.Uploader(harness.Client(secondHandler))
            .RunAsync(CancellationToken.None);

        var secondBody = Assert.Single(secondHandler.Requests).Body;
        Assert.True(result.Resumed);
        Assert.Equal(firstBody, secondBody);
        Assert.Equal(pinned.BatchId, JsonNode.Parse(secondBody)!["batch_id"]!.GetValue<string>());
        Assert.Equal(0, harness.Outbox.Stats().Pending);
    }

    [Fact]
    public async Task SameCanonicalBatchProducesTheSameSignature()
    {
        await using var harness = await Harness.CreateAsync();
        var id = Guid.NewGuid().ToString("D");
        var sentAt = new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.Zero);
        var events = new[] { AuditTestSupport.Event(1), AuditTestSupport.Event(2) };

        var first = harness.Signer.Sign(id, sentAt, events);
        var second = harness.Signer.Sign(id, sentAt, events);

        Assert.Equal(first.Batch.Signature.Signature, second.Batch.Signature.Signature);
        Assert.Equal(first.Batch.Signature.BatchHash, second.Batch.Signature.BatchHash);
    }

    [Fact]
    public async Task ReceiptThatDoesNotAccountForEveryEventKeepsTheBatchBuffered()
    {
        await using var harness = await Harness.CreateAsync();
        harness.Append(2);
        var handler = new AuditHttpHandler(request =>
        {
            var body = JsonNode.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult())!;
            return Json(HttpStatusCode.Accepted, new JsonObject
            {
                ["batch_id"] = body["batch_id"]!.GetValue<string>(),
                ["accepted"] = 1,
                ["duplicates"] = 0,
                ["rejected"] = new JsonArray(),
            });
        });

        await Assert.ThrowsAsync<CaProtocolException>(
            () => harness.Uploader(harness.Client(handler)).RunAsync(CancellationToken.None));

        Assert.Single(handler.Requests);
        Assert.Equal(2, harness.Outbox.Stats().Pending);
        Assert.NotNull(harness.Outbox.Inflight());
    }

    [Fact]
    public void SignAfterDisposeIsRetryableInsteadOfLookingPermanent()
    {
        var signer = new CaAuditSigner(AuditTestSupport.Identity());
        signer.Dispose();

        var ex = Assert.Throws<CaTransientException>(() =>
            signer.Sign(Guid.NewGuid().ToString("D"), DateTimeOffset.UtcNow, [AuditTestSupport.Event()]));

        // A zeroed key must never produce a "bad signature" that the uploader classifies as a permanent
        // rejection and deletes.
        Assert.Equal(CaAuditFailure.Retry, CaAuditUploader.Classify(ex));
    }

    [Fact]
    public async Task DisposedSignerKeepsTheBatchBufferedInsteadOfDeletingIt()
    {
        await using var harness = await Harness.CreateAsync();
        harness.Append();
        harness.Signer.Dispose();
        var handler = new AuditHttpHandler(Accept);

        await Assert.ThrowsAsync<CaTransientException>(
            () => harness.Uploader(harness.Client(handler)).RunAsync(CancellationToken.None));

        Assert.Empty(handler.Requests);
        Assert.Equal(1, harness.Outbox.Stats().Pending);
        Assert.Empty(harness.Outbox.Rejected());
        Assert.Null(harness.Outbox.Inflight());
    }

    [Fact]
    public async Task DisposingDuringSigningNeverProducesAnInvalidSignature()
    {
        var identity = AuditTestSupport.Identity();
        var signer = new CaAuditSigner(identity);
        using var certificate = identity.CreateClientCertificate();
        using var publicKey = certificate.GetECDsaPublicKey()!;
        var batchId = Guid.NewGuid().ToString("D");
        var sentAt = new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.Zero);
        var events = new[] { AuditTestSupport.Event(1) };

        // A baseline signature proves Verify works with this key.
        var before = signer.Sign(batchId, sentAt, events);
        Assert.True(CaAuditSigner.Verify(before.Batch, publicKey));

        using var firstSigned = new ManualResetEventSlim();
        var signing = Enumerable.Range(0, 32).Select(_ => Task.Run(() =>
        {
            try
            {
                var signed = signer.Sign(batchId, sentAt, events);
                firstSigned.Set();
                return signed;
            }
            catch (CaTransientException)
            {
                return null;
            }
        })).ToList();
        // Force at least one concurrent Sign to complete before Dispose starts, so the assertion
        // below cannot pass vacuously when every racing call loses to the dispose.
        Assert.True(firstSigned.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        var disposed = Task.Run(signer.Dispose, TestContext.Current.CancellationToken);
        var results = await Task.WhenAll(signing);
        await disposed;

        var signedBatches = results.OfType<CaSignedAuditBatch>().ToList();
        Assert.NotEmpty(signedBatches);
        Assert.All(signedBatches,
            batch => Assert.True(CaAuditSigner.Verify(batch.Batch, publicKey)));
    }
}
