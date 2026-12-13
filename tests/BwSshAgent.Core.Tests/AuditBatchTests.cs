using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

public class AuditBatchTests
{
    private sealed class Harness : IAsyncDisposable
    {
        public required CaDeviceIdentity Identity { get; init; }
        public required CaAuditSigner Signer { get; init; }
        public required ECDsa PublicKey { get; init; }

        public static Task<Harness> CreateAsync()
        {
            var identity = AuditTestSupport.Identity();
            using var certificate = identity.CreateClientCertificate();
            var publicKey = ECDsa.Create(certificate.GetECDsaPublicKey()!.ExportParameters(false));
            return Task.FromResult(new Harness
            {
                Identity = identity,
                Signer = new CaAuditSigner(identity),
                PublicKey = publicKey,
            });
        }

        public ValueTask DisposeAsync()
        {
            Signer.Dispose();
            PublicKey.Dispose();
            return ValueTask.CompletedTask;
        }
    }

    [Fact]
    public async Task SignedBatchUsesRegisteredDeviceKeyAndVerifies()
    {
        await using var harness = await Harness.CreateAsync();
        var events = new[] { AuditTestSupport.Event(1), AuditTestSupport.IssuedEvent(2) };
        var batchId = Guid.NewGuid().ToString("D");
        var sentAt = new DateTimeOffset(2026, 12, 9, 8, 10, 0, TimeSpan.Zero);

        var signed = harness.Signer.Sign(batchId, sentAt, events);

        Assert.Equal("ECDSA_P256", signed.Batch.Signature.Algorithm);
        Assert.Equal(harness.Identity.DeviceUuid, signed.Batch.Signature.KeyId);
        Assert.Equal(batchId, signed.Batch.BatchId);
        Assert.Equal(sentAt, signed.Batch.SentAt);
        Assert.Equal("2026-12-09T08:10:00Z", UtcTimestampConverter.FormatTimestamp(signed.Batch.SentAt));
        Assert.Equal(
            Convert.ToHexStringLower(SHA256.HashData(signed.CanonicalBytes)),
            signed.Batch.Signature.BatchHash);
        Assert.True(CaAuditSigner.Verify(signed.Batch, harness.PublicKey));
    }

    [Fact]
    public async Task CanonicalPayloadIsExactlyBatchIdDeviceSentAtAndEvents()
    {
        await using var harness = await Harness.CreateAsync();
        var signed = harness.Signer.Sign(
            Guid.NewGuid().ToString("D"),
            new DateTimeOffset(2026, 12, 9, 8, 10, 0, TimeSpan.Zero),
            [AuditTestSupport.Event(1)]);

        var canonical = Encoding.UTF8.GetString(signed.CanonicalBytes);
        Assert.StartsWith("{\"batch_id\":", canonical);
        Assert.Contains(",\"device_uuid\":", canonical);
        Assert.Contains(",\"events\":[", canonical);
        Assert.Contains(",\"sent_at\":", canonical);
        Assert.DoesNotContain("signature", canonical);
        Assert.DoesNotContain("batch_hash", canonical);
        Assert.DoesNotContain("signed_at", canonical);
        Assert.DoesNotContain("+00:00", canonical);
        Assert.Contains("Z", canonical);
    }

    [Fact]
    public async Task SerializedEventAndBatchValidateAgainstTheContractSchemas()
    {
        await using var harness = await Harness.CreateAsync();
        var request = AuditTestSupport.Event(1);
        var issued = AuditTestSupport.IssuedEvent(2);
        var hop = AuditTestSupport.Event(3, viaHop: true);

        foreach (var e in new[] { request, issued, hop })
        {
            AuditSchema.ValidateEvent(e);
        }
        AuditSchema.ValidateContext(AuditTestSupport.Context());
        AuditSchema.ValidateContext(AuditTestSupport.Context(viaHop: true));

        var signed = harness.Signer.Sign(
            Guid.NewGuid().ToString("D"),
            new DateTimeOffset(2026, 12, 9, 8, 10, 0, TimeSpan.Zero),
            [request, issued, hop]);
        AuditSchema.ValidateBatch(signed.Batch);
    }

    [Fact]
    public async Task DIRECTEventsNeverCarryTransportHopFields()
    {
        await using var harness = await Harness.CreateAsync();
        var batch = harness.Signer.Sign(
            Guid.NewGuid().ToString("D"),
            new DateTimeOffset(2026, 12, 9, 8, 10, 0, TimeSpan.Zero),
            [AuditTestSupport.Event(1)]).Batch;

        var e = Assert.Single(batch.Events);
        Assert.Equal("DIRECT", e.ConnectionMode);
        Assert.Null(e.TransportHopUuid);
        Assert.Null(e.TransportHopHostname);
        Assert.Null(e.TransportHopIp);
        Assert.Null(e.TransportHopSessionId);
    }

    [Fact]
    public void CertificateIssuedCarriesEveryRequiredCertificateField()
    {
        var e = AuditTestSupport.IssuedEvent();

        Assert.Equal(CaAuditEventTypes.CertificateIssued, e.EventType);
        Assert.Equal("42", e.CertificateSerial);
        Assert.Equal("sshca:" + AuditTestSupport.RequestId, e.CertificateKeyId);
        Assert.Equal("ca-test", e.CaKeyId);
        Assert.NotNull(e.CertificateValidAfter);
        Assert.NotNull(e.CertificateValidBefore);
        Assert.Equal("ssh-ed25519", e.PublicKeyAlgorithm);
        Assert.StartsWith("SHA256:", e.PublicKeyFingerprintSha256);
        AuditSchema.ValidateEvent(e);
    }

    [Theory]
    [InlineData("not-a-uuid", "deploy")]
    [InlineData(AuditTestSupport.RequestId, "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d")]
    [InlineData(AuditTestSupport.RequestId, "a,b")]
    public void InvalidPrincipalsAreRejectedBeforeUpload(string requestId, string principal)
    {
        var e = CaAuditEventFactory.RequestReceived(
            AuditTestSupport.Context(), requestId, [principal], 300, DateTimeOffset.UtcNow);
        Assert.ThrowsAny<CaException>(() => CaAuditEventValidator.Validate(e));
    }

    [Fact]
    public void CertificateIssuedWithoutCertificateFieldsIsRejected()
    {
        var e = CaAuditEventFactory.IssuanceFailed(
            AuditTestSupport.Context(), AuditTestSupport.RequestId, ["deploy"], 300,
            DateTimeOffset.UtcNow, "denied");
        var invalid = CaAuditEventFactory.RequestReceived(
            AuditTestSupport.Context(), AuditTestSupport.RequestId, ["deploy"], 300, DateTimeOffset.UtcNow);
        Assert.Equal(CaAuditEventTypes.IssuanceFailed, e.EventType);
        Assert.Throws<CaAuditValidationException>(() => CaAuditEventValidator.Validate(
            CopyEventType(invalid, CaAuditEventTypes.CertificateIssued)));
    }

    internal static CaAuditEvent CopyEventType(CaAuditEvent source, string eventType) => new()
    {
        SchemaVersion = source.SchemaVersion,
        EventId = source.EventId,
        RequestId = source.RequestId,
        EventType = eventType,
        EventTime = source.EventTime,
        RecordedAt = source.RecordedAt,
        ConnectionMode = source.ConnectionMode,
        SubjectUuid = source.SubjectUuid,
        SubjectAccount = source.SubjectAccount,
        SubjectType = source.SubjectType,
        SubjectOwnerUuid = source.SubjectOwnerUuid,
        ApproverDeviceUuid = source.ApproverDeviceUuid,
        InitiatorUuid = source.InitiatorUuid,
        InitiatorHostname = source.InitiatorHostname,
        InitiatorIp = source.InitiatorIp,
        InitiatorPlatform = source.InitiatorPlatform,
        InitiatorAccount = source.InitiatorAccount,
        TargetUuid = source.TargetUuid,
        TargetHostname = source.TargetHostname,
        TargetIp = source.TargetIp,
        AppContext = source.AppContext,
        AppContextSource = source.AppContextSource,
        TransportHopUuid = source.TransportHopUuid,
        TransportHopHostname = source.TransportHopHostname,
        TransportHopIp = source.TransportHopIp,
        TransportHopSessionId = source.TransportHopSessionId,
        Principals = source.Principals,
        TtlSeconds = source.TtlSeconds,
        RequestOrigin = source.RequestOrigin,
    };
}
