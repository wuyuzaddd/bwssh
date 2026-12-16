using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;

namespace BwSshAgent.Core.Ca;

/// <summary>Signed audit batch plus the exact canonical bytes the signature covers.</summary>
public sealed record CaSignedAuditBatch(CaAuditEventBatch Batch, byte[] CanonicalBytes);

/// <summary>
/// Signs <c>{batch_id, device_uuid, sent_at, events}</c> with the registered ECDSA P-256 enrollment key
/// (the mTLS device key from T76) and pins <c>key_id</c> to the device UUID. The signature covers the
/// RFC 8785 canonical bytes, not the hex <c>batch_hash</c>.
/// </summary>
public sealed class CaAuditSigner : IDisposable
{
    public const string Algorithm = "ECDSA_P256";

    private readonly X509Certificate2 _certificate;
    private readonly ECDsa _key;
    private readonly ECPrivateKeyParameters _signingKey;
    private readonly Lock _signGate = new();
    private bool _disposed;

    public CaAuditSigner(CaDeviceIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!CaAuditEventRules.IsUuid(identity.DeviceUuid))
        {
            throw new CaConfigurationException("The enrolled device UUID is invalid for audit signing.");
        }
        _certificate = identity.CreateClientCertificate();
        _key = _certificate.GetECDsaPrivateKey()
               ?? throw new CaConfigurationException("The enrolled device key is not an ECDSA private key.");
        if (_key.KeySize != 256)
        {
            _key.Dispose();
            _certificate.Dispose();
            throw new CaConfigurationException("The enrolled device key is not ECDSA P-256.");
        }
        var parameters = _key.ExportParameters(includePrivateParameters: true);
        try
        {
            var named = SecNamedCurves.GetByName("secp256r1");
            var domain = new ECDomainParameters(named.Curve, named.G, named.N, named.H);
            _signingKey = new ECPrivateKeyParameters(new BigInteger(1, parameters.D), domain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(parameters.D);
        }
        DeviceUuid = identity.DeviceUuid;
    }

    public string DeviceUuid { get; }

    public CaSignedAuditBatch Sign(
        string batchId,
        DateTimeOffset sentAt,
        IReadOnlyList<CaAuditEvent> events)
    {
        // Serialize with Dispose so the key can never be zeroed halfway through a signature. After
        // disposal Sign must fail retryably: a zeroed key would otherwise produce a "malformed
        // signature" that the uploader classifies as a permanent rejection and deletes.
        lock (_signGate)
        {
            if (_disposed)
            {
                throw new CaTransientException(
                    "The audit signer was disposed; the batch stays buffered for the next run.",
                    TimeSpan.Zero);
            }
            if (!CaAuditEventRules.IsUuid(batchId))
            {
                throw new CaConfigurationException("batch_id must be a canonical UUID.");
            }
            if (sentAt == default)
            {
                throw new CaConfigurationException("sent_at is required.");
            }
            if (events.Count is < 1 or > CaAuditUploader.MaxBatchEvents)
            {
                throw new CaConfigurationException(
                    $"An audit batch needs 1-{CaAuditUploader.MaxBatchEvents} events.");
            }
            var utc = sentAt.ToUniversalTime();
            foreach (var e in events)
            {
                CaAuditEventValidator.Validate(e);
                if (e.EventType == CaAuditEventTypes.BreakGlassActivation &&
                    e.RecordedAt.ToUniversalTime() > utc)
                {
                    throw new CaValidationException(
                        "BREAK_GLASS_ACTIVATION RecordedAt must be <= batch sent_at.");
                }
            }
            var canonical = CanonicalBatchPayload(batchId, DeviceUuid, utc, events);
            var hash = SHA256.HashData(canonical);
            var signature = SignDeterministic(hash);
            var batch = new CaAuditEventBatch
            {
                BatchId = batchId,
                DeviceUuid = DeviceUuid,
                SentAt = utc,
                Events = events,
                Signature = new CaAuditBatchSignature
                {
                    Algorithm = Algorithm,
                    KeyId = DeviceUuid,
                    Signature = Convert.ToBase64String(signature),
                    SignedAt = utc,
                    BatchHash = Convert.ToHexStringLower(hash),
                },
            };
            return new CaSignedAuditBatch(batch, canonical);
        }
    }

    /// <summary>
    /// RFC 6979 deterministic ECDSA so a crash/restart replay produces the exact same request body,
    /// including the signature. DER encoding matches the CA's <c>ecdsa.VerifyASN1</c>.
    /// </summary>
    private byte[] SignDeterministic(byte[] digest)
    {
        var signer = new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest()));
        signer.Init(true, _signingKey);
        var rs = signer.GenerateSignature(digest);
        return new DerSequence(new DerInteger(rs[0]), new DerInteger(rs[1])).GetEncoded();
    }

    /// <summary>RFC 8785 bytes of exactly <c>{batch_id, device_uuid, sent_at, events}</c>.</summary>
    public static byte[] CanonicalBatchPayload(
        string batchId,
        string deviceUuid,
        DateTimeOffset sentAt,
        IReadOnlyList<CaAuditEvent> events)
    {
        var payload = new BatchPayload
        {
            BatchId = batchId,
            DeviceUuid = deviceUuid,
            SentAt = sentAt.ToUniversalTime(),
            Events = events,
        };
        var raw = JsonSerializer.SerializeToUtf8Bytes(payload, CaAuditJson.Options);
        return CaAuditCanonicalJson.Canonicalize(raw);
    }

    /// <summary>Test and mock-CA verifier. Production verification happens at the CA.</summary>
    public static bool Verify(CaAuditEventBatch batch, ECDsa publicKey)
    {
        ArgumentNullException.ThrowIfNull(batch);
        ArgumentNullException.ThrowIfNull(publicKey);
        if (batch.Signature.Algorithm != Algorithm || batch.Signature.KeyId != batch.DeviceUuid)
        {
            return false;
        }
        var canonical = CanonicalBatchPayload(
            batch.BatchId, batch.DeviceUuid, batch.SentAt, batch.Events);
        var hash = Convert.ToHexStringLower(SHA256.HashData(canonical));
        if (!string.Equals(hash, batch.Signature.BatchHash, StringComparison.Ordinal))
        {
            return false;
        }
        try
        {
            var signature = Convert.FromBase64String(batch.Signature.Signature);
            return publicKey.VerifyData(
                canonical, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>Test seam: the BouncyCastle signing key so a test can prove Dispose zeroes it.</summary>
    internal BigInteger SigningKeyDForTest => _signingKey.D;

    public void Dispose()
    {
        lock (_signGate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            // BouncyCastle's ECPrivateKeyParameters has no Clear/Dispose API and its BigInteger keeps the
            // scalar in an internal uint[]; zero that magnitude and the sign so the copied device key
            // does not linger in memory until GC. Best effort: a future BouncyCastle layout may move the fields.
            TryClearBigInteger(_signingKey.D);
            _key.Dispose();
            _certificate.Dispose();
        }
    }

    internal static bool TryClearBigInteger(BigInteger value)
    {
        ArgumentNullException.ThrowIfNull(value);
        try
        {
            var type = typeof(BigInteger);
            if (type.GetField("magnitude", BindingFlags.Instance | BindingFlags.NonPublic)
                    ?.GetValue(value) is Array magnitude)
            {
                Array.Clear(magnitude);
            }
            type.GetField("sign", BindingFlags.Instance | BindingFlags.NonPublic)?.SetValue(value, 0);
            return value.SignValue == 0;
        }
        catch (Exception ex) when (ex is FieldAccessException or InvalidOperationException or
                                       NotSupportedException or ArgumentException)
        {
            return false;
        }
    }

    private sealed class BatchPayload
    {
        [JsonPropertyName("batch_id")] public required string BatchId { get; init; }
        [JsonPropertyName("device_uuid")] public required string DeviceUuid { get; init; }
        [JsonPropertyName("sent_at")] public required DateTimeOffset SentAt { get; init; }
        [JsonPropertyName("events")] public required IReadOnlyList<CaAuditEvent> Events { get; init; }
    }
}
