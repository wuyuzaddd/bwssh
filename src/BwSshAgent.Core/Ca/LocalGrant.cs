using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// Contract v1.4.0 <c>CertificateRequest.local_grant</c>. A grant is remembered by this GUI client for
/// exactly one (device, process instance, target, principal, public-key fingerprint) scope and never
/// changes the certificate TTL or permits offline issuance.
/// </summary>
public sealed record CaLocalGrant
{
    [JsonPropertyName("grant_id")]
    public required string GrantId { get; init; }

    [JsonPropertyName("device_uuid")]
    public required string DeviceUuid { get; init; }

    [JsonPropertyName("process_identity")]
    public required string ProcessIdentity { get; init; }

    [JsonPropertyName("target_uuid")]
    public required string TargetUuid { get; init; }

    [JsonPropertyName("principal")]
    public required string Principal { get; init; }

    [JsonPropertyName("public_key_fingerprint_sha256")]
    public required string PublicKeyFingerprintSha256 { get; init; }

    [JsonPropertyName("issued_at")]
    [JsonConverter(typeof(UtcTimestampConverter))]
    public required DateTimeOffset IssuedAt { get; init; }

    [JsonPropertyName("expires_at")]
    [JsonConverter(typeof(UtcTimestampConverter))]
    public required DateTimeOffset ExpiresAt { get; init; }

    [JsonPropertyName("signature")]
    public string Signature { get; init; } = "";

    [JsonPropertyName("signature_key_id")]
    public string? SignatureKeyId { get; init; }

    /// <summary>
    /// Canonical UTF-8 payload signed by the enrolled device key:
    /// <c>grant_id|device_uuid|process_identity|target_uuid|principal|public_key_fingerprint_sha256|issued_at|expires_at</c>.
    /// Timestamps use UTC <c>time.RFC3339Nano</c> (trailing fractional zeros trimmed).
    /// </summary>
    public static string CanonicalPayload(CaLocalGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        return string.Join('|',
            grant.GrantId,
            grant.DeviceUuid,
            grant.ProcessIdentity,
            grant.TargetUuid,
            grant.Principal,
            grant.PublicKeyFingerprintSha256,
            UtcTimestampConverter.FormatTimestamp(grant.IssuedAt),
            UtcTimestampConverter.FormatTimestamp(grant.ExpiresAt));
    }

    /// <summary>Returns a copy signed by the enrolled ECDSA P-256 device key (the same key CA verifies).</summary>
    public CaLocalGrant Sign(CaDeviceIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!string.Equals(DeviceUuid, identity.DeviceUuid, StringComparison.Ordinal))
        {
            throw new CaValidationException("LocalGrant device_uuid does not match the enrolled device.");
        }
        var signature = CaLocalGrantSigner.Sign(identity, Encoding.UTF8.GetBytes(CanonicalPayload(this)));
        return this with { Signature = signature, SignatureKeyId = identity.DeviceUuid };
    }
}

/// <summary>Validation and lifetime rules shared by the LocalGrant store and certificate requests.</summary>
public static class CaLocalGrantRules
{
    public const int DefaultMinutes = 15;
    public const int MinMinutes = 1;
    public const int MaxMinutes = 1440;
    public const int MaxProcessIdentityLength = 256;
    public const int MaxSignatureKeyIdLength = 128;

    public static readonly TimeSpan MinLifetime = TimeSpan.FromMinutes(MinMinutes);
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromHours(24);

    public static int ClampMinutes(int minutes) => Math.Clamp(minutes, MinMinutes, MaxMinutes);

    public static int RequireMinutes(int minutes)
    {
        if (minutes is < MinMinutes or > MaxMinutes)
        {
            throw new CaValidationException(
                $"LocalGrant TTL must be between {MinMinutes} and {MaxMinutes} minutes (default {DefaultMinutes}).");
        }
        return minutes;
    }

    public static void ValidateShape(CaLocalGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        RequireUuid(grant.GrantId, "local_grant.grant_id");
        RequireUuid(grant.DeviceUuid, "local_grant.device_uuid");
        RequireUuid(grant.TargetUuid, "local_grant.target_uuid");
        if (string.IsNullOrWhiteSpace(grant.ProcessIdentity))
        {
            throw Invalid("local_grant.process_identity is required.");
        }
        var process = grant.ProcessIdentity.Trim();
        if (process.Length != grant.ProcessIdentity.Length ||
            grant.ProcessIdentity.EnumerateRunes().Count() > MaxProcessIdentityLength ||
            grant.ProcessIdentity.IndexOfAny(['\x00', '\r', '\n']) >= 0)
        {
            throw Invalid("local_grant.process_identity must be 1-256 characters without NUL/CR/LF.");
        }
        if (!CaPrincipal.IsValid(grant.Principal))
        {
            throw Invalid("local_grant.principal is not a valid principal.");
        }
        if (!CaAuditEventRules.IsFingerprint(grant.PublicKeyFingerprintSha256))
        {
            throw Invalid("local_grant.public_key_fingerprint_sha256 is invalid.");
        }
        if (grant.IssuedAt == default || grant.ExpiresAt == default)
        {
            throw Invalid("local_grant timestamps are required.");
        }
        var lifetime = grant.ExpiresAt - grant.IssuedAt;
        if (lifetime <= TimeSpan.Zero || lifetime > MaxLifetime)
        {
            throw Invalid("local_grant expires_at must be after issued_at and at most 24 hours later.");
        }
        if (string.IsNullOrEmpty(grant.Signature))
        {
            throw Invalid("local_grant.signature is required.");
        }
        if (grant.Signature.Length is < 16 or > 16384)
        {
            throw Invalid("local_grant.signature length is invalid.");
        }
        try
        {
            var bytes = Convert.FromBase64String(grant.Signature);
            if (bytes.Length == 0)
            {
                throw new FormatException();
            }
        }
        catch (FormatException)
        {
            throw Invalid("local_grant.signature must be base64.");
        }
        if (grant.SignatureKeyId is { } keyId && keyId.Length > MaxSignatureKeyIdLength)
        {
            throw Invalid("local_grant.signature_key_id is too long.");
        }
    }

    /// <summary>Validates the grant shape, client TTL window and its binding to the enclosing certificate request.</summary>
    public static void ValidateForRequest(CaLocalGrant grant, CaCertificateRequestBody request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateShape(grant);
        var lifetime = grant.ExpiresAt - grant.IssuedAt;
        if (lifetime < MinLifetime || lifetime > MaxLifetime)
        {
            throw Invalid("local_grant lifetime must be between 1 and 1440 minutes.");
        }
        if (!string.Equals(grant.DeviceUuid, request.Audit.InitiatorUuid, StringComparison.Ordinal))
        {
            throw Invalid("local_grant.device_uuid must match audit.Initiator_UUID.");
        }
        if (!string.Equals(grant.TargetUuid, request.Audit.TargetUuid, StringComparison.Ordinal))
        {
            throw Invalid("local_grant.target_uuid must match audit.Target_UUID.");
        }
        if (request.Principals is not { Count: 1 } ||
            !string.Equals(grant.Principal, request.Principals[0], StringComparison.Ordinal))
        {
            throw Invalid("local_grant.principal must match the single requested principal.");
        }
        if (string.IsNullOrEmpty(request.PublicKeyFingerprintSha256) ||
            !string.Equals(grant.PublicKeyFingerprintSha256, request.PublicKeyFingerprintSha256,
                StringComparison.Ordinal))
        {
            throw Invalid("local_grant.public_key_fingerprint_sha256 must match the requested public key.");
        }
    }

    /// <summary>True when every scope component matches exactly; no field is a wildcard.</summary>
    public static bool MatchesScope(CaLocalGrant grant, LocalGrantScope scope)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentNullException.ThrowIfNull(scope);
        return string.Equals(grant.DeviceUuid, scope.DeviceUuid, StringComparison.Ordinal) &&
               string.Equals(grant.ProcessIdentity, scope.ProcessIdentity, StringComparison.Ordinal) &&
               string.Equals(grant.TargetUuid, scope.TargetUuid, StringComparison.Ordinal) &&
               string.Equals(grant.Principal, scope.Principal, StringComparison.Ordinal) &&
               string.Equals(grant.PublicKeyFingerprintSha256, scope.PublicKeyFingerprintSha256,
                   StringComparison.Ordinal);
    }

    public static bool IsExpired(CaLocalGrant grant, DateTimeOffset now) => now >= grant.ExpiresAt;

    private static void RequireUuid(string? value, string field)
    {
        if (string.IsNullOrEmpty(value) || !Guid.TryParseExact(value, "D", out _))
        {
            throw Invalid($"{field} must be a canonical UUID.");
        }
    }

    private static CaValidationException Invalid(string message) => new(message);
}

/// <summary>Exact LocalGrant scope key. All five components are mandatory and compared ordinally.</summary>
public sealed record LocalGrantScope(
    string DeviceUuid,
    string ProcessIdentity,
    string TargetUuid,
    string Principal,
    string PublicKeyFingerprintSha256)
{
    public void Validate()
    {
        if (string.IsNullOrEmpty(DeviceUuid) || !Guid.TryParseExact(DeviceUuid, "D", out _))
        {
            throw new CaValidationException("LocalGrant scope device_uuid must be a canonical UUID.");
        }
        if (string.IsNullOrEmpty(TargetUuid) || !Guid.TryParseExact(TargetUuid, "D", out _))
        {
            throw new CaValidationException("LocalGrant scope target_uuid must be a canonical UUID.");
        }
        if (string.IsNullOrWhiteSpace(ProcessIdentity) ||
            ProcessIdentity.Length != ProcessIdentity.Trim().Length ||
            ProcessIdentity.EnumerateRunes().Count() > CaLocalGrantRules.MaxProcessIdentityLength ||
            ProcessIdentity.IndexOfAny(['\x00', '\r', '\n']) >= 0)
        {
            throw new CaValidationException("LocalGrant scope process_identity is invalid.");
        }
        if (!CaPrincipal.IsValid(Principal))
        {
            throw new CaValidationException("LocalGrant scope principal is invalid.");
        }
        if (!CaAuditEventRules.IsFingerprint(PublicKeyFingerprintSha256))
        {
            throw new CaValidationException("LocalGrant scope public key fingerprint is invalid.");
        }
    }
}

/// <summary>Device-key signing for LocalGrant payloads (ECDSA P-256, ASN.1 DER over SHA-256).</summary>
public static class CaLocalGrantSigner
{
    public static string Sign(CaDeviceIdentity identity, ReadOnlySpan<byte> payload)
    {
        ArgumentNullException.ThrowIfNull(identity);
        using var certificate = identity.CreateClientCertificate();
        using var key = certificate.GetECDsaPrivateKey()
                        ?? throw new CaConfigurationException("The enrolled device key is not an ECDSA private key.");
        if (key.KeySize != 256)
        {
            throw new CaConfigurationException("The enrolled device key is not ECDSA P-256.");
        }
        var signature = key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return Convert.ToBase64String(signature);
    }

    public static bool Verify(CaLocalGrant grant, ECDsa publicKey)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentNullException.ThrowIfNull(publicKey);
        try
        {
            var signature = Convert.FromBase64String(grant.Signature);
            var payload = Encoding.UTF8.GetBytes(CaLocalGrant.CanonicalPayload(grant));
            return publicKey.VerifyData(
                payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
