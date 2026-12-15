using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// A short-lived approver JWT obtained from the enterprise IdP/MDM. The raw bearer value is only
/// exposed to the approval client and is never persisted or logged; ToString is always redacted.
/// The token is bound to the enrolled device UUID and its mTLS certificate fingerprint.
/// </summary>
public sealed class CaApproverToken
{
    internal CaApproverToken(
        string value,
        string subject,
        string deviceUuid,
        string audience,
        IReadOnlyList<string> amr,
        DateTimeOffset authTime,
        DateTimeOffset expiresAt,
        string deviceMtlsFingerprintSha256)
    {
        Value = value;
        Subject = subject;
        DeviceUuid = deviceUuid;
        Audience = audience;
        Amr = amr;
        AuthTime = authTime;
        ExpiresAt = expiresAt;
        DeviceMtlsFingerprintSha256 = deviceMtlsFingerprintSha256;
    }

    internal string Value { get; }
    public string Subject { get; }
    public string DeviceUuid { get; }
    public string Audience { get; }
    public IReadOnlyList<string> Amr { get; }
    public DateTimeOffset AuthTime { get; }
    public DateTimeOffset ExpiresAt { get; }
    public string DeviceMtlsFingerprintSha256 { get; }

    public override string ToString() => "CaApproverToken(<redacted>)";

    /// <summary>
    /// Validates the claims the client can enforce: subject, device UUID, Windows Hello AMR,
    /// auth_time, audience, exp and a maximum five-minute token lifetime. Signature verification
    /// belongs to the CA/IdP; the client still rejects a structurally invalid or stale token.
    /// </summary>
    internal static CaApproverToken ParseJwt(
        string jwt,
        CaDeviceIdentity identity,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (string.IsNullOrWhiteSpace(jwt))
        {
            throw new CaApprovalException("The approver token is empty.");
        }
        jwt = CaJson.StripBom(jwt).Trim();
        if (jwt.Length is < 32 or > 8192 || !CaTokenRules.IsBearerSafe(jwt) ||
            jwt.Any(char.IsWhiteSpace))
        {
            throw new CaApprovalException("The approver token is malformed.");
        }
        var parts = jwt.Split('.');
        if (parts.Length != 3 || parts.Any(string.IsNullOrEmpty))
        {
            throw new CaApprovalException("The approver token is not a compact JWT.");
        }

        JsonDocument headerDoc;
        JsonDocument payloadDoc;
        try
        {
            headerDoc = JsonDocument.Parse(DecodeBase64Url(parts[0]));
            payloadDoc = JsonDocument.Parse(DecodeBase64Url(parts[1]));
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            throw new CaApprovalException("The approver token is not a valid JWT.", ex);
        }

        using (headerDoc)
        using (payloadDoc)
        {
            if (headerDoc.RootElement.ValueKind != JsonValueKind.Object ||
                payloadDoc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new CaApprovalException("The approver token is not a valid JWT.");
            }
            if (!headerDoc.RootElement.TryGetProperty("alg", out var alg) ||
                alg.ValueKind != JsonValueKind.String ||
                string.IsNullOrWhiteSpace(alg.GetString()) ||
                string.Equals(alg.GetString(), "none", StringComparison.OrdinalIgnoreCase))
            {
                throw new CaApprovalException("The approver token has no usable signing algorithm.");
            }

            var payload = payloadDoc.RootElement;
            var subject = RequireString(payload, "sub", 256, "approver token subject");
            var deviceUuid = RequireString(payload, "device_uuid", 36, "approver token device_uuid");
            if (!Guid.TryParseExact(deviceUuid, "D", out var parsedDevice) ||
                !string.Equals(parsedDevice.ToString("D"), deviceUuid, StringComparison.OrdinalIgnoreCase))
            {
                throw new CaApprovalException("The approver token device_uuid is not a canonical UUID.");
            }
            if (!string.Equals(deviceUuid, identity.DeviceUuid, StringComparison.OrdinalIgnoreCase))
            {
                throw new CaApprovalException("The approver token is bound to a different device UUID.");
            }
            var audience = ReadAudience(payload);
            var amr = ReadAmr(payload);
            if (!amr.Any(a => string.Equals(a, "WINDOWS_HELLO", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(a, "hwk", StringComparison.OrdinalIgnoreCase)))
            {
                throw new CaApprovalException("The approver token was not issued for Windows Hello (amr).");
            }
            var authTime = ReadTimestamp(payload, "auth_time", required: true)!.Value;
            var expiresAt = ReadTimestamp(payload, "exp", required: true)!.Value;
            var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
            var maxLifetime = TimeSpan.FromMinutes(5);
            if (expiresAt <= now)
            {
                throw new CaApprovalException("The approver token has expired.");
            }
            if (authTime > now.AddMinutes(1))
            {
                throw new CaApprovalException("The approver token auth_time is in the future.");
            }
            if (now - authTime > maxLifetime)
            {
                throw new CaApprovalException("The approver token is older than five minutes.");
            }
            if (expiresAt - authTime > maxLifetime)
            {
                throw new CaApprovalException("The approver token lifetime exceeds five minutes.");
            }

            var fingerprint = identity.GetMtlsCertificateSha256();
            var tokenFingerprint = ReadTokenMtlsFingerprint(payload);
            if (tokenFingerprint != null &&
                !string.Equals(tokenFingerprint, fingerprint, StringComparison.OrdinalIgnoreCase))
            {
                throw new CaApprovalException("The approver token is bound to a different device mTLS certificate.");
            }
            return new CaApproverToken(
                jwt,
                subject,
                parsedDevice.ToString("D"),
                audience,
                amr,
                authTime,
                expiresAt,
                fingerprint);
        }
    }

    private static byte[] DecodeBase64Url(string value)
    {
        var replaced = value.Replace('-', '+').Replace('_', '/');
        replaced = (replaced.Length % 4) switch
        {
            0 => replaced,
            2 => replaced + "==",
            3 => replaced + "=",
            _ => throw new FormatException("Invalid base64url length."),
        };
        return Convert.FromBase64String(replaced);
    }

    private static string RequireString(JsonElement payload, string name, int maxLength, string what)
    {
        if (!payload.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
        {
            throw new CaApprovalException($"The {what} claim is missing.");
        }
        var text = value.GetString();
        if (string.IsNullOrWhiteSpace(text) || text.Length > maxLength)
        {
            throw new CaApprovalException($"The {what} claim is invalid.");
        }
        return text;
    }

    private static string ReadAudience(JsonElement payload)
    {
        if (!payload.TryGetProperty("aud", out var aud))
        {
            throw new CaApprovalException("The approver token audience claim is missing.");
        }
        if (aud.ValueKind == JsonValueKind.String)
        {
            var value = aud.GetString();
            if (string.IsNullOrWhiteSpace(value) || value.Length > 256)
            {
                throw new CaApprovalException("The approver token audience claim is invalid.");
            }
            return value;
        }
        if (aud.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in aud.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(item.GetString()) && item.GetString()!.Length <= 256)
                {
                    return item.GetString()!;
                }
            }
        }
        throw new CaApprovalException("The approver token audience claim is invalid.");
    }

    private static IReadOnlyList<string> ReadAmr(JsonElement payload)
    {
        if (!payload.TryGetProperty("amr", out var amr))
        {
            throw new CaApprovalException("The approver token amr claim is missing.");
        }
        var values = new List<string>();
        if (amr.ValueKind == JsonValueKind.String)
        {
            var single = amr.GetString();
            if (!string.IsNullOrWhiteSpace(single)) values.Add(single);
        }
        else if (amr.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in amr.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String)
                {
                    throw new CaApprovalException("The approver token amr claim is invalid.");
                }
                var value = item.GetString();
                if (!string.IsNullOrWhiteSpace(value)) values.Add(value);
            }
        }
        if (values.Count == 0 || values.Count > 16)
        {
            throw new CaApprovalException("The approver token amr claim is missing.");
        }
        return values;
    }

    private static DateTimeOffset? ReadTimestamp(JsonElement payload, string name, bool required)
    {
        if (!payload.TryGetProperty(name, out var value))
        {
            if (required) throw new CaApprovalException($"The approver token {name} claim is missing.");
            return null;
        }
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var seconds))
        {
            try
            {
                return DateTimeOffset.FromUnixTimeSeconds(seconds);
            }
            catch (ArgumentOutOfRangeException)
            {
                throw new CaApprovalException($"The approver token {name} claim is out of range.");
            }
        }
        if (value.ValueKind == JsonValueKind.String &&
            DateTimeOffset.TryParse(value.GetString(), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed))
        {
            return parsed;
        }
        throw new CaApprovalException($"The approver token {name} claim is invalid.");
    }

    private static string? ReadTokenMtlsFingerprint(JsonElement payload)
    {
        if (payload.TryGetProperty("mtls_fingerprint_sha256", out var direct) &&
            direct.ValueKind == JsonValueKind.String)
        {
            var raw = direct.GetString();
            if (!string.IsNullOrWhiteSpace(raw)) return NormalizeFingerprint(raw);
        }
        if (payload.TryGetProperty("cnf", out var cnf) && cnf.ValueKind == JsonValueKind.Object)
        {
            foreach (var name in new[] { "x5t#S256", "mtls_fingerprint_sha256" })
            {
                if (cnf.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String)
                {
                    var raw = value.GetString();
                    if (!string.IsNullOrWhiteSpace(raw)) return NormalizeFingerprint(raw);
                }
            }
        }
        return null;
    }

    private static string NormalizeFingerprint(string raw)
    {
        raw = raw.Trim();
        if (raw.Length == 64 && raw.All(Uri.IsHexDigit))
        {
            return raw.ToLowerInvariant();
        }
        try
        {
            var bytes = Convert.FromHexString(raw);
            if (bytes.Length == 32) return Convert.ToHexString(bytes).ToLowerInvariant();
        }
        catch (FormatException)
        {
        }
        try
        {
            var bytes = DecodeBase64Url(raw);
            if (bytes.Length == 32) return Convert.ToHexString(bytes).ToLowerInvariant();
        }
        catch (FormatException)
        {
        }
        return raw;
    }
}

/// <summary>
/// The seam for obtaining a short-lived approver JWT. Production reads a fresh IdP/MDM token and
/// validates it; E2E tests inject a deterministic test provider. This never creates a CA token.
/// </summary>
public interface IApproverTokenProvider
{
    Task<CaApproverToken> GetTokenAsync(CaDeviceIdentity identity, CancellationToken ct = default);
}

/// <summary>
/// Production provider: gets a fresh JWT from the IdP/MDM source (an owner-only file or environment
/// variable provisioned/refreshed externally), validates its claims and binds it to the enrolled
/// device's mTLS certificate fingerprint. Nothing is cached, written or logged.
/// </summary>
public sealed class MdmApproverTokenProvider : IApproverTokenProvider
{
    private readonly Func<CancellationToken, Task<string?>> _readJwt;
    private readonly TimeProvider _time;

    public MdmApproverTokenProvider(
        Func<CancellationToken, Task<string?>> readJwt,
        TimeProvider? timeProvider = null)
    {
        _readJwt = readJwt ?? throw new ArgumentNullException(nameof(readJwt));
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<CaApproverToken> GetTokenAsync(CaDeviceIdentity identity, CancellationToken ct = default)
    {
        string? raw;
        try
        {
            raw = await _readJwt(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (CaException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            throw new CaApprovalException("The approver token source could not be read.", ex);
        }
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new CaApprovalException(
                "No approver token is available from the configured IdP/MDM source.");
        }
        return CaApproverToken.ParseJwt(raw, identity, _time);
    }
}

/// <summary>Clear failure when the MDM manifest configures no approver token source.</summary>
public sealed class MissingApproverTokenProvider : IApproverTokenProvider
{
    public Task<CaApproverToken> GetTokenAsync(CaDeviceIdentity identity, CancellationToken ct = default) =>
        Task.FromException<CaApproverToken>(new CaApprovalException(
            "No approver token source is configured; set approver_token_file or approver_token_env in the MDM manifest."));
}
