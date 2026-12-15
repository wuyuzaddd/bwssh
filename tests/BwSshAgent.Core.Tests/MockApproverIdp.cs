using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// Test-only IdP: issues short-lived ES256 approver JWTs bound to the enrolled device UUID and mTLS
/// certificate fingerprint, and verifies them in the mock CA. No production IdP integration or CA
/// token endpoint is added in S10.
/// </summary>
internal sealed class MockApproverIdp : IApproverTokenProvider, IDisposable
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly TimeProvider _time;
    private readonly Lock _gate = new();
    private readonly List<string> _issuedTokens = [];

    public MockApproverIdp(TimeProvider? timeProvider = null)
    {
        _time = timeProvider ?? TimeProvider.System;
    }

    public string Subject { get; set; } = @"CORP\alice";
    public string Audience { get; set; } = "sshca-approvals";
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(5);
    public int IssuedCount { get; private set; }
    public IReadOnlyList<string> IssuedTokens
    {
        get
        {
            lock (_gate)
            {
                return [.. _issuedTokens];
            }
        }
    }

    public string Issue(CaDeviceIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var now = _time.GetUtcNow();
        var header = Base64Url(Encoding.UTF8.GetBytes(
            """{"alg":"ES256","typ":"JWT"}"""));
        var payload = new JsonObject
        {
            ["sub"] = Subject,
            ["device_uuid"] = identity.DeviceUuid,
            ["amr"] = new JsonArray(JsonValue.Create("WINDOWS_HELLO")),
            ["auth_time"] = now.ToUnixTimeSeconds(),
            ["aud"] = Audience,
            ["exp"] = now.Add(Lifetime).ToUnixTimeSeconds(),
            ["mtls_fingerprint_sha256"] = identity.GetMtlsCertificateSha256(),
        };
        var body = Base64Url(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        var signingInput = header + "." + body;
        byte[] signature;
        lock (_gate)
        {
            signature = _key.SignData(
                Encoding.ASCII.GetBytes(signingInput),
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            IssuedCount++;
        }
        var token = signingInput + "." + Base64Url(signature);
        lock (_gate)
        {
            _issuedTokens.Add(token);
        }
        return token;
    }

    public Task<CaApproverToken> GetTokenAsync(CaDeviceIdentity identity, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(CaApproverToken.ParseJwt(Issue(identity), identity, _time));
    }

    public bool ValidateToken(string jwt, string expectedDeviceUuid)
    {
        if (string.IsNullOrWhiteSpace(jwt))
        {
            return false;
        }
        var parts = jwt.Split('.');
        if (parts.Length != 3 || parts.Any(string.IsNullOrEmpty))
        {
            return false;
        }
        try
        {
            var header = JsonNode.Parse(DecodeBase64Url(parts[0])) as JsonObject;
            if (header?["alg"]?.GetValue<string>() != "ES256")
            {
                return false;
            }
            var signature = DecodeBase64Url(parts[2]);
            lock (_gate)
            {
                if (!_key.VerifyData(
                        Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]),
                        signature,
                        HashAlgorithmName.SHA256,
                        DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                {
                    return false;
                }
            }
            var payload = JsonNode.Parse(DecodeBase64Url(parts[1])) as JsonObject;
            if (payload == null)
            {
                return false;
            }
            if (!string.Equals(payload["device_uuid"]?.GetValue<string>(), expectedDeviceUuid,
                    StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            if (!string.Equals(payload["aud"]?.GetValue<string>(), Audience, StringComparison.Ordinal))
            {
                return false;
            }
            var mtlsFingerprint = payload["mtls_fingerprint_sha256"]?.GetValue<string>();
            if (string.IsNullOrEmpty(mtlsFingerprint) ||
                mtlsFingerprint.Length != 64 ||
                !mtlsFingerprint.All(Uri.IsHexDigit))
            {
                return false;
            }
            var amr = payload["amr"]?.AsArray()
                .Select(v => v?.GetValue<string>())
                .Where(v => !string.IsNullOrEmpty(v))
                .ToList() ?? [];
            if (!amr.Any(v => string.Equals(v, "WINDOWS_HELLO", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(v, "hwk", StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }
            var exp = payload["exp"]?.GetValue<long>() ?? 0;
            var authTime = payload["auth_time"]?.GetValue<long>() ?? 0;
            var now = _time.GetUtcNow().ToUnixTimeSeconds();
            return exp > now && authTime <= now + 60 && exp - authTime <= (int)Lifetime.TotalSeconds + 60 &&
                   exp - authTime <= 300;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or InvalidOperationException or
                                       CryptographicException or ArgumentException)
        {
            return false;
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

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public void Dispose() => _key.Dispose();
}
