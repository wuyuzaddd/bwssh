using System.Security.Cryptography.X509Certificates;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// Device enrollment: one-time token + ECDSA P-256 CSR -> mTLS certificate, CA chain and device token.
/// The token is cleared whether or not the call succeeds; approval_capable comes only from the response.
/// </summary>
public sealed class CaEnrollmentService
{
    private readonly CaClient _client;
    private readonly DeviceIdentityStore _store;
    private readonly string? _osVersion;

    public CaEnrollmentService(CaClient client, DeviceIdentityStore store, string? osVersion = null)
    {
        _client = client;
        _store = store;
        _osVersion = osVersion;
    }

    /// <summary>
    /// Enrolls (or resumes a pending enrollment) and persists the protected identity.
    /// A 401/403 from the CA is fatal for the token: MDM must provision a fresh one.
    /// </summary>
    public async Task<CaDeviceIdentity> EnrollAsync(
        CaEnrollmentSpec spec,
        CaEnrollmentToken token,
        CancellationToken ct)
    {
        try
        {
            if (!string.IsNullOrEmpty(token.SubjectUuid) &&
                !string.Equals(token.SubjectUuid, spec.SubjectUuid, StringComparison.OrdinalIgnoreCase))
            {
                throw new CaConfigurationException(
                    "The enrollment token is bound to a different subject_uuid than the MDM profile.");
            }

            var pending = _store.BeginEnrollment(spec with { OsVersion = _osVersion ?? spec.OsVersion });
            var response = await _client.EnrollAsync(pending.ToRequest(), token.Value, pending.IdempotencyKey, ct);
            return _store.CompleteEnrollment(pending, response);
        }
        finally
        {
            token.Clear();
        }
    }

    /// <summary>Builds the enrollment client (no mTLS certificate yet) with pinned trust.</summary>
    public static CaClient CreateEnrollmentClient(CaClientOptions options, HttpMessageHandler? handler = null) =>
        handler == null ? new CaClient(options) : new CaClient(options, handler);

    /// <summary>Creates an mTLS client for an enrolled identity.</summary>
    public static CaClient CreateDeviceClient(CaClientOptions options, CaDeviceIdentity identity) =>
        new(options.WithClientCertificate(identity.CreateClientCertificate()));

    public static X509Certificate2 LoadClientCertificate(CaDeviceIdentity identity) =>
        identity.CreateClientCertificate();
}
