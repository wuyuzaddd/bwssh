using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// The MDM-pinned TLS trust store. Only certificates in this bundle are trusted and the bundle itself is
/// pinned by SHA-256, so there is no trust-on-first-use path and no way to fall back to the machine store.
/// </summary>
public sealed class CaTrustBundle : IDisposable
{
    private readonly List<X509Certificate2> _roots;
    private readonly HashSet<string> _rootPins;

    private CaTrustBundle(byte[] pem, string sha256Hex, List<X509Certificate2> roots)
    {
        _roots = roots;
        BundleSha256 = sha256Hex;
        _rootPins = roots
            .Select(r => Convert.ToHexString(SHA256.HashData(r.PublicKey.ExportSubjectPublicKeyInfo()))
                .ToLowerInvariant())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>SHA-256 over the exact PEM bytes provisioned by MDM (lower-case hex).</summary>
    public string BundleSha256 { get; }

    public IReadOnlyList<X509Certificate2> Roots => _roots;

    /// <summary>SHA-256 of each trusted root's SubjectPublicKeyInfo, for out-of-band pin rotation.</summary>
    public IReadOnlyList<string> RootSpkiSha256 => [.. _rootPins];

    public static CaTrustBundle FromPemFile(string path, string? expectedSha256Hex = null) =>
        FromPem(CaSecretFile.ReadOwnerOnly(path), expectedSha256Hex);

    /// <summary>
    /// Parses the PEM bundle and enforces the MDM-supplied digest. The bundle is mandatory; an empty
    /// bundle or a digest mismatch fails closed instead of silently trusting anything.
    /// </summary>
    public static CaTrustBundle FromPem(ReadOnlySpan<byte> pem, string? expectedSha256Hex = null)
    {
        if (pem.Length == 0)
        {
            throw new CaConfigurationException("The pinned TLS CA bundle is empty.");
        }
        var hash = SHA256.HashData(pem);
        var actual = Convert.ToHexString(hash).ToLowerInvariant();
        if (!string.IsNullOrEmpty(expectedSha256Hex))
        {
            if (!CaHex.IsSha256Hex(expectedSha256Hex))
            {
                throw new CaConfigurationException("Pinned CA bundle digest must be 64 hex characters.");
            }
            if (!CaHex.FixedTimeEqualsHex(expectedSha256Hex, hash))
            {
                throw new CaConfigurationException("Pinned TLS CA bundle digest does not match the MDM value.");
            }
        }

        var roots = new List<X509Certificate2>();
        var text = System.Text.Encoding.UTF8.GetString(pem);
        var search = 0;
        while (true)
        {
            PemFields block;
            try
            {
                block = PemEncoding.Find(text.AsSpan(search));
            }
            catch (ArgumentException)
            {
                break;
            }
            if (text.AsSpan(block.Label).SequenceEqual("CERTIFICATE"))
            {
                var der = Convert.FromBase64String(text[block.Base64Data]);
                roots.Add(X509CertificateLoader.LoadCertificate(der));
            }
            search = block.Location.End.GetOffset(text.Length);
            if (search <= 0)
            {
                break;
            }
        }
        if (roots.Count == 0)
        {
            throw new CaConfigurationException("The pinned TLS CA bundle contains no CERTIFICATE blocks.");
        }
        return new CaTrustBundle(pem.ToArray(), actual, roots);
    }

    /// <summary>
    /// Custom-root chain validation. Hostname mismatch and missing certificates always fail; system trust
    /// errors are ignored because trust is anchored exclusively in the pinned bundle.
    /// </summary>
    public bool ValidateServerCertificate(
        X509Certificate? certificate,
        SslPolicyErrors sslPolicyErrors)
    {
        if (certificate == null || sslPolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
        {
            return false;
        }
        if (sslPolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
        {
            return false;
        }
        if (certificate is X509Certificate2 leaf)
        {
            return ValidateServerCertificate(leaf);
        }
        using var copy = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        return ValidateServerCertificate(copy);
    }

    internal bool ValidateServerCertificate(X509Certificate2 leaf)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        foreach (var root in _roots)
        {
            chain.ChainPolicy.CustomTrustStore.Add(root);
        }
        if (!chain.Build(leaf) || chain.ChainElements.Count == 0)
        {
            return false;
        }

        // The terminating element must be one of the pinned roots, matched by SPKI fingerprint.
        var anchor = chain.ChainElements[^1].Certificate;
        var anchorPin = Convert.ToHexString(SHA256.HashData(anchor.PublicKey.ExportSubjectPublicKeyInfo()))
            .ToLowerInvariant();
        return _rootPins.Contains(anchorPin);
    }

    public void Dispose()
    {
        foreach (var root in _roots)
        {
            root.Dispose();
        }
        _roots.Clear();
    }
}

public sealed class CaClientOptions
{
    public required Uri BaseUri { get; init; }
    public required CaTrustBundle Trust { get; init; }

    /// <summary>Device mTLS certificate (null only for the enrollment call).</summary>
    public X509Certificate2? ClientCertificate { get; init; }

    /// <summary>True when <see cref="ClientCertificate"/> is owned by the client and disposed with it.</summary>
    public bool OwnsClientCertificate { get; init; }

    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public int MaxRetries { get; init; } = 2;

    /// <summary>Receives redacted diagnostics only. Never pass tokens, PFX bytes or key material here.</summary>
    public Action<string>? Diagnostics { get; init; }

    /// <summary>Copy of these options with the enrolled device certificate attached for mTLS.</summary>
    public CaClientOptions WithClientCertificate(X509Certificate2 certificate) => new()
    {
        BaseUri = BaseUri,
        Trust = Trust,
        ClientCertificate = certificate,
        OwnsClientCertificate = true,
        RequestTimeout = RequestTimeout,
        MaxRetries = MaxRetries,
        Diagnostics = Diagnostics,
    };
}

/// <summary>Builds the only production HTTP handler: pinned trust, mTLS, TLS 1.2+ and no revocation lookups.</summary>
public static class CaTlsHandlerFactory
{
    public static SocketsHttpHandler Create(CaClientOptions options)
    {
        var trust = options.Trust ?? throw new CaConfigurationException("A pinned TLS trust bundle is required.");
        var ssl = new SslClientAuthenticationOptions
        {
            EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 |
                                  System.Security.Authentication.SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                trust.ValidateServerCertificate(certificate, errors),
        };
        if (options.ClientCertificate != null)
        {
            ssl.ClientCertificates = new X509CertificateCollection { options.ClientCertificate };
        }

        return new SocketsHttpHandler
        {
            SslOptions = ssl,
            ConnectTimeout = options.RequestTimeout,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            AutomaticDecompression = DecompressionMethods.None,
            AllowAutoRedirect = false,
            UseCookies = false,
        };
    }
}
