using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

public class CaTlsTests
{
    private static CaTrustBundle Pinned(byte[] pem) =>
        CaTrustBundle.FromPem(pem, Convert.ToHexString(SHA256.HashData(pem)).ToLowerInvariant());

    private static (X509Certificate2 Root, X509Certificate2 Leaf, string RootPem) CreateChain(string name)
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Test Device CA", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        var root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=" + name, leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.1")], false));
        var leaf = leafRequest.Create(
            root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30),
            RandomNumberGenerator.GetBytes(8));
        return (root, leaf, root.ExportCertificatePem());
    }

    [Fact]
    public void PinnedBundleAcceptsOnlyItsOwnRoot()
    {
        var (_, leaf, rootPem) = CreateChain("ca.corp.example.com");
        var pem = Encoding.UTF8.GetBytes(rootPem);
        var digest = Convert.ToHexString(SHA256.HashData(pem)).ToLowerInvariant();
        using var trust = CaTrustBundle.FromPem(pem, digest);
        Assert.True(trust.ValidateServerCertificate(leaf, SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.False(trust.ValidateServerCertificate(leaf, SslPolicyErrors.RemoteCertificateNameMismatch));
        Assert.False(trust.ValidateServerCertificate(null, SslPolicyErrors.RemoteCertificateNotAvailable));
        Assert.Equal(digest, trust.BundleSha256);
        Assert.Single(trust.RootSpkiSha256);
    }

    [Fact]
    public void MultiplePemBlocksAreAllTrusted()
    {
        var (_, leaf, firstPem) = CreateChain("first.example.com");
        var (_, _, secondPem) = CreateChain("second.example.com");
        using var trust = Pinned(Encoding.UTF8.GetBytes(firstPem + "\n" + secondPem));
        Assert.Equal(2, trust.Roots.Count);
        Assert.Equal(2, trust.RootSpkiSha256.Count);
        Assert.Equal(
            trust.RootSpkiSha256.OrderBy(pin => pin, StringComparer.Ordinal),
            trust.RootSpkiSha256);
        Assert.True(trust.ValidateServerCertificate(leaf, SslPolicyErrors.RemoteCertificateChainErrors));
    }

    [Fact]
    public void ForeignRootAndWrongDigestAreRejected()
    {
        var (_, leaf, rootPem) = CreateChain("ca.corp.example.com");
        var pem = Encoding.UTF8.GetBytes(rootPem);

        Assert.Throws<CaConfigurationException>(() => CaTrustBundle.FromPem(pem, new string('0', 64)));
        Assert.Throws<CaConfigurationException>(() => CaTrustBundle.FromPem(pem, ""));
        Assert.Throws<CaConfigurationException>(() => CaTrustBundle.FromPem(ReadOnlySpan<byte>.Empty, new string('0', 64)));
        Assert.Throws<CaConfigurationException>(() => Pinned(Encoding.UTF8.GetBytes("not pem")));

        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var otherRequest = new CertificateRequest("CN=Other CA", otherKey, HashAlgorithmName.SHA256);
        otherRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var otherRoot = otherRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var otherTrust = Pinned(Encoding.UTF8.GetBytes(otherRoot.ExportCertificatePem()));
        Assert.False(otherTrust.ValidateServerCertificate(leaf, SslPolicyErrors.RemoteCertificateChainErrors));
    }

    [Fact]
    public void ProductionHandlerAlwaysUsesThePinnedValidator()
    {
        var (_, _, rootPem) = CreateChain("ca.corp.example.com");
        using var trust = Pinned(Encoding.UTF8.GetBytes(rootPem));
        using var handler = CaTlsHandlerFactory.Create(new CaClientOptions
        {
            BaseUri = new Uri("https://ca.corp.example.com"),
            Trust = trust,
        });
        Assert.NotNull(handler.SslOptions.RemoteCertificateValidationCallback);
        Assert.Equal(
            System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
            handler.SslOptions.EnabledSslProtocols);
        Assert.Equal(X509RevocationMode.NoCheck, handler.SslOptions.CertificateRevocationCheckMode);
        Assert.False(handler.AllowAutoRedirect);
    }

    [Fact]
    public void BundleFileUsesTheSameTrustedConfigurationRuleAsManifestAndTargets()
    {
        using var dir = new CaTempDirectory();
        var (_, _, rootPem) = CreateChain("ca.corp.example.com");
        var pem = Encoding.UTF8.GetBytes(rootPem);
        var digest = Convert.ToHexString(SHA256.HashData(pem)).ToLowerInvariant();
        var path = Path.Combine(dir.Path, "ca-bundle.pem");
        File.WriteAllBytes(path, pem);

        if (!OperatingSystem.IsWindows())
        {
            // An admin-managed 0644 bundle is valid; it does not have to be owner-only like a token.
            File.SetUnixFileMode(path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite |
                UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }
        using (var trust = CaTrustBundle.FromPemFile(path, digest))
        {
            Assert.Equal(digest, trust.BundleSha256);
        }

        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite |
                UnixFileMode.GroupRead | UnixFileMode.GroupWrite |
                UnixFileMode.OtherRead);
            Assert.Throws<CaConfigurationException>(() => CaTrustBundle.FromPemFile(path, digest));
        }
    }

    [Fact]
    public async Task ClientRequiresHttpsBaseUrl()
    {
        var (_, _, rootPem) = CreateChain("ca.corp.example.com");
        using var trust = Pinned(Encoding.UTF8.GetBytes(rootPem));
        await Task.CompletedTask;
        Assert.Throws<CaConfigurationException>(() => new CaClient(new CaClientOptions
        {
            BaseUri = new Uri("http://ca.corp.example.com"),
            Trust = trust,
        }));
        Assert.Throws<CaConfigurationException>(() => new CaClient(new CaClientOptions
        {
            BaseUri = new Uri("https://user:pass@ca.corp.example.com"),
            Trust = trust,
        }));
        Assert.Throws<CaConfigurationException>(() =>
            CaTrustBundle.FromPemFile(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")), ""));
    }
}
