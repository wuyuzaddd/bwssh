using System.Security.Cryptography;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Tests;

public class OpenSshCertificateTests
{
    [Fact]
    public void ParsesCertFieldsAndEmbeddedKey()
    {
        using var dir = new CaTempDirectory();
        using var ca = new SshCertificateAuthority(dir.Path);
        using var key = SshKeyFactory.GenerateEd25519();
        var (line, certificate) = ca.Sign(
            key.PublicKeyLine("alice@win-alice-01"), ["alice", "deploy"], "sshca:6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123");

        Assert.Equal(OpenSshCertificate.UserCertificate, certificate.CertificateType);
        Assert.Equal("ssh-ed25519", certificate.KeyType);
        Assert.Equal(["alice", "deploy"], certificate.Principals);
        Assert.Equal("sshca:6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123", certificate.KeyId);
        Assert.True(certificate.IsUserCertificate);
        Assert.True(certificate.IsCurrent(DateTimeOffset.UtcNow));
        Assert.True(certificate.ValidBefore > certificate.ValidAfter);
        Assert.Equal(key.PublicBlob, certificate.KeyBlob);
        Assert.StartsWith("SHA256:", certificate.Fingerprint);
        Assert.Equal(line.Split(' ')[1], Convert.ToBase64String(certificate.Blob));
    }

    [Fact]
    public void RejectsGarbageAndUnknownTypes()
    {
        Assert.Throws<CaProtocolException>(() => OpenSshCertificate.Parse(""));
        Assert.Throws<CaProtocolException>(() => OpenSshCertificate.Parse("ssh-ed25519 AAAA comment"));
        Assert.Throws<CaProtocolException>(() =>
            OpenSshCertificate.Parse("ssh-rsa-cert-v01@openssh.com AAAAB3NzaC1yc2E= comment"));
        Assert.Throws<CaProtocolException>(() =>
            OpenSshCertificate.Parse("ssh-ed25519-cert-v01@openssh.com not-base64 comment"));
    }
}

public class EphemeralKeyBrokerTests
{
    private static readonly string DeviceUuid = CaTestData.DeviceUuid;

    [Fact]
    public void InstallsCertificateAndProducesVerifiableSignature()
    {
        using var dir = new CaTempDirectory();
        using var ca = new SshCertificateAuthority(dir.Path);
        using var broker = new EphemeralKeyBroker(() => DeviceUuid);
        var key = broker.Begin();
        var (line, parsed) = ca.Sign(key.PublicKeyLine, ["alice"], "sshca:6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123");
        var metadata = new CaIssuanceMetadata(
            CaTestData.TargetUuid, "prod-db-01", ["alice"], CaProvenance.Direct, null);

        var identity = broker.Install(key, line, metadata, 300);
        Assert.Equal(parsed.Blob, identity.Certificate.Blob);
        Assert.Same(identity, broker.Find(identity.KeyId));
        Assert.Same(identity, broker.FindByCertificateBlob(identity.Certificate.Blob));

        var data = RandomNumberGenerator.GetBytes(48);
        var signature = broker.Sign(identity.KeyId, data, 0);
        Assert.NotNull(signature);
        Assert.True(SshKeyUtil.Verify(parsed.KeyBlob, signature!, data));
    }

    [Fact]
    public void SeedAndCertificateNeverReachDisk()
    {
        using var caDir = new CaTempDirectory();
        using var scanDir = new CaTempDirectory();
        using var ca = new SshCertificateAuthority(caDir.Path);
        using var broker = new EphemeralKeyBroker(() => DeviceUuid);
        var key = broker.Begin();
        var (line, _) = ca.Sign(key.PublicKeyLine, ["alice"], "sshca:6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123");
        var identity = broker.Install(key, line, new CaIssuanceMetadata(
            CaTestData.TargetUuid, "prod-db-01", ["alice"], CaProvenance.Direct, null), 300);

        var seed = broker.SeedCopyForTest(identity.KeyId);
        Assert.NotNull(seed);
        // The broker has no persistence at all: its only outputs live in memory.
        Assert.Empty(Directory.GetFiles(scanDir.Path, "*", SearchOption.AllDirectories));
        Assert.False(CaFileScan.DirectoryContains(caDir.Path, seed!));
        Assert.False(CaFileScan.DirectoryContainsText(caDir.Path, Convert.ToBase64String(seed!)));
    }

    [Fact]
    public void RejectsCertificateForAnotherKeyOrWrongPrincipalsOrDeviceUuid()
    {
        using var dir = new CaTempDirectory();
        using var ca = new SshCertificateAuthority(dir.Path);
        using var broker = new EphemeralKeyBroker(() => DeviceUuid);
        var metadata = new CaIssuanceMetadata(
            CaTestData.TargetUuid, "prod-db-01", ["alice"], CaProvenance.Direct, null);

        var key = broker.Begin();
        var (line, _) = ca.Sign(key.PublicKeyLine, ["alice"], "sshca:6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123");
        var other = broker.Begin();
        Assert.Throws<CaProtocolException>(() => broker.Install(other, line, metadata, 300));

        var wrongPrincipals = broker.Begin();
        var (bobLine, _) = ca.Sign(wrongPrincipals.PublicKeyLine, ["bob"], "sshca:6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123");
        Assert.Throws<CaProtocolException>(() => broker.Install(wrongPrincipals, bobLine, metadata, 300));

        var uuidKey = broker.Begin();
        var (uuidLine, _) = ca.Sign(uuidKey.PublicKeyLine, ["alice"], "sshca:" + DeviceUuid);
        Assert.Throws<CaProtocolException>(() => broker.Install(uuidKey, uuidLine, metadata, 300));

        var longKey = broker.Begin();
        var (longLine, _) = ca.Sign(longKey.PublicKeyLine, ["alice"], "sshca:long", "-1m:+2h");
        Assert.Throws<CaProtocolException>(() => broker.Install(longKey, longLine, metadata, 300));
    }

    [Fact]
    public void ExpiryAndDestroyStopSigning()
    {
        using var dir = new CaTempDirectory();
        using var ca = new SshCertificateAuthority(dir.Path);
        var time = new MutableTimeProvider();
        using var broker = new EphemeralKeyBroker(() => DeviceUuid, time);
        var key = broker.Begin();
        var (line, parsed) = ca.Sign(key.PublicKeyLine, ["alice"], "sshca:expiry");
        var identity = broker.Install(key, line, new CaIssuanceMetadata(
            CaTestData.TargetUuid, "prod-db-01", ["alice"], CaProvenance.Direct, null), 300);

        var data = RandomNumberGenerator.GetBytes(16);
        Assert.NotNull(broker.Sign(identity.KeyId, data, 0));

        time.Advance(parsed.ValidBefore - time.GetUtcNow() + TimeSpan.FromSeconds(1));
        Assert.Empty(broker.Active());
        Assert.Null(broker.Sign(identity.KeyId, data, 0));

        broker.DestroyAll();
        Assert.Null(broker.Find(identity.KeyId));
    }

    [Fact]
    public void InstalledIdentityBecomesAPublicKeyEntryCarryingTheCertificateBlob()
    {
        using var dir = new CaTempDirectory();
        using var ca = new SshCertificateAuthority(dir.Path);
        using var broker = new EphemeralKeyBroker(() => DeviceUuid);
        var key = broker.Begin();
        var (line, parsed) = ca.Sign(key.PublicKeyLine, ["alice"], "sshca:entry");
        var identity = broker.Install(key, line, new CaIssuanceMetadata(
            CaTestData.TargetUuid, "prod-db-01", ["alice"], CaProvenance.Direct, null), 300);

        var entry = identity.ToPublicKeyEntry("CA prod-db-01");
        Assert.Equal(OpenSshCertificate.UserCertificate, entry.KeyType);
        Assert.Equal(parsed.Blob, entry.Blob);
        Assert.Equal("CA prod-db-01", entry.Name);
        Assert.DoesNotContain(DeviceUuid, entry.Name);
    }
}
