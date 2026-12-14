using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

public class DeviceIdentityStoreTests
{
    private static async Task<(CaTempDirectory Dir, FakeCaServer Ca, DeviceIdentityStore Store, CaDeviceIdentity Identity)>
        EnrolledAsync(ISecretProtector? protector = null)
    {
        var dir = new CaTempDirectory();
        var ca = new FakeCaServer(dir.Path);
        var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), protector);
        var identity = await new CaEnrollmentService(ca.CreateClient(), store)
            .EnrollAsync(CaTestData.Spec(), new CaEnrollmentToken(ca.EnrollmentToken, null, null), default);
        return (dir, ca, store, identity);
    }

    [Fact]
    public void CsrIsP256AndVerifies()
    {
        using var dir = new CaTempDirectory();
        var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
        var pending = store.BeginEnrollment(CaTestData.Spec());
        var request = DeviceCsr.ParseAndVerify(pending.CsrPem);
        var publicKey = DeviceCsr.PublicKey(request);
        Assert.Equal("1.2.840.10045.4.3.2", request.SignatureAlgorithm.Algorithm.Id); // ecdsa-with-SHA256
        Assert.Equal(65, publicKey.Q.GetEncoded(false).Length); // uncompressed P-256 point

        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(pending.PrivateKeyPkcs8, out _);
        Assert.Equal(ECCurve.NamedCurves.nistP256.Oid.Value, ecdsa.ExportParameters(false).Curve.Oid.Value);
    }

    [Fact]
    public void PendingEnrollmentIsReusedSoRetriesKeepCsrAndIdempotencyKey()
    {
        using var dir = new CaTempDirectory();
        var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
        var first = store.BeginEnrollment(CaTestData.Spec());
        var second = store.BeginEnrollment(CaTestData.Spec());
        Assert.Equal(first.DeviceUuid, second.DeviceUuid);
        Assert.Equal(first.CsrPem, second.CsrPem);
        Assert.Equal(first.IdempotencyKey, second.IdempotencyKey);
    }

    [Fact]
    public async Task CompletedEnrollmentRoundTripsAndStoresApprovalCapabilityFromTheServer()
    {
        var (dir, ca, store, identity) = await EnrolledAsync(new TestSecretProtector());
        using var _ = dir;
        using var __ = ca;

        Assert.True(identity.ApprovalCapable);
        Assert.False(store.HasPendingEnrollment);
        Assert.True(File.Exists(store.IdentityPath));

        var reloaded = store.LoadIdentity();
        Assert.NotNull(reloaded);
        Assert.Equal(identity.DeviceUuid, reloaded!.DeviceUuid);
        Assert.Equal(identity.DeviceToken, reloaded.DeviceToken);
        Assert.Equal(identity.TokenExpiresAt, reloaded.TokenExpiresAt);
        Assert.True(reloaded.ApprovalCapable);
        Assert.NotEmpty(reloaded.CaChainPem);

        using var certificate = reloaded.CreateClientCertificate();
        Assert.True(certificate.HasPrivateKey);
        Assert.Equal("CN=bwssh-device", certificate.Subject);
    }

    [Fact]
    public async Task ApprovalCapabilityIsNeverAssertedLocally()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path) { ApprovalCapable = false };
        var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
        var identity = await new CaEnrollmentService(ca.CreateClient(), store)
            .EnrollAsync(CaTestData.Spec(), new CaEnrollmentToken(ca.EnrollmentToken, null, null), TestContext.Current.CancellationToken);
        Assert.False(identity.ApprovalCapable);
        Assert.False(store.LoadIdentity()!.ApprovalCapable);
    }

    [Fact]
    public async Task IdentityFileIsOpaqueAndHasNoPlaintextSecrets()
    {
        var (dir, ca, store, identity) = await EnrolledAsync(new TestSecretProtector());
        using var _ = dir;
        using var __ = ca;

        var file = File.ReadAllBytes(store.IdentityPath);
        var text = Encoding.Latin1.GetString(file);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", text, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN CERTIFICATE", text, StringComparison.Ordinal);
        Assert.DoesNotContain(identity.DeviceToken, text, StringComparison.Ordinal);
        Assert.DoesNotContain(identity.DeviceUuid, text, StringComparison.Ordinal);
        Assert.True(file.AsSpan().StartsWith("CAOPAQUE"u8));
    }

    [Fact]
    public async Task RealDpapiProtectsTheIdentityOnWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        var (dir, ca, store, identity) = await EnrolledAsync();
        using var _ = dir;
        using var __ = ca;

        var raw = File.ReadAllBytes(store.IdentityPath);
        Assert.DoesNotContain(identity.DeviceToken, Encoding.Latin1.GetString(raw), StringComparison.Ordinal);
        Assert.NotNull(store.LoadIdentity());
    }

    [Fact]
    public async Task LoadIdentityRejectsAPersistedDeviceTokenTheClientCannotSend()
    {
        var protector = new TestSecretProtector();
        var (dir, ca, store, identity) = await EnrolledAsync(protector);
        using var _ = dir;
        using var __ = ca;

        // The token is written by CompleteEnrollment through CaTokenRules, but a tampered, hand-edited
        // or legacy blob must be treated as an unsupported record instead of being loaded and then
        // failing every request at the HTTP layer.
        var record = JsonNode.Parse(protector.Unprotect(File.ReadAllBytes(store.IdentityPath)))!
            .AsObject();
        Assert.Equal(identity.DeviceToken, (string?)record["device_token"]);
        foreach (var token in new[]
                 {
                     "",
                     "short",
                     new string('a', 31),
                     new string('a', 8193),
                     "令牌-" + new string('密', 40),
                     new string('a', 40) + " b",
                     new string('a', 40) + "\n",
                 })
        {
            record["device_token"] = token;
            File.WriteAllBytes(store.IdentityPath,
                protector.Protect(JsonSerializer.SerializeToUtf8Bytes(record)));
            Assert.Null(store.LoadIdentity());
        }

        record["device_token"] = identity.DeviceToken;
        File.WriteAllBytes(store.IdentityPath,
            protector.Protect(JsonSerializer.SerializeToUtf8Bytes(record)));
        Assert.NotNull(store.LoadIdentity());
    }

    [Fact]
    public async Task MismatchedEnrollmentResponseIsRejected()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path) { EnrollmentDeviceUuidOverride = Guid.NewGuid().ToString("D") };
        var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
        await Assert.ThrowsAsync<CaProtocolException>(() =>
            new CaEnrollmentService(ca.CreateClient(), store)
                .EnrollAsync(CaTestData.Spec(), new CaEnrollmentToken(ca.EnrollmentToken, null, null), TestContext.Current.CancellationToken));
        Assert.False(store.HasIdentity);
    }

    [Fact]
    public void CompleteEnrollmentUsesTheSharedBearerTokenRules()
    {
        using var dir = new CaTempDirectory();
        var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
        var pending = store.BeginEnrollment(CaTestData.Spec());
        using var laptop = ECDsa.Create();
        laptop.ImportPkcs8PrivateKey(pending.PrivateKeyPkcs8, out _);
        var request = new CertificateRequest("CN=bwssh-device", laptop, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var certificatePem = certificate.ExportCertificatePem();

        CaDeviceEnrollmentResponse Response(string token) => new()
        {
            DeviceUuid = pending.DeviceUuid,
            ClientType = "WINDOWS_GUI",
            ApprovalCapable = true,
            MtlsCertificatePem = certificatePem,
            MtlsCaChainPem = [certificatePem],
            DeviceToken = token,
            TokenExpiresAt = DateTimeOffset.UtcNow.AddHours(8),
            RegisteredAt = DateTimeOffset.UtcNow,
        };

        // The store must not keep a drifted UTF-16 length check: 32 astral code points are 64 UTF-16
        // code units, and 8193 ASCII characters exceed the shared maximum.
        foreach (var token in new string?[]
                 {
                     null,
                     new string('a', 31),
                     new string('a', 8193),
                     string.Concat(Enumerable.Repeat("😀", 32)),
                     "令牌-" + new string('密', 40),
                 })
        {
            Assert.Throws<CaProtocolException>(() => store.CompleteEnrollment(pending, Response(token!)));
            Assert.False(store.HasIdentity);
        }

        var identity = store.CompleteEnrollment(pending, Response(new string('a', 32)));
        Assert.Equal(new string('a', 32), identity.DeviceToken);
        Assert.True(store.HasIdentity);
    }

    [Fact]
    public void OneTimeTokenFileIsOwnerOnlyConsumedAndDeleted()
    {
        using var dir = new CaTempDirectory();
        var path = Path.Combine(dir.Path, "enroll.token");
        File.WriteAllText(path, "token-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"));
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        var token = CaEnrollmentTokenSource.FromFile(path).Consume();
        Assert.StartsWith("token-", token.Value);
        Assert.False(File.Exists(path));
        Assert.Throws<CaConfigurationException>(() =>
            CaEnrollmentTokenSource.FromFile(path).Consume());
    }

    [Fact]
    public void BomPrefixedJsonTokenDescriptorIsParsedAndConsumed()
    {
        using var dir = new CaTempDirectory();
        var path = Path.Combine(dir.Path, "enroll.token");
        var value = "token-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
        var subject = Guid.NewGuid().ToString("D");
        var descriptor = System.Text.Json.JsonSerializer.Serialize(new { token = value, subject_uuid = subject });
        File.WriteAllText(path, "\uFEFF" + descriptor);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        var token = CaEnrollmentTokenSource.FromFile(path).Consume();

        Assert.Equal(value, token.Value);
        Assert.Equal(subject, token.SubjectUuid);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void TokenEnvironmentVariableIsSingleUse()
    {
        var name = "BWSSH_CA_TOKEN_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(name, "token-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"));
        try
        {
            var source = CaEnrollmentTokenSource.FromEnvironment(name);
            Assert.StartsWith("token-", source.Consume().Value);
            Assert.Throws<CaConfigurationException>(() => source.Consume());
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, null);
        }
    }

    [Fact]
    public void CorruptBinaryTokenFileIsRejectedWithoutDeletingIt()
    {
        using var dir = new CaTempDirectory();
        var path = Path.Combine(dir.Path, "enroll.token");
        // Invalid UTF-8 decodes to U+FFFD replacement characters, not a token.
        File.WriteAllBytes(path, Enumerable.Repeat((byte)0xFF, 64).ToArray());
        SetOwnerOnly(path);

        Assert.Throws<CaConfigurationException>(
            () => CaEnrollmentTokenSource.FromFile(path).Consume());

        Assert.True(File.Exists(path));
    }

    [Fact]
    public void Utf16TokenWithControlCharactersIsRejectedWithoutDeletingIt()
    {
        using var dir = new CaTempDirectory();
        var path = Path.Combine(dir.Path, "enroll.token");
        var text = "token-" + new string('\u0001', 40);
        var body = System.Text.Encoding.Unicode.GetBytes(text);
        var bytes = new byte[body.Length + 2];
        bytes[0] = 0xFF;
        bytes[1] = 0xFE;
        body.CopyTo(bytes, 2);
        File.WriteAllBytes(path, bytes);
        SetOwnerOnly(path);

        Assert.Throws<CaConfigurationException>(
            () => CaEnrollmentTokenSource.FromFile(path).Consume());

        Assert.True(File.Exists(path));
    }

    [Fact]
    public void VisibleNonAsciiOpaqueTokenIsRejectedWithoutDeletingIt()
    {
        using var dir = new CaTempDirectory();
        var path = Path.Combine(dir.Path, "enroll.token");
        // The token is sent verbatim in an ASCII Authorization header, so anything the transport
        // cannot carry must fail before the one-time file is consumed.
        var value = "令牌-" + new string('密', 40);
        File.WriteAllText(path, value);
        SetOwnerOnly(path);

        Assert.Throws<CaConfigurationException>(
            () => CaEnrollmentTokenSource.FromFile(path).Consume());

        Assert.True(File.Exists(path));
    }

    [Fact]
    public void OpaqueTokenLengthIsCountedInCodePointsNotUtf16CodeUnits()
    {
        // 31 astral code points are 62 UTF-16 code units: counting units would wrongly accept them.
        var astral31 = string.Concat(Enumerable.Repeat("😀", 31));
        var astral32 = string.Concat(Enumerable.Repeat("😀", 32));
        Assert.False(CaEnrollmentTokenSource.IsValidTokenLength(astral31));
        Assert.True(CaEnrollmentTokenSource.IsValidTokenLength(astral32));
        Assert.True(CaEnrollmentTokenSource.IsValidTokenLength(new string('a', 32)));
        Assert.False(CaEnrollmentTokenSource.IsValidTokenLength(new string('a', 31)));
        Assert.False(CaEnrollmentTokenSource.IsValidTokenLength(new string('a', 8193)));

        // Even a valid-length astral token is rejected because it cannot be sent in the header.
        Assert.False(CaEnrollmentTokenSource.IsPrintableToken(astral32));
    }

    [Fact]
    public void ReplacementCharacterTokenIsRejectedWithoutDeletingIt()
    {
        using var dir = new CaTempDirectory();
        var path = Path.Combine(dir.Path, "enroll.token");
        var text = "token-" + new string('\uFFFD', 40);
        File.WriteAllText(path, text);
        SetOwnerOnly(path);

        Assert.Throws<CaConfigurationException>(
            () => CaEnrollmentTokenSource.FromFile(path).Consume());

        Assert.True(File.Exists(path));
    }

    [Fact]
    public void TokenWithInternalWhitespaceIsRejectedWithoutDeletingIt()
    {
        using var dir = new CaTempDirectory();
        var path = Path.Combine(dir.Path, "enroll.token");
        var text = "token-" + new string('a', 30) + " whitespace " + new string('b', 10);
        File.WriteAllText(path, text);
        SetOwnerOnly(path);

        Assert.Throws<CaConfigurationException>(
            () => CaEnrollmentTokenSource.FromFile(path).Consume());

        Assert.True(File.Exists(path));
    }

    private static void SetOwnerOnly(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    [Fact]
    public async Task TokenSubjectClaimMustMatchTheMdmProfile()
    {
        using var dir = new CaTempDirectory();
        using var ca = new FakeCaServer(dir.Path);
        var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
        var token = new CaEnrollmentToken(
            ca.EnrollmentToken, Guid.NewGuid().ToString("D"), null);
        await Assert.ThrowsAsync<CaConfigurationException>(() =>
            new CaEnrollmentService(ca.CreateClient(), store).EnrollAsync(CaTestData.Spec(), token, TestContext.Current.CancellationToken));
        Assert.Equal(0, ca.EnrollCount);
    }
}
