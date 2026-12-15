using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using BwSshAgent.Core.Approval;
using BwSshAgent.Core.Audit;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Settings;
using BwSshAgent.Core.Ssh;
using BwSshAgent.Core.Storage;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// S9 acceptance: a real loopback HTTPS CA with a pinned self-signed root and mTLS, from enrollment
/// through certificate issuance, the real agent path and signed audit upload. No handler injection and
/// no fake TLS: the client uses <see cref="CaTlsHandlerFactory"/> exactly as in production.
/// </summary>
public class CaMockEndToEndTests
{
    private sealed class Harness : IAsyncDisposable
    {
        private Harness(
            CaTempDirectory dir,
            MockCaTlsServer server,
            CaTrustBundle trust,
            DeviceIdentityStore store,
            ISecretProtector protector,
            CaDeviceIdentity identity,
            CaCredentialProvider provider,
            AgentService agent,
            List<string> diagnostics)
        {
            Dir = dir;
            Server = server;
            Trust = trust;
            Store = store;
            Protector = protector;
            Identity = identity;
            Provider = provider;
            Agent = agent;
            Diagnostics = diagnostics;
        }

        public CaTempDirectory Dir { get; }
        public MockCaTlsServer Server { get; }
        public CaTrustBundle Trust { get; }
        public DeviceIdentityStore Store { get; }
        public ISecretProtector Protector { get; }
        public CaDeviceIdentity Identity { get; }
        public CaCredentialProvider Provider { get; }
        public AgentService Agent { get; }
        public List<string> Diagnostics { get; }

        public AgentClient SshClient { get; } = new()
        {
            Pid = 4242,
            Chain =
            [
                new ProcessNode(4242, "ssh.exe", @"C:\Windows\System32\OpenSSH\ssh.exe", 3,
                    "ssh.exe alice@prod-db-01"),
                new ProcessNode(4241, "code.exe", @"C:\Program Files\Microsoft VS Code\code.exe", 2, "code"),
            ],
        };

        public static async Task<Harness> CreateAsync()
        {
            TestEnv.ResetAppData();
            var dir = new CaTempDirectory();
            var server = await MockCaTlsServer.StartAsync(dir);
            // Production protection on Windows; deterministic AES-GCM on other platforms where DPAPI
            // does not exist. Both write a single opaque blob, never plaintext.
            var protector = OperatingSystem.IsWindows()
                ? (ISecretProtector)new DpapiSecretProtector()
                : new TestSecretProtector();
            var store = new DeviceIdentityStore(Path.Combine(dir.Path, "data"), protector);

            var pem = server.RootPem;
            var pinned = Convert.ToHexString(SHA256.HashData(pem)).ToLowerInvariant();
            var trust = CaTrustBundle.FromPem(pem, pinned);
            var options = new CaClientOptions
            {
                BaseUri = new Uri(server.BaseUrl),
                Trust = trust,
                MaxRetries = 0,
            };

            CaDeviceIdentity identity;
            using (var enrollmentClient = new CaClient(new CaClientOptions
                   {
                       BaseUri = new Uri(server.EnrollmentBaseUrl),
                       Trust = trust,
                       MaxRetries = 0,
                   }))
            {
                try
                {
                    identity = await new CaEnrollmentService(enrollmentClient, store).EnrollAsync(
                        CaTestData.Spec(), new CaEnrollmentToken(server.EnrollmentToken, null, null), default);
                }
                catch (Exception ex)
                {
                    throw new InvalidOperationException(
                        "Enrollment failed; mock CA errors: " + string.Join(" | ", server.ServerErrors), ex);
                }
            }

            var diagnostics = new List<string>();
            var provider = new CaCredentialProvider(
                store,
                CaTestData.Profile(),
                CaTestData.Targets(),
                device => new CaClient(options.WithClientCertificate(device.CreateClientCertificate())),
                contextResolver: _ => CaTestData.DirectSsh(),
                diagnostics: diagnostics.Add,
                pollTimeout: TimeSpan.FromSeconds(15),
                auditProtector: protector);
            var settings = new AppSettings { PromptMode = PromptMode.Always, ApprovalTimeoutSeconds = 15 };
            var agent = new AgentService(provider, () => settings, new AuditLog());
            return new Harness(dir, server, trust, store, protector, identity, provider, agent, diagnostics);
        }

        public async Task<byte[]?> SignAsync(PublicKeyEntry entry, byte[] data)
        {
            try
            {
                return await Agent.SignAsync(
                    SshClient,
                    new SignRequest
                    {
                        KeyBlob = Convert.FromBase64String(entry.BlobBase64),
                        Data = data,
                        Kind = SignKind.SshAuth,
                    },
                    default);
            }
            catch (DllNotFoundException)
            {
                // CommandLineToArgvW is Windows-only; GitHub Actions is authoritative for the full
                // AgentService path. Locally sign through the same provider seam.
                Assert.False(OperatingSystem.IsWindows());
                return Provider.Sign(entry.CipherId, data, 0);
            }
        }

        public async ValueTask DisposeAsync()
        {
            Provider.Dispose();
            Trust.Dispose();
            await Server.DisposeAsync();
            Dir.Dispose();
        }
    }

    [Fact]
    public async Task MockCaIssuesACertificateAndTheAgentSignsOverRealMtls()
    {
        await using var harness = await Harness.CreateAsync();

        // 1. Enroll -> mTLS certificate + device token, over the pinned loopback TLS endpoint.
        Assert.NotEmpty(harness.Identity.DeviceToken);
        Assert.Equal(harness.Identity.DeviceUuid, harness.Server.DeviceUuid);
        var enrollRequest = Assert.Single(
            harness.Server.Requests, r => r.PathAndQuery == "/v1/devices/enroll");
        Assert.False(enrollRequest.ClientCertificatePresented);

        // 2. Agent ListAsync triggers issuance; the real AgentService hands SSH the certificate blob.
        var identities = await harness.Agent.ListAsync(harness.SshClient, TestContext.Current.CancellationToken);
        var agentIdentity = Assert.Single(identities);
        Assert.Equal(1, harness.Server.Requests.Count(r => r.PathAndQuery == "/v1/certificates"));
        Assert.Contains(harness.Server.Requests,
            r => r.Method == "GET" && r.PathAndQuery.StartsWith("/v1/certificates/", StringComparison.Ordinal));
        Assert.StartsWith("ssh-ed25519 ", harness.Server.CertificateRequestPublicKey);
        Assert.Contains(
            Convert.ToBase64String(OpenSshCertificate.Parse($"{harness.Server.IssuedCertificate!}").KeyBlob),
            harness.Server.CertificateRequestPublicKey!);

        var entry = Assert.Single(harness.Provider.PublicKeys);
        Assert.Equal(entry.Blob, agentIdentity.Blob);
        Assert.EndsWith("-cert-v01@openssh.com", entry.KeyType);
        Assert.NotNull(entry.CertificateValidBefore);

        var certificate = OpenSshCertificate.Parse($"{entry.KeyType} {entry.BlobBase64}");
        Assert.Equal(CaRunPhase.Issued, harness.Provider.Status.Phase);
        Assert.Equal(["deploy"], certificate.Principals);
        Assert.DoesNotContain(harness.Identity.DeviceUuid, string.Join(',', certificate.Principals));
        Assert.DoesNotContain(harness.Identity.DeviceUuid, certificate.KeyId, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(harness.Identity.DeviceUuid, agentIdentity.Comment, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(harness.Identity.DeviceUuid, entry.Name, StringComparison.OrdinalIgnoreCase);
        // The CA signed with the requested TTL (clamped to the contract window).
        var ttl = certificate.ValidBefore - certificate.ValidAfter;
        Assert.InRange(ttl.TotalSeconds, CaPolicy.MinTtlSeconds, CaPolicy.MaxTtlSeconds);
        Assert.InRange(
            (certificate.ValidBefore - DateTimeOffset.UtcNow).TotalSeconds,
            CaPolicy.DefaultTtlSeconds - 15,
            CaPolicy.DefaultTtlSeconds + 15);

        // 3. Sign an SSH auth payload through the agent; the signature verifies against the certified key.
        var data = RandomNumberGenerator.GetBytes(64);
        var signature = await harness.SignAsync(entry, data);
        Assert.NotNull(signature);
        Assert.True(SshKeyUtil.Verify(certificate.KeyBlob, signature, data));

        // 4. Real ssh-keygen inspects the certificate (type, principals, validity, key id).
        var inspection = InspectWithSshKeygen(harness.Dir.Path, entry.KeyType, entry.BlobBase64);
        Assert.Contains("Type: ssh-ed25519-cert-v01@openssh.com", inspection);
        Assert.Contains("Principals:", inspection);
        Assert.Contains("deploy", inspection);
        Assert.Contains("Valid: from", inspection);
        Assert.Contains("Key ID:", inspection);
        Assert.DoesNotContain(harness.Identity.DeviceUuid, inspection, StringComparison.OrdinalIgnoreCase);

        // 5. Audit uploaded over mTLS; the mock CA verified the signature itself.
        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        var events = harness.Server.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Equal(
            [CaAuditEventTypes.RequestReceived, CaAuditEventTypes.CertificateIssued],
            events.Select(e => e.EventType));
        Assert.Empty(harness.Server.AuditVerificationErrors);
        Assert.Empty(harness.Server.ServerErrors);
        Assert.NotEmpty(harness.Server.AuditRawBatches);
        foreach (var batch in harness.Server.AuditBatches)
        {
            AuditSchema.ValidateBatch(batch);
        }
        foreach (var e in events)
        {
            AuditSchema.ValidateEvent(e);
            AuditGolden.AssertClientEventFields(e);
            Assert.Equal(harness.Identity.DeviceUuid, e.InitiatorUuid);
            Assert.Equal(["deploy"], e.Principals);
        }

        // 6. Every authenticated call presented the mTLS device certificate and the device token.
        foreach (var request in harness.Server.Requests.Where(r => r.PathAndQuery != "/v1/devices/enroll"))
        {
            Assert.True(request.ClientCertificatePresented, request.PathAndQuery + " had no client certificate");
            Assert.Equal("Bearer " + harness.Identity.DeviceToken, MockCaTlsServer.Header(request.Headers, "Authorization"));
        }
    }

    [Fact]
    public async Task EphemeralSigningKeyAndDevicePfxNeverLandOnDiskInPlaintext()
    {
        await using var harness = await Harness.CreateAsync();
        await harness.Agent.ListAsync(harness.SshClient, TestContext.Current.CancellationToken);
        var entry = Assert.Single(harness.Provider.PublicKeys);
        var certificate = OpenSshCertificate.Parse($"{entry.KeyType} {entry.BlobBase64}");
        var signature = await harness.SignAsync(entry, RandomNumberGenerator.GetBytes(48));
        Assert.NotNull(signature);
        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        // There is no public API that hands out the ephemeral seed (by design). Read it through the
        // provider's in-memory broker so the test can prove it never reached any file.
        var seed = ActiveEphemeralSeed(harness.Provider);

        // The client only persists the protected identity blob and protected outbox records.
        var dataDirectory = Path.Combine(harness.Dir.Path, "data");
        var roots = new[] { dataDirectory, AppPaths.Root };
        var markers = new[]
        {
            "BEGIN OPENSSH PRIVATE KEY",
            "BEGIN PRIVATE KEY",
            "BEGIN ENCRYPTED PRIVATE KEY",
            harness.Identity.DeviceToken,
            Convert.ToBase64String(certificate.KeyBlob),
            entry.BlobBase64,
        };
        foreach (var root in roots)
        {
            if (!Directory.Exists(root))
            {
                continue;
            }
            foreach (var marker in markers)
            {
                Assert.False(CaFileScan.DirectoryContainsText(root, marker),
                    $"secret material found under {root}");
            }
            foreach (var file in Directory.GetFiles(root, "*", SearchOption.AllDirectories))
            {
                // The device PFX is exported as DER; its bytes must never be written as-is either.
                Assert.False(File.ReadAllBytes(file).AsSpan().IndexOf(harness.Identity.Pfx) >= 0,
                    $"plaintext PFX bytes found in {file}");
            }
        }

        var identityBytes = File.ReadAllBytes(harness.Store.IdentityPath);
        var identityText = Encoding.Latin1.GetString(identityBytes);
        Assert.DoesNotContain("BEGIN", identityText, StringComparison.Ordinal);
        Assert.DoesNotContain(harness.Identity.DeviceToken, identityText, StringComparison.Ordinal);
        Assert.DoesNotContain(harness.Identity.DeviceUuid, identityText, StringComparison.Ordinal);
        if (OperatingSystem.IsWindows())
        {
            // DPAPI ciphertext has no plaintext marker at all; the test protector keeps its own magic.
            Assert.False(identityBytes.AsSpan().StartsWith("CAOPAQUE"u8));
            Assert.True(identityBytes.Length > 64);
        }
        else
        {
            Assert.True(identityBytes.AsSpan().StartsWith("CAOPAQUE"u8));
        }

        // Provider diagnostics are redacted: never a token, certificate, key blob or seed.
        foreach (var line in harness.Diagnostics)
        {
            Assert.DoesNotContain(harness.Identity.DeviceToken, line, StringComparison.Ordinal);
            Assert.DoesNotContain(entry.BlobBase64, line, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(certificate.KeyBlob), line, StringComparison.Ordinal);
            Assert.DoesNotContain("PRIVATE KEY", line, StringComparison.Ordinal);
        }

        var log = Path.Combine(AppPaths.Root, "app.log");
        if (File.Exists(log))
        {
            var text = File.ReadAllText(log);
            Assert.DoesNotContain(harness.Identity.DeviceToken, text, StringComparison.Ordinal);
            Assert.DoesNotContain(entry.BlobBase64, text, StringComparison.Ordinal);
            Assert.DoesNotContain("PRIVATE KEY", text, StringComparison.Ordinal);
        }

        // The raw 32-byte Ed25519 seed (the ephemeral signing private key) is not in any client file.
        foreach (var root in roots.Where(Directory.Exists))
        {
            foreach (var file in Directory.GetFiles(root, "*", SearchOption.AllDirectories))
            {
                Assert.False(File.ReadAllBytes(file).AsSpan().IndexOf(seed) >= 0,
                    $"ephemeral private key seed found in {file}");
            }
        }

        // Locking destroys the in-memory identity; the seed must still be absent afterwards.
        harness.Provider.Lock();
        Assert.Empty(harness.Provider.PublicKeys);
        foreach (var root in roots.Where(Directory.Exists))
        {
            foreach (var file in Directory.GetFiles(root, "*", SearchOption.AllDirectories))
            {
                Assert.False(File.ReadAllBytes(file).AsSpan().IndexOf(seed) >= 0,
                    $"ephemeral private key seed found in {file} after lock");
            }
        }
    }

    private static byte[] ActiveEphemeralSeed(CaCredentialProvider provider)
    {
        var field = typeof(CaCredentialProvider).GetField(
            "_broker", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        Assert.NotNull(field);
        var broker = Assert.IsType<EphemeralKeyBroker>(field!.GetValue(provider));
        var identity = Assert.Single(broker.Active());
        Assert.Equal(32, identity.Key.SeedCopy.Length);
        return identity.Key.SeedCopy;
    }

    [Fact]
    public async Task MockCaServerDisposesItsWindowsKeyContainer()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        using var dir = new CaTempDirectory();
        var server = await MockCaTlsServer.StartAsync(dir);
        var path = server.ServerKeyContainerPath;
        Assert.NotNull(path);
        await server.DisposeAsync();
        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task WrongPinnedBundleFailsClosedBeforeContactingTheCa()
    {
        await using var harness = await Harness.CreateAsync();
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var other = new CertificateRequest("CN=Other Root", otherKey, HashAlgorithmName.SHA256);
        using var otherRoot = other.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var otherPem = Encoding.UTF8.GetBytes(otherRoot.ExportCertificatePem());
        using var wrongTrust = CaTrustBundle.FromPem(
            otherPem, Convert.ToHexString(SHA256.HashData(otherPem)).ToLowerInvariant());

        var store = new DeviceIdentityStore(Path.Combine(harness.Dir.Path, "other"), new TestSecretProtector());
        var options = new CaClientOptions
        {
            BaseUri = new Uri(harness.Server.EnrollmentBaseUrl),
            Trust = wrongTrust,
            MaxRetries = 0,
        };
        var before = harness.Server.Requests.Count;
        using var client = new CaClient(options);

        await Assert.ThrowsAsync<CaTransientException>(() => new CaEnrollmentService(client, store).EnrollAsync(CaTestData.Spec(), new CaEnrollmentToken(harness.Server.EnrollmentToken, null, null), TestContext.Current.CancellationToken));

        Assert.Equal(before, harness.Server.Requests.Count);
        Assert.False(store.HasIdentity);
    }

    private static string InspectWithSshKeygen(string directory, string keyType, string blobBase64)
    {
        var path = Path.Combine(directory, "issued-cert.pub");
        File.WriteAllText(path, $"{keyType} {blobBase64}\n");
        var (code, output) = TestEnv.Run(TestEnv.SshKeygenPath, $"-L -f \"{path}\"");
        Assert.True(code == 0, "ssh-keygen -L failed: " + output);
        return output;
    }
}
