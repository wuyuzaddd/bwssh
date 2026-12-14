using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using BwSshAgent.Core.Approval;
using BwSshAgent.Core.Audit;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Settings;
using BwSshAgent.Core.Ssh;
using BwSshAgent.Core.Storage;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// S9 wiring: ListAsync is the pre-auth hook that issues a CA certificate, the resulting identity signs
/// through the real AgentService, and a lock destroys it again.
/// </summary>
public class CaAgentIntegrationTests
{
    private sealed class RecordingPresenter : IApprovalPresenter
    {
        public int Calls { get; private set; }

        public void ShowApproval(PendingApproval request, int grantMinutes) => Calls++;

        public void ShowUnlockRequired(PendingApproval request) => Calls++;

        public void ShowListUnlockRequired(string processChain) => Calls++;

        public void Dismiss(PendingApproval request) => Calls++;
    }

    private sealed class Harness : IDisposable
    {
        private Harness(
            CaTempDirectory dir,
            FakeCaServer ca,
            CaCredentialProvider provider,
            AgentService agent,
            RecordingPresenter presenter)
        {
            Dir = dir;
            Ca = ca;
            Provider = provider;
            Agent = agent;
            Presenter = presenter;
        }

        public CaTempDirectory Dir { get; }
        public FakeCaServer Ca { get; }
        public CaCredentialProvider Provider { get; }
        public AgentService Agent { get; }
        public RecordingPresenter Presenter { get; }

        public AgentClient Client { get; } = new()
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
            var ca = new FakeCaServer(dir.Path);
            var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
            using (var enrollmentClient = ca.CreateClient())
            {
                await new CaEnrollmentService(enrollmentClient, store).EnrollAsync(
                    CaTestData.Spec(), new CaEnrollmentToken(ca.EnrollmentToken, null, null), default);
            }
            var provider = new CaCredentialProvider(
                store,
                CaTestData.Profile(),
                CaTestData.Targets(),
                ca.ClientFactory(),
                timeProvider: new MutableTimeProvider(),
                pollTimeout: TimeSpan.FromSeconds(10));
            var settings = new AppSettings
            {
                PromptMode = PromptMode.Always,
                ApprovalTimeoutSeconds = 15,
            };
            var presenter = new RecordingPresenter();
            var agent = new AgentService(provider, () => settings, new AuditLog()) { Presenter = presenter };
            return new Harness(dir, ca, provider, agent, presenter);
        }

        public void Dispose()
        {
            Provider.Dispose();
            Ca.Dispose();
            Dir.Dispose();
        }
    }

    [Fact]
    public async Task ListIssuesACertificateAndSignsWithoutALocalPrompt()
    {
        using var harness = await Harness.CreateAsync();

        var identities = await harness.Agent.ListAsync(harness.Client, TestContext.Current.CancellationToken);
        var identity = Assert.Single(identities);
        Assert.Equal(1, harness.Ca.CertificateRequestCount);

        var entry = Assert.Single(harness.Provider.PublicKeys);
        Assert.NotNull(entry.CertificateValidBefore);
        Assert.EndsWith("-cert-v01@openssh.com", entry.KeyType);
        Assert.Equal(entry.Blob, identity.Blob);

        var data = RandomNumberGenerator.GetBytes(48);
        var request = new SignRequest
        {
            KeyBlob = identity.Blob,
            Data = data,
            Kind = SignKind.SshAuth,
            HostFingerprint = "SHA256:fake",
        };
        var signature = await harness.Agent.SignAsync(harness.Client, request, TestContext.Current.CancellationToken);

        Assert.NotNull(signature);
        var certificate = OpenSshCertificate.Parse($"{entry.KeyType} {entry.BlobBase64}");
        Assert.True(SshKeyUtil.Verify(certificate.KeyBlob, signature!, data));
        Assert.Equal(0, harness.Presenter.Calls);
        Assert.Equal(["deploy"], certificate.Principals);
    }

    [Fact]
    public async Task ListAfterLockReturnsNoIdentitiesAndSigningFailsClosed()
    {
        using var harness = await Harness.CreateAsync();
        var identities = await harness.Agent.ListAsync(harness.Client, TestContext.Current.CancellationToken);
        var identity = Assert.Single(identities);
        var request = new SignRequest
        {
            KeyBlob = identity.Blob,
            Data = RandomNumberGenerator.GetBytes(32),
            Kind = SignKind.SshAuth,
        };
        Assert.NotNull(await harness.Agent.SignAsync(harness.Client, request, TestContext.Current.CancellationToken));

        harness.Provider.Lock();

        Assert.Empty(await harness.Agent.ListAsync(harness.Client, TestContext.Current.CancellationToken));
        Assert.Null(await harness.Agent.SignAsync(harness.Client, request, TestContext.Current.CancellationToken));
        Assert.Empty(harness.Provider.PublicKeys);
    }

    [Fact]
    public async Task IssuanceStaysSingleFlightAcrossListCalls()
    {
        using var harness = await Harness.CreateAsync();
        await Task.WhenAll(
            harness.Agent.ListAsync(harness.Client, TestContext.Current.CancellationToken),
            harness.Agent.ListAsync(harness.Client, TestContext.Current.CancellationToken));
        Assert.Equal(1, harness.Ca.CertificateRequestCount);
        Assert.Single(harness.Provider.PublicKeys);
    }

    [Fact]
    public async Task FailedIssuanceIsSurfacedToTheUiAndDoesNotThrow()
    {
        using var harness = await Harness.CreateAsync();
        harness.Ca.StatusSequence(CaRequestStatus.Denied);

        Assert.Empty(await harness.Agent.ListAsync(harness.Client, TestContext.Current.CancellationToken));

        Assert.Equal(CaRunPhase.Denied, harness.Provider.Status.Phase);
        Assert.Contains(CaRequestStatus.Denied, harness.Provider.LastError);
        Assert.Contains(CaRequestStatus.Denied, harness.Provider.Status.Message);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(0, harness.Presenter.Calls);
    }

    [Fact]
    public async Task UnknownTargetKeepsTheAgentAliveAndReportsAnError()
    {
        using var harness = await Harness.CreateAsync();
        var provider = harness.Provider;
        var agent = new AgentService(provider, () => new AppSettings(), new AuditLog());
        // The default resolver maps the ssh chain to prod-db-01; an unmapped destination must not throw.
        var unknownClient = new AgentClient
        {
            Pid = 77,
            Chain =
            [
                new ProcessNode(77, "ssh.exe", @"C:\Windows\System32\OpenSSH\ssh.exe", 1,
                    "ssh.exe alice@not-in-mdm"),
                new ProcessNode(76, "cmd.exe", @"C:\Windows\System32\cmd.exe", 2, "cmd"),
            ],
        };

        Assert.Empty(await agent.ListAsync(unknownClient, TestContext.Current.CancellationToken));
        Assert.Equal(0, harness.Ca.CertificateRequestCount);
        Assert.Contains("not-in-mdm", provider.LastError);
        Assert.Equal(CaRunPhase.Failed, provider.Status.Phase);
    }
}

/// <summary>Mode selection and startup navigation; CA mode must never ask for a Bitwarden login.</summary>
public class CredentialBackendTests
{
    [Fact]
    public void DefaultModeSelectsBitwarden()
    {
        var selection = CredentialBackendSelection.Resolve(new AppSettings());
        Assert.Equal(CredentialBackend.Bitwarden, selection.Backend);
        Assert.True(selection.IsValid);
    }

    [Fact]
    public void CaModeWithoutAManifestFailsClosed()
    {
        var selection = CredentialBackendSelection.Resolve(new AppSettings { Mode = AppMode.CA });
        Assert.Equal(CredentialBackend.Disabled, selection.Backend);
        Assert.Contains("manifest", selection.Error);
    }

    [Fact]
    public void CaModeWithAManifestPathSelectsTheCaBackend()
    {
        var selection = CredentialBackendSelection.Resolve(new AppSettings
        {
            Mode = AppMode.CA,
            CaManifestPath = @"C:\ProgramData\bwssh\manifest.json",
        });
        Assert.Equal(CredentialBackend.Ca, selection.Backend);
        Assert.Null(selection.Error);
    }

    [Fact]
    public void UnknownModeNeverFallsBackToBitwarden()
    {
        TestEnv.ResetAppData();
        File.WriteAllText(AppPaths.File("settings.json"), """{"Mode":"FutureMode"}""");
        var settings = AppSettings.Load();
        var selection = CredentialBackendSelection.Resolve(settings);

        Assert.False(settings.ModeValid);
        Assert.Equal(CredentialBackend.Disabled, selection.Backend);
        Assert.Contains("FutureMode", selection.Error);
        Assert.NotEqual(CredentialBackend.Bitwarden, selection.Backend);
    }

    [Theory]
    [InlineData(VaultState.LoggedOut)]
    [InlineData(VaultState.Locked)]
    [InlineData(VaultState.Unlocked)]
    public void CaModeAlwaysLandsOnTheShell(VaultState vaultState)
    {
        Assert.Equal(
            AppStartupPage.Shell,
            AppNavigationPolicy.Target(CredentialBackend.Ca, null, vaultState, forceLogin: true));
    }

    [Fact]
    public void DisabledBackendShowsTheConfigurationErrorPage()
    {
        Assert.Equal(
            AppStartupPage.ConfigurationError,
            AppNavigationPolicy.Target(CredentialBackend.Disabled, "unknown mode", VaultState.Unlocked, false));
        Assert.Equal(
            AppStartupPage.ConfigurationError,
            AppNavigationPolicy.Target(CredentialBackend.Ca, "bad manifest", VaultState.Unlocked, false));
    }

    [Fact]
    public void BitwardenNavigationIsUnchanged()
    {
        Assert.Equal(
            AppStartupPage.Login,
            AppNavigationPolicy.Target(CredentialBackend.Bitwarden, null, VaultState.LoggedOut, false));
        Assert.Equal(
            AppStartupPage.Unlock,
            AppNavigationPolicy.Target(CredentialBackend.Bitwarden, null, VaultState.Locked, false));
        Assert.Equal(
            AppStartupPage.Shell,
            AppNavigationPolicy.Target(CredentialBackend.Bitwarden, null, VaultState.Unlocked, false));
        Assert.Equal(
            AppStartupPage.Login,
            AppNavigationPolicy.Target(CredentialBackend.Bitwarden, null, VaultState.Unlocked, forceLogin: true));
    }
}

/// <summary>MDM manifest loading and the enrollment trigger used by the Settings page.</summary>
public class CaRuntimeTests
{
    private sealed class Fixture : IDisposable
    {
        public required CaTempDirectory Dir { get; init; }
        public required FakeCaServer Ca { get; init; }
        public required string ManifestPath { get; init; }
        public required string TokenPath { get; init; }

        public static Fixture Create(string? digestOverride = null, bool includeToken = true, string? targetsDigest = null)
        {
            var dir = new CaTempDirectory();
            var ca = new FakeCaServer(dir.Path);
            var trustPem = ca.TrustPem();
            var trustPath = Path.Combine(dir.Path, "ca.pem");
            WriteOwnerOnly(trustPath, trustPem);
            var targetsPath = Path.Combine(dir.Path, "targets.json");
            File.WriteAllText(targetsPath, CaTestData.TargetsJson);
            var tokenPath = Path.Combine(dir.Path, "enroll.token");
            if (includeToken)
            {
                WriteOwnerOnly(tokenPath, System.Text.Encoding.UTF8.GetBytes(ca.EnrollmentToken));
            }
            var digest = digestOverride ?? Convert.ToHexString(SHA256.HashData(trustPem)).ToLowerInvariant();
            var targetsDigestLine = targetsDigest == null
                ? ""
                : $"""
                  "targets_sha256": "{targetsDigest}",
                  """;
            var manifestPath = Path.Combine(dir.Path, "manifest.json");
            File.WriteAllText(manifestPath, $$"""
            {
              "ca_base_url": "https://ca.test",
              "tls_ca_bundle": "ca.pem",
              "tls_ca_bundle_sha256": "{{digest}}",
              "targets": "targets.json",
              {{targetsDigestLine}}
              "enrollment_token_file": "enroll.token",
              "hostname": "win-alice-01",
              "profile": {
                "subject_uuid": "{{CaTestData.SubjectUuid}}",
                "subject_account": "alice@corp.example.com",
                "subject_type": "HUMAN",
                "initiator_ip": "10.10.20.15",
                "ttl_seconds": 300
              }
            }
            """);
            return new Fixture
            {
                Dir = dir,
                Ca = ca,
                ManifestPath = manifestPath,
                TokenPath = tokenPath,
            };
        }

        private static void WriteOwnerOnly(string path, byte[] bytes)
        {
            File.WriteAllBytes(path, bytes);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }

        public void Dispose()
        {
            Ca.Dispose();
            Dir.Dispose();
        }
    }

    [Fact]
    public async Task EnrollsFromTheManifestAndConsumesTheOneTimeToken()
    {
        using var fixture = Fixture.Create();
        using var runtime = CaRuntime.Load(fixture.ManifestPath, Path.Combine(fixture.Dir.Path, "data"), fixture.Ca.Handler, new TestSecretProtector());

        Assert.Equal("https://ca.test/", runtime.Manifest.BaseUrl.ToString());
        Assert.Equal(CaTestData.TargetUuid, runtime.Targets.Targets.Single().Uuid);
        Assert.Equal("win-alice-01", runtime.EnrollmentSpec().Hostname);
        Assert.False(runtime.HasIdentity);

        var identity = await runtime.EnrollAsync(TestContext.Current.CancellationToken);

        Assert.True(runtime.HasIdentity);
        Assert.Equal(1, fixture.Ca.EnrollCount);
        Assert.False(File.Exists(fixture.TokenPath));
        Assert.Equal(identity.DeviceUuid, runtime.Store.LoadIdentity()!.DeviceUuid);
    }

    [Fact]
    public async Task EnrolledRuntimeCreatesAProviderThatIsReadyToIssue()
    {
        using var fixture = Fixture.Create();
        using var runtime = CaRuntime.Load(fixture.ManifestPath, Path.Combine(fixture.Dir.Path, "data"), fixture.Ca.Handler, new TestSecretProtector());
        await runtime.EnrollAsync(TestContext.Current.CancellationToken);

        using var provider = runtime.CreateProvider();

        Assert.False(provider.EnrollmentRequired);
        Assert.Equal(CredentialState.Unlocked, provider.State);
        Assert.Empty(provider.PublicKeys); // certificates are issued lazily by the first ListAsync
    }

    [Fact]
    public void MissingTokenSourceIsReportedBeforeAnyNetworkCall()
    {
        using var fixture = Fixture.Create(includeToken: false);
        using var runtime = CaRuntime.Load(fixture.ManifestPath, Path.Combine(fixture.Dir.Path, "data"), fixture.Ca.Handler, new TestSecretProtector());
        File.Delete(fixture.TokenPath);
        // The manifest still points at a token file; enrollment must fail closed when it is absent.
        Assert.Throws<CaConfigurationException>(() => runtime.TokenSource().Consume());
    }

    [Fact]
    public void Utf16LeTokenDescriptorIsDecodedAndConsumed()
    {
        using var fixture = Fixture.Create();
        WriteUtf16Token(fixture.TokenPath, $$"""
        {"token":"{{fixture.Ca.EnrollmentToken}}","subject_uuid":"{{CaTestData.SubjectUuid}}"}
        """);

        var token = CaEnrollmentTokenSource.FromFile(fixture.TokenPath).Consume();

        Assert.Equal(fixture.Ca.EnrollmentToken, token.Value);
        Assert.Equal(CaTestData.SubjectUuid, token.SubjectUuid);
        Assert.False(File.Exists(fixture.TokenPath));
    }

    [Fact]
    public void TruncatedUtf16TokenDescriptorIsRejectedWithoutDeletingTheTokenFile()
    {
        using var fixture = Fixture.Create();
        // FF FE followed by an odd number of bytes: a truncated PowerShell 5.1 Unicode file.
        File.WriteAllBytes(fixture.TokenPath, [0xFF, 0xFE, 0x7B, 0x00, 0x22]);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(fixture.TokenPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        var ex = Assert.Throws<CaConfigurationException>(() =>
            CaEnrollmentTokenSource.FromFile(fixture.TokenPath).Consume());

        Assert.Contains("UTF-16", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(fixture.TokenPath));
    }

    [Fact]
    public void MalformedUtf16JsonDescriptorIsRejectedWithoutDeletingTheTokenFile()
    {
        using var fixture = Fixture.Create();
        WriteUtf16Token(fixture.TokenPath, """{"token":""");

        Assert.Throws<CaConfigurationException>(() =>
            CaEnrollmentTokenSource.FromFile(fixture.TokenPath).Consume());
        Assert.True(File.Exists(fixture.TokenPath));
    }

    [Fact]
    public void WrongPinnedDigestIsRejected()
    {
        using var fixture = Fixture.Create(digestOverride: new string('0', 64));
        var ex = Assert.Throws<CaConfigurationException>(() =>
            CaRuntime.Load(fixture.ManifestPath, Path.Combine(fixture.Dir.Path, "data"), fixture.Ca.Handler, new TestSecretProtector()));
        Assert.Contains("digest", ex.Message);
    }

    [Fact]
    public void MissingTrustBundleFailsClosed()
    {
        using var fixture = Fixture.Create();
        File.Delete(Path.Combine(fixture.Dir.Path, "ca.pem"));
        Assert.Throws<CaConfigurationException>(() =>
            CaRuntime.Load(fixture.ManifestPath, Path.Combine(fixture.Dir.Path, "data"), fixture.Ca.Handler, new TestSecretProtector()));
    }

    [Fact]
    public void TargetsDigestPinnedInTheManifestIsEnforced()
    {
        using var fixture = Fixture.Create(targetsDigest: new string('0', 64));
        var ex = Assert.Throws<CaConfigurationException>(() =>
            CaRuntime.Load(fixture.ManifestPath, Path.Combine(fixture.Dir.Path, "data"),
                fixture.Ca.Handler, new TestSecretProtector()));
        Assert.Contains("digest", ex.Message, StringComparison.OrdinalIgnoreCase);

        var actual = Convert.ToHexString(SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(CaTestData.TargetsJson))).ToLowerInvariant();
        using var valid = Fixture.Create(targetsDigest: actual);
        using var runtime = CaRuntime.Load(valid.ManifestPath, Path.Combine(valid.Dir.Path, "data"),
            valid.Ca.Handler, new TestSecretProtector());
        Assert.Equal(CaTestData.TargetUuid, runtime.Targets.Targets.Single().Uuid);
    }

    [Fact]
    public void GroupOrWorldWritableManifestAndTargetsAreRejected()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var targetsPath = Path.Combine(fixture.Dir.Path, "targets.json");
        File.SetUnixFileMode(targetsPath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherWrite);
        Assert.Throws<CaConfigurationException>(() => CaTargetSet.LoadFile(targetsPath));

        File.SetUnixFileMode(targetsPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.SetUnixFileMode(fixture.ManifestPath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite);
        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.LoadFile(fixture.ManifestPath));
    }

    [Fact]
    public void WindowsManifestAndTargetsWritableByUsersAreRejected()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var targetsPath = Path.Combine(fixture.Dir.Path, "targets.json");
        AddUsersWriteAce(targetsPath);
        Assert.Throws<CaConfigurationException>(() => CaTargetSet.LoadFile(targetsPath));

        AddUsersWriteAce(fixture.ManifestPath);
        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.LoadFile(fixture.ManifestPath));
    }

    [Fact]
    public void WindowsParentDirectoryWritableByUsersIsRejected()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var parent = Path.Combine(fixture.Dir.Path, "shared");
        Directory.CreateDirectory(parent);
        var manifestPath = Path.Combine(parent, "manifest.json");
        File.Copy(fixture.ManifestPath, manifestPath);
        AddUsersWriteAce(parent);

        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.LoadFile(manifestPath));
    }

    [Fact]
    public void WindowsParentDirectoryWithModifyIsRejected()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var parent = Path.Combine(fixture.Dir.Path, "shared-modify");
        Directory.CreateDirectory(parent);
        var manifestPath = Path.Combine(parent, "manifest.json");
        File.Copy(fixture.ManifestPath, manifestPath);
        // The primitive mask must still reject the composite Modify right (it includes Delete).
        AddUsersAce(parent, FileSystemRights.Modify);

        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.LoadFile(manifestPath));
    }

    [Fact]
    public void WindowsProgramDataInheritedAclIsAcceptedForTrustedConfiguration()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programData) || !Directory.Exists(programData))
        {
            return;
        }
        var directory = Path.Combine(programData, "bwssh-t82-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var path = Path.Combine(directory, "manifest.json");
            // No DACL hardening: this must accept exactly what MDM writes, including the ACL the file
            // inherits from C:\ProgramData (Users CreateFiles/CreateDirectories must not be mistaken
            // for a directory-replacement right).
            File.WriteAllText(path, "{}");

            var bytes = CaSecretFile.ReadTrustedConfiguration(path);

            Assert.Equal("{}", System.Text.Encoding.UTF8.GetString(bytes));
        }
        finally
        {
            try
            {
                Directory.Delete(directory, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    [Fact]
    public void GroupOrWorldWritableParentDirectoryIsRejected()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var original = File.GetUnixFileMode(fixture.Dir.Path);
        try
        {
            File.SetUnixFileMode(fixture.Dir.Path,
                original | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
            Assert.Throws<CaConfigurationException>(() => CaMdmManifest.LoadFile(fixture.ManifestPath));
        }
        finally
        {
            File.SetUnixFileMode(fixture.Dir.Path, original);
        }
    }

    [Fact]
    public void GroupOrWorldWritableAncestorDirectoryIsRejected()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var outer = Path.Combine(fixture.Dir.Path, "outer");
        var inner = Path.Combine(outer, "inner");
        Directory.CreateDirectory(inner);
        var manifestPath = Path.Combine(inner, "manifest.json");
        File.Copy(fixture.ManifestPath, manifestPath);
        var original = File.GetUnixFileMode(outer);
        try
        {
            File.SetUnixFileMode(outer, original | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
            Assert.Throws<CaConfigurationException>(() => CaMdmManifest.LoadFile(manifestPath));
        }
        finally
        {
            File.SetUnixFileMode(outer, original);
        }
    }

    [Fact]
    public void StickyWorldWritableAncestorDirectoryIsAccepted()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var outer = Path.Combine(fixture.Dir.Path, "sticky");
        var inner = Path.Combine(outer, "inner");
        Directory.CreateDirectory(inner);
        var manifestPath = Path.Combine(inner, "manifest.json");
        File.Copy(fixture.ManifestPath, manifestPath);
        var original = File.GetUnixFileMode(outer);
        try
        {
            File.SetUnixFileMode(outer,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute |
                UnixFileMode.StickyBit);
            Assert.NotEmpty(CaSecretFile.ReadTrustedConfiguration(manifestPath));
        }
        finally
        {
            File.SetUnixFileMode(outer, original);
        }
    }

    [Fact]
    public void StickyAncestorRejectsATrustRootFileOwnedByAnotherUser()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var path = Path.Combine("/tmp",
            "bwssh-sticky-owner-" + Guid.NewGuid().ToString("N") + ".json");
        File.Copy(fixture.ManifestPath, path);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                                   UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        var name = Path.GetFileName(path);
        var originalProbe = CaSecretFile.UnixOwnerProbeForTest;
        try
        {
            // Simulates an attacker-owned 0644 file planted directly in sticky /tmp. The sticky
            // directory itself is root-owned; only the file owner is untrusted.
            CaSecretFile.UnixOwnerProbeForTest = (candidate, _) =>
                string.Equals(Path.GetFileName(candidate), name, StringComparison.Ordinal)
                    ? (true, 424242u)
                    : (false, 0u);

            Assert.Throws<CaConfigurationException>(
                () => CaSecretFile.ReadTrustedConfiguration(path));

            // Root/current-user ownership makes the same file acceptable.
            CaSecretFile.UnixOwnerProbeForTest = (candidate, _) =>
                string.Equals(Path.GetFileName(candidate), name, StringComparison.Ordinal)
                    ? (true, 0u)
                    : (false, 0u);
            Assert.NotEmpty(CaSecretFile.ReadTrustedConfiguration(path));
        }
        finally
        {
            CaSecretFile.UnixOwnerProbeForTest = originalProbe;
            File.Delete(path);
        }
    }

    [Fact]
    public void StickyAncestorRejectsAnIntermediateDirectoryOwnedByAnotherUser()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var sticky = Path.Combine(fixture.Dir.Path, "sticky");
        var inner = Path.Combine(sticky, "inner");
        Directory.CreateDirectory(inner);
        File.SetUnixFileMode(sticky,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute |
            UnixFileMode.StickyBit);
        // A 0755 intermediate directory below a sticky boundary is still replaceable by its owner.
        File.SetUnixFileMode(inner,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        var manifestPath = Path.Combine(inner, "manifest.json");
        File.Copy(fixture.ManifestPath, manifestPath);
        var originalProbe = CaSecretFile.UnixOwnerProbeForTest;
        try
        {
            CaSecretFile.UnixOwnerProbeForTest = (candidate, _) =>
                string.Equals(Path.GetFullPath(candidate), Path.GetFullPath(inner),
                    StringComparison.Ordinal)
                    ? (true, 424242u)
                    : (false, 0u);

            Assert.Throws<CaConfigurationException>(
                () => CaSecretFile.ReadTrustedConfiguration(manifestPath));

            // The same chain is valid once every component below the sticky boundary is trusted.
            CaSecretFile.UnixOwnerProbeForTest = (candidate, _) =>
                string.Equals(Path.GetFullPath(candidate), Path.GetFullPath(inner),
                    StringComparison.Ordinal)
                    ? (true, 0u)
                    : (false, 0u);
            Assert.NotEmpty(CaSecretFile.ReadTrustedConfiguration(manifestPath));
        }
        finally
        {
            CaSecretFile.UnixOwnerProbeForTest = originalProbe;
        }
    }

    [Fact]
    public void NonStickyAncestorOwnedByAServiceAccountIsAccepted()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        // Keep this chain outside a sticky directory such as /tmp: while any ancestor is sticky,
        // every component below it must be owned by the current user or root.
        var outer = CreateNonStickyDirectory();
        try
        {
            var manifestPath = Path.Combine(outer, "manifest.json");
            File.WriteAllText(manifestPath, "{}");
            File.SetUnixFileMode(manifestPath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite |
                UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            File.SetUnixFileMode(outer,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            var originalProbe = CaSecretFile.UnixOwnerProbeForTest;
            try
            {
                // Simulates an admin/service-owned 0755 MDM directory: a plain non-sticky chain does
                // not require owner trust, only the absence of group/other write bits.
                CaSecretFile.UnixOwnerProbeForTest = (candidate, _) =>
                    string.Equals(Path.GetFullPath(candidate), Path.GetFullPath(outer),
                        StringComparison.Ordinal)
                        ? (true, 424242u)
                        : (false, 0u);

                Assert.NotEmpty(CaSecretFile.ReadTrustedConfiguration(manifestPath));
            }
            finally
            {
                CaSecretFile.UnixOwnerProbeForTest = originalProbe;
            }
        }
        finally
        {
            try
            {
                Directory.Delete(outer, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    [Fact]
    public void AdminOwnedAncestorAboveAStickySymlinkTargetIsAccepted()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        var temp = Path.GetTempPath();
        Assert.SkipWhen(!HasStickyBit(temp),
            $"TMPDIR '{temp}' has no sticky bit, so the sticky-link case cannot be exercised.");
        using var fixture = Fixture.Create();
        var outer = CreateNonStickyDirectory();
        var target = Path.Combine(outer, "target");
        var link = Path.Combine(Path.GetTempPath(),
            "bwssh-sticky-link-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(target);
            var manifestPath = Path.Combine(target, "manifest.json");
            File.Copy(fixture.ManifestPath, manifestPath);
            File.SetUnixFileMode(target,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            File.SetUnixFileMode(outer,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            try
            {
                Directory.CreateSymbolicLink(link, target);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                           PlatformNotSupportedException)
            {
                return;
            }

            var originalProbe = CaSecretFile.UnixOwnerProbeForTest;
            try
            {
                // Sticky detection follows the resolved chain, so this non-sticky target is judged by
                // the plain rules: an admin/service-owned 0755 ancestor only has to be free of
                // group/other write bits. That is an accepted trade-off (its owner may rename its own
                // directory entries), not a claim that no replacement is possible.
                CaSecretFile.UnixOwnerProbeForTest = (candidate, _) =>
                    string.Equals(Path.GetFullPath(candidate), Path.GetFullPath(outer),
                        StringComparison.Ordinal)
                        ? (true, 424242u)
                        : (false, 0u);

                Assert.NotEmpty(CaSecretFile.ReadTrustedConfiguration(
                    Path.Combine(link, "manifest.json")));
            }
            finally
            {
                CaSecretFile.UnixOwnerProbeForTest = originalProbe;
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(link) && Directory.ResolveLinkTarget(link, returnFinalTarget: false) != null)
                {
                    Directory.Delete(link);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
            try
            {
                Directory.Delete(outer, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    [Fact]
    public void StickyLexicalLinkToAnAdminOwnedExternalFileIsAccepted()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        var temp = Path.GetTempPath();
        Assert.SkipWhen(!HasStickyBit(temp),
            $"TMPDIR '{temp}' has no sticky bit, so the sticky-link case cannot be exercised.");
        using var fixture = Fixture.Create();
        var outer = CreateNonStickyDirectory();
        var target = Path.Combine(outer, "target");
        var link = Path.Combine(temp, "bwssh-sticky-link-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(target);
            var manifestPath = Path.Combine(target, "manifest.json");
            File.Copy(fixture.ManifestPath, manifestPath);
            SetMode(target, "755");
            SetMode(outer, "755");
            try
            {
                Directory.CreateSymbolicLink(link, target);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                           PlatformNotSupportedException)
            {
                Assert.Skip("This platform cannot create symbolic links.");
                return;
            }

            var originalProbe = CaSecretFile.UnixOwnerProbeForTest;
            try
            {
                // The link itself lives in /tmp, but the manifest resolves to a non-sticky chain
                // outside it. An admin/service-owned 0755 directory outside a sticky boundary is a
                // supported MDM deployment and must not be judged as "inside sticky".
                CaSecretFile.UnixOwnerProbeForTest = (candidate, _) =>
                    string.Equals(Path.GetFullPath(candidate), Path.GetFullPath(target),
                        StringComparison.Ordinal) ||
                    string.Equals(Path.GetFullPath(candidate), Path.GetFullPath(outer),
                        StringComparison.Ordinal)
                        ? (true, 424242u)
                        : (false, 0u);

                Assert.NotEmpty(CaSecretFile.ReadTrustedConfiguration(
                    Path.Combine(link, "manifest.json")));
            }
            finally
            {
                CaSecretFile.UnixOwnerProbeForTest = originalProbe;
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(link) && Directory.ResolveLinkTarget(link, returnFinalTarget: false) != null)
                {
                    Directory.Delete(link);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
            try
            {
                Directory.Delete(outer, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    private static string CreateNonStickyDirectory()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(home))
        {
            home = Path.GetTempPath();
        }
        var path = Path.Combine(home, ".bwssh-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        return path;
    }

    [UnsupportedOSPlatform("windows")]
    private static bool HasStickyBit(string path) =>
        (File.GetUnixFileMode(path) & UnixFileMode.StickyBit) != 0;

    [UnsupportedOSPlatform("windows")]
    private static void SetMode(string path, string octal) =>
        File.SetUnixFileMode(path, (UnixFileMode)Convert.ToInt32(octal, 8));

    [Fact]
    public void UnixUidOffsetsAreVerifiedPerPlatformAndFailClosedElsewhere()
    {
        Assert.Equal(16, CaSecretFile.UnixUidOffset(true, false, Architecture.X64));
        Assert.Equal(16, CaSecretFile.UnixUidOffset(true, false, Architecture.Arm64));
        Assert.Equal(28, CaSecretFile.UnixUidOffset(false, true, Architecture.X64));
        Assert.Equal(24, CaSecretFile.UnixUidOffset(false, true, Architecture.Arm64));
        Assert.Equal(20, CaSecretFile.UnixUidOffset(false, true, Architecture.X86));
        Assert.Throws<CaConfigurationException>(
            () => CaSecretFile.UnixUidOffset(false, false, Architecture.X64));
        Assert.Throws<CaConfigurationException>(
            () => CaSecretFile.UnixUidOffset(false, true, Architecture.Arm));
    }

    [Fact]
    public void WindowsAncestorDirectoryWithDeleteChildIsRejected()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var outer = Path.Combine(fixture.Dir.Path, "outer");
        var inner = Path.Combine(outer, "inner");
        Directory.CreateDirectory(inner);
        var manifestPath = Path.Combine(inner, "manifest.json");
        File.Copy(fixture.ManifestPath, manifestPath);
        AddUsersWriteAce(outer);

        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.LoadFile(manifestPath));
    }

    [Fact]
    public void WindowsAncestorDirectoryWithCreateFilesIsAccepted()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var outer = Path.Combine(fixture.Dir.Path, "outer");
        var inner = Path.Combine(outer, "inner");
        Directory.CreateDirectory(inner);
        var manifestPath = Path.Combine(inner, "manifest.json");
        File.Copy(fixture.ManifestPath, manifestPath);
        // Windows grants Users (CI)(WD) on C:\Users and this ACE must not be mistaken for a
        // directory-replacement right: creating a new child cannot replace the directory entry.
        AddUsersAce(outer, FileSystemRights.CreateFiles);

        Assert.NotEmpty(CaSecretFile.ReadTrustedConfiguration(manifestPath));
    }

    [Fact]
    public void FinalFileSymlinkIsRejected()
    {
        using var fixture = Fixture.Create();
        var linkFile = Path.Combine(fixture.Dir.Path, "linked-manifest.json");
        try
        {
            File.CreateSymbolicLink(linkFile, fixture.ManifestPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return; // Windows without symlink privilege: the reparse-point check is unit-covered on Windows.
        }
        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.LoadFile(linkFile));
    }

    [Fact]
    public void WindowsReparsePointAncestorIsRejected()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var linkDirectory = Path.Combine(fixture.Dir.Path, "linked-parent");
        try
        {
            Directory.CreateSymbolicLink(linkDirectory, fixture.Dir.Path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return; // Windows without SeCreateSymbolicLinkPrivilege.
        }
        Assert.Throws<CaConfigurationException>(() =>
            CaMdmManifest.LoadFile(Path.Combine(linkDirectory, "manifest.json")));
    }

    [Fact]
    public void TrustedSymlinkedAncestorIsResolvedOnUnix()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Windows keeps rejecting reparse-point ancestors (no trusted-link distinction).
        }
        using var fixture = Fixture.Create();
        // Simulates a legitimate system link such as macOS /var -> /private/var: the link lives in a
        // directory that ordinary users cannot write.
        var real = Path.Combine(fixture.Dir.Path, "real-parent");
        Directory.CreateDirectory(real);
        File.Copy(fixture.ManifestPath, Path.Combine(real, "manifest.json"));
        var linkDirectory = Path.Combine(fixture.Dir.Path, "linked-parent");
        Directory.CreateSymbolicLink(linkDirectory, real);

        var bytes = CaSecretFile.ReadTrustedConfiguration(
            Path.Combine(linkDirectory, "manifest.json"));

        Assert.NotEmpty(bytes);
    }

    [Fact]
    public void StickyAncestorAppliesOwnerTrustToTheResolvedSymlinkChain()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        var temp = Path.GetTempPath();
        Assert.SkipWhen(!HasStickyBit(temp),
            $"TMPDIR '{temp}' has no sticky bit, so the sticky-target case cannot be exercised.");
        using var fixture = Fixture.Create();
        // The target must genuinely resolve inside the sticky temp directory: only then does the
        // owner rule apply to the chain the link resolves to (a non-sticky target is trusted like
        // any other admin/service-owned 0755 MDM directory).
        var target = Path.Combine(temp, "bwssh-sticky-target-" + Guid.NewGuid().ToString("N"));
        var linkRoot = CreateNonStickyDirectory();
        var link = Path.Combine(linkRoot, "linked-target");
        try
        {
            Directory.CreateDirectory(target);
            SetMode(target, "755");
            var manifestPath = Path.Combine(target, "manifest.json");
            File.Copy(fixture.ManifestPath, manifestPath);
            try
            {
                Directory.CreateSymbolicLink(link, target);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                           PlatformNotSupportedException)
            {
                Assert.Skip("This platform cannot create symbolic links.");
                return;
            }
            var linkedManifest = Path.Combine(link, "manifest.json");
            var targetFull = Path.GetFullPath(target);
            var originalProbe = CaSecretFile.UnixOwnerProbeForTest;
            try
            {
                // The resolved chain passes through sticky /tmp, so the directory it resolves to must
                // also be owner-trusted; otherwise its owner could replace the manifest file.
                CaSecretFile.UnixOwnerProbeForTest = (candidate, _) =>
                    string.Equals(Path.GetFullPath(candidate), targetFull, StringComparison.Ordinal)
                        ? (true, 424242u)
                        : (false, 0u);
                Assert.Throws<CaConfigurationException>(
                    () => CaSecretFile.ReadTrustedConfiguration(linkedManifest));

                CaSecretFile.UnixOwnerProbeForTest = (candidate, _) =>
                    string.Equals(Path.GetFullPath(candidate), targetFull, StringComparison.Ordinal)
                        ? (true, 0u)
                        : (false, 0u);
                Assert.NotEmpty(CaSecretFile.ReadTrustedConfiguration(linkedManifest));
            }
            finally
            {
                CaSecretFile.UnixOwnerProbeForTest = originalProbe;
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(link) && Directory.ResolveLinkTarget(link, returnFinalTarget: false) != null)
                {
                    Directory.Delete(link);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
            try
            {
                Directory.Delete(target, recursive: true);
            }
            catch (IOException)
            {
            }
            try
            {
                Directory.Delete(linkRoot, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    [Fact]
    public void SymlinkedAncestorInAWritableDirectoryIsRejectedOnUnix()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var fixture = Fixture.Create();
        var real = Path.Combine(fixture.Dir.Path, "real-target");
        Directory.CreateDirectory(real);
        File.Copy(fixture.ManifestPath, Path.Combine(real, "manifest.json"));
        var writable = Path.Combine(fixture.Dir.Path, "writable-parent");
        Directory.CreateDirectory(writable);
        var original = File.GetUnixFileMode(writable);
        try
        {
            File.SetUnixFileMode(writable, original | UnixFileMode.OtherWrite);
            var linkDirectory = Path.Combine(writable, "linked");
            Directory.CreateSymbolicLink(linkDirectory, real);
            // A link planted in a group/other-writable directory can be retargeted by that user.
            Assert.Throws<CaConfigurationException>(() =>
                CaSecretFile.ReadTrustedConfiguration(Path.Combine(linkDirectory, "manifest.json")));
        }
        finally
        {
            File.SetUnixFileMode(writable, original);
        }
    }

    [Fact]
    public void Utf8BomManifestAndTargetsAreAcceptedAndDigestStillCoversRawBytes()
    {
        using var fixture = Fixture.Create(targetsDigest: new string('0', 64));
        var targetsPath = Path.Combine(fixture.Dir.Path, "targets.json");
        var targetsBytes = File.ReadAllBytes(targetsPath);
        var targetsWithBom = new byte[targetsBytes.Length + 3];
        targetsWithBom[0] = 0xEF;
        targetsWithBom[1] = 0xBB;
        targetsWithBom[2] = 0xBF;
        targetsBytes.CopyTo(targetsWithBom, 3);
        File.WriteAllBytes(targetsPath, targetsWithBom);
        var targetsDigest = Convert.ToHexString(SHA256.HashData(targetsWithBom)).ToLowerInvariant();

        var manifestBytes = File.ReadAllBytes(fixture.ManifestPath);
        var manifestJson = System.Text.Encoding.UTF8.GetString(manifestBytes)
            .Replace(new string('0', 64), targetsDigest);
        var manifestWithBom = new byte[System.Text.Encoding.UTF8.GetByteCount(manifestJson) + 3];
        manifestWithBom[0] = 0xEF;
        manifestWithBom[1] = 0xBB;
        manifestWithBom[2] = 0xBF;
        System.Text.Encoding.UTF8.GetBytes(manifestJson).CopyTo(manifestWithBom, 3);
        File.WriteAllBytes(fixture.ManifestPath, manifestWithBom);

        using var runtime = CaRuntime.Load(fixture.ManifestPath,
            Path.Combine(fixture.Dir.Path, "data"), fixture.Ca.Handler, new TestSecretProtector());
        Assert.Equal(CaTestData.TargetUuid, runtime.Targets.Targets.Single().Uuid);
    }

    private static void WriteUtf16Token(string path, string text)
    {
        var body = System.Text.Encoding.Unicode.GetBytes(text);
        var bytes = new byte[body.Length + 2];
        bytes[0] = 0xFF;
        bytes[1] = 0xFE;
        body.CopyTo(bytes, 2);
        File.WriteAllBytes(path, bytes);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static void AddUsersWriteAce(string path) =>
        AddUsersAce(path, Directory.Exists(path)
            ? FileSystemRights.DeleteSubdirectoriesAndFiles
            : FileSystemRights.WriteData);

    private static void AddUsersAce(string path, FileSystemRights rights)
    {
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        if (Directory.Exists(path))
        {
            var directory = new DirectoryInfo(path);
            var security = directory.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                users, rights, AccessControlType.Allow));
            directory.SetAccessControl(security);
            return;
        }
        var info = new FileInfo(path);
        var fileSecurity = info.GetAccessControl();
        fileSecurity.AddAccessRule(new FileSystemAccessRule(
            users, rights, AccessControlType.Allow));
        info.SetAccessControl(fileSecurity);
    }
}
