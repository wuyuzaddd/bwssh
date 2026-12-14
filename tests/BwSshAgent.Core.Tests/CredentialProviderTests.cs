using System.Security.Cryptography;
using BwSshAgent.Core.Approval;
using BwSshAgent.Core.Audit;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Settings;
using BwSshAgent.Core.Ssh;
using BwSshAgent.Core.Storage;

namespace BwSshAgent.Core.Tests;

/// <summary>settings.json mode selector: default, legacy JSON and unknown values.</summary>
public class AppModeSettingsTests
{
    private static string WriteSettings(string json)
    {
        TestEnv.ResetAppData();
        var path = AppPaths.File("settings.json");
        File.WriteAllText(path, json);
        return path;
    }

    [Fact]
    public void MissingFileDefaultsToBitwarden()
    {
        TestEnv.ResetAppData();
        var settings = AppSettings.Load();
        Assert.Equal(AppMode.Bitwarden, settings.Mode);
        Assert.True(settings.ModeValid);
    }

    [Fact]
    public void LegacySettingsWithoutModeLoadAsBitwarden()
    {
        WriteSettings("""{"PromptMode":"Never","GrantMinutes":7}""");
        var settings = AppSettings.Load();
        Assert.Equal(AppMode.Bitwarden, settings.Mode);
        Assert.Equal(PromptMode.Never, settings.PromptMode);
        Assert.Equal(7, settings.GrantMinutes);
        Assert.True(settings.ModeValid);
    }

    [Fact]
    public void KnownModeIsLoaded()
    {
        WriteSettings("""{"Mode":"CA"}""");
        var settings = AppSettings.Load();
        Assert.Equal(AppMode.CA, settings.Mode);
        Assert.True(settings.ModeValid);
    }

    [Fact]
    public void UnknownModeIsPreservedAndFlagged()
    {
        WriteSettings("""{"Mode":"FutureMode","PromptMode":"Never"}""");
        var settings = AppSettings.Load();
        Assert.Equal(AppMode.Bitwarden, settings.Mode); // never silently switches backend on
        Assert.False(settings.ModeValid);
        Assert.Equal("FutureMode", settings.ModeRaw);
        Assert.Equal(PromptMode.Never, settings.PromptMode); // rest of the file still loads
    }

    [Fact]
    public void UnknownModeSurvivesResave()
    {
        WriteSettings("""{"Mode":"FutureMode"}""");
        var settings = AppSettings.Load();
        settings.Save();
        Assert.Contains("\"Mode\": \"FutureMode\"", File.ReadAllText(AppPaths.File("settings.json")));
        var reloaded = AppSettings.Load();
        Assert.False(reloaded.ModeValid);
        Assert.Equal("FutureMode", reloaded.ModeRaw);
    }

    [Fact]
    public void PickingKnownModeClearsRawValue()
    {
        WriteSettings("""{"Mode":"FutureMode"}""");
        var settings = AppSettings.Load();
        settings.Mode = AppMode.CA;
        Assert.True(settings.ModeValid);
        settings.Save();
        var saved = File.ReadAllText(AppPaths.File("settings.json"));
        Assert.Contains("\"Mode\": \"CA\"", saved);
        Assert.DoesNotContain("FutureMode", saved);
    }

    [Fact]
    public void CaManifestPathRoundTrips()
    {
        WriteSettings("""{"Mode":"CA","CaManifestPath":"C:\\mdm\\manifest.json"}""");
        var settings = AppSettings.Load();
        Assert.Equal(@"C:\mdm\manifest.json", settings.CaManifestPath);

        settings.Save();
        Assert.Equal(@"C:\mdm\manifest.json", AppSettings.Load().CaManifestPath);
    }
}

/// <summary>Bitwarden adapter must expose the VaultSession behavior AgentService relied on, unchanged.</summary>
public class BitwardenCredentialProviderTests
{
    [Fact]
    public async Task MirrorsSessionStateKeysAndSigning()
    {
        TestEnv.ResetAppData();
        var (session, _, _) = await VaultTests.LoggedInSessionAsync();
        var provider = new BitwardenCredentialProvider(session);

        Assert.Equal(CredentialState.Unlocked, provider.State);
        Assert.True(provider.HasEverUnlocked);
        var entry = Assert.Single(provider.PublicKeys);
        Assert.Equal(entry.CipherId, provider.FindPublicKey(entry.Blob)?.CipherId);
        Assert.NotNull(provider.Sign(entry.CipherId, "data"u8, 0));
        Assert.Null(provider.Sign("missing-cipher", "data"u8, 0));

        session.Lock("test");
        Assert.Equal(CredentialState.Locked, provider.State);
        Assert.Null(provider.Sign(entry.CipherId, "data"u8, 0));

        session.Logout();
        Assert.Equal(CredentialState.LoggedOut, provider.State);
    }

    [Fact]
    public async Task WaitForReadyReturnsImmediatelyWhenUnlocked()
    {
        TestEnv.ResetAppData();
        var (session, _, _) = await VaultTests.LoggedInSessionAsync();
        var provider = new BitwardenCredentialProvider(session);
        Assert.True(await provider.WaitForReadyAsync(TimeSpan.FromMilliseconds(1), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task WaitForReadyCompletesOnUnlockAndTimesOutWhileLocked()
    {
        TestEnv.ResetAppData();
        var (session, _, _) = await VaultTests.LoggedInSessionAsync();
        var provider = new BitwardenCredentialProvider(session);
        session.Lock("test");

        Assert.False(await provider.WaitForReadyAsync(TimeSpan.FromMilliseconds(50), TestContext.Current.CancellationToken));

        var waiting = provider.WaitForReadyAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(waiting.IsCompleted);
        await session.UnlockWithMasterPasswordAsync(VaultFixture.Password);
        Assert.True(await waiting);
    }

    [Fact]
    public async Task ForwardsUnlockAndLockEvents()
    {
        TestEnv.ResetAppData();
        var (session, _, _) = await VaultTests.LoggedInSessionAsync();
        var provider = new BitwardenCredentialProvider(session);
        var unlocked = 0;
        var locked = 0;
        provider.Unlocked += () => unlocked++;
        provider.LockedOrLoggedOut += () => locked++;

        session.Lock("test");
        await session.UnlockWithMasterPasswordAsync(VaultFixture.Password);

        Assert.Equal(1, unlocked);
        Assert.Equal(1, locked);
    }

    [Fact]
    public async Task PrepareIsANoOpForBitwarden()
    {
        TestEnv.ResetAppData();
        var (session, _, _) = await VaultTests.LoggedInSessionAsync();
        var provider = new BitwardenCredentialProvider(session);
        var before = provider.PublicKeys.Count;
        await provider.PrepareAsync(new AgentClient { Pid = 1, Chain = TestEnv.FakeChain() }, TestContext.Current.CancellationToken);
        Assert.Equal(before, provider.PublicKeys.Count);
        Assert.Equal(CredentialState.Unlocked, provider.State);
    }
}

/// <summary>AgentService must need nothing but ICredentialProvider (the seam T2 will implement for CA).</summary>
public class AgentServiceProviderTests
{
    private sealed class FakeProvider : ICredentialProvider
    {
        private readonly SshPrivateKey _key = SshKeyFactory.GenerateEd25519();

        public FakeProvider()
        {
            Entry = new PublicKeyEntry
            {
                CipherId = "fake-cipher",
                Name = "fake key",
                KeyType = _key.KeyType,
                BlobBase64 = Convert.ToBase64String(_key.PublicBlob),
                Fingerprint = _key.Fingerprint,
            };
        }

        public PublicKeyEntry Entry { get; }
        public CredentialState State { get; set; } = CredentialState.Unlocked;
        public bool HasEverUnlocked { get; set; } = true;
        public bool RequiresLocalApproval { get; set; } = true;
        public bool UsesCaCertificates { get; set; }
        public int PrepareCalls { get; private set; }
        public Exception? PrepareException { get; set; }
        public IReadOnlyList<PublicKeyEntry> PublicKeys => [Entry];

        public PublicKeyEntry? FindPublicKey(ReadOnlySpan<byte> blob) =>
            blob.SequenceEqual(Entry.Blob) ? Entry : null;

        public bool ReturnNullSignature { get; set; }

        public byte[]? Sign(string keyId, ReadOnlySpan<byte> data, uint flags) =>
            !ReturnNullSignature && State == CredentialState.Unlocked && keyId == Entry.CipherId
                ? _key.Sign(data, flags)
                : null;

        public Task PrepareAsync(AgentClient client, CancellationToken ct)
        {
            PrepareCalls++;
            return PrepareException == null ? Task.CompletedTask : Task.FromException(PrepareException);
        }

        public Task<bool> WaitForReadyAsync(TimeSpan timeout, CancellationToken ct) =>
            Task.FromResult(State == CredentialState.Unlocked);

        public event Action? Unlocked;
        public event Action? LockedOrLoggedOut;

        public void RaiseUnlocked() => Unlocked?.Invoke();
        public void RaiseLocked() => LockedOrLoggedOut?.Invoke();
    }

    [Fact]
    public async Task ListsAndSignsThroughInjectedProvider()
    {
        var provider = new FakeProvider();
        var settings = new AppSettings { PromptMode = PromptMode.Never };
        var agent = new AgentService(provider, () => settings, new AuditLog());
        // No ssh.exe in the chain: keeps this seam test free of the Windows-only command-line P/Invoke.
        var client = new AgentClient
        {
            Pid = 100,
            Chain = [new ProcessNode(100, "claude.exe", @"C:\Tools\claude.exe", 1, "claude.exe")],
        };

        var list = await agent.ListAsync(client, TestContext.Current.CancellationToken);
        Assert.Equal(provider.Entry.Name, Assert.Single(list).Comment);

        var request = new SignRequest
        {
            KeyBlob = provider.Entry.Blob,
            Data = RandomNumberGenerator.GetBytes(64),
            Kind = SignKind.SshAuth,
            HostFingerprint = "SHA256:fake",
        };
        Assert.NotNull(await agent.SignAsync(client, request, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task LoggedOutProviderListsAndSignsNothing()
    {
        var provider = new FakeProvider { State = CredentialState.LoggedOut };
        var settings = new AppSettings { PromptMode = PromptMode.Never };
        var agent = new AgentService(provider, () => settings, new AuditLog());
        var client = new AgentClient { Pid = 100, Chain = TestEnv.FakeChain() };

        Assert.Empty(await agent.ListAsync(client, TestContext.Current.CancellationToken));
        var request = new SignRequest { KeyBlob = provider.Entry.Blob, Data = RandomNumberGenerator.GetBytes(16) };
        Assert.Null(await agent.SignAsync(client, request, TestContext.Current.CancellationToken));
        Assert.Equal(0, provider.PrepareCalls); // a logged-out backend must not run pre-auth work
    }

    [Fact]
    public async Task CaModeSigningFailureDoesNotClaimTheBitwardenVaultIsLocked()
    {
        TestEnv.ResetAppData();
        var provider = new FakeProvider
        {
            RequiresLocalApproval = false,
            UsesCaCertificates = true,
            ReturnNullSignature = true,
        };
        var settings = new AppSettings { PromptMode = PromptMode.Never };
        var audit = new AuditLog();
        AuditEntry? entry = null;
        audit.EntryAdded += e => entry = e;
        var agent = new AgentService(provider, () => settings, audit);
        var client = new AgentClient { Pid = 100, Chain = TestEnv.FakeChain() };
        var request = new SignRequest
        {
            KeyBlob = provider.Entry.Blob,
            Data = RandomNumberGenerator.GetBytes(16),
        };

        Assert.Null(await agent.SignAsync(client, request, TestContext.Current.CancellationToken));

        Assert.NotNull(entry);
        Assert.Contains("证书", entry!.Decision);
        Assert.DoesNotContain("密码库", entry.Decision);
    }

    [Fact]
    public async Task NonLocalApprovalAloneDoesNotSelectTheCaSigningCopy()
    {
        TestEnv.ResetAppData();
        var provider = new FakeProvider
        {
            RequiresLocalApproval = false,
            UsesCaCertificates = false,
            ReturnNullSignature = true,
        };
        var settings = new AppSettings { PromptMode = PromptMode.Never };
        var audit = new AuditLog();
        AuditEntry? entry = null;
        audit.EntryAdded += e => entry = e;
        var agent = new AgentService(provider, () => settings, audit);
        var client = new AgentClient { Pid = 100, Chain = TestEnv.FakeChain() };
        var request = new SignRequest
        {
            KeyBlob = provider.Entry.Blob,
            Data = RandomNumberGenerator.GetBytes(16),
        };

        Assert.Null(await agent.SignAsync(client, request, TestContext.Current.CancellationToken));

        Assert.NotNull(entry);
        Assert.Contains("密码库", entry!.Decision);
        Assert.DoesNotContain("证书已失效", entry.Decision);
    }

    [Fact]
    public async Task BitwardenSigningFailureKeepsTheVaultLockedMessage()
    {
        TestEnv.ResetAppData();
        var provider = new FakeProvider { RequiresLocalApproval = true, ReturnNullSignature = true };
        var settings = new AppSettings { PromptMode = PromptMode.Never };
        var audit = new AuditLog();
        AuditEntry? entry = null;
        audit.EntryAdded += e => entry = e;
        var agent = new AgentService(provider, () => settings, audit);
        var client = new AgentClient { Pid = 100, Chain = TestEnv.FakeChain() };
        var request = new SignRequest
        {
            KeyBlob = provider.Entry.Blob,
            Data = RandomNumberGenerator.GetBytes(16),
        };

        Assert.Null(await agent.SignAsync(client, request, TestContext.Current.CancellationToken));

        Assert.NotNull(entry);
        Assert.Contains("密码库", entry!.Decision);
    }

    [Fact]
    public async Task ListRunsProviderPreparationBeforeReadingKeys()
    {
        var provider = new FakeProvider();
        var settings = new AppSettings { PromptMode = PromptMode.Never };
        var agent = new AgentService(provider, () => settings, new AuditLog());
        var client = new AgentClient { Pid = 100, Chain = TestEnv.FakeChain() };

        await agent.ListAsync(client, TestContext.Current.CancellationToken);

        Assert.Equal(1, provider.PrepareCalls);
    }

    [Fact]
    public async Task PreparationFailureDoesNotBreakListing()
    {
        var provider = new FakeProvider { PrepareException = new InvalidOperationException("ca down") };
        var settings = new AppSettings { PromptMode = PromptMode.Never };
        var agent = new AgentService(provider, () => settings, new AuditLog());
        var client = new AgentClient { Pid = 100, Chain = TestEnv.FakeChain() };

        var identities = await agent.ListAsync(client, TestContext.Current.CancellationToken);

        Assert.Equal(provider.Entry.Name, Assert.Single(identities).Comment);
    }
}
