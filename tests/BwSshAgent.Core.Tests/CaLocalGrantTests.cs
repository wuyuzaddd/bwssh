using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// T118: LocalGrant canonical signing, exact scope, TTL/expiry, clear triggers, auto-sign
/// confirmation/re-authentication, CA request integration and no-secret/audit leaks.
/// </summary>
public class CaLocalGrantTests
{
    private const string ProcessIdentity = @"C:\Program Files\Microsoft VS Code\Code.exe|4242|133800000000000000";
    private static readonly string Fingerprint = "SHA256:" + new string('A', 43);
    private static readonly DateTimeOffset BaseTime = new(2026, 12, 9, 8, 0, 0, TimeSpan.Zero);

    private sealed class FixedReauthGate : ILocalGrantReauthGate
    {
        public Exception? Failure { get; set; }
        public int Calls { get; private set; }
        public string? LastPurpose { get; private set; }

        public Task<DateTimeOffset> ReauthenticateAsync(string purpose, CancellationToken ct = default)
        {
            Calls++;
            LastPurpose = purpose;
            ct.ThrowIfCancellationRequested();
            return Failure == null
                ? Task.FromResult(DateTimeOffset.UtcNow)
                : Task.FromException<DateTimeOffset>(Failure);
        }
    }

    private sealed class ControlledReauthGate : ILocalGrantReauthGate
    {
        private readonly TaskCompletionSource<bool> _entered =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<DateTimeOffset> _result =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool Block { get; set; }
        public Task Entered => _entered.Task;

        public Task<DateTimeOffset> ReauthenticateAsync(string purpose, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            if (!Block)
            {
                return Task.FromResult(DateTimeOffset.UtcNow);
            }
            _entered.TrySetResult(true);
            return _result.Task;
        }

        public void Complete() => _result.TrySetResult(DateTimeOffset.UtcNow);
    }

    private static (CaTempDirectory Dir, LocalGrantService Service, LocalGrantStore Store) CreateRaceFixture(
        ILocalGrantReauthGate gate)
    {
        var dir = new CaTempDirectory();
        var time = new MutableTimeProvider();
        var identity = AuditTestSupport.Identity();
        var store = new LocalGrantStore(Path.Combine(dir.Path, "grants"), new TestSecretProtector(), time);
        var service = new LocalGrantService(store, () => identity, gate, time);
        return (dir, service, store);
    }

    private sealed class ServiceFixture : IDisposable
    {
        public required CaTempDirectory Dir { get; init; }
        public required LocalGrantStore Store { get; init; }
        public required LocalGrantService Service { get; init; }
        public required FixedReauthGate Gate { get; init; }
        public required MutableTimeProvider Time { get; init; }
        public required CaDeviceIdentity Identity { get; init; }
        public required CaDeleteBlock DeleteBlock { get; init; }

        public static ServiceFixture Create(ISecretProtector? protector = null)
        {
            var dir = new CaTempDirectory();
            var time = new MutableTimeProvider();
            var identity = AuditTestSupport.Identity();
            var deleteBlock = new CaDeleteBlock();
            var store = new LocalGrantStore(
                Path.Combine(dir.Path, "grants"),
                protector ?? new TestSecretProtector(),
                time,
                deleteBlock.Delete);
            var gate = new FixedReauthGate();
            var service = new LocalGrantService(store, () => identity, gate, time);
            return new ServiceFixture
            {
                Dir = dir,
                Store = store,
                Service = service,
                Gate = gate,
                Time = time,
                Identity = identity,
                DeleteBlock = deleteBlock,
            };
        }

        public LocalGrantScope Scope(
            string? device = null,
            string? process = null,
            string? target = null,
            string? principal = null,
            string? fingerprint = null) => new(
            device ?? Identity.DeviceUuid,
            process ?? ProcessIdentity,
            target ?? CaTestData.TargetUuid,
            principal ?? "deploy",
            fingerprint ?? Fingerprint);

        public void Dispose()
        {
            Service.Dispose();
            Dir.Dispose();
        }
    }

    private sealed class ProviderHarness : IDisposable
    {
        public required CaTempDirectory Dir { get; init; }
        public required FakeCaServer Ca { get; init; }
        public required DeviceIdentityStore Store { get; init; }
        public required LocalGrantStore GrantStore { get; init; }
        public required LocalGrantService Grants { get; init; }
        public required FixedReauthGate Gate { get; init; }
        public required CaCredentialProvider Provider { get; init; }
        public required MutableTimeProvider Time { get; init; }
        public string DeviceUuid { get; private init; } = "";

        public AgentClient Client { get; } = new()
        {
            Pid = 100,
            Chain =
            [
                new ProcessNode(102, "ssh.exe", @"C:\Windows\System32\OpenSSH\ssh.exe", 3, "ssh.exe alice@prod-db-01"),
                new ProcessNode(101, "code.exe", @"C:\Program Files\Microsoft VS Code\code.exe", 2, "code"),
            ],
        };

        public string ExpectedProcessIdentity { get; } = @"C:\Program Files\Microsoft VS Code\code.exe|101|2";

        public static async Task<ProviderHarness> CreateAsync(bool enableAutoSign = true)
        {
            var dir = new CaTempDirectory();
            var ca = new FakeCaServer(dir.Path);
            var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
            using (var enrollmentClient = ca.CreateClient())
            {
                await new CaEnrollmentService(enrollmentClient, store).EnrollAsync(
                    CaTestData.Spec(), new CaEnrollmentToken(ca.EnrollmentToken, null, null), default);
            }
            var identity = store.LoadIdentity()!;
            var time = new MutableTimeProvider();
            var grantStore = new LocalGrantStore(Path.Combine(dir.Path, "grants"), new TestSecretProtector(), time);
            var gate = new FixedReauthGate();
            var grants = new LocalGrantService(grantStore, store.LoadIdentity, gate, time)
            {
                TtlMinutes = 15,
            };
            if (enableAutoSign)
            {
                await grants.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
            }
            var diagnostics = new List<string>();
            var provider = new CaCredentialProvider(
                store,
                CaTestData.Profile(),
                CaTestData.Targets(),
                ca.ClientFactory(),
                timeProvider: time,
                diagnostics: diagnostics.Add,
                localGrants: grants);
            return new ProviderHarness
            {
                Dir = dir,
                Ca = ca,
                Store = store,
                GrantStore = grantStore,
                Grants = grants,
                Gate = gate,
                Provider = provider,
                Time = time,
                DeviceUuid = identity.DeviceUuid,
            };
        }

        public CaCertificateRequestBody DeserializeRequest()
        {
            var body = Ca.Requests.Last(r => r.Path == "/v1/certificates").Body;
            return JsonSerializer.Deserialize<CaCertificateRequestBody>(body, CaJson.Options)!;
        }

        public JsonNode RequestJson() =>
            JsonNode.Parse(Ca.Requests.Last(r => r.Path == "/v1/certificates").Body)!;

        public void Dispose()
        {
            Provider.Dispose();
            Grants.Dispose();
            Ca.Dispose();
            Dir.Dispose();
        }
    }

    [Fact]
    public void CanonicalPayloadUsesRfc3339NanoAndSignsWithEnrolledEcdsaP256Key()
    {
        var identity = AuditTestSupport.Identity();
        var grant = new CaLocalGrant
        {
            GrantId = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
            DeviceUuid = identity.DeviceUuid,
            ProcessIdentity = ProcessIdentity,
            TargetUuid = CaTestData.TargetUuid,
            Principal = "deploy",
            PublicKeyFingerprintSha256 = Fingerprint,
            IssuedAt = BaseTime,
            ExpiresAt = BaseTime.AddMinutes(15),
        }.Sign(identity);

        var expected = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b|" + identity.DeviceUuid + "|" +
                       ProcessIdentity + "|" + CaTestData.TargetUuid + "|deploy|" + Fingerprint + "|" +
                       "2026-12-09T08:00:00Z|2026-12-09T08:15:00Z";
        Assert.Equal(expected, CaLocalGrant.CanonicalPayload(grant));
        Assert.Equal(identity.DeviceUuid, grant.SignatureKeyId);

        using var cert = identity.CreateClientCertificate();
        using var publicKey = cert.GetECDsaPublicKey()!;
        Assert.True(CaLocalGrantSigner.Verify(grant, publicKey));

        // RFC3339Nano trims trailing fractional zeros ("0.100" is not canonical).
        var fractional = grant with
        {
            IssuedAt = BaseTime.AddTicks(1_000_000),
            ExpiresAt = BaseTime.AddMinutes(15).AddTicks(1_200_000),
        };
        var payload = CaLocalGrant.CanonicalPayload(fractional);
        Assert.Contains("|2026-12-09T08:00:00.1Z|2026-12-09T08:15:00.12Z", payload);

        var json = JsonSerializer.Serialize(grant, CaJson.Options);
        Assert.Contains("\"issued_at\":\"2026-12-09T08:00:00Z\"", json);
        Assert.Contains("\"expires_at\":\"2026-12-09T08:15:00Z\"", json);
        Assert.Contains("\"public_key_fingerprint_sha256\":", json);
        Assert.DoesNotContain("private", json, StringComparison.OrdinalIgnoreCase);

        var node = JsonNode.Parse(json)!;
        Assert.Equal(grant.GrantId, node["grant_id"]!.GetValue<string>());
        Assert.Equal(identity.DeviceUuid, node["device_uuid"]!.GetValue<string>());
        Assert.Equal(ProcessIdentity, node["process_identity"]!.GetValue<string>());
        Assert.Equal(CaTestData.TargetUuid, node["target_uuid"]!.GetValue<string>());
        Assert.Equal("deploy", node["principal"]!.GetValue<string>());
        Assert.Equal(Fingerprint, node["public_key_fingerprint_sha256"]!.GetValue<string>());
        Assert.NotEmpty(node["signature"]!.GetValue<string>());
        AuditSchema.ValidateLocalGrant(grant, CaJson.Options);
    }

    [Fact]
    public async Task EnableAutoSignRequiresSecondaryConfirmationReauthAndValidTtl()
    {
        using var fixture = ServiceFixture.Create();
        fixture.Gate.Failure = new CaApprovalGateException("cancelled");

        await Assert.ThrowsAsync<CaLocalGrantException>(() =>
            fixture.Service.EnableAutoSignAsync(confirmed: false, 15, TestContext.Current.CancellationToken));
        Assert.Equal(0, fixture.Gate.Calls);
        Assert.False(fixture.Service.AutoSignEnabled);

        await Assert.ThrowsAsync<CaValidationException>(() =>
            fixture.Service.EnableAutoSignAsync(confirmed: true, 0, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<CaValidationException>(() =>
            fixture.Service.EnableAutoSignAsync(confirmed: true, 1441, TestContext.Current.CancellationToken));
        Assert.Equal(0, fixture.Gate.Calls);

        await Assert.ThrowsAsync<CaApprovalGateException>(() =>
            fixture.Service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken));
        Assert.Equal(1, fixture.Gate.Calls);
        Assert.Equal(LocalGrantReauthPurposes.EnableAutoSign, fixture.Gate.LastPurpose);
        Assert.False(fixture.Service.AutoSignEnabled);
        Assert.True(fixture.Service.RequiresReauth);

        fixture.Gate.Failure = null;
        var enabledAt = await fixture.Service.EnableAutoSignAsync(confirmed: true, 1440, TestContext.Current.CancellationToken);
        Assert.NotEqual(default, enabledAt);
        Assert.True(fixture.Service.AutoSignEnabled);
        Assert.False(fixture.Service.RequiresReauth);
        Assert.Equal(1440, fixture.Service.TtlMinutes);
        Assert.Equal(2, fixture.Gate.Calls);

        var grant = fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope());
        Assert.NotNull(grant);
        Assert.Equal(TimeSpan.FromHours(24), grant!.ExpiresAt - grant.IssuedAt);
        Assert.Equal(15, CaLocalGrantRules.DefaultMinutes);
    }

    [Fact]
    public async Task ScopeMismatchInEveryComponentNeverReusesGrant()
    {
        using var fixture = ServiceFixture.Create();
        await fixture.Service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
        var scope = fixture.Scope();
        var grant = fixture.Service.TryGetOrCreateAutoSignGrant(scope)!;
        Assert.Equal(grant.GrantId, fixture.Service.TryGetOrCreateAutoSignGrant(scope)!.GrantId);

        var mismatches = new[]
        {
            fixture.Scope(device: Guid.NewGuid().ToString("D")),
            fixture.Scope(process: @"C:\Windows\System32\cmd.exe|7|2"),
            fixture.Scope(target: CaTestData.HopUuid),
            fixture.Scope(principal: "root"),
            fixture.Scope(fingerprint: "SHA256:" + new string('B', 43)),
        };
        foreach (var mismatch in mismatches)
        {
            Assert.False(CaLocalGrantRules.MatchesScope(grant, mismatch));
            Assert.Null(fixture.Store.TryGet(mismatch));
            var fresh = fixture.Service.TryGetOrCreateAutoSignGrant(mismatch);
            if (mismatch.DeviceUuid != fixture.Identity.DeviceUuid)
            {
                // A grant can never be minted for a device other than the enrolled one.
                Assert.Null(fresh);
                continue;
            }
            Assert.NotNull(fresh);
            Assert.NotEqual(grant.GrantId, fresh!.GrantId);
            Assert.True(CaLocalGrantRules.MatchesScope(fresh, mismatch));
            Assert.False(CaLocalGrantRules.MatchesScope(fresh, scope));
        }
    }

    [Fact]
    public async Task ExpiredGrantIsPrunedAndNotReused()
    {
        using var fixture = ServiceFixture.Create();
        await fixture.Service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
        fixture.Time.Advance(BaseTime - fixture.Time.GetUtcNow());
        var scope = fixture.Scope();
        var first = fixture.Service.TryGetOrCreateAutoSignGrant(scope)!;
        Assert.Equal(BaseTime.AddMinutes(15), first.ExpiresAt);

        fixture.Time.Advance(TimeSpan.FromMinutes(14));
        Assert.NotNull(fixture.Store.TryGet(scope));
        Assert.Equal(first.GrantId, fixture.Service.TryGetOrCreateAutoSignGrant(scope)!.GrantId);

        fixture.Time.Advance(TimeSpan.FromMinutes(1));
        Assert.Null(fixture.Store.TryGet(scope));
        Assert.Equal(0, fixture.Service.ActiveGrantCount);
        Assert.False(File.Exists(fixture.Store.FilePath));

        var next = fixture.Service.TryGetOrCreateAutoSignGrant(scope)!;
        Assert.NotEqual(first.GrantId, next.GrantId);
        Assert.Equal(fixture.Time.GetUtcNow(), next.IssuedAt);
        Assert.Equal(fixture.Time.GetUtcNow().AddMinutes(15), next.ExpiresAt);
    }

    [Fact]
    public async Task LockLogoutRevokeResumeAndUnlockClearAndRequireReauth()
    {
        using var fixture = ServiceFixture.Create();
        await fixture.Service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
        var scope = fixture.Scope();

        Assert.NotNull(fixture.Service.TryGetOrCreateAutoSignGrant(scope));
        Assert.True(File.Exists(fixture.Store.FilePath));

        fixture.Service.OnLocked();
        Assert.Equal(0, fixture.Service.ActiveGrantCount);
        Assert.False(File.Exists(fixture.Store.FilePath));
        Assert.True(fixture.Service.RequiresReauth);
        Assert.Null(fixture.Service.TryGetOrCreateAutoSignGrant(scope));
        Assert.Equal("lock", fixture.Service.LastClearReason);

        await fixture.Service.ReauthenticateAsync(LocalGrantReauthPurposes.Unlock, TestContext.Current.CancellationToken);
        Assert.False(fixture.Service.RequiresReauth);
        Assert.NotNull(fixture.Service.TryGetOrCreateAutoSignGrant(scope));

        fixture.Service.OnResumed();
        Assert.True(fixture.Service.AutoSignEnabled);
        Assert.Equal(0, fixture.Service.ActiveGrantCount);
        Assert.False(File.Exists(fixture.Store.FilePath));
        Assert.True(fixture.Service.RequiresReauth);
        Assert.Null(fixture.Service.TryGetOrCreateAutoSignGrant(scope));
        await fixture.Service.ReauthenticateAsync(LocalGrantReauthPurposes.Resume, TestContext.Current.CancellationToken);
        Assert.NotNull(fixture.Service.TryGetOrCreateAutoSignGrant(scope));

        fixture.Service.OnUnlocked();
        Assert.Equal(0, fixture.Service.ActiveGrantCount);
        Assert.True(fixture.Service.RequiresReauth);
        Assert.Null(fixture.Service.TryGetOrCreateAutoSignGrant(scope));

        await fixture.Service.ReauthenticateAsync(LocalGrantReauthPurposes.Manual, TestContext.Current.CancellationToken);
        Assert.NotNull(fixture.Service.TryGetOrCreateAutoSignGrant(scope));
        fixture.Service.RevokeAllGrants();
        Assert.Equal(0, fixture.Service.ActiveGrantCount);
        Assert.True(fixture.Service.RequiresReauth);
        Assert.Null(fixture.Service.TryGetOrCreateAutoSignGrant(scope));

        fixture.Service.OnLoggedOut();
        Assert.False(fixture.Service.AutoSignEnabled);
        Assert.Equal(0, fixture.Service.ActiveGrantCount);
        await fixture.Service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
        Assert.NotNull(fixture.Service.TryGetOrCreateAutoSignGrant(scope));
        fixture.Service.OnDeviceRevoked();
        Assert.False(fixture.Service.AutoSignEnabled);
        Assert.Equal(0, fixture.Service.ActiveGrantCount);
        Assert.Equal("device_revoked", fixture.Service.LastClearReason);
    }

    [Fact]
    public async Task ClearTriggersPreserveOrDisableAutoSignBySemantics()
    {
        var keepAutoSign = new (string Name, Action<LocalGrantService> Clear)[]
        {
            ("lock", service => service.OnLocked()),
            ("suspend", service => service.OnSuspended()),
            ("unlock", service => service.OnUnlocked()),
            ("resume", service => service.OnResumed()),
            ("revoke", service => service.RevokeAllGrants()),
        };
        foreach (var (name, clear) in keepAutoSign)
        {
            using var fixture = ServiceFixture.Create();
            await fixture.Service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
            Assert.NotNull(fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope()));
            clear(fixture.Service);
            Assert.True(fixture.Service.AutoSignEnabled, name);
            Assert.True(fixture.Service.RequiresReauth, name);
            Assert.Equal(0, fixture.Service.ActiveGrantCount);
            Assert.False(File.Exists(fixture.Store.FilePath), name);
            Assert.Null(fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope()));
            await fixture.Service.ReauthenticateAsync(LocalGrantReauthPurposes.Unlock, TestContext.Current.CancellationToken);
            Assert.NotNull(fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope()));
        }

        var disableAutoSign = new (string Name, Action<LocalGrantService> Clear)[]
        {
            ("disable_auto_sign", service => service.DisableAutoSign()),
            ("logout", service => service.OnLoggedOut()),
            ("device_revoked", service => service.OnDeviceRevoked()),
        };
        foreach (var (name, clear) in disableAutoSign)
        {
            using var fixture = ServiceFixture.Create();
            await fixture.Service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
            Assert.NotNull(fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope()));
            clear(fixture.Service);
            Assert.False(fixture.Service.AutoSignEnabled, name);
            Assert.True(fixture.Service.RequiresReauth, name);
            Assert.Equal(0, fixture.Service.ActiveGrantCount);
            Assert.False(File.Exists(fixture.Store.FilePath), name);
            Assert.Null(fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope()));
            await fixture.Service.ReauthenticateAsync(LocalGrantReauthPurposes.Manual, TestContext.Current.CancellationToken);
            Assert.False(fixture.Service.AutoSignEnabled, name);
            Assert.Null(fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope()));
        }
    }

    [Fact]
    public async Task StoreClearFailureStillInvalidatesMemoryStateFailClosed()
    {
        var clears = new (string Name, Action<LocalGrantService> Clear, bool DisablesAutoSign, string Reason)[]
        {
            ("lock", service => service.OnLocked(), false, "lock"),
            ("resume", service => service.OnResumed(), false, "resume"),
            ("revoke", service => service.RevokeAllGrants(), false, "manual_revoke"),
            ("logout", service => service.OnLoggedOut(), true, "logout"),
            ("device_revoked", service => service.OnDeviceRevoked(), true, "device_revoked"),
            ("disable_auto_sign", service => service.DisableAutoSign(), true, "disable_auto_sign"),
        };
        foreach (var (name, clear, disablesAutoSign, reason) in clears)
        {
            using var fixture = ServiceFixture.Create();
            await fixture.Service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
            Assert.NotNull(fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope()));
            Assert.True(File.Exists(fixture.Store.FilePath));

            using (fixture.DeleteBlock.Block())
            {
                Assert.Throws<CaConfigurationException>(() => clear(fixture.Service));
            }

            Assert.Equal(!disablesAutoSign, fixture.Service.AutoSignEnabled);
            Assert.True(fixture.Service.RequiresReauth, name);
            Assert.Equal(reason, fixture.Service.LastClearReason);
            Assert.Equal(0, fixture.Service.ActiveGrantCount);
            Assert.Null(fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope()));
        }
    }

    [Fact]
    public async Task ClearWhileEnableAutoSignAwaitsHelloPreventsStateOverride()
    {
        var clears = new (string Name, Action<LocalGrantService> Clear)[]
        {
            ("lock", service => service.OnLocked()),
            ("suspend", service => service.OnSuspended()),
            ("unlock", service => service.OnUnlocked()),
            ("resume", service => service.OnResumed()),
            ("revoke", service => service.RevokeAllGrants()),
            ("logout", service => service.OnLoggedOut()),
            ("device_revoked", service => service.OnDeviceRevoked()),
            ("disable_auto_sign", service => service.DisableAutoSign()),
        };
        foreach (var (name, clear) in clears)
        {
            var gate = new ControlledReauthGate { Block = true };
            var (dir, service, _) = CreateRaceFixture(gate);
            try
            {
                var enable = service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
                await gate.Entered.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
                clear(service);
                gate.Complete();
                await Assert.ThrowsAsync<CaLocalGrantException>(() => enable);
                Assert.False(service.AutoSignEnabled, name);
                Assert.True(service.RequiresReauth, name);
                Assert.Equal(0, service.ActiveGrantCount);
            }
            finally
            {
                service.Dispose();
                dir.Dispose();
            }
        }
    }

    [Fact]
    public async Task ClearWhileReauthenticateAwaitsHelloPreventsStateOverride()
    {
        var clears = new (string Name, Action<LocalGrantService> Clear, bool KeepsAutoSign)[]
        {
            ("lock", service => service.OnLocked(), true),
            ("suspend", service => service.OnSuspended(), true),
            ("unlock", service => service.OnUnlocked(), true),
            ("resume", service => service.OnResumed(), true),
            ("revoke", service => service.RevokeAllGrants(), true),
            ("logout", service => service.OnLoggedOut(), false),
            ("device_revoked", service => service.OnDeviceRevoked(), false),
            ("disable_auto_sign", service => service.DisableAutoSign(), false),
        };
        foreach (var (name, clear, keepsAutoSign) in clears)
        {
            var gate = new ControlledReauthGate();
            var (dir, service, _) = CreateRaceFixture(gate);
            try
            {
                var identity = AuditTestSupport.Identity();
                var scope = new LocalGrantScope(
                    identity.DeviceUuid, ProcessIdentity + "|race", CaTestData.TargetUuid, "deploy", Fingerprint);
                await service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
                service.OnLocked();
                gate.Block = true;
                var reauth = service.ReauthenticateAsync(LocalGrantReauthPurposes.Unlock, TestContext.Current.CancellationToken);
                await gate.Entered.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
                clear(service);
                gate.Complete();
                await Assert.ThrowsAsync<CaLocalGrantException>(() => reauth);
                Assert.Equal(keepsAutoSign, service.AutoSignEnabled);
                Assert.True(service.RequiresReauth, name);
                Assert.Null(service.TryGetOrCreateAutoSignGrant(scope));
            }
            finally
            {
                service.Dispose();
                dir.Dispose();
            }
        }
    }

    [Fact]
    public async Task DisposeWhileHelloAwaitsPreventsStateOverride()
    {
        var gate = new ControlledReauthGate { Block = true };
        var (dir, service, _) = CreateRaceFixture(gate);
        try
        {
            var enable = service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
            await gate.Entered.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
            service.Dispose();
            gate.Complete();
            await Assert.ThrowsAsync<CaLocalGrantException>(() => enable);
            Assert.False(service.AutoSignEnabled);
            Assert.True(service.RequiresReauth);
        }
        finally
        {
            service.Dispose();
            dir.Dispose();
        }

        var reauthGate = new ControlledReauthGate();
        var (reauthDir, reauthService, _) = CreateRaceFixture(reauthGate);
        try
        {
            await reauthService.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
            reauthService.OnLocked();
            reauthGate.Block = true;
            var reauth = reauthService.ReauthenticateAsync(LocalGrantReauthPurposes.Unlock, TestContext.Current.CancellationToken);
            await reauthGate.Entered.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
            reauthService.Dispose();
            reauthGate.Complete();
            await Assert.ThrowsAsync<CaLocalGrantException>(() => reauth);
            Assert.True(reauthService.RequiresReauth);
        }
        finally
        {
            reauthService.Dispose();
            reauthDir.Dispose();
        }
    }

    [Fact]
    public async Task NewStoreNeverLoadsGrantsAcrossRestartAndSecretMaterialNeverLeaks()
    {
        using var fixture = ServiceFixture.Create();
        await fixture.Service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
        var grant = fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope())!;
        Assert.True(File.Exists(fixture.Store.FilePath));

        var manifest = JsonSerializer.Serialize(grant, CaJson.Options);
        Assert.DoesNotContain("OPENSSH PRIVATE KEY", manifest, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", manifest, StringComparison.Ordinal);
        Assert.DoesNotContain(fixture.Identity.DeviceToken, manifest, StringComparison.Ordinal);

        var path = fixture.Store.FilePath;
        Assert.False(CaFileScan.DirectoryContainsText(
            Path.GetDirectoryName(path)!, grant.GrantId));
        Assert.False(CaFileScan.DirectoryContainsText(
            Path.GetDirectoryName(path)!, ProcessIdentity));
        Assert.False(CaFileScan.DirectoryContainsText(
            Path.GetDirectoryName(path)!, fixture.Identity.DeviceToken));

        // Creating a fresh store for the same directory simulates a process restart: grants never load.
        using var restartedStore = new LocalGrantStore(Path.GetDirectoryName(path)!, new TestSecretProtector(), fixture.Time);
        Assert.Equal(0, restartedStore.Count);
        Assert.Null(restartedStore.TryGet(fixture.Scope()));
        Assert.False(File.Exists(path));
        Assert.False(CaFileScan.DirectoryContainsText(
            Path.GetDirectoryName(path)!, "PRIVATE KEY"));
    }

    [Fact]
    public async Task ProviderAttachesSignedGrantAndObservableOutcomeIsIssued()
    {
        using var harness = await ProviderHarness.CreateAsync(enableAutoSign: true);
        await harness.Provider.PrepareAsync(harness.Client, TestContext.Current.CancellationToken);

        Assert.Single(harness.Provider.PublicKeys);
        Assert.Null(harness.Provider.LastError);
        Assert.Equal(CaRunPhase.Issued, harness.Provider.Status.Phase);
        Assert.Equal(1, harness.Ca.CertificateRequestCount);

        var root = harness.RequestJson();
        Assert.Null(root["auto_sign"]);
        Assert.Null(root["Auto_Sign"]);
        var request = harness.DeserializeRequest();
        AuditSchema.ValidateCertificateRequest(request, CaJson.Options);
        var grant = request.LocalGrant;
        Assert.NotNull(grant);
        Assert.Equal(harness.DeviceUuid, grant!.DeviceUuid);
        Assert.Equal(harness.ExpectedProcessIdentity, grant.ProcessIdentity);
        Assert.Equal(CaTestData.TargetUuid, grant.TargetUuid);
        Assert.Equal("deploy", grant.Principal);
        Assert.Equal(request.PublicKeyFingerprintSha256, grant.PublicKeyFingerprintSha256);
        Assert.Equal(TimeSpan.FromMinutes(15), grant.ExpiresAt - grant.IssuedAt);
        Assert.Equal(harness.DeviceUuid, grant.SignatureKeyId);
        AuditSchema.ValidateLocalGrant(grant, CaJson.Options);

        var identity = harness.Store.LoadIdentity()!;
        using (var cert = identity.CreateClientCertificate())
        using (var publicKey = cert.GetECDsaPublicKey()!)
        {
            Assert.True(CaLocalGrantSigner.Verify(grant, publicKey));
        }

        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        var events = harness.Ca.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Contains(events, e => e.EventType == CaAuditEventTypes.RequestReceived);
        Assert.Contains(events, e => e.EventType == CaAuditEventTypes.CertificateIssued);
        Assert.DoesNotContain(events, e => e.EventType is CaAuditEventTypes.ApprovalGranted or CaAuditEventTypes.ApprovalDenied);
        var serialized = string.Join("\n",
            events.Select(e => JsonSerializer.Serialize(e, CaAuditJson.Options)));
        Assert.DoesNotContain("LOCAL_GRANT", serialized, StringComparison.Ordinal);
        Assert.DoesNotContain("AUTO_SIGN", serialized, StringComparison.Ordinal);
        Assert.DoesNotContain("\"Auto_Sign\"", serialized, StringComparison.Ordinal);
        Assert.DoesNotContain("\"Grant_ID\"", serialized, StringComparison.Ordinal);
        Assert.DoesNotContain("\"Approval_Method\"", serialized, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ProviderOmitsLocalGrantWhenAutoSignDisabledOrReauthRequired()
    {
        using (var disabled = await ProviderHarness.CreateAsync(enableAutoSign: false))
        {
            await disabled.Provider.PrepareAsync(disabled.Client, TestContext.Current.CancellationToken);
            var body = disabled.DeserializeRequest();
            Assert.Null(body.LocalGrant);
            Assert.Single(disabled.Provider.PublicKeys);
        }

        using (var locked = await ProviderHarness.CreateAsync(enableAutoSign: true))
        {
            locked.Grants.OnLocked();
            Assert.True(locked.Grants.RequiresReauth);
            await locked.Provider.PrepareAsync(locked.Client, TestContext.Current.CancellationToken);
            var body = locked.DeserializeRequest();
            Assert.Null(body.LocalGrant);
            Assert.Single(locked.Provider.PublicKeys);

            await locked.Grants.ReauthenticateAsync(LocalGrantReauthPurposes.Unlock, TestContext.Current.CancellationToken);
            locked.Provider.Broker.Destroy(Assert.Single(locked.Provider.PublicKeys).CipherId);
            await locked.Provider.PrepareAsync(locked.Client, TestContext.Current.CancellationToken);
            Assert.NotNull(locked.DeserializeRequest().LocalGrant);
        }
    }

    [Fact]
    public async Task CaAutoSignRejectPathFailsClosedWithProblemReasonAndNoCertificate()
    {
        using var harness = await ProviderHarness.CreateAsync(enableAutoSign: true);
        harness.Ca.CertificateRequestProblem = (HttpStatusCode.UnprocessableEntity, "LOCAL_GRANT_INVALID");

        await harness.Provider.PrepareAsync(harness.Client, TestContext.Current.CancellationToken);

        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(1, harness.Ca.CertificateRequestCount);
        Assert.Equal(CaRunPhase.Failed, harness.Provider.Status.Phase);
        Assert.Contains("LOCAL_GRANT_INVALID", harness.Provider.LastError ?? "");
        Assert.NotNull(harness.DeserializeRequest().LocalGrant);
        Assert.False(harness.Provider.EnrollmentRequired);
    }

    [Fact]
    public async Task CaForbiddenLocalGrantRejectionDoesNotInstallCertificate()
    {
        using var harness = await ProviderHarness.CreateAsync(enableAutoSign: true);
        harness.Ca.CertificateRequestProblem = (HttpStatusCode.Forbidden, "FORBIDDEN");

        await harness.Provider.PrepareAsync(harness.Client, TestContext.Current.CancellationToken);

        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(1, harness.Ca.CertificateRequestCount);
        Assert.NotNull(harness.Provider.LastError);
        Assert.NotNull(harness.DeserializeRequest().LocalGrant);
    }

    [Fact]
    public async Task LocalGrantTtlOneMinuteIsValidAndZeroOrTooLongIsRejected()
    {
        using var fixture = ServiceFixture.Create();
        await fixture.Service.EnableAutoSignAsync(confirmed: true, 1, TestContext.Current.CancellationToken);
        var grant = fixture.Service.TryGetOrCreateAutoSignGrant(fixture.Scope())!;
        Assert.Equal(TimeSpan.FromMinutes(1), grant.ExpiresAt - grant.IssuedAt);

        var request = new CaCertificateRequestBody
        {
            PublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterial",
            PublicKeyFingerprintSha256 = Fingerprint,
            TtlSeconds = 300,
            Principals = ["deploy"],
            Audit = CaTestData.Audit(),
            LocalGrant = grant,
        };
        Assert.Throws<CaValidationException>(() => CaLocalGrantRules.ValidateForRequest(
            grant with { ExpiresAt = grant.IssuedAt }, request));
        Assert.Throws<CaValidationException>(() => CaLocalGrantRules.ValidateForRequest(
            grant with { ExpiresAt = grant.IssuedAt.AddMinutes(1441) }, request));
        Assert.Throws<CaValidationException>(() => CaLocalGrantRules.ValidateForRequest(
            grant with { ExpiresAt = grant.IssuedAt.AddSeconds(30) }, request));
    }
    [Fact]
    public async Task ConcurrentClearAndGrantMutationNeverLeavesStaleGrantOrFile()
    {
        var clears = new (string Name, Action<LocalGrantService> Clear)[]
        {
            ("disable_auto_sign", service => service.DisableAutoSign()),
            ("revoke_all", service => service.RevokeAllGrants()),
            ("locked", service => service.OnLocked()),
            ("suspended", service => service.OnSuspended()),
            ("unlocked", service => service.OnUnlocked()),
            ("logged_out", service => service.OnLoggedOut()),
            ("device_revoked", service => service.OnDeviceRevoked()),
        };
        foreach (var (name, clear) in clears)
        {
            foreach (var autoSign in new[] { false, true })
            {
                using var dir = new CaTempDirectory();
                var time = new MutableTimeProvider();
                var identity = AuditTestSupport.Identity();
                var store = new LocalGrantStore(
                    Path.Combine(dir.Path, "grants"), new TestSecretProtector(), time);
                using var entered = new ManualResetEventSlim();
                using var release = new ManualResetEventSlim();
                var blockLoader = new int[1];
                using var service = new LocalGrantService(store, () =>
                {
                    if (Volatile.Read(ref blockLoader[0]) == 1)
                    {
                        entered.Set();
                        release.Wait(TimeSpan.FromSeconds(30));
                    }
                    return identity;
                }, new FixedReauthGate(), time);
                await service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
                var firstScope = new LocalGrantScope(
                    identity.DeviceUuid, ProcessIdentity + "|first", CaTestData.TargetUuid, "deploy", Fingerprint);
                var targetScope = new LocalGrantScope(
                    identity.DeviceUuid,
                    ProcessIdentity + "|" + name + "|" + autoSign,
                    CaTestData.TargetUuid,
                    "deploy",
                    Fingerprint);
                Assert.NotNull(autoSign
                    ? service.TryGetOrCreateAutoSignGrant(firstScope)
                    : service.CreateGrant(firstScope, time.GetUtcNow()));
                Assert.Equal(1, service.ActiveGrantCount);
                Assert.True(File.Exists(store.FilePath));

                Volatile.Write(ref blockLoader[0], 1);
                var mutation = Task.Run<CaLocalGrant?>(() => autoSign
                    ? service.TryGetOrCreateAutoSignGrant(targetScope)
                    : service.CreateGrant(targetScope, time.GetUtcNow()));
                Assert.True(entered.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken),
                    "mutation did not reach identity loader: " + name);
                var clearTask = Task.Run(() => clear(service), TestContext.Current.CancellationToken);
                var deadline = DateTime.UtcNow + TimeSpan.FromMilliseconds(250);
                while (store.Count != 0 && !clearTask.IsCompleted && DateTime.UtcNow < deadline)
                {
                    Thread.Sleep(5);
                }
                release.Set();
                var grant = await mutation;
                await clearTask;
                Assert.NotNull(grant);
                Assert.Equal(0, service.ActiveGrantCount);
                Assert.False(File.Exists(store.FilePath), name + " left local-grants.dat");
            }
        }
    }

    [Fact]
    public async Task ConcurrentDisposeAndGrantMutationNeverLeavesStaleGrantOrFile()
    {
        foreach (var autoSign in new[] { false, true })
        {
            using var dir = new CaTempDirectory();
            var time = new MutableTimeProvider();
            var identity = AuditTestSupport.Identity();
            var store = new LocalGrantStore(
                Path.Combine(dir.Path, "grants"), new TestSecretProtector(), time);
            using var entered = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            var blockLoader = new int[1];
            var service = new LocalGrantService(store, () =>
            {
                if (Volatile.Read(ref blockLoader[0]) == 1)
                {
                    entered.Set();
                    release.Wait(TimeSpan.FromSeconds(30));
                }
                return identity;
            }, new FixedReauthGate(), time);
            try
            {
                await service.EnableAutoSignAsync(confirmed: true, 15, TestContext.Current.CancellationToken);
                var scope = new LocalGrantScope(
                    identity.DeviceUuid,
                    ProcessIdentity + "|dispose|" + autoSign,
                    CaTestData.TargetUuid,
                    "deploy",
                    Fingerprint);
                Volatile.Write(ref blockLoader[0], 1);
                var mutation = Task.Run<CaLocalGrant?>(() => autoSign
                    ? service.TryGetOrCreateAutoSignGrant(scope)
                    : service.CreateGrant(scope, time.GetUtcNow()));
                Assert.True(entered.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken),
                    "mutation did not reach identity loader for dispose");
                var disposeTask = Task.Run(() => service.Dispose(), TestContext.Current.CancellationToken);
                var deadline = DateTime.UtcNow + TimeSpan.FromMilliseconds(250);
                while (!disposeTask.IsCompleted && DateTime.UtcNow < deadline)
                {
                    Thread.Sleep(5);
                }
                release.Set();
                var grant = await mutation;
                await disposeTask;
                Assert.NotNull(grant);
                Assert.Equal(0, service.ActiveGrantCount);
                Assert.False(File.Exists(store.FilePath));
                Assert.Throws<ObjectDisposedException>(() => service.CreateGrant(scope, time.GetUtcNow()));
            }
            finally
            {
                release.Set();
                service.Dispose();
            }
        }
    }
}
