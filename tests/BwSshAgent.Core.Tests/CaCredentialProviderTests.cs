using System.Security.Cryptography;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Tests;

public class CaCredentialProviderTests
{
    private sealed class Harness : IDisposable
    {
        private Harness(
            CaTempDirectory dir,
            FakeCaServer ca,
            DeviceIdentityStore store,
            CaCredentialProvider provider,
            MutableTimeProvider time,
            List<string> diagnostics)
        {
            Dir = dir;
            Ca = ca;
            Store = store;
            Provider = provider;
            Time = time;
            Diagnostics = diagnostics;
        }

        public CaTempDirectory Dir { get; }
        public FakeCaServer Ca { get; }
        public DeviceIdentityStore Store { get; }
        public CaCredentialProvider Provider { get; }
        public string DeviceUuid { get; private init; } = "";
        public MutableTimeProvider Time { get; }
        public List<string> Diagnostics { get; }
        public AgentClient AgentClient { get; } = new()
        {
            Pid = 100,
            Chain =
            [
                new ProcessNode(102, "ssh.exe", @"C:\Windows\System32\OpenSSH\ssh.exe", 3, "ssh.exe alice@prod-db-01"),
                new ProcessNode(101, "code.exe", @"C:\Program Files\Microsoft VS Code\code.exe", 2, "code"),
            ],
        };

        public static async Task<Harness> CreateAsync(
            ISecretProtector? protector = null,
            Func<IReadOnlyList<ProcessNode>, CaSshContext?>? resolver = null)
        {
            var dir = new CaTempDirectory();
            var ca = new FakeCaServer(dir.Path);
            var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), protector);
            using var enrollmentClient = ca.CreateClient();
            var identity = await new CaEnrollmentService(enrollmentClient, store)
                .EnrollAsync(CaTestData.Spec(), new CaEnrollmentToken(ca.EnrollmentToken, null, null), default);
            var time = new MutableTimeProvider();
            var diagnostics = new List<string>();
            var provider = new CaCredentialProvider(
                store,
                CaTestData.Profile(),
                CaTestData.Targets(),
                ca.ClientFactory(),
                resolver ?? (_ => CaTestData.DirectSsh()),
                time,
                diagnostics.Add);
            return new Harness(dir, ca, store, provider, time, diagnostics) { DeviceUuid = identity.DeviceUuid };
        }

        public void Dispose()
        {
            Provider.Dispose();
            Ca.Dispose();
            Dir.Dispose();
        }
    }

    [Fact]
    public async Task PrepareIssuesACertificateThatSignsAndVerifies()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        var entry = Assert.Single(harness.Provider.PublicKeys);
        Assert.EndsWith("-cert-v01@openssh.com", entry.KeyType);
        Assert.Equal(1, harness.Ca.CertificateRequestCount);
        Assert.Null(harness.Provider.LastError);

        var certificate = OpenSshCertificate.Parse($"{entry.KeyType} {entry.BlobBase64}");
        Assert.Equal(["deploy"], certificate.Principals); // MDM principal_map: alice -> deploy
        Assert.DoesNotContain(harness.DeviceUuid, certificate.KeyId);
        Assert.DoesNotContain(harness.DeviceUuid, entry.Name);
        Assert.DoesNotContain(harness.DeviceUuid, string.Join(',', certificate.Principals));
        Assert.DoesNotContain(harness.DeviceUuid, certificate.Comment ?? "");

        var data = RandomNumberGenerator.GetBytes(64);
        var signature = harness.Provider.Sign(entry.CipherId, data, 0);
        Assert.NotNull(signature);
        Assert.True(SshKeyUtil.Verify(certificate.KeyBlob, signature!, data));
        Assert.Equal(entry.CipherId, harness.Provider.FindPublicKey(entry.Blob)!.CipherId);
        Assert.All(harness.Diagnostics, message => Assert.DoesNotContain(harness.Ca.EnrollmentToken, message));
    }

    [Fact]
    public async Task CertificateRequestCarriesAuditFromAuthenticatedIdentityAndTargets()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        var body = JsonNode.Parse(
            harness.Ca.Requests.Single(r => r.Path == "/v1/certificates").Body)!;
        var audit = body["audit"]!;
        Assert.Equal(300, body["ttl_seconds"]!.GetValue<int>());
        Assert.Equal(["deploy"], body["principals"]!.AsArray().Select(p => p!.GetValue<string>()));
        Assert.Equal("DIRECT", audit["ConnectionMode"]!.GetValue<string>());
        Assert.Equal(CaTestData.SubjectUuid, audit["Subject_UUID"]!.GetValue<string>());
        Assert.Equal("alice@corp.example.com", audit["Subject_Account"]!.GetValue<string>());
        Assert.Equal("HUMAN", audit["Subject_Type"]!.GetValue<string>());
        Assert.Equal(harness.DeviceUuid, audit["Initiator_UUID"]!.GetValue<string>());
        Assert.Equal("win-alice-01", audit["Initiator_Hostname"]!.GetValue<string>());
        Assert.Equal("10.10.20.15", audit["Initiator_IP"]!.GetValue<string>());
        Assert.Equal("WINDOWS", audit["Initiator_Platform"]!.GetValue<string>());
        Assert.Equal(CaTestData.TargetUuid, audit["Target_UUID"]!.GetValue<string>());
        Assert.Equal("10.0.30.8", audit["Target_IP"]!.GetValue<string>());
        Assert.Equal("vscode", audit["App_Context"]!.GetValue<string>());
        Assert.Equal("PROCESS_TREE", audit["App_Context_Source"]!.GetValue<string>());
        Assert.Null(audit["TransportHop_UUID"]);
        Assert.Null(audit["Subject_Owner_UUID"]);
        Assert.DoesNotContain(harness.DeviceUuid, body["public_key"]!.GetValue<string>());
    }

    [Fact]
    public async Task TransportHopAuditComesFromTheTargetsFile()
    {
        using var harness = await Harness.CreateAsync(
            new TestSecretProtector(),
            _ => new CaSshContext("prod-db-01", "alice", 22, "jump.corp.example.com", "cmd", "PROCESS_TREE"));
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        var body = JsonNode.Parse(harness.Ca.Requests.Single(r => r.Path == "/v1/certificates").Body)!;
        var audit = body["audit"]!;
        Assert.Equal("VIA_TRANSPORT_HOP", audit["ConnectionMode"]!.GetValue<string>());
        Assert.Equal(CaTestData.HopUuid, audit["TransportHop_UUID"]!.GetValue<string>());
        Assert.Equal("bastion-a", audit["TransportHop_Hostname"]!.GetValue<string>());
        Assert.Equal("10.0.40.5", audit["TransportHop_IP"]!.GetValue<string>());
    }

    [Fact]
    public async Task SecondPrepareReusesTheValidCertificate()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        var first = Assert.Single(harness.Provider.PublicKeys);

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        var second = Assert.Single(harness.Provider.PublicKeys);
        Assert.Equal(first.BlobBase64, second.BlobBase64);
        Assert.Equal(1, harness.Ca.CertificateRequestCount);
    }

    [Fact]
    public async Task ConcurrentPrepareIssuesOnce()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        await Task.WhenAll(
            harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken),
            harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken),
            harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken));
        Assert.Single(harness.Provider.PublicKeys);
        Assert.Equal(1, harness.Ca.CertificateRequestCount);
    }

    [Fact]
    public async Task DeniedRequestInstallsNothingAndStopsPolling()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        harness.Ca.StatusSequence(CaRequestStatus.Denied);
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Contains(CaRequestStatus.Denied, harness.Provider.LastError);
        Assert.Equal(1, harness.Ca.CertificateRequestCount);
        Assert.Equal(1, harness.Ca.PollCount);
    }

    [Fact]
    public async Task ApprovedStatusContinuesPollingUntilIssued()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        harness.Ca.StatusSequence(CaRequestStatus.Pending, CaRequestStatus.Approved, CaRequestStatus.Issued);
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        Assert.Single(harness.Provider.PublicKeys);
        Assert.Equal(3, harness.Ca.PollCount);
    }

    [Fact]
    public async Task ExpiredCertificateAndLockedProviderReturnNoSignature()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        var entry = Assert.Single(harness.Provider.PublicKeys);
        var data = RandomNumberGenerator.GetBytes(16);

        harness.Time.Advance(TimeSpan.FromMinutes(10));
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Null(harness.Provider.Sign(entry.CipherId, data, 0));
        Assert.Equal(0, harness.Provider.ExpireDue());
    }

    [Fact]
    public async Task LockDestroysKeysAndUnlockAllowsReissue()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        var lockedEvents = 0;
        harness.Provider.LockedOrLoggedOut += () => lockedEvents++;
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        var entry = Assert.Single(harness.Provider.PublicKeys);

        harness.Provider.Lock();
        Assert.Equal(CredentialState.Locked, harness.Provider.State);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Null(harness.Provider.Sign(entry.CipherId, RandomNumberGenerator.GetBytes(8), 0));
        Assert.Equal(1, lockedEvents);

        harness.Provider.Unlock();
        Assert.Equal(CredentialState.Unlocked, harness.Provider.State);
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        Assert.Single(harness.Provider.PublicKeys);
        Assert.Equal(2, harness.Ca.CertificateRequestCount);
    }

    [Fact]
    public async Task UnlockClearsAStaleErrorFromBeforeTheLock()
    {
        using var harness = await Harness.CreateAsync(
            new TestSecretProtector(),
            _ => new CaSshContext("not-mapped", "alice", 22, null, "ssh", "PROCESS_TREE"));
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        Assert.Contains("not-mapped", harness.Provider.LastError);

        harness.Provider.Lock();
        harness.Provider.Unlock();

        Assert.Null(harness.Provider.LastError);
        Assert.Equal(CaRunPhase.Idle, harness.Provider.Status.Phase);
    }

    [Fact]
    public async Task UnknownTargetIssuesNothingAndReportsTheDestination()
    {
        using var harness = await Harness.CreateAsync(
            new TestSecretProtector(),
            _ => new CaSshContext("not-mapped", "alice", 22, null, "ssh", "PROCESS_TREE"));
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(0, harness.Ca.CertificateRequestCount);
        Assert.Contains("not-mapped", harness.Provider.LastError);
    }

    [Fact]
    public async Task UnauthorizedFailsClosedAndRequiresEnrollment()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        var lockedEvents = 0;
        harness.Provider.LockedOrLoggedOut += () => lockedEvents++;
        harness.Ca.ForceUnauthorized = true;
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        Assert.True(harness.Provider.EnrollmentRequired);
        Assert.Equal(CredentialState.LoggedOut, harness.Provider.State);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(1, lockedEvents);
        Assert.Equal(2, harness.Ca.Requests.Count); // enroll + certificate request
        Assert.Equal(0, harness.Ca.PollCount);
    }

    [Fact]
    public async Task ExpiredDeviceTokenAlsoRequiresEnrollment()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        harness.Time.Advance(TimeSpan.FromHours(9));
        Assert.True(harness.Provider.EnrollmentRequired);
        Assert.Equal(CredentialState.LoggedOut, harness.Provider.State);
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        Assert.Equal(0, harness.Ca.CertificateRequestCount);
    }

    [Fact]
    public async Task NoPrivateKeyOrDeviceTokenIsPersistedByTheProvider()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        var identity = harness.Store.LoadIdentity()!;
        // Let the fire-and-forget audit upload finish so it cannot delete inflight.json while the
        // test enumerates the store (the uploader removes the marker after a 202).
        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        var storeText = string.Join("\n",
            Directory.GetFiles(Path.Combine(harness.Dir.Path, "store"), "*", SearchOption.AllDirectories)
                .Select(File.ReadAllText));
        Assert.DoesNotContain(identity.DeviceToken, storeText, StringComparison.Ordinal);
        Assert.DoesNotContain("OPENSSH PRIVATE KEY", storeText, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", storeText, StringComparison.Ordinal);
        Assert.DoesNotContain(harness.DeviceUuid, storeText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PrepareWithoutSshInTheChainDoesNothing()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector(), _ => null);
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        Assert.Equal(0, harness.Ca.CertificateRequestCount);
        Assert.Empty(harness.Provider.PublicKeys);
    }

    [Fact]
    public async Task CancelledWaiterDoesNotLeaveACompletedIssuanceCached()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.CertificateRequestEntered = entered;
        harness.Ca.CertificateRequestGate = gate;

        using var cts = new CancellationTokenSource();
        var cancelled = Task.Run(() => harness.Provider.PrepareAsync(harness.AgentClient, cts.Token), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        cts.Cancel();
        gate.Set();
        await cancelled;

        // The shared issuance keeps running after its only waiter went away, and its continuation
        // removes the entry without Lock()/Clear().
        await WaitUntilAsync(() => harness.Provider.PublicKeys.Count == 1);
        await WaitUntilAsync(() => harness.Provider.InflightCount == 0);

        // Dropping the issued identity simulates expiry/cleanup. The next Prepare must issue again
        // without relying on Lock()/Clear() to drop the cached in-flight task; the continuation must
        // have removed its own entry.
        harness.Provider.Broker.Destroy(Assert.Single(harness.Provider.PublicKeys).CipherId);
        Assert.Empty(harness.Provider.PublicKeys);
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        Assert.Equal(2, harness.Ca.CertificateRequestCount);
        Assert.Single(harness.Provider.PublicKeys);
    }

    [Fact]
    public async Task LockWhileIssuanceIsInFlightNeverInstallsACertificate()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.CertificateRequestEntered = entered;
        harness.Ca.CertificateRequestGate = gate;

        var pending = Task.Run(() => harness.Provider.PrepareAsync(harness.AgentClient, default), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        harness.Provider.Lock();
        gate.Set();
        await pending;

        Assert.Equal(CredentialState.Locked, harness.Provider.State);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.NotEqual(CaRunPhase.Issued, harness.Provider.Status.Phase);
        Assert.Equal(0, harness.Provider.Broker.PendingKeyCount);

        harness.Provider.Unlock();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        Assert.Equal(2, harness.Ca.CertificateRequestCount);
        Assert.Single(harness.Provider.PublicKeys);
    }

    [Fact]
    public async Task RepeatedUnlockWhileAlreadyUnlockedKeepsTheInFlightIssuance()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.CertificateRequestEntered = entered;
        harness.Ca.CertificateRequestGate = gate;

        var pending = Task.Run(() => harness.Provider.PrepareAsync(harness.AgentClient, default), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        // A duplicate Unlock (for example a second toast action) is a no-op: it must not bump the key
        // generation or drop the in-flight issuance that the first Unlock already authorized.
        harness.Provider.Unlock();
        gate.Set();
        await pending;

        Assert.Single(harness.Provider.PublicKeys);
        Assert.Equal(1, harness.Ca.CertificateRequestCount);
        Assert.Equal(CredentialState.Unlocked, harness.Provider.State);
    }

    [Fact]
    public async Task ReloadWithoutAReadableIdentityReportsASpecificError()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        harness.Ca.StatusSequence(CaRequestStatus.Denied);
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        var stale = harness.Provider.LastError;
        Assert.NotNull(stale);

        File.Delete(harness.Store.IdentityPath);
        var loggedOut = 0;
        harness.Provider.LockedOrLoggedOut += () => Interlocked.Increment(ref loggedOut);
        Assert.False(await harness.Provider.ReloadIdentityAsync().WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));

        Assert.True(harness.Provider.EnrollmentRequired);
        Assert.Equal(CredentialState.LoggedOut, harness.Provider.State);
        Assert.NotNull(harness.Provider.LastError);
        Assert.NotEqual(stale, harness.Provider.LastError);
        // Losing the identity is a re-enrollment state, not a generic issuance failure, and the provider
        // is no longer usable: subscribers must hear about it even though no 401 was involved.
        Assert.Equal(CaRunPhase.EnrollmentRequired, harness.Provider.Status.Phase);
        Assert.Equal(harness.Provider.LastError, harness.Provider.Status.Message);
        Assert.Equal(1, Volatile.Read(ref loggedOut));
        Assert.True(
            harness.Provider.LastError.Contains("identity", StringComparison.OrdinalIgnoreCase) ||
            harness.Provider.LastError.Contains("身份", StringComparison.Ordinal),
            harness.Provider.LastError);
    }

    [Fact]
    public async Task FailedIssuanceReleasesThePendingBrokerKey()
    {
        using var harness = await Harness.CreateAsync(new TestSecretProtector());
        harness.Ca.StatusSequence(CaRequestStatus.Denied);

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(0, harness.Provider.Broker.PendingKeyCount);
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
            {
                throw new TimeoutException("Condition was not reached in time.");
            }
            await Task.Delay(20);
        }
    }
}
