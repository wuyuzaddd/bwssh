using System.Net;
using BwSshAgent.Core.Approval;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// S9 lifecycle audit: only real state transitions are recorded, every event validates against the
/// contract schema, and lock/expiry cleanup flush or drop local state without leaking secrets.
/// </summary>
public class CaAuditLifecycleTests
{
    private sealed class Harness : IDisposable
    {
        private Harness(
            CaTempDirectory dir,
            FakeCaServer ca,
            DeviceIdentityStore store,
            CaDeviceIdentity identity,
            MutableTimeProvider time,
            CaCredentialProvider provider,
            List<string> diagnostics)
        {
            Dir = dir;
            Ca = ca;
            Store = store;
            Identity = identity;
            Time = time;
            Provider = provider;
            Diagnostics = diagnostics;
        }

        public CaTempDirectory Dir { get; }
        public FakeCaServer Ca { get; }
        public DeviceIdentityStore Store { get; }
        public CaDeviceIdentity Identity { get; }
        public MutableTimeProvider Time { get; }
        public CaCredentialProvider Provider { get; }
        public List<string> Diagnostics { get; }
        public AgentClient AgentClient { get; } = new()
        {
            Pid = 100,
            Chain =
            [
                new ProcessNode(102, "ssh.exe", @"C:\Windows\System32\OpenSSH\ssh.exe", 3,
                    "ssh.exe alice@prod-db-01"),
                new ProcessNode(101, "code.exe", @"C:\Program Files\Microsoft VS Code\code.exe", 2, "code"),
            ],
        };

        public static async Task<Harness> CreateAsync()
        {
            var dir = new CaTempDirectory();
            var ca = new FakeCaServer(dir.Path);
            var store = new DeviceIdentityStore(Path.Combine(dir.Path, "store"), new TestSecretProtector());
            var identity = await AuditTestSupport.EnrollAsync(ca, store);
            var time = new MutableTimeProvider();
            var diagnostics = new List<string>();
            var provider = new CaCredentialProvider(
                store,
                CaTestData.Profile(),
                CaTestData.Targets(),
                ca.ClientFactory(),
                contextResolver: _ => CaTestData.DirectSsh(),
                timeProvider: time,
                diagnostics: diagnostics.Add,
                pollTimeout: TimeSpan.FromSeconds(10),
                auditPlainText: true);
            return new Harness(dir, ca, store, identity, time, provider, diagnostics);
        }

        public async Task FlushAsync()
        {
            await Provider.FlushAuditAsync(TimeSpan.FromSeconds(10));
        }

        public IReadOnlyList<CaAuditEvent> Buffered() =>
            Provider.AuditOutbox?.Peek(CaAuditUploader.MaxBatchEvents) ?? [];

        /// <summary>Reopens the on-disk outbox after the provider disposed its pipeline.</summary>
        public IReadOnlyList<CaAuditEvent> BufferedFromDisk()
        {
            using var outbox = new CaAuditOutbox(new CaAuditOutboxOptions
            {
                Directory = Path.Combine(Store.DirectoryPath, "audit-outbox"),
                PlainText = true,
                Time = Time,
            });
            return outbox.Peek(CaAuditUploader.MaxBatchEvents);
        }

        public void Dispose()
        {
            Provider.Dispose();
            Ca.Dispose();
            Dir.Dispose();
        }
    }

    [Fact]
    public async Task IssuanceRecordsRequestAndCertificateEventsAndUploadsSignedBatches()
    {
        using var harness = await Harness.CreateAsync();

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        var events = harness.Ca.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Equal(
            [CaAuditEventTypes.RequestReceived, CaAuditEventTypes.CertificateIssued],
            events.Select(e => e.EventType));
        Assert.True(harness.Ca.AuditSignatureValid);
        Assert.NotEmpty(harness.Ca.AuditBatches);
        Assert.Equal(0, harness.Provider.AuditOutbox!.Stats().Pending);

        foreach (var e in harness.Ca.AuditBatches.SelectMany(b => b.Events))
        {
            Assert.Equal("DIRECT", e.ConnectionMode);
            Assert.Null(e.TransportHopUuid);
            Assert.Null(e.TransportHopHostname);
            Assert.Null(e.TransportHopIp);
            Assert.Equal("CLI", e.RequestOrigin);
            Assert.Equal(["deploy"], e.Principals);
            Assert.InRange(e.TtlSeconds, CaAuditEventRules.MinTtlSeconds, CaAuditEventRules.MaxTtlSeconds);
            AuditSchema.ValidateEvent(e);
        }
        foreach (var batch in harness.Ca.AuditBatches)
        {
            AuditSchema.ValidateBatch(batch);
        }
    }

    [Fact]
    public async Task LockInThePublishWindowDestroysTheCertificateWithoutIssuedAuditOrStatus()
    {
        using var harness = await Harness.CreateAsync();
        var locked = false;
        harness.Provider.BeforePublish = () =>
        {
            // Simulates Lock() landing after Install/validation but before the audit/status publish.
            locked = true;
            harness.Provider.Lock();
        };

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        Assert.True(locked);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(0, harness.Provider.Broker.PendingKeyCount);
        Assert.NotEqual(CaRunPhase.Issued, harness.Provider.Status.Phase);
        Assert.Null(harness.Provider.LastError);
        var events = harness.Ca.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.DoesNotContain(events, e => e.EventType == CaAuditEventTypes.CertificateIssued);
        Assert.Contains(events, e => e.EventType == CaAuditEventTypes.RequestReceived);
        var cancelled = Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestCancelled);
        Assert.Contains("lock", cancelled.DecisionReason, StringComparison.OrdinalIgnoreCase);
        AuditSchema.ValidateEvent(cancelled);
    }

    [Fact]
    public async Task LockDuringTheApprovalPollRecordsExactlyOneCancellation()
    {
        using var harness = await Harness.CreateAsync();
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.PollEntered = entered;
        harness.Ca.PollGate = gate;
        // The first poll stays PENDING, so this exercises the long poll-abort path (not the publish
        // window): Lock() disposes the client while the approval request is still waiting.
        harness.Ca.StatusSequence(CaRequestStatus.Pending);

        var pending = Task.Run(() => harness.Provider.PrepareAsync(harness.AgentClient, default), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        harness.Provider.Lock();
        gate.Set();
        await pending;
        await harness.FlushAsync();

        var events = harness.Ca.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestReceived);
        var cancelled = Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestCancelled);
        Assert.Contains("lock", cancelled.DecisionReason, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(events, e =>
            e.EventType is CaAuditEventTypes.CertificateIssued or CaAuditEventTypes.IssuanceFailed
                or CaAuditEventTypes.RequestExpired);
        AuditSchema.ValidateEvent(cancelled);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(CredentialState.Locked, harness.Provider.State);
    }

    [Fact]
    public async Task ReloadIdentityWaitsForAnInFlightAuditFlushBeforeDisposingTheOldPipeline()
    {
        using var harness = await Harness.CreateAsync();
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(7));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        var reload = harness.Provider.ReloadIdentityAsync();
        // The old pipeline must stay alive until its blocked uploader returns; otherwise a late
        // ClearBatch() could delete a marker written by the new pipeline.
        await Task.Delay(500, TestContext.Current.CancellationToken);
        Assert.False(reload.IsCompleted);

        gate.Set();
        Assert.True(await reload.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        Assert.NotNull(await flush);

        Assert.Single(harness.Ca.AuditBatches);
        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Single(harness.Ca.AuditBatches);
    }

    [Fact]
    public async Task ReloadBeforeAnAcknowledgedRequestIsRegisteredStillRecordsReceivedAndCancellation()
    {
        using var harness = await Harness.CreateAsync();
        harness.Provider.BeforeRegisterActive = () =>
            Assert.True(harness.Provider.ReloadIdentityAsync().GetAwaiter().GetResult());

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        var events = harness.Ca.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestReceived);
        var cancelled = Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestCancelled);
        Assert.Contains("reload", cancelled.DecisionReason, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(events, e => e.EventType == CaAuditEventTypes.CertificateIssued);
        Assert.Equal(0, harness.Provider.ActiveRequestCount);
        AuditSchema.ValidateEvent(cancelled);
    }

    [Fact]
    public async Task ReloadInThePublishWindowClosesTheRequestExactlyOnce()
    {
        using var harness = await Harness.CreateAsync();
        harness.Provider.BeforePublish = () =>
            Assert.True(harness.Provider.ReloadIdentityAsync().GetAwaiter().GetResult());

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        var events = harness.Ca.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestReceived);
        var cancelled = Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestCancelled);
        Assert.Contains("reload", cancelled.DecisionReason, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(events, e => e.EventType == CaAuditEventTypes.CertificateIssued);
        Assert.Equal(0, harness.Provider.ActiveRequestCount);
        AuditSchema.ValidateEvent(cancelled);
    }

    [Fact]
    public async Task ReloadAfterTerminalizationDoesNotDuplicateTheTerminalEvent()
    {
        using var harness = await Harness.CreateAsync();

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();
        var before = harness.Ca.AuditBatches.SelectMany(b => b.Events).Count();
        Assert.Equal(0, harness.Provider.ActiveRequestCount);

        Assert.True(await harness.Provider.ReloadIdentityAsync().WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        await harness.FlushAsync();

        Assert.Equal(before, harness.Ca.AuditBatches.SelectMany(b => b.Events).Count());
        Assert.Equal(0, harness.Provider.ActiveRequestCount);
    }

    [Fact]
    public async Task ReloadDoesNotCreateTheNextPipelineUntilTheOldUploadDrains()
    {
        using var harness = await Harness.CreateAsync();
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(9));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        var generations = harness.Provider.AuditPipelineGenerations;

        var reload = harness.Provider.ReloadIdentityAsync();
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(reload.IsCompleted);
        Assert.Equal(generations, harness.Provider.AuditPipelineGenerations);

        gate.Set();
        Assert.NotNull(await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        Assert.True(await reload.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        Assert.Equal(generations + 1, harness.Provider.AuditPipelineGenerations);
        Assert.Equal(0, harness.Provider.ActiveRequestCount);
    }

    [Fact]
    public async Task ReloadDrainTimeoutKeepsTheOldPipelineAndItsIssuedCertificate()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();
        var issued = Assert.Single(harness.Provider.PublicKeys);

        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(21));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        var generations = harness.Provider.AuditPipelineGenerations;
        var oldOutbox = harness.Provider.AuditOutbox;
        var requests = harness.Ca.CertificateRequestCount;
        harness.Provider.ReloadDrainTimeout = TimeSpan.FromMilliseconds(200);

        var reloaded = await harness.Provider.ReloadIdentityAsync().WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        // The old uploader is still blocked, so the reload must fail instead of swapping in a new
        // pipeline that would resume the old inflight marker with the new device key.
        Assert.False(reloaded);
        Assert.Equal(generations, harness.Provider.AuditPipelineGenerations);
        Assert.Same(oldOutbox, harness.Provider.AuditOutbox);
        Assert.Equal(requests, harness.Ca.CertificateRequestCount);
        Assert.Equal(issued.BlobBase64, Assert.Single(harness.Provider.PublicKeys).BlobBase64);
        Assert.Equal(CredentialState.Unlocked, harness.Provider.State);
        Assert.NotNull(harness.Provider.LastError);
        Assert.True(
            harness.Provider.LastError.Contains("audit", StringComparison.OrdinalIgnoreCase) ||
            harness.Provider.LastError.Contains("审计", StringComparison.Ordinal),
            harness.Provider.LastError);

        // The retained identity and certificate are reused, never re-signed under a different key.
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        Assert.Equal(requests, harness.Ca.CertificateRequestCount);
        Assert.Equal(issued.BlobBase64, Assert.Single(harness.Provider.PublicKeys).BlobBase64);

        gate.Set();
        await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task A401FromTheRetainedPipelineAfterATimedOutReloadStillRequiresReenrollment()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(22));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        harness.Provider.ReloadDrainTimeout = TimeSpan.FromMilliseconds(200);
        Assert.False(await harness.Provider.ReloadIdentityAsync().WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        var loggedOut = 0;
        harness.Provider.LockedOrLoggedOut += () => Interlocked.Increment(ref loggedOut);
        harness.Ca.AuditProblem = (HttpStatusCode.Unauthorized, "UNAUTHENTICATED");
        gate.Set();
        await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        // A timed-out reload keeps the old identity *and* its pipeline. A genuine 401 from that
        // retained pipeline is still about the current device token, so it must force re-enrollment.
        Assert.True(harness.Provider.EnrollmentRequired);
        Assert.Equal(CredentialState.LoggedOut, harness.Provider.State);
        Assert.Equal(1, Volatile.Read(ref loggedOut));
        Assert.Empty(harness.Provider.PublicKeys);
    }

    [Fact]
    public async Task A401FromThePipelineRetainedAcrossLockUnlockStillRequiresReenrollment()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(24));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        // A manual lock/unlock is a signing-key generation boundary, not an identity change. The
        // pipeline created before it still represents the same device token.
        harness.Provider.Lock();
        harness.Provider.Unlock();

        var loggedOut = 0;
        harness.Provider.LockedOrLoggedOut += () => Interlocked.Increment(ref loggedOut);
        harness.Ca.AuditProblem = (HttpStatusCode.Unauthorized, "UNAUTHENTICATED");
        gate.Set();
        await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        Assert.True(harness.Provider.EnrollmentRequired);
        Assert.Equal(CredentialState.LoggedOut, harness.Provider.State);
        Assert.Equal(1, Volatile.Read(ref loggedOut));
    }

    [Fact]
    public async Task Audit401DuringTheReloadDrainDoesNotLeaveTheNewIdentityShowingEnrollmentRequired()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(26));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        // The 401 is delivered while the reload is draining the *old* pipeline, so it belongs to the
        // identity that is about to be replaced by the successful swap.
        harness.Ca.AuditProblem = (HttpStatusCode.Unauthorized, "UNAUTHENTICATED");

        var unlocked = 0;
        harness.Provider.Unlocked += () => Interlocked.Increment(ref unlocked);

        var reload = harness.Provider.ReloadIdentityAsync();
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(reload.IsCompleted);

        gate.Set();
        Assert.True(await reload.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        // The successful reload installs a current identity generation, so the drain-time 401 must not
        // survive as a stale error or as an "enrollment required" UI phase.
        Assert.False(harness.Provider.EnrollmentRequired);
        Assert.Equal(CredentialState.Unlocked, harness.Provider.State);
        Assert.Null(harness.Provider.LastError);
        Assert.Equal(CaRunPhase.Idle, harness.Provider.Status.Phase);
        Assert.Equal(1, Volatile.Read(ref unlocked));
    }

    [Fact]
    public async Task LockAndAnAudit401DuringTheReloadDrainLeaveTheNewIdentityWithoutEnrollmentRequired()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(28));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        harness.Ca.AuditProblem = (HttpStatusCode.Unauthorized, "UNAUTHENTICATED");

        var reload = harness.Provider.ReloadIdentityAsync();
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(reload.IsCompleted);

        // A manual lock races the drain, and the blocked upload then fails with a 401 that belongs to
        // the identity the reload is about to replace.
        harness.Provider.Lock();
        gate.Set();
        Assert.True(await reload.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        // The swap installed the fresh identity. The lock must survive, but the superseded 401 must
        // not: a valid identity must never be reported as "re-enrollment required", not even while the
        // provider stays locked, and the dropped publish must stay visible in diagnostics.
        Assert.Equal(CredentialState.Locked, harness.Provider.State);
        Assert.False(harness.Provider.EnrollmentRequired);
        Assert.NotEqual(CaRunPhase.EnrollmentRequired, harness.Provider.Status.Phase);
        Assert.Null(harness.Provider.LastError);
        Assert.Contains(harness.Diagnostics,
            m => m.Contains("superseded", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task DrainDeadlineSucceedsWhenEveryFlushHasAlreadyCompleted()
    {
        // The deadline has already passed, but a completed flush is not a timeout: reload must be
        // allowed to swap the pipeline once every task it waited for has finished.
        Assert.True(await CaCredentialProvider.WaitForInFlightFlushesAsync(
            null, [Task.CompletedTask], TimeSpan.Zero));
    }

    [Fact]
    public async Task DrainDeadlineFailsWhileAFlushTaskIsStillRunning()
    {
        var pending = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Assert.False(await CaCredentialProvider.WaitForInFlightFlushesAsync(
            null, [pending.Task], TimeSpan.Zero));
        pending.SetResult();
        await pending.Task;
    }

    [Fact]
    public async Task UnlockedSubscriberCanFlushAuditDuringReload()
    {
        using var harness = await Harness.CreateAsync();
        Task<CaAuditUploadResult?>? flush = null;
        harness.Provider.Unlocked += () =>
        {
            harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(23));
            flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10));
        };

        Assert.True(await harness.Provider.ReloadIdentityAsync().WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        Assert.NotNull(flush);

        // _reloading must already be false when Unlocked runs; otherwise the subscriber's flush is
        // silently dropped (a completed null result) as if the new pipeline were still being installed.
        Assert.NotNull(await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AuditUnavailableReloadClearsTheIdentityItLoadedBeforeDiscardingIt()
    {
        using var harness = await Harness.CreateAsync();
        Assert.NotEmpty(harness.Identity.Pfx);
        CaDeviceIdentity? loaded = null;
        harness.Provider.AuditFactoryForTest = identity =>
        {
            loaded = identity;
            return null;
        };

        Assert.False(await harness.Provider.ReloadIdentityAsync().WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));

        // The reloaded copy is discarded because no pipeline could be created; its mTLS private key
        // must not stay in memory now that no live identity references it.
        Assert.NotNull(loaded);
        Assert.Equal(harness.Identity.DeviceUuid, loaded.DeviceUuid);
        Assert.True(loaded.Pfx.All(b => b == 0));
    }

    [Fact]
    public async Task ReloadFailsWhenTheAuditPipelineCannotBeCreated()
    {
        using var harness = await Harness.CreateAsync();
        var generations = harness.Provider.AuditPipelineGenerations;
        var oldOutbox = harness.Provider.AuditOutbox;
        harness.Provider.AuditFactoryForTest = _ => null;

        Assert.False(await harness.Provider.ReloadIdentityAsync().WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));

        // Fail closed at reload time instead of pretending the reload succeeded and letting every
        // later Prepare abort with an audit-unavailable error.
        Assert.Equal(generations, harness.Provider.AuditPipelineGenerations);
        Assert.Same(oldOutbox, harness.Provider.AuditOutbox);
        Assert.NotNull(harness.Provider.LastError);
        Assert.True(
            harness.Provider.LastError.Contains("audit", StringComparison.OrdinalIgnoreCase) ||
            harness.Provider.LastError.Contains("审计", StringComparison.Ordinal),
            harness.Provider.LastError);
        Assert.Equal(CredentialState.Unlocked, harness.Provider.State);
    }

    [Fact]
    public async Task AuditUnavailableReloadReportsItsOwnErrorAfterARacingLockUnlock()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(27));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        var reload = harness.Provider.ReloadIdentityAsync();
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(reload.IsCompleted);

        // Lock/unlock while the reload drains bumps the signing generation and clears the error text.
        // The reload abort is still the event the user must see, not a stale "nothing is wrong".
        harness.Provider.Lock();
        harness.Provider.Unlock();
        Assert.Null(harness.Provider.LastError);
        harness.Provider.AuditFactoryForTest = _ => null;

        gate.Set();
        Assert.False(await reload.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        Assert.NotNull(harness.Provider.LastError);
        Assert.True(
            harness.Provider.LastError.Contains("audit", StringComparison.OrdinalIgnoreCase) ||
            harness.Provider.LastError.Contains("审计", StringComparison.Ordinal),
            harness.Provider.LastError);
        Assert.Equal(CaRunPhase.Failed, harness.Provider.Status.Phase);
    }

    [Fact]
    public async Task AuditUnavailableReloadAfterADrainTime401RequiresReenrollment()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(30));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        // The 401 lands while the reload drains, so it invalidates the identity that the reload can no
        // longer replace once the audit pipeline turns out to be unavailable.
        harness.Ca.AuditProblem = (HttpStatusCode.Unauthorized, "UNAUTHENTICATED");
        var reload = harness.Provider.ReloadIdentityAsync();
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(reload.IsCompleted);
        harness.Provider.AuditFactoryForTest = _ => null;

        var loggedOut = 0;
        harness.Provider.LockedOrLoggedOut += () => Interlocked.Increment(ref loggedOut);

        gate.Set();
        Assert.False(await reload.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        // The invalidated identity cannot be kept usable: the reload failure must say so in both the
        // status and the message instead of repeating the generic "try again later" copy.
        var error = harness.Provider.LastError;
        Assert.NotNull(error);
        Assert.True(harness.Provider.EnrollmentRequired);
        Assert.Equal(CredentialState.LoggedOut, harness.Provider.State);
        Assert.Equal(CaRunPhase.EnrollmentRequired, harness.Provider.Status.Phase);
        Assert.Equal(error, harness.Provider.Status.Message);
        Assert.True(
            error.Contains("re-enrollment is required", StringComparison.OrdinalIgnoreCase) ||
            error.Contains("重新注册", StringComparison.Ordinal),
            error);
        Assert.DoesNotContain("was kept", error, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("保留当前身份", error, StringComparison.Ordinal);

        // The dropped drain-time 401 never published, so the reload failure is the one notification
        // that tells subscribers the provider is no longer usable.
        Assert.Equal(1, Volatile.Read(ref loggedOut));
    }

    [Fact]
    public async Task FailedReloadWithAnExpiredDeviceTokenReportsReenrollmentInsteadOfKeepingTheIdentity()
    {
        using var harness = await Harness.CreateAsync();
        var loggedOut = 0;
        harness.Provider.LockedOrLoggedOut += () => Interlocked.Increment(ref loggedOut);

        // The token expires without a CA rejection: nothing has invalidated the identity generation,
        // but it can no longer be used. A failed reload must not claim that identity was kept.
        harness.Time.Advance(TimeSpan.FromHours(9));
        harness.Provider.AuditFactoryForTest = _ => null;

        Assert.False(await harness.Provider.ReloadIdentityAsync()
            .WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));

        var error = harness.Provider.LastError;
        Assert.NotNull(error);
        Assert.True(harness.Provider.EnrollmentRequired);
        Assert.Equal(CredentialState.LoggedOut, harness.Provider.State);
        Assert.Equal(CaRunPhase.EnrollmentRequired, harness.Provider.Status.Phase);
        Assert.Equal(error, harness.Provider.Status.Message);
        Assert.True(
            error.Contains("expired", StringComparison.OrdinalIgnoreCase) ||
            error.Contains("过期", StringComparison.Ordinal),
            error);
        Assert.DoesNotContain("was kept", error, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("保留当前身份", error, StringComparison.Ordinal);

        // A token that expired on its own has not published a rejection yet: this reload failure is
        // the one notification that tells subscribers the provider is no longer usable.
        Assert.Equal(1, Volatile.Read(ref loggedOut));
    }

    [Fact]
    public async Task TimedOutReloadAfterAPublished401StillRequiresReenrollment()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        var loggedOut = 0;
        harness.Provider.LockedOrLoggedOut += () => Interlocked.Increment(ref loggedOut);

        // A 401 from the current pipeline invalidates the identity and publishes the rejection before
        // the reload even starts.
        harness.Ca.AuditProblem = (HttpStatusCode.Unauthorized, "UNAUTHENTICATED");
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(31));
        await harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        harness.Ca.AuditProblem = null;
        Assert.True(harness.Provider.EnrollmentRequired);

        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox.Append(AuditTestSupport.Event(32));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        harness.Provider.ReloadDrainTimeout = TimeSpan.FromMilliseconds(200);
        Assert.False(await harness.Provider.ReloadIdentityAsync().WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        // The reload keeps the old pipeline because it could not drain, but the identity it would have
        // kept was already invalidated: the failure must not claim a usable identity was kept.
        var error = harness.Provider.LastError;
        Assert.NotNull(error);
        Assert.Equal(CaRunPhase.EnrollmentRequired, harness.Provider.Status.Phase);
        Assert.Equal(error, harness.Provider.Status.Message);
        Assert.True(
            error.Contains("re-enrollment is required", StringComparison.OrdinalIgnoreCase) ||
            error.Contains("重新注册", StringComparison.Ordinal),
            error);
        Assert.DoesNotContain("was kept", error, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("保留当前身份", error, StringComparison.Ordinal);

        // The published 401 already notified subscribers; the failed reload must not repeat it.
        Assert.Equal(1, Volatile.Read(ref loggedOut));

        gate.Set();
        await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task AnIssuance401ForAStaleEpochIsReportedAsASupersededRejection()
    {
        using var harness = await Harness.CreateAsync();
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.CertificateRequestEntered = entered;
        harness.Ca.CertificateRequestGate = gate;
        var pending = Task.Run(() =>
            harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        // Lock() bumps the epoch while the request is in flight, so the 401 that follows belongs to a
        // request the provider already reset: it must stay traceable but never publish re-enrollment.
        harness.Ca.CertificateRequestProblem = (HttpStatusCode.Unauthorized, "UNAUTHENTICATED");
        harness.Provider.Lock();
        gate.Set();
        await pending;

        Assert.Contains(harness.Diagnostics,
            m => m.Contains("superseded", StringComparison.OrdinalIgnoreCase));
        Assert.False(harness.Provider.EnrollmentRequired);
    }

    [Fact]
    public async Task AnAudit401ForAReplacedIdentityIsReportedAsASupersededRejection()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Ca.AuditProblem = (HttpStatusCode.Unauthorized, "UNAUTHENTICATED");

        // First 401: invalidates the identity generation and publishes the rejection.
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(33));
        var first = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        gate.Set();
        await first.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
        Assert.True(harness.Provider.EnrollmentRequired);

        // Second 401 comes from the same, now superseded pipeline: it belongs to an identity generation
        // that was already replaced, so it is only recorded as a dropped rejection.
        using var secondEntered = new ManualResetEventSlim();
        using var secondGate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = secondEntered;
        harness.Ca.AuditRequestGate = secondGate;
        harness.Provider.AuditOutbox.Append(AuditTestSupport.Event(34));
        var second = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(secondEntered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        secondGate.Set();
        await second.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        Assert.Contains(harness.Diagnostics,
            m => m.Contains("superseded", StringComparison.OrdinalIgnoreCase) &&
                 m.Contains("replaced", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task PrepareAbortsWhenTheAuditRecorderCannotWriteRequestReceived()
    {
        using var harness = await Harness.CreateAsync();
        harness.Provider.AuditOutbox!.Dispose();

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);

        Assert.Equal(1, harness.Ca.CertificateRequestCount);
        Assert.Equal(0, harness.Ca.PollCount);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Equal(0, harness.Provider.ActiveRequestCount);
        Assert.Equal(0, harness.Provider.Broker.PendingKeyCount);
        Assert.Equal(CaRunPhase.Failed, harness.Provider.Status.Phase);
        Assert.Contains("audit", harness.Provider.LastError, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AFailingCancellationEventFactoryIsContainedWhileHoldingTheProviderGate()
    {
        using var harness = await Harness.CreateAsync();
        harness.Provider.ActiveRequestCancelFactoryForTest =
            _ => throw new InvalidOperationException("cancel factory failed");
        harness.Provider.BeforePublish = () =>
            Assert.True(harness.Provider.ReloadIdentityAsync().GetAwaiter().GetResult());

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        Assert.Equal(0, harness.Provider.ActiveRequestCount);
        Assert.Empty(harness.Provider.PublicKeys);
        Assert.NotEqual(CredentialState.LoggedOut, harness.Provider.State);
        Assert.Contains(harness.Diagnostics,
            m => m.Contains("Audit event was not recorded", StringComparison.Ordinal));
    }

    [Fact]
    public async Task UnlockDuringTheReloadFlushWaitDoesNotEmitASecondUnlockedEvent()
    {
        using var harness = await Harness.CreateAsync();
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        var unlocked = 0;
        harness.Provider.Unlocked += () => Interlocked.Increment(ref unlocked);
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(11));

        harness.Provider.Lock();
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        var reload = harness.Provider.ReloadIdentityAsync();
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(reload.IsCompleted);

        // Unlock lands while reload is waiting on the old upload. Reload must observe the new lock
        // generation and not emit a second Unlocked event after it completes.
        harness.Provider.Unlock();
        gate.Set();
        Assert.True(await reload.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));

        Assert.Equal(1, Volatile.Read(ref unlocked));
        Assert.Equal(CredentialState.Unlocked, harness.Provider.State);
    }

    [Fact]
    public async Task LockUnlockAndAnAudit401DuringTheReloadDrainEmitUnlockedExactlyOnce()
    {
        using var harness = await Harness.CreateAsync();
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Ca.AuditProblem = (HttpStatusCode.Unauthorized, "UNAUTHENTICATED");
        var unlocked = 0;
        harness.Provider.Unlocked += () => Interlocked.Increment(ref unlocked);
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(29));

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        var reload = harness.Provider.ReloadIdentityAsync();
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(reload.IsCompleted);

        // The manual lock/unlock cycle already told the user the provider is unlocked. The 401 that
        // lands afterwards must not turn that epoch change into a second Unlocked notification.
        harness.Provider.Lock();
        harness.Provider.Unlock();
        Assert.Equal(1, Volatile.Read(ref unlocked));

        gate.Set();
        Assert.True(await reload.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        await flush.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        Assert.Equal(1, Volatile.Read(ref unlocked));
        Assert.Equal(CredentialState.Unlocked, harness.Provider.State);
        Assert.False(harness.Provider.EnrollmentRequired);
        Assert.Null(harness.Provider.LastError);
        Assert.Equal(CaRunPhase.Idle, harness.Provider.Status.Phase);
    }

    [Fact]
    public async Task ReloadDuringTheApprovalPollRecordsExactlyOneCancellation()
    {
        using var harness = await Harness.CreateAsync();
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.PollEntered = entered;
        harness.Ca.PollGate = gate;
        harness.Ca.StatusSequence(CaRequestStatus.Pending);

        var pending = Task.Run(() => harness.Provider.PrepareAsync(harness.AgentClient, default), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        Assert.True(await harness.Provider.ReloadIdentityAsync().WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));

        gate.Set();
        await pending;
        await harness.FlushAsync();

        var events = harness.Ca.AuditBatches.SelectMany(b => b.Events).ToList();
        Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestReceived);
        var cancelled = Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestCancelled);
        Assert.Contains("reload", cancelled.DecisionReason, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(events, e =>
            e.EventType is CaAuditEventTypes.CertificateIssued or CaAuditEventTypes.IssuanceFailed
                or CaAuditEventTypes.RequestExpired);
        AuditSchema.ValidateEvent(cancelled);
        Assert.Empty(harness.Provider.PublicKeys);
    }

    [Fact]
    public async Task LockDuringTheReloadFlushWaitKeepsTheProviderLocked()
    {
        using var harness = await Harness.CreateAsync();
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        harness.Ca.AuditRequestEntered = entered;
        harness.Ca.AuditRequestGate = gate;
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(8));
        var unlocked = 0;
        harness.Provider.Unlocked += () => Interlocked.Increment(ref unlocked);

        var flush = harness.Provider.FlushAuditAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        var reload = harness.Provider.ReloadIdentityAsync();
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(reload.IsCompleted);

        // Lock() lands while reload is waiting on the old upload. Reload must not roll the lock back or
        // fire Unlocked after it completes.
        harness.Provider.Lock();
        gate.Set();
        Assert.True(await reload.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
        await flush;

        Assert.Equal(CredentialState.Locked, harness.Provider.State);
        Assert.Equal(0, Volatile.Read(ref unlocked));
    }

    [Fact]
    public async Task DisposeDuringTheApprovalPollRecordsExactlyOneShutdownCancellation()
    {
        using var harness = await Harness.CreateAsync();
        using var entered = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        using var auditEntered = new ManualResetEventSlim();
        using var auditGate = new ManualResetEventSlim();
        harness.Ca.PollEntered = entered;
        harness.Ca.PollGate = gate;
        harness.Ca.AuditRequestEntered = auditEntered;
        harness.Ca.AuditRequestGate = auditGate;
        harness.Ca.StatusSequence(CaRequestStatus.Pending);

        var pending = Task.Run(() => harness.Provider.PrepareAsync(harness.AgentClient, default), TestContext.Current.CancellationToken);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        // Keep the request_received upload in flight so the local outbox still holds it while Dispose
        // records the shutdown cancellation.
        Assert.True(auditEntered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        // Dispose must close the acknowledged request on the still-valid pipeline; the background poll
        // abort runs only after the signer/outbox are gone and must not be the mechanism that records it.
        harness.Provider.Dispose();

        auditGate.Set();
        gate.Set();
        await pending;

        var events = harness.BufferedFromDisk();
        Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestReceived);
        var cancelled = Assert.Single(events, e => e.EventType == CaAuditEventTypes.RequestCancelled);
        Assert.Contains("shutdown", cancelled.DecisionReason, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(events, e =>
            e.EventType is CaAuditEventTypes.CertificateIssued or CaAuditEventTypes.IssuanceFailed
                or CaAuditEventTypes.RequestExpired);
        AuditSchema.ValidateEvent(cancelled);
    }

    [Fact]
    public void DisposingTheAuditSignerZeroesTheCopiedPrivateKey()
    {
        var identity = AuditTestSupport.Identity();
        var signer = new CaAuditSigner(identity);
        var d = signer.SigningKeyDForTest;
        Assert.NotEqual(0, d.SignValue);

        signer.Dispose();

        Assert.Equal(0, d.SignValue);
        Assert.Equal(new byte[] { 0 }, d.ToByteArray());
    }

    [Fact]
    public async Task ReusingAnIssuedCertificateDoesNotRecordADuplicateTransition()
    {
        using var harness = await Harness.CreateAsync();

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();
        var first = harness.Ca.AuditBatches.SelectMany(b => b.Events).Count();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        Assert.Equal(2, first);
        Assert.Equal(first, harness.Ca.AuditBatches.SelectMany(b => b.Events).Count());
        Assert.Equal(1, harness.Ca.CertificateRequestCount);
    }

    [Fact]
    public async Task DeniedRequestRecordsIssuanceFailedWithoutInventingApproverFields()
    {
        using var harness = await Harness.CreateAsync();
        harness.Ca.StatusSequence(CaRequestStatus.Denied);

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        var failed = Assert.Single(harness.Ca.AuditBatches.SelectMany(b => b.Events),
            e => e.EventType == CaAuditEventTypes.IssuanceFailed);
        Assert.Contains("denied", failed.DecisionReason, StringComparison.OrdinalIgnoreCase);
        Assert.Null(failed.ApproverUuid);
        Assert.Null(failed.ApprovalMethod);
        AuditSchema.ValidateEvent(failed);
        Assert.True(harness.Ca.AuditSignatureValid);
    }

    [Fact]
    public async Task ExpiredRequestRecordsRequestExpired()
    {
        using var harness = await Harness.CreateAsync();
        harness.Ca.StatusSequence(CaRequestStatus.Expired);

        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        var expired = Assert.Single(harness.Ca.AuditBatches.SelectMany(b => b.Events),
            e => e.EventType == CaAuditEventTypes.RequestExpired);
        AuditSchema.ValidateEvent(expired);
        Assert.True(harness.Ca.AuditSignatureValid);
    }

    [Fact]
    public async Task LockFlushesBufferedEvents()
    {
        using var harness = await Harness.CreateAsync();
        var pending = AuditTestSupport.Event(5);
        harness.Provider.AuditOutbox!.Append(pending);

        harness.Provider.Lock();
        await harness.FlushAsync();

        Assert.Contains(harness.Ca.AuditBatches.SelectMany(b => b.Events),
            e => e.EventId == pending.EventId);
        Assert.Equal(0, harness.Provider.AuditOutbox.Stats().Pending);
    }

    [Fact]
    public async Task ProviderDisposeIsSafeAgainstConcurrentFlushCleanupAndOutboxReads()
    {
        using var harness = await Harness.CreateAsync();
        harness.Provider.AuditOutbox!.Append(AuditTestSupport.Event(6));
        var failures = new System.Collections.Concurrent.ConcurrentQueue<Exception>();
        var work = Enumerable.Range(0, 24).Select(i => Task.Run(async () =>
        {
            try
            {
                switch (i % 3)
                {
                    case 0:
                        await harness.Provider.FlushAuditAsync(TimeSpan.FromMilliseconds(5));
                        break;
                    case 1:
                        _ = harness.Provider.CleanupAudit();
                        break;
                    default:
                        _ = harness.Provider.AuditOutbox;
                        break;
                }
            }
            catch (Exception ex)
            {
                failures.Enqueue(ex);
            }
        })).ToList();
        work.Add(Task.Run(harness.Provider.Dispose, TestContext.Current.CancellationToken));
        await Task.WhenAll(work);

        Assert.Null(await harness.Provider.FlushAuditAsync(TimeSpan.FromMilliseconds(5), TestContext.Current.CancellationToken));
        Assert.Equal(0, harness.Provider.CleanupAudit());
        Assert.Null(harness.Provider.AuditOutbox);
        Assert.Empty(failures);
    }

    [Fact]
    public async Task ExpiryDropsCertificateStateAndExpiredAuditEvents()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();
        Assert.NotEmpty(harness.Provider.PublicKeys);

        harness.Time.Advance(TimeSpan.FromDays(8));
        Assert.True(harness.Provider.ExpireDue() > 0);
        harness.Provider.CleanupAudit();

        Assert.Empty(harness.Provider.PublicKeys);
        Assert.Empty(harness.Provider.AuditOutbox!.Peek(10));
    }

    [Fact]
    public async Task OutboxAndLogsNeverContainTokensPrivateKeysOrCertificateBlobs()
    {
        using var harness = await Harness.CreateAsync();
        await harness.Provider.PrepareAsync(harness.AgentClient, TestContext.Current.CancellationToken);
        await harness.FlushAsync();

        var outbox = Path.Combine(harness.Store.DirectoryPath, "audit-outbox");
        foreach (var root in new[] { harness.Store.DirectoryPath, outbox })
        {
            Assert.False(CaFileScan.DirectoryContainsText(root, harness.Identity.DeviceToken));
            Assert.False(CaFileScan.DirectoryContainsText(root, "BEGIN PRIVATE KEY"));
            Assert.False(CaFileScan.DirectoryContainsText(root, "BEGIN OPENSSH PRIVATE KEY"));
        }
        var log = Path.Combine(BwSshAgent.Core.Storage.AppPaths.Root, "app.log");
        if (File.Exists(log))
        {
            var text = File.ReadAllText(log);
            Assert.DoesNotContain(harness.Identity.DeviceToken, text);
            Assert.DoesNotContain("BEGIN PRIVATE KEY", text);
            Assert.DoesNotContain("BEGIN OPENSSH PRIVATE KEY", text);
        }
        Assert.False(CaFileScan.DirectoryContainsText(outbox, "cert-v01@openssh.com"),
            "certificate blob found in the audit outbox");
    }
}
