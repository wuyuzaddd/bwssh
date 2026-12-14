using System.Text;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

public class AuditOutboxTests
{
    [Fact]
    public void DefaultProtectorRoundTripsWithoutASecretInPlaintext()
    {
        using var dir = new CaTempDirectory();
        using var outbox = new CaAuditOutbox(new CaAuditOutboxOptions
        {
            Directory = AuditTestSupport.OutboxDirectory(dir),
        });
        var e = AuditTestSupport.Event(1);

        outbox.Append(e);

        Assert.Equal([e.EventId], outbox.Peek(1).Select(x => x.EventId));
        if (OperatingSystem.IsWindows())
        {
            Assert.DoesNotContain(e.EventId,
                File.ReadAllText(Path.Combine(outbox.DirectoryPath, CaAuditOutbox.PendingFile)));
        }
    }

    [Fact]
    public void FilesAreOwnerOnlyOnUnix()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir, plainText: true);
        outbox.Append(AuditTestSupport.Event(1));
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        var mode = File.GetUnixFileMode(
            Path.Combine(outbox.DirectoryPath, CaAuditOutbox.PendingFile));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
        var directoryMode = File.GetUnixFileMode(outbox.DirectoryPath);
        Assert.Equal(
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
            directoryMode);
    }

    [Fact]
    public void EventsAreDeduplicatedAndReturnedInInsertionOrder()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir, protector: new TestSecretProtector());
        var first = AuditTestSupport.Event(1);
        var second = AuditTestSupport.Event(2);

        Assert.Equal(1, outbox.Append(first));
        Assert.Equal(0, outbox.Append(first));
        Assert.Equal(1, outbox.Append([second, first]));

        var peeked = outbox.Peek(10);
        Assert.Equal([first.EventId, second.EventId], peeked.Select(e => e.EventId));
        Assert.Equal(1, outbox.Remove([first.EventId]));
        Assert.Equal([second.EventId], outbox.Peek(10).Select(e => e.EventId));
    }

    [Fact]
    public void ProtectedOutboxNeverStoresEventPlaintextOrSecrets()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir, protector: new TestSecretProtector());
        var e = AuditTestSupport.Event(1);
        outbox.Append(e);

        var files = Directory.GetFiles(outbox.DirectoryPath, "*.jsonl");
        var content = string.Concat(files.Select(File.ReadAllText));
        Assert.DoesNotContain(e.EventId, content);
        Assert.DoesNotContain("prod-db-01", content);
        Assert.DoesNotContain("alice@corp.example.com", content);
        Assert.DoesNotContain("BEGIN", content);
        Assert.DoesNotContain("device_token", content);
        Assert.Equal([e.EventId], outbox.Peek(1).Select(x => x.EventId));
    }

    [Fact]
    public void PlainOutboxKeepsContractJsonWithoutSecrets()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir, plainText: true);
        var e = AuditTestSupport.Event(1);
        outbox.Append(e);

        var content = File.ReadAllText(Path.Combine(outbox.DirectoryPath, CaAuditOutbox.PendingFile));
        Assert.Contains("\"SchemaVersion\":\"1.0\"", content);
        Assert.Contains(e.EventId, content);
        Assert.DoesNotContain("PRIVATE KEY", content);
        Assert.DoesNotContain("device_token", content);
        Assert.DoesNotContain("Bearer ", content);
    }

    [Fact]
    public void CountAndByteCapsKeepTheNewestEvents()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir, plainText: true, maxEvents: 2);
        var first = AuditTestSupport.Event(1);
        var second = AuditTestSupport.Event(2);
        var third = AuditTestSupport.Event(3);

        outbox.Append([first, second, third]);

        Assert.Equal([second.EventId, third.EventId], outbox.Peek(10).Select(e => e.EventId));
    }

    [Fact]
    public void InvalidEventIsRejectedBeforeBuffering()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir, plainText: true);
        var valid = AuditTestSupport.Event(1);

        Assert.Throws<CaAuditValidationException>(() => outbox.Append(valid with { EventId = "bad" }));
        Assert.Empty(outbox.Peek(10));
        Assert.Throws<CaAuditValidationException>(() => CaAuditEventValidator.Validate(
            AuditTestSupport.IssuedEvent() with { CertificateSerial = null }));
    }

    [Fact]
    public void CorruptLinesAreQuarantinedIntoTheRejectionLog()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir, plainText: true);
        File.WriteAllText(
            Path.Combine(outbox.DirectoryPath, CaAuditOutbox.PendingFile),
            "this is not json\n");

        outbox.Append(AuditTestSupport.Event(1));

        var stats = outbox.Stats();
        Assert.Equal(0, stats.Corrupt);
        Assert.Contains(outbox.Rejected(), r => r.Code == "CORRUPT_LINE");
        Assert.Single(outbox.Peek(10));
    }

    [Fact]
    public void InflightMarkerRoundTripsAndClears()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir);
        var id = Guid.NewGuid().ToString("D");
        var sentAt = new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.Zero);

        outbox.BeginBatch(new CaAuditBatchState
        {
            BatchId = id,
            SentAt = sentAt,
            EventIds = [AuditTestSupport.Event(1).EventId],
        });

        var state = Assert.IsType<CaAuditBatchState>(outbox.Inflight());
        Assert.Equal(id, state.BatchId);
        Assert.Equal(sentAt, state.SentAt);
        Assert.Single(state.EventIds);

        outbox.ClearBatch(id);
        Assert.Null(outbox.Inflight());
    }

    [Fact]
    public void ClearBatchWithAStaleBatchIdDoesNotDeleteANewerMarker()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir);
        var newer = Guid.NewGuid().ToString("D");
        var stale = Guid.NewGuid().ToString("D");
        outbox.BeginBatch(new CaAuditBatchState
        {
            BatchId = newer,
            SentAt = new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.Zero),
            EventIds = [AuditTestSupport.Event(2).EventId],
        });

        // Simulates an uploader from a disposed pipeline finishing after ReloadIdentity().
        outbox.ClearBatch(stale);

        Assert.Equal(newer, outbox.Inflight()!.BatchId);
        outbox.ClearBatch(newer);
        Assert.Null(outbox.Inflight());
    }

    [Fact]
    public void RetentionCleanupDropsExpiredEvents()
    {
        using var dir = new CaTempDirectory();
        var time = new MutableTimeProvider();
        using var outbox = AuditTestSupport.CreateOutbox(
            dir, time: time, plainText: true, retention: TimeSpan.FromHours(1));
        outbox.Append(CaAuditEventFactory.RequestReceived(
            AuditTestSupport.Context(), AuditTestSupport.RequestId, ["deploy"], 300, time.GetUtcNow()));

        time.Advance(TimeSpan.FromHours(2));
        Assert.Equal(1, outbox.Cleanup());
        Assert.Empty(outbox.Peek(10));
    }

    [Fact]
    public void RejectionsRedactCredentialMaterial()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir, plainText: true);
        outbox.Reject(new CaAuditRejection
        {
            EventId = AuditTestSupport.Event(1).EventId,
            Code = "VALIDATION_FAILED",
            Message = "token=supersecret device_token:\"abc\" -----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
            RecordedAt = DateTimeOffset.UtcNow,
        });

        var rejection = Assert.Single(outbox.Rejected());
        Assert.DoesNotContain("supersecret", rejection.Message);
        Assert.DoesNotContain("MIIE", rejection.Message);
        Assert.Contains(CaRedaction.Placeholder, rejection.Message);
    }

    [Fact]
    public void AppendKeepsExistingRecordsUntilBoundedCompaction()
    {
        using var dir = new CaTempDirectory();
        using var outbox = AuditTestSupport.CreateOutbox(dir, protector: new TestSecretProtector());
        outbox.Append(AuditTestSupport.Event(1));
        var path = Path.Combine(outbox.DirectoryPath, CaAuditOutbox.PendingFile);
        var first = File.ReadAllBytes(path);

        outbox.Append(AuditTestSupport.Event(2));
        var second = File.ReadAllBytes(path);

        // The protected record is not re-encrypted and rewritten on every append.
        Assert.True(second.AsSpan().StartsWith(first));
        Assert.Equal(2, outbox.Stats().Pending);
    }

    [Fact]
    public void DisposeIsIdempotentAndFurtherUseIsRejected()
    {
        using var dir = new CaTempDirectory();
        var outbox = AuditTestSupport.CreateOutbox(dir, plainText: true);
        outbox.Dispose();
        outbox.Dispose();

        Assert.Throws<ObjectDisposedException>(() => outbox.Peek(1));
        Assert.Throws<ObjectDisposedException>(() => outbox.Append(AuditTestSupport.Event(1)));
        Assert.Throws<ObjectDisposedException>(() => outbox.Stats());
    }

    [Fact]
    public void PipelineRecordAfterDisposeNeverThrows()
    {
        using var dir = new CaTempDirectory();
        var pipeline = new CaAuditPipeline(new CaAuditPipelineOptions
        {
            Directory = AuditTestSupport.OutboxDirectory(dir),
            Identity = AuditTestSupport.Identity(),
            ClientFactory = () => throw new InvalidOperationException("no network in this test"),
        });
        pipeline.Dispose();

        Assert.False(pipeline.Record(AuditTestSupport.Event(1)));
    }

    [Fact]
    public async Task PipelineDisposeIsIdempotentAndStopsFlushing()
    {
        using var dir = new CaTempDirectory();
        var pipeline = new CaAuditPipeline(new CaAuditPipelineOptions
        {
            Directory = AuditTestSupport.OutboxDirectory(dir),
            Identity = AuditTestSupport.Identity(),
            ClientFactory = () => throw new InvalidOperationException("no network in this test"),
        });
        pipeline.Dispose();
        pipeline.Dispose();

        Assert.Null(await pipeline.FlushAsync(TimeSpan.FromMilliseconds(10), TestContext.Current.CancellationToken));
    }

    [Fact]
    public void PipelineStatsAndCleanupAfterDisposeNeverThrow()
    {
        using var dir = new CaTempDirectory();
        var pipeline = new CaAuditPipeline(new CaAuditPipelineOptions
        {
            Directory = AuditTestSupport.OutboxDirectory(dir),
            Identity = AuditTestSupport.Identity(),
            ClientFactory = () => throw new CaConfigurationException("no network in this test"),
        });
        Assert.True(pipeline.Record(AuditTestSupport.Event(1)));

        pipeline.Dispose();

        Assert.Null(pipeline.Stats());
        Assert.Equal(0, pipeline.Cleanup());
    }

    [Fact]
    public async Task PipelineDisposeRacesFlushStatsAndCleanupWithoutThrowing()
    {
        using var dir = new CaTempDirectory();
        var pipeline = new CaAuditPipeline(new CaAuditPipelineOptions
        {
            Directory = AuditTestSupport.OutboxDirectory(dir),
            Identity = AuditTestSupport.Identity(),
            ClientFactory = () => throw new CaConfigurationException("no network in this test"),
        });
        Assert.True(pipeline.Record(AuditTestSupport.Event(1)));

        var failures = new System.Collections.Concurrent.ConcurrentQueue<Exception>();
        var work = Enumerable.Range(0, 48).Select(i => Task.Run(async () =>
        {
            try
            {
                switch (i % 3)
                {
                    case 0:
                        await pipeline.FlushAsync(TimeSpan.FromMilliseconds(5));
                        break;
                    case 1:
                        pipeline.Stats();
                        break;
                    default:
                        pipeline.Cleanup();
                        break;
                }
            }
            catch (Exception ex)
            {
                failures.Enqueue(ex);
            }
        })).ToList();
        work.Add(Task.Run(pipeline.Dispose, TestContext.Current.CancellationToken));
        await Task.WhenAll(work);

        // The terminal state must still be safe to observe after the race.
        Assert.Null(pipeline.Stats());
        Assert.Equal(0, pipeline.Cleanup());
        Assert.Null(await pipeline.FlushAsync(TimeSpan.FromMilliseconds(5), TestContext.Current.CancellationToken));
        Assert.Empty(failures);
    }
}
