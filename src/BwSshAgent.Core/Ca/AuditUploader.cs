using System.Net;
using System.Text;

namespace BwSshAgent.Core.Ca;

/// <summary>401/403 from the audit endpoint: fail loudly, keep the buffer, require re-enrollment.</summary>
public sealed class CaAuditUnauthorizedException(string message, Exception? inner = null)
    : CaException(message, inner);

/// <summary>429/5xx/transport exhaustion: keep the buffer and the in-flight marker for the next run.</summary>
public sealed class CaAuditTransientException(string message, Exception? inner = null)
    : CaException(message, inner);

public sealed record CaAuditUploadResult(
    int Batches,
    int Accepted,
    int Duplicates,
    int Rejected,
    int Remaining,
    bool Resumed);

public sealed class CaAuditUploaderOptions
{
    public required CaAuditOutbox Outbox { get; init; }
    public required Func<CaClient> ClientFactory { get; init; }
    public required CaAuditSigner Signer { get; init; }
    public required string DeviceToken { get; init; }
    public int MaxBatch { get; init; } = CaAuditUploader.MaxBatchEvents;
    public int MaxAttempts { get; init; } = 3;
    public TimeSpan BaseDelay { get; init; } = TimeSpan.FromMilliseconds(500);
    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Zero drains the whole buffer; positive bounds one run.</summary>
    public int MaxBatches { get; init; }
    public TimeProvider Time { get; init; } = TimeProvider.System;
    public Action<string>? Diagnostics { get; init; }
    public Func<TimeSpan, CancellationToken, Task>? Sleep { get; init; }
}

/// <summary>
/// Drains the local outbox into POST /v1/audit/events. A 202 deletes locally, 400/422 records a
/// permanent rejection without retry, 413 splits the batch, 401/403 fails loudly and 429/5xx/transport
/// backs off with Retry-After. The in-flight marker makes a crash between 202 and delete replay byte-
/// identically with the same batch_id/Idempotency-Key.
/// </summary>
public sealed class CaAuditUploader
{
    public const int MaxBatchEvents = 500;

    private readonly CaAuditOutbox _outbox;
    private readonly Func<CaClient> _clientFactory;
    private readonly CaAuditSigner _signer;
    private readonly string _deviceToken;
    private readonly int _maxBatch;
    private readonly int _maxAttempts;
    private readonly TimeSpan _baseDelay;
    private readonly TimeSpan _maxDelay;
    private readonly int _maxBatches;
    private readonly TimeProvider _time;
    private readonly Action<string>? _diagnostics;
    private readonly Func<TimeSpan, CancellationToken, Task> _sleep;

    public CaAuditUploader(CaAuditUploaderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!IsValidToken(options.DeviceToken))
        {
            throw new CaConfigurationException("The device token is empty or contains invalid characters.");
        }
        if (options.Signer.DeviceUuid.Length == 0)
        {
            throw new CaConfigurationException("The audit signer has no device UUID.");
        }
        if (options.MaxBatch is < 1 or > MaxBatchEvents)
        {
            throw new CaConfigurationException($"Audit MaxBatch must be between 1 and {MaxBatchEvents}.");
        }
        if (options.MaxAttempts < 1)
        {
            throw new CaConfigurationException("Audit MaxAttempts must be at least 1.");
        }
        if (options.MaxDelay < options.BaseDelay)
        {
            throw new CaConfigurationException("Audit MaxDelay must not be shorter than BaseDelay.");
        }
        _outbox = options.Outbox;
        _clientFactory = options.ClientFactory;
        _signer = options.Signer;
        _deviceToken = options.DeviceToken;
        _maxBatch = options.MaxBatch;
        _maxAttempts = options.MaxAttempts;
        _baseDelay = options.BaseDelay;
        _maxDelay = options.MaxDelay;
        _maxBatches = options.MaxBatches;
        _time = options.Time;
        _diagnostics = options.Diagnostics;
        _sleep = options.Sleep ?? ((delay, ct) => Task.Delay(delay, _time, ct));
    }

    public async Task<CaAuditUploadResult> RunAsync(CancellationToken ct)
    {
        var result = new CaAuditUploadResult(0, 0, 0, 0, 0, false);
        using var client = _clientFactory();
        var state = _outbox.Inflight();
        if (state != null)
        {
            var events = _outbox.Get(state.EventIds);
            if (events.Count != state.EventIds.Count)
            {
                // An earlier partial success already deleted some events. Drop the stale marker and
                // never upload a partial batch under the original batch_id.
                _diagnostics?.Invoke("Discarding an in-flight audit batch with missing events.");
                _outbox.ClearBatch(state.BatchId);
            }
            else
            {
                result = result with { Resumed = true };
                _diagnostics?.Invoke($"Resuming an interrupted audit upload ({events.Count} events).");
                result = await UploadEventsAsync(events, state.BatchId, state.SentAt, pinned: true, result, client, ct);
            }
        }

        while (!ct.IsCancellationRequested)
        {
            if (_maxBatches > 0 && result.Batches >= _maxBatches)
            {
                break;
            }
            var events = _outbox.Peek(_maxBatch);
            if (events.Count == 0)
            {
                break;
            }
            var batchId = Guid.NewGuid().ToString("D");
            result = await UploadEventsAsync(events, batchId, _time.GetUtcNow(), pinned: false, result, client, ct);
        }
        return result with { Remaining = _outbox.Stats().Pending };
    }

    private async Task<CaAuditUploadResult> UploadEventsAsync(
        IReadOnlyList<CaAuditEvent> events,
        string batchId,
        DateTimeOffset sentAt,
        bool pinned,
        CaAuditUploadResult result,
        CaClient client,
        CancellationToken ct)
    {
        if (events.Count == 0)
        {
            return result;
        }
        var signed = _signer.Sign(batchId, sentAt, events);
        if (!pinned)
        {
            _outbox.BeginBatch(new CaAuditBatchState
            {
                BatchId = batchId,
                SentAt = signed.Batch.SentAt,
                EventIds = events.Select(e => e.EventId).ToArray(),
            });
        }

        CaAuditBatchReceipt receipt;
        try
        {
            receipt = await PostAsync(signed.Batch, client, ct);
        }
        catch (Exception ex)
        {
            if (ex is OperationCanceledException && ct.IsCancellationRequested)
            {
                throw;
            }
            if (ex is CaProtocolException)
            {
                // Malformed receipt: the server may have stored the batch, so keep the marker and events.
                throw;
            }
            var failure = Classify(ex);
            switch (failure)
            {
                case CaAuditFailure.TooLarge:
                    // 413 is not a stored batch, so the marker must go before the split; each half
                    // gets its own batch_id.
                    _outbox.ClearBatch(batchId);
                    if (events.Count == 1)
                    {
                        Reject(events, batchId, "EVENT_TOO_LARGE", ex);
                        _outbox.Remove(events.Select(e => e.EventId).ToArray());
                        return result with { Rejected = result.Rejected + 1 };
                    }
                    var middle = events.Count / 2;
                    result = await UploadEventsAsync(
                        events.Take(middle).ToArray(), Guid.NewGuid().ToString("D"), _time.GetUtcNow(), false, result, client, ct);
                    return await UploadEventsAsync(
                        events.Skip(middle).ToArray(), Guid.NewGuid().ToString("D"), _time.GetUtcNow(), false, result, client, ct);

                case CaAuditFailure.Unauthorized:
                    throw new CaAuditUnauthorizedException(
                        "The CA rejected the device credentials for audit upload; re-enrollment is required.", ex);

                case CaAuditFailure.Permanent:
                    Reject(events, batchId, PermanentCode(ex), ex);
                    _outbox.Remove(events.Select(e => e.EventId).ToArray());
                    _outbox.ClearBatch(batchId);
                    return result with { Rejected = result.Rejected + events.Count };

                default:
                    // Transport/429/5xx: keep the marker so the next run replays the identical batch.
                    if (ex is CaAuditTransientException)
                    {
                        throw;
                    }
                    throw new CaAuditTransientException(
                        "The audit batch could not be uploaded; it stays buffered for retry.", ex);
            }
        }

        result = result with
        {
            Batches = result.Batches + 1,
            Accepted = result.Accepted + receipt.Accepted,
            Duplicates = result.Duplicates + receipt.Duplicates,
        };
        var rejections = new List<CaAuditRejection>();
        foreach (var rejected in receipt.Rejected)
        {
            rejections.Add(new CaAuditRejection
            {
                EventId = rejected.EventId,
                BatchId = batchId,
                Code = Truncate(CaRedaction.Redact(rejected.Code), 64),
                Message = Truncate(CaRedaction.Redact(rejected.Message), CaAuditEventRules.MaxRejectionMessage),
                RecordedAt = _time.GetUtcNow(),
            });
        }
        if (rejections.Count > 0)
        {
            _outbox.Reject([.. rejections]);
            result = result with { Rejected = result.Rejected + rejections.Count };
        }
        _outbox.Remove(events.Select(e => e.EventId).ToArray());
        _outbox.ClearBatch(batchId);
        return result;
    }

    private async Task<CaAuditBatchReceipt> PostAsync(
        CaAuditEventBatch batch,
        CaClient client,
        CancellationToken ct)
    {
        Exception? last = null;
        for (var attempt = 0; attempt < _maxAttempts; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                return await client.UploadAuditBatchAsync(
                    batch, _deviceToken, batch.BatchId, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                if (ex is CaProtocolException)
                {
                    throw;
                }
                last = ex;
                var failure = Classify(ex);
                if (failure is CaAuditFailure.Unauthorized or CaAuditFailure.TooLarge or
                    CaAuditFailure.Permanent || attempt == _maxAttempts - 1)
                {
                    throw;
                }
                var delay = RetryDelay(attempt, ex);
                _diagnostics?.Invoke(
                    $"Audit upload attempt {attempt + 1} failed; retrying in {delay.TotalSeconds:0.#}s.");
                await _sleep(delay, ct);
            }
        }
        throw last ?? new CaAuditTransientException("The audit upload failed.");
    }

    private TimeSpan RetryDelay(int attempt, Exception ex)
    {
        var delay = TimeSpan.FromMilliseconds(
            _baseDelay.TotalMilliseconds * Math.Pow(2, attempt));
        switch (ex)
        {
            case CaTransientException transient when transient.RetryAfter > TimeSpan.Zero:
                delay = transient.RetryAfter;
                break;
            case CaProblemException { RetryAfterSeconds: { } seconds }:
                delay = TimeSpan.FromSeconds(seconds);
                break;
        }
        if (delay > _maxDelay)
        {
            delay = _maxDelay;
        }
        return delay;
    }

    private void Reject(IReadOnlyList<CaAuditEvent> events, string batchId, string code, Exception ex)
    {
        var message = Truncate(CaRedaction.Redact(ex.Message), CaAuditEventRules.MaxRejectionMessage);
        _outbox.Reject(events.Select(e => new CaAuditRejection
        {
            EventId = e.EventId,
            BatchId = batchId,
            Code = Truncate(code, 64),
            Message = message,
            RecordedAt = _time.GetUtcNow(),
        }).ToArray());
    }

    private static string PermanentCode(Exception ex)
    {
        if (ex is CaProblemException problem)
        {
            return string.IsNullOrEmpty(problem.Code)
                ? $"HTTP_{(int)problem.StatusCode}"
                : Truncate(problem.Code, 64);
        }
        return "UPLOAD_REJECTED";
    }

    private static string Truncate(string value, int max)
    {
        if (CaBreakGlassValidation.CodePointCount(value) <= max)
        {
            return value;
        }
        var builder = new StringBuilder(max);
        var count = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (count >= max)
            {
                break;
            }
            builder.Append(rune.ToString());
            count++;
        }
        return builder.ToString();
    }

    private static bool IsValidToken(string token) =>
        token.Length is >= 16 and <= 8192 &&
        token.All(c => c > 0x20 && c < 0x7f);

    internal static CaAuditFailure Classify(Exception ex) => ex switch
    {
        CaAuthenticationException => CaAuditFailure.Unauthorized,
        CaTransientException => CaAuditFailure.Retry,
        CaProblemException problem => problem.StatusCode switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => CaAuditFailure.Unauthorized,
            HttpStatusCode.RequestEntityTooLarge => CaAuditFailure.TooLarge,
            HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity => CaAuditFailure.Permanent,
            HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests => CaAuditFailure.Retry,
            _ when (int)problem.StatusCode >= 500 => CaAuditFailure.Retry,
            _ => CaAuditFailure.Permanent,
        },
        HttpRequestException or TaskCanceledException or TimeoutException => CaAuditFailure.Retry,
        _ => CaAuditFailure.Retry,
    };
}

internal enum CaAuditFailure
{
    Permanent,
    Retry,
    TooLarge,
    Unauthorized,
}
