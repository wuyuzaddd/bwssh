using System.Security.Cryptography;

namespace BwSshAgent.Core.Ca;

public sealed class CaAuditPipelineOptions
{
    public required string Directory { get; init; }
    public required CaDeviceIdentity Identity { get; init; }
    public required Func<CaClient> ClientFactory { get; init; }
    public int MaxEvents { get; init; } = 5000;
    public long MaxBytes { get; init; } = 4 << 20;
    public TimeSpan Retention { get; init; } = TimeSpan.FromDays(7);
    public int MaxBatch { get; init; } = CaAuditUploader.MaxBatchEvents;
    public int MaxAttempts { get; init; } = 3;
    public TimeSpan BaseDelay { get; init; } = TimeSpan.FromMilliseconds(500);
    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromSeconds(30);
    public TimeProvider Time { get; init; } = TimeProvider.System;
    public Action<string>? Diagnostics { get; init; }
    public Action? Unauthorized { get; init; }
    public ISecretProtector? Protector { get; init; }
    public bool PlainText { get; init; }
    public Func<TimeSpan, CancellationToken, Task>? Sleep { get; init; }
}

/// <summary>
/// Owns the local outbox, the batch signer and the upload loop for one enrolled identity. Recording is
/// synchronous and never throws into the agent path; uploads are single-flight, bounded and safe to
/// trigger from a lock, exit or the periodic timer.
/// </summary>
public sealed class CaAuditPipeline : IDisposable
{
    private readonly CaAuditOutbox _outbox;
    private readonly CaAuditSigner _signer;
    private readonly Func<CaClient> _clientFactory;
    private readonly string _deviceToken;
    private readonly int _maxBatch;
    private readonly int _maxAttempts;
    private readonly TimeSpan _baseDelay;
    private readonly TimeSpan _maxDelay;
    private readonly TimeProvider _time;
    private readonly Action<string>? _diagnostics;
    private readonly Action? _unauthorized;
    private readonly Func<TimeSpan, CancellationToken, Task>? _sleep;
    private readonly SemaphoreSlim _uploadGate = new(1, 1);
    private readonly Lock _gate = new();
    private bool _disposed;

    public CaAuditPipeline(CaAuditPipelineOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _outbox = new CaAuditOutbox(new CaAuditOutboxOptions
        {
            Directory = options.Directory,
            MaxEvents = options.MaxEvents,
            MaxBytes = options.MaxBytes,
            Retention = options.Retention,
            Protector = options.Protector,
            PlainText = options.PlainText,
            Time = options.Time,
        });
        _signer = new CaAuditSigner(options.Identity);
        _clientFactory = options.ClientFactory;
        _deviceToken = options.Identity.DeviceToken;
        _maxBatch = options.MaxBatch;
        _maxAttempts = options.MaxAttempts;
        _baseDelay = options.BaseDelay;
        _maxDelay = options.MaxDelay;
        _time = options.Time;
        _diagnostics = options.Diagnostics;
        _unauthorized = options.Unauthorized;
        _sleep = options.Sleep;
    }

    public CaAuditOutbox Outbox => _outbox;
    public string DeviceUuid => _signer.DeviceUuid;

    /// <summary>Appends one event. Returns false when it was rejected locally; never throws.</summary>
    public bool Record(CaAuditEvent e)
    {
        try
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return false;
                }
            }
            var added = _outbox.Append(e);
            return added == 1;
        }
        catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException or
                                       CryptographicException or ObjectDisposedException)
        {
            _diagnostics?.Invoke("Audit event could not be buffered: " + CaRedaction.Redact(ex.Message));
            return false;
        }
    }

    /// <summary>
    /// Local outbox snapshot. Returns null once disposed; observing a pipeline after <see cref="Dispose"/>
    /// is part of the no-throw contract.
    /// </summary>
    public CaAuditOutboxStats? Stats()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return null;
            }
        }
        try
        {
            return _outbox.Stats();
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
        catch (CaException ex)
        {
            _diagnostics?.Invoke("Audit stats failed: " + CaRedaction.Redact(ex.Message));
            return null;
        }
    }

    /// <summary>
    /// Drains pending batches. Concurrent callers wait for the bounded timeout and then skip; this makes
    /// lock/exit flushes best-effort without blocking the UI indefinitely.
    /// </summary>
    public async Task<CaAuditUploadResult?> FlushAsync(TimeSpan timeout, CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return null;
            }
        }
        try
        {
            if (_outbox.Stats().Pending == 0 && _outbox.Inflight() == null)
            {
                return new CaAuditUploadResult(0, 0, 0, 0, 0, false);
            }
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
        catch (CaException)
        {
            return null;
        }
        try
        {
            if (!await _uploadGate.WaitAsync(timeout, ct).ConfigureAwait(false))
            {
                return null;
            }
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
        try
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return null;
                }
            }
            var uploader = new CaAuditUploader(new CaAuditUploaderOptions
            {
                Outbox = _outbox,
                ClientFactory = _clientFactory,
                Signer = _signer,
                DeviceToken = _deviceToken,
                MaxBatch = _maxBatch,
                MaxAttempts = _maxAttempts,
                BaseDelay = _baseDelay,
                MaxDelay = _maxDelay,
                Time = _time,
                Diagnostics = _diagnostics,
                Sleep = _sleep,
            });
            return await uploader.RunAsync(ct).ConfigureAwait(false);
        }
        catch (CaAuditUnauthorizedException ex)
        {
            _diagnostics?.Invoke(CaRedaction.Redact(ex.Message));
            _unauthorized?.Invoke();
            return null;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (CaException ex)
        {
            _diagnostics?.Invoke("Audit upload did not finish: " + CaRedaction.Redact(ex.Message));
            return null;
        }
        catch (Exception ex) when (ex is ObjectDisposedException or CryptographicException)
        {
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or HttpRequestException)
        {
            _diagnostics?.Invoke("Audit upload did not finish: " + ex.GetType().Name);
            return null;
        }
        finally
        {
            try
            {
                _uploadGate.Release();
            }
            catch (ObjectDisposedException)
            {
                // Dispose() won the race; the pipeline is going away, nothing to release.
            }
        }
    }

    public int Cleanup()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return 0;
            }
        }
        try
        {
            return _outbox.Cleanup();
        }
        catch (ObjectDisposedException)
        {
            return 0;
        }
        catch (CaException ex)
        {
            _diagnostics?.Invoke("Audit cleanup failed: " + CaRedaction.Redact(ex.Message));
            return 0;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
        }
        _signer.Dispose();
        _outbox.Dispose();
        // The semaphore is intentionally not disposed: disposing it while a FlushAsync caller is
        // queued can leave that waiter parked forever (its timeout timer is owned by the semaphore).
        // It holds no unmanaged wait handle here, so letting it be collected is safe.
    }
}
