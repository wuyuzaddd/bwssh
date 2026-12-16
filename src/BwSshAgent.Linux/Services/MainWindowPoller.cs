using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux.Services;

/// <summary>
/// Owns the open-window polling lifecycle. The CTS is created synchronously
/// before the first await, owned and disposed by the loop, and a closed flag
/// prevents late starts / RPCs after the window closes. Status/device,
/// LocalGrant and BreakGlass status poll on a configurable cadence (default
/// 5s); approvals poll per daemon poll_after_seconds; failures back off
/// 5s -> 30s.
/// </summary>
public sealed class MainWindowPoller
{
    private readonly MainWindowViewModel _viewModel;
    private readonly TimeSpan _statusInterval;
    private readonly TimeSpan _initialBackoff;
    private readonly TimeSpan _maxBackoff;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly Func<DateTimeOffset> _now;
    private readonly object _gate = new();

    private CancellationTokenSource? _cts;
    private CancellationTokenSource? _waitCts;
    private Task? _loopTask;
    private bool _closed;
    private bool _started;
    private bool _immediateRequested;

    public MainWindowPoller(
        MainWindowViewModel viewModel,
        TimeSpan? statusInterval = null,
        TimeSpan? initialBackoff = null,
        TimeSpan? maxBackoff = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        _viewModel = viewModel;
        _statusInterval = statusInterval ?? TimeSpan.FromSeconds(5);
        _initialBackoff = initialBackoff ?? TimeSpan.FromSeconds(5);
        _maxBackoff = maxBackoff ?? TimeSpan.FromSeconds(30);
        if (_statusInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(statusInterval));
        }
        if (_initialBackoff <= TimeSpan.Zero || _maxBackoff < _initialBackoff)
        {
            throw new ArgumentOutOfRangeException(nameof(initialBackoff));
        }
        _delay = delay ?? ((duration, token) => Task.Delay(duration, token));
        _now = utcNow ?? (() => DateTimeOffset.UtcNow);
        _viewModel.Approval.ActionCompleted += RequestImmediateRefresh;
        _viewModel.LocalGrants.ActionCompleted += RequestImmediateRefresh;
        _viewModel.BreakGlass.ActionCompleted += RequestImmediateRefresh;
    }

    public TimeSpan StatusInterval => _statusInterval;
    public TimeSpan InitialBackoff => _initialBackoff;
    public TimeSpan MaxBackoff => _maxBackoff;

    public bool IsActive
    {
        get
        {
            lock (_gate)
            {
                return _cts is not null && !_closed;
            }
        }
    }

    public bool IsClosed
    {
        get
        {
            lock (_gate)
            {
                return _closed;
            }
        }
    }

    public Task Completion
    {
        get
        {
            lock (_gate)
            {
                return _loopTask ?? Task.CompletedTask;
            }
        }
    }

    /// <summary>
    /// Called on window Opened. Creates the CTS before any await and starts the
    /// loop that owns/disposes it. No-op after Close or when already started.
    /// </summary>
    public void Start()
    {
        lock (_gate)
        {
            if (_closed || _started)
            {
                return;
            }
            _started = true;
            var cts = new CancellationTokenSource();
            _cts = cts;
            _immediateRequested = false;
            _loopTask = Task.Run(() => RunLoopAsync(cts));
        }
    }

    /// <summary>Cancels the loop; subsequent Start calls are ignored.</summary>
    public void Close()
    {
        CancellationTokenSource? cts;
        CancellationTokenSource? waitCts;
        lock (_gate)
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            _immediateRequested = false;
            cts = _cts;
            waitCts = _waitCts;
        }
        try
        {
            waitCts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        try
        {
            cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public async Task CloseAsync()
    {
        var loop = Completion;
        Close();
        await loop.ConfigureAwait(false);
    }

    public void RequestImmediateRefresh()
    {
        CancellationTokenSource? waitCts;
        lock (_gate)
        {
            if (_closed)
            {
                return;
            }
            _immediateRequested = true;
            waitCts = _waitCts;
        }
        try
        {
            waitCts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private async Task RunLoopAsync(CancellationTokenSource ownedCts)
    {
        var cancellationToken = ownedCts.Token;
        try
        {
            if (cancellationToken.IsCancellationRequested || IsClosed)
            {
                return;
            }
            var initialOk = await PollSafelyAsync(_viewModel.RefreshAsync, cancellationToken).ConfigureAwait(false);
            if (cancellationToken.IsCancellationRequested || IsClosed)
            {
                return;
            }

            var statusBackoff = _initialBackoff;
            var approvalBackoff = _initialBackoff;
            var initialNow = _now();
            DateTimeOffset statusNext;
            DateTimeOffset approvalNext;
            if (initialOk)
            {
                statusNext = initialNow + _statusInterval;
                approvalNext = initialNow + ApprovalInterval();
            }
            else
            {
                statusNext = initialNow + statusBackoff;
                statusBackoff = NextBackoff(statusBackoff);
                approvalNext = initialNow + approvalBackoff;
                approvalBackoff = NextBackoff(approvalBackoff);
            }

            while (!cancellationToken.IsCancellationRequested && !IsClosed)
            {
                if (ConsumeImmediateRequest())
                {
                    var now = _now();
                    statusNext = now;
                    approvalNext = now;
                }

                var nextDue = statusNext < approvalNext ? statusNext : approvalNext;
                var wait = nextDue - _now();
                if (wait > TimeSpan.Zero)
                {
                    await WaitForNextAsync(wait, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (cancellationToken.IsCancellationRequested || IsClosed)
                {
                    break;
                }

                var current = _now();
                if (current >= statusNext)
                {
                    var ok = await PollSafelyAsync(_viewModel.PollLiveStateAsync, cancellationToken).ConfigureAwait(false);
                    if (cancellationToken.IsCancellationRequested || IsClosed)
                    {
                        break;
                    }
                    if (ok)
                    {
                        statusNext = _now() + _statusInterval;
                        statusBackoff = _initialBackoff;
                    }
                    else
                    {
                        statusNext = _now() + statusBackoff;
                        statusBackoff = NextBackoff(statusBackoff);
                    }
                }

                if (cancellationToken.IsCancellationRequested || IsClosed)
                {
                    break;
                }

                current = _now();
                if (current >= approvalNext)
                {
                    if (!_viewModel.Approval.ApprovalEntryEnabled)
                    {
                        approvalNext = _now() + _statusInterval;
                    }
                    else
                    {
                        var ok = await PollSafelyAsync(
                            _viewModel.PollApprovalsOnceAsync,
                            cancellationToken).ConfigureAwait(false);
                        if (cancellationToken.IsCancellationRequested || IsClosed)
                        {
                            break;
                        }
                        if (ok)
                        {
                            approvalNext = _now() + ApprovalInterval();
                            approvalBackoff = _initialBackoff;
                        }
                        else
                        {
                            approvalNext = _now() + approvalBackoff;
                            approvalBackoff = NextBackoff(approvalBackoff);
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
            // Polling errors are recorded on the view model; keep the window alive.
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_cts, ownedCts))
                {
                    _cts = null;
                }
            }
            ownedCts.Dispose();
        }
    }

    private async Task WaitForNextAsync(TimeSpan delay, CancellationToken cancellationToken)
    {
        CancellationTokenSource delayCts;
        lock (_gate)
        {
            if (_closed || cancellationToken.IsCancellationRequested || _immediateRequested)
            {
                return;
            }
            delayCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _waitCts = delayCts;
        }
        try
        {
            try
            {
                await _delay(delay, delayCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Woken by an immediate-refresh request or close.
            }
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_waitCts, delayCts))
                {
                    _waitCts = null;
                }
            }
            delayCts.Dispose();
        }
    }

    private bool ConsumeImmediateRequest()
    {
        lock (_gate)
        {
            if (!_immediateRequested)
            {
                return false;
            }
            _immediateRequested = false;
            return true;
        }
    }

    private async Task<bool> PollSafelyAsync(
        Func<CancellationToken, Task<bool>> poll,
        CancellationToken cancellationToken)
    {
        try
        {
            return await poll(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    private TimeSpan ApprovalInterval()
    {
        var seconds = Math.Clamp(_viewModel.Approval.PollAfterSeconds, 1, 60);
        return TimeSpan.FromSeconds(seconds);
    }

    private TimeSpan NextBackoff(TimeSpan current)
    {
        var next = TimeSpan.FromTicks(current.Ticks * 2);
        return next > _maxBackoff ? _maxBackoff : next;
    }
}
