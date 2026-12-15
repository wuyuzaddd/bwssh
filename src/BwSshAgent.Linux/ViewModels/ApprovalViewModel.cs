using System.Collections.ObjectModel;
using System.Globalization;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;

namespace BwSshAgent.Linux.ViewModels;

/// <summary>
/// Approval inbox/detail/decision view model. All pending/detail/decision and
/// PAM re-authentication calls go through the daemon RPC; the client never
/// creates approval/grant audit events, never sends LOCAL_GRANT and never logs
/// or stores PAM secrets. Every bound-state update is marshaled through the
/// injected UI dispatcher; background loading/polling is separate from the
/// action gate that serializes mutations.
/// </summary>
public sealed class ApprovalViewModel : ViewModelBase
{
    public const string PermanentApprovalNoticeText =
        "永久批准 ≠ 永久证书 — permanent approval is not a permanent certificate; CA policy still governs certificate TTL.";

    private readonly IDaemonRpcClient _client;
    private readonly IPasswordPrompt _passwordPrompt;
    private readonly INotificationSink? _notifications;
    private readonly PamReauthService _pam;
    private readonly HashSet<string> _seenRequestIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _pagedOrder = [];
    private readonly SemaphoreSlim _actionGate = new(1, 1);

    private bool _approvalEntryEnabled;
    private string _approvalEntryExplanation = "Loading device status…";
    private bool _isLoading;
    private bool _isActionBusy;
    private string _stateText = "Loading";
    private string _errorText = "";
    private string _statusMessageText = "";
    private string _lastDecisionText = "";
    private string? _nextCursor;
    private int _pollAfterSeconds = 5;
    private DateTimeOffset? _serverTime;
    private bool _rememberAuthorization;
    private string _rememberScope = "APP_AND_TARGET";
    private int _rememberTtlSeconds = 3600;
    private ApprovalItemViewModel? _selectedApproval;
    private string? _selectedRequestId;
    private string _detailErrorText = "";
    private int _mutationVersion;

    public ApprovalViewModel(
        IDaemonRpcClient client,
        IPasswordPrompt passwordPrompt,
        INotificationSink? notifications = null,
        IUiDispatcher? uiDispatcher = null)
        : base(uiDispatcher)
    {
        _client = client;
        _passwordPrompt = passwordPrompt;
        _notifications = notifications;
        _pam = new PamReauthService(client, Ui);
        Approvals = new UiBoundObservableCollection<ApprovalItemViewModel>(Ui);
    }

    public ObservableCollection<ApprovalItemViewModel> Approvals { get; }

    public string PermanentApprovalNotice => PermanentApprovalNoticeText;

    /// <summary>Raised after a mutation action finishes so the poller can refresh immediately.</summary>
    public event Action? ActionCompleted;

    public bool ApprovalEntryEnabled
    {
        get => _approvalEntryEnabled;
        private set
        {
            if (SetProperty(ref _approvalEntryEnabled, value))
            {
                OnPropertyChanged(nameof(ApprovalEntryDisabled));
                OnPropertyChanged(nameof(CanDecide));
            }
        }
    }

    public bool ApprovalEntryDisabled => !ApprovalEntryEnabled;
    public bool CanDecide => ApprovalEntryEnabled && HasSelectedApproval && !IsActionBusy;

    public string ApprovalEntryExplanation
    {
        get => _approvalEntryExplanation;
        private set => SetProperty(ref _approvalEntryExplanation, value);
    }

    /// <summary>Background load/poll state; never gates approval actions.</summary>
    public bool IsLoading
    {
        get => _isLoading;
        private set
        {
            if (SetProperty(ref _isLoading, value))
            {
                OnPropertyChanged(nameof(IsBusy));
            }
        }
    }

    /// <summary>True while an APPROVE/DENY mutation holds the action gate.</summary>
    public bool IsActionBusy
    {
        get => _isActionBusy;
        private set
        {
            if (SetProperty(ref _isActionBusy, value))
            {
                OnPropertyChanged(nameof(IsBusy));
                OnPropertyChanged(nameof(CanDecide));
            }
        }
    }

    public bool IsBusy => IsLoading || IsActionBusy;

    public string StateText
    {
        get => _stateText;
        private set => SetProperty(ref _stateText, value);
    }

    public string ErrorText
    {
        get => _errorText;
        private set => SetProperty(ref _errorText, value);
    }

    public string StatusMessageText
    {
        get => _statusMessageText;
        private set => SetProperty(ref _statusMessageText, value);
    }

    public string LastDecisionText
    {
        get => _lastDecisionText;
        private set => SetProperty(ref _lastDecisionText, value);
    }

    public string? NextCursor
    {
        get => _nextCursor;
        private set
        {
            if (SetProperty(ref _nextCursor, value))
            {
                OnPropertyChanged(nameof(NextCursorText));
                OnPropertyChanged(nameof(HasNextCursor));
            }
        }
    }

    public string NextCursorText => string.IsNullOrWhiteSpace(NextCursor) ? "none" : NextCursor!;
    public bool HasNextCursor => !string.IsNullOrWhiteSpace(NextCursor);

    public int PollAfterSeconds
    {
        get => _pollAfterSeconds;
        private set
        {
            var clamped = value is >= 1 and <= 60 ? value : 5;
            SetProperty(ref _pollAfterSeconds, clamped);
        }
    }

    public DateTimeOffset? ServerTime
    {
        get => _serverTime;
        private set => SetProperty(ref _serverTime, value);
    }

    public bool RememberAuthorization
    {
        get => _rememberAuthorization;
        set => SetProperty(ref _rememberAuthorization, value);
    }

    public string RememberScope
    {
        get => _rememberScope;
        set => SetProperty(ref _rememberScope, value);
    }

    public int RememberTtlSeconds
    {
        get => _rememberTtlSeconds;
        set => SetProperty(ref _rememberTtlSeconds, value);
    }

    public ApprovalItemViewModel? SelectedApproval
    {
        get => _selectedApproval;
        private set
        {
            if (SetProperty(ref _selectedApproval, value))
            {
                OnPropertyChanged(nameof(HasSelectedApproval));
                OnPropertyChanged(nameof(CanDecide));
            }
        }
    }

    public bool HasSelectedApproval => SelectedApproval is not null;

    public string? SelectedRequestId
    {
        get => _selectedRequestId;
        private set => SetProperty(ref _selectedRequestId, value);
    }

    public string DetailErrorText
    {
        get => _detailErrorText;
        private set => SetProperty(ref _detailErrorText, value);
    }

    /// <summary>
    /// Called after device.status tells us whether this device is
    /// approval-capable. approval_capable=false or revocation disables the
    /// approval entry and explains why; no approval RPC is attempted.
    /// </summary>
    public void SetDeviceGate(bool enabled, string explanation) => Ui.Invoke(() =>
    {
        ApprovalEntryEnabled = enabled;
        ApprovalEntryExplanation = enabled ? "" : explanation;
        if (!enabled)
        {
            StateText = "Disabled";
            ErrorText = "";
            Approvals.Clear();
            _pagedOrder.Clear();
            NextCursor = null;
            SelectedApproval = null;
            SelectedRequestId = null;
        }
    });

    public void ResetState() => Ui.Invoke(() =>
    {
        ErrorText = "";
        StatusMessageText = "";
        LastDecisionText = "";
        DetailErrorText = "";
        SelectedApproval = null;
        SelectedRequestId = null;
        Approvals.Clear();
        _pagedOrder.Clear();
        NextCursor = null;
        StateText = ApprovalEntryEnabled ? "Loading" : "Disabled";
    });

    public async Task<bool> RefreshPendingAsync(CancellationToken cancellationToken = default)
    {
        if (!ApprovalEntryEnabled)
        {
            await Ui.InvokeAsync(() =>
            {
                StateText = "Disabled";
                ErrorText = "";
            }).ConfigureAwait(false);
            return false;
        }
        return await LoadPageAsync(reset: true, cursor: null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// One poll tick. Uses the last daemon-supplied next_cursor and updates the
    /// poll interval from poll_after_seconds. The UI schedules the next tick
    /// only after the daemon-provided interval.
    /// </summary>
    public async Task<bool> PollOnceAsync(CancellationToken cancellationToken = default)
    {
        if (!ApprovalEntryEnabled)
        {
            return false;
        }
        var cursor = NextCursor;
        var reset = string.IsNullOrWhiteSpace(cursor);
        return await LoadPageAsync(reset: reset, cursor: cursor, cancellationToken).ConfigureAwait(false);
    }

    private async Task<bool> LoadPageAsync(bool reset, string? cursor, CancellationToken cancellationToken)
    {
        var versionAtStart = Volatile.Read(ref _mutationVersion);
        await Ui.InvokeAsync(() => IsLoading = true).ConfigureAwait(false);
        try
        {
            var result = await _client.CallAsync<ApprovalPendingResult>(
                    "approval.pending",
                    new ApprovalPendingParams { Limit = 50, Cursor = string.IsNullOrWhiteSpace(cursor) ? null : cursor },
                    cancellationToken)
                .ConfigureAwait(false);

            var stale = false;
            var newItems = new List<ApprovalItemViewModel>();
            await Ui.InvokeAsync(() =>
            {
                if (Volatile.Read(ref _mutationVersion) != versionAtStart)
                {
                    stale = true;
                    return;
                }
                PollAfterSeconds = result.PollAfterSeconds;
                ServerTime = result.ServerTime;
                NextCursor = result.NextCursor;
                if (reset)
                {
                    _pagedOrder.Clear();
                    Approvals.Clear();
                }

                foreach (var item in result.Items)
                {
                    var vm = new ApprovalItemViewModel(item);
                    Upsert(vm);
                    if (_seenRequestIds.Add(item.RequestId))
                    {
                        newItems.Add(vm);
                    }
                }
                ErrorText = "";
                StateText = Approvals.Count == 0 ? "No pending approvals" : "Ready";
            }).ConfigureAwait(false);
            if (stale)
            {
                return true;
            }
            foreach (var item in newItems)
            {
                Notify(
                    "New approval request",
                    $"request {item.RequestId}: {item.SubjectAccountText} → {item.Item.Target.Hostname} · {item.Item.AppContext} · risk {item.RiskLevelText} · rev {item.Revision}",
                    NotificationSeverity.Info);
            }
            return true;
        }
        catch (DaemonRpcException ex)
        {
            await Ui.InvokeAsync(() =>
            {
                if (Volatile.Read(ref _mutationVersion) != versionAtStart)
                {
                    return;
                }
                ErrorText = DescribeApprovalError("Pending approvals", ex);
                StateText = "Error";
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() => IsLoading = false).ConfigureAwait(false);
        }
    }

    private void Upsert(ApprovalItemViewModel item)
    {
        for (var i = 0; i < Approvals.Count; i++)
        {
            if (string.Equals(Approvals[i].RequestId, item.RequestId, StringComparison.OrdinalIgnoreCase))
            {
                Approvals[i] = item;
                if (string.Equals(SelectedRequestId, item.RequestId, StringComparison.OrdinalIgnoreCase))
                {
                    SelectedApproval = item;
                }
                return;
            }
        }
        Approvals.Add(item);
        _pagedOrder.Add(item.RequestId);
    }

    public async Task<bool> SelectAsync(string requestId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            await Ui.InvokeAsync(() => DetailErrorText = "A request_id is required.").ConfigureAwait(false);
            return false;
        }
        if (!ApprovalEntryEnabled)
        {
            var explanation = ApprovalEntryExplanation;
            await Ui.InvokeAsync(() => DetailErrorText = explanation).ConfigureAwait(false);
            return false;
        }
        await Ui.InvokeAsync(() =>
        {
            IsLoading = true;
            DetailErrorText = "";
        }).ConfigureAwait(false);
        try
        {
            var detail = await _client.CallAsync<ApprovalDetailResult>(
                    "approval.detail",
                    new ApprovalDetailParams { RequestId = requestId },
                    cancellationToken)
                .ConfigureAwait(false);
            await Ui.InvokeAsync(() =>
            {
                SelectedRequestId = requestId;
                SelectedApproval = new ApprovalItemViewModel(detail);
                ServerTime = detail.ServerTime;
            }).ConfigureAwait(false);
            return true;
        }
        catch (DaemonRpcException ex) when (RpcErrorMapper.IsApprovalConflict(ex))
        {
            await Ui.InvokeAsync(() =>
            {
                SelectedApproval = null;
                DetailErrorText = "Approval changed or is no longer pending (409). Refreshing the pending list — review the latest revision.";
            }).ConfigureAwait(false);
            await RefreshPendingAsync(cancellationToken).ConfigureAwait(false);
            await Ui.InvokeAsync(() =>
                DetailErrorText = "Approval changed or is no longer pending (409). Pending list refreshed.").ConfigureAwait(false);
            return false;
        }
        catch (DaemonRpcException ex)
        {
            var message = DescribeApprovalError("Approval detail", ex);
            await Ui.InvokeAsync(() => DetailErrorText = message).ConfigureAwait(false);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() => IsLoading = false).ConfigureAwait(false);
        }
    }

    public Task<bool> ApproveAsync(
        string requestId,
        int revision,
        string? reason = null,
        RememberedAuthorizationChoice? rememberedAuthorization = null,
        CancellationToken cancellationToken = default)
    {
        RememberedAuthorizationChoice? choice = rememberedAuthorization;
        if (choice is null && RememberAuthorization)
        {
            choice = new RememberedAuthorizationChoice
            {
                Enabled = true,
                Scope = string.IsNullOrWhiteSpace(RememberScope) ? "APP_AND_TARGET" : RememberScope,
                TtlSeconds = RememberTtlSeconds is >= 60 and <= 86400 ? RememberTtlSeconds : 3600,
            };
        }
        return DecideAsync(requestId, "APPROVE", revision, reason, choice, cancellationToken);
    }

    public async Task<bool> DenyAsync(
        string requestId,
        int revision,
        string reason,
        CancellationToken cancellationToken = default)
    {
        var trimmed = reason?.Trim() ?? "";
        if (trimmed.Length == 0)
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "A reason is required to deny an approval.";
                StatusMessageText = "DENY was not sent.";
            }).ConfigureAwait(false);
            return false;
        }
        return await DecideAsync(requestId, "DENY", revision, trimmed, null, cancellationToken).ConfigureAwait(false);
    }

    private async Task<bool> DecideAsync(
        string requestId,
        string decision,
        int revision,
        string? reason,
        RememberedAuthorizationChoice? rememberedAuthorization,
        CancellationToken cancellationToken)
    {
        await Ui.InvokeAsync(() =>
        {
            ErrorText = "";
            LastDecisionText = "";
        }).ConfigureAwait(false);
        if (!ApprovalEntryEnabled)
        {
            var explanation = ApprovalEntryExplanation;
            await Ui.InvokeAsync(() => ErrorText = explanation).ConfigureAwait(false);
            return false;
        }
        if (string.IsNullOrWhiteSpace(requestId))
        {
            await Ui.InvokeAsync(() => ErrorText = "A request_id is required before deciding an approval.").ConfigureAwait(false);
            return false;
        }
        if (revision < 0)
        {
            await Ui.InvokeAsync(() => ErrorText = "expected_revision must not be negative.").ConfigureAwait(false);
            return false;
        }
        var trimmedReason = string.IsNullOrWhiteSpace(reason) ? null : reason.Trim();
        if (decision == "DENY" && string.IsNullOrEmpty(trimmedReason))
        {
            await Ui.InvokeAsync(() => ErrorText = "A reason is required to deny an approval.").ConfigureAwait(false);
            return false;
        }
        if (trimmedReason is not null && trimmedReason.Length > 1024)
        {
            await Ui.InvokeAsync(() => ErrorText = "Decision reason must be at most 1024 characters.").ConfigureAwait(false);
            return false;
        }

        if (!_actionGate.Wait(0))
        {
            await Ui.InvokeAsync(() => ErrorText = "Another approval action is already in progress.").ConfigureAwait(false);
            return false;
        }
        Interlocked.Increment(ref _mutationVersion);
        try
        {
            await Ui.InvokeAsync(() => IsActionBusy = true).ConfigureAwait(false);
            await Ui.InvokeAsync(() => StatusMessageText = "Waiting for PAM re-authentication…").ConfigureAwait(false);
            var reauth = await _pam.ReauthenticateAsync(_passwordPrompt, cancellationToken).ConfigureAwait(false);
            if (!reauth.IsSuccess)
            {
                var hint = string.IsNullOrWhiteSpace(reauth.Hint) ? "" : $" {reauth.Hint}";
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = $"{reauth.Message}{hint}";
                    StatusMessageText = reauth.IsCancelled
                        ? $"Approval {decision} cancelled; no decision was sent."
                        : $"Approval {decision} failed during PAM re-authentication; no decision was sent.";
                }).ConfigureAwait(false);
                Notify(
                    reauth.IsCancelled ? "Approval cancelled" : "PAM re-authentication failed",
                    StatusMessageText,
                    reauth.IsCancelled ? NotificationSeverity.Warning : NotificationSeverity.Error);
                return false;
            }

            Interlocked.Increment(ref _mutationVersion);
            await Ui.InvokeAsync(() => StatusMessageText = $"Submitting {decision} to the daemon…").ConfigureAwait(false);
            ApprovalDecisionResponse result;
            try
            {
                result = await _client.CallAsync<ApprovalDecisionResponse>(
                        "approval.decide",
                        new ApprovalDecisionParams
                        {
                            RequestId = requestId,
                            Decision = decision,
                            ExpectedRevision = revision,
                            Reason = trimmedReason,
                            RememberedAuthorization = decision == "APPROVE" ? rememberedAuthorization : null,
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeDecisionError(ex);
                var shouldRefresh = RpcErrorMapper.IsApprovalRefreshError(ex);
                var wasSelected = string.Equals(SelectedRequestId, requestId, StringComparison.OrdinalIgnoreCase);
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = message;
                    StatusMessageText = ex.RpcCode == -32022
                        ? "Approval decision timed out; outcome unknown. Review the refreshed list before retrying."
                        : shouldRefresh
                            ? $"Approval {decision} was not applied. Pending list refreshed — review the latest revision before retrying."
                            : $"Approval {decision} failed.";
                }).ConfigureAwait(false);
                Notify(
                    ex.RpcCode == -32022 ? "Approval decision timed out" : "Approval decision failed",
                    message,
                    ex.RpcCode == -32022 ? NotificationSeverity.Warning : NotificationSeverity.Error);
                if (shouldRefresh)
                {
                    await RefreshPendingAsync(cancellationToken).ConfigureAwait(false);
                    await Ui.InvokeAsync(() => ErrorText = message).ConfigureAwait(false);
                    if (wasSelected)
                    {
                        await SelectAsync(requestId, cancellationToken).ConfigureAwait(false);
                        await Ui.InvokeAsync(() =>
                        {
                            if (string.IsNullOrWhiteSpace(DetailErrorText) && SelectedApproval is null)
                            {
                                ErrorText = message;
                            }
                        }).ConfigureAwait(false);
                    }
                }
                return false;
            }
            finally
            {
                Interlocked.Increment(ref _mutationVersion);
            }

            await Ui.InvokeAsync(() =>
            {
                LastDecisionText =
                    $"{result.Status} · request {result.RequestId} · revision {result.Revision} · " +
                    (result.CertificateReady ? "certificate ready" : $"certificate not ready (poll {result.PollAfterSeconds}s)");
                StatusMessageText = lastDecisionLabel(decision, result);
                RemoveRequest(result.RequestId);
                if (string.Equals(SelectedRequestId, result.RequestId, StringComparison.OrdinalIgnoreCase))
                {
                    SelectedApproval = null;
                    SelectedRequestId = null;
                }
            }).ConfigureAwait(false);
            Notify(
                decision == "APPROVE" ? "Approval decided" : "Approval denied",
                $"{result.Status}: request {result.RequestId} (revision {result.Revision}). " +
                (result.CertificateReady ? "Certificate ready." : "Certificate not ready yet; poll for status."),
                decision == "APPROVE" ? NotificationSeverity.Success : NotificationSeverity.Warning);
            return true;

            static string lastDecisionLabel(string decision, ApprovalDecisionResponse response) =>
                decision == "APPROVE"
                    ? $"APPROVE recorded: {response.Status}" + (response.CertificateReady ? " (certificate ready)" : " (certificate pending)")
                    : $"DENY recorded: {response.Status}";
        }
        catch (OperationCanceledException)
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "Approval decision was cancelled.";
                StatusMessageText = "Approval cancelled; no decision was sent.";
            }).ConfigureAwait(false);
            Notify("Approval cancelled", StatusMessageText, NotificationSeverity.Warning);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() => IsActionBusy = false).ConfigureAwait(false);
            _actionGate.Release();
            RaiseActionCompleted();
        }
    }

    private void RemoveRequest(string requestId)
    {
        for (var i = Approvals.Count - 1; i >= 0; i--)
        {
            if (string.Equals(Approvals[i].RequestId, requestId, StringComparison.OrdinalIgnoreCase))
            {
                Approvals.RemoveAt(i);
            }
        }
        _pagedOrder.RemoveAll(id => string.Equals(id, requestId, StringComparison.OrdinalIgnoreCase));
    }

    public static string DescribeDecisionError(DaemonRpcException ex) =>
        RpcErrorMapper.DescribeDecision(ex);

    public static string DescribeApprovalError(string operation, DaemonRpcException ex) =>
        RpcErrorMapper.DescribeApproval(operation, ex);

    private void RaiseActionCompleted()
    {
        if (Ui.CheckAccess())
        {
            ActionCompleted?.Invoke();
        }
        else
        {
            Ui.Post(() => ActionCompleted?.Invoke());
        }
    }

    private void Notify(string title, string message, NotificationSeverity severity)
    {
        var notification = new AppNotification(title, message, severity, DateTimeOffset.UtcNow);
        void Raise() => _notifications?.Notify(notification);
        if (Ui.CheckAccess())
        {
            Raise();
        }
        else
        {
            Ui.Post(Raise);
        }
    }
}
