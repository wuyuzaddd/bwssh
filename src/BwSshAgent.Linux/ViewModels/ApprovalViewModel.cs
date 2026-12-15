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
/// or stores PAM secrets.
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

    private bool _approvalEntryEnabled;
    private string _approvalEntryExplanation = "Loading device status…";
    private bool _isBusy;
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

    public ApprovalViewModel(
        IDaemonRpcClient client,
        IPasswordPrompt passwordPrompt,
        INotificationSink? notifications = null)
    {
        _client = client;
        _passwordPrompt = passwordPrompt;
        _notifications = notifications;
        _pam = new PamReauthService(client);
        Approvals = new ObservableCollection<ApprovalItemViewModel>();
    }

    public ObservableCollection<ApprovalItemViewModel> Approvals { get; }

    public string PermanentApprovalNotice => PermanentApprovalNoticeText;

    public bool ApprovalEntryEnabled
    {
        get => _approvalEntryEnabled;
        private set
        {
            if (SetProperty(ref _approvalEntryEnabled, value))
            {
                OnPropertyChanged(nameof(ApprovalEntryDisabled));
            }
        }
    }

    public bool ApprovalEntryDisabled => !ApprovalEntryEnabled;

    public string ApprovalEntryExplanation
    {
        get => _approvalEntryExplanation;
        private set => SetProperty(ref _approvalEntryExplanation, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set => SetProperty(ref _isBusy, value);
    }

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
    public void SetDeviceGate(bool enabled, string explanation)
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
    }

    public void ResetState()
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
    }

    public async Task<bool> RefreshPendingAsync(CancellationToken cancellationToken = default)
    {
        if (!ApprovalEntryEnabled)
        {
            StateText = "Disabled";
            ErrorText = "";
            return false;
        }
        var ok = await LoadPageAsync(reset: true, cursor: null, cancellationToken).ConfigureAwait(false);
        return ok;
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
        IsBusy = true;
        try
        {
            var result = await _client.CallAsync<ApprovalPendingResult>(
                    "approval.pending",
                    new ApprovalPendingParams { Limit = 50, Cursor = string.IsNullOrWhiteSpace(cursor) ? null : cursor },
                    cancellationToken)
                .ConfigureAwait(false);

            PollAfterSeconds = result.PollAfterSeconds;
            ServerTime = result.ServerTime;
            NextCursor = result.NextCursor;
            if (reset)
            {
                _pagedOrder.Clear();
                Approvals.Clear();
            }

            var newItems = new List<ApprovalItemViewModel>();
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
            ErrorText = DescribeApprovalError("Pending approvals", ex);
            StateText = "Error";
            return false;
        }
        finally
        {
            IsBusy = false;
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
            DetailErrorText = "A request_id is required.";
            return false;
        }
        if (!ApprovalEntryEnabled)
        {
            DetailErrorText = ApprovalEntryExplanation;
            return false;
        }
        IsBusy = true;
        DetailErrorText = "";
        try
        {
            var detail = await _client.CallAsync<ApprovalDetailResult>(
                    "approval.detail",
                    new ApprovalDetailParams { RequestId = requestId },
                    cancellationToken)
                .ConfigureAwait(false);
            SelectedRequestId = requestId;
            SelectedApproval = new ApprovalItemViewModel(detail);
            ServerTime = detail.ServerTime;
            return true;
        }
        catch (DaemonRpcException ex) when (ex.RpcCode == -32021 || ex.RpcErrorKind == DaemonRpcErrorKind.ApprovalConflict)
        {
            SelectedApproval = null;
            DetailErrorText = "Approval changed or is no longer pending (409). Refreshing the pending list — review the latest revision.";
            await RefreshPendingAsync(cancellationToken).ConfigureAwait(false);
            DetailErrorText = "Approval changed or is no longer pending (409). Pending list refreshed.";
            return false;
        }
        catch (DaemonRpcException ex)
        {
            DetailErrorText = DescribeApprovalError("Approval detail", ex);
            return false;
        }
        finally
        {
            IsBusy = false;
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

    public Task<bool> DenyAsync(
        string requestId,
        int revision,
        string reason,
        CancellationToken cancellationToken = default)
    {
        var trimmed = reason?.Trim() ?? "";
        if (trimmed.Length == 0)
        {
            ErrorText = "A reason is required to deny an approval.";
            StatusMessageText = "DENY was not sent.";
            return Task.FromResult(false);
        }
        return DecideAsync(requestId, "DENY", revision, trimmed, null, cancellationToken);
    }

    private async Task<bool> DecideAsync(
        string requestId,
        string decision,
        int revision,
        string? reason,
        RememberedAuthorizationChoice? rememberedAuthorization,
        CancellationToken cancellationToken)
    {
        ErrorText = "";
        LastDecisionText = "";
        if (!ApprovalEntryEnabled)
        {
            ErrorText = ApprovalEntryExplanation;
            return false;
        }
        if (string.IsNullOrWhiteSpace(requestId))
        {
            ErrorText = "A request_id is required before deciding an approval.";
            return false;
        }
        if (revision < 0)
        {
            ErrorText = "expected_revision must not be negative.";
            return false;
        }
        var trimmedReason = string.IsNullOrWhiteSpace(reason) ? null : reason.Trim();
        if (decision == "DENY" && string.IsNullOrEmpty(trimmedReason))
        {
            ErrorText = "A reason is required to deny an approval.";
            return false;
        }
        if (trimmedReason is not null && trimmedReason.Length > 1024)
        {
            ErrorText = "Decision reason must be at most 1024 characters.";
            return false;
        }

        IsBusy = true;
        try
        {
            StatusMessageText = "Waiting for PAM re-authentication…";
            var reauth = await _pam.ReauthenticateAsync(_passwordPrompt, cancellationToken).ConfigureAwait(false);
            if (!reauth.IsSuccess)
            {
                var hint = string.IsNullOrWhiteSpace(reauth.Hint) ? "" : $" {reauth.Hint}";
                ErrorText = $"{reauth.Message}{hint}";
                StatusMessageText = reauth.IsCancelled
                    ? $"Approval {decision} cancelled; no decision was sent."
                    : $"Approval {decision} failed during PAM re-authentication; no decision was sent.";
                Notify(
                    reauth.IsCancelled ? "Approval cancelled" : "PAM re-authentication failed",
                    StatusMessageText,
                    reauth.IsCancelled ? NotificationSeverity.Warning : NotificationSeverity.Error);
                return false;
            }

            StatusMessageText = $"Submitting {decision} to the daemon…";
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
                var shouldRefresh = ex.RpcCode is -32021 or -32022 or -32004 ||
                    ex.RpcErrorKind is DaemonRpcErrorKind.ApprovalConflict or DaemonRpcErrorKind.ApprovalTimeout or DaemonRpcErrorKind.NotFound;
                var wasSelected = string.Equals(SelectedRequestId, requestId, StringComparison.OrdinalIgnoreCase);
                ErrorText = message;
                StatusMessageText = ex.RpcCode == -32022
                    ? "Approval decision timed out; outcome unknown. Review the refreshed list before retrying."
                    : shouldRefresh
                        ? $"Approval {decision} was not applied. Pending list refreshed — review the latest revision before retrying."
                        : $"Approval {decision} failed.";
                Notify(
                    ex.RpcCode == -32022 ? "Approval decision timed out" : "Approval decision failed",
                    message,
                    ex.RpcCode == -32022 ? NotificationSeverity.Warning : NotificationSeverity.Error);
                if (shouldRefresh)
                {
                    await RefreshPendingAsync(cancellationToken).ConfigureAwait(false);
                    ErrorText = message;
                    if (wasSelected)
                    {
                        await SelectAsync(requestId, cancellationToken).ConfigureAwait(false);
                        if (string.IsNullOrWhiteSpace(DetailErrorText) && SelectedApproval is null)
                        {
                            ErrorText = message;
                        }
                    }
                }
                return false;
            }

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
            ErrorText = "Approval decision was cancelled.";
            StatusMessageText = "Approval cancelled; no decision was sent.";
            Notify("Approval cancelled", StatusMessageText, NotificationSeverity.Warning);
            return false;
        }
        finally
        {
            IsBusy = false;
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

    public static string DescribeDecisionError(DaemonRpcException ex)
    {
        if (ex.Kind != DaemonErrorKind.Rpc)
        {
            return ex.Kind switch
            {
                DaemonErrorKind.ConnectionFailed => $"Approval decision failed: daemon unavailable: {ex.Message}",
                DaemonErrorKind.Timeout => $"Approval decision timed out: daemon did not respond: {ex.Message}",
                DaemonErrorKind.Disconnected => $"Approval decision failed: daemon disconnected: {ex.Message}",
                DaemonErrorKind.Protocol => $"Approval decision failed: protocol error: {ex.Message}",
                DaemonErrorKind.Configuration => $"Approval decision failed: configuration error: {ex.Message}",
                _ => $"Approval decision failed: {ex.Message}",
            };
        }

        if (ex.RpcCode == -32003 || ex.RpcErrorKind == DaemonRpcErrorKind.Forbidden)
        {
            var lower = ex.Message.ToLowerInvariant();
            if (lower.Contains("single-device") || lower.Contains("single_device"))
            {
                return $"Single-Device Mode rejected this decision (403): {ex.Message}";
            }
            if (lower.Contains("two-person") || lower.Contains("two_person") || lower.Contains("second approver"))
            {
                return $"Two-person approval rule rejected this decision (403): {ex.Message}";
            }
            if (lower.Contains("routing") || lower.Contains("fallback") || lower.Contains("exclusive approval window"))
            {
                return $"Approval routing/fallback denied (403): {ex.Message}";
            }
            return $"Approval is not permitted (403): {ex.Message}";
        }
        if (ex.RpcCode == -32001 || ex.RpcErrorKind == DaemonRpcErrorKind.Unauthorized)
        {
            return $"Approver authentication failed (401): {ex.Message} Refresh the short-lived approver token and retry.";
        }
        if (ex.RpcCode == -32020 || ex.RpcErrorKind == DaemonRpcErrorKind.ApprovalReauthRequired)
        {
            return $"PAM re-authentication is required or stale (-32020): {ex.Message} Re-authenticate and retry.";
        }
        if (ex.RpcCode == -32021 || ex.RpcErrorKind == DaemonRpcErrorKind.ApprovalConflict)
        {
            var lower = ex.Message.ToLowerInvariant();
            if (lower.Contains("single-device") || lower.Contains("single_device"))
            {
                return $"Single-Device Mode rejected this decision (409): {ex.Message} List refreshed; review the latest revision and policy.";
            }
            if (lower.Contains("two-person") || lower.Contains("two_person") || lower.Contains("second approver"))
            {
                return $"Two-person approval rule rejected this decision (409): {ex.Message} List refreshed; review the latest revision and policy.";
            }
            if (lower.Contains("routing") || lower.Contains("fallback") || lower.Contains("exclusive approval window"))
            {
                return $"Approval routing/fallback denied (409): {ex.Message} List refreshed; review the latest revision and fallback window.";
            }
            return $"Approval conflict (409): {ex.Message} List refreshed; review the latest revision before retrying.";
        }
        if (ex.RpcCode == -32022 || ex.RpcErrorKind == DaemonRpcErrorKind.ApprovalTimeout)
        {
            return $"Approval request timed out: {ex.Message} Refresh before retrying.";
        }
        if (ex.RpcCode == -32004 || ex.RpcErrorKind == DaemonRpcErrorKind.NotFound)
        {
            return $"Approval request not found or expired (404): {ex.Message}";
        }
        if (ex.RpcErrorKind == DaemonRpcErrorKind.InvalidParams)
        {
            return $"Approval request rejected (invalid parameters): {ex.Message}";
        }
        return $"Approval decision failed: {ex.Message}";
    }

    public static string DescribeApprovalError(string operation, DaemonRpcException ex)
    {
        if (ex.Kind != DaemonErrorKind.Rpc)
        {
            return ex.Kind switch
            {
                DaemonErrorKind.ConnectionFailed => $"{operation}: daemon unavailable: {ex.Message}",
                DaemonErrorKind.Timeout => $"{operation}: daemon timed out: {ex.Message}",
                DaemonErrorKind.Disconnected => $"{operation}: daemon disconnected: {ex.Message}",
                DaemonErrorKind.Protocol => $"{operation}: protocol error: {ex.Message}",
                DaemonErrorKind.Configuration => $"{operation}: configuration error: {ex.Message}",
                _ => $"{operation}: {ex.Message}",
            };
        }
        return ex.RpcCode switch
        {
            -32001 => $"{operation}: approver authentication failed (401): {ex.Message} Refresh the short-lived approver token or re-enroll.",
            -32003 => $"{operation}: approval entry forbidden (403): {ex.Message}",
            -32004 => $"{operation}: approval not found (404): {ex.Message}",
            -32020 => $"{operation}: PAM re-authentication required (-32020): {ex.Message}",
            -32021 => $"{operation}: approval conflict (409): {ex.Message} Refresh and retry with the latest revision.",
            -32022 => $"{operation}: approval request timed out: {ex.Message}",
            _ => ex.RpcErrorKind switch
            {
                DaemonRpcErrorKind.Unauthorized => $"{operation}: authorization error (401): {ex.Message}",
                DaemonRpcErrorKind.Forbidden => $"{operation}: access denied (403): {ex.Message}",
                DaemonRpcErrorKind.NotFound => $"{operation}: not found (404): {ex.Message}",
                DaemonRpcErrorKind.InvalidParams => $"{operation}: invalid request: {ex.Message}",
                DaemonRpcErrorKind.Unavailable => $"{operation}: daemon error: {ex.Message}",
                _ => $"{operation}: daemon RPC error ({ex.RpcCode}): {ex.Message}",
            },
        };
    }

    private void Notify(string title, string message, NotificationSeverity severity)
    {
        _notifications?.Notify(new AppNotification(
            title,
            message,
            severity,
            DateTimeOffset.UtcNow));
    }
}
