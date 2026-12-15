using System.Collections.ObjectModel;
using System.Globalization;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;

namespace BwSshAgent.Linux.ViewModels;

public sealed class LocalGrantItemViewModel
{
    public LocalGrantItemViewModel(LocalGrantView grant, DateTimeOffset now)
    {
        Grant = grant;
        var remaining = grant.ExpiresAt - now;
        if (remaining <= TimeSpan.Zero)
        {
            RemainingText = "expired";
        }
        else if (remaining.Days > 0)
        {
            RemainingText = $"{remaining.Days}d {remaining.Hours}h {remaining.Minutes}m";
        }
        else if (remaining.Hours > 0)
        {
            RemainingText = $"{remaining.Hours}h {remaining.Minutes}m {remaining.Seconds}s";
        }
        else
        {
            RemainingText = $"{remaining.Minutes}m {remaining.Seconds}s";
        }
    }

    public LocalGrantView Grant { get; }

    public string GrantId => Grant.GrantId;
    public string TargetUuid => Grant.TargetUuid;
    public string Principal => Grant.Principal;
    public string ProcessIdentity => Grant.ProcessIdentity;
    public string DeviceUuid => Grant.DeviceUuid;
    public string PublicKeyFingerprintSha256 => Grant.PublicKeyFingerprintSha256;
    public string SignatureKeyIdText => string.IsNullOrWhiteSpace(Grant.SignatureKeyId) ? "—" : Grant.SignatureKeyId!;
    public string IssuedText => FormatTimestamp(Grant.IssuedAt);
    public string ExpiresText => FormatTimestamp(Grant.ExpiresAt);
    public string RemainingText { get; }

    public string ScopeText =>
        $"device {Grant.DeviceUuid} · process {Grant.ProcessIdentity} · target {Grant.TargetUuid} · principal {Grant.Principal} · key {Grant.PublicKeyFingerprintSha256}";

    public string SummaryText =>
        $"{Grant.GrantId} · {Grant.Principal}@{Grant.TargetUuid} · expires {FormatTimestamp(Grant.ExpiresAt)} ({RemainingText}) · runtime-only";

    private static string FormatTimestamp(DateTimeOffset timestamp) =>
        timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
}

/// <summary>
/// LocalGrant and auto-sign management view model. It shows non-secret scope,
/// TTL/status/expiry metadata and performs enable/reenable/reauth/clear through
/// daemon RPC with PAM re-authentication. Private keys, signatures and tokens
/// are never requested, displayed or stored.
/// </summary>
public sealed class LocalGrantViewModel : ViewModelBase
{
    public const string RuntimeOnlyNoticeText =
        "LocalGrants are runtime-only (daemon memory + 0600 runtime file): cleared on daemon restart, reboot, lock/suspend/logout or revocation.";
    public const string PermanentApprovalNoticeText =
        "永久批准 ≠ 永久证书 — remembered authorization never extends certificate TTL.";

    private readonly IDaemonRpcClient _client;
    private readonly IPasswordPrompt _passwordPrompt;
    private readonly INotificationSink? _notifications;
    private readonly PamReauthService _pam;
    private readonly Func<DateTimeOffset> _utcNow;

    private bool _isBusy;
    private string _stateText = "Loading";
    private string _errorText = "";
    private string _statusMessageText = "";
    private string _lastActionText = "";
    private string _autoSignStatusText = "—";
    private string _reauthStatusText = "—";
    private string _ttlText = "—";
    private string _activeGrantCountText = "—";
    private string _lastClearText = "—";
    private string _lastReauthText = "—";
    private string _storePathText = "—";
    private string _clearReasonHintText = "";
    private string _deviceInvalidationHintText = "";
    private int _enableTtlMinutes = 15;
    private string _reauthPurpose = "manual";
    private bool _autoSignEnabled;
    private LocalGrantItemViewModel? _selectedGrant;

    public LocalGrantViewModel(
        IDaemonRpcClient client,
        IPasswordPrompt passwordPrompt,
        INotificationSink? notifications = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        _client = client;
        _passwordPrompt = passwordPrompt;
        _notifications = notifications;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _pam = new PamReauthService(client);
        Grants = new ObservableCollection<LocalGrantItemViewModel>();
    }

    public ObservableCollection<LocalGrantItemViewModel> Grants { get; }

    public LocalGrantItemViewModel? SelectedGrant
    {
        get => _selectedGrant;
        private set
        {
            if (SetProperty(ref _selectedGrant, value))
            {
                OnPropertyChanged(nameof(HasSelectedGrant));
                OnPropertyChanged(nameof(SelectedGrantText));
            }
        }
    }

    public bool HasSelectedGrant => SelectedGrant is not null;

    public string SelectedGrantText => SelectedGrant is null
        ? "No grant selected."
        : $"{SelectedGrant.GrantId} · {SelectedGrant.ScopeText} · issued {SelectedGrant.IssuedText} · expires {SelectedGrant.ExpiresText} ({SelectedGrant.RemainingText})";

    public string RuntimeOnlyNotice => RuntimeOnlyNoticeText;
    public string PermanentApprovalNotice => PermanentApprovalNoticeText;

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

    public string LastActionText
    {
        get => _lastActionText;
        private set => SetProperty(ref _lastActionText, value);
    }

    public bool AutoSignEnabled
    {
        get => _autoSignEnabled;
        private set
        {
            if (SetProperty(ref _autoSignEnabled, value))
            {
                OnPropertyChanged(nameof(ReenableNeeded));
            }
        }
    }

    public bool ReenableNeeded => !AutoSignEnabled;

    public string AutoSignStatusText
    {
        get => _autoSignStatusText;
        private set => SetProperty(ref _autoSignStatusText, value);
    }

    public string ReauthStatusText
    {
        get => _reauthStatusText;
        private set => SetProperty(ref _reauthStatusText, value);
    }

    public string TtlText
    {
        get => _ttlText;
        private set => SetProperty(ref _ttlText, value);
    }

    public string ActiveGrantCountText
    {
        get => _activeGrantCountText;
        private set => SetProperty(ref _activeGrantCountText, value);
    }

    public string LastClearText
    {
        get => _lastClearText;
        private set => SetProperty(ref _lastClearText, value);
    }

    public string LastReauthText
    {
        get => _lastReauthText;
        private set => SetProperty(ref _lastReauthText, value);
    }

    public string StorePathText
    {
        get => _storePathText;
        private set => SetProperty(ref _storePathText, value);
    }

    public string ClearReasonHintText
    {
        get => _clearReasonHintText;
        private set
        {
            if (SetProperty(ref _clearReasonHintText, value))
            {
                OnPropertyChanged(nameof(HasClearReasonHint));
            }
        }
    }

    public bool HasClearReasonHint => !string.IsNullOrWhiteSpace(ClearReasonHintText);

    public string DeviceInvalidationHintText
    {
        get => _deviceInvalidationHintText;
        private set
        {
            if (SetProperty(ref _deviceInvalidationHintText, value))
            {
                OnPropertyChanged(nameof(HasDeviceInvalidationHint));
            }
        }
    }

    public bool HasDeviceInvalidationHint => !string.IsNullOrWhiteSpace(DeviceInvalidationHintText);

    public int EnableTtlMinutes
    {
        get => _enableTtlMinutes;
        set => SetProperty(ref _enableTtlMinutes, value);
    }

    public string ReauthPurpose
    {
        get => _reauthPurpose;
        set => SetProperty(ref _reauthPurpose, value);
    }

    public void SetDeviceRevocationHint(bool revoked, bool approvalRevoked, string? reason)
    {
        if (revoked)
        {
            var suffix = string.IsNullOrWhiteSpace(reason) ? "" : $" Reason: {reason}.";
            DeviceInvalidationHintText =
                "Device revoked: LocalGrants cleared and auto-sign disabled. Re-enroll and re-enable with PAM re-authentication." + suffix;
        }
        else if (approvalRevoked)
        {
            var suffix = string.IsNullOrWhiteSpace(reason) ? "" : $" Reason: {reason}.";
            DeviceInvalidationHintText =
                "Approval capability revoked: LocalGrants cleared and auto-sign disabled. Ask the CA to reassign this device, then re-authenticate." + suffix;
        }
        else
        {
            DeviceInvalidationHintText = "";
        }
    }

    public void ResetState()
    {
        ErrorText = "";
        StatusMessageText = "";
        LastActionText = "";
        AutoSignStatusText = "—";
        ReauthStatusText = "—";
        TtlText = "—";
        ActiveGrantCountText = "—";
        LastClearText = "—";
        LastReauthText = "—";
        StorePathText = "—";
        ClearReasonHintText = "";
        DeviceInvalidationHintText = "";
        SelectedGrant = null;
        Grants.Clear();
        StateText = "Loading";
    }

    public void SetUnavailable(string stateText, string? errorText = null)
    {
        Grants.Clear();
        StateText = stateText;
        ErrorText = errorText ?? "";
    }

    public async Task<bool> RefreshAsync(CancellationToken cancellationToken = default)
    {
        IsBusy = true;
        try
        {
            var list = await _client.CallAsync<LocalGrantListResult>("localgrant.list", new { }, cancellationToken)
                .ConfigureAwait(false);
            var statusResult = await _client.CallAsync<LocalGrantStatusResult>("localgrant.status", new { }, cancellationToken)
                .ConfigureAwait(false);

            Grants.Clear();
            SelectedGrant = null;
            foreach (var grant in list.Grants)
            {
                Grants.Add(new LocalGrantItemViewModel(grant, list.Now));
            }
            ApplyStatus(statusResult.Status);
            StateText = Grants.Count == 0 ? "No active LocalGrants" : "Ready";
            ErrorText = "";
            return true;
        }
        catch (DaemonRpcException ex)
        {
            StateText = "Error";
            ErrorText = DescribeLocalGrantError("LocalGrant refresh", ex);
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<bool> GetGrantAsync(string grantId, CancellationToken cancellationToken = default)
    {
        ErrorText = "";
        if (string.IsNullOrWhiteSpace(grantId))
        {
            ErrorText = "A grant_id is required.";
            return false;
        }
        IsBusy = true;
        try
        {
            var result = await _client.CallAsync<LocalGrantStatusResult>(
                    "localgrant.get",
                    new LocalGrantGetParams { GrantId = grantId },
                    cancellationToken)
                .ConfigureAwait(false);
            ApplyStatus(result.Status);
            if (result.Grant is null)
            {
                SelectedGrant = null;
                ErrorText = "LocalGrant not found or expired.";
                return false;
            }
            SelectedGrant = new LocalGrantItemViewModel(result.Grant, result.Now);
            return true;
        }
        catch (DaemonRpcException ex)
        {
            SelectedGrant = null;
            ErrorText = DescribeLocalGrantError("LocalGrant get", ex);
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ApplyStatus(LocalGrantStatus status)
    {
        AutoSignEnabled = status.AutoSignEnabled;
        AutoSignStatusText = status.AutoSignEnabled ? "Enabled" : "Disabled";
        ReauthStatusText = status.RequiresReauth
            ? "Yes — PAM re-authentication required"
            : status.Reauthenticated ? "No — recently authenticated" : "No";
        TtlText =
            $"current {status.TtlMinutes} min · default {status.DefaultTtlMinutes} min · range {status.MinTtlMinutes}–{status.MaxTtlMinutes} min (max 24h)";
        ActiveGrantCountText = $"{status.ActiveGrantCount} active";
        LastClearText = status.LastClearAt is null && string.IsNullOrWhiteSpace(status.LastClearReason)
            ? "Never"
            : $"reason {status.LastClearReason ?? "unknown"} · {FormatTimestamp(status.LastClearAt)}";
        LastReauthText = status.ReauthenticatedAt is null
            ? "Never"
            : $"{FormatTimestamp(status.ReauthenticatedAt)} · purpose {status.LastReauthPurpose ?? "unknown"}";
        StorePathText = string.IsNullOrWhiteSpace(status.StorePath) ? "—" : status.StorePath!;
        ClearReasonHintText = BuildClearReasonHint(status);
        if (status.TtlMinutes is >= 1 and <= 1440)
        {
            EnableTtlMinutes = status.TtlMinutes;
        }
    }

    private static string BuildClearReasonHint(LocalGrantStatus status)
    {
        if (string.IsNullOrWhiteSpace(status.LastClearReason) && !status.RequiresReauth)
        {
            return "";
        }
        var reason = status.LastClearReason ?? "";
        var text = reason switch
        {
            "lock" => "Screen lock cleared LocalGrants; PAM re-authentication is required before auto-sign is used again.",
            "idle" => "Idle lock cleared LocalGrants; PAM re-authentication is required before auto-sign is used again.",
            "suspend" => "System suspend cleared LocalGrants; PAM re-authentication is required after resume.",
            "unlock" => "Session unlock cleared LocalGrants; PAM re-authentication is required before auto-sign is used again.",
            "resume" => "System resume cleared LocalGrants; PAM re-authentication is required before auto-sign is used again.",
            "session_active" => "Session became active after idle; LocalGrants were cleared and PAM re-authentication is required.",
            "logout" or "session_end" => "Logout/session end cleared LocalGrants and disabled auto-sign; re-enable with PAM re-authentication.",
            "device_revoked" => "Device or approval-capability revocation cleared LocalGrants and disabled auto-sign.",
            "identity_changed" => "Re-enrollment/identity change cleared LocalGrants and disabled auto-sign.",
            "manual_revoke" => "LocalGrants were manually cleared; PAM re-authentication is required before auto-sign is used again.",
            "disable_auto_sign" => "LocalGrants were cleared and auto-sign was manually disabled.",
            "shutdown" => "Daemon shutdown/restart cleared runtime-only LocalGrants; auto-sign is disabled by default.",
            _ => status.RequiresReauth
                ? "PAM re-authentication is required before auto-sign is enabled or used."
                : "",
        };
        if (status.LastClearAt is not null && !string.IsNullOrWhiteSpace(reason))
        {
            text += $" (last clear: {reason} at {FormatTimestamp(status.LastClearAt)})";
        }
        return text;
    }

    public async Task<bool> EnableAutoSignAsync(
        int ttlMinutes,
        bool confirmed,
        bool reenable = false,
        CancellationToken cancellationToken = default)
    {
        ErrorText = "";
        LastActionText = "";
        if (!confirmed)
        {
            ErrorText = "Auto-sign requires explicit secondary confirmation (confirmed=true); no PAM prompt or change was attempted.";
            StatusMessageText = "Auto-sign was not changed.";
            return false;
        }
        if (ttlMinutes is < 1 or > 1440)
        {
            ErrorText = "LocalGrant TTL must be between 1 and 1440 minutes.";
            StatusMessageText = "Auto-sign was not changed.";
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
                StatusMessageText = reenable
                    ? "Auto-sign re-enable cancelled/failed; no state changed."
                    : "Auto-sign enable cancelled/failed; no state changed.";
                Notify(
                    reauth.IsCancelled ? "Auto-sign cancelled" : "PAM re-authentication failed",
                    StatusMessageText,
                    reauth.IsCancelled ? NotificationSeverity.Warning : NotificationSeverity.Error);
                return false;
            }

            var method = reenable ? "localgrant.reenable" : "localgrant.enable";
            StatusMessageText = reenable ? "Re-enabling LocalGrant auto-sign…" : "Enabling LocalGrant auto-sign…";
            try
            {
                var result = await _client.CallAsync<LocalGrantEnableResult>(
                        method,
                        new LocalGrantEnableParams { Confirmed = true, TtlMinutes = ttlMinutes },
                        cancellationToken)
                    .ConfigureAwait(false);
                ApplyStatus(result.Status);
                LastActionText =
                    $"{(reenable ? "Re-enabled" : "Enabled")} auto-sign at {FormatTimestamp(result.ReauthenticatedAt)} with TTL {ttlMinutes} min";
                StatusMessageText = LastActionText + ". " + RuntimeOnlyNoticeText + " " + PermanentApprovalNoticeText;
                Notify(
                    reenable ? "Auto-sign re-enabled" : "Auto-sign enabled",
                    $"{LastActionText}. Certificate TTL is still governed by CA policy (永久批准 ≠ 永久证书).",
                    NotificationSeverity.Success);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                ErrorText = DescribeLocalGrantError(reenable ? "LocalGrant reenable" : "LocalGrant enable", ex);
                StatusMessageText = reenable
                    ? "Auto-sign re-enable failed; no state changed."
                    : "Auto-sign enable failed; no state changed.";
                Notify("LocalGrant auto-sign failed", ErrorText, NotificationSeverity.Error);
                return false;
            }
        }
        catch (OperationCanceledException)
        {
            ErrorText = "LocalGrant auto-sign operation was cancelled.";
            StatusMessageText = "Auto-sign was not changed.";
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<bool> ReauthenticateAsync(
        string? purpose = null,
        CancellationToken cancellationToken = default)
    {
        ErrorText = "";
        LastActionText = "";
        var selectedPurpose = string.IsNullOrWhiteSpace(purpose) ? ReauthPurpose : purpose!;
        if (selectedPurpose is not ("manual" or "unlock" or "resume"))
        {
            ErrorText = "Re-authentication purpose must be manual, unlock or resume.";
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
                StatusMessageText = "LocalGrant re-authentication did not complete; no state changed.";
                Notify(
                    reauth.IsCancelled ? "LocalGrant re-authentication cancelled" : "PAM re-authentication failed",
                    StatusMessageText,
                    reauth.IsCancelled ? NotificationSeverity.Warning : NotificationSeverity.Error);
                return false;
            }

            try
            {
                var result = await _client.CallAsync<LocalGrantReauthResult>(
                        "localgrant.reauth",
                        new LocalGrantReauthParams { Purpose = selectedPurpose },
                        cancellationToken)
                    .ConfigureAwait(false);
                ApplyStatus(result.Status);
                LastActionText =
                    $"Re-authenticated LocalGrant for purpose {result.Purpose}" +
                    (result.ReauthenticatedAt is null ? "" : $" at {FormatTimestamp(result.ReauthenticatedAt)}");
                StatusMessageText = LastActionText + ".";
                Notify("LocalGrant re-authenticated", StatusMessageText, NotificationSeverity.Success);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                ErrorText = DescribeLocalGrantError("LocalGrant reauth", ex);
                StatusMessageText = "LocalGrant re-authentication failed; no state changed.";
                Notify("LocalGrant re-authentication failed", ErrorText, NotificationSeverity.Error);
                return false;
            }
        }
        catch (OperationCanceledException)
        {
            ErrorText = "LocalGrant re-authentication was cancelled.";
            StatusMessageText = "LocalGrant re-authentication did not complete; no state changed.";
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<bool> ClearAsync(bool disableAutoSign = false, CancellationToken cancellationToken = default)
    {
        ErrorText = "";
        LastActionText = "";
        IsBusy = true;
        try
        {
            StatusMessageText = disableAutoSign
                ? "Clearing LocalGrants and disabling auto-sign…"
                : "Clearing LocalGrants…";
            try
            {
                var result = await _client.CallAsync<LocalGrantClearResult>(
                        "localgrant.clear",
                        new LocalGrantClearParams { DisableAutoSign = disableAutoSign },
                        cancellationToken)
                    .ConfigureAwait(false);
                Grants.Clear();
                ApplyStatus(result.Status);
                LastActionText =
                    $"Cleared {result.ClearedGrants} LocalGrant(s)" +
                    (disableAutoSign ? " and disabled auto-sign" : "") +
                    (result.Status.RequiresReauth ? "; PAM re-authentication is required before auto-sign is used again" : "");
                StatusMessageText = LastActionText + ". " + RuntimeOnlyNoticeText + " " + PermanentApprovalNoticeText;
                Notify("LocalGrants cleared", LastActionText, NotificationSeverity.Warning);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                ErrorText = DescribeLocalGrantError("LocalGrant clear", ex);
                StatusMessageText = "LocalGrant clear failed.";
                Notify("LocalGrant clear failed", ErrorText, NotificationSeverity.Error);
                return false;
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    public static string DescribeLocalGrantError(string operation, DaemonRpcException ex)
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
            -32030 => $"{operation}: PAM re-authentication with PASSWORD is required (-32030): {ex.Message}",
            -32004 => $"{operation}: LocalGrant not found or expired (404): {ex.Message}",
            -32010 or -32011 or -32012 or -32013 or -32014 or -32015 or -32016 or -32017 =>
                $"{operation}: {PamReauthService.FromRpcFailure(ex).Message} {PamReauthService.FromRpcFailure(ex).Hint}".Trim(),
            _ => ex.RpcErrorKind switch
            {
                DaemonRpcErrorKind.InvalidParams => $"{operation}: invalid request: {ex.Message}",
                DaemonRpcErrorKind.Unauthorized => $"{operation}: authorization error (401): {ex.Message}",
                DaemonRpcErrorKind.Forbidden => $"{operation}: access denied (403): {ex.Message}",
                DaemonRpcErrorKind.NotFound => $"{operation}: not found (404): {ex.Message}",
                DaemonRpcErrorKind.Unavailable => $"{operation}: daemon error: {ex.Message}",
                _ => $"{operation}: daemon RPC error ({ex.RpcCode}): {ex.Message}",
            },
        };
    }

    private static string FormatTimestamp(DateTimeOffset? timestamp) =>
        timestamp is null
            ? "—"
            : timestamp.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

    private void Notify(string title, string message, NotificationSeverity severity)
    {
        _notifications?.Notify(new AppNotification(title, message, severity, _utcNow()));
    }
}
