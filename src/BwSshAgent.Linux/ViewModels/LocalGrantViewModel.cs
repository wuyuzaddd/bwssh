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
/// are never requested, displayed or stored. Bound-state changes are marshaled
/// through the injected UI dispatcher; polling/loading and mutations are gated
/// separately.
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
    private readonly SemaphoreSlim _actionGate = new(1, 1);
    private readonly object _loadStateGate = new();

    private int _activeLoads;
    private int _mutationVersion;
    private int _loadVersion;
    private bool _isLoading;
    private bool _isActionBusy;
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
        Func<DateTimeOffset>? utcNow = null,
        IUiDispatcher? uiDispatcher = null)
        : base(uiDispatcher)
    {
        _client = client;
        _passwordPrompt = passwordPrompt;
        _notifications = notifications;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _pam = new PamReauthService(client, Ui);
        Grants = new UiBoundObservableCollection<LocalGrantItemViewModel>(Ui);
    }

    public ObservableCollection<LocalGrantItemViewModel> Grants { get; }

    /// <summary>Raised after a LocalGrant mutation action finishes for immediate refresh.</summary>
    public event Action? ActionCompleted;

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

    /// <summary>Background list/status load state; never gates action buttons.</summary>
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

    /// <summary>True while a LocalGrant mutation holds the action gate.</summary>
    public bool IsActionBusy
    {
        get => _isActionBusy;
        private set
        {
            if (SetProperty(ref _isActionBusy, value))
            {
                OnPropertyChanged(nameof(IsBusy));
                OnPropertyChanged(nameof(ActionButtonsEnabled));
            }
        }
    }

    public bool IsBusy => IsLoading || IsActionBusy;
    public bool ActionButtonsEnabled => !IsActionBusy;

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

    public void SetDeviceRevocationHint(bool revoked, bool approvalRevoked, string? reason) => Ui.Invoke(() =>
    {
        string nextHint;
        if (revoked)
        {
            var suffix = string.IsNullOrWhiteSpace(reason) ? "" : $" Reason: {reason}.";
            nextHint =
                "Device revoked: LocalGrants cleared and auto-sign disabled. Re-enroll and re-enable with PAM re-authentication." + suffix;
        }
        else if (approvalRevoked)
        {
            var suffix = string.IsNullOrWhiteSpace(reason) ? "" : $" Reason: {reason}.";
            nextHint =
                "Approval capability revoked: LocalGrants cleared and auto-sign disabled. Ask the CA to reassign this device, then re-authenticate." + suffix;
        }
        else
        {
            nextHint = "";
        }
        if (!string.Equals(nextHint, DeviceInvalidationHintText, StringComparison.Ordinal))
        {
            BumpMutationVersion();
            DeviceInvalidationHintText = nextHint;
        }
    });

    public void ResetState() => Ui.Invoke(() =>
    {
        InvalidateLoads();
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
    });

    public void SetUnavailable(string stateText, string? errorText = null)
    {
        InvalidateLoads();
        Ui.Invoke(() =>
        {
            Grants.Clear();
            SelectedGrant = null;
            StateText = stateText;
            ErrorText = errorText ?? "";
        });
    }

    public async Task<bool> RefreshAsync(CancellationToken cancellationToken = default)
    {
        var token = BeginLoad();
        try
        {
            var list = await _client.CallAsync<LocalGrantListResult>("localgrant.list", new { }, cancellationToken)
                .ConfigureAwait(false);
            var statusResult = await _client.CallAsync<LocalGrantStatusResult>("localgrant.status", new { }, cancellationToken)
                .ConfigureAwait(false);

            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    return;
                }
                Grants.Clear();
                SelectedGrant = null;
                foreach (var grant in list.Grants)
                {
                    Grants.Add(new LocalGrantItemViewModel(grant, list.Now));
                }
                ApplyStatus(statusResult.Status);
                StateText = Grants.Count == 0 ? "No active LocalGrants" : "Ready";
                ErrorText = "";
            }).ConfigureAwait(false);
            return true;
        }
        catch (DaemonRpcException ex)
        {
            var message = DescribeLocalGrantError("LocalGrant refresh", ex);
            var stale = false;
            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    stale = true;
                    return;
                }
                StateText = "Error";
                ErrorText = message;
            }).ConfigureAwait(false);
            return stale;
        }
        finally
        {
            EndLoad();
        }
    }

    /// <summary>
    /// Background status poll used by the open-window auto-refresh loop. It only
    /// calls localgrant.status, applies lock/clear/expiry/revocation transitions
    /// and prunes expired grants without requiring manual Refresh.
    /// </summary>
    public async Task<bool> PollStatusAsync(CancellationToken cancellationToken = default)
    {
        var token = BeginLoad();
        try
        {
            var statusResult = await _client.CallAsync<LocalGrantStatusResult>(
                    "localgrant.status",
                    new { },
                    cancellationToken)
                .ConfigureAwait(false);
            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    return;
                }
                ApplyStatus(statusResult.Status);
                var now = statusResult.Now == default ? _utcNow() : statusResult.Now;
                for (var i = Grants.Count - 1; i >= 0; i--)
                {
                    if (Grants[i].Grant.ExpiresAt <= now)
                    {
                        if (SelectedGrant is not null &&
                            string.Equals(SelectedGrant.GrantId, Grants[i].GrantId, StringComparison.OrdinalIgnoreCase))
                        {
                            SelectedGrant = null;
                        }
                        Grants.RemoveAt(i);
                    }
                }
                if (statusResult.Status.ActiveGrantCount == 0 && Grants.Count > 0)
                {
                    Grants.Clear();
                    SelectedGrant = null;
                }
                StateText = Grants.Count == 0 ? "No active LocalGrants" : "Ready";
                ErrorText = "";
            }).ConfigureAwait(false);
            return true;
        }
        catch (DaemonRpcException ex)
        {
            var message = DescribeLocalGrantError("LocalGrant status poll", ex);
            var stale = false;
            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    stale = true;
                    return;
                }
                StateText = "Error";
                ErrorText = message;
            }).ConfigureAwait(false);
            return stale;
        }
        finally
        {
            EndLoad();
        }
    }

    public async Task<bool> GetGrantAsync(string grantId, CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() => ErrorText = "").ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(grantId))
        {
            await Ui.InvokeAsync(() => ErrorText = "A grant_id is required.").ConfigureAwait(false);
            return false;
        }
        var token = BeginLoad();
        try
        {
            var result = await _client.CallAsync<LocalGrantStatusResult>(
                    "localgrant.get",
                    new LocalGrantGetParams { GrantId = grantId },
                    cancellationToken)
                .ConfigureAwait(false);
            var found = result.Grant is not null;
            var error = found ? "" : "LocalGrant not found or expired.";
            var stale = false;
            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    stale = true;
                    return;
                }
                ApplyStatus(result.Status);
                if (!found)
                {
                    SelectedGrant = null;
                    ErrorText = error;
                    return;
                }
                SelectedGrant = new LocalGrantItemViewModel(result.Grant!, result.Now);
            }).ConfigureAwait(false);
            return found && !stale;
        }
        catch (DaemonRpcException ex)
        {
            var message = DescribeLocalGrantError("LocalGrant get", ex);
            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    return;
                }
                SelectedGrant = null;
                ErrorText = message;
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            EndLoad();
        }
    }

    private readonly record struct LoadToken(int MutationVersion, int LoadVersion);

    private LoadToken BeginLoad()
    {
        var token = new LoadToken(
            Volatile.Read(ref _mutationVersion),
            Interlocked.Increment(ref _loadVersion));
        lock (_loadStateGate)
        {
            _activeLoads++;
            if (_activeLoads == 1)
            {
                Ui.Post(() => IsLoading = true);
            }
        }
        return token;
    }

    private void EndLoad()
    {
        lock (_loadStateGate)
        {
            if (_activeLoads <= 0)
            {
                return;
            }
            _activeLoads--;
            if (_activeLoads == 0)
            {
                Ui.Post(() => IsLoading = false);
            }
        }
    }

    private bool IsCurrent(LoadToken token) =>
        Volatile.Read(ref _mutationVersion) == token.MutationVersion &&
        Volatile.Read(ref _loadVersion) == token.LoadVersion;

    private void BumpMutationVersion() => Interlocked.Increment(ref _mutationVersion);

    private void InvalidateLoads()
    {
        Interlocked.Increment(ref _mutationVersion);
        Interlocked.Increment(ref _loadVersion);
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
        await Ui.InvokeAsync(() =>
        {
            ErrorText = "";
            LastActionText = "";
        }).ConfigureAwait(false);
        if (!confirmed)
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "Auto-sign requires explicit secondary confirmation (confirmed=true); no PAM prompt or change was attempted.";
                StatusMessageText = "Auto-sign was not changed.";
            }).ConfigureAwait(false);
            return false;
        }
        if (ttlMinutes is < 1 or > 1440)
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "LocalGrant TTL must be between 1 and 1440 minutes.";
                StatusMessageText = "Auto-sign was not changed.";
            }).ConfigureAwait(false);
            return false;
        }
        if (!_actionGate.Wait(0))
        {
            await Ui.InvokeAsync(() =>
                ErrorText = "Another LocalGrant action is already in progress.").ConfigureAwait(false);
            return false;
        }
        BumpMutationVersion();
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
                    StatusMessageText = reenable
                        ? "Auto-sign re-enable cancelled/failed; no state changed."
                        : "Auto-sign enable cancelled/failed; no state changed.";
                }).ConfigureAwait(false);
                Notify(
                    reauth.IsCancelled ? "Auto-sign cancelled" : "PAM re-authentication failed",
                    StatusMessageText,
                    reauth.IsCancelled ? NotificationSeverity.Warning : NotificationSeverity.Error);
                return false;
            }

            BumpMutationVersion();
            var method = reenable ? "localgrant.reenable" : "localgrant.enable";
            await Ui.InvokeAsync(() => StatusMessageText = reenable
                ? "Re-enabling LocalGrant auto-sign…"
                : "Enabling LocalGrant auto-sign…").ConfigureAwait(false);
            try
            {
                var result = await _client.CallAsync<LocalGrantEnableResult>(
                        method,
                        new LocalGrantEnableParams { Confirmed = true, TtlMinutes = ttlMinutes },
                        cancellationToken)
                    .ConfigureAwait(false);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ApplyStatus(result.Status);
                    LastActionText =
                        $"{(reenable ? "Re-enabled" : "Enabled")} auto-sign at {FormatTimestamp(result.ReauthenticatedAt)} with TTL {ttlMinutes} min";
                    StatusMessageText = LastActionText + ". " + RuntimeOnlyNoticeText + " " + PermanentApprovalNoticeText;
                }).ConfigureAwait(false);
                Notify(
                    reenable ? "Auto-sign re-enabled" : "Auto-sign enabled",
                    $"{LastActionText}. Certificate TTL is still governed by CA policy (永久批准 ≠ 永久证书).",
                    NotificationSeverity.Success);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeLocalGrantError(reenable ? "LocalGrant reenable" : "LocalGrant enable", ex);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = message;
                    StatusMessageText = reenable
                        ? "Auto-sign re-enable failed; no state changed."
                        : "Auto-sign enable failed; no state changed.";
                }).ConfigureAwait(false);
                Notify("LocalGrant auto-sign failed", ErrorText, NotificationSeverity.Error);
                return false;
            }
        }
        catch (OperationCanceledException)
        {
            BumpMutationVersion();
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "LocalGrant auto-sign operation was cancelled.";
                StatusMessageText = "Auto-sign was not changed.";
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() => IsActionBusy = false).ConfigureAwait(false);
            _actionGate.Release();
            RaiseActionCompleted();
        }
    }

    public async Task<bool> ReauthenticateAsync(
        string? purpose = null,
        CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() =>
        {
            ErrorText = "";
            LastActionText = "";
        }).ConfigureAwait(false);
        var selectedPurpose = string.IsNullOrWhiteSpace(purpose) ? ReauthPurpose : purpose!;
        if (selectedPurpose is not ("manual" or "unlock" or "resume"))
        {
            await Ui.InvokeAsync(() => ErrorText = "Re-authentication purpose must be manual, unlock or resume.")
                .ConfigureAwait(false);
            return false;
        }
        if (!_actionGate.Wait(0))
        {
            await Ui.InvokeAsync(() =>
                ErrorText = "Another LocalGrant action is already in progress.").ConfigureAwait(false);
            return false;
        }
        BumpMutationVersion();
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
                    StatusMessageText = "LocalGrant re-authentication did not complete; no state changed.";
                }).ConfigureAwait(false);
                Notify(
                    reauth.IsCancelled ? "LocalGrant re-authentication cancelled" : "PAM re-authentication failed",
                    StatusMessageText,
                    reauth.IsCancelled ? NotificationSeverity.Warning : NotificationSeverity.Error);
                return false;
            }

            BumpMutationVersion();
            try
            {
                var result = await _client.CallAsync<LocalGrantReauthResult>(
                        "localgrant.reauth",
                        new LocalGrantReauthParams { Purpose = selectedPurpose },
                        cancellationToken)
                    .ConfigureAwait(false);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ApplyStatus(result.Status);
                    LastActionText =
                        $"Re-authenticated LocalGrant for purpose {result.Purpose}" +
                        (result.ReauthenticatedAt is null ? "" : $" at {FormatTimestamp(result.ReauthenticatedAt)}");
                    StatusMessageText = LastActionText + ".";
                }).ConfigureAwait(false);
                Notify("LocalGrant re-authenticated", StatusMessageText, NotificationSeverity.Success);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeLocalGrantError("LocalGrant reauth", ex);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = message;
                    StatusMessageText = "LocalGrant re-authentication failed; no state changed.";
                }).ConfigureAwait(false);
                Notify("LocalGrant re-authentication failed", ErrorText, NotificationSeverity.Error);
                return false;
            }
        }
        catch (OperationCanceledException)
        {
            BumpMutationVersion();
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "LocalGrant re-authentication was cancelled.";
                StatusMessageText = "LocalGrant re-authentication did not complete; no state changed.";
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() => IsActionBusy = false).ConfigureAwait(false);
            _actionGate.Release();
            RaiseActionCompleted();
        }
    }

    public async Task<bool> ClearAsync(bool disableAutoSign = false, CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() =>
        {
            ErrorText = "";
            LastActionText = "";
        }).ConfigureAwait(false);
        if (!_actionGate.Wait(0))
        {
            await Ui.InvokeAsync(() =>
                ErrorText = "Another LocalGrant action is already in progress.").ConfigureAwait(false);
            return false;
        }
        BumpMutationVersion();
        try
        {
            await Ui.InvokeAsync(() => IsActionBusy = true).ConfigureAwait(false);
            await Ui.InvokeAsync(() => StatusMessageText = disableAutoSign
                ? "Clearing LocalGrants and disabling auto-sign…"
                : "Clearing LocalGrants…").ConfigureAwait(false);
            try
            {
                var result = await _client.CallAsync<LocalGrantClearResult>(
                        "localgrant.clear",
                        new LocalGrantClearParams { DisableAutoSign = disableAutoSign },
                        cancellationToken)
                    .ConfigureAwait(false);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    Grants.Clear();
                    SelectedGrant = null;
                    ApplyStatus(result.Status);
                    LastActionText =
                        $"Cleared {result.ClearedGrants} LocalGrant(s)" +
                        (disableAutoSign ? " and disabled auto-sign" : "") +
                        (result.Status.RequiresReauth ? "; PAM re-authentication is required before auto-sign is used again" : "");
                    StatusMessageText = LastActionText + ". " + RuntimeOnlyNoticeText + " " + PermanentApprovalNoticeText;
                }).ConfigureAwait(false);
                Notify("LocalGrants cleared", LastActionText, NotificationSeverity.Warning);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeLocalGrantError("LocalGrant clear", ex);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = message;
                    StatusMessageText = "LocalGrant clear failed.";
                }).ConfigureAwait(false);
                Notify("LocalGrant clear failed", ErrorText, NotificationSeverity.Error);
                return false;
            }
        }
        catch (OperationCanceledException)
        {
            BumpMutationVersion();
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "LocalGrant clear was cancelled.";
                StatusMessageText = "LocalGrant clear did not complete.";
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() => IsActionBusy = false).ConfigureAwait(false);
            _actionGate.Release();
            RaiseActionCompleted();
        }
    }

    public static string DescribeLocalGrantError(string operation, DaemonRpcException ex) =>
        RpcErrorMapper.DescribeLocalGrant(operation, ex);

    private static string FormatTimestamp(DateTimeOffset? timestamp) =>
        timestamp is null
            ? "—"
            : timestamp.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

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
        var notification = new AppNotification(title, message, severity, _utcNow());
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
