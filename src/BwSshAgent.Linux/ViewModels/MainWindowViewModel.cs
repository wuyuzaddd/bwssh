using System.Globalization;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;

namespace BwSshAgent.Linux.ViewModels;

/// <summary>
/// Linux GUI shell view model. Every value shown comes from daemon RPCs or
/// local non-secret environment metadata; this class never reads credential
/// files, mTLS keys or bearer tokens. Approval decisions and LocalGrant
/// management go through the daemon RPC and PAM re-authentication.
/// </summary>
public sealed class MainWindowViewModel : ViewModelBase
{
    private const string EmptyValue = "—";

    private readonly IDaemonRpcClient _client;
    private readonly string _osUserName;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly INotificationSink? _notifications;

    private bool _isLoading;
    private string _daemonStateText = "Loading";
    private string _daemonDetailText = "";
    private string _contractWarningText = "";
    private string _osUserText;
    private string _deviceStateText = "Loading";
    private string _subjectText = EmptyValue;
    private string _deviceUuidText = EmptyValue;
    private string _approvalCapableText = EmptyValue;
    private string _hostnameText = EmptyValue;
    private string _lastSeenText = EmptyValue;
    private string _lastApprovalText = EmptyValue;
    private string _approvalIdleStatusText = EmptyValue;
    private string _activityIdleStatusText = EmptyValue;
    private string _approvalDisabledReasonText = "";
    private string _deviceLifecycleAlertText = "";
    private string _deviceErrorText = "";
    private string _deviceHintText = "";
    private string _trustStateText = "Loading";
    private string _trustResultText = "";
    private string _bundleText = EmptyValue;
    private string _krlText = EmptyValue;
    private string _caKeyFingerprintsText = EmptyValue;
    private string _lastRefreshedText = EmptyValue;
    private string _lastLifecycleNotificationKey = "";

    public MainWindowViewModel(
        IDaemonRpcClient client,
        string? osUserName = null,
        Func<DateTimeOffset>? utcNow = null,
        IPasswordPrompt? passwordPrompt = null,
        INotificationSink? notifications = null,
        IUiDispatcher? uiDispatcher = null)
        : base(uiDispatcher)
    {
        _client = client;
        _osUserName = string.IsNullOrWhiteSpace(osUserName) ? "unknown" : osUserName;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _notifications = notifications;
        _osUserText = $"{_osUserName} (uid unknown)";
        var prompt = passwordPrompt ?? new CancellingPasswordPrompt();
        Approval = new ApprovalViewModel(client, prompt, notifications, Ui);
        LocalGrants = new LocalGrantViewModel(client, prompt, notifications, _utcNow, Ui);
        DeviceEvents = new DeviceEventsViewModel(client, Ui);
        BreakGlass = new BreakGlassViewModel(client, prompt, notifications, _utcNow, Ui);
    }

    public ApprovalViewModel Approval { get; }
    public LocalGrantViewModel LocalGrants { get; }
    public DeviceEventsViewModel DeviceEvents { get; }
    public BreakGlassViewModel BreakGlass { get; }

    public string SocketPath => _client.SocketPath;

    public bool IsLoading
    {
        get => _isLoading;
        private set => SetProperty(ref _isLoading, value);
    }

    public string DaemonStateText
    {
        get => _daemonStateText;
        private set => SetProperty(ref _daemonStateText, value);
    }

    public string DaemonDetailText
    {
        get => _daemonDetailText;
        private set => SetProperty(ref _daemonDetailText, value);
    }

    public string ContractWarningText
    {
        get => _contractWarningText;
        private set => SetProperty(ref _contractWarningText, value);
    }

    public string OsUserText
    {
        get => _osUserText;
        private set => SetProperty(ref _osUserText, value);
    }

    public string DeviceStateText
    {
        get => _deviceStateText;
        private set => SetProperty(ref _deviceStateText, value);
    }

    public string SubjectText
    {
        get => _subjectText;
        private set => SetProperty(ref _subjectText, value);
    }

    public string DeviceUuidText
    {
        get => _deviceUuidText;
        private set => SetProperty(ref _deviceUuidText, value);
    }

    public string ApprovalCapableText
    {
        get => _approvalCapableText;
        private set => SetProperty(ref _approvalCapableText, value);
    }

    public string HostnameText
    {
        get => _hostnameText;
        private set => SetProperty(ref _hostnameText, value);
    }

    public string LastSeenText
    {
        get => _lastSeenText;
        private set => SetProperty(ref _lastSeenText, value);
    }

    public string LastApprovalText
    {
        get => _lastApprovalText;
        private set => SetProperty(ref _lastApprovalText, value);
    }

    public string ApprovalIdleStatusText
    {
        get => _approvalIdleStatusText;
        private set => SetProperty(ref _approvalIdleStatusText, value);
    }

    public string ActivityIdleStatusText
    {
        get => _activityIdleStatusText;
        private set => SetProperty(ref _activityIdleStatusText, value);
    }

    public string ApprovalDisabledReasonText
    {
        get => _approvalDisabledReasonText;
        private set => SetProperty(ref _approvalDisabledReasonText, value);
    }

    public string DeviceLifecycleAlertText
    {
        get => _deviceLifecycleAlertText;
        private set => SetProperty(ref _deviceLifecycleAlertText, value);
    }

    public string DeviceErrorText
    {
        get => _deviceErrorText;
        private set => SetProperty(ref _deviceErrorText, value);
    }

    public string DeviceHintText
    {
        get => _deviceHintText;
        private set => SetProperty(ref _deviceHintText, value);
    }

    public string TrustStateText
    {
        get => _trustStateText;
        private set => SetProperty(ref _trustStateText, value);
    }

    public string TrustResultText
    {
        get => _trustResultText;
        private set => SetProperty(ref _trustResultText, value);
    }

    public string BundleText
    {
        get => _bundleText;
        private set => SetProperty(ref _bundleText, value);
    }

    public string KrlText
    {
        get => _krlText;
        private set => SetProperty(ref _krlText, value);
    }

    public string CaKeyFingerprintsText
    {
        get => _caKeyFingerprintsText;
        private set => SetProperty(ref _caKeyFingerprintsText, value);
    }

    public string LastRefreshedText
    {
        get => _lastRefreshedText;
        private set => SetProperty(ref _lastRefreshedText, value);
    }

    public async Task<bool> RefreshAsync(CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() => IsLoading = true).ConfigureAwait(false);
        try
        {
            await Ui.InvokeAsync(ResetForRefresh).ConfigureAwait(false);

            DaemonStatus daemon;
            try
            {
                daemon = await _client.CallAsync<DaemonStatus>("daemon.status", null, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (DaemonRpcException ex)
            {
                var refreshedAt = FormatTimestamp(_utcNow());
                await Ui.InvokeAsync(() =>
                {
                    ShowDaemonUnavailable(ex);
                    LastRefreshedText = refreshedAt;
                }).ConfigureAwait(false);
                return false;
            }

            var contractWarning = CheckContractCompatibility(daemon.ContractVersion);
            await Ui.InvokeAsync(() =>
            {
                OsUserText = $"{_osUserName} (uid {daemon.Uid})";
                DaemonStateText = "Running";
                DaemonDetailText =
                    $"{daemon.Version} · contract {daemon.ContractVersion} · pid {daemon.Pid} · socket {daemon.Socket}" +
                    $"\nconfig: {daemon.ConfigPath}" +
                    $"\nstate: {daemon.StateDir}";
                ContractWarningText = contractWarning;
            }).ConfigureAwait(false);

            await LoadDeviceAsync(cancellationToken).ConfigureAwait(false);

            var deviceRegistered = false;
            await Ui.InvokeAsync(() => deviceRegistered = DeviceStateText == "Registered").ConfigureAwait(false);
            var approvalTask = Approval.ApprovalEntryEnabled
                ? Approval.RefreshPendingAsync(cancellationToken)
                : Task.FromResult(false);
            var eventsTask = deviceRegistered
                ? DeviceEvents.RefreshAsync(cancellationToken)
                : Task.FromResult(false);
            await Task.WhenAll(
                LoadTrustAsync(cancellationToken),
                eventsTask,
                approvalTask,
                LocalGrants.RefreshAsync(cancellationToken),
                BreakGlass.RefreshAsync(cancellationToken)).ConfigureAwait(false);

            await Ui.InvokeAsync(() => LastRefreshedText = FormatTimestamp(_utcNow())).ConfigureAwait(false);
            return true;
        }
        finally
        {
            await Ui.InvokeAsync(() => IsLoading = false).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// One auto-refresh tick: device.status + (when registered) localgrant.status.
    /// Returns false on daemon/RPC failure so the poller can apply backoff.
    /// </summary>
    public async Task<bool> PollLiveStateAsync(CancellationToken cancellationToken = default)
    {
        var deviceOk = await LoadDeviceAsync(cancellationToken).ConfigureAwait(false);
        if (!deviceOk)
        {
            return false;
        }
        var registered = false;
        await Ui.InvokeAsync(() => registered = DeviceStateText == "Registered").ConfigureAwait(false);
        if (!registered)
        {
            return true;
        }
        var grantsOk = await LocalGrants.PollStatusAsync(cancellationToken).ConfigureAwait(false);
        var breakGlassOk = await BreakGlass.PollStatusAsync(cancellationToken).ConfigureAwait(false);
        if (grantsOk && breakGlassOk)
        {
            await Ui.InvokeAsync(() => LastRefreshedText = FormatTimestamp(_utcNow())).ConfigureAwait(false);
        }
        return grantsOk && breakGlassOk;
    }

    /// <summary>One background poll tick for the approval inbox.</summary>
    public Task<bool> PollApprovalsOnceAsync(CancellationToken cancellationToken = default) =>
        Approval.PollOnceAsync(cancellationToken);

    public Task<bool> LoadMoreDeviceEventsAsync(CancellationToken cancellationToken = default) =>
        DeviceEvents.LoadMoreAsync(cancellationToken);

    private void ResetForRefresh()
    {
        DaemonStateText = "Loading";
        DaemonDetailText = "";
        ContractWarningText = "";
        OsUserText = $"{_osUserName} (uid unknown)";
        DeviceStateText = "Loading";
        ResetDeviceFields();
        DeviceErrorText = "";
        DeviceHintText = "";
        TrustStateText = "Loading";
        TrustResultText = "";
        BundleText = EmptyValue;
        KrlText = EmptyValue;
        CaKeyFingerprintsText = EmptyValue;
        LastRefreshedText = EmptyValue;
        Approval.ResetState();
        LocalGrants.ResetState();
        BreakGlass.ResetState();
        DeviceEvents.SetUnavailable("Loading");
    }

    private void ShowDaemonUnavailable(DaemonRpcException ex)
    {
        var transportDown = RpcErrorMapper.IsTransportFailure(ex);
        DaemonStateText = transportDown ? "Unavailable" : "Error";
        DaemonDetailText = RpcErrorMapper.DescribeDaemonUnavailable(ex);
        DeviceStateText = transportDown ? "Unavailable" : "Error";
        ResetDeviceFields();
        TrustStateText = transportDown ? "Unavailable" : "Error";
        ResetTrustFields();
        Approval.SetDeviceGate(
            false,
            transportDown
                ? "Approval entry disabled: daemon unavailable. Start it with: systemctl --user start ssh-ca-daemon.service"
                : "Approval entry disabled: daemon error.");
        LocalGrants.SetUnavailable(transportDown ? "Unavailable" : "Error", DaemonDetailText);
        BreakGlass.SetUnavailable(transportDown ? "Unavailable" : "Error", DaemonDetailText);
        DeviceEvents.SetUnavailable(transportDown ? "Unavailable" : "Error", DaemonDetailText);
        if (!transportDown && ex.Kind is not DaemonErrorKind.Configuration)
        {
            DeviceErrorText = DaemonDetailText;
            TrustResultText = DaemonDetailText;
        }
    }

    private async Task<bool> LoadDeviceAsync(CancellationToken cancellationToken)
    {
        try
        {
            var status = await _client.CallAsync<DeviceStatus>("device.status", null, cancellationToken)
                .ConfigureAwait(false);
            await Ui.InvokeAsync(() =>
            {
                DeviceStateText = "Registered";
                DeviceErrorText = "";
                DeviceHintText = "";
                SubjectText = string.IsNullOrWhiteSpace(status.SubjectAccount)
                    ? status.SubjectUuid
                    : $"{status.SubjectAccount} ({status.SubjectUuid})";
                DeviceUuidText = ValueOrEmpty(status.DeviceUuid);
                ApprovalCapableText = status.ApprovalCapable ? "Yes" : "No";
                HostnameText = ValueOrEmpty(status.Hostname);
                LastSeenText = FormatTimestamp(status.LastSeenAt);
                LastApprovalText = FormatTimestamp(status.LastApprovalAt);
                ApprovalIdleStatusText = FormatAssessment(status.ApprovalIdle);
                ActivityIdleStatusText = FormatAssessment(status.ActivityIdle);
                ApprovalDisabledReasonText = status.ApprovalDisabledReason ?? "";

                var approvalEnabled = status.ApprovalCapable && !status.Revoked && !status.ApprovalRevoked &&
                    IsApprovalEnabledByServer(status);
                var explanation = BuildApprovalDisabledExplanation(status);
                Approval.SetDeviceGate(approvalEnabled, explanation);
                LocalGrants.SetDeviceRevocationHint(status.Revoked, status.ApprovalRevoked, status.RevocationReason);
                BreakGlass.SetDeviceRevoked(status.Revoked, status.RevocationReason);
                DeviceLifecycleAlertText = BuildLifecycleAlert(status);
                PublishLifecycleNotification(status, DeviceLifecycleAlertText);
            }).ConfigureAwait(false);
            return true;
        }
        catch (DaemonRpcException ex) when (IsUnregistered(ex))
        {
            await Ui.InvokeAsync(() =>
            {
                DeviceStateText = "Not registered";
                ResetDeviceFields();
                DeviceErrorText = "";
                DeviceHintText = "This OS user is not enrolled. Run: ssh-ca enroll --token-file <token-file>";
                Approval.SetDeviceGate(
                    false,
                    "Approval entry disabled: this OS user is not enrolled. Run: ssh-ca enroll --token-file <token-file>");
                LocalGrants.SetDeviceRevocationHint(false, false, null);
                BreakGlass.SetDeviceRevoked(false, null);
                DeviceEvents.SetUnavailable("Unavailable", "Device is not registered.");
            }).ConfigureAwait(false);
            return true;
        }
        catch (DaemonRpcException ex)
        {
            var error = DescribeRpcFailure("Device status", ex);
            await Ui.InvokeAsync(() =>
            {
                DeviceStateText = "Error";
                ResetDeviceFields();
                DeviceHintText = "";
                DeviceErrorText = error;
                Approval.SetDeviceGate(false, "Approval entry disabled: device status failed.");
                DeviceEvents.SetUnavailable("Error", DeviceErrorText);
            }).ConfigureAwait(false);
            return false;
        }
    }

    private static string BuildApprovalDisabledExplanation(DeviceStatus status)
    {
        if (status.Revoked)
        {
            var reason = string.IsNullOrWhiteSpace(status.RevocationReason) ? "" : $": {status.RevocationReason}";
            return $"Approval entry disabled: device revoked{reason}.";
        }
        if (status.ApprovalRevoked)
        {
            var reason = string.IsNullOrWhiteSpace(status.RevocationReason) ? "" : $": {status.RevocationReason}";
            return $"Approval entry disabled: approval capability revoked{reason}. Ask the CA to reassign this approval device.";
        }
        if (!status.ApprovalCapable)
        {
            return string.IsNullOrWhiteSpace(status.ApprovalDisabledReason)
                ? "Approval entry disabled: this device is not approval-capable (approval_capable=false)."
                : $"Approval entry disabled: approval_capable=false ({status.ApprovalDisabledReason}).";
        }
        if (status.ApprovalEnabled == false)
        {
            return string.IsNullOrWhiteSpace(status.ApprovalDisabledReason)
                ? "Approval entry disabled: server reports approval_enabled=false."
                : $"Approval entry disabled: {status.ApprovalDisabledReason}.";
        }
        if (status.ApprovalEnabled is null && !string.IsNullOrWhiteSpace(status.ApprovalDisabledReason))
        {
            return $"Approval entry disabled: {status.ApprovalDisabledReason}.";
        }
        return "";
    }

    /// <summary>
    /// approval_enabled is nullable for backward compatibility: explicit false
    /// always disables; explicit true allows (subject to capable/revocation
    /// gates); an absent field allows unless a disabled reason is present.
    /// </summary>
    private static bool IsApprovalEnabledByServer(DeviceStatus status) => status.ApprovalEnabled switch
    {
        false => false,
        true => true,
        null => string.IsNullOrWhiteSpace(status.ApprovalDisabledReason),
    };

    private static string BuildLifecycleAlert(DeviceStatus status)
    {
        var alerts = new List<string>();
        if (status.Revoked)
        {
            var at = FormatTimestamp(status.RevokedAt);
            var reason = string.IsNullOrWhiteSpace(status.RevocationReason) ? "" : $": {status.RevocationReason}";
            alerts.Add(
                $"Device revoked ({at}{reason}). Approval entry is disabled, LocalGrants are invalidated and certificate issuance stops; re-enroll a new device.");
        }
        if (status.ApprovalRevoked)
        {
            var at = FormatTimestamp(status.ApprovalRevokedAt);
            var reason = string.IsNullOrWhiteSpace(status.RevocationReason) ? "" : $": {status.RevocationReason}";
            alerts.Add(
                $"Approval capability revoked ({at}{reason}). Approval entry is disabled and LocalGrant auto-sign is disabled; request CA reassignment.");
        }
        if (status.ApprovalIdle is { } approvalIdle &&
            (approvalIdle.Level is "APPROACHING" or "EXPIRED" || approvalIdle.Approaching || approvalIdle.Expired))
        {
            var threshold = FormatThreshold(approvalIdle.ThresholdSeconds);
            var when = approvalIdle.Expired
                ? $"expired at {FormatTimestamp(approvalIdle.Deadline)}"
                : $"approaching: {FormatRemaining(approvalIdle.RemainingSeconds)} remaining until {FormatTimestamp(approvalIdle.Deadline)}";
            alerts.Add($"Approval idle {approvalIdle.Level} ({threshold} server threshold, {when}).");
        }
        if (status.ActivityIdle is { } activityIdle &&
            (activityIdle.Level is "APPROACHING" or "EXPIRED" || activityIdle.Approaching || activityIdle.Expired))
        {
            var threshold = FormatThreshold(activityIdle.ThresholdSeconds);
            var when = activityIdle.Expired
                ? $"expired at {FormatTimestamp(activityIdle.Deadline)}"
                : $"approaching: {FormatRemaining(activityIdle.RemainingSeconds)} remaining until {FormatTimestamp(activityIdle.Deadline)}";
            alerts.Add($"Activity idle {activityIdle.Level} ({threshold} server threshold, {when}; no heartbeat endpoint — server status only).");
        }
        return string.Join("\n", alerts);
    }

    private void PublishLifecycleNotification(DeviceStatus status, string alertText)
    {
        if (string.IsNullOrWhiteSpace(alertText))
        {
            _lastLifecycleNotificationKey = "";
            return;
        }
        var key = string.Join("|",
            status.Revoked,
            status.ApprovalRevoked,
            status.ApprovalIdle?.Level ?? "",
            status.ActivityIdle?.Level ?? "",
            status.ApprovalCapable);
        if (string.Equals(key, _lastLifecycleNotificationKey, StringComparison.Ordinal))
        {
            return;
        }
        _lastLifecycleNotificationKey = key;
        var revoked = status.Revoked || status.ApprovalRevoked;
        var title = status.Revoked
            ? "Device revoked"
            : status.ApprovalRevoked
                ? "Approval capability revoked"
                : "Device lifecycle warning";
        _notifications?.Notify(new AppNotification(
            title,
            alertText,
            revoked ? NotificationSeverity.Error : NotificationSeverity.Warning,
            _utcNow()));
    }

    private async Task LoadTrustAsync(CancellationToken cancellationToken)
    {
        try
        {
            var result = await _client.CallAsync<TrustStatusResult>("trust.status", null, cancellationToken)
                .ConfigureAwait(false);
            await Ui.InvokeAsync(() =>
            {
                if (!result.Available)
                {
                    TrustStateText = "Unavailable";
                    TrustResultText = string.IsNullOrWhiteSpace(result.Reason)
                        ? "Trust status has not been written yet."
                        : result.Reason;
                    ResetTrustFields();
                    return;
                }
                if (result.Status is null)
                {
                    TrustStateText = "Error";
                    TrustResultText = "Protocol error: trust.status reported available without status.";
                    ResetTrustFields();
                    return;
                }

                var status = result.Status;
                TrustStateText = "Available";
                TrustResultText = string.IsNullOrWhiteSpace(status.Error)
                    ? $"{status.Result} · synced {FormatTimestamp(status.SyncedAt)}"
                    : $"{status.Result} · synced {FormatTimestamp(status.SyncedAt)} · {status.Error}";
                BundleText = $"version {status.BundleVersion} · etag {FormatEtag(status.BundleEtag)}";
                KrlText = $"version {status.KrlVersion} · etag {FormatEtag(status.KrlEtag)}";
                CaKeyFingerprintsText = status.KeyFingerprints.Count == 0
                    ? "None"
                    : string.Join(
                        "\n",
                        status.KeyFingerprints.Select(key => $"{key.KeyId} {key.FingerprintSha256}"));
            }).ConfigureAwait(false);
        }
        catch (DaemonRpcException ex)
        {
            var message = DescribeRpcFailure("Trust status", ex);
            await Ui.InvokeAsync(() =>
            {
                TrustStateText = "Error";
                TrustResultText = message;
                ResetTrustFields();
            }).ConfigureAwait(false);
        }
    }

    private void ResetDeviceFields()
    {
        SubjectText = EmptyValue;
        DeviceUuidText = EmptyValue;
        ApprovalCapableText = EmptyValue;
        HostnameText = EmptyValue;
        LastSeenText = EmptyValue;
        LastApprovalText = EmptyValue;
        ApprovalIdleStatusText = EmptyValue;
        ActivityIdleStatusText = EmptyValue;
        ApprovalDisabledReasonText = "";
        DeviceLifecycleAlertText = "";
    }

    private void ResetTrustFields()
    {
        BundleText = EmptyValue;
        KrlText = EmptyValue;
        CaKeyFingerprintsText = EmptyValue;
    }

    private static bool IsUnregistered(DaemonRpcException ex) =>
        ex.Kind == DaemonErrorKind.Rpc &&
        (ex.RpcCode == -32000 || ex.RpcCode == -32004) &&
        ex.Message.Contains("not enrolled", StringComparison.OrdinalIgnoreCase);

    private static string DescribeRpcFailure(string operation, DaemonRpcException ex) =>
        RpcErrorMapper.Describe(operation, ex);

    private static string CheckContractCompatibility(string contractVersion)
    {
        if (string.IsNullOrWhiteSpace(contractVersion))
        {
            return "Daemon did not report a contract version; some fields may be unavailable.";
        }
        var normalized = contractVersion.Trim();
        if (normalized.StartsWith('v'))
        {
            normalized = normalized[1..];
        }
        var parts = normalized.Split('.');
        if (parts.Length == 0 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major))
        {
            return $"Unsupported daemon contract version '{contractVersion}' (this GUI supports v1.x).";
        }
        return major == 1
            ? ""
            : $"Unsupported daemon contract version '{contractVersion}' (this GUI supports v1.x).";
    }

    private static string FormatAssessment(ThresholdAssessment? assessment)
    {
        if (assessment is null)
        {
            return EmptyValue;
        }
        var level = string.IsNullOrWhiteSpace(assessment.Level) ? "UNKNOWN" : assessment.Level;
        var threshold = FormatThreshold(assessment.ThresholdSeconds);
        var builder = new System.Text.StringBuilder();
        builder.Append(level);
        builder.Append(" (").Append(threshold).Append(" threshold");
        builder.Append(", deadline ").Append(FormatTimestamp(assessment.Deadline));
        if (assessment.Expired)
        {
            builder.Append(", expired");
        }
        else
        {
            builder.Append(", remaining ").Append(FormatRemaining(assessment.RemainingSeconds));
        }
        if (assessment.UsedCreatedAtFallback || assessment.LastObservedAtUnknown)
        {
            builder.Append(", created_at fallback");
        }
        builder.Append(')');
        return builder.ToString();
    }

    private static string FormatThreshold(int seconds)
    {
        if (seconds <= 0)
        {
            return "unknown";
        }
        if (seconds % 86400 == 0)
        {
            return $"{seconds / 86400}-day";
        }
        if (seconds % 3600 == 0)
        {
            return $"{seconds / 3600}-hour";
        }
        if (seconds % 60 == 0)
        {
            return $"{seconds / 60}-minute";
        }
        return $"{seconds}-second";
    }

    private static string FormatRemaining(long seconds)
    {
        if (seconds <= 0)
        {
            return "0s";
        }
        var duration = TimeSpan.FromSeconds(seconds);
        return duration.Days > 0
            ? $"{duration.Days}d {duration.Hours}h"
            : $"{duration.Hours}h {duration.Minutes}m";
    }

    private static string FormatTimestamp(DateTimeOffset timestamp) =>
        timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

    private static string FormatTimestamp(DateTimeOffset? timestamp) =>
        timestamp is null ? EmptyValue : FormatTimestamp(timestamp.Value);

    private static string FormatEtag(string? etag) =>
        string.IsNullOrWhiteSpace(etag) ? "none" : etag;

    private static string ValueOrEmpty(string? value) =>
        string.IsNullOrWhiteSpace(value) ? EmptyValue : value;
}
