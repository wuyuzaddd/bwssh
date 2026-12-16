using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;

namespace BwSshAgent.Linux.ViewModels;

/// <summary>
/// BreakGlass emergency cache status, online request/renew/re-auth, offline
/// activation and clear. All state/actions go through the per-OS-user daemon
/// JSON-RPC socket; the GUI never contacts the CA directly, never reads or
/// writes the BreakGlass key/cache files and never writes audit events. PAM
/// challenges use the existing auth.start/auth.respond/auth.cancel RPCs (or the
/// daemon-orchestrated breakglass.activate challenge). Secrets stay local to
/// the prompt call and are never stored, logged or surfaced.
/// </summary>
public sealed class BreakGlassViewModel : ViewModelBase
{
    public const int DefaultTtlSeconds = 86400;
    public const int MinTtlSeconds = 300;
    public const int MaxTtlSeconds = 604800;
    public const int MaxReasonLength = 1024;
    public const int MaxEntitlementIdLength = 128;
    public static readonly TimeSpan DefaultActivationResultTimeout = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan DefaultActivationPollInitialDelay = TimeSpan.FromMilliseconds(100);
    public static readonly TimeSpan DefaultActivationPollMaxDelay = TimeSpan.FromSeconds(1);
    private static readonly Regex EntitlementIdRegex = new(
        @"^[A-Za-z0-9._:-]{1,128}\z", RegexOptions.CultureInvariant);
    private static readonly Regex UuidRegex = new(
        @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\z",
        RegexOptions.CultureInvariant);
    private static readonly Regex HostnameRegex = new(
        @"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z",
        RegexOptions.CultureInvariant);
    private static readonly Regex PrincipalRegex = new(
        @"^[A-Za-z_][A-Za-z0-9._-]{0,63}\z", RegexOptions.CultureInvariant);
    private const string EmptyValue = "—";

    public const string ScopeNoticeText =
        "BreakGlass uses a pre-issued cached certificate and a dedicated emergency Ed25519 key, activated offline only when the CA is unreachable. " +
        "It never issues a new certificate offline and never bypasses certificate or entitlement expiry; Emergency CA is not part of v1.5/v1 and there is no separate renewal endpoint. " +
        "The GUI never reads keys/cache files and the daemon records activation audit events.";

    private readonly IDaemonRpcClient _client;
    private readonly BreakGlassRpcClient _rpc;
    private readonly IPasswordPrompt _passwordPrompt;
    private readonly INotificationSink? _notifications;
    private readonly PamReauthService _pam;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly Func<TimeSpan, CancellationToken, Task> _activationPollDelay;
    private readonly TimeSpan _activationResultTimeout;
    private readonly TimeSpan _activationPollInitialDelay;
    private readonly TimeSpan _activationPollMaxDelay;
    private readonly SemaphoreSlim _actionGate = new(1, 1);
    private readonly object _loadStateGate = new();

    private int _activeLoads;
    private int _mutationVersion;
    private int _loadVersion;
    private bool _isLoading;
    private bool _isActionBusy;
    private bool _daemonAvailable = true;
    private bool _statusOk;
    private bool _initialized;
    private bool _cached;
    private bool _entitlementActive;
    private bool _entitlementInactive;
    private bool _entitlementRevoked;
    private bool _entitlementExpired;
    private bool _entitlementScheduled;
    private bool _cachedCertExpired;
    private bool _cachedCertNotYetValid;
    private bool _cachedExecutable;
    private string _entitlementStatus = "";
    private bool _deviceRevoked;
    private string _deviceRevocationReason = "";
    private BreakGlassStatusResult? _lastStatus;

    private string _stateText = "Loading";
    private string _errorText = "";
    private string _statusMessageText = "";
    private string _lastActionText = "";
    private string _alertText = "";
    private string _cacheStateText = EmptyValue;
    private string _initializedText = EmptyValue;
    private string _cachedText = EmptyValue;
    private string _entitlementIdText = EmptyValue;
    private string _entitlementStatusText = EmptyValue;
    private string _entitlementWindowText = EmptyValue;
    private string _entitlementSourceText = EmptyValue;
    private string _entitlementEnabledText = EmptyValue;
    private string _subjectUuidText = EmptyValue;
    private string _targetUuidsText = EmptyValue;
    private string _targetText = EmptyValue;
    private string _targetUuidText = EmptyValue;
    private string _targetHostnameText = EmptyValue;
    private string _targetIpText = EmptyValue;
    private string _principalText = EmptyValue;
    private string _requestIdText = EmptyValue;
    private string _serialText = EmptyValue;
    private string _fingerprintText = EmptyValue;
    private string _validityText = EmptyValue;
    private string _issuedAtText = EmptyValue;
    private string _lastRenewedText = EmptyValue;
    private string _nextRenewalText = EmptyValue;
    private string _lastReauthText = EmptyValue;
    private string _reauthRequiredText = EmptyValue;
    private string _lastErrorText = EmptyValue;
    private string _activationStatusText = EmptyValue;
    private string _activationAgentSocketText = EmptyValue;
    private string _activationCertificateFileText = EmptyValue;
    private string _activationSerialText = EmptyValue;
    private string _activationValidityText = EmptyValue;
    private string _activationFingerprintText = EmptyValue;
    private string _activationFailureText = "";
    private string _entitlementId = "";
    private string _targetUuid = "";
    private string _targetHostname = "";
    private string _targetIp = "";
    private string _principal = "";
    private int _ttlSeconds = DefaultTtlSeconds;
    private bool _requestConfirmed;
    private string _activationReason = "";
    private bool _activationConfirmed;

    private bool _requestEnabled;
    private bool _renewEnabled;
    private bool _reauthEnabled;
    private bool _activateEnabled;
    private bool _clearEnabled;

    public BreakGlassViewModel(
        IDaemonRpcClient client,
        IPasswordPrompt passwordPrompt,
        INotificationSink? notifications = null,
        Func<DateTimeOffset>? utcNow = null,
        IUiDispatcher? uiDispatcher = null,
        Func<TimeSpan, CancellationToken, Task>? activationPollDelay = null,
        TimeSpan? activationResultTimeout = null,
        TimeSpan? activationPollInitialDelay = null,
        TimeSpan? activationPollMaxDelay = null)
        : base(uiDispatcher)
    {
        _client = client;
        _rpc = new BreakGlassRpcClient(client);
        _passwordPrompt = passwordPrompt;
        _notifications = notifications;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _activationPollDelay = activationPollDelay ?? ((delay, token) => Task.Delay(delay, token));
        _activationResultTimeout = activationResultTimeout ?? DefaultActivationResultTimeout;
        _activationPollInitialDelay = activationPollInitialDelay is { } initial && initial > TimeSpan.Zero
            ? initial
            : DefaultActivationPollInitialDelay;
        _activationPollMaxDelay = activationPollMaxDelay is { } max && max >= _activationPollInitialDelay
            ? max
            : DefaultActivationPollMaxDelay < _activationPollInitialDelay
                ? _activationPollInitialDelay
                : DefaultActivationPollMaxDelay;
        if (_activationResultTimeout <= TimeSpan.Zero)
        {
            _activationResultTimeout = DefaultActivationResultTimeout;
        }
        _pam = new PamReauthService(client, Ui);
    }

    /// <summary>Raised after a BreakGlass action finishes for immediate refresh.</summary>
    public event Action? ActionCompleted;

    public string ScopeNotice => ScopeNoticeText;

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

    public bool IsActionBusy
    {
        get => _isActionBusy;
        private set
        {
            if (SetProperty(ref _isActionBusy, value))
            {
                OnPropertyChanged(nameof(IsBusy));
                OnPropertyChanged(nameof(ActionButtonsEnabled));
                UpdateEnabledStates();
            }
        }
    }

    public bool IsBusy => IsLoading || IsActionBusy;
    public bool ActionButtonsEnabled => !IsActionBusy;
    public bool IsDeviceRevoked => _deviceRevoked;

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

    public string AlertText
    {
        get => _alertText;
        private set => SetProperty(ref _alertText, value);
    }

    public string CacheStateText
    {
        get => _cacheStateText;
        private set => SetProperty(ref _cacheStateText, value);
    }

    public string InitializedText
    {
        get => _initializedText;
        private set => SetProperty(ref _initializedText, value);
    }

    public string CachedText
    {
        get => _cachedText;
        private set => SetProperty(ref _cachedText, value);
    }

    public string EntitlementIdText
    {
        get => _entitlementIdText;
        private set => SetProperty(ref _entitlementIdText, value);
    }

    public string EntitlementStatusText
    {
        get => _entitlementStatusText;
        private set => SetProperty(ref _entitlementStatusText, value);
    }

    public string EntitlementWindowText
    {
        get => _entitlementWindowText;
        private set => SetProperty(ref _entitlementWindowText, value);
    }

    public string EntitlementSourceText
    {
        get => _entitlementSourceText;
        private set => SetProperty(ref _entitlementSourceText, value);
    }

    public string EntitlementEnabledText
    {
        get => _entitlementEnabledText;
        private set => SetProperty(ref _entitlementEnabledText, value);
    }

    public string SubjectUuidText
    {
        get => _subjectUuidText;
        private set => SetProperty(ref _subjectUuidText, value);
    }

    public string TargetUuidsText
    {
        get => _targetUuidsText;
        private set => SetProperty(ref _targetUuidsText, value);
    }

    public string TargetText
    {
        get => _targetText;
        private set => SetProperty(ref _targetText, value);
    }

    public string TargetUuidText
    {
        get => _targetUuidText;
        private set => SetProperty(ref _targetUuidText, value);
    }

    public string TargetHostnameText
    {
        get => _targetHostnameText;
        private set => SetProperty(ref _targetHostnameText, value);
    }

    public string TargetIpText
    {
        get => _targetIpText;
        private set => SetProperty(ref _targetIpText, value);
    }

    public string PrincipalText
    {
        get => _principalText;
        private set => SetProperty(ref _principalText, value);
    }

    public string RequestIdText
    {
        get => _requestIdText;
        private set => SetProperty(ref _requestIdText, value);
    }

    public string SerialText
    {
        get => _serialText;
        private set => SetProperty(ref _serialText, value);
    }

    public string FingerprintText
    {
        get => _fingerprintText;
        private set => SetProperty(ref _fingerprintText, value);
    }

    public string ValidityText
    {
        get => _validityText;
        private set => SetProperty(ref _validityText, value);
    }

    public string IssuedAtText
    {
        get => _issuedAtText;
        private set => SetProperty(ref _issuedAtText, value);
    }

    public string LastRenewedText
    {
        get => _lastRenewedText;
        private set => SetProperty(ref _lastRenewedText, value);
    }

    public string NextRenewalText
    {
        get => _nextRenewalText;
        private set => SetProperty(ref _nextRenewalText, value);
    }

    public string LastReauthText
    {
        get => _lastReauthText;
        private set => SetProperty(ref _lastReauthText, value);
    }

    public string ReauthRequiredText
    {
        get => _reauthRequiredText;
        private set => SetProperty(ref _reauthRequiredText, value);
    }

    public string LastErrorText
    {
        get => _lastErrorText;
        private set => SetProperty(ref _lastErrorText, value);
    }

    public string ActivationStatusText
    {
        get => _activationStatusText;
        private set => SetProperty(ref _activationStatusText, value);
    }

    public string ActivationAgentSocketText
    {
        get => _activationAgentSocketText;
        private set => SetProperty(ref _activationAgentSocketText, value);
    }

    public string ActivationCertificateFileText
    {
        get => _activationCertificateFileText;
        private set => SetProperty(ref _activationCertificateFileText, value);
    }

    public string ActivationSerialText
    {
        get => _activationSerialText;
        private set => SetProperty(ref _activationSerialText, value);
    }

    public string ActivationValidityText
    {
        get => _activationValidityText;
        private set => SetProperty(ref _activationValidityText, value);
    }

    public string ActivationFingerprintText
    {
        get => _activationFingerprintText;
        private set => SetProperty(ref _activationFingerprintText, value);
    }

    public string ActivationFailureText
    {
        get => _activationFailureText;
        private set => SetProperty(ref _activationFailureText, value);
    }

    public string EntitlementId
    {
        get => _entitlementId;
        set => SetProperty(ref _entitlementId, value);
    }

    public string TargetUuid
    {
        get => _targetUuid;
        set => SetProperty(ref _targetUuid, value);
    }

    public string TargetHostname
    {
        get => _targetHostname;
        set => SetProperty(ref _targetHostname, value);
    }

    public string TargetIp
    {
        get => _targetIp;
        set => SetProperty(ref _targetIp, value);
    }

    public string Principal
    {
        get => _principal;
        set => SetProperty(ref _principal, value);
    }

    public int TtlSeconds
    {
        get => _ttlSeconds;
        set => SetProperty(ref _ttlSeconds, value);
    }

    public bool RequestConfirmed
    {
        get => _requestConfirmed;
        set => SetProperty(ref _requestConfirmed, value);
    }

    public string ActivationReason
    {
        get => _activationReason;
        set => SetProperty(ref _activationReason, value);
    }

    public bool ActivationConfirmed
    {
        get => _activationConfirmed;
        set => SetProperty(ref _activationConfirmed, value);
    }

    public bool RequestEnabled
    {
        get => _requestEnabled;
        private set => SetProperty(ref _requestEnabled, value);
    }

    public bool RenewEnabled
    {
        get => _renewEnabled;
        private set => SetProperty(ref _renewEnabled, value);
    }

    public bool ReauthEnabled
    {
        get => _reauthEnabled;
        private set => SetProperty(ref _reauthEnabled, value);
    }

    public bool ActivateEnabled
    {
        get => _activateEnabled;
        private set => SetProperty(ref _activateEnabled, value);
    }

    public bool ClearEnabled
    {
        get => _clearEnabled;
        private set => SetProperty(ref _clearEnabled, value);
    }

    public static bool IsValidReason(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }
        var count = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (rune.Value == 0 || rune.Value == '\r' || rune.Value == '\n')
            {
                return false;
            }
            count++;
            if (count > MaxReasonLength)
            {
                return false;
            }
        }
        return count is >= 1 and <= MaxReasonLength;
    }

    public static bool IsValidEntitlementId(string? value) =>
        value != null && value.Length is >= 1 and <= MaxEntitlementIdLength && EntitlementIdRegex.IsMatch(value);

    public static bool IsValidUuid(string? value) =>
        value != null && UuidRegex.IsMatch(value);

    public static bool IsValidTargetIp(string? value)
    {
        if (value == null || value.Length > 45 || value.Contains('/'))
        {
            return false;
        }
        return IPAddress.TryParse(value, out var address) &&
               address.AddressFamily is System.Net.Sockets.AddressFamily.InterNetwork
                   or System.Net.Sockets.AddressFamily.InterNetworkV6;
    }

    public static bool IsValidHostname(string? value) =>
        value != null && value.Length is >= 1 and <= 253 && HostnameRegex.IsMatch(value);

    public static bool IsValidPrincipal(string? value) =>
        value != null && PrincipalRegex.IsMatch(value) && !IsValidUuid(value);

    public void ResetState() => Ui.Invoke(() =>
    {
        InvalidateLoads();
        _lastStatus = null;
        _daemonAvailable = true;
        _statusOk = false;
        _initialized = false;
        _cached = false;
        _entitlementActive = false;
        _entitlementInactive = false;
        _entitlementRevoked = false;
        _entitlementExpired = false;
        _entitlementScheduled = false;
        _cachedCertExpired = false;
        _cachedCertNotYetValid = false;
        _cachedExecutable = false;
        _entitlementStatus = "";
        _deviceRevoked = false;
        _deviceRevocationReason = "";
        ErrorText = "";
        StatusMessageText = "";
        LastActionText = "";
        AlertText = "";
        StateText = "Loading";
        CacheStateText = EmptyValue;
        InitializedText = EmptyValue;
        CachedText = EmptyValue;
        ResetEntitlementFields();
        ResetCacheFields();
        ResetActivationFields();
        ResetConfirmations();
        TtlSeconds = DefaultTtlSeconds;
        UpdateEnabledStates();
    });

    private void ResetConfirmations()
    {
        RequestConfirmed = false;
        ActivationConfirmed = false;
    }

    public void SetUnavailable(string stateText, string? errorText = null)
    {
        InvalidateLoads();
        Ui.Invoke(() =>
        {
            _daemonAvailable = false;
            _statusOk = false;
            StateText = stateText;
            ErrorText = errorText ?? "";
            UpdateEnabledStates();
        });
    }

    public void SetDeviceRevoked(bool revoked, string? reason)
    {
        var nextReason = string.IsNullOrWhiteSpace(reason) ? "" : reason!.Trim();
        Ui.Invoke(() =>
        {
            if (_deviceRevoked == revoked && string.Equals(_deviceRevocationReason, nextReason, StringComparison.Ordinal))
            {
                return;
            }
            BumpMutationVersion();
            _deviceRevoked = revoked;
            _deviceRevocationReason = nextReason;
            if (_lastStatus is not null)
            {
                CacheStateText = ComputeCacheState(_lastStatus);
            }
            UpdateStateTextFromStatus();
            UpdateEnabledStates();
        });
    }

    public async Task<bool> RefreshAsync(CancellationToken cancellationToken = default)
    {
        var token = BeginLoad();
        try
        {
            var status = await _rpc.StatusAsync(cancellationToken).ConfigureAwait(false);
            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    return;
                }
                _daemonAvailable = true;
                _statusOk = true;
                ApplyStatus(status, clearError: true);
            }).ConfigureAwait(false);
            return true;
        }
        catch (DaemonRpcException ex)
        {
            var message = DescribeBreakGlassError("BreakGlass status", ex);
            var transport = RpcErrorMapper.IsTransportFailure(ex) ||
                ex.Kind == DaemonErrorKind.Configuration;
            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    return;
                }
                _daemonAvailable = !transport;
                _statusOk = false;
                StateText = transport ? "Unavailable" : "Error";
                ErrorText = message;
                UpdateEnabledStates();
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            EndLoad();
        }
    }

    public async Task<bool> PollStatusAsync(CancellationToken cancellationToken = default)
    {
        var token = BeginLoad();
        try
        {
            var status = await _rpc.StatusAsync(cancellationToken).ConfigureAwait(false);
            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    return;
                }
                _daemonAvailable = true;
                _statusOk = true;
                ApplyStatus(status, clearError: true);
            }).ConfigureAwait(false);
            return true;
        }
        catch (DaemonRpcException ex)
        {
            var message = DescribeBreakGlassError("BreakGlass status poll", ex);
            var transport = RpcErrorMapper.IsTransportFailure(ex) ||
                ex.Kind == DaemonErrorKind.Configuration;
            await Ui.InvokeAsync(() =>
            {
                if (!IsCurrent(token))
                {
                    return;
                }
                _daemonAvailable = !transport;
                _statusOk = false;
                StateText = transport ? "Unavailable" : "Error";
                ErrorText = message;
                UpdateEnabledStates();
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            EndLoad();
        }
    }

    public async Task<bool> RequestAsync(
        string? entitlementId,
        string? targetUuid,
        string? targetHostname,
        string? targetIp,
        string? principal,
        int ttlSeconds,
        bool confirmed,
        CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() =>
        {
            ErrorText = "";
            LastActionText = "";
            ResetConfirmations();
        }).ConfigureAwait(false);

        if (!confirmed)
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "BreakGlass request requires explicit secondary confirmation (confirmed=true); no PAM prompt or RPC was attempted.";
                StatusMessageText = "BreakGlass cache request was not attempted.";
            }).ConfigureAwait(false);
            return false;
        }

        var resolvedTtl = ttlSeconds == 0 ? DefaultTtlSeconds : ttlSeconds;
        if (resolvedTtl is < MinTtlSeconds or > MaxTtlSeconds)
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = $"BreakGlass TTL must be between {MinTtlSeconds} and {MaxTtlSeconds} seconds (default {DefaultTtlSeconds}).";
                StatusMessageText = "BreakGlass cache request was not attempted.";
            }).ConfigureAwait(false);
            return false;
        }

        var entitlement = entitlementId?.Trim() ?? "";
        var targetUuidValue = targetUuid?.Trim() ?? "";
        var targetHostnameValue = targetHostname?.Trim() ?? "";
        var targetIpValue = targetIp?.Trim() ?? "";
        var principalValue = principal?.Trim() ?? "";
        if (entitlement.Length == 0 || targetUuidValue.Length == 0 || targetHostnameValue.Length == 0 ||
            targetIpValue.Length == 0 || principalValue.Length == 0)
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "BreakGlass request requires entitlement_id, target_uuid, target_hostname, target_ip and principal.";
                StatusMessageText = "BreakGlass cache request was not attempted.";
            }).ConfigureAwait(false);
            return false;
        }

        var invalidField = !IsValidEntitlementId(entitlement)
            ? "entitlement_id must be 1-128 characters matching ^[A-Za-z0-9._:-]+$"
            : !IsValidUuid(targetUuidValue)
                ? "target_uuid must be a canonical UUID"
                : !IsValidHostname(targetHostnameValue)
                    ? "target_hostname must be a valid hostname (1-253 characters)"
                    : !IsValidTargetIp(targetIpValue)
                        ? "target_ip must be a valid IPv4 or IPv6 address"
                        : !IsValidPrincipal(principalValue)
                            ? "principal must be a valid SSH principal (1-64 characters, not a UUID)"
                            : null;
        if (invalidField != null)
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "BreakGlass request field is invalid: " + invalidField + ".";
                StatusMessageText = "BreakGlass cache request was not attempted; no PAM prompt or RPC was sent.";
            }).ConfigureAwait(false);
            return false;
        }

        if (await IsDeviceRevokedOnUiAsync().ConfigureAwait(false))
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "Device revoked: BreakGlass request is disabled.";
                StatusMessageText = "BreakGlass cache request was not attempted.";
            }).ConfigureAwait(false);
            return false;
        }

        if (!_actionGate.Wait(0))
        {
            await Ui.InvokeAsync(() => ErrorText = "Another BreakGlass action is already in progress.").ConfigureAwait(false);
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
                var error = $"{reauth.Message}{hint}";
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = error;
                    StatusMessageText = "BreakGlass cache request cancelled/failed; no request was sent.";
                }).ConfigureAwait(false);
                Notify(
                    reauth.IsCancelled ? "BreakGlass request cancelled" : "PAM re-authentication failed",
                    StatusMessageText,
                    reauth.IsCancelled ? NotificationSeverity.Warning : NotificationSeverity.Error);
                return false;
            }

            BumpMutationVersion();
            await Ui.InvokeAsync(() => StatusMessageText = "Requesting BreakGlass cache certificate from the daemon…").ConfigureAwait(false);
            try
            {
                var result = await _rpc.RequestAsync(
                        new BreakGlassRequestParams
                        {
                            EntitlementId = entitlement,
                            TargetUuid = targetUuidValue,
                            TargetHostname = targetHostnameValue,
                            TargetIp = targetIpValue,
                            Principal = principalValue,
                            TtlSeconds = resolvedTtl,
                            Confirmed = true,
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
                BumpMutationVersion();
                const string action = "BreakGlass cache certificate requested and cached.";
                await Ui.InvokeAsync(() =>
                {
                    _daemonAvailable = true;
                    _statusOk = true;
                    ApplyStatus(result, clearError: true);
                    LastActionText = action;
                    StatusMessageText = action;
                }).ConfigureAwait(false);
                Notify("BreakGlass cache requested", action, NotificationSeverity.Success);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeBreakGlassError("BreakGlass request", ex);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = message;
                    StatusMessageText = "BreakGlass cache request failed; the previous cache (if any) was left unchanged.";
                }).ConfigureAwait(false);
                Notify("BreakGlass request failed", message, NotificationSeverity.Error);
                return false;
            }
        }
        catch (OperationCanceledException)
        {
            BumpMutationVersion();
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "BreakGlass cache request was cancelled.";
                StatusMessageText = "BreakGlass cache request did not complete; no request was sent.";
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() =>
            {
                IsActionBusy = false;
                ResetConfirmations();
            }).ConfigureAwait(false);
            _actionGate.Release();
            RaiseActionCompleted();
        }
    }

    public async Task<bool> RenewAsync(bool confirmed, CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() =>
        {
            ErrorText = "";
            LastActionText = "";
            ResetConfirmations();
        }).ConfigureAwait(false);

        if (!confirmed)
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "BreakGlass renewal requires explicit confirmation (confirmed=true); no PAM prompt or RPC was attempted.";
                StatusMessageText = "BreakGlass renewal was not attempted.";
            }).ConfigureAwait(false);
            return false;
        }

        if (await IsDisabledForRenewOrActivateAsync().ConfigureAwait(false))
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = string.IsNullOrWhiteSpace(AlertText)
                    ? "BreakGlass renewal is disabled in the current state."
                    : AlertText;
                StatusMessageText = "BreakGlass renewal was not attempted.";
            }).ConfigureAwait(false);
            return false;
        }

        if (!_actionGate.Wait(0))
        {
            await Ui.InvokeAsync(() => ErrorText = "Another BreakGlass action is already in progress.").ConfigureAwait(false);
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
                var error = $"{reauth.Message}{hint}";
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = error;
                    StatusMessageText = "BreakGlass renewal cancelled/failed; no renewal was sent.";
                }).ConfigureAwait(false);
                Notify(
                    reauth.IsCancelled ? "BreakGlass renewal cancelled" : "PAM re-authentication failed",
                    StatusMessageText,
                    reauth.IsCancelled ? NotificationSeverity.Warning : NotificationSeverity.Error);
                return false;
            }

            BumpMutationVersion();
            await Ui.InvokeAsync(() => StatusMessageText = "Renewing BreakGlass cache certificate through the daemon…").ConfigureAwait(false);
            try
            {
                var result = await _rpc.RenewAsync(true, cancellationToken).ConfigureAwait(false);
                BumpMutationVersion();
                const string action = "BreakGlass cache certificate renewed.";
                await Ui.InvokeAsync(() =>
                {
                    _daemonAvailable = true;
                    _statusOk = true;
                    ApplyStatus(result, clearError: true);
                    LastActionText = action;
                    StatusMessageText = action;
                }).ConfigureAwait(false);
                Notify("BreakGlass cache renewed", action, NotificationSeverity.Success);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeBreakGlassError("BreakGlass renewal", ex);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = message;
                    StatusMessageText = "BreakGlass renewal failed; the previous cache (if any) was left unchanged.";
                }).ConfigureAwait(false);
                Notify("BreakGlass renewal failed", message, NotificationSeverity.Error);
                return false;
            }
        }
        catch (OperationCanceledException)
        {
            BumpMutationVersion();
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "BreakGlass renewal was cancelled.";
                StatusMessageText = "BreakGlass renewal did not complete; no renewal was sent.";
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() =>
            {
                IsActionBusy = false;
                ResetConfirmations();
            }).ConfigureAwait(false);
            _actionGate.Release();
            RaiseActionCompleted();
        }
    }

    public async Task<bool> ReauthenticateAsync(CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() =>
        {
            ErrorText = "";
            LastActionText = "";
        }).ConfigureAwait(false);

        if (await IsDeviceRevokedOnUiAsync().ConfigureAwait(false))
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "Device revoked: BreakGlass re-authentication is disabled.";
                StatusMessageText = "BreakGlass re-authentication was not attempted.";
            }).ConfigureAwait(false);
            return false;
        }

        if (!_actionGate.Wait(0))
        {
            await Ui.InvokeAsync(() => ErrorText = "Another BreakGlass action is already in progress.").ConfigureAwait(false);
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
                var error = $"{reauth.Message}{hint}";
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = error;
                    StatusMessageText = "BreakGlass re-authentication cancelled/failed; no state changed.";
                }).ConfigureAwait(false);
                Notify(
                    reauth.IsCancelled ? "BreakGlass re-authentication cancelled" : "PAM re-authentication failed",
                    StatusMessageText,
                    reauth.IsCancelled ? NotificationSeverity.Warning : NotificationSeverity.Error);
                return false;
            }

            BumpMutationVersion();
            try
            {
                var result = await _rpc.ReauthAsync(cancellationToken).ConfigureAwait(false);
                BumpMutationVersion();
                const string action = "BreakGlass local re-authentication recorded.";
                await Ui.InvokeAsync(() =>
                {
                    _daemonAvailable = true;
                    _statusOk = true;
                    ApplyStatus(result, clearError: true);
                    LastActionText = action;
                    StatusMessageText = action + " Automatic renewal can resume while the entitlement remains active.";
                }).ConfigureAwait(false);
                Notify("BreakGlass re-authenticated", action, NotificationSeverity.Success);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeBreakGlassError("BreakGlass reauth", ex);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = message;
                    StatusMessageText = "BreakGlass re-authentication failed; no state changed.";
                }).ConfigureAwait(false);
                Notify("BreakGlass re-authentication failed", message, NotificationSeverity.Error);
                return false;
            }
        }
        catch (OperationCanceledException)
        {
            BumpMutationVersion();
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "BreakGlass re-authentication was cancelled.";
                StatusMessageText = "BreakGlass re-authentication did not complete; no state changed.";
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

    public async Task<bool> ActivateAsync(string? reason, bool confirmed, CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() =>
        {
            ErrorText = "";
            LastActionText = "";
            ActivationFailureText = "";
            ResetConfirmations();
        }).ConfigureAwait(false);

        if (!IsValidReason(reason))
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = $"Activation reason is required (1–{MaxReasonLength} characters, no NUL, CR or LF).";
                StatusMessageText = "Offline BreakGlass activation was not attempted; no PAM prompt or RPC was sent.";
            }).ConfigureAwait(false);
            return false;
        }
        var validReason = reason!;

        if (await IsDeviceRevokedOnUiAsync().ConfigureAwait(false))
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "Device revoked: BreakGlass offline activation is disabled.";
                StatusMessageText = "Offline BreakGlass activation was not attempted.";
            }).ConfigureAwait(false);
            return false;
        }

        if (confirmed && await IsDisabledForRenewOrActivateAsync().ConfigureAwait(false))
        {
            await Ui.InvokeAsync(() =>
            {
                ErrorText = string.IsNullOrWhiteSpace(AlertText)
                    ? "BreakGlass offline activation is disabled in the current state."
                    : AlertText;
                StatusMessageText = "Offline BreakGlass activation was not attempted.";
            }).ConfigureAwait(false);
            return false;
        }

        if (!_actionGate.Wait(0))
        {
            await Ui.InvokeAsync(() => ErrorText = "Another BreakGlass action is already in progress.").ConfigureAwait(false);
            return false;
        }
        BumpMutationVersion();
        try
        {
            await Ui.InvokeAsync(() =>
            {
                IsActionBusy = true;
                StatusMessageText = confirmed
                    ? "Starting offline BreakGlass activation with PAM re-authentication…"
                    : "Declining BreakGlass activation confirmation…";
            }).ConfigureAwait(false);

            BreakGlassActivationResult start;
            try
            {
                start = await _rpc.ActivateAsync(validReason, confirmed, cancellationToken).ConfigureAwait(false);
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeBreakGlassError(
                    confirmed ? "BreakGlass activation" : "BreakGlass activation confirmation",
                    ex);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ActivationStatusText = "FAILED";
                    ActivationFailureText = message;
                    ActivationAgentSocketText = EmptyValue;
                    ActivationCertificateFileText = EmptyValue;
                    ActivationSerialText = EmptyValue;
                    ActivationValidityText = EmptyValue;
                    ActivationFingerprintText = EmptyValue;
                    ErrorText = message;
                    LastActionText = "Offline BreakGlass activation failed.";
                    StatusMessageText =
                        "BreakGlass activation failed; no cached certificate was installed. " +
                        "The daemon records activation outcomes; the GUI does not write audit events.";
                }).ConfigureAwait(false);
                Notify("BreakGlass activation failed", message, NotificationSeverity.Error);
                return false;
            }

            if (IsSucceeded(start.Status))
            {
                return await CompleteActivationSuccessAsync(start, cancellationToken).ConfigureAwait(false);
            }

            if (!string.Equals(start.Status, "PENDING", StringComparison.OrdinalIgnoreCase))
            {
                return await CompleteActivationFailureAsync(
                        start,
                        string.IsNullOrWhiteSpace(start.Error) ? "BreakGlass activation failed." : start.Error!,
                        canceled: false,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            if (string.IsNullOrWhiteSpace(start.ActivationId))
            {
                return await CompleteActivationFailureAsync(
                        start,
                        "BreakGlass activation did not return an activation_id.",
                        canceled: false,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            return await DriveActivationPamAsync(start, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            BumpMutationVersion();
            await Ui.InvokeAsync(() =>
            {
                ActivationStatusText = "FAILED";
                ActivationFailureText = "BreakGlass activation was cancelled.";
                ErrorText = "BreakGlass activation was cancelled.";
                LastActionText = "Offline BreakGlass activation cancelled.";
                StatusMessageText = "BreakGlass activation was cancelled; the daemon owns the failed outcome.";
            }).ConfigureAwait(false);
            Notify("BreakGlass activation cancelled", "BreakGlass activation was cancelled.", NotificationSeverity.Warning);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() =>
            {
                IsActionBusy = false;
                ResetConfirmations();
            }).ConfigureAwait(false);
            _actionGate.Release();
            RaiseActionCompleted();
        }
    }

    private async Task<bool> DriveActivationPamAsync(
        BreakGlassActivationResult start,
        CancellationToken cancellationToken)
    {
        var activationId = start.ActivationId;
        var authId = start.AuthId;
        var challenge = start.Challenge;

        if (string.IsNullOrWhiteSpace(authId) || challenge is null)
        {
            try
            {
                var final = await PollActivationResultAsync(activationId, cancellationToken).ConfigureAwait(false);
                if (IsSucceeded(final.Status))
                {
                    return await CompleteActivationSuccessAsync(final, cancellationToken).ConfigureAwait(false);
                }
                return await CompleteActivationFailureAsync(
                        final,
                        string.IsNullOrWhiteSpace(final.Error)
                            ? "BreakGlass activation did not complete (status " + final.Status + ")."
                            : final.Error!,
                        canceled: false,
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeBreakGlassError("BreakGlass activation result", ex);
                return await CompleteActivationFailureAsync(null, message, canceled: false, cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        for (var step = 0; step <= PamReauthService.MaxChallenges; step++)
        {
            if (step == PamReauthService.MaxChallenges)
            {
                await TryCancelAuthAsync(authId!).ConfigureAwait(false);
                return await FinishActivationAfterPamStopAsync(
                        activationId,
                        "PAM re-authentication exceeded the maximum number of challenge prompts.",
                        canceled: false,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            PasswordPromptResult response;
            try
            {
                var promptTask = await Ui
                    .InvokeAsync(() => _passwordPrompt.PromptAsync(challenge!, cancellationToken))
                    .ConfigureAwait(false);
                response = await promptTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await TryCancelAuthAsync(authId!).ConfigureAwait(false);
                return await FinishActivationAfterPamStopAsync(
                        activationId,
                        "PAM re-authentication was cancelled.",
                        canceled: true,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            if (response.Cancelled)
            {
                await TryCancelAuthAsync(authId!).ConfigureAwait(false);
                return await FinishActivationAfterPamStopAsync(
                        activationId,
                        "PAM re-authentication was cancelled.",
                        canceled: true,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            // The PAM response is sent directly to the daemon socket and never
            // stored, logged or copied into View state.
            var secret = response.Secret ?? "";
            AuthResult authResult;
            try
            {
                authResult = await _client.CallAsync<AuthResult>(
                        "auth.respond",
                        new AuthRespondParams { AuthId = authId!, Response = secret },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (DaemonRpcException ex)
            {
                var description = RpcErrorMapper.DescribePam(ex);
                var hint = string.IsNullOrWhiteSpace(description.Hint) ? "" : $" {description.Hint}";
                return await FinishActivationAfterPamStopAsync(
                        activationId,
                        $"{description.Message}{hint}",
                        description.Cancelled || ex.RpcErrorKind == DaemonRpcErrorKind.AuthCancelled,
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await TryCancelAuthAsync(authId!).ConfigureAwait(false);
                return await FinishActivationAfterPamStopAsync(
                        activationId,
                        "PAM re-authentication was cancelled.",
                        canceled: true,
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            finally
            {
                secret = "";
            }

            if (authResult.Authenticated ||
                string.Equals(authResult.Status, "SUCCESS", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    var final = await PollActivationResultAsync(activationId, cancellationToken).ConfigureAwait(false);
                    if (IsSucceeded(final.Status))
                    {
                        return await CompleteActivationSuccessAsync(final, cancellationToken).ConfigureAwait(false);
                    }
                    return await CompleteActivationFailureAsync(
                            final,
                            string.IsNullOrWhiteSpace(final.Error)
                                ? "BreakGlass activation did not complete (status " + final.Status + ")."
                                : final.Error!,
                            canceled: false,
                            cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (DaemonRpcException ex)
                {
                    var message = DescribeBreakGlassError("BreakGlass activation result", ex);
                    return await CompleteActivationFailureAsync(null, message, canceled: false, cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            if (string.Equals(authResult.Status, "CHALLENGE", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(authResult.AuthId) &&
                authResult.Challenge is not null)
            {
                authId = authResult.AuthId!;
                challenge = authResult.Challenge;
                continue;
            }

            await TryCancelAuthAsync(authId!).ConfigureAwait(false);
            return await FinishActivationAfterPamStopAsync(
                    activationId,
                    "PAM re-authentication returned an unexpected response state.",
                    canceled: false,
                    cancellationToken)
                .ConfigureAwait(false);
        }

        return await CompleteActivationFailureAsync(
                null,
                "BreakGlass activation did not complete.",
                canceled: false,
                cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<bool> FinishActivationAfterPamStopAsync(
        string activationId,
        string fallbackMessage,
        bool canceled,
        CancellationToken cancellationToken)
    {
        BreakGlassActivationResult? result = null;
        try
        {
            result = await PollActivationResultAsync(activationId, cancellationToken).ConfigureAwait(false);
        }
        catch (DaemonRpcException)
        {
            // Keep the PAM failure as the displayed reason if the final result
            // cannot be read; the daemon still owns the activation outcome.
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
        }

        if (result is not null && IsSucceeded(result.Status))
        {
            return await CompleteActivationSuccessAsync(result, cancellationToken).ConfigureAwait(false);
        }
        var message = result is not null && !string.IsNullOrWhiteSpace(result.Error)
            ? result.Error!
            : fallbackMessage;
        return await CompleteActivationFailureAsync(result, message, canceled, cancellationToken).ConfigureAwait(false);
    }

    private async Task<BreakGlassActivationResult> PollActivationResultAsync(
        string activationId,
        CancellationToken cancellationToken)
    {
        var deadline = _utcNow() + _activationResultTimeout;
        var delay = _activationPollInitialDelay;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var last = await _rpc.ActivationResultAsync(activationId, cancellationToken).ConfigureAwait(false);
            if (!string.Equals(last.Status, "PENDING", StringComparison.OrdinalIgnoreCase))
            {
                return last;
            }
            var now = _utcNow();
            if (now >= deadline)
            {
                return new BreakGlassActivationResult
                {
                    ActivationId = activationId,
                    Status = "TIMEOUT",
                    Error =
                        $"Timed out waiting {_activationResultTimeout.TotalSeconds:0.#}s for the BreakGlass activation result from the daemon.",
                };
            }
            var remaining = deadline - now;
            var wait = delay < remaining ? delay : remaining;
            if (wait > TimeSpan.Zero)
            {
                await _activationPollDelay(wait, cancellationToken).ConfigureAwait(false);
            }
            delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, _activationPollMaxDelay.Ticks));
        }
    }

    private async Task<bool> CompleteActivationSuccessAsync(
        BreakGlassActivationResult result,
        CancellationToken cancellationToken)
    {
        var serial = ValueOrDash(result.CertificateSerial);
        var message =
            $"Offline BreakGlass activation succeeded (serial {serial}); the cached emergency certificate is available through the per-user agent.";
        BumpMutationVersion();
        await Ui.InvokeAsync(() =>
        {
            ApplyActivationResult(result);
            ActivationFailureText = "";
            ErrorText = "";
            LastActionText = message;
            StatusMessageText = message + " The daemon recorded the activation audit event.";
        }).ConfigureAwait(false);
        Notify("BreakGlass activation succeeded", message, NotificationSeverity.Success);
        await RefreshStatusQuietlyAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    private async Task<bool> CompleteActivationFailureAsync(
        BreakGlassActivationResult? result,
        string message,
        bool canceled,
        CancellationToken cancellationToken)
    {
        var display = sanitizeMessage(message);
        var timedOut = result is not null &&
            string.Equals(result.Status, "TIMEOUT", StringComparison.OrdinalIgnoreCase);
        BumpMutationVersion();
        await Ui.InvokeAsync(() =>
        {
            if (result is not null)
            {
                ApplyActivationResult(result);
                ActivationStatusText = timedOut ? "TIMEOUT" : "FAILED";
                ActivationFailureText = display;
            }
            else
            {
                ActivationStatusText = "FAILED";
                ActivationFailureText = display;
                ActivationAgentSocketText = EmptyValue;
                ActivationCertificateFileText = EmptyValue;
                ActivationSerialText = EmptyValue;
                ActivationValidityText = EmptyValue;
                ActivationFingerprintText = EmptyValue;
            }
            ErrorText = display;
            LastActionText = timedOut
                ? "Offline BreakGlass activation timed out: " + display
                : "Offline BreakGlass activation failed: " + display;
            StatusMessageText = timedOut
                ? "BreakGlass activation result did not arrive before the client deadline; the daemon still owns the activation outcome and audit event."
                : "BreakGlass activation failed; no cached certificate was installed. " +
                  "The daemon records activation outcomes; the GUI does not write audit events.";
        }).ConfigureAwait(false);
        Notify(
            timedOut
                ? "BreakGlass activation timed out"
                : canceled ? "BreakGlass activation cancelled" : "BreakGlass activation failed",
            display,
            canceled && !timedOut ? NotificationSeverity.Warning : NotificationSeverity.Error);
        await RefreshStatusQuietlyAsync(cancellationToken).ConfigureAwait(false);
        return false;
    }

    public async Task<bool> ClearAsync(CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() =>
        {
            ErrorText = "";
            LastActionText = "";
        }).ConfigureAwait(false);

        if (!_actionGate.Wait(0))
        {
            await Ui.InvokeAsync(() => ErrorText = "Another BreakGlass action is already in progress.").ConfigureAwait(false);
            return false;
        }
        BumpMutationVersion();
        try
        {
            await Ui.InvokeAsync(() =>
            {
                IsActionBusy = true;
                StatusMessageText = "Clearing BreakGlass emergency key, encrypted cache and agent entry…";
            }).ConfigureAwait(false);
            try
            {
                var result = await _rpc.ClearAsync(cancellationToken).ConfigureAwait(false);
                BumpMutationVersion();
                const string action = "Cleared BreakGlass emergency key, encrypted cache and agent entry.";
                await Ui.InvokeAsync(() =>
                {
                    _daemonAvailable = true;
                    _statusOk = true;
                    ApplyStatus(result, clearError: true);
                    ResetActivationFields();
                    LastActionText = action;
                    StatusMessageText = action;
                }).ConfigureAwait(false);
                Notify("BreakGlass cache cleared", action, NotificationSeverity.Warning);
                return true;
            }
            catch (DaemonRpcException ex)
            {
                var message = DescribeBreakGlassError("BreakGlass clear", ex);
                BumpMutationVersion();
                await Ui.InvokeAsync(() =>
                {
                    ErrorText = message;
                    StatusMessageText = "BreakGlass cache clear failed.";
                }).ConfigureAwait(false);
                Notify("BreakGlass clear failed", message, NotificationSeverity.Error);
                return false;
            }
        }
        catch (OperationCanceledException)
        {
            BumpMutationVersion();
            await Ui.InvokeAsync(() =>
            {
                ErrorText = "BreakGlass cache clear was cancelled.";
                StatusMessageText = "BreakGlass cache clear did not complete.";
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

    public static string DescribeBreakGlassError(string operation, DaemonRpcException ex) =>
        RpcErrorMapper.DescribeBreakGlass(operation, ex);

    private async Task<bool> IsDeviceRevokedOnUiAsync() =>
        await Ui.InvokeAsync(() => _deviceRevoked).ConfigureAwait(false);

    private async Task<bool> IsDisabledForRenewOrActivateAsync() =>
        await Ui.InvokeAsync(() => _deviceRevoked || (!string.IsNullOrEmpty(_entitlementStatus) &&
            (!_entitlementActive || _entitlementInactive || !_cachedExecutable ||
             _cachedCertExpired || _cachedCertNotYetValid))).ConfigureAwait(false);

    private async Task RefreshStatusQuietlyAsync(CancellationToken cancellationToken)
    {
        try
        {
            var status = await _rpc.StatusAsync(cancellationToken).ConfigureAwait(false);
            BumpMutationVersion();
            await Ui.InvokeAsync(() =>
            {
                _daemonAvailable = true;
                _statusOk = true;
                ApplyStatus(status, clearError: false);
            }).ConfigureAwait(false);
        }
        catch (DaemonRpcException)
        {
            // Best-effort refresh; keep the activation outcome/error visible.
        }
        catch (OperationCanceledException)
        {
            // Best-effort refresh; keep the activation outcome/error visible.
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

    private void ApplyStatus(BreakGlassStatusResult status, bool clearError)
    {
        _lastStatus = status;
        _initialized = status.Initialized;
        _cached = status.Cached;
        _entitlementStatus = status.Entitlement?.Status ?? "";
        _entitlementRevoked = string.Equals(_entitlementStatus, "REVOKED", StringComparison.OrdinalIgnoreCase);
        _entitlementExpired = string.Equals(_entitlementStatus, "EXPIRED", StringComparison.OrdinalIgnoreCase);
        _entitlementScheduled = string.Equals(_entitlementStatus, "SCHEDULED", StringComparison.OrdinalIgnoreCase);
        _entitlementActive = status.Entitlement is { Enabled: true } &&
            string.Equals(status.Entitlement.Status, "ACTIVE", StringComparison.OrdinalIgnoreCase);
        _entitlementInactive = _entitlementRevoked || _entitlementExpired || _entitlementScheduled;
        var now = status.Now == default ? _utcNow() : status.Now;
        _cachedCertExpired = status.Cached &&
            status.ValidBefore is { } validBefore &&
            validBefore <= now;
        _cachedCertNotYetValid = status.Cached &&
            status.ValidBefore is not null &&
            status.ValidAfter is { } validAfter &&
            validAfter > now;
        _cachedExecutable = status.Cached &&
            status.ValidBefore is { } executableValidBefore &&
            executableValidBefore > now &&
            !(_cachedCertNotYetValid);

        InitializedText = status.Initialized ? "Yes" : "No";
        CachedText = status.Cached ? "Yes" : "No";
        CacheStateText = ComputeCacheState(status);

        var entitlement = status.Entitlement;
        if (entitlement is null)
        {
            ResetEntitlementFields();
        }
        else
        {
            EntitlementIdText = ValueOrDash(entitlement.EntitlementId);
            EntitlementStatusText = ValueOrDash(entitlement.Status);
            EntitlementWindowText =
                $"{FormatTimestamp(entitlement.NotBefore)} – {FormatTimestamp(entitlement.NotAfter)} · TTL {entitlement.TtlSeconds}s";
            var source = string.IsNullOrWhiteSpace(entitlement.Source) ? "LOCAL_SNAPSHOT" : entitlement.Source!;
            EntitlementSourceText =
                $"{source} · refreshed {FormatTimestamp(entitlement.LastRefreshedAt)}";
            EntitlementEnabledText = entitlement.Enabled ? "Yes" : "No";
            SubjectUuidText = ValueOrDash(entitlement.SubjectUuid);
            TargetUuidsText = entitlement.TargetUuids.Count == 0
                ? EmptyValue
                : string.Join(", ", entitlement.TargetUuids);
        }

        if (!status.Initialized && !status.Cached && status.Entitlement is null)
        {
            ResetCacheFields();
        }
        else
        {
            var targetUuid = ValueOrDash(status.TargetUuid);
            var targetHostname = ValueOrDash(status.TargetHostname);
            var targetIp = ValueOrDash(status.TargetIp);
            TargetUuidText = targetUuid;
            TargetHostnameText = targetHostname;
            TargetIpText = targetIp;
            TargetText = $"{targetHostname} ({targetUuid}) · IP {targetIp}";
            PrincipalText = ValueOrDash(status.Principal);
            RequestIdText = ValueOrDash(status.RequestId);
            SerialText = ValueOrDash(status.Serial);
            FingerprintText = ValueOrDash(status.PublicKeyFingerprintSha256);
            ValidityText = FormatRange(status.ValidAfter, status.ValidBefore);
            IssuedAtText = FormatTimestamp(status.IssuedAt);
            LastRenewedText = FormatTimestamp(status.LastRenewedAt);
            NextRenewalText = FormatTimestamp(status.NextRenewalAt);
            LastReauthText = FormatTimestamp(status.LastReauthAt);
        }
        ReauthRequiredText = status.ReauthRequired ? "Yes — PAM re-authentication required" : "No";
        LastErrorText = string.IsNullOrWhiteSpace(status.LastError) ? EmptyValue : status.LastError!;

        if (clearError)
        {
            ErrorText = "";
        }
        UpdateStateTextFromStatus();
        UpdateEnabledStates();
    }

    private string ComputeCacheState(BreakGlassStatusResult status)
    {
        if (_deviceRevoked)
        {
            return "Disabled (device revoked)";
        }
        if (!status.Initialized && !status.Cached)
        {
            return "No cache";
        }
        if (status.Entitlement?.Status == "REVOKED" || _entitlementRevoked)
        {
            return "Revoked";
        }
        if (status.Entitlement?.Status == "EXPIRED" || _entitlementExpired || _cachedCertExpired)
        {
            return "Expired";
        }
        if (status.Entitlement?.Status == "SCHEDULED" || _entitlementScheduled)
        {
            return "Scheduled (not active)";
        }
        if (_cachedCertNotYetValid)
        {
            return "Not yet valid";
        }
        if (!status.Cached)
        {
            return "Unavailable";
        }
        return "Valid";
    }

    private void UpdateStateTextFromStatus()
    {
        if (_deviceRevoked)
        {
            StateText = "Disabled";
            return;
        }
        if (_lastStatus is null)
        {
            return;
        }
        if (!_initialized && !_cached)
        {
            StateText = "No BreakGlass cache";
        }
        else if (_entitlementRevoked)
        {
            StateText = "Revoked";
        }
        else if (_entitlementExpired || _cachedCertExpired)
        {
            StateText = "Expired";
        }
        else if (_cachedCertNotYetValid)
        {
            StateText = "Not active";
        }
        else if (_entitlementScheduled)
        {
            StateText = "Not active";
        }
        else
        {
            StateText = "Ready";
        }
    }

    private void UpdateAlertAndEnabledStates()
    {
        AlertText = BuildAlertText();
        RequestEnabled = !IsActionBusy && !_deviceRevoked && _daemonAvailable && _statusOk;
        RenewEnabled = !IsActionBusy && !_deviceRevoked && _daemonAvailable && _statusOk &&
            _initialized && _cached && _cachedExecutable && _entitlementActive && !_entitlementInactive &&
            !_cachedCertExpired && !_cachedCertNotYetValid;
        ReauthEnabled = !IsActionBusy && !_deviceRevoked && _daemonAvailable && _statusOk &&
            _initialized;
        ActivateEnabled = !IsActionBusy && !_deviceRevoked && _daemonAvailable && _statusOk &&
            _initialized && _cachedExecutable && _entitlementActive && !_entitlementInactive &&
            !_cachedCertExpired && !_cachedCertNotYetValid;
        ClearEnabled = !IsActionBusy && _daemonAvailable;
    }

    private void UpdateEnabledStates()
    {
        UpdateAlertAndEnabledStates();
    }

    private string BuildAlertText()
    {
        if (_deviceRevoked)
        {
            var suffix = string.IsNullOrWhiteSpace(_deviceRevocationReason) ? "" : $": {_deviceRevocationReason}";
            return $"Device revoked{suffix}. BreakGlass request, renewal and offline activation are disabled; clear local cache material after review.";
        }
        if (_lastStatus is null)
        {
            return "";
        }
        if (_entitlementRevoked)
        {
            return "BreakGlass entitlement revoked. Renewal and offline activation are disabled; request a new entitlement while the CA is online.";
        }
        if (_entitlementExpired)
        {
            return "BreakGlass entitlement expired. Renewal and offline activation are disabled.";
        }
        if (_entitlementScheduled)
        {
            return "BreakGlass entitlement is not active yet (SCHEDULED). Renewal and offline activation are disabled.";
        }
        if (_cachedCertExpired)
        {
            return "Cached BreakGlass certificate expired. Offline activation is disabled; renew or request a new cache while the CA is online.";
        }
        if (_cachedCertNotYetValid)
        {
            return "Cached BreakGlass certificate is not valid yet. Offline activation is disabled until its validity window starts.";
        }
        return "";
    }

    private void ApplyActivationResult(BreakGlassActivationResult result)
    {
        ActivationStatusText = string.IsNullOrWhiteSpace(result.Status) ? EmptyValue : result.Status!;
        ActivationAgentSocketText = ValueOrDash(result.AgentSocket);
        ActivationCertificateFileText = ValueOrDash(result.CertificateFile);
        ActivationSerialText = ValueOrDash(result.CertificateSerial);
        ActivationValidityText = FormatRange(result.ValidAfter, result.ValidBefore);
        ActivationFingerprintText = ValueOrDash(result.PublicKeyFingerprintSha256);
        ActivationFailureText = string.Equals(result.Status, "FAILED", StringComparison.OrdinalIgnoreCase)
            ? ValueOrDash(result.Error)
            : "";
    }

    private void ResetEntitlementFields()
    {
        EntitlementIdText = EmptyValue;
        EntitlementStatusText = EmptyValue;
        EntitlementWindowText = EmptyValue;
        EntitlementSourceText = EmptyValue;
        EntitlementEnabledText = EmptyValue;
        SubjectUuidText = EmptyValue;
        TargetUuidsText = EmptyValue;
    }

    private void ResetCacheFields()
    {
        TargetText = EmptyValue;
        TargetUuidText = EmptyValue;
        TargetHostnameText = EmptyValue;
        TargetIpText = EmptyValue;
        PrincipalText = EmptyValue;
        RequestIdText = EmptyValue;
        SerialText = EmptyValue;
        FingerprintText = EmptyValue;
        ValidityText = EmptyValue;
        IssuedAtText = EmptyValue;
        LastRenewedText = EmptyValue;
        NextRenewalText = EmptyValue;
        LastReauthText = EmptyValue;
        ReauthRequiredText = EmptyValue;
        LastErrorText = EmptyValue;
    }

    private void ResetActivationFields()
    {
        ActivationStatusText = EmptyValue;
        ActivationAgentSocketText = EmptyValue;
        ActivationCertificateFileText = EmptyValue;
        ActivationSerialText = EmptyValue;
        ActivationValidityText = EmptyValue;
        ActivationFingerprintText = EmptyValue;
        ActivationFailureText = "";
    }

    private async Task TryCancelAuthAsync(string authId)
    {
        try
        {
            await _client.CallAsync<AuthResult>(
                    "auth.cancel",
                    new AuthCancelParams { AuthId = authId },
                    CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup; the daemon also expires pending challenges.
        }
    }

    private static bool IsSucceeded(string? status) =>
        string.Equals(status, "SUCCEEDED", StringComparison.OrdinalIgnoreCase);

    private static string sanitizeMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return "BreakGlass activation failed.";
        }
        var builder = new StringBuilder(Math.Min(message.Length, 512));
        var lastSpace = false;
        foreach (var rune in message.EnumerateRunes())
        {
            if (builder.Length >= 512)
            {
                break;
            }
            if (rune.Value == '\n' || rune.Value == '\r' || rune.Value == '\t' || Rune.IsControl(rune))
            {
                if (!lastSpace)
                {
                    builder.Append(' ');
                    lastSpace = true;
                }
                continue;
            }
            if (Rune.IsWhiteSpace(rune))
            {
                if (!lastSpace)
                {
                    builder.Append(' ');
                    lastSpace = true;
                }
                continue;
            }
            builder.Append(rune);
            lastSpace = false;
        }
        var value = builder.ToString().Trim();
        return value.Length == 0 ? "BreakGlass activation failed." : value;
    }

    private static string FormatRange(DateTimeOffset? start, DateTimeOffset? end) =>
        start is null && end is null
            ? EmptyValue
            : $"{FormatTimestamp(start)} – {FormatTimestamp(end)}";

    private static string FormatTimestamp(DateTimeOffset? timestamp) =>
        timestamp is null
            ? EmptyValue
            : timestamp.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

    private static string ValueOrDash(string? value) =>
        string.IsNullOrWhiteSpace(value) ? EmptyValue : value!;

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
