using System.Text;

namespace BwSshAgent.Core.Ca;

public enum BreakGlassNoticeSeverity
{
    None,
    Informational,
    Success,
    Warning,
    Error,
}

/// <summary>
/// Testable UI presenter for the Windows BreakGlass page. It owns busy gating, confirmation resets,
/// sanitized InfoBar notices, activation eligibility warnings and status text so the WinUI page stays
/// a thin projection and all behavior is covered by headless Core tests.
/// </summary>
public sealed class BreakGlassPresenter : IDisposable
{
    private readonly IBreakGlassService? _service;
    private readonly object _sync = new();
    private bool _disposed;
    private BreakGlassStatus? _status;
    private bool _serviceAvailable;
    private bool _requestBusy;
    private bool _activateBusy;
    private bool _refreshBusy;
    private bool _clearBusy;
    private bool _requestConfirmed;
    private bool _activateConfirmed;
    private bool _canRequest;
    private bool _canRefreshEntitlement;
    private bool _canReauth;
    private bool _canClear;
    private bool _canActivate;
    private string _statusText = "";
    private string _cacheText = "";
    private string _timesText = "";
    private string _errorText = "";
    private string _activationGateWarning = "";
    private BreakGlassNoticeSeverity _noticeSeverity = BreakGlassNoticeSeverity.None;
    private string? _noticeTitle;
    private string? _noticeMessage;
    private long _noticeVersion;

    public BreakGlassPresenter(IBreakGlassService? service)
    {
        _service = service;
        if (_service != null)
        {
            _service.Changed += OnServiceChanged;
        }
        lock (_sync)
        {
            RefreshLocked();
            if (_service == null)
            {
                SetNoticeLocked(
                    BreakGlassNoticeSeverity.Warning,
                    L.T("BreakGlass 不可用", "BreakGlass unavailable"),
                    L.T("当前未加载 CA BreakGlass 服务。", "The CA BreakGlass service is not loaded."));
            }
        }
    }

    public event Action? Changed;

    public bool ServiceAvailable
    {
        get { lock (_sync) { return _serviceAvailable; } }
    }

    public string StatusText
    {
        get { lock (_sync) { return _statusText; } }
    }

    public string CacheText
    {
        get { lock (_sync) { return _cacheText; } }
    }

    public string TimesText
    {
        get { lock (_sync) { return _timesText; } }
    }

    public string ErrorText
    {
        get { lock (_sync) { return _errorText; } }
    }

    public string ActivationGateWarning
    {
        get { lock (_sync) { return _activationGateWarning; } }
    }

    public bool IsRequestBusy
    {
        get { lock (_sync) { return _requestBusy; } }
    }

    public bool IsActivateBusy
    {
        get { lock (_sync) { return _activateBusy; } }
    }

    public bool IsRefreshBusy
    {
        get { lock (_sync) { return _refreshBusy; } }
    }

    public bool IsClearBusy
    {
        get { lock (_sync) { return _clearBusy; } }
    }

    public bool IsAnyBusy
    {
        get { lock (_sync) { return IsAnyBusyLocked(); } }
    }

    public bool CanRequest
    {
        get { lock (_sync) { return _canRequest; } }
    }

    public bool CanRefreshEntitlement
    {
        get { lock (_sync) { return _canRefreshEntitlement; } }
    }

    public bool CanReauth
    {
        get { lock (_sync) { return _canReauth; } }
    }

    public bool CanClear
    {
        get { lock (_sync) { return _canClear; } }
    }

    public bool CanActivate
    {
        get { lock (_sync) { return _canActivate; } }
    }

    public bool RequestConfirmed
    {
        get { lock (_sync) { return _requestConfirmed; } }
        set { lock (_sync) { _requestConfirmed = value; } RaiseChanged(); }
    }

    public bool ActivateConfirmed
    {
        get { lock (_sync) { return _activateConfirmed; } }
        set { lock (_sync) { _activateConfirmed = value; } RaiseChanged(); }
    }

    public BreakGlassNoticeSeverity NoticeSeverity
    {
        get { lock (_sync) { return _noticeSeverity; } }
    }

    public string? NoticeTitle
    {
        get { lock (_sync) { return _noticeTitle; } }
    }

    public string? NoticeMessage
    {
        get { lock (_sync) { return _noticeMessage; } }
    }

    public bool HasNotice
    {
        get { lock (_sync) { return _noticeSeverity != BreakGlassNoticeSeverity.None; } }
    }

    public long NoticeVersion
    {
        get { lock (_sync) { return _noticeVersion; } }
    }

    public void Refresh()
    {
        lock (_sync)
        {
            RefreshLocked();
        }
        RaiseChanged();
    }

    public async Task<bool> RefreshEntitlementAsync(CancellationToken ct = default)
    {
        if (!TryStart(ref _refreshBusy))
        {
            return false;
        }
        try
        {
            await _service!.RefreshEntitlementAsync(ct).ConfigureAwait(false);
            SetNotice(
                BreakGlassNoticeSeverity.Success,
                L.T("已刷新 BreakGlass 授权", "BreakGlass entitlement refreshed"),
                L.T("已根据 CA 返回更新授权状态。", "Entitlement status updated from the CA."));
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return false;
        }
        catch (CaBreakGlassException ex)
        {
            SetNotice(
                BreakGlassNoticeSeverity.Error,
                L.T("刷新 BreakGlass 授权失败", "Could not refresh BreakGlass entitlement"),
                ex.Message);
            return false;
        }
        catch (CaException ex)
        {
            SetNotice(
                BreakGlassNoticeSeverity.Error,
                L.T("刷新 BreakGlass 授权失败", "Could not refresh BreakGlass entitlement"),
                ex.Message);
            return false;
        }
        catch (Exception)
        {
            SetNotice(
                BreakGlassNoticeSeverity.Error,
                L.T("刷新 BreakGlass 授权失败", "Could not refresh BreakGlass entitlement"),
                L.T("BreakGlass 操作失败。", "The BreakGlass operation failed."));
            return false;
        }
        finally
        {
            EndAction(ref _refreshBusy);
        }
    }

    public async Task<bool> ReauthenticateAsync(CancellationToken ct = default)
    {
        if (!TryStart(ref _refreshBusy))
        {
            return false;
        }
        try
        {
            await _service!.ReauthenticateAsync(ct).ConfigureAwait(false);
            SetNotice(
                BreakGlassNoticeSeverity.Success,
                L.T("已再认证", "Re-authenticated"),
                L.T("BreakGlass 自动续期已恢复（授权未过期时每 6 小时续期）。",
                    "BreakGlass automatic renewal resumed (every 6 hours while the entitlement remains active)."));
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return false;
        }
        catch (CaBreakGlassException ex)
        {
            SetNotice(
                BreakGlassNoticeSeverity.Error,
                L.T("BreakGlass 再认证失败", "BreakGlass re-authentication failed"),
                ex.Message);
            return false;
        }
        catch (CaException ex)
        {
            SetNotice(
                BreakGlassNoticeSeverity.Error,
                L.T("BreakGlass 再认证失败", "BreakGlass re-authentication failed"),
                ex.Message);
            return false;
        }
        catch (Exception)
        {
            SetNotice(
                BreakGlassNoticeSeverity.Error,
                L.T("BreakGlass 再认证失败", "BreakGlass re-authentication failed"),
                L.T("BreakGlass 操作失败。", "The BreakGlass operation failed."));
            return false;
        }
        finally
        {
            EndAction(ref _refreshBusy);
        }
    }

    public async Task<bool> RequestCacheAsync(
        BreakGlassCacheRequest request,
        bool confirmed,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        try
        {
            if (!confirmed)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Warning,
                    L.T("需要显式确认", "Explicit confirmation required"),
                    L.T("请先勾选确认后再申请或续期 BreakGlass 缓存证书。",
                        "Check the confirmation box before requesting or renewing the BreakGlass cache certificate."));
                return false;
            }
            if (!TryStart(ref _requestBusy))
            {
                return false;
            }
            try
            {
                await _service!.RequestCacheAsync(request, confirmed: true, ct).ConfigureAwait(false);
                SetNotice(
                    BreakGlassNoticeSeverity.Success,
                    L.T("BreakGlass 缓存已签发", "BreakGlass cache issued"),
                    L.T("缓存证书已校验并原子保存；下一次自动续期在 6 小时后。",
                        "The cached certificate was verified and saved atomically; the next automatic renewal is in 6 hours."));
                return true;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return false;
            }
            catch (CaBreakGlassException ex)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("BreakGlass 缓存申请失败", "BreakGlass cache request failed"),
                    ex.Message);
                return false;
            }
            catch (CaException ex)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("BreakGlass 缓存申请失败", "BreakGlass cache request failed"),
                    ex.Message);
                return false;
            }
            catch (Exception)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("BreakGlass 缓存申请失败", "BreakGlass cache request failed"),
                    L.T("BreakGlass 操作失败。", "The BreakGlass operation failed."));
                return false;
            }
            finally
            {
                EndAction(ref _requestBusy);
            }
        }
        finally
        {
            ResetConfirmations();
        }
    }

    public async Task<bool> ActivateOfflineAsync(
        string reason,
        bool confirmed,
        CancellationToken ct = default)
    {
        try
        {
            if (!CaBreakGlassValidation.IsSafeReason(reason))
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Warning,
                    L.T("激活原因无效", "Invalid activation reason"),
                    L.T("离线激活原因必须为 1–1024 个字符，且不能包含 NUL/CR/LF。",
                        "The offline activation reason must be 1-1024 characters without NUL/CR/LF."));
                return false;
            }
            if (!TryStart(ref _activateBusy))
            {
                return false;
            }
            try
            {
                var status = _service!.Status;
                if (!CanActivateByState(status))
                {
                    var warning = BuildActivationGateWarning(status);
                    SetNotice(
                        BreakGlassNoticeSeverity.Warning,
                        L.T("离线激活已禁用", "Offline activation disabled"),
                        string.IsNullOrWhiteSpace(warning)
                            ? L.T("当前状态不允许离线激活。", "Offline activation is not allowed in the current state.")
                            : warning);
                    return false;
                }
                var result = await _service.ActivateOfflineAsync(reason, confirmed, ct).ConfigureAwait(false);
                if (result.Succeeded)
                {
                    SetNotice(
                        BreakGlassNoticeSeverity.Success,
                        L.T("离线激活成功", "Offline activation succeeded"),
                        L.T($"已装入缓存应急证书（序列号 {result.AuditEvent?.CachedCertificateSerial}），并记录审计事件。",
                            $"Cached emergency certificate installed (serial {result.AuditEvent?.CachedCertificateSerial}) and audit event recorded."));
                    return true;
                }
                var reasonText = string.IsNullOrWhiteSpace(result.FailureReason)
                    ? L.T("离线激活失败。", "Offline activation failed.")
                    : result.FailureReason!;
                if (result.AuditRecorded)
                {
                    reasonText += L.T(" 已记录 FAILED 审计事件。", " A FAILED audit event was recorded.");
                }
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("离线激活失败", "Offline activation failed"),
                    reasonText);
                return false;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return false;
            }
            catch (CaBreakGlassException ex)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("无法离线激活", "Offline activation refused"),
                    ex.Message);
                return false;
            }
            catch (CaException ex)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("无法离线激活", "Offline activation refused"),
                    ex.Message);
                return false;
            }
            catch (Exception)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("无法离线激活", "Offline activation refused"),
                    L.T("BreakGlass 操作失败。", "The BreakGlass operation failed."));
                return false;
            }
            finally
            {
                EndAction(ref _activateBusy);
            }
        }
        finally
        {
            ResetConfirmations();
        }
    }

    public async Task<bool> ClearAsync(CancellationToken ct = default)
    {
        try
        {
            if (!TryStart(ref _clearBusy))
            {
                return false;
            }
            try
            {
                await _service!.ClearAsync(ct).ConfigureAwait(false);
                SetNotice(
                    BreakGlassNoticeSeverity.Success,
                    L.T("已清除 BreakGlass 缓存", "BreakGlass cache cleared"),
                    L.T("应急密钥、缓存和 agent 条目已清除。", "Emergency key, cache and agent entry were cleared."));
                return true;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return false;
            }
            catch (CaBreakGlassException ex)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("清除 BreakGlass 缓存失败", "Could not clear BreakGlass cache"),
                    ex.Message);
                return false;
            }
            catch (CaException ex)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("清除 BreakGlass 缓存失败", "Could not clear BreakGlass cache"),
                    ex.Message);
                return false;
            }
            catch (Exception)
            {
                SetNotice(
                    BreakGlassNoticeSeverity.Error,
                    L.T("清除 BreakGlass 缓存失败", "Could not clear BreakGlass cache"),
                    L.T("BreakGlass 操作失败。", "The BreakGlass operation failed."));
                return false;
            }
            finally
            {
                EndAction(ref _clearBusy);
            }
        }
        finally
        {
            ResetConfirmations();
        }
    }

    private void OnServiceChanged() => Refresh();

    private bool TryStart(ref bool busyFlag)
    {
        bool started;
        lock (_sync)
        {
            if (_service == null)
            {
                SetNoticeLocked(
                    BreakGlassNoticeSeverity.Warning,
                    L.T("BreakGlass 不可用", "BreakGlass unavailable"),
                    L.T("当前未加载 CA BreakGlass 服务。", "The CA BreakGlass service is not loaded."));
                RefreshLocked();
                started = false;
            }
            else if (IsAnyBusyLocked())
            {
                SetNoticeLocked(
                    BreakGlassNoticeSeverity.Warning,
                    L.T("操作进行中", "Operation in progress"),
                    L.T("另一个 BreakGlass 操作正在进行，请稍候。",
                        "Another BreakGlass operation is already in progress."));
                RefreshLocked();
                started = false;
            }
            else
            {
                busyFlag = true;
                RefreshLocked();
                started = true;
            }
        }
        RaiseChanged();
        return started;
    }

    private void EndAction(ref bool busyFlag)
    {
        lock (_sync)
        {
            busyFlag = false;
            RefreshLocked();
        }
        RaiseChanged();
    }

    private bool IsAnyBusyLocked() =>
        _requestBusy || _activateBusy || _refreshBusy || _clearBusy;

    private void RefreshLocked()
    {
        if (_service == null)
        {
            _serviceAvailable = false;
            _status = null;
            _statusText = L.T("BreakGlass 未加载。", "BreakGlass is not loaded.");
            _cacheText = "";
            _timesText = "";
            _errorText = "";
            _activationGateWarning = "";
            _canRequest = false;
            _canRefreshEntitlement = false;
            _canReauth = false;
            _canClear = false;
            _canActivate = false;
            return;
        }
        _serviceAvailable = true;
        var status = _service.Status;
        _status = status;
        var revokedTime = status.EntitlementRevokedAt is { } revokedTimestamp
            ? FormatTime(revokedTimestamp)
            : null;
        _statusText = !status.HasCache
            ? L.T("尚未签发 BreakGlass 应急缓存证书。", "No BreakGlass emergency cache certificate has been issued.")
            : L.T(
                $"Entitlement：{status.EntitlementId} · 状态 {status.EntitlementStatus} · 窗口 " +
                $"{FormatTime(status.EntitlementNotBefore)} – {FormatTime(status.EntitlementNotAfter)}" +
                (revokedTime != null ? $" · 撤销于 {revokedTime}" : "") +
                (string.IsNullOrWhiteSpace(status.EntitlementRevocationReason)
                    ? ""
                    : $"（{status.EntitlementRevocationReason}）"),
                $"Entitlement: {status.EntitlementId} · status {status.EntitlementStatus} · window " +
                $"{FormatTime(status.EntitlementNotBefore)} - {FormatTime(status.EntitlementNotAfter)}" +
                (revokedTime != null ? $" · revoked {revokedTime}" : "") +
                (string.IsNullOrWhiteSpace(status.EntitlementRevocationReason)
                    ? ""
                    : $" ({status.EntitlementRevocationReason})"));
        _cacheText = !status.HasCache
            ? ""
            : L.T(
                $"目标 {status.TargetHostname}（{status.TargetUuid}）· Principal {string.Join(", ", status.Principals)} · " +
                $"缓存序列号 {status.CachedCertificateSerial} · 有效期 {FormatTime(status.ValidAfter)} – {FormatTime(status.ValidBefore)} · " +
                $"指纹 {status.PublicKeyFingerprintSha256}",
                $"Target {status.TargetHostname} ({status.TargetUuid}) · principals {string.Join(", ", status.Principals)} · " +
                $"cached serial {status.CachedCertificateSerial} · validity {FormatTime(status.ValidAfter)} - {FormatTime(status.ValidBefore)} · " +
                $"fingerprint {status.PublicKeyFingerprintSha256}");
        _timesText = status.HasCache
            ? L.T(
                $"最近续期 {FormatTime(status.LastRenewalAt)} · 最近再认证 {FormatTime(status.LastReauthenticationAt)} · " +
                $"可执行缓存 {(status.ExecutableCacheAvailable ? "可用" : "不可用")} · " +
                $"需要再认证 {(status.RequiresReauth ? "是" : "否")} · 自动续期 {(status.AutoRenewalPaused ? "已暂停" : "运行中")}",
                $"Last renewal {FormatTime(status.LastRenewalAt)} · last re-authentication {FormatTime(status.LastReauthenticationAt)} · " +
                $"executable cache {(status.ExecutableCacheAvailable ? "available" : "unavailable")} · " +
                $"re-auth required {(status.RequiresReauth ? "yes" : "no")} · auto-renewal {(status.AutoRenewalPaused ? "paused" : "running")}")
            : L.T(
                $"自动续期 {(status.AutoRenewalPaused ? "已暂停" : "等待缓存")}",
                $"Auto-renewal {(status.AutoRenewalPaused ? "paused" : "waiting for cache")}");
        _errorText = string.IsNullOrWhiteSpace(status.LastError)
            ? ""
            : L.T("最近错误：", "Last error: ") + SanitizeMessage(status.LastError);
        _activationGateWarning = BuildActivationGateWarning(status);
        var busy = IsAnyBusyLocked();
        _canRefreshEntitlement = status.HasCache && !busy;
        _canReauth = status.HasCache && !busy;
        _canClear = status.HasCache && !busy;
        _canRequest = !busy;
        _canActivate = !busy && CanActivateByState(status);
    }

    private static bool CanActivateByState(BreakGlassStatus? status) =>
        status is
        {
            HasCache: true,
            ExecutableCacheAvailable: true,
            EntitlementStatus: CaBreakGlassConstants.StatusActive,
        };

    private static string BuildActivationGateWarning(BreakGlassStatus status)
    {
        if (!status.HasCache)
        {
            return "";
        }
        if (status.EntitlementStatus == CaBreakGlassConstants.StatusRevoked)
        {
            return L.T(
                "离线激活已禁用：BreakGlass 授权已撤销。",
                "Offline activation is disabled: the BreakGlass entitlement is revoked.");
        }
        if (status.EntitlementStatus == CaBreakGlassConstants.StatusExpired)
        {
            return L.T(
                "离线激活已禁用：BreakGlass 授权已过期。",
                "Offline activation is disabled: the BreakGlass entitlement has expired.");
        }
        if (status.EntitlementStatus != CaBreakGlassConstants.StatusActive)
        {
            return L.T(
                "离线激活已禁用：BreakGlass 授权未处于有效状态。",
                "Offline activation is disabled: the BreakGlass entitlement is not active.");
        }
        if (!status.ExecutableCacheAvailable)
        {
            return L.T(
                "离线激活已禁用：缓存证书不可执行或已过期。",
                "Offline activation is disabled: the cached certificate is expired or unavailable.");
        }
        return "";
    }

    private void SetNotice(BreakGlassNoticeSeverity severity, string? title, string? message)
    {
        lock (_sync)
        {
            SetNoticeLocked(severity, title, message);
        }
        RaiseChanged();
    }

    private void SetNoticeLocked(BreakGlassNoticeSeverity severity, string? title, string? message)
    {
        _noticeSeverity = severity;
        _noticeTitle = SanitizeMessage(title);
        _noticeMessage = SanitizeMessage(message);
        _noticeVersion++;
    }

    private void ResetConfirmations()
    {
        bool changed;
        lock (_sync)
        {
            changed = _requestConfirmed || _activateConfirmed;
            _requestConfirmed = false;
            _activateConfirmed = false;
        }
        if (changed)
        {
            RaiseChanged();
        }
    }

    private static string? SanitizeMessage(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value;
        }
        var builder = new StringBuilder(Math.Min(value.Length, 512));
        var codePoints = 0;
        var lastSpace = false;
        foreach (var rune in value.EnumerateRunes())
        {
            if (codePoints >= 512)
            {
                break;
            }
            if (rune.Value == 0 || rune.Value == '\r' || rune.Value == '\n' ||
                rune.Value == '\t' || Rune.IsControl(rune))
            {
                if (!lastSpace)
                {
                    builder.Append(' ');
                    lastSpace = true;
                    codePoints++;
                }
                continue;
            }
            builder.Append(rune);
            lastSpace = false;
            codePoints++;
        }
        return builder.ToString().Trim();
    }

    private static string FormatTime(DateTimeOffset? value) =>
        value is { } timestamp ? timestamp.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss") : L.T("未知", "unknown");

    private void RaiseChanged() => Changed?.Invoke();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        if (_service != null)
        {
            _service.Changed -= OnServiceChanged;
        }
    }
}
