using BwSshAgent.App.Services;
using BwSshAgent.Core;
using BwSshAgent.Core.Ca;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace BwSshAgent.App.Views;

public sealed partial class BreakGlassPage : Page, IRefreshable
{
    private MainWindow? _window;
    private BreakGlassService? _service;
    private CancellationTokenSource? _cts;
    private bool _requestBusy;
    private bool _activateBusy;
    private bool _refreshBusy;
    private bool _clearBusy;

    private AppHost Host => _window!.Host;

    public BreakGlassPage()
    {
        InitializeComponent();
        InfoBars.CollapseWhenClosed(MessageBar);
        SubtitleText.Text = L.T(
            "预签发缓存证书、专用应急密钥与离线激活（契约 v1.5.0）",
            "Pre-issued cached certificate, dedicated emergency key and offline activation (contract v1.5.0)");
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        _window = (MainWindow)e.Parameter;
        _service = Host.BreakGlass;
        _cts = new CancellationTokenSource();
        UpdateView();
        if (_service == null)
        {
            ShowMessage(InfoBarSeverity.Warning,
                L.T("BreakGlass 不可用", "BreakGlass unavailable"),
                L.T("当前未加载 CA BreakGlass 服务。", "The CA BreakGlass service is not loaded."));
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        _cts?.Cancel();
        _cts?.Dispose();
        _cts = null;
    }

    public void Refresh() => UpdateView();

    private void UpdateView()
    {
        var service = _service;
        if (service == null)
        {
            StatusText.Text = L.T("BreakGlass 未加载。", "BreakGlass is not loaded.");
            CacheText.Text = "";
            TimesText.Text = "";
            ErrorText.Text = "";
            RefreshEntitlementButton.IsEnabled = false;
            ReauthButton.IsEnabled = false;
            ClearButton.IsEnabled = false;
            RequestButton.IsEnabled = false;
            ActivateButton.IsEnabled = false;
            return;
        }
        var status = service.Status;
        StatusText.Text = !status.HasCache
            ? L.T("尚未签发 BreakGlass 应急缓存证书。", "No BreakGlass emergency cache certificate has been issued.")
            : L.T(
                $"Entitlement：{status.EntitlementId} · 状态 {status.EntitlementStatus} · 窗口 " +
                $"{FormatTime(status.EntitlementNotBefore)} – {FormatTime(status.EntitlementNotAfter)}" +
                (status.EntitlementRevokedAt is { } revoked
                    ? $" · 撤销于 {FormatTime(revoked)}"
                    : "") +
                (string.IsNullOrWhiteSpace(status.EntitlementRevocationReason)
                    ? ""
                    : $"（{status.EntitlementRevocationReason}）"),
                $"Entitlement: {status.EntitlementId} · status {status.EntitlementStatus} · window " +
                $"{FormatTime(status.EntitlementNotBefore)} - {FormatTime(status.EntitlementNotAfter)}" +
                (status.EntitlementRevokedAt is { } revoked
                    ? $" · revoked {FormatTime(revoked)}"
                    : "") +
                (string.IsNullOrWhiteSpace(status.EntitlementRevocationReason)
                    ? ""
                    : $" ({status.EntitlementRevocationReason})"));

        CacheText.Text = !status.HasCache
            ? ""
            : L.T(
                $"目标 {status.TargetHostname}（{status.TargetUuid}）· Principal {string.Join(", ", status.Principals)} · " +
                $"缓存序列号 {status.CachedCertificateSerial} · 有效期 {FormatTime(status.ValidAfter)} – {FormatTime(status.ValidBefore)} · " +
                $"指纹 {status.PublicKeyFingerprintSha256}",
                $"Target {status.TargetHostname} ({status.TargetUuid}) · principals {string.Join(", ", status.Principals)} · " +
                $"cached serial {status.CachedCertificateSerial} · validity {FormatTime(status.ValidAfter)} - {FormatTime(status.ValidBefore)} · " +
                $"fingerprint {status.PublicKeyFingerprintSha256}");

        TimesText.Text = status.HasCache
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

        ErrorText.Text = string.IsNullOrWhiteSpace(status.LastError)
            ? ""
            : L.T("最近错误：", "Last error: ") + status.LastError;

        RefreshEntitlementButton.IsEnabled = status.HasCache && !_refreshBusy;
        ReauthButton.IsEnabled = status.HasCache && !_refreshBusy;
        ClearButton.IsEnabled = status.HasCache && !_clearBusy;
        RequestButton.IsEnabled = !_requestBusy;
        ActivateButton.IsEnabled = status.HasCache && !_activateBusy;
    }

    private static string FormatTime(DateTimeOffset? value) =>
        value is { } timestamp ? timestamp.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss") : L.T("未知", "unknown");

    private void OnRefresh(object sender, RoutedEventArgs e) => UpdateView();

    private async void OnRefreshEntitlement(object sender, RoutedEventArgs e)
    {
        var service = _service;
        var cts = _cts;
        if (service == null || cts == null || _refreshBusy)
        {
            return;
        }
        _refreshBusy = true;
        UpdateView();
        try
        {
            await service.RefreshEntitlementAsync(cts.Token);
            ShowMessage(InfoBarSeverity.Success,
                L.T("已刷新 BreakGlass 授权", "BreakGlass entitlement refreshed"),
                L.T("已根据 CA 返回更新授权状态。", "Entitlement status updated from the CA."));
        }
        catch (OperationCanceledException) when (cts.Token.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            ShowMessage(InfoBarSeverity.Error,
                L.T("刷新 BreakGlass 授权失败", "Could not refresh BreakGlass entitlement"),
                SafeError(ex));
        }
        finally
        {
            _refreshBusy = false;
            UpdateView();
        }
    }

    private async void OnReauth(object sender, RoutedEventArgs e)
    {
        var service = _service;
        var cts = _cts;
        if (service == null || cts == null || _refreshBusy)
        {
            return;
        }
        _refreshBusy = true;
        UpdateView();
        try
        {
            await service.ReauthenticateAsync(cts.Token);
            ShowMessage(InfoBarSeverity.Success,
                L.T("已再认证", "Re-authenticated"),
                L.T("BreakGlass 自动续期已恢复（授权未过期时每 6 小时续期）。",
                    "BreakGlass automatic renewal resumed (every 6 hours while the entitlement remains active)."));
        }
        catch (OperationCanceledException) when (cts.Token.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            ShowMessage(InfoBarSeverity.Error,
                L.T("BreakGlass 再认证失败", "BreakGlass re-authentication failed"),
                SafeError(ex));
        }
        finally
        {
            _refreshBusy = false;
            UpdateView();
        }
    }

    private async void OnRequest(object sender, RoutedEventArgs e)
    {
        var service = _service;
        var cts = _cts;
        if (service == null || cts == null || _requestBusy)
        {
            return;
        }
        if (ConfirmBox.IsChecked != true)
        {
            ShowMessage(InfoBarSeverity.Warning,
                L.T("需要显式确认", "Explicit confirmation required"),
                L.T("请先勾选确认后再申请或续期 BreakGlass 缓存证书。",
                    "Check the confirmation box before requesting or renewing the BreakGlass cache certificate."));
            return;
        }
        var ttl = double.IsNaN(TtlBox.Value) ? CaPolicy.BreakGlassDefaultTtlSeconds : (int)TtlBox.Value;
        var entitlementId = EntitlementBox.Text.Trim();
        var target = TargetBox.Text.Trim();
        var principal = PrincipalBox.Text.Trim();
        _requestBusy = true;
        RequestBusy.IsActive = true;
        UpdateView();
        try
        {
            await service.RequestCacheAsync(
                new BreakGlassCacheRequest(
                    entitlementId,
                    target,
                    string.IsNullOrEmpty(principal) ? null : principal,
                    ttl),
                confirmed: true,
                cts.Token);
            ShowMessage(InfoBarSeverity.Success,
                L.T("BreakGlass 缓存已签发", "BreakGlass cache issued"),
                L.T("缓存证书已校验并原子保存；下一次自动续期在 6 小时后。",
                    "The cached certificate was verified and saved atomically; the next automatic renewal is in 6 hours."));
        }
        catch (OperationCanceledException) when (cts.Token.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            ShowMessage(InfoBarSeverity.Error,
                L.T("BreakGlass 缓存申请失败", "BreakGlass cache request failed"),
                SafeError(ex));
        }
        finally
        {
            _requestBusy = false;
            RequestBusy.IsActive = false;
            UpdateView();
        }
    }

    private async void OnActivate(object sender, RoutedEventArgs e)
    {
        var service = _service;
        var cts = _cts;
        if (service == null || cts == null || _activateBusy)
        {
            return;
        }
        var reason = ReasonBox.Text;
        _activateBusy = true;
        ActivateBusy.IsActive = true;
        UpdateView();
        try
        {
            var result = await service.ActivateOfflineAsync(
                reason, ActivateConfirmBox.IsChecked == true, cts.Token);
            if (result.Succeeded)
            {
                ShowMessage(InfoBarSeverity.Success,
                    L.T("离线激活成功", "Offline activation succeeded"),
                    L.T($"已装入缓存应急证书（序列号 {result.AuditEvent?.CachedCertificateSerial}），并记录审计事件。",
                        $"Cached emergency certificate installed (serial {result.AuditEvent?.CachedCertificateSerial}) and audit event recorded."));
            }
            else
            {
                ShowMessage(InfoBarSeverity.Error,
                    L.T("离线激活失败", "Offline activation failed"),
                    (result.FailureReason ?? L.T("激活失败。", "Activation failed.")) +
                    (result.AuditRecorded
                        ? L.T(" 已记录 FAILED 审计事件。", " A FAILED audit event was recorded.")
                        : ""));
            }
        }
        catch (Exception ex) when (ex is CaBreakGlassException or CaException)
        {
            ShowMessage(InfoBarSeverity.Error,
                L.T("无法离线激活", "Offline activation refused"),
                SafeError(ex));
        }
        catch (OperationCanceledException) when (cts.Token.IsCancellationRequested)
        {
        }
        finally
        {
            _activateBusy = false;
            ActivateBusy.IsActive = false;
            UpdateView();
        }
    }

    private async void OnClear(object sender, RoutedEventArgs e)
    {
        var service = _service;
        if (service == null || _clearBusy)
        {
            return;
        }
        if (!await Dialogs.ConfirmAsync(XamlRoot,
                L.T("清除 BreakGlass 应急缓存？", "Clear BreakGlass emergency cache?"),
                L.T("将立即删除专用应急密钥、缓存证书/元数据以及 agent 中的缓存证书，且需要重新签发。",
                    "This immediately removes the dedicated emergency key, cached certificate/metadata and any cached certificate in the agent; a new cache must be issued."),
                L.T("清除", "Clear")))
        {
            return;
        }
        _clearBusy = true;
        UpdateView();
        try
        {
            service.Clear();
            ShowMessage(InfoBarSeverity.Success,
                L.T("已清除 BreakGlass 缓存", "BreakGlass cache cleared"),
                L.T("应急密钥、缓存和 agent 条目已清除。", "Emergency key, cache and agent entry were cleared."));
        }
        catch (Exception ex)
        {
            ShowMessage(InfoBarSeverity.Error,
                L.T("清除 BreakGlass 缓存失败", "Could not clear BreakGlass cache"),
                SafeError(ex));
        }
        finally
        {
            _clearBusy = false;
            UpdateView();
        }
    }

    private static string SafeError(Exception ex) => ex switch
    {
        CaBreakGlassException breakGlass => breakGlass.Message,
        CaException ca => ca.Message,
        _ => L.T("BreakGlass 操作失败。", "The BreakGlass operation failed."),
    };

    private void ShowMessage(InfoBarSeverity severity, string title, string message)
    {
        MessageBar.Severity = severity;
        MessageBar.Title = title;
        MessageBar.Message = message;
        MessageBar.IsOpen = true;
    }
}
