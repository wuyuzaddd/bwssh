using BwSshAgent.App.Services;
using BwSshAgent.Core;
using BwSshAgent.Core.Ca;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace BwSshAgent.App.Views;

public sealed class DeviceEventRow
{
    public required string Title { get; init; }
    public required string Subtitle { get; init; }
    public required string Meta { get; init; }
}

public sealed partial class DevicePage : Page, IRefreshable
{
    private MainWindow? _window;
    private CaDeviceLifecycleService? _service;
    private CancellationTokenSource? _cts;
    private bool _refreshing;
    private bool _loadingEvents;

    private AppHost Host => _window!.Host;

    public DevicePage()
    {
        InitializeComponent();
        InfoBars.CollapseWhenClosed(ReassignmentBar, MessageBar);
        EmptyEventsText.Text = CaUiCopy.DeviceEventsEmpty;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        _window = (MainWindow)e.Parameter;
        _service = Host.DeviceLifecycle;
        _cts = new CancellationTokenSource();
        if (_service == null)
        {
            SubtitleText.Text = "";
            ShowMessage(InfoBarSeverity.Warning, L.T("设备状态不可用", "Device status unavailable"),
                L.T("当前未加载 CA 设备生命周期服务。", "The CA device lifecycle service is not loaded."));
            return;
        }
        _ = RefreshAsync();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        _cts?.Cancel();
        _cts?.Dispose();
        _cts = null;
    }

    public void Refresh()
    {
        if (_window != null && _service != null)
        {
            _ = RefreshAsync();
        }
    }

    private async void OnRefresh(object sender, RoutedEventArgs e) => await RefreshAsync();

    private async Task RefreshAsync()
    {
        var service = _service;
        var cts = _cts;
        if (service == null || cts == null || _refreshing || _loadingEvents)
        {
            return;
        }
        var token = cts.Token;
        _refreshing = true;
        string? statusError = null;
        string? eventsError = null;
        try
        {
            try
            {
                await service.RefreshStatusAsync(token);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                statusError = CaDeviceLifecycleErrors.Describe(ex);
            }
            try
            {
                await service.RefreshEventsAsync(token);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                eventsError = CaDeviceLifecycleErrors.Describe(ex);
            }
            UpdateView();
            if (statusError != null || eventsError != null)
            {
                ShowMessage(InfoBarSeverity.Error,
                    L.T("刷新设备状态失败", "Could not refresh device status"),
                    string.Join(" ", new[] { statusError, eventsError }.Where(s => !string.IsNullOrEmpty(s))));
            }
            else
            {
                MessageBar.IsOpen = false;
            }
        }
        finally
        {
            _refreshing = false;
        }
    }

    private async void OnLoadMore(object sender, RoutedEventArgs e)
    {
        var service = _service;
        var cts = _cts;
        if (service == null || cts == null || _loadingEvents || _refreshing || !service.HasMoreEvents)
        {
            return;
        }
        var token = cts.Token;
        _loadingEvents = true;
        EventsBusy.IsActive = true;
        LoadMoreButton.IsEnabled = false;
        try
        {
            await service.LoadMoreEventsAsync(token);
            UpdateEvents();
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            ShowMessage(InfoBarSeverity.Error,
                L.T("加载更多事件失败", "Could not load more events"),
                CaDeviceLifecycleErrors.Describe(ex));
        }
        finally
        {
            _loadingEvents = false;
            EventsBusy.IsActive = false;
            LoadMoreButton.IsEnabled = true;
        }
    }

    private void UpdateView()
    {
        var status = _service?.Status;
        var assessment = _service?.Assessment;
        if (_service == null || status == null || assessment == null)
        {
            CapabilityText.Text = L.T("尚未获取设备状态。", "Device status has not been loaded yet.");
            IdentityText.Text = "";
            ApprovalTimesText.Text = "";
            RevocationText.Text = "";
            RevisionText.Text = "";
            ThresholdsText.Text = "";
            IdleText.Text = "";
            ReassignmentBar.IsOpen = false;
            UpdateEvents();
            return;
        }
        SubtitleText.Text = L.T(
            $"设备 {status.DeviceUuid} · revision {status.Revision} · 只读生命周期状态",
            $"Device {status.DeviceUuid} · revision {status.Revision} · read-only lifecycle status");

        var disabledReason = CaDeviceLifecycleCopy.ApprovalDisabledReason(assessment, status);
        CapabilityText.Text = L.T(
            $"approval_capable：{status.ApprovalCapable} · 审批入口：{(assessment.ApprovalEnabled ? "可用" : "已禁用")}" +
            (disabledReason == null ? "" : " · " + disabledReason),
            $"approval_capable: {status.ApprovalCapable} · approval entry: {(assessment.ApprovalEnabled ? "enabled" : "disabled")}" +
            (disabledReason == null ? "" : " · " + disabledReason));

        IdentityText.Text = L.T(
            $"设备 {status.DeviceUuid} · 主体 {status.SubjectUuid}（{status.SubjectAccount ?? "未知"}）· " +
            $"{status.ClientType} / {status.Platform} · 主机 {status.Hostname}",
            $"Device {status.DeviceUuid} · subject {status.SubjectUuid} ({status.SubjectAccount ?? "unknown"}) · " +
            $"{status.ClientType} / {status.Platform} · host {status.Hostname}");

        ApprovalTimesText.Text = L.T(
            $"最近认证活动 last_seen_at：{CaDeviceLifecycleCopy.FormatTimestamp(status.LastSeenAt, assessment.ActivityIdle.UsedCreatedAtFallback)} · " +
            $"最近审批 last_approval_at：{CaDeviceLifecycleCopy.FormatTimestamp(status.LastApprovalAt, assessment.ApprovalIdle.UsedCreatedAtFallback)} · " +
            $"审批能力撤销 approval_revoked_at：{CaDeviceLifecycleCopy.FormatTimestamp(status.ApprovalRevokedAt)}",
            $"Last authentication activity last_seen_at: {CaDeviceLifecycleCopy.FormatTimestamp(status.LastSeenAt, assessment.ActivityIdle.UsedCreatedAtFallback)} · " +
            $"Last approval last_approval_at: {CaDeviceLifecycleCopy.FormatTimestamp(status.LastApprovalAt, assessment.ApprovalIdle.UsedCreatedAtFallback)} · " +
            $"Approval capability revoked approval_revoked_at: {CaDeviceLifecycleCopy.FormatTimestamp(status.ApprovalRevokedAt)}");

        RevocationText.Text = status.RevokedAt is null
            ? L.T("设备未撤销。", "Device is not revoked.")
            : L.T(
                $"设备撤销 revoked_at：{CaDeviceLifecycleCopy.FormatTimestamp(status.RevokedAt)} · 原因：{status.RevocationReason ?? "未提供"}",
                $"Device revoked_at: {CaDeviceLifecycleCopy.FormatTimestamp(status.RevokedAt)} · reason: {status.RevocationReason ?? "not provided"}");

        RevisionText.Text = L.T(
            $"revision {status.Revision} · 创建 {CaDeviceLifecycleCopy.FormatTimestamp(status.CreatedAt)} · " +
            $"更新 {CaDeviceLifecycleCopy.FormatTimestamp(status.UpdatedAt)} · 评估时间 {CaDeviceLifecycleCopy.FormatTimestamp(assessment.EvaluatedAt)}",
            $"revision {status.Revision} · created {CaDeviceLifecycleCopy.FormatTimestamp(status.CreatedAt)} · " +
            $"updated {CaDeviceLifecycleCopy.FormatTimestamp(status.UpdatedAt)} · evaluated {CaDeviceLifecycleCopy.FormatTimestamp(assessment.EvaluatedAt)}");

        ThresholdsText.Text = L.T(
            $"服务端阈值：无审批闲置 {status.ApprovalIdleRevokeAfterSeconds} 秒（{CaDeviceLifecycleCopy.DescribeDuration(status.ApprovalIdleThreshold)}）· " +
            $"认证活动闲置 {status.HeartbeatIdleRevokeAfterSeconds} 秒（{CaDeviceLifecycleCopy.DescribeDuration(status.ActivityIdleThreshold)}）",
            $"Server thresholds: approval idle {status.ApprovalIdleRevokeAfterSeconds}s ({CaDeviceLifecycleCopy.DescribeDuration(status.ApprovalIdleThreshold)}) · " +
            $"authentication activity idle {status.HeartbeatIdleRevokeAfterSeconds}s ({CaDeviceLifecycleCopy.DescribeDuration(status.ActivityIdleThreshold)})");

        IdleText.Text = string.Join("\n", new[]
        {
            IdleLine(L.T("无审批", "No approval"), assessment.ApprovalIdle),
            IdleLine(L.T("无认证活动（last_seen_at）", "No authentication activity (last_seen_at)"), assessment.ActivityIdle),
        });

        ReassignmentBar.IsOpen = assessment.ReassignApprovalDevice;
        ReassignmentBar.Severity = assessment.DeviceRevoked || assessment.ApprovalCapabilityRevoked ||
                                   assessment.ApprovalIdle.IsExpired || assessment.ActivityIdle.IsExpired
            ? InfoBarSeverity.Error
            : InfoBarSeverity.Warning;
        ReassignmentBar.Message = CaDeviceLifecycleCopy.Prompt(assessment, status);
        UpdateEvents();
    }

    private string IdleLine(string label, CaIdleThresholdAssessment idle)
    {
        var level = idle.Level switch
        {
            CaIdlePromptLevel.Expired => L.T("已到期（>= 阈值）", "expired (>= threshold)"),
            CaIdlePromptLevel.Approaching => L.T("接近阈值", "approaching threshold"),
            _ => L.T("正常", "ok"),
        };
        var baseline = CaDeviceLifecycleCopy.FormatTimestamp(idle.Baseline);
        var fallback = idle.UsedCreatedAtFallback
            ? L.T("（按 created_at 回退）", " (created_at fallback)")
            : "";
        return L.T(
            $"{label}：{level} · 阈值 {CaDeviceLifecycleCopy.DescribeDuration(idle.Threshold)} · " +
            $"已过 {CaDeviceLifecycleCopy.DescribeDuration(idle.Elapsed)} · 剩余 {CaDeviceLifecycleCopy.DescribeDuration(idle.Remaining)} · 基线 {baseline}{fallback}",
            $"{label}: {level} · threshold {CaDeviceLifecycleCopy.DescribeDuration(idle.Threshold)} · " +
            $"elapsed {CaDeviceLifecycleCopy.DescribeDuration(idle.Elapsed)} · remaining {CaDeviceLifecycleCopy.DescribeDuration(idle.Remaining)} · baseline {baseline}{fallback}");
    }

    private void UpdateEvents()
    {
        var events = _service?.Events ?? [];
        var rows = events.Select(evt => new DeviceEventRow
        {
            Title = evt.EventType,
            Subtitle = L.T(
                $"事件时间 {evt.EventTime.LocalDateTime:yyyy-MM-dd HH:mm:ss} · 记录时间 {evt.RecordedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss}",
                $"Event time {evt.EventTime.LocalDateTime:yyyy-MM-dd HH:mm:ss} · recorded {evt.RecordedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss}"),
            Meta = CaDeviceLifecycleCopy.DescribeEvent(evt),
        }).ToList();
        EventList.ItemsSource = rows;
        EmptyEventsText.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        LoadMoreButton.Visibility = _service?.HasMoreEvents == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ShowMessage(InfoBarSeverity severity, string title, string message)
    {
        MessageBar.Severity = severity;
        MessageBar.Title = title;
        MessageBar.Message = message;
        MessageBar.IsOpen = true;
    }
}
