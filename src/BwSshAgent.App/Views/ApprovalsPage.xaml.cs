using BwSshAgent.App.Services;
using BwSshAgent.Core;
using BwSshAgent.Core.Ca;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace BwSshAgent.App.Views;

public sealed class ApprovalRow
{
    public required string RequestId { get; init; }
    public required string Title { get; init; }
    public required string Subtitle { get; init; }
    public required string Meta { get; init; }
}

public sealed partial class ApprovalsPage : Page, IRefreshable
{
    private MainWindow? _window;
    private CaApprovalService? _service;
    private CaDeviceLifecycleService? _lifecycle;
    private DispatcherQueueTimer? _pollTimer;
    private DispatcherQueueTimer? _countdownTimer;
    private CancellationTokenSource? _cts;
    private string? _selectedRequestId;
    private CaPendingApproval? _detail;
    private string? _localDeviceUuid;
    private CaApprovalFallbackPhase _lastFallbackPhase;
    private string? _approvalDisabledReason;
    private bool _approvalEnabled = true;
    private bool _refreshing;
    private bool _deciding;
    private bool _updatingList;
    private int _navigationGeneration;
    private int _selectionGeneration;

    private AppHost Host => _window!.Host;

    public ApprovalsPage()
    {
        InitializeComponent();
        InfoBars.CollapseWhenClosed(CapabilityBar, MessageBar);
        PermanentNoteBar.Message = CaUiCopy.ApprovalPermanentNote;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        _navigationGeneration++;
        _selectionGeneration++;
        ReleaseTimers();
        ResetInFlightState();
        _window = (MainWindow)e.Parameter;
        _service = Host.Approvals;
        _localDeviceUuid = Host.Ca?.DeviceUuid;
        _lifecycle = Host.DeviceLifecycle;
        _cts = new CancellationTokenSource();
        _pollTimer = DispatcherQueue.CreateTimer();
        _pollTimer.IsRepeating = true;
        _pollTimer.Tick += OnPollTick;
        _countdownTimer = DispatcherQueue.CreateTimer();
        _countdownTimer.Interval = TimeSpan.FromSeconds(1);
        _countdownTimer.IsRepeating = true;
        _countdownTimer.Tick += OnCountdownTick;
        _countdownTimer.Start();
        if (_service == null)
        {
            ShowMessage(InfoBarSeverity.Warning, L.T("审批不可用", "Approvals unavailable"),
                L.T("当前未加载 CA 审批服务，或设备不支持审批。", "The CA approval service is not loaded or this device is not approval-capable."));
            return;
        }
        _ = RefreshAsync(showBusy: true);
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        _navigationGeneration++;
        _selectionGeneration++;
        ReleaseTimers();
        ResetInFlightState();
        _cts?.Cancel();
        _cts?.Dispose();
        _cts = null;
    }

    private void ResetInFlightState()
    {
        _refreshing = false;
        _deciding = false;
        ListBusy.IsActive = false;
        DecisionBusy.IsActive = false;
    }

    private void ReleaseTimers()
    {
        if (_pollTimer != null)
        {
            _pollTimer.Stop();
            _pollTimer.Tick -= OnPollTick;
            _pollTimer = null;
        }
        if (_countdownTimer != null)
        {
            _countdownTimer.Stop();
            _countdownTimer.Tick -= OnCountdownTick;
            _countdownTimer = null;
        }
    }

    public void Refresh()
    {
        if (_window != null && _service != null)
        {
            _ = RefreshAsync(showBusy: false);
        }
    }

    private void OnPollTick(DispatcherQueueTimer sender, object args) => _ = RefreshAsync(showBusy: false);

    private void OnCountdownTick(DispatcherQueueTimer sender, object args)
    {
        if (_detail == null || _service == null)
        {
            return;
        }
        var previous = _lastFallbackPhase;
        var routing = UpdateRoutingDisplay(_detail);
        if (routing.FallbackPhase == CaApprovalFallbackPhase.Open &&
            previous != CaApprovalFallbackPhase.Open)
        {
            _lastFallbackPhase = CaApprovalFallbackPhase.Open;
            ShowMessage(InfoBarSeverity.Informational, L.T("Approval Fallback 已开放", "Approval Fallback is open"),
                L.T("指定 Approver Device 未在窗口内响应；同一 Subject 的其他 GUI Client 现在可以审批。",
                    "The designated Approver Device did not respond within the window; other GUI Clients of the same Subject may now approve."));
            _ = RefreshAsync(showBusy: false);
        }
        else
        {
            _lastFallbackPhase = routing.FallbackPhase;
        }
    }

    private async void OnRefresh(object sender, RoutedEventArgs e) => await RefreshAsync(showBusy: true);

    private async Task RefreshAsync(bool showBusy)
    {
        var service = _service;
        var cts = _cts;
        var generation = _navigationGeneration;
        if (service == null || cts == null || !IsCurrent(cts, generation) || _refreshing || _deciding)
        {
            return;
        }
        var token = cts.Token;
        _refreshing = true;
        if (showBusy)
        {
            ListBusy.IsActive = true;
        }
        try
        {
            string? statusError = null;
            if (_lifecycle != null)
            {
                try
                {
                    await _lifecycle.RefreshStatusAsync(token);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex)
                {
                    statusError = CaDeviceLifecycleErrors.Describe(ex);
                }
            }
            if (!IsCurrent(cts, generation))
            {
                return;
            }
            UpdateApprovalGate();
            if (statusError != null)
            {
                ShowMessage(InfoBarSeverity.Warning, L.T("刷新设备状态失败", "Could not refresh device status"), statusError);
            }
            if (!_approvalEnabled)
            {
                // Device/approval-capability revocation: keep the page usable but disable every
                // approval entry point and explain why until the device is re-designated.
                SchedulePoll(cts, generation);
                return;
            }
            await service.RefreshAsync(token);
            if (!IsCurrent(cts, generation))
            {
                return;
            }
            UpdateRows();
            if (_selectedRequestId != null)
            {
                if (service.Pending.Any(p => string.Equals(p.RequestId, _selectedRequestId, StringComparison.OrdinalIgnoreCase)))
                {
                    await LoadDetailAsync(showConflictRefresh: false);
                    if (!IsCurrent(cts, generation))
                    {
                        return;
                    }
                }
                else
                {
                    ClearDetail();
                }
            }
            SchedulePoll(cts, generation);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            if (IsCurrent(cts, generation))
            {
                ShowMessage(InfoBarSeverity.Error, L.T("刷新待审批列表失败", "Could not refresh pending approvals"),
                    CaApprovalErrors.Describe(ex));
            }
            SchedulePoll(cts, generation);
        }
        finally
        {
            if (IsCurrent(cts, generation))
            {
                _refreshing = false;
                ListBusy.IsActive = false;
            }
        }
    }

    private bool IsCurrent(CancellationTokenSource cts, int generation) =>
        generation == _navigationGeneration &&
        ReferenceEquals(_cts, cts) &&
        !cts.IsCancellationRequested;

    private bool IsCurrentSelection(
        CancellationTokenSource cts,
        int generation,
        int selectionGeneration,
        string requestId) =>
        IsCurrent(cts, generation) &&
        selectionGeneration == _selectionGeneration &&
        string.Equals(requestId, _selectedRequestId, StringComparison.OrdinalIgnoreCase);

    private void SchedulePoll(CancellationTokenSource cts, int generation)
    {
        var timer = _pollTimer;
        if (timer == null || !IsCurrent(cts, generation))
        {
            return;
        }
        var seconds = Math.Clamp(_service?.PollAfterSeconds ?? 5, 1, 60);
        timer.Interval = TimeSpan.FromSeconds(seconds);
        PollText.Text = L.T($"每 {seconds} 秒按 poll_after_seconds 自动刷新", $"Auto-refresh every {seconds}s (poll_after_seconds)");
        timer.Start();
    }

    private void UpdateRows()
    {
        var rows = (_service?.Pending ?? [])
            .Select(p => new ApprovalRow
            {
                RequestId = p.RequestId,
                Title = L.T($"{p.Subject.SubjectAccount} → {p.Target.Hostname}", $"{p.Subject.SubjectAccount} → {p.Target.Hostname}"),
                Subtitle = L.T(
                    $"发起端 {p.Initiator.Hostname} · 应用 {p.AppContext} · 风险 {p.Risk.Level} · revision {p.Revision}",
                    $"Initiator {p.Initiator.Hostname} · app {p.AppContext} · risk {p.Risk.Level} · revision {p.Revision}"),
                Meta = L.T(
                    $"到期 {p.ExpiresAt.LocalDateTime:yyyy-MM-dd HH:mm:ss} · {p.ConnectionMode}",
                    $"Expires {p.ExpiresAt.LocalDateTime:yyyy-MM-dd HH:mm:ss} · {p.ConnectionMode}"),
            })
            .ToList();
        _updatingList = true;
        try
        {
            ApprovalList.ItemsSource = rows;
            if (_selectedRequestId != null)
            {
                var current = rows.FirstOrDefault(r =>
                    string.Equals(r.RequestId, _selectedRequestId, StringComparison.OrdinalIgnoreCase));
                if (current != null)
                {
                    ApprovalList.SelectedItem = current;
                }
                else
                {
                    ApprovalList.SelectedItem = null;
                    ClearDetail();
                }
            }
        }
        finally
        {
            _updatingList = false;
        }
        EmptyText.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_updatingList)
        {
            return;
        }
        if (ApprovalList.SelectedItem is not ApprovalRow row)
        {
            if (ApprovalList.SelectedItem == null && _selectedRequestId != null)
            {
                ClearDetail();
            }
            return;
        }
        _selectedRequestId = row.RequestId;
        _selectionGeneration++;
        await LoadDetailAsync(showConflictRefresh: true);
    }

    private async Task LoadDetailAsync(bool showConflictRefresh)
    {
        var service = _service;
        var cts = _cts;
        var requestId = _selectedRequestId;
        if (service == null || cts == null || requestId == null)
        {
            return;
        }
        var generation = _navigationGeneration;
        var selectionGeneration = _selectionGeneration;
        var token = cts.Token;
        try
        {
            var detail = await service.GetDetailAsync(requestId, token);
            if (!IsCurrentSelection(cts, generation, selectionGeneration, requestId))
            {
                return;
            }
            ShowDetail(detail);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (CaApprovalConflictException ex)
        {
            if (!IsCurrentSelection(cts, generation, selectionGeneration, requestId))
            {
                return;
            }
            if (showConflictRefresh)
            {
                ShowMessage(InfoBarSeverity.Warning, L.T("请求状态已变化", "Request changed"),
                    CaApprovalErrors.Describe(ex));
            }
            ClearDetail();
            UpdateRows();
        }
        catch (Exception ex)
        {
            if (!IsCurrentSelection(cts, generation, selectionGeneration, requestId))
            {
                return;
            }
            ShowMessage(InfoBarSeverity.Error, L.T("加载审批详情失败", "Could not load approval detail"),
                CaApprovalErrors.Describe(ex));
        }
    }

    private void ShowDetail(CaPendingApproval p)
    {
        _detail = p;
        NoDetailText.Visibility = Visibility.Collapsed;
        DetailPanel.Visibility = Visibility.Visible;
        DetailTitle.Text = L.T(
            $"{p.Subject.SubjectAccount} → {p.Target.Hostname}",
            $"{p.Subject.SubjectAccount} → {p.Target.Hostname}");
        SubjectText.Text = L.T(
            $"主体 Subject：{p.Subject.SubjectAccount}（{p.Subject.SubjectType}）· UUID {p.Subject.SubjectUuid}" +
            (string.IsNullOrEmpty(p.Subject.DisplayName) ? "" : $" · {p.Subject.DisplayName}"),
            $"Subject: {p.Subject.SubjectAccount} ({p.Subject.SubjectType}) · UUID {p.Subject.SubjectUuid}" +
            (string.IsNullOrEmpty(p.Subject.DisplayName) ? "" : $" · {p.Subject.DisplayName}"));
        InitiatorText.Text = L.T(
            $"发起端 Initiator：{p.Initiator.Hostname}（{p.Initiator.Ip}）" +
            (string.IsNullOrEmpty(p.InitiatorAccount) ? "" : $" · 账号 {p.InitiatorAccount}"),
            $"Initiator: {p.Initiator.Hostname} ({p.Initiator.Ip})" +
            (string.IsNullOrEmpty(p.InitiatorAccount) ? "" : $" · account {p.InitiatorAccount}"));
        TargetText.Text = L.T(
            $"目标 Target：{p.Target.Hostname}（{p.Target.Ip}）",
            $"Target: {p.Target.Hostname} ({p.Target.Ip})");
        TransportHopText.Text = p.TransportHop is { } hop
            ? L.T($"TransportHop：{hop.Hostname}（{hop.Ip}）· 连接模式 {p.ConnectionMode}",
                $"TransportHop: {hop.Hostname} ({hop.Ip}) · connection mode {p.ConnectionMode}")
            : L.T($"TransportHop：无 · 连接模式 {p.ConnectionMode}",
                $"TransportHop: none · connection mode {p.ConnectionMode}");
        AppContextText.Text = L.T(
            $"App_Context：{p.AppContext}（来源 {p.AppContextSource}）",
            $"App_Context: {p.AppContext} (source {p.AppContextSource})");
        PrincipalsText.Text = L.T(
            $"Principals：{string.Join(", ", p.Principals)}",
            $"Principals: {string.Join(", ", p.Principals)}");
        PublicKeyText.Text = L.T(
            $"公钥：{p.PublicKey.Algorithm} · 指纹 {p.PublicKey.FingerprintSha256}" +
            (string.IsNullOrEmpty(p.PublicKey.Comment) ? "" : $" · {p.PublicKey.Comment}"),
            $"Public key: {p.PublicKey.Algorithm} · fingerprint {p.PublicKey.FingerprintSha256}" +
            (string.IsNullOrEmpty(p.PublicKey.Comment) ? "" : $" · {p.PublicKey.Comment}"));
        RiskText.Text = L.T(
            $"风险 Risk：{p.Risk.Level}" + (p.Risk.Flags.Count == 0 ? "" : $" · {string.Join(", ", p.Risk.Flags)}"),
            $"Risk: {p.Risk.Level}" + (p.Risk.Flags.Count == 0 ? "" : $" · {string.Join(", ", p.Risk.Flags)}"));
        RevisionText.Text = L.T(
            $"Revision {p.Revision} · 状态 {p.Status} · 创建 {p.CreatedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss}",
            $"Revision {p.Revision} · status {p.Status} · created {p.CreatedAt.LocalDateTime:yyyy-MM-dd HH:mm:ss}");
        _lastFallbackPhase = UpdateRoutingDisplay(p).FallbackPhase;
        var effective = p.EffectiveTtlSeconds is { } ttl ? ttl.ToString() : p.RequestedTtlSeconds.ToString();
        TimingText.Text = L.T(
            $"到期 {p.ExpiresAt.LocalDateTime:yyyy-MM-dd HH:mm:ss} · TTL 请求 {p.RequestedTtlSeconds}s / 生效 {effective}s · 用途 {p.CertificatePurpose} · 证明已验证 {p.AttestationVerified}",
            $"Expires {p.ExpiresAt.LocalDateTime:yyyy-MM-dd HH:mm:ss} · TTL requested {p.RequestedTtlSeconds}s / effective {effective}s · purpose {p.CertificatePurpose} · attestation verified {p.AttestationVerified}");
        var policy = new List<string>();
        if (!string.IsNullOrEmpty(p.PolicyId)) policy.Add(L.T("策略 ", "policy ") + p.PolicyId);
        if (p.PolicyReasons is { Count: > 0 } reasons) policy.Add(string.Join("; ", reasons));
        PolicyText.Text = L.T("策略：", "Policy: ") + (policy.Count == 0 ? "-" : string.Join(" · ", policy));
        var remembered = p.RememberedAuthorization;
        RememberedText.Text = remembered == null || !remembered.Matched
            ? CaUiCopy.ApprovalRememberedNotMatched + (remembered?.Scope is { } scope ? $" · scope {scope}" : "")
            : CaUiCopy.ApprovalRememberedMatched + (remembered.Scope is { } matchedScope ? $" · scope {matchedScope}" : "");
    }

    private CaApprovalRoutingView UpdateRoutingDisplay(CaPendingApproval p)
    {
        var routing = CaApprovalRouting.Describe(
            p, _localDeviceUuid, _service?.ServerAlignedNow ?? DateTimeOffset.UtcNow);
        RoutingText.Text = routing.ApproverDeviceText;
        FallbackText.Text = routing.FallbackText;
        return routing;
    }

    private void ClearDetail()
    {
        _selectionGeneration++;
        _detail = null;
        _selectedRequestId = null;
        _updatingList = true;
        try
        {
            ApprovalList.SelectedItem = null;
        }
        finally
        {
            _updatingList = false;
        }
        NoDetailText.Visibility = Visibility.Visible;
        DetailPanel.Visibility = Visibility.Collapsed;
        DetailTitle.Text = "";
        DenyReasonBox.Text = "";
    }

    private async void OnApprove(object sender, RoutedEventArgs e) =>
        await SubmitAsync(CaApprovalDecisions.Approve, null);

    private async void OnDeny(object sender, RoutedEventArgs e)
    {
        var reason = DenyReasonBox.Text.Trim();
        if (reason.Length == 0)
        {
            ShowMessage(InfoBarSeverity.Warning, L.T("需要拒绝原因", "Reason required"),
                CaUiCopy.ApprovalDenyReasonRequired);
            return;
        }
        await SubmitAsync(CaApprovalDecisions.Deny, reason);
    }

    private async Task SubmitAsync(string decision, string? reason)
    {
        var service = _service;
        var request = _detail;
        var cts = _cts;
        if (service == null || request == null || cts == null || _deciding)
        {
            return;
        }
        var generation = _navigationGeneration;
        var selectionGeneration = _selectionGeneration;
        if (!IsCurrentSelection(cts, generation, selectionGeneration, request.RequestId))
        {
            return;
        }
        var token = cts.Token;
        if (!_approvalEnabled)
        {
            ShowMessage(InfoBarSeverity.Warning, L.T("审批入口已禁用", "Approval entry is disabled"),
                _approvalDisabledReason ?? CaUiCopy.DeviceReassignApprovalPrompt);
            return;
        }
        _deciding = true;
        var shouldRefresh = false;
        DecisionBusy.IsActive = true;
        ApproveButton.IsEnabled = false;
        DenyButton.IsEnabled = false;
        try
        {
            var response = await service.DecideAsync(
                request.RequestId, request.Revision, decision, reason, token);
            if (IsCurrentSelection(cts, generation, selectionGeneration, request.RequestId))
            {
                var title = response.Status == CaRequestStatus.Denied
                    ? L.T("已拒绝", "Denied")
                    : response.Status == CaRequestStatus.Issued
                        ? L.T("已批准，证书已签发", "Approved; certificate issued")
                        : L.T("已批准", "Approved");
                ShowMessage(InfoBarSeverity.Success, title,
                    L.T($"申请 {response.RequestId} · 状态 {response.Status} · revision {response.Revision}",
                        $"Request {response.RequestId} · status {response.Status} · revision {response.Revision}"));
                ClearDetail();
                shouldRefresh = true;
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (CaApprovalConflictException ex)
        {
            if (IsCurrentSelection(cts, generation, selectionGeneration, request.RequestId))
            {
                ShowMessage(InfoBarSeverity.Warning, L.T("申请已变化（409）", "Request changed (409)"),
                    CaApprovalErrors.Describe(ex));
                ClearDetail();
                shouldRefresh = true;
            }
        }
        catch (Exception ex)
        {
            if (IsCurrentSelection(cts, generation, selectionGeneration, request.RequestId))
            {
                var title = ex is CaApprovalGateException
                    ? L.T("Windows Hello 验证失败", "Windows Hello verification failed")
                    : ex is CaApprovalTimeoutException
                        ? L.T("审批超时", "Approval timed out")
                        : ex is CaApprovalAuthorizationException
                            ? L.T("没有审批权限", "No approval permission")
                            : L.T("审批失败", "Decision failed");
                ShowMessage(InfoBarSeverity.Error, title, CaApprovalErrors.Describe(ex));
            }
        }
        finally
        {
            if (IsCurrent(cts, generation))
            {
                _deciding = false;
                DecisionBusy.IsActive = false;
                UpdateApprovalGate();
            }
        }
        if (shouldRefresh && IsCurrent(cts, generation))
        {
            await RefreshAsync(showBusy: false);
        }
    }

    private void UpdateApprovalGate()
    {
        var assessment = _lifecycle?.Assessment;
        var status = _lifecycle?.Status;
        if (assessment != null && status != null)
        {
            _approvalEnabled = assessment.ApprovalEnabled;
            _approvalDisabledReason = _approvalEnabled
                ? null
                : CaDeviceLifecycleCopy.ApprovalDisabledReason(assessment, status);
        }
        else if (Host.Ca?.ApprovalCapable != true)
        {
            _approvalEnabled = false;
            _approvalDisabledReason = L.T(
                "当前设备未声明审批能力（approval_capable=false），审批入口已禁用。请重新指定审批设备。",
                "This device is not approval-capable (approval_capable=false); approval entry is disabled. Re-designate an approval device.");
        }
        else
        {
            _approvalEnabled = true;
            _approvalDisabledReason = null;
        }
        CapabilityBar.IsOpen = !_approvalEnabled;
        CapabilityBar.Severity = assessment is { DeviceRevoked: true } or { ApprovalCapabilityRevoked: true }
            ? InfoBarSeverity.Error
            : InfoBarSeverity.Warning;
        CapabilityBar.Message = _approvalDisabledReason ?? "";
        if (!_approvalEnabled)
        {
            ApproveButton.IsEnabled = false;
            DenyButton.IsEnabled = false;
        }
        else if (!_deciding)
        {
            ApproveButton.IsEnabled = true;
            DenyButton.IsEnabled = true;
        }
    }

    private void ShowMessage(InfoBarSeverity severity, string title, string message)
    {
        MessageBar.Severity = severity;
        MessageBar.Title = title;
        MessageBar.Message = message;
        MessageBar.IsOpen = true;
    }
}
