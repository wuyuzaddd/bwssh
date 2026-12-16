using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;
using BwSshAgent.Linux.Views;

namespace BwSshAgent.Linux;

public partial class MainWindow : Window
{
    private readonly MainWindowViewModel _viewModel;
    private readonly NotificationCenter? _notifications;
    private readonly DispatcherTimer _toastTimer;
    private readonly MainWindowPoller _poller;

    public MainWindow()
        : this(new MainWindowViewModel(
            new DaemonRpcClient(DaemonClientOptions.FromCommandLineSafe([])),
            Environment.UserName,
            uiDispatcher: AvaloniaUiDispatcher.Instance))
    {
    }

    public MainWindow(
        MainWindowViewModel viewModel,
        NotificationCenter? notifications = null,
        MainWindowPoller? poller = null)
    {
        _viewModel = viewModel;
        _notifications = notifications;
        _poller = poller ?? new MainWindowPoller(viewModel);
        InitializeComponent();
        DataContext = viewModel;
        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(7) };
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer.Stop();
            ToastBanner.IsVisible = false;
        };
        if (_notifications is not null)
        {
            _notifications.Notified += OnNotification;
        }
        Opened += (_, _) => _poller.Start();
        Closed += (_, _) =>
        {
            _toastTimer.Stop();
            if (_notifications is not null)
            {
                _notifications.Notified -= OnNotification;
            }
            _poller.Close();
        };
    }

    private async void OnRefreshClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            await RefreshAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async Task RefreshAsync()
    {
        try
        {
            await _viewModel.RefreshAsync();
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async void OnApprovalSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (ApprovalList.SelectedItem is ApprovalItemViewModel item)
        {
            try
            {
                await _viewModel.Approval.SelectAsync(item.RequestId);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception)
            {
            }
        }
    }

    private async void OnApproveClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            var selected = _viewModel.Approval.SelectedApproval;
            if (selected is null)
            {
                return;
            }
            await _viewModel.Approval.ApproveAsync(
                selected.RequestId,
                selected.Revision,
                DecisionReasonBox.Text,
                rememberedAuthorization: null);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnDenyClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            var selected = _viewModel.Approval.SelectedApproval;
            if (selected is null)
            {
                return;
            }
            await _viewModel.Approval.DenyAsync(
                selected.RequestId,
                selected.Revision,
                DecisionReasonBox.Text ?? "");
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private void OnRememberScopeChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (RememberScopeBox.SelectedItem is ComboBoxItem item && item.Content is string scope)
        {
            _viewModel.Approval.RememberScope = scope;
        }
    }

    private void OnRememberTtlChanged(object? sender, TextChangedEventArgs e)
    {
        if (int.TryParse(RememberTtlBox.Text, out var ttl) && ttl is >= 60 and <= 86400)
        {
            _viewModel.Approval.RememberTtlSeconds = ttl;
        }
    }

    private async void OnLocalGrantSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (LocalGrantList.SelectedItem is LocalGrantItemViewModel item)
        {
            try
            {
                await _viewModel.LocalGrants.GetGrantAsync(item.GrantId);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception)
            {
            }
        }
    }

    private async void OnEnableAutoSignClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            await EnableAutoSignAsync(reenable: false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnReenableAutoSignClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            await EnableAutoSignAsync(reenable: true);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async Task EnableAutoSignAsync(bool reenable)
    {
        var ttl = int.TryParse(LocalGrantTtlBox.Text, out var parsed) ? parsed : _viewModel.LocalGrants.EnableTtlMinutes;
        var message =
            $"{(reenable ? "Re-enable" : "Enable")} LocalGrant auto-sign with TTL {ttl} minutes?\n\n" +
            "This requires PAM re-authentication. LocalGrants are runtime-only and are cleared on lock/suspend/logout/reboot/revocation. " +
            "永久批准 ≠ 永久证书: certificate TTL remains CA policy.";
        var dialog = new ConfirmDialog(message);
        var confirmed = await dialog.ShowDialog<bool>(this);
        if (!confirmed)
        {
            return;
        }
        await _viewModel.LocalGrants.EnableAutoSignAsync(ttl, confirmed: true, reenable: reenable);
    }

    private async void OnLocalGrantReauthClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            var purpose = (ReauthPurposeBox.SelectedItem as ComboBoxItem)?.Content as string ?? "manual";
            await _viewModel.LocalGrants.ReauthenticateAsync(purpose);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnClearLocalGrantsClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            await ClearLocalGrantsAsync(disableAutoSign: false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnDisableAutoSignClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            await ClearLocalGrantsAsync(disableAutoSign: true);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async Task ClearLocalGrantsAsync(bool disableAutoSign)
    {
        var message = disableAutoSign
            ? "Clear all LocalGrants and disable auto-sign? PAM re-authentication is required before auto-sign can be enabled again."
            : "Clear all LocalGrants? PAM re-authentication is required before auto-sign is used again.";
        var dialog = new ConfirmDialog(message);
        if (!await dialog.ShowDialog<bool>(this))
        {
            return;
        }
        await _viewModel.LocalGrants.ClearAsync(disableAutoSign);
    }

    private async void OnBreakGlassRefreshClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            await _viewModel.BreakGlass.RefreshAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnBreakGlassReauthClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            await _viewModel.BreakGlass.ReauthenticateAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnBreakGlassClearClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            var dialog = new ConfirmDialog(
                "Clear the BreakGlass emergency key, encrypted cache and agent entry? A new cache must be requested while the CA is online.");
            if (!await dialog.ShowDialog<bool>(this))
            {
                return;
            }
            await _viewModel.BreakGlass.ClearAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnBreakGlassRequestClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            var ttlText = BreakGlassTtlBox.Text ?? "";
            var ttl = int.TryParse(ttlText, out var parsedTtl)
                ? parsedTtl
                : -1;
            await _viewModel.BreakGlass.RequestAsync(
                BreakGlassEntitlementBox.Text,
                BreakGlassTargetUuidBox.Text,
                BreakGlassTargetHostnameBox.Text,
                BreakGlassTargetIpBox.Text,
                BreakGlassPrincipalBox.Text,
                ttl,
                BreakGlassConfirmBox.IsChecked == true);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnBreakGlassRenewClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            var dialog = new ConfirmDialog(
                "Renew the cached BreakGlass certificate now? This requires fresh PAM re-authentication; a failed renewal keeps the previous cache.");
            if (!await dialog.ShowDialog<bool>(this))
            {
                return;
            }
            await _viewModel.BreakGlass.RenewAsync(confirmed: true);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnBreakGlassActivateClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            await _viewModel.BreakGlass.ActivateAsync(
                BreakGlassReasonBox.Text,
                BreakGlassActivateConfirmBox.IsChecked == true);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async void OnLoadMoreEventsClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            await _viewModel.LoadMoreDeviceEventsAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private void OnDismissToastClick(object? sender, RoutedEventArgs e)
    {
        _toastTimer.Stop();
        ToastBanner.IsVisible = false;
    }

    private void OnNotification(AppNotification notification)
    {
        if (!Dispatcher.UIThread.CheckAccess())
        {
            Dispatcher.UIThread.Post(() => OnNotification(notification));
            return;
        }
        ToastTitle.Text = notification.Title;
        ToastMessage.Text = notification.Message;
        ToastBanner.Background = notification.Severity switch
        {
            NotificationSeverity.Error => new SolidColorBrush(Color.Parse("#FEE2E2")),
            NotificationSeverity.Warning => new SolidColorBrush(Color.Parse("#FEF3C7")),
            NotificationSeverity.Success => new SolidColorBrush(Color.Parse("#DCFCE7")),
            _ => new SolidColorBrush(Color.Parse("#DBEAFE")),
        };
        ToastBanner.BorderBrush = notification.Severity switch
        {
            NotificationSeverity.Error => new SolidColorBrush(Color.Parse("#DC2626")),
            NotificationSeverity.Warning => new SolidColorBrush(Color.Parse("#D97706")),
            NotificationSeverity.Success => new SolidColorBrush(Color.Parse("#16A34A")),
            _ => new SolidColorBrush(Color.Parse("#2563EB")),
        };
        ToastBanner.IsVisible = true;
        Title = $"bwssh Linux — {notification.Title}";
        _toastTimer.Stop();
        _toastTimer.Start();
    }
}
