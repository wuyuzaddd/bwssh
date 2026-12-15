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
    private CancellationTokenSource? _pollCts;

    public MainWindow()
        : this(new MainWindowViewModel(
            new DaemonRpcClient(DaemonClientOptions.FromCommandLineSafe([])),
            Environment.UserName))
    {
    }

    public MainWindow(MainWindowViewModel viewModel, NotificationCenter? notifications = null)
    {
        _viewModel = viewModel;
        _notifications = notifications;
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
        Opened += async (_, _) => await OnOpenedAsync();
        Closed += (_, _) =>
        {
            _toastTimer.Stop();
            if (_notifications is not null)
            {
                _notifications.Notified -= OnNotification;
            }
            _pollCts?.Cancel();
            _pollCts?.Dispose();
        };
    }

    private async Task OnOpenedAsync()
    {
        await RefreshAsync();
        _pollCts?.Cancel();
        _pollCts?.Dispose();
        _pollCts = new CancellationTokenSource();
        _ = RunApprovalPollLoopAsync(_pollCts.Token);
    }

    private async Task RunApprovalPollLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            var delay = TimeSpan.FromSeconds(Math.Clamp(_viewModel.Approval.PollAfterSeconds, 1, 60));
            try
            {
                await Task.Delay(delay, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            try
            {
                await _viewModel.PollApprovalsOnceAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch
            {
                // The poll view model records sanitized errors; keep the loop alive.
            }
        }
    }

    private async void OnRefreshClick(object? sender, RoutedEventArgs e) => await RefreshAsync();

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
        }
    }

    private async void OnApproveClick(object? sender, RoutedEventArgs e)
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

    private async void OnDenyClick(object? sender, RoutedEventArgs e)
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
        }
    }

    private async void OnEnableAutoSignClick(object? sender, RoutedEventArgs e) =>
        await EnableAutoSignAsync(reenable: false);

    private async void OnReenableAutoSignClick(object? sender, RoutedEventArgs e) =>
        await EnableAutoSignAsync(reenable: true);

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
        var purpose = (ReauthPurposeBox.SelectedItem as ComboBoxItem)?.Content as string ?? "manual";
        await _viewModel.LocalGrants.ReauthenticateAsync(purpose);
    }

    private async void OnClearLocalGrantsClick(object? sender, RoutedEventArgs e) =>
        await ClearLocalGrantsAsync(disableAutoSign: false);

    private async void OnDisableAutoSignClick(object? sender, RoutedEventArgs e) =>
        await ClearLocalGrantsAsync(disableAutoSign: true);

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

    private async void OnLoadMoreEventsClick(object? sender, RoutedEventArgs e)
    {
        await _viewModel.LoadMoreDeviceEventsAsync();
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
