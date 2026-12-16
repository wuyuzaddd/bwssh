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
    private BreakGlassPresenter? _presenter;
    private CancellationTokenSource? _cts;
    private long _shownNoticeVersion = -1;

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
        _presenter = new BreakGlassPresenter(_service);
        _presenter.Changed += OnPresenterChanged;
        _shownNoticeVersion = -1;
        UpdateView();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        _cts?.Cancel();
        _cts?.Dispose();
        _cts = null;
        if (_presenter != null)
        {
            _presenter.Changed -= OnPresenterChanged;
            _presenter.Dispose();
            _presenter = null;
        }
        _service = null;
    }

    public void Refresh()
    {
        _presenter?.Refresh();
        UpdateView();
    }

    private void OnPresenterChanged()
    {
        var dispatcher = _window?.Host.Dispatcher;
        if (dispatcher == null)
        {
            UpdateView();
            return;
        }
        if (dispatcher.HasThreadAccess)
        {
            UpdateView();
        }
        else
        {
            dispatcher.TryEnqueue(UpdateView);
        }
    }

    private void UpdateView()
    {
        var presenter = _presenter;
        if (presenter == null)
        {
            StatusText.Text = L.T("BreakGlass 未加载。", "BreakGlass is not loaded.");
            CacheText.Text = "";
            TimesText.Text = "";
            ErrorText.Text = "";
            ActivationGateText.Text = "";
            RefreshEntitlementButton.IsEnabled = false;
            ReauthButton.IsEnabled = false;
            ClearButton.IsEnabled = false;
            RequestButton.IsEnabled = false;
            ActivateButton.IsEnabled = false;
            RequestBusy.IsActive = false;
            ActivateBusy.IsActive = false;
            return;
        }
        StatusText.Text = presenter.StatusText;
        CacheText.Text = presenter.CacheText;
        TimesText.Text = presenter.TimesText;
        ErrorText.Text = presenter.ErrorText;
        ActivationGateText.Text = presenter.ActivationGateWarning;
        ActivationGateText.Visibility = string.IsNullOrWhiteSpace(presenter.ActivationGateWarning)
            ? Visibility.Collapsed
            : Visibility.Visible;
        RefreshEntitlementButton.IsEnabled = presenter.CanRefreshEntitlement;
        ReauthButton.IsEnabled = presenter.CanReauth;
        ClearButton.IsEnabled = presenter.CanClear;
        RequestButton.IsEnabled = presenter.CanRequest;
        ActivateButton.IsEnabled = presenter.CanActivate;
        RequestBusy.IsActive = presenter.IsRequestBusy;
        ActivateBusy.IsActive = presenter.IsActivateBusy;
        ConfirmBox.IsChecked = presenter.RequestConfirmed;
        ActivateConfirmBox.IsChecked = presenter.ActivateConfirmed;
        if (presenter.NoticeVersion != _shownNoticeVersion)
        {
            _shownNoticeVersion = presenter.NoticeVersion;
            if (presenter.HasNotice)
            {
                ShowMessage(
                    MapSeverity(presenter.NoticeSeverity),
                    presenter.NoticeTitle ?? "",
                    presenter.NoticeMessage ?? "");
            }
            else
            {
                MessageBar.IsOpen = false;
            }
        }
    }

    private static InfoBarSeverity MapSeverity(BreakGlassNoticeSeverity severity) => severity switch
    {
        BreakGlassNoticeSeverity.Success => InfoBarSeverity.Success,
        BreakGlassNoticeSeverity.Warning => InfoBarSeverity.Warning,
        BreakGlassNoticeSeverity.Error => InfoBarSeverity.Error,
        _ => InfoBarSeverity.Informational,
    };

    private void OnRefresh(object sender, RoutedEventArgs e)
    {
        _presenter?.Refresh();
        UpdateView();
    }

    private async void OnRefreshEntitlement(object sender, RoutedEventArgs e)
    {
        var presenter = _presenter;
        var cts = _cts;
        if (presenter == null || cts == null)
        {
            return;
        }
        await presenter.RefreshEntitlementAsync(cts.Token);
        UpdateView();
    }

    private async void OnReauth(object sender, RoutedEventArgs e)
    {
        var presenter = _presenter;
        var cts = _cts;
        if (presenter == null || cts == null)
        {
            return;
        }
        await presenter.ReauthenticateAsync(cts.Token);
        UpdateView();
    }

    private async void OnRequest(object sender, RoutedEventArgs e)
    {
        var presenter = _presenter;
        var cts = _cts;
        if (presenter == null || cts == null)
        {
            return;
        }
        var confirmed = ConfirmBox.IsChecked == true;
        presenter.RequestConfirmed = confirmed;
        presenter.ActivateConfirmed = ActivateConfirmBox.IsChecked == true;
        var ttl = double.IsNaN(TtlBox.Value) ? CaPolicy.BreakGlassDefaultTtlSeconds : (int)TtlBox.Value;
        var entitlementId = EntitlementBox.Text.Trim();
        var target = TargetBox.Text.Trim();
        var principal = PrincipalBox.Text.Trim();
        await presenter.RequestCacheAsync(
            new BreakGlassCacheRequest(
                entitlementId,
                target,
                string.IsNullOrEmpty(principal) ? null : principal,
                ttl),
            confirmed,
            cts.Token);
        UpdateView();
    }

    private async void OnActivate(object sender, RoutedEventArgs e)
    {
        var presenter = _presenter;
        var cts = _cts;
        if (presenter == null || cts == null)
        {
            return;
        }
        var reason = ReasonBox.Text;
        var confirmed = ActivateConfirmBox.IsChecked == true;
        presenter.RequestConfirmed = ConfirmBox.IsChecked == true;
        presenter.ActivateConfirmed = confirmed;
        await presenter.ActivateOfflineAsync(reason, confirmed, cts.Token);
        UpdateView();
    }

    private async void OnClear(object sender, RoutedEventArgs e)
    {
        var presenter = _presenter;
        var cts = _cts;
        if (presenter == null || cts == null || !presenter.CanClear)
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
        await presenter.ClearAsync(cts.Token);
        UpdateView();
    }

    private void ShowMessage(InfoBarSeverity severity, string title, string message)
    {
        MessageBar.Severity = severity;
        MessageBar.Title = title;
        MessageBar.Message = message;
        MessageBar.IsOpen = true;
    }
}
