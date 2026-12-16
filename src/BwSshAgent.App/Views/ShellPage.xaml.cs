using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml;
using BwSshAgent.Core;
using BwSshAgent.App.Services;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Navigation;

namespace BwSshAgent.App.Views;

public sealed partial class ShellPage : Page, IRefreshable
{
    private MainWindow? _window;

    public ShellPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        _window = (MainWindow)e.Parameter;
        Nav.SelectedItem = Nav.MenuItems[0];
        Refresh();
    }

    public void Refresh()
    {
        var caMode = _window?.Host.IsCaMode == true;
        var showApprovals = caMode &&
                            _window!.Host.Approvals != null &&
                            (_window.Host.Ca?.ApprovalCapable == true ||
                             _window.Host.DeviceLifecycle?.Status != null);
        ApprovalsNav.Visibility = showApprovals ? Visibility.Visible : Visibility.Collapsed;
        DeviceNav.Visibility = caMode && _window!.Host.DeviceLifecycle != null
            ? Visibility.Visible
            : Visibility.Collapsed;
        BreakGlassNav.Visibility = caMode && _window!.Host.BreakGlass != null
            ? Visibility.Visible
            : Visibility.Collapsed;
        var update = _window?.Host.AvailableUpdate;
        UpdateLink.Visibility = update == null ? Visibility.Collapsed : Visibility.Visible;
        if (update != null)
        {
            UpdateText.Text = L.T($"有新版本 v{update.Version}", $"Update available: v{update.Version}");
            ToolTipService.SetToolTip(UpdateLink, L.T("前往 GitHub 查看更新与下载", "View release and downloads on GitHub"));
        }
        (ContentFrame.Content as IRefreshable)?.Refresh();
    }

    private void OnUpdateClicked(object sender, RoutedEventArgs e) => _window?.Host.OpenUpdateRelease();

    private void OnSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        var tag = (args.SelectedItem as NavigationViewItem)?.Tag as string;
        var page = tag switch
        {
            "approvals" => typeof(ApprovalsPage),
            "device" => typeof(DevicePage),
            "breakglass" => typeof(BreakGlassPage),
            "audit" => typeof(AuditPage),
            "diag" => typeof(DiagnosticsPage),
            "settings" => typeof(SettingsPage),
            _ => typeof(KeysPage),
        };
        if (ContentFrame.Content?.GetType() != page)
        {
            ContentFrame.Navigate(page, _window, new EntranceNavigationTransitionInfo());
            ContentFrame.BackStack.Clear();
        }
    }
}
