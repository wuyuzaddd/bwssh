using BwSshAgent.App.Services;
using BwSshAgent.Core;
using BwSshAgent.Core.Storage;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace BwSshAgent.App.Views;

/// <summary>Fail-closed screen for an unknown mode or an invalid CA configuration. Never falls back silently.</summary>
public sealed partial class ConfigurationErrorPage : Page, IRefreshable
{
    private MainWindow? _window;
    private AppHost Host => _window!.Host;

    public ConfigurationErrorPage()
    {
        InitializeComponent();
        InfoBars.CollapseWhenClosed(ErrorBar);
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        _window = (MainWindow)e.Parameter;
        VersionText.Text = L.T(
            $"bwssh {typeof(ConfigurationErrorPage).Assembly.GetName().Version?.ToString(3)} · 数据目录 {AppPaths.Root}",
            $"bwssh {typeof(ConfigurationErrorPage).Assembly.GetName().Version?.ToString(3)} · data folder {AppPaths.Root}");
        Refresh();
    }

    public void Refresh()
    {
        if (_window == null)
        {
            return;
        }
        ErrorBar.Title = L.T("无法启动签名后端", "The signing backend could not start");
        ErrorBar.Message = Host.ModeError
                          ?? L.T("凭证模式未配置。", "The credential mode is not configured.");
        ErrorBar.IsOpen = true;
    }

    private void OnExit(object sender, RoutedEventArgs e) => Host.Exit();
}
