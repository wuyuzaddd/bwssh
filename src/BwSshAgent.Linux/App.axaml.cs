using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var options = DaemonClientOptions.FromCommandLineSafe(desktop.Args ?? []);
            var client = new DaemonRpcClient(options);
            var notifications = new NotificationCenter();
            var passwordPrompt = new AvaloniaPasswordPrompt(() => desktop.MainWindow);
            var viewModel = new MainWindowViewModel(
                client, Environment.UserName, null, passwordPrompt, notifications, AvaloniaUiDispatcher.Instance);
            desktop.MainWindow = new MainWindow(viewModel, notifications);
        }
        base.OnFrameworkInitializationCompleted();
    }
}
