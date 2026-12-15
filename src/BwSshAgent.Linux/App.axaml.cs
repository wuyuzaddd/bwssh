using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using BwSshAgent.Linux.Rpc;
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
            var viewModel = new MainWindowViewModel(client, Environment.UserName);
            desktop.MainWindow = new MainWindow(viewModel);
        }
        base.OnFrameworkInitializationCompleted();
    }
}
