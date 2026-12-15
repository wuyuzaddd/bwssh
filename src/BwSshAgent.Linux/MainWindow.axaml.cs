using Avalonia.Controls;
using Avalonia.Interactivity;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.ViewModels;

namespace BwSshAgent.Linux;

public partial class MainWindow : Window
{
    private readonly MainWindowViewModel _viewModel;

    public MainWindow()
        : this(new MainWindowViewModel(
            new DaemonRpcClient(DaemonClientOptions.FromCommandLineSafe([])),
            Environment.UserName))
    {
    }

    public MainWindow(MainWindowViewModel viewModel)
    {
        _viewModel = viewModel;
        InitializeComponent();
        DataContext = viewModel;
        Opened += async (_, _) => await RefreshAsync();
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
}
