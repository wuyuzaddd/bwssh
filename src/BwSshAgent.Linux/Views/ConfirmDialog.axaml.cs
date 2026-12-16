using Avalonia.Controls;
using Avalonia.Interactivity;

namespace BwSshAgent.Linux.Views;

public partial class ConfirmDialog : Window
{
    public ConfirmDialog()
        : this("Confirm?")
    {
    }

    public ConfirmDialog(string message)
    {
        InitializeComponent();
        MessageText.Text = message;
    }

    private void OnConfirmClick(object? sender, RoutedEventArgs e) => Close(true);

    private void OnCancelClick(object? sender, RoutedEventArgs e) => Close(false);
}
