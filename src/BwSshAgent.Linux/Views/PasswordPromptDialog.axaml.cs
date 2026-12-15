using Avalonia.Controls;
using Avalonia.Interactivity;
using BwSshAgent.Linux.Models;

namespace BwSshAgent.Linux.Views;

public partial class PasswordPromptDialog : Window
{
    public PasswordPromptDialog()
        : this(new AuthChallenge { Prompt = "Password: ", Echo = false })
    {
    }

    public PasswordPromptDialog(AuthChallenge challenge)
    {
        InitializeComponent();
        PromptText.Text = string.IsNullOrWhiteSpace(challenge.Prompt) ? "Password: " : challenge.Prompt;
        ResponseBox.PasswordChar = challenge.Echo ? '\0' : '●';
        Opened += (_, _) => ResponseBox.Focus();
    }

    public void CancelFromCancellation() => Close((string?)null);

    private void OnOkClick(object? sender, RoutedEventArgs e)
    {
        var result = ResponseBox.Text ?? "";
        ResponseBox.Text = "";
        Close(result);
    }

    private void OnCancelClick(object? sender, RoutedEventArgs e)
    {
        ResponseBox.Text = "";
        Close((string?)null);
    }
}
