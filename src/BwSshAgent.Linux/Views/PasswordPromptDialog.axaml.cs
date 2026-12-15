using Avalonia.Controls;
using Avalonia.Interactivity;
using BwSshAgent.Linux.Models;

namespace BwSshAgent.Linux.Views;

public partial class PasswordPromptDialog : Window
{
    private bool _closed;

    public PasswordPromptDialog()
        : this(new AuthChallenge { Prompt = "Password: ", Echo = false })
    {
    }

    public PasswordPromptDialog(AuthChallenge challenge)
    {
        InitializeComponent();
        PromptText.Text = string.IsNullOrWhiteSpace(challenge.Prompt) ? "Password: " : challenge.Prompt;
        ResponseBox.PasswordChar = challenge.Echo ? '\0' : '●';
        Closing += (_, _) => ClearResponse();
        Closed += (_, _) =>
        {
            _closed = true;
            ClearResponse();
        };
        Opened += (_, _) => ResponseBox.Focus();
    }

    public void CancelFromCancellation() => CloseOnce(null);

    private void OnOkClick(object? sender, RoutedEventArgs e)
    {
        var result = ResponseBox.Text ?? "";
        CloseOnce(result);
    }

    private void OnCancelClick(object? sender, RoutedEventArgs e) => CloseOnce(null);

    private void CloseOnce(string? result)
    {
        if (_closed)
        {
            ClearResponse();
            return;
        }
        _closed = true;
        ClearResponse();
        Close(result);
    }

    private void ClearResponse()
    {
        if (ResponseBox is not null)
        {
            ResponseBox.Text = "";
        }
    }
}
