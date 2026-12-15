using Avalonia.Controls;
using Avalonia.Interactivity;
using BwSshAgent.Linux.Models;

namespace BwSshAgent.Linux.Views;

public partial class PasswordPromptDialog : Window, IPasswordPromptDialogPort
{
    private readonly PasswordPromptDialogController _controller;

    public PasswordPromptDialog()
        : this(new AuthChallenge { Prompt = "Password: ", Echo = false })
    {
    }

    public PasswordPromptDialog(AuthChallenge challenge)
    {
        InitializeComponent();
        _controller = new PasswordPromptDialogController(this);
        PromptText.Text = string.IsNullOrWhiteSpace(challenge.Prompt) ? "Password: " : challenge.Prompt;
        ResponseBox.PasswordChar = challenge.Echo ? '\0' : '●';
        Closing += (_, _) => _controller.HandleClosing();
        Closed += (_, _) => _controller.HandleClosed();
        Opened += (_, _) => ResponseBox.Focus();
    }

    string? IPasswordPromptDialogPort.Response => ResponseBox.Text;

    void IPasswordPromptDialogPort.ClearResponse() => ClearResponse();

    void IPasswordPromptDialogPort.CloseDialog(string? result) => Close(result);

    public void CancelFromCancellation() => _controller.CancelFromCancellation();

    private void OnOkClick(object? sender, RoutedEventArgs e) => _controller.Confirm();

    private void OnCancelClick(object? sender, RoutedEventArgs e) => _controller.Cancel();

    private void ClearResponse()
    {
        if (ResponseBox is not null)
        {
            ResponseBox.Text = "";
        }
    }
}

/// <summary>Testable port for the headless behavior of the PAM prompt dialog.</summary>
public interface IPasswordPromptDialogPort
{
    string? Response { get; }
    void ClearResponse();
    void CloseDialog(string? result);
}

/// <summary>
/// Owns the prompt response lifetime: clears the secret on every close path and
/// closes the dialog at most once, including cancellation and X-close races.
/// </summary>
public sealed class PasswordPromptDialogController
{
    private readonly IPasswordPromptDialogPort _port;
    private bool _closed;

    public PasswordPromptDialogController(IPasswordPromptDialogPort port)
    {
        _port = port;
    }

    public bool IsClosed => _closed;

    public void Confirm()
    {
        var result = _port.Response ?? "";
        CloseOnce(result);
    }

    public void Cancel() => CloseOnce(null);

    public void CancelFromCancellation() => CloseOnce(null);

    public void HandleClosing() => ClearResponse();

    public void HandleClosed()
    {
        _closed = true;
        ClearResponse();
    }

    private void CloseOnce(string? result)
    {
        if (_closed)
        {
            ClearResponse();
            return;
        }
        _closed = true;
        ClearResponse();
        _port.CloseDialog(result);
    }

    private void ClearResponse() => _port.ClearResponse();
}
