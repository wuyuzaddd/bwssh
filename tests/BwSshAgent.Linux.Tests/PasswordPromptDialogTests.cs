using BwSshAgent.Linux.Views;

namespace BwSshAgent.Linux.Tests;

public sealed class PasswordPromptDialogTests
{
    private static string DialogSource()
    {
        var sourceRoot = Path.GetFullPath(Path.Combine(ThisFile(), "..", "..", "..", "src", "BwSshAgent.Linux"));
        return File.ReadAllText(Path.Combine(sourceRoot, "Views", "PasswordPromptDialog.axaml.cs"));
    }

    [Fact]
    public void Dialog_clears_secret_on_close_x_close_and_cancel_and_closes_only_once()
    {
        var source = DialogSource();
        Assert.Contains("Closing +=", source);
        Assert.Contains("ClearResponse()", source);
        Assert.Contains("ResponseBox.Text = \"\"", source);
        Assert.Contains("_closed", source);
        Assert.Contains("ClearResponse();", source);
        Assert.Contains("CloseOnce(null)", source);
        // Only the guarded CloseOnce helper may call Window.Close.
        var closeCalls = System.Text.RegularExpressions.Regex.Matches(source, @"\bClose\(").Count;
        Assert.Equal(1, closeCalls);
        Assert.Contains("CloseOnce(result)", source);
    }

    private static string ThisFile([System.Runtime.CompilerServices.CallerFilePath] string path = "") => path;
    [Fact]
    public void Dialog_controller_clears_input_and_closes_only_once_on_confirm_then_cancel()
    {
        var port = new FakeDialogPort { Response = "super-secret" };
        var controller = new PasswordPromptDialogController(port);

        controller.Confirm();

        Assert.Equal("super-secret", Assert.Single(port.CloseResults));
        Assert.Empty(port.Response ?? "");
        Assert.True(port.ClearCount >= 1);
        Assert.True(controller.IsClosed);

        controller.Cancel();
        controller.CancelFromCancellation();
        Assert.Single(port.CloseResults);
        Assert.Empty(port.Response ?? "");
    }

    [Fact]
    public void Dialog_controller_clears_input_on_x_close_and_does_not_close_again_on_cancellation()
    {
        var port = new FakeDialogPort { Response = "secret-x" };
        var controller = new PasswordPromptDialogController(port);

        controller.HandleClosing();
        Assert.Empty(port.Response ?? "");
        controller.HandleClosed();

        controller.CancelFromCancellation();

        Assert.True(controller.IsClosed);
        Assert.Empty(port.CloseResults);
        Assert.Empty(port.Response ?? "");
        Assert.True(port.ClearCount >= 2);
    }

    [Fact]
    public void Dialog_controller_cancel_and_cancellation_clear_input_and_close_once_with_null()
    {
        var cancelPort = new FakeDialogPort { Response = "cancel-secret" };
        var cancelController = new PasswordPromptDialogController(cancelPort);
        cancelController.Cancel();
        cancelController.Cancel();
        Assert.Single(cancelPort.CloseResults);
        Assert.Null(cancelPort.CloseResults[0]);
        Assert.Empty(cancelPort.Response ?? "");

        var timeoutPort = new FakeDialogPort { Response = "timeout-secret" };
        var timeoutController = new PasswordPromptDialogController(timeoutPort);
        timeoutController.CancelFromCancellation();
        timeoutController.Confirm();
        Assert.Single(timeoutPort.CloseResults);
        Assert.Null(timeoutPort.CloseResults[0]);
        Assert.Empty(timeoutPort.Response ?? "");
    }

    private sealed class FakeDialogPort : IPasswordPromptDialogPort
    {
        public string? Response { get; set; }
        public int ClearCount { get; private set; }
        public List<string?> CloseResults { get; } = [];

        public void ClearResponse()
        {
            ClearCount++;
            Response = null;
        }

        public void CloseDialog(string? result)
        {
            Response = null;
            CloseResults.Add(result);
        }
    }

}
