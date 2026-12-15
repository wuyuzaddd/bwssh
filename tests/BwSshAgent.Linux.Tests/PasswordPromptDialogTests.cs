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
}
