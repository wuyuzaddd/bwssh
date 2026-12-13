using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

/// <summary>The tray, Keys page and Settings page share one CA-mode copy source.</summary>
public class CaUiCopyTests
{
    [Fact]
    public void ReenrollmentCopyIsSharedAndNeverMentionsTheBitwardenVault()
    {
        Assert.Equal("需要重新注册设备", CaUiCopy.ReenrollmentRequiredTitle);
        Assert.Equal("CA 需要重新注册", CaUiCopy.TrayReenrollmentRequired);
        Assert.Equal("CA 未注册", CaUiCopy.TrayNotEnrolled);
        Assert.Contains("重新注册", CaUiCopy.ReenrollmentBarMessage);
        Assert.Contains("manifest", CaUiCopy.ReenrollmentSettingsMessage);
        Assert.Contains("重新注册", CaUiCopy.UnlockFailureMessage);
        Assert.DoesNotContain("密码库", CaUiCopy.ReenrollmentBarMessage);
        Assert.DoesNotContain("密码库", CaUiCopy.ReenrollmentSettingsMessage);
        Assert.DoesNotContain("密码库", CaUiCopy.UnlockFailureMessage);
    }
}
