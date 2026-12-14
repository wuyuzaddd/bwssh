namespace BwSshAgent.Core.Ca;

/// <summary>
/// Single source for CA-mode UI copy that appears in the tray, Keys page and Settings page.
/// Keeping the strings here prevents the enrollment/lock wording from drifting between surfaces.
/// </summary>
public static class CaUiCopy
{
    public static string ReenrollmentRequiredTitle =>
        L.T("需要重新注册设备", "Re-enrollment required");

    public static string TrayReenrollmentRequired =>
        L.T("CA 需要重新注册", "CA re-enrollment required");

    public static string TrayNotEnrolled =>
        L.T("CA 未注册", "CA not enrolled");

    public static string ReenrollmentBarMessage =>
        L.T("设备尚未注册或设备令牌已失效。请到“设置”重新注册设备。",
            "This device is not enrolled or its token is no longer valid. Re-enroll it in Settings.");

    public static string ReenrollmentSettingsMessage =>
        L.T("设备尚未注册或设备令牌已失效，需要重新注册。确认 manifest 路径后点击“注册设备”。",
            "This device is not enrolled or its token is no longer valid; re-enrollment is required. Check the manifest path and enroll the device.");

    public static string UnlockFailureMessage =>
        L.T("设备尚未注册或设备令牌已失效，请到“设置”重新注册。",
            "The device is not enrolled or its token expired; re-enroll it in Settings.");

    public static string CaLocked =>
        L.T("CA 已锁定", "CA locked");
}
