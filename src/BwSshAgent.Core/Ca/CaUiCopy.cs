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

    public static string ApprovalPermanentNote =>
        L.T("永久批准 ≠ 永久证书：记住此授权只影响本机是否再次提示，不会延长或改变 CA 签发的证书有效期。",
            "Permanent approval ≠ permanent certificate: remembering this approval only affects local prompting and never extends or changes the CA-issued certificate lifetime.");

    public static string ApprovalDenyReasonRequired =>
        L.T("拒绝时必须填写原因。", "A reason is required to deny.");

    public static string ApprovalRememberedMatched =>
        L.T("已匹配本地记住的授权", "Matched remembered authorization");

    public static string ApprovalRememberedNotMatched =>
        L.T("未匹配本地记住的授权", "No remembered authorization matched");

    public static string ApprovalNoTokenConfigured =>
        L.T("尚未配置审批令牌来源（approver_token_file / approver_token_env）。",
            "No approver token source is configured (approver_token_file / approver_token_env).");

    public static string DeviceReassignApprovalPrompt =>
        L.T("设备已撤销或接近/超过闲置阈值，请重新指定审批设备。",
            "The device is revoked or near/over an idle threshold; re-designate an approval device.");

    public static string DeviceEventsEmpty =>
        L.T("暂无设备生命周期事件。该事件流只读，与证书审计日志分开。",
            "No device lifecycle events yet. This read-only stream is separate from the certificate audit log.");
}
