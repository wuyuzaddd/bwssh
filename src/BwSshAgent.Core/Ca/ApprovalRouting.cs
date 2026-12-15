using System.Globalization;

namespace BwSshAgent.Core.Ca;

/// <summary>Approval Fallback state derived from the server-provided <c>approval_fallback_at</c>.</summary>
public enum CaApprovalFallbackPhase
{
    NotScheduled,
    Waiting,
    Open,
}

/// <summary>
/// Display-only routing summary for one pending approval. The CA remains the authority for routing,
/// Single-Device Mode, two-person enforcement and fallback eligibility; this view only renders what the
/// server returned and a countdown against the server-aligned clock.
/// </summary>
public sealed record CaApprovalRoutingView(
    string? ApproverDeviceUuid,
    DateTimeOffset? ApprovalFallbackAt,
    bool HasDesignatedApproverDevice,
    bool DesignatedDeviceIsLocal,
    CaApprovalFallbackPhase FallbackPhase,
    int FallbackRemainingSeconds,
    string ApproverDeviceText,
    string FallbackText)
{
    public bool IsFallbackOpen => FallbackPhase == CaApprovalFallbackPhase.Open;
}

public static class CaApprovalRouting
{
    public static CaApprovalRoutingView Describe(
        CaPendingApproval pending,
        string? localDeviceUuid,
        DateTimeOffset serverAlignedNow)
    {
        ArgumentNullException.ThrowIfNull(pending);

        var designated = !string.IsNullOrEmpty(pending.ApproverDeviceUuid);
        var isLocal = designated && !string.IsNullOrEmpty(localDeviceUuid) &&
                      string.Equals(pending.ApproverDeviceUuid, localDeviceUuid, StringComparison.OrdinalIgnoreCase);
        var approverText = !designated
            ? L.T(
                "审批路由：未指定 Approver Device（默认自己批自己 / 待路由）",
                "Approval routing: no Approver Device designated (self-approve default / pending routing)")
            : isLocal
                ? L.T(
                    $"审批路由：Approver Device {pending.ApproverDeviceUuid}（本机）",
                    $"Approval routing: Approver Device {pending.ApproverDeviceUuid} (this device)")
                : L.T(
                    $"审批路由：Approver Device {pending.ApproverDeviceUuid}",
                    $"Approval routing: Approver Device {pending.ApproverDeviceUuid}");

        CaApprovalFallbackPhase phase;
        var remainingSeconds = 0;
        string fallbackText;
        if (pending.ApprovalFallbackAt is not { } fallbackAt)
        {
            phase = CaApprovalFallbackPhase.NotScheduled;
            fallbackText = L.T(
                "Approval Fallback：服务端未安排（approval_fallback_at 为空）",
                "Approval Fallback: not scheduled by the CA (approval_fallback_at is null)");
        }
        else
        {
            var timestamp = FormatTimestamp(fallbackAt);
            var remaining = fallbackAt - serverAlignedNow;
            if (remaining <= TimeSpan.Zero)
            {
                phase = CaApprovalFallbackPhase.Open;
                fallbackText = L.T(
                    $"Approval Fallback：已开放，同一 Subject 的其他 GUI Client 可审批（{timestamp}）",
                    $"Approval Fallback: open; other GUI Clients of the same Subject may approve ({timestamp})");
            }
            else
            {
                phase = CaApprovalFallbackPhase.Waiting;
                remainingSeconds = Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
                fallbackText = L.T(
                    $"Approval Fallback：{remainingSeconds} 秒后向同一 Subject 的其他 GUI Client 开放（{timestamp}）",
                    $"Approval Fallback opens to other GUI Clients of the same Subject in {remainingSeconds}s ({timestamp})");
            }
        }

        return new CaApprovalRoutingView(
            pending.ApproverDeviceUuid,
            pending.ApprovalFallbackAt,
            designated,
            isLocal,
            phase,
            remainingSeconds,
            approverText,
            fallbackText);
    }

    public static string FormatTimestamp(DateTimeOffset timestamp) =>
        timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
}
