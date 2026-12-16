namespace BwSshAgent.Linux.Rpc;

public sealed record PamErrorDescription(string Message, string? Hint, bool Cancelled);

/// <summary>
/// Single RPC/transport error mapping used by every Linux GUI view model and
/// the PAM helper client. Keeps operation labels and daemon code/kind
/// classification in one place instead of repeating switches per page.
/// </summary>
public static class RpcErrorMapper
{
    public static PamErrorDescription DescribePam(DaemonRpcException ex)
    {
        var (message, hint) = ex.RpcErrorKind switch
        {
            DaemonRpcErrorKind.AuthFailed => ("PAM authentication failed.", "Check your password and try again."),
            DaemonRpcErrorKind.AuthCancelled => ("PAM authentication was cancelled.", null),
            DaemonRpcErrorKind.AuthTimeout => ("PAM authentication timed out.", "Complete the prompt before it expires and try again."),
            DaemonRpcErrorKind.AuthRateLimited => ("PAM authentication is rate limited.", "Wait for the retry window (5 attempts per minute) and try again."),
            DaemonRpcErrorKind.AuthBackoff => ("PAM authentication is temporarily blocked after failures.", "Wait for the backoff period and try again."),
            DaemonRpcErrorKind.AuthHelperUnavailable => ("PAM helper is unavailable.", "Check: systemctl status ssh-ca-pam-helper.service"),
            DaemonRpcErrorKind.AuthInvalidState => ("PAM authentication challenge is unknown or expired.", "Retry the operation to start a fresh PAM challenge."),
            DaemonRpcErrorKind.AuthError => ("Local PAM authentication error.", "Check the PAM helper service and PAM configuration."),
            _ => (ex.Message, (string?)null),
        };
        var kind = ex.RpcErrorKind == DaemonRpcErrorKind.AuthCancelled;
        return new PamErrorDescription(message, hint, kind);
    }

    public static bool IsTransportFailure(DaemonRpcException ex) =>
        ex.Kind is DaemonErrorKind.ConnectionFailed or DaemonErrorKind.Timeout or DaemonErrorKind.Disconnected;

    public static string DescribeDaemonUnavailable(DaemonRpcException ex) => ex.Kind switch
    {
        DaemonErrorKind.ConnectionFailed =>
            $"Daemon unavailable: {ex.Message}. Start it with: systemctl --user start ssh-ca-daemon.service",
        DaemonErrorKind.Timeout =>
            $"Daemon timed out: {ex.Message}. Check: systemctl --user status ssh-ca-daemon.service",
        DaemonErrorKind.Disconnected =>
            $"Daemon disconnected: {ex.Message}. Check: systemctl --user status ssh-ca-daemon.service",
        DaemonErrorKind.Configuration =>
            $"Configuration error: {ex.Message}",
        _ => Describe("Daemon", ex),
    };

    public static string Describe(string operation, DaemonRpcException ex) =>
        DescribeWithProfile(operation, ex, RpcErrorProfile.Generic);

    public static string DescribeDeviceEvents(string operation, DaemonRpcException ex) =>
        DescribeWithProfile(operation, ex, RpcErrorProfile.DeviceEvents);

    public static string DescribeApproval(string operation, DaemonRpcException ex) =>
        DescribeWithProfile(operation, ex, RpcErrorProfile.Approval);

    public static string DescribeLocalGrant(string operation, DaemonRpcException ex) =>
        DescribeWithProfile(operation, ex, RpcErrorProfile.LocalGrant);

    public static string DescribeBreakGlass(string operation, DaemonRpcException ex)
    {
        if (ex.Kind != DaemonErrorKind.Rpc)
        {
            return ex.Kind switch
            {
                DaemonErrorKind.ConnectionFailed =>
                    $"{operation}: daemon unavailable: {ex.Message}. Start it with: systemctl --user start ssh-ca-daemon.service",
                DaemonErrorKind.Timeout =>
                    $"{operation}: daemon timed out: {ex.Message}. Check: systemctl --user status ssh-ca-daemon.service",
                DaemonErrorKind.Disconnected =>
                    $"{operation}: daemon disconnected: {ex.Message}. Check: systemctl --user status ssh-ca-daemon.service",
                DaemonErrorKind.Protocol => $"{operation}: protocol error: {ex.Message}",
                DaemonErrorKind.Configuration => $"{operation}: configuration error: {ex.Message}",
                _ => $"{operation}: {ex.Message}",
            };
        }

        switch (ex.RpcCode)
        {
            case -32031:
                return $"{operation}: PAM re-authentication required (-32031): {ex.Message} Complete PAM re-authentication and retry.";
            case -32032:
                return $"{operation}: invalid BreakGlass request or state (-32032): {ex.Message}";
            case -32033:
                return $"{operation}: BreakGlass unavailable (-32033): {ex.Message} Check the cached BreakGlass state, PAM helper and CA connectivity.";
            case -32034:
                return $"{operation}: no BreakGlass cache metadata (-32034): {ex.Message} Request a cache while the CA is online first.";
            case -32004:
                return $"{operation}: BreakGlass activation not found (404): {ex.Message}";
            case -32010 or -32011 or -32012 or -32013 or -32014 or -32015 or -32016 or -32017:
                var pam = DescribePam(ex);
                return $"{operation}: {pam.Message} {pam.Hint}".Trim();
        }

        return ex.RpcErrorKind switch
        {
            DaemonRpcErrorKind.BreakGlassReauthRequired =>
                $"{operation}: PAM re-authentication required (-32031): {ex.Message}",
            DaemonRpcErrorKind.BreakGlassInvalidRequest =>
                $"{operation}: invalid BreakGlass request or state (-32032): {ex.Message}",
            DaemonRpcErrorKind.BreakGlassUnavailable =>
                $"{operation}: BreakGlass unavailable (-32033): {ex.Message}",
            DaemonRpcErrorKind.BreakGlassNoCache =>
                $"{operation}: no BreakGlass cache metadata (-32034): {ex.Message}",
            _ => Describe(operation, ex),
        };
    }

    public static string DescribeDecision(DaemonRpcException ex)
    {
        if (ex.Kind != DaemonErrorKind.Rpc)
        {
            return ex.Kind switch
            {
                DaemonErrorKind.ConnectionFailed => $"Approval decision failed: daemon unavailable: {ex.Message}",
                DaemonErrorKind.Timeout => $"Approval decision timed out: daemon did not respond: {ex.Message}",
                DaemonErrorKind.Disconnected => $"Approval decision failed: daemon disconnected: {ex.Message}",
                DaemonErrorKind.Protocol => $"Approval decision failed: protocol error: {ex.Message}",
                DaemonErrorKind.Configuration => $"Approval decision failed: configuration error: {ex.Message}",
                _ => $"Approval decision failed: {ex.Message}",
            };
        }

        if (TryDescribeDecisionPolicy(ex, out var policyMessage))
        {
            return policyMessage;
        }

        return ex.RpcErrorKind switch
        {
            DaemonRpcErrorKind.Unauthorized => $"Approver authentication failed (401): {ex.Message} Refresh the short-lived approver token and retry.",
            DaemonRpcErrorKind.ApprovalReauthRequired => $"PAM re-authentication is required or stale (-32020): {ex.Message} Re-authenticate and retry.",
            DaemonRpcErrorKind.ApprovalTimeout => $"Approval request timed out: {ex.Message} Refresh before retrying.",
            DaemonRpcErrorKind.NotFound => $"Approval request not found or expired (404): {ex.Message}",
            DaemonRpcErrorKind.InvalidParams => $"Approval request rejected (invalid parameters): {ex.Message}",
            _ => ex.RpcCode switch
            {
                -32001 => $"Approver authentication failed (401): {ex.Message} Refresh the short-lived approver token and retry.",
                -32020 => $"PAM re-authentication is required or stale (-32020): {ex.Message} Re-authenticate and retry.",
                -32022 => $"Approval request timed out: {ex.Message} Refresh before retrying.",
                -32004 => $"Approval request not found or expired (404): {ex.Message}",
                _ => $"Approval decision failed: {ex.Message}",
            },
        };
    }

    public static bool IsApprovalRefreshError(DaemonRpcException ex) =>
        ex.RpcCode is -32021 or -32022 or -32004 ||
        ex.RpcErrorKind is DaemonRpcErrorKind.ApprovalConflict or DaemonRpcErrorKind.ApprovalTimeout or DaemonRpcErrorKind.NotFound;

    public static bool IsApprovalConflict(DaemonRpcException ex) =>
        ex.RpcCode == -32021 || ex.RpcErrorKind == DaemonRpcErrorKind.ApprovalConflict;

    private static string DescribeWithProfile(string operation, DaemonRpcException ex, RpcErrorProfile profile)
    {
        if (ex.Kind != DaemonErrorKind.Rpc)
        {
            return $"{operation}: {TransportLabel(ex.Kind)}: {ex.Message}";
        }

        var rpcCode = ex.RpcCode;
        if (profile == RpcErrorProfile.Approval)
        {
            switch (rpcCode)
            {
                case -32001:
                    return $"{operation}: approver authentication failed (401): {ex.Message} Refresh the short-lived approver token or re-enroll.";
                case -32003:
                    return $"{operation}: approval entry forbidden (403): {ex.Message}";
                case -32004:
                    return $"{operation}: approval not found (404): {ex.Message}";
                case -32020:
                    return $"{operation}: PAM re-authentication required (-32020): {ex.Message}";
                case -32021:
                    return $"{operation}: approval conflict (409): {ex.Message} Refresh and retry with the latest revision.";
                case -32022:
                    return $"{operation}: approval request timed out: {ex.Message}";
            }
        }
        else if (profile == RpcErrorProfile.DeviceEvents)
        {
            switch (rpcCode)
            {
                case -32001:
                    return $"{operation}: authentication failed (401): {ex.Message}";
                case -32003:
                    return $"{operation}: access denied (403): {ex.Message}";
                case -32004:
                    return $"{operation}: device not found (404): {ex.Message}";
            }
        }
        else if (profile == RpcErrorProfile.LocalGrant)
        {
            switch (rpcCode)
            {
                case -32030:
                    return $"{operation}: PAM re-authentication with PASSWORD is required (-32030): {ex.Message}";
                case -32004:
                    return $"{operation}: LocalGrant not found or expired (404): {ex.Message}";
                case -32010 or -32011 or -32012 or -32013 or -32014 or -32015 or -32016 or -32017:
                    var pam = DescribePam(ex);
                    return $"{operation}: {pam.Message} {pam.Hint}".Trim();
            }
        }

        return ex.RpcErrorKind switch
        {
            DaemonRpcErrorKind.Unauthorized => profile == RpcErrorProfile.Generic
                ? $"{operation}: Authorization error (401): {ex.Message}"
                : $"{operation}: authorization error (401): {ex.Message}",
            DaemonRpcErrorKind.Forbidden => profile == RpcErrorProfile.Generic
                ? $"{operation}: Access denied (403): {ex.Message}"
                : $"{operation}: access denied (403): {ex.Message}",
            DaemonRpcErrorKind.NotFound => profile == RpcErrorProfile.Generic
                ? $"{operation}: Device not found (404): {ex.Message}"
                : $"{operation}: not found (404): {ex.Message}",
            DaemonRpcErrorKind.InvalidParams => profile == RpcErrorProfile.Generic
                ? $"{operation}: Invalid request (invalid parameters): {ex.Message}"
                : $"{operation}: invalid request: {ex.Message}",
            DaemonRpcErrorKind.MethodNotFound => $"{operation}: Unsupported daemon method: {ex.Message}",
            DaemonRpcErrorKind.Unavailable => profile == RpcErrorProfile.Generic
                ? $"{operation}: Daemon error: {ex.Message}"
                : $"{operation}: daemon error: {ex.Message}",
            _ => profile == RpcErrorProfile.Generic
                ? $"{operation}: Daemon RPC error ({ex.RpcCode}): {ex.Message}"
                : $"{operation}: daemon RPC error ({ex.RpcCode}): {ex.Message}",
        };
    }

    private static bool TryDescribeDecisionPolicy(DaemonRpcException ex, out string message)
    {
        if (ex.RpcCode == -32003 || ex.RpcErrorKind == DaemonRpcErrorKind.Forbidden)
        {
            var lower = ex.Message.ToLowerInvariant();
            if (lower.Contains("single-device") || lower.Contains("single_device"))
            {
                message = $"Single-Device Mode rejected this decision (403): {ex.Message}";
                return true;
            }
            if (lower.Contains("two-person") || lower.Contains("two_person") || lower.Contains("second approver"))
            {
                message = $"Two-person approval rule rejected this decision (403): {ex.Message}";
                return true;
            }
            if (lower.Contains("routing") || lower.Contains("fallback") || lower.Contains("exclusive approval window"))
            {
                message = $"Approval routing/fallback denied (403): {ex.Message}";
                return true;
            }
            message = $"Approval is not permitted (403): {ex.Message}";
            return true;
        }
        if (ex.RpcCode == -32021 || ex.RpcErrorKind == DaemonRpcErrorKind.ApprovalConflict)
        {
            var lower = ex.Message.ToLowerInvariant();
            if (lower.Contains("single-device") || lower.Contains("single_device"))
            {
                message = $"Single-Device Mode rejected this decision (409): {ex.Message} List refreshed; review the latest revision and policy.";
                return true;
            }
            if (lower.Contains("two-person") || lower.Contains("two_person") || lower.Contains("second approver"))
            {
                message = $"Two-person approval rule rejected this decision (409): {ex.Message} List refreshed; review the latest revision and policy.";
                return true;
            }
            if (lower.Contains("routing") || lower.Contains("fallback") || lower.Contains("exclusive approval window"))
            {
                message = $"Approval routing/fallback denied (409): {ex.Message} List refreshed; review the latest revision and fallback window.";
                return true;
            }
            message = $"Approval conflict (409): {ex.Message} List refreshed; review the latest revision before retrying.";
            return true;
        }
        message = "";
        return false;
    }

    private static string TransportLabel(DaemonErrorKind kind) => kind switch
    {
        DaemonErrorKind.ConnectionFailed => "daemon unavailable",
        DaemonErrorKind.Timeout => "daemon timed out",
        DaemonErrorKind.Disconnected => "daemon disconnected",
        DaemonErrorKind.Protocol => "protocol error",
        DaemonErrorKind.Configuration => "configuration error",
        _ => "",
    };

    private enum RpcErrorProfile
    {
        Generic,
        DeviceEvents,
        Approval,
        LocalGrant,
        BreakGlass,
    }
}
