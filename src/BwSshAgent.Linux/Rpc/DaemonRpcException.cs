namespace BwSshAgent.Linux.Rpc;

public enum DaemonErrorKind
{
    Configuration,
    ConnectionFailed,
    Timeout,
    Disconnected,
    Protocol,
    Rpc,
}

public enum DaemonRpcErrorKind
{
    Unknown,
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    InternalError,
    Unavailable,
    Unauthorized,
    Forbidden,
    NotFound,
    AuthFailed,
    AuthCancelled,
    AuthTimeout,
    AuthRateLimited,
    AuthBackoff,
    AuthHelperUnavailable,
    AuthInvalidState,
    AuthError,
    ApprovalReauthRequired,
    ApprovalConflict,
    ApprovalTimeout,
    LocalGrantReauthRequired,
    BreakGlassReauthRequired,
    BreakGlassInvalidRequest,
    BreakGlassUnavailable,
    BreakGlassNoCache,
}

/// <summary>Sanitized client-side classification of a daemon RPC/protocol failure.</summary>
public sealed class DaemonRpcException : Exception
{
    public DaemonErrorKind Kind { get; }
    public int? RpcCode { get; }
    public DaemonRpcErrorKind? RpcErrorKind { get; }

    public DaemonRpcException(
        DaemonErrorKind kind,
        string message,
        int? rpcCode = null,
        DaemonRpcErrorKind? rpcErrorKind = null,
        Exception? innerException = null)
        : base(message, innerException)
    {
        Kind = kind;
        RpcCode = rpcCode;
        RpcErrorKind = rpcErrorKind;
    }
}
