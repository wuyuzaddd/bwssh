namespace BwSshAgent.Linux.Rpc;

/// <summary>
/// Connection settings for the ssh-ca daemon. Only the socket path and local
/// timeouts are stored; the GUI never reads or stores credentials or tokens.
/// </summary>
public sealed record DaemonClientOptions(
    string SocketPath,
    TimeSpan ConnectTimeout,
    TimeSpan RequestTimeout,
    string? ConfigurationError = null)
{
    public static DaemonClientOptions FromCommandLine(string[] args)
    {
        string? socketOverride = null;
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg == "--socket")
            {
                if (i + 1 >= args.Length)
                {
                    throw new DaemonConfigurationException("--socket requires a path");
                }
                socketOverride = args[++i];
            }
            else if (arg.StartsWith("--socket=", StringComparison.Ordinal))
            {
                socketOverride = arg["--socket=".Length..];
            }
        }

        var socketPath = DaemonSocketPath.Resolve(Environment.GetEnvironmentVariable, socketOverride);
        return new DaemonClientOptions(
            socketPath,
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(10));
    }

    public static DaemonClientOptions FromCommandLineSafe(string[] args)
    {
        try
        {
            return FromCommandLine(args);
        }
        catch (DaemonConfigurationException ex)
        {
            return new DaemonClientOptions("", TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(10), ex.Message);
        }
    }
}
