namespace BwSshAgent.Linux.Rpc;

/// <summary>Thrown when the per-OS-user daemon socket path cannot be resolved safely.</summary>
public sealed class DaemonConfigurationException : Exception
{
    public DaemonConfigurationException(string message) : base(message)
    {
    }
}

/// <summary>
/// Resolves the ssh-ca daemon Unix socket path using the same XDG rules as the
/// daemon: $XDG_RUNTIME_DIR/ssh-ca/daemon.sock, falling back to
/// $XDG_STATE_HOME/ssh-ca/run/daemon.sock (or ~/.local/state/ssh-ca/run).
/// </summary>
public static class DaemonSocketPath
{
    public const string SocketName = "daemon.sock";

    public static string Resolve(Func<string, string?> getEnvironmentVariable, string? overridePath = null)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            if (!Path.IsPathRooted(overridePath))
            {
                throw new DaemonConfigurationException("daemon socket override must be an absolute path");
            }
            return overridePath;
        }

        var runtimeDir = getEnvironmentVariable("XDG_RUNTIME_DIR");
        if (!string.IsNullOrWhiteSpace(runtimeDir))
        {
            if (!Path.IsPathRooted(runtimeDir) || IsUnsafeRuntimeDir(runtimeDir))
            {
                throw new DaemonConfigurationException(
                    "XDG_RUNTIME_DIR must be an absolute, non-world-writable path outside /tmp");
            }
            return Path.Combine(runtimeDir, "ssh-ca", SocketName);
        }

        var stateHome = getEnvironmentVariable("XDG_STATE_HOME");
        if (!string.IsNullOrWhiteSpace(stateHome))
        {
            if (!Path.IsPathRooted(stateHome))
            {
                throw new DaemonConfigurationException("XDG_STATE_HOME must be an absolute path");
            }
            return Path.Combine(stateHome, "ssh-ca", "run", SocketName);
        }

        var home = getEnvironmentVariable("HOME");
        if (string.IsNullOrWhiteSpace(home))
        {
            home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }
        if (string.IsNullOrWhiteSpace(home) || !Path.IsPathRooted(home))
        {
            throw new DaemonConfigurationException("cannot resolve HOME for the ssh-ca daemon socket");
        }
        return Path.Combine(home, ".local", "state", "ssh-ca", "run", SocketName);
    }

    private static bool IsUnsafeRuntimeDir(string path)
    {
        var full = Path.GetFullPath(path).TrimEnd('/');
        if (full.Length == 0)
        {
            return true;
        }
        return full == "/tmp" || full.StartsWith("/tmp/", StringComparison.Ordinal);
    }
}
