using System.Runtime.InteropServices;

namespace BwSshAgent.Linux.Rpc;

/// <summary>Thrown when the per-OS-user daemon socket path cannot be resolved safely.</summary>
public sealed class DaemonConfigurationException : Exception
{
    public DaemonConfigurationException(string message) : base(message)
    {
    }
}

/// <summary>
/// Resolves the ssh-ca daemon Unix socket path using the same canonical XDG
/// rules as the ssh-ca-linux daemon: env values are trimmed, non-empty values
/// must be absolute non-root paths, symlinks on the runtime-base path are
/// rejected, and the nearest existing ancestor must not be world-writable.
/// A private 0700 directory beneath /tmp is allowed. Without XDG_RUNTIME_DIR
/// the path falls back to $XDG_STATE_HOME/ssh-ca/run/daemon.sock (or
/// $HOME/.local/state/ssh-ca/run/daemon.sock).
/// </summary>
public static class DaemonSocketPath
{
    public const string SocketName = "daemon.sock";

    public static string Resolve(Func<string, string?> getEnvironmentVariable, string? overridePath = null)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            var trimmedOverride = overridePath.Trim();
            if (!Path.IsPathRooted(trimmedOverride) || IsRoot(trimmedOverride))
            {
                throw new DaemonConfigurationException("daemon socket override must be an absolute non-root path");
            }
            return trimmedOverride;
        }

        var runtimeDir = TrimEnv(getEnvironmentVariable("XDG_RUNTIME_DIR"));
        if (runtimeDir.Length > 0)
        {
            ValidateAbsoluteNonRoot("XDG_RUNTIME_DIR", runtimeDir);
            var cleanRuntime = Path.GetFullPath(runtimeDir);
            ValidateRuntimeBase(cleanRuntime);
            return Path.Combine(cleanRuntime, "ssh-ca", SocketName);
        }

        var stateHome = TrimEnv(getEnvironmentVariable("XDG_STATE_HOME"));
        if (stateHome.Length > 0)
        {
            ValidateAbsoluteNonRoot("XDG_STATE_HOME", stateHome);
            return Path.Combine(Path.GetFullPath(stateHome), "ssh-ca", "run", SocketName);
        }

        var home = TrimEnv(getEnvironmentVariable("HOME"));
        if (home.Length == 0)
        {
            home = TrimEnv(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        }
        if (home.Length == 0 || !Path.IsPathRooted(home) || IsRoot(home))
        {
            throw new DaemonConfigurationException("cannot resolve HOME for the ssh-ca daemon socket");
        }
        return Path.Combine(Path.GetFullPath(home), ".local", "state", "ssh-ca", "run", SocketName);
    }

    private static string TrimEnv(string? value) => value?.Trim() ?? "";

    private static bool IsRoot(string path)
    {
        var full = Path.GetFullPath(path);
        return full == Path.GetPathRoot(full);
    }

    private static void ValidateAbsoluteNonRoot(string name, string value)
    {
        if (!Path.IsPathRooted(value) || IsRoot(value))
        {
            throw new DaemonConfigurationException($"{name} must be an absolute non-root path");
        }
    }

    private static void ValidateRuntimeBase(string cleanRuntime)
    {
        if (cleanRuntime == "/" || cleanRuntime.Length == 0)
        {
            throw new DaemonConfigurationException("XDG_RUNTIME_DIR must be an absolute non-root path");
        }

        string? nearestExisting = null;
        var current = Path.GetPathRoot(cleanRuntime)!;
        var remainder = cleanRuntime[current.Length..];
        foreach (var segment in remainder.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, segment);
            if (!TryLstat(current, out var isSymlink, out var isDirectory, out var mode))
            {
                break;
            }
            if (isSymlink)
            {
                throw new DaemonConfigurationException(
                    $"XDG_RUNTIME_DIR must not traverse a symlink: {current}");
            }
            if (!isDirectory)
            {
                throw new DaemonConfigurationException(
                    $"XDG_RUNTIME_DIR must be a directory path: {current}");
            }
            nearestExisting = current;
        }

        if (nearestExisting is null)
        {
            return;
        }
        if (nearestExisting == cleanRuntime && TryGetOwnerUid(cleanRuntime, out var ownerUid))
        {
            var expectedUid = GetEffectiveUid();
            if (ownerUid != expectedUid)
            {
                throw new DaemonConfigurationException(
                    $"XDG_RUNTIME_DIR {cleanRuntime} is owned by uid {ownerUid}, expected {expectedUid}");
            }
        }
        if ((modeOfNearest(nearestExisting) & UnixFileMode.OtherWrite) != 0)
        {
            throw new DaemonConfigurationException(
                $"XDG_RUNTIME_DIR nearest existing ancestor {nearestExisting} must not be world-writable");
        }

        UnixFileMode modeOfNearest(string path)
        {
            try
            {
                return File.GetUnixFileMode(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return 0;
            }
        }
    }

    private const int AtFdCwd = -100;
    private const int AtSymlinkNoFollow = 0x100;
    private const uint StatxUid = 0x8;
    private const int StatxUidOffset = 20;
    private const int Enosys = 38;

    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int Statx(int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string pathname, int flags, uint mask, IntPtr statxbuf);

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint GetEffectiveUid();

    private static bool TryGetOwnerUid(string path, out uint uid)
    {
        uid = 0;
        var buffer = Marshal.AllocHGlobal(256);
        try
        {
            var result = Statx(AtFdCwd, path, AtSymlinkNoFollow, StatxUid, buffer);
            if (result != 0)
            {
                var errno = Marshal.GetLastPInvokeError();
                if (errno == Enosys)
                {
                    return false;
                }
                throw new DaemonConfigurationException($"cannot inspect XDG_RUNTIME_DIR owner: {path}");
            }
            uid = unchecked((uint)Marshal.ReadInt32(buffer, StatxUidOffset));
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool TryLstat(string path, out bool isSymlink, out bool isDirectory, out UnixFileMode mode)
    {
        isSymlink = false;
        isDirectory = false;
        mode = 0;
        try
        {
            var attributes = File.GetAttributes(path);
            isSymlink = (attributes & FileAttributes.ReparsePoint) != 0;
            isDirectory = (attributes & FileAttributes.Directory) != 0;
            mode = File.GetUnixFileMode(path);
            return true;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            // Cannot inspect the path safely; treat it as unsafe.
            throw new DaemonConfigurationException($"cannot inspect XDG_RUNTIME_DIR component: {path}");
        }
    }
}
