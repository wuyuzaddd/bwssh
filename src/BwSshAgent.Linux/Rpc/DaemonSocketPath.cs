using System.Runtime.InteropServices;

namespace BwSshAgent.Linux.Rpc;

/// <summary>Thrown when the per-OS-user daemon socket path cannot be resolved safely.</summary>
public sealed class DaemonConfigurationException : Exception
{
    public DaemonConfigurationException(string message) : base(message)
    {
    }
}

internal enum UnixStatStatus
{
    Ok,
    NotFound,
    Error,
    Unsupported,
}

internal readonly record struct UnixStatInfo(
    UnixStatStatus Status,
    bool IsSymlink = false,
    bool IsDirectory = false,
    UnixFileMode Mode = default,
    uint Uid = 0,
    int Errno = 0)
{
    public static UnixStatInfo Ok(bool isSymlink, bool isDirectory, UnixFileMode mode, uint uid) =>
        new(UnixStatStatus.Ok, isSymlink, isDirectory, mode, uid);

    public static UnixStatInfo NotFound => new(UnixStatStatus.NotFound);

    public static UnixStatInfo Unsupported => new(UnixStatStatus.Unsupported);

    public static UnixStatInfo Error(int errno) => new(UnixStatStatus.Error, Errno: errno);
}

/// <summary>
/// Resolves the ssh-ca daemon Unix socket path using the same canonical XDG
/// rules as the ssh-ca-linux daemon: env values are trimmed, HOME is required
/// and must be an absolute non-root path, optional XDG_CONFIG_HOME /
/// XDG_STATE_HOME / XDG_RUNTIME_DIR values fall back when unset/empty and when
/// non-empty must be absolute non-root paths, symlinks on the runtime-base
/// path are rejected, and the nearest existing ancestor must not be
/// world-writable. A private 0700 directory beneath /tmp is allowed. Without
/// XDG_RUNTIME_DIR the path falls back to $XDG_STATE_HOME/ssh-ca/run/daemon.sock
/// (or $HOME/.local/state/ssh-ca/run/daemon.sock).
/// </summary>
public static class DaemonSocketPath
{
    public const string SocketName = "daemon.sock";

    public static string Resolve(Func<string, string?> getEnvironmentVariable, string? overridePath = null) =>
        ResolveWithSyscalls(
            getEnvironmentVariable,
            overridePath,
            StatxOwnerProbe,
            LstatProbe);

    internal static string ResolveWithSyscalls(
        Func<string, string?> getEnvironmentVariable,
        string? overridePath,
        Func<string, UnixStatInfo> statxOwnerProbe,
        Func<string, UnixStatInfo> lstatProbe)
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

        // Validate HOME and the optional XDG homes unconditionally before the
        // runtime branch so a valid XDG_RUNTIME_DIR can never mask bad env.
        var home = TrimEnv(getEnvironmentVariable("HOME"));
        if (home.Length == 0)
        {
            throw new DaemonConfigurationException("HOME must be an absolute non-root path");
        }
        ValidateAbsoluteNonRoot("HOME", home);
        var cleanHome = Path.GetFullPath(home);

        var configHome = TrimEnv(getEnvironmentVariable("XDG_CONFIG_HOME"));
        if (configHome.Length > 0)
        {
            ValidateAbsoluteNonRoot("XDG_CONFIG_HOME", configHome);
        }

        var stateHome = TrimEnv(getEnvironmentVariable("XDG_STATE_HOME"));
        if (stateHome.Length > 0)
        {
            ValidateAbsoluteNonRoot("XDG_STATE_HOME", stateHome);
        }
        else
        {
            stateHome = Path.Combine(cleanHome, ".local", "state");
        }

        var runtimeDir = TrimEnv(getEnvironmentVariable("XDG_RUNTIME_DIR"));
        if (runtimeDir.Length > 0)
        {
            ValidateAbsoluteNonRoot("XDG_RUNTIME_DIR", runtimeDir);
            var cleanRuntime = Path.GetFullPath(runtimeDir);
            ValidateRuntimeBase(cleanRuntime, statxOwnerProbe, lstatProbe);
            return Path.Combine(cleanRuntime, "ssh-ca", SocketName);
        }

        return Path.Combine(Path.GetFullPath(stateHome), "ssh-ca", "run", SocketName);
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

    private static void ValidateRuntimeBase(
        string cleanRuntime,
        Func<string, UnixStatInfo> statxOwnerProbe,
        Func<string, UnixStatInfo> lstatProbe)
    {
        if (cleanRuntime == "/" || cleanRuntime.Length == 0)
        {
            throw new DaemonConfigurationException("XDG_RUNTIME_DIR must be an absolute non-root path");
        }

        string? nearestExisting = null;
        UnixStatInfo nearestInfo = default;
        var current = Path.GetPathRoot(cleanRuntime)!;
        var remainder = cleanRuntime[current.Length..];
        foreach (var segment in remainder.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, segment);
            var info = lstatProbe(current);
            if (info.Status == UnixStatStatus.NotFound)
            {
                break;
            }
            if (info.Status != UnixStatStatus.Ok)
            {
                throw new DaemonConfigurationException(
                    $"cannot inspect XDG_RUNTIME_DIR component: {current}");
            }
            if (info.IsSymlink)
            {
                throw new DaemonConfigurationException(
                    $"XDG_RUNTIME_DIR must not traverse a symlink: {current}");
            }
            if (!info.IsDirectory)
            {
                throw new DaemonConfigurationException(
                    $"XDG_RUNTIME_DIR must be a directory path: {current}");
            }
            nearestExisting = current;
            nearestInfo = info;
        }

        if (nearestExisting is null)
        {
            return;
        }
        if (nearestExisting == cleanRuntime && TryGetOwnerUid(cleanRuntime, statxOwnerProbe, lstatProbe, out var ownerUid))
        {
            var expectedUid = GetEffectiveUid();
            if (ownerUid != expectedUid)
            {
                throw new DaemonConfigurationException(
                    $"XDG_RUNTIME_DIR {cleanRuntime} is owned by uid {ownerUid}, expected {expectedUid}");
            }
        }
        if ((nearestInfo.Mode & UnixFileMode.OtherWrite) != 0)
        {
            throw new DaemonConfigurationException(
                $"XDG_RUNTIME_DIR nearest existing ancestor {nearestExisting} must not be world-writable");
        }
    }

    private const int AtFdCwd = -100;
    private const int AtSymlinkNoFollow = 0x100;
    private const uint StatxUid = 0x8;
    private const int StatxUidOffset = 20;
    private const int Enosys = 38;
    private const int Enoent = 2;
    private const int Enotdir = 20;

    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int Statx(int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string pathname, int flags, uint mask, IntPtr statxbuf);

    [DllImport("libc", EntryPoint = "lstat", SetLastError = true)]
    private static extern int Lstat([MarshalAs(UnmanagedType.LPUTF8Str)] string pathname, IntPtr statbuf);

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint GetEffectiveUid();

    internal static uint CurrentEffectiveUid() => GetEffectiveUid();

    private static UnixStatInfo StatxOwnerProbe(string path)
    {
        var buffer = Marshal.AllocHGlobal(256);
        try
        {
            var result = Statx(AtFdCwd, path, AtSymlinkNoFollow, StatxUid, buffer);
            if (result != 0)
            {
                var errno = Marshal.GetLastPInvokeError();
                if (errno == Enosys)
                {
                    return UnixStatInfo.Unsupported;
                }
                if (errno == Enoent)
                {
                    return UnixStatInfo.NotFound;
                }
                return UnixStatInfo.Error(errno);
            }
            var uid = unchecked((uint)Marshal.ReadInt32(buffer, StatxUidOffset));
            return UnixStatInfo.Ok(isSymlink: false, isDirectory: true, mode: default, uid);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    internal static UnixStatInfo LstatProbe(string path)
    {
        var buffer = Marshal.AllocHGlobal(256);
        try
        {
            var result = Lstat(path, buffer);
            if (result != 0)
            {
                var errno = Marshal.GetLastPInvokeError();
                if (errno is Enoent or Enotdir)
                {
                    return UnixStatInfo.NotFound;
                }
                return UnixStatInfo.Error(errno);
            }
            var (modeOffset, uidOffset) = LstatFieldOffsets();
            var modeRaw = unchecked((uint)Marshal.ReadInt32(buffer, modeOffset));
            var uid = unchecked((uint)Marshal.ReadInt32(buffer, uidOffset));
            var fileType = modeRaw & 0xF000;
            var isSymlink = fileType == 0xA000;
            var isDirectory = fileType == 0x4000;
            var mode = (UnixFileMode)(modeRaw & 0xFFF);
            return UnixStatInfo.Ok(isSymlink, isDirectory, mode, uid);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static (int ModeOffset, int UidOffset) LstatFieldOffsets() =>
        RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => (24, 28),
            Architecture.Arm64 => (16, 24),
            var architecture => throw new DaemonConfigurationException(
                $"cannot inspect XDG_RUNTIME_DIR owner on unsupported architecture: {architecture}"),
        };

    private static bool TryGetOwnerUid(
        string path,
        Func<string, UnixStatInfo> statxOwnerProbe,
        Func<string, UnixStatInfo> lstatProbe,
        out uint uid)
    {
        uid = 0;
        var probe = statxOwnerProbe(path);
        switch (probe.Status)
        {
            case UnixStatStatus.Ok:
                uid = probe.Uid;
                return true;
            case UnixStatStatus.NotFound:
                return false;
            case UnixStatStatus.Unsupported:
                var fallback = lstatProbe(path);
                if (fallback.Status == UnixStatStatus.Ok)
                {
                    uid = fallback.Uid;
                    return true;
                }
                if (fallback.Status == UnixStatStatus.NotFound)
                {
                    return false;
                }
                throw new DaemonConfigurationException($"cannot inspect XDG_RUNTIME_DIR owner: {path}");
            default:
                throw new DaemonConfigurationException($"cannot inspect XDG_RUNTIME_DIR owner: {path}");
        }
    }
}
