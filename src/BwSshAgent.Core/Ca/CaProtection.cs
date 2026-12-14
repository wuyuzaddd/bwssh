using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// Protects the at-rest CA identity blob. Production uses DPAPI (CurrentUser); tests can inject a
/// deterministic protector so Core logic is testable without the DPAPI service.
/// </summary>
public interface ISecretProtector
{
    byte[] Protect(ReadOnlySpan<byte> plaintext);
    byte[] Unprotect(ReadOnlySpan<byte> ciphertext);
}

/// <summary>DPAPI CurrentUser protection with a CA-specific entropy value.</summary>
public sealed class DpapiSecretProtector : ISecretProtector
{
    private static readonly byte[] Entropy = "BwSshAgent.CaIdentity.v1"u8.ToArray();

    public byte[] Protect(ReadOnlySpan<byte> plaintext) =>
        ProtectedData.Protect(plaintext.ToArray(), Entropy, DataProtectionScope.CurrentUser);

    public byte[] Unprotect(ReadOnlySpan<byte> ciphertext) =>
        ProtectedData.Unprotect(ciphertext.ToArray(), Entropy, DataProtectionScope.CurrentUser);
}

/// <summary>
/// Owner-only handling for MDM secrets (enrollment tokens) and trusted-configuration validation for
/// manifest/targets/TLS bundle files. Tokens are hardened to the owning account on Windows and rejected
/// if group/other can read them on Unix; config files may be admin-owned but must not be writable by
/// untrusted principals or their parent directory. The final file must not be a link; on Unix trusted
/// system symlink ancestors are resolved and the real chain is validated, while Windows reparse-point
/// ancestors are rejected.
/// </summary>
public static class CaSecretFile
{
    private const int MaxSecretBytes = 1024 * 1024;

    public static byte[] ReadOwnerOnly(string path)
    {
        EnsureOwnerOnly(path);
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new CaConfigurationException($"MDM file '{path}' does not exist.");
        }
        if (info.Length > MaxSecretBytes)
        {
            throw new CaConfigurationException($"MDM file '{path}' is unexpectedly large.");
        }
        try
        {
            return File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException($"Cannot read MDM file '{path}'.", ex);
        }
    }

    public static string ReadOwnerOnlyText(string path) =>
        Encoding.UTF8.GetString(ReadOwnerOnly(path)).Trim();

    public static void EnsureOwnerOnly(string path)
    {
        if (!File.Exists(path))
        {
            throw new CaConfigurationException($"MDM file '{path}' does not exist.");
        }
        if (OperatingSystem.IsWindows())
        {
            HardenWindowsAcl(path);
            return;
        }
        var mode = File.GetUnixFileMode(path);
        const UnixFileMode forbidden = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if ((mode & forbidden) != 0)
        {
            throw new CaConfigurationException($"MDM file '{path}' must be owner-only (chmod 600).");
        }
    }

    /// <summary>
    /// Reads a configuration file (manifest, targets.json, TLS bundle) that MDM may place in an
    /// admin-owned location. The file is trusted only when neither it nor its parent directory can be
    /// written by an untrusted principal: on Windows the DACLs are checked for write access by Everyone,
    /// Authenticated Users, Users and Anonymous, and symlinks/reparse points are rejected; on Unix
    /// group/other write bits are rejected on both the file and its parent. Unlike
    /// <see cref="ReadOwnerOnly"/> this does not require the app user to own the file, so an
    /// admin-provisioned ProgramData deployment remains valid. An optional SHA-256 pin is enforced over
    /// the exact raw bytes read (no TOFU).
    /// </summary>
    public static byte[] ReadTrustedConfiguration(string path, string? expectedSha256Hex = null)
    {
        var fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath))
        {
            throw new CaConfigurationException($"MDM file '{fullPath}' does not exist.");
        }
        // The final file itself must not be a link. Ancestors may be system links (for example macOS
        // /var -> /private/var), so on Unix the path is resolved once and the real chain is validated.
        var trustPath = fullPath;
        var stickyAncestor = false;
        try
        {
            EnsureNotLink(fullPath);
            if (OperatingSystem.IsWindows())
            {
                EnsureParentNotWritableByUntrusted(fullPath);
            }
            else
            {
                trustPath = ResolveUnixRealPath(fullPath);
                stickyAncestor |= ValidateUnixAncestorChain(fullPath);
                stickyAncestor |= ValidateUnixAncestorChain(trustPath);
            }
            EnsureNotWritableByUntrusted(trustPath);
            if (!OperatingSystem.IsWindows() && stickyAncestor)
            {
                // A symlink planted in a sticky directory may resolve outside the lexical chain. The
                // owner rule must follow that resolved chain too, or an attacker-owned target
                // directory could replace the file even though the link itself is trusted.
                EnsureUnixResolvedAncestorsOwnerTrusted(trustPath);
                EnsureUnixTrustRootOwnerTrusted(trustPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       PlatformNotSupportedException or InvalidOperationException)
        {
            throw new CaConfigurationException(
                $"Cannot verify the trust of MDM file '{fullPath}'.", ex);
        }
        byte[] bytes;
        try
        {
            // Open exactly once: on Windows FileShare.Read blocks rename/replace while the ACL and
            // contents are validated through the same handle. On Unix this opens the resolved real
            // path so a validated symlink ancestor is not traversed again.
            using var stream = new FileStream(
                trustPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    VerifyNoBroadWriteAccess(stream.GetAccessControl(), trustPath, isDirectory: false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                               PlatformNotSupportedException or InvalidOperationException)
                {
                    throw new CaConfigurationException(
                        $"Cannot verify the Windows ACL for MDM file '{fullPath}'.", ex);
                }
            }
            if (stream.Length > MaxSecretBytes)
            {
                throw new CaConfigurationException($"MDM file '{fullPath}' is unexpectedly large.");
            }
            bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException($"Cannot read MDM file '{fullPath}'.", ex);
        }
        if (!string.IsNullOrEmpty(expectedSha256Hex))
        {
            if (!CaHex.IsSha256Hex(expectedSha256Hex))
            {
                throw new CaConfigurationException(
                    $"The pinned digest for MDM file '{fullPath}' must be 64 hex characters.");
            }
            if (!CaHex.FixedTimeEqualsHex(expectedSha256Hex, SHA256.HashData(bytes)))
            {
                throw new CaConfigurationException(
                    $"MDM file '{fullPath}' does not match the digest pinned in the manifest.");
            }
        }
        return bytes;
    }

    private static void EnsureNotWritableByUntrusted(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            VerifyNoBroadWriteAccess(new FileInfo(path));
            return;
        }
        var mode = File.GetUnixFileMode(path);
        const UnixFileMode forbidden = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
        if ((mode & forbidden) != 0)
        {
            throw new CaConfigurationException(
                $"MDM file '{path}' is writable by group/other (chmod 644 or stricter with no write bit).");
        }
    }

    /// <summary>
    /// Windows ancestor walk. A writable direct parent is not enough to detect a TOCTOU swap: an
    /// attacker who can replace any ancestor directory entry can redirect the path. Reparse points are
    /// rejected because Windows has no reliable way to tell an MDM-planted link from a user one here.
    /// Directories that only grant create-subdirectory/append-data (the documented ProgramData ACL)
    /// are accepted.
    /// </summary>
    private static void EnsureParentNotWritableByUntrusted(string path)
    {
        var directory = Directory.GetParent(path);
        while (directory != null)
        {
            if (directory.LinkTarget != null ||
                (directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new CaConfigurationException(
                    $"MDM file '{path}' is inside a symlink or reparse-point directory.");
            }
            VerifyNoBroadWriteAccess(directory, isDirectory: true);
            directory = directory.Parent;
        }
    }

    /// <summary>
    /// Unix ancestor walk. Legitimate system symlinks (macOS <c>/var</c> -> <c>/private/var</c>, the
    /// <c>/tmp</c> link) are allowed, but a group/other-writable directory is accepted only when it is
    /// sticky, and a sticky directory must be owned by root or the current user. Once the chain crosses
    /// a sticky boundary, every component below that boundary (intermediate directories and the trust
    /// root file) must also be owned by root or the current user: another account could otherwise
    /// replace an intermediate directory entry inside the sticky directory. Plain non-sticky chains
    /// only need the group/other write bits clear, so an admin/service-owned 0755 MDM directory is
    /// valid. Returns true when any ancestor carried the sticky bit.
    /// </summary>
    [UnsupportedOSPlatform("windows")]
    private static bool ValidateUnixAncestorChain(string path)
    {
        var chain = new List<(string Path, bool Sticky)>();
        var directory = Directory.GetParent(path);
        while (directory != null)
        {
            var name = directory.FullName;
            var mode = File.GetUnixFileMode(name);
            var sticky = (mode & UnixFileMode.StickyBit) != 0;
            const UnixFileMode write = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
            if (sticky)
            {
                // A sticky directory that is writable by group/other only protects entries whose owner
                // matches; a directory owned by an untrusted user could still be renamed/replaced.
                if (!IsUnixOwnerTrusted(name, followLinks: true))
                {
                    throw new CaConfigurationException(
                        $"A sticky ancestor directory of MDM file '{path}' is owned by an untrusted user.");
                }
            }
            else if ((mode & write) != 0)
            {
                throw new CaConfigurationException(
                    $"An ancestor directory of MDM file '{path}' is writable by group/other without the sticky bit.");
            }
            if (directory.LinkTarget != null && !IsUnixOwnerTrusted(name, followLinks: false))
            {
                throw new CaConfigurationException(
                    $"MDM file '{path}' is reached through a symlink owned by an untrusted user.");
            }
            chain.Add((name, sticky));
            directory = directory.Parent;
        }

        var lastSticky = chain.FindLastIndex(entry => entry.Sticky);
        if (lastSticky < 0)
        {
            return false;
        }
        // chain[0] is the direct parent, chain[lastSticky] the outermost sticky directory. Everything
        // at or below that boundary must be owner-trusted; an attacker-owned 0755 directory planted
        // inside /tmp can be renamed/replaced even though the sticky bit stops name squatting in /tmp.
        for (var i = 0; i <= lastSticky; i++)
        {
            if (!IsUnixOwnerTrusted(chain[i].Path, followLinks: true))
            {
                throw new CaConfigurationException(
                    $"An ancestor directory of MDM file '{path}' is below a sticky directory but is not owned by the current user or root.");
            }
        }
        return true;
    }

    /// <summary>
    /// A symlink inside a sticky directory can point at a directory outside the lexical ancestor chain.
    /// The resolved file's direct parent is the directory reached through that boundary, so its owner
    /// can replace the trust-root entry and must therefore be root or the current user. Ancestors above
    /// it were already validated for group/other write bits (and for sticky ownership) by
    /// <see cref="ValidateUnixAncestorChain"/>; a non-sticky admin/service-owned 0755 ancestor is a
    /// valid MDM deployment and is not a replacement risk here.
    /// </summary>
    [UnsupportedOSPlatform("windows")]
    private static void EnsureUnixResolvedAncestorsOwnerTrusted(string path)
    {
        var directory = Directory.GetParent(path);
        if (directory != null && !IsUnixOwnerTrusted(directory.FullName, followLinks: true))
        {
            throw new CaConfigurationException(
                $"MDM file '{path}' resolves to a directory below a sticky ancestor that is not owned by the current user or root.");
        }
    }

    /// <summary>
    /// A sticky ancestor means another account may have planted or replaced the trust-root file itself.
    /// It must therefore be owned by root or the current user even though it is not writable by
    /// group/other.
    /// </summary>
    [UnsupportedOSPlatform("windows")]
    private static void EnsureUnixTrustRootOwnerTrusted(string path)
    {
        if (!IsUnixOwnerTrusted(path, followLinks: true))
        {
            throw new CaConfigurationException(
                $"MDM file '{path}' is inside a sticky directory but is not owned by the current user or root.");
        }
    }

    [UnsupportedOSPlatform("windows")]
    private static string ResolveUnixRealPath(string path)
    {
        const int MaxPath = 8192;
        var buffer = Marshal.AllocHGlobal(MaxPath);
        try
        {
            if (UnixRealPath(path, buffer) == IntPtr.Zero)
            {
                throw new CaConfigurationException(
                    $"MDM file '{path}' could not be resolved to a real path.");
            }
            return Marshal.PtrToStringUTF8(buffer) ?? path;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool IsUnixOwnerTrusted(string path, bool followLinks)
    {
        if (!TryGetUnixOwner(path, followLinks, out var owner))
        {
            return false;
        }
        return owner == 0 || owner == UnixGetEuid();
    }

    /// <summary>
    /// Test seam: lets a test simulate an attacker-owned file/ancestor without requiring chown. A probe
    /// returns <c>false</c> for paths it does not care about so the real libc lookup still runs.
    /// </summary>
    internal static Func<string, bool, (bool Ok, uint Owner)>? UnixOwnerProbeForTest { get; set; }

    private static bool TryGetUnixOwner(string path, bool followLinks, out uint owner)
    {
        owner = 0;
        if (UnixOwnerProbeForTest is { } probe)
        {
            var (ok, probeOwner) = probe(path, followLinks);
            if (ok)
            {
                owner = probeOwner;
                return true;
            }
        }
        const int Size = 512;
        var buffer = Marshal.AllocHGlobal(Size);
        try
        {
            for (var offset = 0; offset < Size; offset += sizeof(long))
            {
                Marshal.WriteInt64(buffer, offset, 0);
            }
            var result = OperatingSystem.IsMacOS()
                ? followLinks ? UnixStatMac(path, buffer) : UnixLStatMac(path, buffer)
                : followLinks ? UnixStatLinux(path, buffer) : UnixLStatLinux(path, buffer);
            if (result != 0)
            {
                return false;
            }
            var uidOffset = UnixUidOffset(
                OperatingSystem.IsMacOS(), OperatingSystem.IsLinux(),
                RuntimeInformation.ProcessArchitecture);
            owner = (uint)Marshal.ReadInt32(buffer, uidOffset);
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>
    /// Verified offsets of <c>st_uid</c> in the libc <c>struct stat</c>. Unsupported OS/architectures
    /// fail closed instead of reading a random field and mis-trusting an owner.
    /// </summary>
    internal static int UnixUidOffset(bool isMacOs, bool isLinux, Architecture architecture)
    {
        if (isMacOs)
        {
            // Verified for both x86_64 and arm64 macOS.
            return 16;
        }
        if (!isLinux)
        {
            throw new CaConfigurationException(
                "Unix file ownership cannot be verified on this operating system.");
        }
        return architecture switch
        {
            Architecture.X64 => 28,
            Architecture.Arm64 => 24,
            // Documented 32-bit Linux fallback: i386 struct stat (no LFS) puts st_uid at 20.
            Architecture.X86 => 20,
            _ => throw new CaConfigurationException(
                $"Unix file ownership cannot be verified on architecture '{architecture}'."),
        };
    }

    [DllImport("libc", EntryPoint = "realpath", SetLastError = true)]
    private static extern IntPtr UnixRealPath(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, IntPtr resolved);

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint UnixGetEuid();

    [DllImport("libc", EntryPoint = "stat", SetLastError = true)]
    private static extern int UnixStatLinux(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, IntPtr buffer);

    [DllImport("libc", EntryPoint = "lstat", SetLastError = true)]
    private static extern int UnixLStatLinux(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, IntPtr buffer);

    [DllImport("libc", EntryPoint = "stat$INODE64", SetLastError = true)]
    private static extern int UnixStatMac(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, IntPtr buffer);

    [DllImport("libc", EntryPoint = "lstat$INODE64", SetLastError = true)]
    private static extern int UnixLStatMac(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, IntPtr buffer);

    private static void EnsureNotLink(string path)
    {
        var info = new FileInfo(path);
        if (info.LinkTarget != null ||
            (OperatingSystem.IsWindows() && (info.Attributes & FileAttributes.ReparsePoint) != 0))
        {
            throw new CaConfigurationException($"MDM file '{path}' must not be a symlink or reparse point.");
        }
    }

    private static void VerifyNoBroadWriteAccess(FileInfo info)
    {
        try
        {
            VerifyNoBroadWriteAccess(info.GetAccessControl(), info.FullName, isDirectory: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       PlatformNotSupportedException or InvalidOperationException)
        {
            throw new CaConfigurationException(
                $"Cannot verify the Windows ACL for MDM file '{info.FullName}'.", ex);
        }
    }

    private static void VerifyNoBroadWriteAccess(DirectoryInfo info, bool isDirectory)
    {
        try
        {
            VerifyNoBroadWriteAccess(info.GetAccessControl(), info.FullName, isDirectory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       PlatformNotSupportedException or InvalidOperationException)
        {
            throw new CaConfigurationException(
                $"Cannot verify the Windows ACL for MDM directory '{info.FullName}'.", ex);
        }
    }

    private static void VerifyNoBroadWriteAccess(
        FileSystemSecurity security, string fullName, bool isDirectory)
    {
        // A directory entry can be replaced by deleting/renaming it (Delete,
        // DeleteSubdirectoriesAndFiles), rewriting its DACL/owner, or granting an all-in-one right
        // that includes those. CreateFiles/WriteData and CreateDirectories/AppendData only add
        // entries inside the directory; they cannot delete or rename the directory itself, and the
        // file's own DACL is checked separately. Windows grants Users CreateFiles on C:\Users and
        // CreateDirectories on C:\ProgramData by design, so both are accepted for ancestors.
        // Inherit-only ACEs do not apply to this object and cannot replace it.
        //
        // The mask must contain only primitive rights: OR-ing the composite Modify/FullControl
        // values would re-add WriteData/AppendData (and read bits) to the mask and misclassify a
        // CreateFiles-only ACE. Modify and FullControl are still rejected because they include
        // Delete, ChangePermissions and TakeOwnership.
        const FileSystemRights dangerousDirectoryRights =
            FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        const FileSystemRights dangerousFileRights =
            FileSystemRights.WriteData | FileSystemRights.AppendData |
            FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.Delete | FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership;
        var writeRights = isDirectory ? dangerousDirectoryRights : dangerousFileRights;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(
                     includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow ||
                rule.IdentityReference is not SecurityIdentifier sid ||
                (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0 ||
                (rule.FileSystemRights & writeRights) == 0)
            {
                continue;
            }
            if (sid.IsWellKnown(WellKnownSidType.WorldSid) ||
                sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
                sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) ||
                sid.IsWellKnown(WellKnownSidType.AnonymousSid))
            {
                throw new CaConfigurationException(
                    $"MDM path '{fullName}' is writable by an untrusted Windows group " +
                    $"(SID {sid}, rights {rule.FileSystemRights & writeRights}).");
            }
        }
    }

    public static void DeleteOwnerOnly(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return;
        }
        try
        {
            if (File.Exists(path))
            {
                if (OperatingSystem.IsWindows() &&
                    (File.GetAttributes(path) & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(path, FileAttributes.Normal);
                }
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The token is single-use even if the file cannot be removed; do not log its content.
            Log.Warn($"CA enrollment token file could not be removed: {ex.GetType().Name}.");
        }
    }

    private static void HardenWindowsAcl(string path)
    {
        try
        {
            var info = new FileInfo(path);
            var security = info.GetAccessControl();
            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner == null)
            {
                throw new CaConfigurationException($"MDM file '{path}' has no resolvable owner.");
            }

            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(
                         includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier)))
            {
                security.RemoveAccessRule(rule);
            }
            security.AddAccessRule(new FileSystemAccessRule(
                owner, FileSystemRights.FullControl, AccessControlType.Allow));
            info.SetAccessControl(security);
            VerifyWindowsAcl(info, owner);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            throw new CaConfigurationException($"Cannot restrict MDM file '{path}' to the owner.", ex);
        }
    }

    private static void VerifyWindowsAcl(FileInfo info, SecurityIdentifier owner)
    {
        var security = info.GetAccessControl();
        foreach (FileSystemAccessRule rule in security.GetAccessRules(
                     includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow ||
                rule.IdentityReference is not SecurityIdentifier sid ||
                sid == owner)
            {
                continue;
            }
            if (sid.IsWellKnown(WellKnownSidType.WorldSid) ||
                sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
                sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) ||
                sid.IsWellKnown(WellKnownSidType.AnonymousSid))
            {
                throw new CaConfigurationException(
                    $"MDM file '{info.FullName}' is readable by a broad Windows group.");
            }
        }
    }
}

/// <summary>One-time enrollment token handed out by MDM/CMDB.</summary>
public sealed class CaEnrollmentToken
{
    internal CaEnrollmentToken(string value, string? subjectUuid, string? sourceFile)
    {
        Value = value;
        SubjectUuid = subjectUuid;
        SourceFile = sourceFile;
    }

    public string Value { get; private set; }

    /// <summary>Optional MDM claim, when the token descriptor carries it. The CA still validates it.</summary>
    public string? SubjectUuid { get; }

    internal string? SourceFile { get; }

    public void Clear()
    {
        Value = "";
        CaSecretFile.DeleteOwnerOnly(SourceFile);
    }
}

/// <summary>
/// Reads the enrollment token from a 0600 file or an environment variable exactly once and clears it.
/// The token value is never written to logs, exceptions or persisted settings.
/// </summary>
public sealed class CaEnrollmentTokenSource
{
    private readonly string? _file;
    private readonly string? _environment;
    private int _consumed;

    private CaEnrollmentTokenSource(string? file, string? environment)
    {
        _file = file;
        _environment = environment;
    }

    public static CaEnrollmentTokenSource FromFile(string path) => new(path, null);

    public static CaEnrollmentTokenSource FromEnvironment(string name) => new(null, name);

    public CaEnrollmentToken Consume()
    {
        if (Interlocked.Exchange(ref _consumed, 1) != 0)
        {
            throw new CaConfigurationException("The one-time enrollment token has already been consumed.");
        }

        string? raw = null;
        if (_file != null)
        {
            // Detect the UTF-16 BOM before treating the contents as an opaque token. PowerShell 5.1
            // writes `Set-Content -Encoding Unicode` as UTF-16LE with FF FE; decoding it as UTF-8 used
            // to produce replacement characters, fall through to the opaque branch, and delete the
            // one-time token file even though the descriptor was never consumed.
            raw = DecodeTokenFile(CaSecretFile.ReadOwnerOnly(_file), _file);
        }
        else if (_environment != null)
        {
            raw = Environment.GetEnvironmentVariable(_environment);
        }
        // A PowerShell-written descriptor may start with U+FEFF, which is not whitespace and would
        // otherwise fall through to the opaque branch and consume the one-time token incorrectly.
        raw = raw == null ? null : CaJson.StripBom(raw);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new CaConfigurationException("No CA enrollment token is available.");
        }

        string token;
        string? subject = null;
        if (raw.TrimStart().StartsWith('{'))
        {
            CaTokenDescriptor? descriptor;
            try
            {
                descriptor = JsonSerializer.Deserialize<CaTokenDescriptor>(raw, CaJson.Options);
            }
            catch (JsonException ex)
            {
                throw new CaConfigurationException("Enrollment token descriptor is not valid JSON.", ex);
            }
            if (descriptor == null || string.IsNullOrWhiteSpace(descriptor.Token) ||
                !IsValidTokenLength(descriptor.Token))
            {
                throw new CaConfigurationException("Enrollment token descriptor has no usable token.");
            }
            if (descriptor.ExpiresAt is { } expiresAt && expiresAt <= DateTimeOffset.UtcNow)
            {
                throw new CaConfigurationException("The enrollment token descriptor has expired.");
            }
            token = descriptor.Token;
            subject = descriptor.SubjectUuid;
        }
        else
        {
            token = raw.Trim();
        }
        if (!IsPrintableToken(token))
        {
            throw new CaConfigurationException("Enrollment token format is invalid.");
        }

        // The token is single-use: remove the local copy as soon as it has been read.
        CaSecretFile.DeleteOwnerOnly(_file);
        if (_environment != null)
        {
            Environment.SetEnvironmentVariable(_environment, null);
        }
        return new CaEnrollmentToken(token, subject, _file);
    }

    /// <summary>
    /// An opaque enrollment token is 32-8192 printable ASCII visible characters. The token is sent
    /// verbatim in the HTTP <c>Authorization</c> header, which cannot carry arbitrary Unicode, so a
    /// non-ASCII token is rejected instead of being accepted locally and failing at send time. The
    /// length is counted in Unicode code points, not UTF-16 code units. A corrupt/binary file decoded
    /// as UTF-8 or UTF-16 (which produces U+FFFD) therefore still fails closed instead of being
    /// trimmed, consumed and deleted as if it were a token.
    /// </summary>
    internal static bool IsPrintableToken(string token) => CaTokenRules.IsPrintable(token);

    /// <summary>Length check shared with the bearer-header rule; counts code points.</summary>
    internal static bool IsValidTokenLength(string token) => CaTokenRules.IsValidTokenLength(token);

    /// <summary>
    /// Decodes a token file as UTF-8, or as UTF-16LE/BE when it starts with the corresponding BOM.
    /// Malformed UTF-16 fails closed before the one-time token file is removed.
    /// </summary>
    private static string DecodeTokenFile(byte[] bytes, string path)
    {
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            if ((bytes.Length - 2) % 2 != 0)
            {
                throw new CaConfigurationException(
                    $"Enrollment token file '{path}' contains a truncated UTF-16LE descriptor.");
            }
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            if ((bytes.Length - 2) % 2 != 0)
            {
                throw new CaConfigurationException(
                    $"Enrollment token file '{path}' contains a truncated UTF-16BE descriptor.");
            }
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        }
        return Encoding.UTF8.GetString(bytes);
    }

    private sealed class CaTokenDescriptor
    {
        [JsonPropertyName("token")]
        public string? Token { get; init; }

        [JsonPropertyName("subject_uuid")]
        public string? SubjectUuid { get; init; }

        [JsonPropertyName("expires_at")]
        public DateTimeOffset? ExpiresAt { get; init; }
    }
}

/// <summary>
/// Token rules shared by enrollment and the CA client. Bearer tokens must be printable ASCII so
/// every accepted value can actually be transmitted in the HTTP header.
/// </summary>
internal static class CaTokenRules
{
    internal const int MinLength = 32;
    internal const int MaxLength = 8192;

    /// <summary>Counts Unicode code points (not UTF-16 code units or text elements), so an astral character counts once.</summary>
    internal static int Length(string token) => token.EnumerateRunes().Count();

    internal static bool IsValidTokenLength(string token)
    {
        var length = Length(token);
        return length is >= MinLength and <= MaxLength;
    }

    /// <summary>Visible printable ASCII only (0x21-0x7E), the subset an HTTP header can carry verbatim.</summary>
    internal static bool IsBearerSafe(string token) =>
        !string.IsNullOrEmpty(token) && token.All(c => c > 0x20 && c < 0x7f);

    internal static bool IsPrintable(string token) =>
        !string.IsNullOrEmpty(token) && IsValidTokenLength(token) && IsBearerSafe(token);
}
