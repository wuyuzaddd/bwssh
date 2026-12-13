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
/// Owner-only (0600-equivalent) handling for MDM files that carry secrets or trust anchors.
/// On Windows the ACL is hardened to the owning account before the file is read; on Unix the mode is
/// validated and any group/other access is rejected.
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
    /// Reads a configuration file (manifest, targets.json) that MDM may place in an admin-owned location.
    /// The file is trusted only when no untrusted principal can write it: on Windows the DACL is checked
    /// for write access by Everyone, Authenticated Users, Users and Anonymous; on Unix group/other write
    /// bits are rejected. Unlike <see cref="ReadOwnerOnly"/> this does not require the app user to own the
    /// file, so an admin-provisioned ProgramData file remains valid. An optional SHA-256 pin is enforced
    /// over the exact bytes read (no TOFU).
    /// </summary>
    public static byte[] ReadTrustedConfiguration(string path, string? expectedSha256Hex = null)
    {
        if (!File.Exists(path))
        {
            throw new CaConfigurationException($"MDM file '{path}' does not exist.");
        }
        EnsureNotWritableByUntrusted(path);
        var info = new FileInfo(path);
        if (info.Length > MaxSecretBytes)
        {
            throw new CaConfigurationException($"MDM file '{path}' is unexpectedly large.");
        }
        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException($"Cannot read MDM file '{path}'.", ex);
        }
        if (!string.IsNullOrEmpty(expectedSha256Hex))
        {
            if (!CaHex.IsSha256Hex(expectedSha256Hex))
            {
                throw new CaConfigurationException(
                    $"The pinned digest for MDM file '{path}' must be 64 hex characters.");
            }
            if (!CaHex.FixedTimeEqualsHex(expectedSha256Hex, SHA256.HashData(bytes)))
            {
                throw new CaConfigurationException(
                    $"MDM file '{path}' does not match the digest pinned in the manifest.");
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

    private static void VerifyNoBroadWriteAccess(FileInfo info)
    {
        const FileSystemRights writeRights =
            FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.CreateFiles |
            FileSystemRights.CreateDirectories | FileSystemRights.WriteAttributes |
            FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership | FileSystemRights.Modify | FileSystemRights.FullControl;
        try
        {
            var security = info.GetAccessControl();
            foreach (FileSystemAccessRule rule in security.GetAccessRules(
                         includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow ||
                    rule.IdentityReference is not SecurityIdentifier sid ||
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
                        $"MDM file '{info.FullName}' is writable by an untrusted Windows group.");
                }
            }
        }
        catch (CaConfigurationException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       PlatformNotSupportedException or InvalidOperationException)
        {
            throw new CaConfigurationException(
                $"Cannot verify the Windows ACL for MDM file '{info.FullName}'.", ex);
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
        catch (CaConfigurationException)
        {
            throw;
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
            raw = CaSecretFile.ReadOwnerOnlyText(_file);
        }
        else if (_environment != null)
        {
            raw = Environment.GetEnvironmentVariable(_environment);
        }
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
            if (descriptor == null || string.IsNullOrWhiteSpace(descriptor.Token) || descriptor.Token.Length < 32)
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
        if (token.Length < 32 || token.Length > 8192 || token.Any(char.IsWhiteSpace))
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
