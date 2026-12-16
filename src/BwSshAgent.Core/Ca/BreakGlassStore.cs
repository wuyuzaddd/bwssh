using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

namespace BwSshAgent.Core.Ca;

/// <summary>DPAPI CurrentUser protection for the dedicated BreakGlass key and cache blob.</summary>
public sealed class DpapiBreakGlassProtector : ISecretProtector
{
    private static readonly byte[] Entropy = "BwSshAgent.BreakGlass.v1"u8.ToArray();

    public byte[] Protect(ReadOnlySpan<byte> plaintext) =>
        ProtectedData.Protect(plaintext.ToArray(), Entropy, DataProtectionScope.CurrentUser);

    public byte[] Unprotect(ReadOnlySpan<byte> ciphertext) =>
        ProtectedData.Unprotect(ciphertext.ToArray(), Entropy, DataProtectionScope.CurrentUser);
}

/// <summary>
/// Single protected blob under the CA data directory holding the dedicated emergency Ed25519 key, the
/// cached certificate/metadata and last_renewal/last_reauth timestamps. Writes are atomic: the temp file
/// is owner-only and protected before replacing the old blob, so a failed replace preserves the old cache.
/// </summary>
public sealed class BreakGlassStore
{
    public const string FileName = "break-glass.dat";
    public const string ClearPendingMarkerFileName = "break-glass.clear-pending";
    private const int Version = 1;
    private const int MaxBlobBytes = 512 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    private readonly string _directory;
    private readonly string _path;
    private readonly string _clearPendingPath;
    private readonly ISecretProtector _protector;
    private readonly Action<string, string> _move;

    public BreakGlassStore(string directory, ISecretProtector? protector = null)
        : this(directory, protector, null)
    {
    }

    internal BreakGlassStore(string directory, ISecretProtector? protector, Action<string, string>? move)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            throw new ArgumentException("A BreakGlass store directory is required.", nameof(directory));
        }
        _directory = Path.GetFullPath(directory);
        _path = Path.Combine(_directory, FileName);
        _clearPendingPath = Path.Combine(_directory, ClearPendingMarkerFileName);
        _protector = protector ?? new DpapiBreakGlassProtector();
        _move = move ?? ((source, destination) => File.Move(source, destination, overwrite: true));
    }

    public string DirectoryPath => _directory;
    public string FilePath => _path;
    public string ClearPendingMarkerPath => _clearPendingPath;
    public bool Exists => File.Exists(_path);
    public bool ClearPendingMarkerExists => File.Exists(_clearPendingPath);
    public bool HasClearPendingMarker => ClearPendingMarkerExists;

    internal BreakGlassCacheRecord? Load()
    {
        if (File.Exists(_clearPendingPath))
        {
            // A pending clear/quarantine marker makes any remaining cache blob unusable.
            return null;
        }
        if (!File.Exists(_path))
        {
            return null;
        }
        try
        {
            var info = new FileInfo(_path);
            if (info.Length > MaxBlobBytes)
            {
                Log.Warn("BreakGlass cache blob is unexpectedly large.");
                return null;
            }
            CaSecretFile.EnsureOwnerOnly(_path);
            var ciphertext = File.ReadAllBytes(_path);
            byte[] plaintext;
            try
            {
                plaintext = _protector.Unprotect(ciphertext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ciphertext);
            }
            try
            {
                var record = JsonSerializer.Deserialize<BreakGlassCacheRecord>(plaintext, JsonOptions);
                if (record == null || record.Version != Version)
                {
                    Log.Warn("BreakGlass cache has an unsupported format.");
                    return null;
                }
                return record;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or IOException or
                                       UnauthorizedAccessException or CaConfigurationException or
                                       NotSupportedException)
        {
            Log.Warn($"BreakGlass cache could not be read ({ex.GetType().Name}).");
            return null;
        }
    }

    internal void Save(BreakGlassCacheRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        Directory.CreateDirectory(_directory);
        ProtectDirectory(_directory);
        var plain = JsonSerializer.SerializeToUtf8Bytes(record, JsonOptions);
        byte[] ciphertext;
        try
        {
            ciphertext = _protector.Protect(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        var temp = _path + ".tmp";
        try
        {
            File.WriteAllBytes(temp, ciphertext);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            CaSecretFile.EnsureOwnerOnly(temp);
            _move(temp, _path);
            if (OperatingSystem.IsWindows())
            {
                CaSecretFile.EnsureOwnerOnly(_path);
            }
            else
            {
                File.SetUnixFileMode(_path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException("The BreakGlass cache could not be saved atomically.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ciphertext);
            try
            {
                if (File.Exists(temp))
                {
                    File.SetAttributes(temp, FileAttributes.Normal);
                    File.Delete(temp);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    internal void SaveClearPendingMarker(string reason)
    {
        Directory.CreateDirectory(_directory);
        ProtectDirectory(_directory);
        var plain = JsonSerializer.SerializeToUtf8Bytes(new ClearPendingMarkerData
        {
            Version = Version,
            Reason = string.IsNullOrWhiteSpace(reason) ? "clear_pending" : reason,
        }, JsonOptions);
        byte[] ciphertext;
        try
        {
            ciphertext = _protector.Protect(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        var temp = _clearPendingPath + ".tmp";
        try
        {
            File.WriteAllBytes(temp, ciphertext);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            CaSecretFile.EnsureOwnerOnly(temp);
            _move(temp, _clearPendingPath);
            if (OperatingSystem.IsWindows())
            {
                CaSecretFile.EnsureOwnerOnly(_clearPendingPath);
            }
            else
            {
                File.SetUnixFileMode(_clearPendingPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException(
                "The BreakGlass clear-pending marker could not be saved atomically.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ciphertext);
            try
            {
                if (File.Exists(temp))
                {
                    File.SetAttributes(temp, FileAttributes.Normal);
                    File.Delete(temp);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    internal void ClearPendingMarker()
    {
        try
        {
            foreach (var path in new[] { _clearPendingPath, _clearPendingPath + ".tmp" })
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
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException(
                "The BreakGlass clear-pending marker could not be cleared.", ex);
        }
    }

    public void Clear()
    {
        try
        {
            foreach (var path in new[] { _path, _path + ".tmp" })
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
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException("The BreakGlass cache file could not be cleared.", ex);
        }
    }

    private sealed class ClearPendingMarkerData
    {
        public int Version { get; set; }
        public string? Reason { get; set; }
    }

    private static void ProtectDirectory(string directory)
    {
        if (OperatingSystem.IsWindows())
        {
            TryHardenWindowsDirectory(directory);
            return;
        }
        try
        {
            File.SetUnixFileMode(directory,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
        }
    }

    [SupportedOSPlatform("windows")]
    private static void TryHardenWindowsDirectory(string directory)
    {
        try
        {
            var info = new DirectoryInfo(directory);
            var security = info.GetAccessControl();
            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner == null)
            {
                return;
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
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       PlatformNotSupportedException or InvalidOperationException)
        {
            // DPAPI protects the blob; ACL hardening is best effort for the directory itself.
        }
    }
}
