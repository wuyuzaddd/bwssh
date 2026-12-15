using System.Security.Cryptography;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

/// <summary>DPAPI CurrentUser protection for the LocalGrant blob with LocalGrant-specific entropy.</summary>
public sealed class DpapiLocalGrantProtector : ISecretProtector
{
    private static readonly byte[] Entropy = "BwSshAgent.LocalGrant.v1"u8.ToArray();

    [SupportedOSPlatform("windows")]
    public byte[] Protect(ReadOnlySpan<byte> plaintext) =>
        ProtectedData.Protect(plaintext.ToArray(), Entropy, DataProtectionScope.CurrentUser);

    [SupportedOSPlatform("windows")]
    public byte[] Unprotect(ReadOnlySpan<byte> ciphertext) =>
        ProtectedData.Unprotect(ciphertext.ToArray(), Entropy, DataProtectionScope.CurrentUser);
}

/// <summary>
/// DPAPI/protected LocalGrant store. Grants stay in memory for the lifetime of this process and are
/// written only as one protected opaque blob; a fresh store always discards any file left by an
/// earlier process so grants can never survive a restart. Lock/logout/revocation clear both memory
/// and the file. No private key or bearer token is ever part of a grant.
/// </summary>
public sealed class LocalGrantStore : IDisposable
{
    public const string FileName = "local-grants.dat";
    private const int Version = 1;
    private const int MaxBlobBytes = 256 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly string _directory;
    private readonly string _path;
    private readonly ISecretProtector _protector;
    private readonly TimeProvider _time;
    private readonly Action<string>? _deleteFile;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, CaLocalGrant> _grants = new(StringComparer.Ordinal);
    private bool _disposed;

    public LocalGrantStore(string directory, ISecretProtector? protector = null, TimeProvider? timeProvider = null)
        : this(directory, protector, timeProvider, deleteFile: null)
    {
    }

    internal LocalGrantStore(
        string directory,
        ISecretProtector? protector,
        TimeProvider? timeProvider,
        Action<string>? deleteFile)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            throw new ArgumentException("A LocalGrant store directory is required.", nameof(directory));
        }
        _directory = Path.GetFullPath(directory);
        _path = Path.Combine(_directory, FileName);
        _protector = protector ?? new DpapiLocalGrantProtector();
        _time = timeProvider ?? TimeProvider.System;
        _deleteFile = deleteFile;
        // LocalGrant must never cross a process restart. Delete any blob left by a previous process
        // before this store can serve a grant.
        DeleteFile();
    }

    public string DirectoryPath => _directory;
    public string FilePath => _path;

    public int Count
    {
        get
        {
            lock (_gate)
            {
                PruneLocked();
                return _grants.Count;
            }
        }
    }

    public IReadOnlyList<CaLocalGrant> Active()
    {
        lock (_gate)
        {
            PruneLocked();
            return [.. _grants.Values];
        }
    }

    /// <summary>Returns only an unexpired grant whose entire scope matches exactly; null otherwise.</summary>
    public CaLocalGrant? TryGet(LocalGrantScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        lock (_gate)
        {
            PruneLocked();
            foreach (var grant in _grants.Values)
            {
                if (!CaLocalGrantRules.IsExpired(grant, _time.GetUtcNow()) &&
                    CaLocalGrantRules.MatchesScope(grant, scope))
                {
                    return grant;
                }
            }
            return null;
        }
    }

    public void Put(CaLocalGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        CaLocalGrantRules.ValidateShape(grant);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            PruneLocked();
            if (CaLocalGrantRules.IsExpired(grant, _time.GetUtcNow()))
            {
                return;
            }
            _grants[grant.GrantId] = grant;
            PersistLocked();
        }
    }

    public bool Remove(string grantId)
    {
        lock (_gate)
        {
            if (!_grants.Remove(grantId))
            {
                return false;
            }
            PersistLocked();
            return true;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _grants.Clear();
            DeleteFile();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _grants.Clear();
            DeleteFile();
        }
    }

    private void PruneLocked()
    {
        var now = _time.GetUtcNow();
        var removed = false;
        foreach (var expired in _grants.Values.Where(g => CaLocalGrantRules.IsExpired(g, now))
                     .Select(g => g.GrantId).ToList())
        {
            _grants.Remove(expired);
            removed = true;
        }
        if (removed)
        {
            if (_grants.Count == 0)
            {
                DeleteFile();
            }
            else
            {
                PersistLocked();
            }
        }
    }

    private void PersistLocked()
    {
        Directory.CreateDirectory(_directory);
        var record = new StoreRecord { Version = Version, Grants = [.. _grants.Values] };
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
            File.Move(temp, _path, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ciphertext);
            try
            {
                if (File.Exists(temp))
                {
                    File.Delete(temp);
                }
            }
            catch (IOException)
            {
            }
        }
    }

    private void DeleteFile()
    {
        try
        {
            if (_deleteFile != null)
            {
                _deleteFile(_path);
            }
            else if (File.Exists(_path))
            {
                File.Delete(_path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException("The local LocalGrant store file could not be cleared.", ex);
        }
    }

    private sealed class StoreRecord
    {
        [JsonPropertyName("version")]
        public int Version { get; init; }

        [JsonPropertyName("grants")]
        public List<CaLocalGrant>? Grants { get; init; }
    }
}

/// <summary>Windows Hello (or a test double) re-authentication gate for enabling/unlocking auto-sign.</summary>
public interface ILocalGrantReauthGate
{
    Task<DateTimeOffset> ReauthenticateAsync(string purpose, CancellationToken ct = default);
}

public static class LocalGrantReauthPurposes
{
    public const string EnableAutoSign = "enable_auto_sign";
    public const string Unlock = "unlock";
    public const string Resume = "resume";
    public const string Manual = "manual";
}

public sealed class CaLocalGrantException(string message, Exception? inner = null) : CaException(message, inner);

/// <summary>
/// Owns LocalGrant lifecycle: auto-sign enablement (explicit confirmation + re-authentication), unlock
/// and resume re-authentication, exact-scope grant issuance/signing, and clearing on lock/logout/revocation.
/// It produces no approval/grant audit events; the CA is the sole approval/grant audit source.
/// </summary>
public sealed class LocalGrantService : IDisposable
{
    private readonly LocalGrantStore _store;
    private readonly Func<CaDeviceIdentity?> _identityLoader;
    private readonly ILocalGrantReauthGate _gate;
    private readonly TimeProvider _time;
    private readonly Lock _gateLock = new();
    private bool _autoSignEnabled;
    private bool _reauthSatisfied;
    private int _ttlMinutes = CaLocalGrantRules.DefaultMinutes;
    private DateTimeOffset? _lastReauthenticatedAt;
    private string? _lastClearReason;
    private int _clearEpoch;
    private bool _disposed;

    public LocalGrantService(
        LocalGrantStore store,
        Func<CaDeviceIdentity?> identityLoader,
        ILocalGrantReauthGate gate,
        TimeProvider? timeProvider = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _identityLoader = identityLoader ?? throw new ArgumentNullException(nameof(identityLoader));
        _gate = gate ?? throw new ArgumentNullException(nameof(gate));
        _time = timeProvider ?? TimeProvider.System;
    }

    public event Action? Changed;

    public bool AutoSignEnabled
    {
        get
        {
            lock (_gateLock)
            {
                return _autoSignEnabled;
            }
        }
    }

    /// <summary>True after lock/logout/suspend/revocation until a fresh re-authentication succeeds.</summary>
    public bool RequiresReauth
    {
        get
        {
            lock (_gateLock)
            {
                return !_reauthSatisfied;
            }
        }
    }

    public int TtlMinutes
    {
        get
        {
            lock (_gateLock)
            {
                return _ttlMinutes;
            }
        }
        set
        {
            var validated = CaLocalGrantRules.RequireMinutes(value);
            lock (_gateLock)
            {
                _ttlMinutes = validated;
            }
        }
    }

    public DateTimeOffset? LastReauthenticatedAt
    {
        get
        {
            lock (_gateLock)
            {
                return _lastReauthenticatedAt;
            }
        }
    }

    public string? LastClearReason
    {
        get
        {
            lock (_gateLock)
            {
                return _lastClearReason;
            }
        }
    }

    public int ActiveGrantCount => _store.Count;
    public IReadOnlyList<CaLocalGrant> ActiveGrants => _store.Active();
    public string StorePath => _store.FilePath;

    /// <summary>
    /// Enables auto-sign only after an explicit secondary confirmation and Windows Hello re-authentication.
    /// Rejects invalid TTLs (1-1440 minutes, default 15) and leaves the previous state unchanged on failure.
    /// </summary>
    public async Task<DateTimeOffset> EnableAutoSignAsync(
        bool confirmed,
        int ttlMinutes,
        CancellationToken ct = default)
    {
        int epoch;
        lock (_gateLock)
        {
            ThrowIfDisposedLocked();
            epoch = _clearEpoch;
        }
        CaLocalGrantRules.RequireMinutes(ttlMinutes);
        if (!confirmed)
        {
            throw new CaLocalGrantException(
                "Auto-sign requires an explicit secondary confirmation before it can be enabled.");
        }
        var identity = _identityLoader()
                       ?? throw new CaLocalGrantException("Enroll this device before enabling LocalGrant auto-sign.");
        if (string.IsNullOrEmpty(identity.DeviceUuid) || !Guid.TryParseExact(identity.DeviceUuid, "D", out _))
        {
            throw new CaLocalGrantException("The enrolled device UUID is invalid.");
        }
        var authenticatedAt = await _gate.ReauthenticateAsync(LocalGrantReauthPurposes.EnableAutoSign, ct)
            .ConfigureAwait(false);
        if (authenticatedAt == default)
        {
            authenticatedAt = _time.GetUtcNow();
        }
        lock (_gateLock)
        {
            if (_disposed)
            {
                throw new CaLocalGrantException(
                    "The LocalGrant service was disposed while Windows Hello re-authentication was in progress; auto-sign was not enabled.");
            }
            if (_clearEpoch != epoch)
            {
                throw new CaLocalGrantException(
                    "LocalGrant state changed while Windows Hello re-authentication was in progress; auto-sign was not enabled.");
            }
            _ttlMinutes = ttlMinutes;
            _autoSignEnabled = true;
            _reauthSatisfied = true;
            _lastReauthenticatedAt = authenticatedAt;
            _lastClearReason = null;
        }
        Changed?.Invoke();
        return authenticatedAt;
    }

    /// <summary>Re-authenticates after unlock/resume/manual action without re-confirming every issuance.</summary>
    public async Task<DateTimeOffset> ReauthenticateAsync(string purpose, CancellationToken ct = default)
    {
        int epoch;
        lock (_gateLock)
        {
            ThrowIfDisposedLocked();
            epoch = _clearEpoch;
        }
        _ = _identityLoader()
            ?? throw new CaLocalGrantException("Enroll this device before re-authenticating LocalGrant.");
        var authenticatedAt = await _gate.ReauthenticateAsync(purpose, ct).ConfigureAwait(false);
        if (authenticatedAt == default)
        {
            authenticatedAt = _time.GetUtcNow();
        }
        lock (_gateLock)
        {
            if (_disposed)
            {
                throw new CaLocalGrantException(
                    "The LocalGrant service was disposed while Windows Hello re-authentication was in progress; re-authentication was not applied.");
            }
            if (_clearEpoch != epoch)
            {
                throw new CaLocalGrantException(
                    "LocalGrant state changed while Windows Hello re-authentication was in progress; re-authentication was not applied.");
            }
            _reauthSatisfied = true;
            _lastReauthenticatedAt = authenticatedAt;
        }
        Changed?.Invoke();
        return authenticatedAt;
    }

    public void DisableAutoSign()
    {
        lock (_gateLock)
        {
            ClearGrantsLocked("disable_auto_sign", disableAutoSign: true);
        }
        Changed?.Invoke();
    }

    /// <summary>Manual revoke/clear: removes every grant and requires re-authentication before reuse.</summary>
    public void RevokeAllGrants()
    {
        lock (_gateLock)
        {
            ClearGrantsLocked("manual_revoke", disableAutoSign: false);
        }
        Changed?.Invoke();
    }

    public void ClearGrants() => RevokeAllGrants();

    /// <summary>Lock (manual/idle/system): clears every grant and requires re-authentication.</summary>
    public void OnLocked()
    {
        lock (_gateLock)
        {
            ClearGrantsLocked("lock", disableAutoSign: false);
        }
        Changed?.Invoke();
    }

    /// <summary>Suspend: clears grants; resume requires a fresh re-authentication.</summary>
    public void OnSuspended()
    {
        lock (_gateLock)
        {
            ClearGrantsLocked("suspend", disableAutoSign: false);
        }
        Changed?.Invoke();
    }

    public void OnResumed()
    {
        lock (_gateLock)
        {
            ClearGrantsLocked("resume", disableAutoSign: false);
        }
        Changed?.Invoke();
    }

    /// <summary>Unlock after lock: grants stay cleared and auto-sign requires re-authentication.</summary>
    public void OnUnlocked()
    {
        lock (_gateLock)
        {
            ClearGrantsLocked("unlock", disableAutoSign: false);
        }
        Changed?.Invoke();
    }

    /// <summary>Logout or device revocation: removes all state and disables auto-sign.</summary>
    public void OnLoggedOut()
    {
        lock (_gateLock)
        {
            ClearGrantsLocked("logout", disableAutoSign: true);
        }
        Changed?.Invoke();
    }

    public void OnDeviceRevoked()
    {
        lock (_gateLock)
        {
            ClearGrantsLocked("device_revoked", disableAutoSign: true);
        }
        Changed?.Invoke();
    }

    /// <summary>
    /// Invalidates in-memory state and advances the clear epoch before deleting the store file, so a
    /// failed Clear/DeleteFile can never leave auto-sign or re-authentication usable.
    /// </summary>
    private void ClearGrantsLocked(string reason, bool disableAutoSign)
    {
        _clearEpoch++;
        _reauthSatisfied = false;
        if (disableAutoSign)
        {
            _autoSignEnabled = false;
            _lastReauthenticatedAt = null;
        }
        _lastClearReason = reason;
        try
        {
            _store.Clear();
        }
        finally
        {
            // State was already invalidated above; keep it fail-closed even if deletion threw.
            _reauthSatisfied = false;
            if (disableAutoSign)
            {
                _autoSignEnabled = false;
            }
        }
    }

    /// <summary>
    /// Returns a matching unexpired grant, or creates and signs a fresh one for this exact scope when
    /// auto-sign is enabled and re-authentication is current. Returns null otherwise; no grant is ever
    /// reused for a different device, process instance, target, principal or public key fingerprint.
    /// </summary>
    public CaLocalGrant? TryGetOrCreateAutoSignGrant(LocalGrantScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        CaLocalGrant? result = null;
        var changed = false;
        lock (_gateLock)
        {
            ThrowIfDisposedLocked();
            scope.Validate();
            if (!_autoSignEnabled || !_reauthSatisfied)
            {
                return null;
            }
            var identity = _identityLoader();
            if (identity == null || !string.Equals(identity.DeviceUuid, scope.DeviceUuid, StringComparison.Ordinal))
            {
                return null;
            }
            var now = _time.GetUtcNow();
            if (_store.TryGet(scope) is { } existing && !CaLocalGrantRules.IsExpired(existing, now))
            {
                return existing;
            }
            result = CreateGrantLocked(identity, scope, now, _ttlMinutes);
            changed = true;
        }
        if (changed)
        {
            Changed?.Invoke();
        }
        return result;
    }

    internal CaLocalGrant CreateGrant(
        LocalGrantScope scope,
        DateTimeOffset issuedAt,
        int ttlMinutes = CaLocalGrantRules.DefaultMinutes)
    {
        ArgumentNullException.ThrowIfNull(scope);
        CaLocalGrantRules.RequireMinutes(ttlMinutes);
        CaLocalGrant grant;
        lock (_gateLock)
        {
            ThrowIfDisposedLocked();
            scope.Validate();
            var identity = _identityLoader()
                           ?? throw new CaLocalGrantException("This device is not enrolled.");
            if (!string.Equals(identity.DeviceUuid, scope.DeviceUuid, StringComparison.Ordinal))
            {
                throw new CaLocalGrantException("LocalGrant scope device_uuid does not match the enrolled device.");
            }
            grant = CreateGrantLocked(identity, scope, issuedAt, ttlMinutes);
        }
        Changed?.Invoke();
        return grant;
    }

    private CaLocalGrant CreateGrantLocked(
        CaDeviceIdentity identity,
        LocalGrantScope scope,
        DateTimeOffset issuedAt,
        int ttlMinutes)
    {
        var issued = issuedAt.ToUniversalTime();
        var expires = issued.AddMinutes(CaLocalGrantRules.RequireMinutes(ttlMinutes));
        var grant = new CaLocalGrant
        {
            GrantId = Guid.NewGuid().ToString("D"),
            DeviceUuid = identity.DeviceUuid,
            ProcessIdentity = scope.ProcessIdentity,
            TargetUuid = scope.TargetUuid,
            Principal = scope.Principal,
            PublicKeyFingerprintSha256 = scope.PublicKeyFingerprintSha256,
            IssuedAt = issued,
            ExpiresAt = expires,
        }.Sign(identity);
        _store.Put(grant);
        return grant;
    }

    private void ThrowIfDisposedLocked()
    {
        if (_disposed)
        {
            throw new ObjectDisposedException(nameof(LocalGrantService));
        }
    }

    public void Dispose()
    {
        lock (_gateLock)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _clearEpoch++;
            _autoSignEnabled = false;
            _reauthSatisfied = false;
            _lastReauthenticatedAt = null;
            _store.Dispose();
        }
    }
}
