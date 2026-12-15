using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

/// <summary>Everything MDM knows before enrollment. Subject fields are also persisted as audit inputs.</summary>
public sealed record CaEnrollmentSpec
{
    public required string Hostname { get; init; }
    public required string SubjectUuid { get; init; }
    public required string SubjectAccount { get; init; }
    public string? DeviceUuid { get; init; }
    public string ClientType { get; init; } = "WINDOWS_GUI";
    public string Platform { get; init; } = "WINDOWS";
    public string? OsVersion { get; init; }
}

/// <summary>A CSR and its in-memory private key, persisted only as a protected opaque blob for retry.</summary>
public sealed class CaPendingEnrollment
{
    internal CaPendingEnrollment() { }

    public required string DeviceUuid { get; init; }
    public required string Hostname { get; init; }
    public required string Platform { get; init; }
    public required string ClientType { get; init; }
    public required string SubjectUuid { get; init; }
    public required string SubjectAccount { get; init; }
    public required string CsrPem { get; init; }
    public required string IdempotencyKey { get; init; }
    public required DateTimeOffset CreatedAt { get; init; }
    public string? OsVersion { get; init; }

    internal byte[] PrivateKeyPkcs8 { get; set; } = [];

    /// <summary>Zeroes the pending private key (never logged, never written in clear).</summary>
    public void Clear() => CryptographicOperations.ZeroMemory(PrivateKeyPkcs8);

    public CaDeviceEnrollmentRequest ToRequest() => new()
    {
        DeviceUuid = DeviceUuid,
        Hostname = Hostname,
        Platform = Platform,
        ClientType = ClientType,
        SubjectUuid = SubjectUuid,
        SubjectAccount = SubjectAccount,
        CsrPem = CsrPem,
        OsVersion = OsVersion,
    };
}

/// <summary>
/// Enrolled device identity: mTLS PFX, CA chain, device bearer token, token expiry and the
/// server-decided <c>approval_capable</c>. Loaded from a DPAPI-protected blob on each use.
/// </summary>
public sealed class CaDeviceIdentity
{
    private byte[] _pfx = [];

    internal CaDeviceIdentity() { }

    public required string DeviceUuid { get; init; }
    public required string Hostname { get; init; }
    public required string Platform { get; init; }
    public required string ClientType { get; init; }
    public required string SubjectUuid { get; init; }
    public required string SubjectAccount { get; init; }

    /// <summary>Server-decided; never sourced from local configuration.</summary>
    public required bool ApprovalCapable { get; init; }

    public required string DeviceToken { get; init; }
    public required DateTimeOffset TokenExpiresAt { get; init; }
    public required DateTimeOffset RegisteredAt { get; init; }
    public required IReadOnlyList<string> CaChainPem { get; init; }

    internal byte[] Pfx
    {
        get => _pfx;
        init => _pfx = value;
    }

    public bool TokenExpired(DateTimeOffset now, TimeSpan? skew = null) =>
        now + (skew ?? TimeSpan.FromSeconds(60)) >= TokenExpiresAt;

    /// <summary>
    /// Builds the mTLS client certificate. The PFX is re-imported from the DPAPI-protected blob.
    /// Windows SChannel cannot use ephemeral CNG keys for client auth, so on Windows the key goes into a
    /// temporary current-user key container (not PersistKeySet: disposed with the certificate, OS-encrypted,
    /// never a plaintext file). Everywhere else an ephemeral key is used.
    /// </summary>
    public X509Certificate2 CreateClientCertificate()
    {
        var flags = OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
            : X509KeyStorageFlags.EphemeralKeySet;
        return X509CertificateLoader.LoadPkcs12(_pfx, null, flags);
    }

    /// <summary>Lower-case hex SHA-256 of the enrolled mTLS certificate DER bytes.</summary>
    public string GetMtlsCertificateSha256()
    {
        using var certificate = CreateClientCertificate();
        return Convert.ToHexString(SHA256.HashData(certificate.RawData)).ToLowerInvariant();
    }

    public void Clear() => CryptographicOperations.ZeroMemory(_pfx);
}

/// <summary>
/// Persists the CA device identity and a pending enrollment, always as one protected opaque blob.
/// Plaintext PFX, PKCS#8 and device tokens never touch disk or logs.
/// </summary>
public sealed class DeviceIdentityStore
{
    public const string IdentityFileName = "ca-identity.dat";
    public const string PendingFileName = "ca-enrollment.dat";
    private const int Version = 1;
    private const int MaxBlobBytes = 1024 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = false,
    };

    private readonly string _directory;
    private readonly ISecretProtector _protector;

    public DeviceIdentityStore(string directory, ISecretProtector? protector = null)
    {
        _directory = directory;
        _protector = protector ?? new DpapiSecretProtector();
    }

    public string DirectoryPath => _directory;
    public string IdentityPath => Path.Combine(_directory, IdentityFileName);
    public string PendingPath => Path.Combine(_directory, PendingFileName);

    public bool HasIdentity => File.Exists(IdentityPath);
    public bool HasPendingEnrollment => File.Exists(PendingPath);

    /// <summary>Starts (or resumes) an enrollment: stable device UUID, fresh ECDSA P-256 CSR.</summary>
    public CaPendingEnrollment BeginEnrollment(CaEnrollmentSpec spec)
    {
        Validate(spec);
        var existing = LoadPendingEnrollment();
        if (existing != null &&
            string.Equals(existing.SubjectUuid, spec.SubjectUuid, StringComparison.OrdinalIgnoreCase) &&
            (spec.DeviceUuid == null ||
             string.Equals(existing.DeviceUuid, spec.DeviceUuid, StringComparison.OrdinalIgnoreCase)))
        {
            return existing;
        }
        if (existing != null)
        {
            existing.Clear();
            Delete(PendingPath);
        }

        var identity = LoadIdentity();
        var deviceUuid = spec.DeviceUuid
                         ?? identity?.DeviceUuid
                         ?? Guid.NewGuid().ToString("D");
        var key = DeviceCsr.Create(spec.Hostname);
        var pending = new CaPendingEnrollment
        {
            DeviceUuid = deviceUuid,
            Hostname = spec.Hostname,
            Platform = spec.Platform,
            ClientType = spec.ClientType,
            SubjectUuid = spec.SubjectUuid,
            SubjectAccount = spec.SubjectAccount,
            CsrPem = key.CsrPem,
            PrivateKeyPkcs8 = key.PrivateKeyPkcs8,
            IdempotencyKey = Guid.NewGuid().ToString("N"),
            CreatedAt = DateTimeOffset.UtcNow,
            OsVersion = spec.OsVersion,
        };
        WriteProtected(PendingPath, PendingRecord.From(pending));
        return pending;
    }

    public CaPendingEnrollment? LoadPendingEnrollment()
    {
        var record = ReadProtected<PendingRecord>(PendingPath);
        if (record == null || record.Version != Version)
        {
            return null;
        }
        try
        {
            return new CaPendingEnrollment
            {
                DeviceUuid = record.DeviceUuid!,
                Hostname = record.Hostname!,
                Platform = record.Platform!,
                ClientType = record.ClientType!,
                SubjectUuid = record.SubjectUuid!,
                SubjectAccount = record.SubjectAccount!,
                CsrPem = record.CsrPem!,
                PrivateKeyPkcs8 = Convert.FromBase64String(record.PrivateKeyPkcs8!),
                IdempotencyKey = record.IdempotencyKey!,
                CreatedAt = record.CreatedAt,
                OsVersion = record.OsVersion,
            };
        }
        catch (Exception ex) when (ex is FormatException or ArgumentNullException)
        {
            Log.Warn($"CA pending enrollment is unreadable ({ex.GetType().Name}).");
            return null;
        }
    }

    public CaDeviceIdentity? LoadIdentity()
    {
        var record = ReadProtected<IdentityRecord>(IdentityPath);
        if (record == null)
        {
            return null;
        }
        if (record.Version != Version ||
            string.IsNullOrWhiteSpace(record.DeviceUuid) ||
            string.IsNullOrWhiteSpace(record.MtlsPfxBase64))
        {
            Log.Warn("CA device identity has an unsupported format.");
            return null;
        }
        if (!CaTokenRules.IsPrintable(record.DeviceToken ?? ""))
        {
            // CompleteEnrollment writes only tokens that fit the shared bearer-header rules. A blob
            // carrying anything else (tampered, hand-edited or written by an older build) cannot be
            // sent verbatim in the Authorization header, so it is an unsupported record rather than a
            // usable identity that would fail every request later.
            Log.Warn("CA device identity has an unsupported device token.");
            return null;
        }
        try
        {
            return new CaDeviceIdentity
            {
                DeviceUuid = record.DeviceUuid!,
                Hostname = record.Hostname!,
                Platform = record.Platform!,
                ClientType = record.ClientType!,
                SubjectUuid = record.SubjectUuid!,
                SubjectAccount = record.SubjectAccount!,
                ApprovalCapable = record.ApprovalCapable,
                DeviceToken = record.DeviceToken ?? "",
                TokenExpiresAt = record.TokenExpiresAt,
                RegisteredAt = record.RegisteredAt,
                CaChainPem = record.CaChainPem ?? [],
                Pfx = Convert.FromBase64String(record.MtlsPfxBase64!),
            };
        }
        catch (Exception ex) when (ex is FormatException or ArgumentNullException)
        {
            Log.Warn($"CA device identity is unreadable ({ex.GetType().Name}).");
            return null;
        }
    }

    /// <summary>
    /// Combines the server's mTLS certificate with the pending private key, persists the DPAPI blob and
    /// removes the pending enrollment. Throws when the CA echoes a different device UUID.
    /// </summary>
    public CaDeviceIdentity CompleteEnrollment(
        CaPendingEnrollment pending,
        CaDeviceEnrollmentResponse response)
    {
        if (!string.Equals(pending.DeviceUuid, response.DeviceUuid, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaProtocolException("Enrollment response device_uuid does not match the request.");
        }
        if (!CaTokenRules.IsPrintable(response.DeviceToken))
        {
            throw new CaProtocolException("Enrollment response device_token is malformed.");
        }
        if (response.MtlsCaChainPem is not { Count: > 0 })
        {
            throw new CaProtocolException("Enrollment response has no mTLS CA chain.");
        }

        X509Certificate2 certificate;
        try
        {
            certificate = X509Certificate2.CreateFromPem(response.MtlsCertificatePem);
        }
        catch (CryptographicException ex)
        {
            throw new CaProtocolException("Enrollment response mTLS certificate is invalid.", ex);
        }

        using var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(pending.PrivateKeyPkcs8, out _);
        X509Certificate2 withKey;
        try
        {
            withKey = certificate.CopyWithPrivateKey(key);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            certificate.Dispose();
            throw new CaProtocolException(
                "The mTLS certificate returned by the CA does not match the enrollment private key.", ex);
        }
        using (withKey)
        {
            certificate.Dispose();
            var pfx = withKey.Export(X509ContentType.Pfx);

            var identity = new CaDeviceIdentity
            {
                DeviceUuid = pending.DeviceUuid,
                Hostname = pending.Hostname,
                Platform = pending.Platform,
                ClientType = response.ClientType,
                SubjectUuid = pending.SubjectUuid,
                SubjectAccount = pending.SubjectAccount,
                ApprovalCapable = response.ApprovalCapable,
                DeviceToken = response.DeviceToken,
                TokenExpiresAt = response.TokenExpiresAt,
                RegisteredAt = response.RegisteredAt,
                CaChainPem = response.MtlsCaChainPem,
                Pfx = pfx,
            };

            WriteProtected(IdentityPath, IdentityRecord.From(identity, pending.OsVersion));
            pending.Clear();
            Delete(PendingPath);
            return identity;
        }
    }

    public void DiscardPending()
    {
        var pending = LoadPendingEnrollment();
        pending?.Clear();
        Delete(PendingPath);
    }

    private static void Validate(CaEnrollmentSpec spec)
    {
        if (!CaHostname.IsValid(spec.Hostname))
        {
            throw new CaConfigurationException("Enrollment hostname is not a valid hostname.");
        }
        if (!Guid.TryParseExact(spec.SubjectUuid, "D", out _))
        {
            throw new CaConfigurationException("Enrollment subject_uuid must be a canonical UUID.");
        }
        if (string.IsNullOrWhiteSpace(spec.SubjectAccount) || spec.SubjectAccount.Length > 256)
        {
            throw new CaConfigurationException("Enrollment subject_account must be 1-256 characters.");
        }
        if (spec.DeviceUuid != null && !Guid.TryParseExact(spec.DeviceUuid, "D", out _))
        {
            throw new CaConfigurationException("Enrollment device_uuid must be a canonical UUID.");
        }
        if (spec.ClientType != "WINDOWS_GUI")
        {
            throw new CaConfigurationException("This client must enroll as WINDOWS_GUI.");
        }
        if (spec.Platform != "WINDOWS")
        {
            throw new CaConfigurationException("This client must enroll with platform WINDOWS.");
        }
    }

    private T? ReadProtected<T>(string path) where T : class
    {
        if (!File.Exists(path))
        {
            return null;
        }
        try
        {
            var info = new FileInfo(path);
            if (info.Length > MaxBlobBytes)
            {
                return null;
            }
            var ciphertext = File.ReadAllBytes(path);
            var json = _protector.Unprotect(ciphertext);
            try
            {
                return JsonSerializer.Deserialize<T>(json, JsonOptions);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(json);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or IOException)
        {
            Log.Warn($"CA identity store could not be read ({ex.GetType().Name}).");
            return null;
        }
    }

    private void WriteProtected<T>(string path, T record)
    {
        Directory.CreateDirectory(_directory);
        var json = JsonSerializer.SerializeToUtf8Bytes(record, JsonOptions);
        byte[] ciphertext;
        try
        {
            ciphertext = _protector.Protect(json);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }

        var temp = path + ".tmp";
        try
        {
            File.WriteAllBytes(temp, ciphertext);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            CaSecretFile.EnsureOwnerOnly(temp);
            File.Move(temp, path, overwrite: true);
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

    private static void Delete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
    }

    private sealed class PendingRecord
    {
        public int Version { get; init; } = DeviceIdentityStore.Version;
        public string? DeviceUuid { get; init; }
        public string? Hostname { get; init; }
        public string? Platform { get; init; }
        public string? ClientType { get; init; }
        public string? SubjectUuid { get; init; }
        public string? SubjectAccount { get; init; }
        public string? CsrPem { get; init; }
        public string? PrivateKeyPkcs8 { get; init; }
        public string? IdempotencyKey { get; init; }
        public DateTimeOffset CreatedAt { get; init; }
        public string? OsVersion { get; init; }

        public static PendingRecord From(CaPendingEnrollment pending) => new()
        {
            DeviceUuid = pending.DeviceUuid,
            Hostname = pending.Hostname,
            Platform = pending.Platform,
            ClientType = pending.ClientType,
            SubjectUuid = pending.SubjectUuid,
            SubjectAccount = pending.SubjectAccount,
            CsrPem = pending.CsrPem,
            PrivateKeyPkcs8 = Convert.ToBase64String(pending.PrivateKeyPkcs8),
            IdempotencyKey = pending.IdempotencyKey,
            CreatedAt = pending.CreatedAt,
            OsVersion = pending.OsVersion,
        };
    }

    private sealed class IdentityRecord
    {
        public int Version { get; init; } = DeviceIdentityStore.Version;
        public string? DeviceUuid { get; init; }
        public string? Hostname { get; init; }
        public string? Platform { get; init; }
        public string? ClientType { get; init; }
        public string? SubjectUuid { get; init; }
        public string? SubjectAccount { get; init; }
        public bool ApprovalCapable { get; init; }
        public string? DeviceToken { get; init; }
        public DateTimeOffset TokenExpiresAt { get; init; }
        public DateTimeOffset RegisteredAt { get; init; }
        public List<string>? CaChainPem { get; init; }
        public string? MtlsPfxBase64 { get; init; }
        public string? OsVersion { get; init; }

        public static IdentityRecord From(CaDeviceIdentity identity, string? osVersion) => new()
        {
            DeviceUuid = identity.DeviceUuid,
            Hostname = identity.Hostname,
            Platform = identity.Platform,
            ClientType = identity.ClientType,
            SubjectUuid = identity.SubjectUuid,
            SubjectAccount = identity.SubjectAccount,
            ApprovalCapable = identity.ApprovalCapable,
            DeviceToken = identity.DeviceToken,
            TokenExpiresAt = identity.TokenExpiresAt,
            RegisteredAt = identity.RegisteredAt,
            CaChainPem = [.. identity.CaChainPem],
            MtlsPfxBase64 = Convert.ToBase64String(identity.Pfx),
            OsVersion = osVersion,
        };
    }
}
