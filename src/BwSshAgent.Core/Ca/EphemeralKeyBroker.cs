using System.Security.Cryptography;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Ssh;
using Org.BouncyCastle.Crypto.Parameters;

namespace BwSshAgent.Core.Ca;

/// <summary>Values the broker binds to an issued identity. All come from the request that produced it.</summary>
public sealed record CaIssuanceMetadata(
    string TargetUuid,
    string TargetHostname,
    IReadOnlyList<string> Principals,
    string ConnectionMode,
    string? TransportHopUuid);

/// <summary>A freshly generated Ed25519 key that has not received a certificate yet.</summary>
public sealed class EphemeralKey : IDisposable
{
    private readonly byte[] _seedCopy;

    internal EphemeralKey(string keyId, Ed25519SshKey key, byte[] seedCopy, long generation)
    {
        KeyId = keyId;
        Key = key;
        _seedCopy = seedCopy;
        Generation = generation;
    }

    public string KeyId { get; }
    internal long Generation { get; }
    internal Ed25519SshKey Key { get; }
    public string PublicKeyLine => Key.PublicKeyLine("");
    public byte[] PublicBlob => Key.PublicBlob;
    public string Fingerprint => Key.Fingerprint;
    internal byte[] SeedCopy => _seedCopy;

    public void Dispose()
    {
        Key.Dispose();
        CryptographicOperations.ZeroMemory(_seedCopy);
    }
}

/// <summary>An ephemeral key that now has a CA-issued user certificate.</summary>
public sealed class EphemeralIdentity
{
    internal EphemeralIdentity(EphemeralKey key, OpenSshCertificate certificate, CaIssuanceMetadata metadata)
    {
        Key = key;
        Certificate = certificate;
        Metadata = metadata;
    }

    internal EphemeralKey Key { get; }
    public string KeyId => Key.KeyId;
    public OpenSshCertificate Certificate { get; }
    public CaIssuanceMetadata Metadata { get; }
    public string PublicKeyLine => Key.PublicKeyLine;
    public DateTimeOffset ValidBefore => Certificate.ValidBefore;

    public bool IsExpired(DateTimeOffset now) => now >= Certificate.ValidBefore - TimeSpan.FromSeconds(30);

    public PublicKeyEntry ToPublicKeyEntry(string comment) => new()
    {
        CipherId = KeyId,
        Name = comment,
        KeyType = Certificate.CertificateType,
        BlobBase64 = Convert.ToBase64String(Certificate.Blob),
        Fingerprint = Certificate.Fingerprint,
        CertificateValidBefore = Certificate.ValidBefore,
    };
}

/// <summary>
/// Owns short-lived Ed25519 key material in memory only. Private keys are never persisted or logged;
/// lock destroys every seed, expiry removes identities before the certificate stops being valid.
/// </summary>
public sealed class EphemeralKeyBroker : IDisposable
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, EphemeralIdentity> _identities = new(StringComparer.Ordinal);
    private readonly Dictionary<string, EphemeralKey> _keys = new(StringComparer.Ordinal);
    private readonly Func<string?> _deviceUuid;
    private readonly TimeProvider _time;
    private long _generation;
    private bool _disposed;

    public EphemeralKeyBroker(Func<string?> deviceUuid, TimeProvider? timeProvider = null)
    {
        _deviceUuid = deviceUuid;
        _time = timeProvider ?? TimeProvider.System;
    }

    public IReadOnlyList<EphemeralIdentity> Active()
    {
        lock (_gate)
        {
            ExpireDueLocked();
            return [.. _identities.Values];
        }
    }

    public EphemeralIdentity? Find(string keyId)
    {
        lock (_gate)
        {
            ExpireDueLocked();
            return _identities.TryGetValue(keyId, out var identity) ? identity : null;
        }
    }

    public EphemeralIdentity? FindByCertificateBlob(ReadOnlySpan<byte> blob)
    {
        lock (_gate)
        {
            ExpireDueLocked();
            foreach (var identity in _identities.Values)
            {
                if (identity.Certificate.Blob.AsSpan().SequenceEqual(blob))
                {
                    return identity;
                }
            }
            return null;
        }
    }

    /// <summary>Generates an in-memory Ed25519 key; no file, log or telemetry ever sees the seed.</summary>
    public EphemeralKey Begin(string? keyId = null)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var seed = RandomNumberGenerator.GetBytes(32);
            try
            {
                var publicKey = new Ed25519PrivateKeyParameters(seed, 0).GeneratePublicKey().GetEncoded();
                var key = new Ed25519SshKey(seed, publicKey);
                var id = keyId ?? Guid.NewGuid().ToString("N");
                var handle = new EphemeralKey(id, key, seed.ToArray(), _generation);
                _keys[id] = handle;
                return handle;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
    }

    /// <summary>
    /// Binds an issued certificate to its key after verifying the embedded key, type, principals and
    /// validity. Throws <see cref="CaProtocolException"/> (and destroys the key) on any mismatch.
    /// </summary>
    public EphemeralIdentity Install(
        EphemeralKey key,
        string certificateLine,
        CaIssuanceMetadata metadata,
        int requestedTtlSeconds)
    {
        var certificate = OpenSshCertificate.Parse(certificateLine);
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            try
            {
                if (_disposed)
                {
                    throw new CaProtocolException("The ephemeral key broker is disposed.");
                }
                if (key.Generation != _generation)
                {
                    throw new CaProtocolException(
                        "The ephemeral key was created before the provider was locked or reset.");
                }
                if (!_keys.TryGetValue(key.KeyId, out var known) || !ReferenceEquals(known, key))
                {
                    throw new CaProtocolException("The ephemeral key is not owned by this broker.");
                }
                if (!certificate.KeyBlob.AsSpan().SequenceEqual(key.PublicBlob))
                {
                    throw new CaProtocolException("Issued certificate does not contain the requested public key.");
                }
                if (certificate.ValidBefore <= now)
                {
                    throw new CaProtocolException("Issued certificate is already expired.");
                }
                if (certificate.ValidAfter > now + TimeSpan.FromMinutes(2))
                {
                    throw new CaProtocolException("Issued certificate is not valid yet.");
                }
                var maxWindow = TimeSpan.FromSeconds(
                    Math.Clamp(requestedTtlSeconds, CaPolicy.MinTtlSeconds, CaPolicy.MaxTtlSeconds) + 120);
                if (certificate.ValidBefore - certificate.ValidAfter > maxWindow)
                {
                    throw new CaProtocolException("Issued certificate validity exceeds the requested TTL.");
                }
                if (!SameSet(certificate.Principals, metadata.Principals))
                {
                    throw new CaProtocolException("Issued certificate principals do not match the request.");
                }
                foreach (var principal in certificate.Principals)
                {
                    if (!CaPrincipal.IsValid(principal))
                    {
                        throw new CaProtocolException("Issued certificate contains an invalid principal.");
                    }
                }
                var deviceUuid = _deviceUuid();
                if (!string.IsNullOrEmpty(deviceUuid))
                {
                    if (ContainsIgnoreCase(certificate.KeyId, deviceUuid) ||
                        ContainsIgnoreCase(certificate.Comment, deviceUuid) ||
                        certificate.Principals.Any(p => ContainsIgnoreCase(p, deviceUuid)))
                    {
                        throw new CaProtocolException("Certificate metadata contains the device UUID.");
                    }
                }

                var identity = new EphemeralIdentity(key, certificate, metadata);
                _keys.Remove(key.KeyId);
                _identities[key.KeyId] = identity;
                return identity;
            }
            catch (Exception)
            {
                if (_keys.Remove(key.KeyId))
                {
                    key.Dispose();
                }
                throw;
            }
        }
    }

    /// <summary>Signs with the ephemeral key, or returns null when expired/unknown/destroyed.</summary>
    public byte[]? Sign(string keyId, ReadOnlySpan<byte> data, uint flags)
    {
        // Sign under the same lock as Destroy/DestroyAll so a lock can never race a signature and leave
        // the caller with a signature produced by a zeroed seed. Ed25519 signing is cheap.
        lock (_gate)
        {
            ExpireDueLocked();
            if (!_identities.TryGetValue(keyId, out var identity) ||
                identity.IsExpired(_time.GetUtcNow()))
            {
                return null;
            }
            return identity.Key.Key.Sign(data, flags);
        }
    }

    /// <summary>Drops identities as they approach <c>valid_before</c>; returns how many were removed.</summary>
    public int ExpireDue()
    {
        lock (_gate)
        {
            return ExpireDueLocked();
        }
    }

    public void Destroy(string keyId)
    {
        lock (_gate)
        {
            if (_identities.Remove(keyId, out var identity))
            {
                identity.Key.Dispose();
            }
            if (_keys.Remove(keyId, out var key))
            {
                key.Dispose();
            }
        }
    }

    /// <summary>Lock/logout: every seed and certificate mapping is destroyed immediately.</summary>
    public void DestroyAll()
    {
        lock (_gate)
        {
            _generation++;
            foreach (var identity in _identities.Values)
            {
                identity.Key.Dispose();
            }
            foreach (var key in _keys.Values)
            {
                key.Dispose();
            }
            _identities.Clear();
            _keys.Clear();
        }
    }

    /// <summary>Number of generated keys that have not been bound to a certificate yet.</summary>
    internal int PendingKeyCount
    {
        get
        {
            lock (_gate)
            {
                return _keys.Count;
            }
        }
    }

    internal byte[]? SeedCopyForTest(string keyId)
    {
        lock (_gate)
        {
            if (_identities.TryGetValue(keyId, out var identity))
            {
                return identity.Key.SeedCopy.ToArray();
            }
            return _keys.TryGetValue(keyId, out var key) ? key.SeedCopy.ToArray() : null;
        }
    }

    private int ExpireDueLocked()
    {
        var now = _time.GetUtcNow();
        var expired = _identities.Where(kv => kv.Value.IsExpired(now)).Select(kv => kv.Key).ToList();
        foreach (var keyId in expired)
        {
            _identities[keyId].Key.Dispose();
            _identities.Remove(keyId);
        }
        return expired.Count;
    }

    private static bool SameSet(IReadOnlyList<string> a, IReadOnlyList<string> b) =>
        a.Count == b.Count &&
        a.OrderBy(x => x, StringComparer.Ordinal).SequenceEqual(b.OrderBy(x => x, StringComparer.Ordinal));

    private static bool ContainsIgnoreCase(string? haystack, string needle) =>
        !string.IsNullOrEmpty(haystack) && haystack.Contains(needle, StringComparison.OrdinalIgnoreCase);

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _generation++;
            foreach (var identity in _identities.Values)
            {
                identity.Key.Dispose();
            }
            foreach (var key in _keys.Values)
            {
                key.Dispose();
            }
            _identities.Clear();
            _keys.Clear();
        }
    }
}
