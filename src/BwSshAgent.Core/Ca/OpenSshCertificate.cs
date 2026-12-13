using System.Buffers.Binary;
using System.Security.Cryptography;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// Parser for OpenSSH certificate lines (<c>ssh-*-cert-v01@openssh.com</c>, PROTOCOL.certkeys).
/// Only the fields the agent needs are exposed; signature verification of the CA signature is the
/// server's job, but the embedded public key, type, principals and validity are always checked here.
/// </summary>
public sealed class OpenSshCertificate
{
    public const string UserCertificate = "ssh-ed25519-cert-v01@openssh.com";
    public const string EcdsaP256Certificate = "ecdsa-sha2-nistp256-cert-v01@openssh.com";
    private const uint UserCertType = 1;
    private const uint HostCertType = 2;
    private const int MaxPrincipals = CaPolicy.MaxPrincipals;

    private OpenSshCertificate(
        string certificateType,
        string keyType,
        byte[] keyBlob,
        byte[] blob,
        string keyId,
        IReadOnlyList<string> principals,
        ulong serial,
        DateTimeOffset validAfter,
        DateTimeOffset validBefore,
        string? comment)
    {
        CertificateType = certificateType;
        KeyType = keyType;
        KeyBlob = keyBlob;
        Blob = blob;
        KeyId = keyId;
        Principals = principals;
        Serial = serial;
        ValidAfter = validAfter;
        ValidBefore = validBefore;
        Comment = comment;
    }

    /// <summary>Certificate algorithm string, e.g. <c>ssh-ed25519-cert-v01@openssh.com</c>.</summary>
    public string CertificateType { get; }

    /// <summary>Embedded plain public key type, e.g. <c>ssh-ed25519</c>.</summary>
    public string KeyType { get; }

    /// <summary>Embedded plain public key blob (what a signature must verify against).</summary>
    public byte[] KeyBlob { get; }

    /// <summary>Full certificate blob (what the agent returns as an identity).</summary>
    public byte[] Blob { get; }

    public string KeyId { get; }
    public IReadOnlyList<string> Principals { get; }
    public ulong Serial { get; }
    public DateTimeOffset ValidAfter { get; }
    public DateTimeOffset ValidBefore { get; }

    /// <summary>Optional trailing comment from the wire line. Never derived from a device UUID.</summary>
    public string? Comment { get; }

    public string PublicKeyLine
    {
        get
        {
            var body = Convert.ToBase64String(Blob);
            return string.IsNullOrWhiteSpace(Comment)
                ? $"{CertificateType} {body}"
                : $"{CertificateType} {body} {Comment}";
        }
    }

    public string Fingerprint => "SHA256:" + Convert.ToBase64String(SHA256.HashData(Blob)).TrimEnd('=');

    public bool IsUserCertificate => KeyId.Length > 0 && KeyType is "ssh-ed25519" or "ecdsa-sha2-nistp256";

    public bool IsCurrent(DateTimeOffset now) => now >= ValidAfter && now < ValidBefore;

    public bool IsExpired(DateTimeOffset now) => now >= ValidBefore;

    public static OpenSshCertificate Parse(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            throw new CaProtocolException("Empty certificate line.");
        }
        line = line.Trim();
        var firstSpace = line.IndexOf(' ');
        if (firstSpace <= 0)
        {
            throw new CaProtocolException("Certificate line is not 'type base64 [comment]'.");
        }
        var certType = line[..firstSpace];
        var rest = line[(firstSpace + 1)..];
        var secondSpace = rest.IndexOf(' ');
        var body = secondSpace < 0 ? rest : rest[..secondSpace];
        var comment = secondSpace < 0 ? null : rest[(secondSpace + 1)..].Trim();
        if (comment is { Length: 0 })
        {
            comment = null;
        }

        var (plainType, expectedCertType) = certType switch
        {
            UserCertificate => ("ssh-ed25519", UserCertificate),
            EcdsaP256Certificate => ("ecdsa-sha2-nistp256", EcdsaP256Certificate),
            _ => throw new CaProtocolException($"Unsupported certificate type '{certType}'."),
        };
        _ = expectedCertType;

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(body);
        }
        catch (FormatException ex)
        {
            throw new CaProtocolException("Certificate body is not valid base64.", ex);
        }

        var reader = new SshReader(blob);
        string innerType;
        try
        {
            innerType = reader.ReadUtf8();
            if (innerType != certType)
            {
                throw new CaProtocolException("Certificate type inside the blob does not match the wire type.");
            }
            _ = reader.ReadString(); // nonce

            // The public key fields follow the nonce without repeating the key type.
            var keyFields = new SshWriter();
            switch (plainType)
            {
                case "ssh-ed25519":
                    keyFields.WriteString(reader.ReadString());
                    break;
                case "ecdsa-sha2-nistp256":
                    keyFields.WriteString(reader.ReadString());
                    keyFields.WriteString(reader.ReadString());
                    break;
                default:
                    throw new CaProtocolException($"Unsupported embedded key type '{plainType}'.");
            }
            var keyBlob = new SshWriter().WriteString(plainType).WriteRaw(keyFields.ToArray()).ToArray();

            var serial = ReadUInt64(ref reader);
            var certKind = reader.ReadUInt32();
            if (certKind == HostCertType)
            {
                throw new CaProtocolException("Host certificates are not accepted as user identities.");
            }
            if (certKind != UserCertType)
            {
                throw new CaProtocolException($"Unknown certificate kind {certKind}.");
            }
            var keyId = reader.ReadUtf8();
            if (keyId.Length is 0 or > 128)
            {
                throw new CaProtocolException("Certificate key_id is missing or too long.");
            }

            var principalsField = reader.ReadString();
            var principals = ParsePrincipals(principalsField);

            var validAfter = ReadTime(ref reader, "valid_after");
            var validBefore = ReadTime(ref reader, "valid_before");
            if (validBefore <= validAfter)
            {
                throw new CaProtocolException("Certificate validity window is empty.");
            }

            // critical options, extensions, reserved, signature key, signature
            for (var i = 0; i < 5; i++)
            {
                _ = reader.ReadString();
            }
            if (!reader.End)
            {
                throw new CaProtocolException("Trailing bytes in certificate blob.");
            }

            return new OpenSshCertificate(
                certType, plainType, keyBlob, blob, keyId, principals, serial, validAfter, validBefore, comment);
        }
        catch (SshFormatException ex)
        {
            throw new CaProtocolException("Malformed certificate blob.", ex);
        }
    }

    private static IReadOnlyList<string> ParsePrincipals(ReadOnlySpan<byte> field)
    {
        var reader = new SshReader(field);
        var principals = new List<string>();
        while (!reader.End)
        {
            if (principals.Count >= MaxPrincipals)
            {
                throw new CaProtocolException($"Certificate has more than {MaxPrincipals} principals.");
            }
            principals.Add(reader.ReadUtf8());
        }
        if (principals.Count == 0)
        {
            throw new CaProtocolException("Certificate has no principals.");
        }
        return principals;
    }

    private static ulong ReadUInt64(ref SshReader reader)
    {
        var bytes = reader.ReadBytes(8);
        return BinaryPrimitives.ReadUInt64BigEndian(bytes);
    }

    private static DateTimeOffset ReadTime(ref SshReader reader, string field)
    {
        var value = ReadUInt64(ref reader);
        if (value > (ulong)DateTimeOffset.MaxValue.ToUnixTimeSeconds())
        {
            throw new CaProtocolException($"Certificate {field} is out of range.");
        }
        return DateTimeOffset.FromUnixTimeSeconds((long)value);
    }
}
