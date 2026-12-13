using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace BwSshAgent.Core.Ca;

/// <summary>A locally generated ECDSA P-256 device key plus its PKCS#10 CSR.</summary>
internal sealed class DeviceKeyPair
{
    public required byte[] PrivateKeyPkcs8 { get; init; }
    public required string CsrPem { get; init; }

    public void Clear() => CryptographicOperations.ZeroMemory(PrivateKeyPkcs8);
}

internal static class DeviceCsr
{
    /// <summary>
    /// Creates a fresh ECDSA P-256 key and a PKCS#10 CSR. The private key never leaves the device;
    /// the CSR subject carries only the hostname (never the device UUID).
    /// </summary>
    public static DeviceKeyPair Create(string hostname)
    {
        // Generate with .NET so the persisted PKCS#8 is guaranteed importable, then mirror the
        // private scalar into BouncyCastle for the PKCS#10 signature.
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        var parameters = ecdsa.ExportParameters(includePrivateParameters: true);

        var named = SecNamedCurves.GetByName("secp256r1");
        var domain = new ECDomainParameters(named.Curve, named.G, named.N, named.H);
        var d = new BigInteger(1, parameters.D);
        var privateKey = new ECPrivateKeyParameters(d, domain);
        var publicKey = new ECPublicKeyParameters(domain.G.Multiply(d).Normalize(), domain);
        var subject = new X509Name("CN=" + EscapeRdn(hostname));
        var request = new Pkcs10CertificationRequest(
            new Asn1SignatureFactory("SHA256withECDSA", privateKey), subject, publicKey, null);
        var der = request.GetEncoded();

        return new DeviceKeyPair
        {
            PrivateKeyPkcs8 = pkcs8,
            CsrPem = Pem(der, "CERTIFICATE REQUEST"),
        };
    }

    /// <summary>Parses and cryptographically verifies a PKCS#10 CSR (used by tests and by the CA simulator).</summary>
    public static Pkcs10CertificationRequest ParseAndVerify(string csrPem)
    {
        var request = new Pkcs10CertificationRequest(DecodePem(csrPem, "CERTIFICATE REQUEST"));
        if (!request.Verify())
        {
            throw new CaProtocolException("CSR signature does not verify.");
        }
        return request;
    }

    public static byte[] DecodePem(string pem, string label)
    {
        var begin = $"-----BEGIN {label}-----";
        var end = $"-----END {label}-----";
        var start = pem.IndexOf(begin, StringComparison.Ordinal);
        var stop = pem.IndexOf(end, StringComparison.Ordinal);
        if (start < 0 || stop < 0 || stop <= start)
        {
            throw new CaProtocolException($"Missing PEM block '{label}'.");
        }
        var body = pem[(start + begin.Length)..stop];
        return Convert.FromBase64String(string.Concat(body.Where(c => !char.IsWhiteSpace(c))));
    }

    public static string Pem(ReadOnlySpan<byte> der, string label)
    {
        var base64 = Convert.ToBase64String(der);
        var builder = new StringBuilder();
        builder.Append("-----BEGIN ").Append(label).Append("-----\n");
        for (var i = 0; i < base64.Length; i += 64)
        {
            builder.Append(base64.AsSpan(i, Math.Min(64, base64.Length - i))).Append('\n');
        }
        builder.Append("-----END ").Append(label).Append("-----\n");
        return builder.ToString();
    }

    private static string EscapeRdn(string value)
    {
        var safe = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            if (c is ',' or '+' or '"' or '\\' or '<' or '>' or ';' or '=')
            {
                safe.Append('\\');
            }
            safe.Append(c);
        }
        return safe.ToString();
    }

    /// <summary>Exports the ECDSA P-256 public key from a verified CSR (CA simulator).</summary>
    public static ECPublicKeyParameters PublicKey(Pkcs10CertificationRequest request) =>
        (ECPublicKeyParameters)request.GetPublicKey();
}
