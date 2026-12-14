using System.Text.RegularExpressions;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// Removes credentials and private key material from audit rejection messages, diagnostics and
/// exception text. Audit events themselves never carry secrets; this is defence in depth for the
/// operator-visible surface.
/// </summary>
public static partial class CaRedaction
{
    public const string Placeholder = "[REDACTED]";

    [GeneratedRegex(@"-----BEGIN [^-]+-----.*?-----END [^-]+-----", RegexOptions.Singleline)]
    private static partial Regex PemBlock();

    [GeneratedRegex(@"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")]
    private static partial Regex BearerToken();

    [GeneratedRegex(@"(?i)(""(?:device_token|access_token|refresh_token|token|authorization|password|secret)""\s*:\s*"")[^""]*("")")]
    private static partial Regex JsonSecret();

    [GeneratedRegex(@"(?i)\b(device_token|access_token|refresh_token|token|authorization|password|secret)=([^&\s]+)")]
    private static partial Regex FormSecret();

    [GeneratedRegex(@"[A-Za-z0-9+/]{200,}={0,2}")]
    private static partial Regex LongBase64();

    public static string Redact(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value ?? "";
        }
        var result = PemBlock().Replace(value, Placeholder);
        result = BearerToken().Replace(result, "Bearer " + Placeholder);
        result = JsonSecret().Replace(result, "$1" + Placeholder + "$2");
        result = FormSecret().Replace(result, "$1=" + Placeholder);
        result = LongBase64().Replace(result, Placeholder);
        return result;
    }
}
