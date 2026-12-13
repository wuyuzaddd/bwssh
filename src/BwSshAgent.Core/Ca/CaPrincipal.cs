using System.Text.RegularExpressions;

namespace BwSshAgent.Core.Ca;

/// <summary>Principal rules from <c>schemas/common.schema.json#/$defs/Principal</c>.</summary>
public static partial class CaPrincipal
{
    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9._-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex PrincipalPattern();

    /// <summary>True when the value is a syntactically valid SSH account principal (never a UUID).</summary>
    public static bool IsValid(string? value) =>
        !string.IsNullOrEmpty(value) &&
        PrincipalPattern().IsMatch(value) &&
        !IsUuid(value) &&
        !value.Contains(',') &&
        !value.Any(char.IsWhiteSpace);

    public static bool IsUuid(string? value) =>
        value is { Length: 36 } && Guid.TryParseExact(value, "D", out _);

    public static string Require(string? value, string field)
    {
        if (!IsValid(value))
        {
            throw new CaValidationException(
                $"{field} must be a valid SSH principal (1-64 chars, no UUID, whitespace or comma).");
        }
        return value!;
    }

    /// <summary>Validates and de-duplicates a principal list (1-16 entries).</summary>
    public static IReadOnlyList<string> RequireList(IEnumerable<string?> values, string field)
    {
        var result = new List<string>();
        foreach (var value in values)
        {
            var principal = Require(value, field);
            if (!result.Contains(principal, StringComparer.Ordinal))
            {
                result.Add(principal);
            }
        }
        if (result.Count == 0)
        {
            throw new CaValidationException($"{field} must contain at least one principal.");
        }
        if (result.Count > CaPolicy.MaxPrincipals)
        {
            throw new CaValidationException($"{field} must contain at most {CaPolicy.MaxPrincipals} principals.");
        }
        return result;
    }
}
