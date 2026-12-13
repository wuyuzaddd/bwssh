using System.Globalization;
using System.Text;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// RFC 8785 JSON Canonicalization Scheme (JCS) for the subset used by the audit batch contract.
/// UTF-8 output, object keys sorted by UTF-16 code units, no insignificant whitespace, minimal string
/// escaping, ECMAScript number formatting. Duplicate object keys and trailing values are rejected so one
/// wire document maps to exactly one canonical byte string.
/// </summary>
public static class CaAuditCanonicalJson
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static byte[] Canonicalize(ReadOnlySpan<byte> utf8Json)
    {
        string text;
        try
        {
            text = StrictUtf8.GetString(utf8Json);
        }
        catch (DecoderFallbackException ex)
        {
            throw new CaAuditCanonicalException("canonical JSON is not valid UTF-8", ex);
        }
        return Canonicalize(text);
    }

    public static byte[] Canonicalize(string json)
    {
        var value = new Parser(json).ParseDocument();
        var builder = new StringBuilder(json.Length);
        WriteValue(builder, value);
        return StrictUtf8.GetBytes(builder.ToString());
    }

    private static void WriteValue(StringBuilder output, JsonValue value)
    {
        switch (value)
        {
            case JsonNull:
                output.Append("null");
                break;
            case JsonBool boolean:
                output.Append(boolean.Value ? "true" : "false");
                break;
            case JsonString text:
                WriteString(output, text.Value);
                break;
            case JsonNumber number:
                output.Append(CanonicalNumber(number.Raw));
                break;
            case JsonArray array:
                output.Append('[');
                for (var i = 0; i < array.Items.Count; i++)
                {
                    if (i > 0)
                    {
                        output.Append(',');
                    }
                    WriteValue(output, array.Items[i]);
                }
                output.Append(']');
                break;
            case JsonObject obj:
                output.Append('{');
                var keys = obj.Members.Keys.ToArray();
                Array.Sort(keys, StringComparer.Ordinal);
                for (var i = 0; i < keys.Length; i++)
                {
                    if (i > 0)
                    {
                        output.Append(',');
                    }
                    WriteString(output, keys[i]);
                    output.Append(':');
                    WriteValue(output, obj.Members[keys[i]]);
                }
                output.Append('}');
                break;
            default:
                throw new CaAuditCanonicalException("unsupported JSON value");
        }
    }

    /// <summary>The RFC 8785 minimal escape set; bytes above 0x1f are written as UTF-8, never HTML-escaped.</summary>
    private static void WriteString(StringBuilder output, string value)
    {
        output.Append('"');
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            switch (c)
            {
                case '"':
                    output.Append("\\\"");
                    break;
                case '\\':
                    output.Append("\\\\");
                    break;
                case '\b':
                    output.Append("\\b");
                    break;
                case '\f':
                    output.Append("\\f");
                    break;
                case '\n':
                    output.Append("\\n");
                    break;
                case '\r':
                    output.Append("\\r");
                    break;
                case '\t':
                    output.Append("\\t");
                    break;
                default:
                    if (c < 0x20)
                    {
                        output.Append("\\u");
                        output.Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        // Surrogate pairs are already validated by the parser and copied verbatim.
                        output.Append(c);
                    }
                    break;
            }
        }
        output.Append('"');
    }

    /// <summary>ECMAScript Number::toString rules required by RFC 8785.</summary>
    internal static string CanonicalNumber(string raw)
    {
        if (!double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var value) ||
            !double.IsFinite(value))
        {
            throw new CaAuditCanonicalException($"canonical number '{raw}' is not finite");
        }
        if (value == 0)
        {
            return "0";
        }

        var negative = value < 0;
        value = Math.Abs(value);
        var roundTrip = value.ToString("R", CultureInfo.InvariantCulture);

        string mantissa;
        var exponent = 0;
        var exponentIndex = roundTrip.IndexOfAny(['E', 'e']);
        if (exponentIndex >= 0)
        {
            mantissa = roundTrip[..exponentIndex];
            if (!int.TryParse(roundTrip[(exponentIndex + 1)..], NumberStyles.AllowLeadingSign,
                    CultureInfo.InvariantCulture, out exponent))
            {
                throw new CaAuditCanonicalException($"canonical number '{raw}' has an invalid exponent");
            }
        }
        else
        {
            mantissa = roundTrip;
        }

        var dotIndex = mantissa.IndexOf('.');
        var decimalPoint = (dotIndex >= 0 ? dotIndex : mantissa.Length) + exponent;
        var digits = dotIndex >= 0 ? mantissa.Remove(dotIndex, 1) : mantissa;

        var firstNonZero = 0;
        while (firstNonZero < digits.Length && digits[firstNonZero] == '0')
        {
            firstNonZero++;
        }
        if (firstNonZero == digits.Length)
        {
            return "0";
        }
        var n = decimalPoint - firstNonZero;
        digits = digits[firstNonZero..].TrimEnd('0');
        var k = digits.Length;

        string output;
        if (k <= n && n <= 21)
        {
            output = digits + new string('0', n - k);
        }
        else if (0 < n && n <= 21)
        {
            output = digits[..n] + "." + digits[n..];
        }
        else if (-6 < n && n <= 0)
        {
            output = "0." + new string('0', -n) + digits;
        }
        else
        {
            output = digits[..1];
            if (digits.Length > 1)
            {
                output += "." + digits[1..];
            }
            var e = n - 1;
            output += e >= 0 ? "e+" + e.ToString(CultureInfo.InvariantCulture)
                             : "e-" + (-e).ToString(CultureInfo.InvariantCulture);
        }
        return negative ? "-" + output : output;
    }

    private abstract record JsonValue;

    private sealed record JsonNull : JsonValue;

    private sealed record JsonBool(bool Value) : JsonValue;

    private sealed record JsonString(string Value) : JsonValue;

    private sealed record JsonNumber(string Raw) : JsonValue;

    private sealed record JsonArray(List<JsonValue> Items) : JsonValue;

    private sealed record JsonObject(Dictionary<string, JsonValue> Members) : JsonValue;

    private sealed class Parser(string text)
    {
        private int _index;

        public JsonValue ParseDocument()
        {
            SkipWhitespace();
            var value = ParseValue();
            SkipWhitespace();
            if (_index != text.Length)
            {
                throw new CaAuditCanonicalException("canonical JSON contains trailing data");
            }
            return value;
        }

        private JsonValue ParseValue()
        {
            if (_index >= text.Length)
            {
                throw new CaAuditCanonicalException("canonical JSON ended unexpectedly");
            }
            return text[_index] switch
            {
                '{' => ParseObject(),
                '[' => ParseArray(),
                '"' => new JsonString(ParseString()),
                't' => ParseLiteral("true", new JsonBool(true)),
                'f' => ParseLiteral("false", new JsonBool(false)),
                'n' => ParseLiteral("null", new JsonNull()),
                '-' or >= '0' and <= '9' => ParseNumber(),
                _ => throw new CaAuditCanonicalException($"unexpected canonical JSON character '{text[_index]}'"),
            };
        }

        private JsonValue ParseLiteral(string literal, JsonValue value)
        {
            if (_index + literal.Length > text.Length ||
                !text.AsSpan(_index, literal.Length).SequenceEqual(literal))
            {
                throw new CaAuditCanonicalException("invalid canonical JSON literal");
            }
            _index += literal.Length;
            return value;
        }

        private JsonObject ParseObject()
        {
            _index++; // {
            var members = new Dictionary<string, JsonValue>(StringComparer.Ordinal);
            SkipWhitespace();
            if (Peek('}'))
            {
                _index++;
                return new JsonObject(members);
            }
            while (true)
            {
                SkipWhitespace();
                if (!Peek('"'))
                {
                    throw new CaAuditCanonicalException("canonical JSON object key is not a string");
                }
                var key = ParseString();
                if (!members.TryAdd(key, null!))
                {
                    throw new CaAuditCanonicalException($"canonical JSON contains duplicate object key \"{key}\"");
                }
                SkipWhitespace();
                Expect(':');
                SkipWhitespace();
                members[key] = ParseValue();
                SkipWhitespace();
                if (Peek(','))
                {
                    _index++;
                    continue;
                }
                Expect('}');
                return new JsonObject(members);
            }
        }

        private JsonArray ParseArray()
        {
            _index++; // [
            var items = new List<JsonValue>();
            SkipWhitespace();
            if (Peek(']'))
            {
                _index++;
                return new JsonArray(items);
            }
            while (true)
            {
                SkipWhitespace();
                items.Add(ParseValue());
                SkipWhitespace();
                if (Peek(','))
                {
                    _index++;
                    continue;
                }
                Expect(']');
                return new JsonArray(items);
            }
        }

        private string ParseString()
        {
            Expect('"');
            var builder = new StringBuilder();
            while (_index < text.Length)
            {
                var c = text[_index++];
                if (c == '"')
                {
                    return builder.ToString();
                }
                if (c == '\\')
                {
                    if (_index >= text.Length)
                    {
                        throw new CaAuditCanonicalException("canonical JSON string escape is truncated");
                    }
                    var escape = text[_index++];
                    switch (escape)
                    {
                        case '"': builder.Append('"'); break;
                        case '\\': builder.Append('\\'); break;
                        case '/': builder.Append('/'); break;
                        case 'b': builder.Append('\b'); break;
                        case 'f': builder.Append('\f'); break;
                        case 'n': builder.Append('\n'); break;
                        case 'r': builder.Append('\r'); break;
                        case 't': builder.Append('\t'); break;
                        case 'u': AppendUnicodeEscape(builder); break;
                        default:
                            throw new CaAuditCanonicalException($"invalid canonical JSON escape '\\{escape}'");
                    }
                    continue;
                }
                if (c < 0x20)
                {
                    throw new CaAuditCanonicalException("canonical JSON string contains a raw control character");
                }
                if (char.IsHighSurrogate(c))
                {
                    if (_index >= text.Length || !char.IsLowSurrogate(text[_index]))
                    {
                        throw new CaAuditCanonicalException("canonical JSON contains a lone high surrogate");
                    }
                    builder.Append(c);
                    builder.Append(text[_index++]);
                    continue;
                }
                if (char.IsLowSurrogate(c))
                {
                    throw new CaAuditCanonicalException("canonical JSON contains a lone low surrogate");
                }
                builder.Append(c);
            }
            throw new CaAuditCanonicalException("canonical JSON string is not closed");
        }

        private void AppendUnicodeEscape(StringBuilder builder)
        {
            if (_index + 4 > text.Length)
            {
                throw new CaAuditCanonicalException("canonical JSON unicode escape is truncated");
            }
            var code = ParseHex4();
            if (char.IsHighSurrogate((char)code))
            {
                if (_index + 6 > text.Length || text[_index] != '\\' || text[_index + 1] != 'u')
                {
                    throw new CaAuditCanonicalException("canonical JSON contains a lone high surrogate escape");
                }
                _index += 2;
                var low = ParseHex4();
                if (!char.IsLowSurrogate((char)low))
                {
                    throw new CaAuditCanonicalException("canonical JSON contains an invalid surrogate pair");
                }
                builder.Append((char)code);
                builder.Append((char)low);
                return;
            }
            if (char.IsLowSurrogate((char)code))
            {
                throw new CaAuditCanonicalException("canonical JSON contains a lone low surrogate escape");
            }
            builder.Append((char)code);
        }

        private int ParseHex4()
        {
            var value = 0;
            for (var i = 0; i < 4; i++)
            {
                var c = text[_index++];
                value = (value << 4) | c switch
                {
                    >= '0' and <= '9' => c - '0',
                    >= 'a' and <= 'f' => c - 'a' + 10,
                    >= 'A' and <= 'F' => c - 'A' + 10,
                    _ => throw new CaAuditCanonicalException("canonical JSON has a non-hex unicode escape"),
                };
            }
            return value;
        }

        private JsonNumber ParseNumber()
        {
            var start = _index;
            if (Peek('-'))
            {
                _index++;
            }
            if (_index >= text.Length)
            {
                throw new CaAuditCanonicalException("canonical JSON number is truncated");
            }
            if (Peek('0'))
            {
                _index++;
                if (_index < text.Length && char.IsAsciiDigit(text[_index]))
                {
                    throw new CaAuditCanonicalException("canonical JSON number has a leading zero");
                }
            }
            else
            {
                if (!char.IsAsciiDigit(text[_index]))
                {
                    throw new CaAuditCanonicalException("canonical JSON number has no integer part");
                }
                while (_index < text.Length && char.IsAsciiDigit(text[_index]))
                {
                    _index++;
                }
            }
            if (Peek('.'))
            {
                _index++;
                if (_index >= text.Length || !char.IsAsciiDigit(text[_index]))
                {
                    throw new CaAuditCanonicalException("canonical JSON number has an empty fraction");
                }
                while (_index < text.Length && char.IsAsciiDigit(text[_index]))
                {
                    _index++;
                }
            }
            if (_index < text.Length && (text[_index] == 'e' || text[_index] == 'E'))
            {
                _index++;
                if (_index < text.Length && (text[_index] == '+' || text[_index] == '-'))
                {
                    _index++;
                }
                if (_index >= text.Length || !char.IsAsciiDigit(text[_index]))
                {
                    throw new CaAuditCanonicalException("canonical JSON number has an empty exponent");
                }
                while (_index < text.Length && char.IsAsciiDigit(text[_index]))
                {
                    _index++;
                }
            }
            return new JsonNumber(text[start.._index]);
        }

        private void SkipWhitespace()
        {
            while (_index < text.Length && text[_index] is ' ' or '\t' or '\n' or '\r')
            {
                _index++;
            }
        }

        private bool Peek(char c) => _index < text.Length && text[_index] == c;

        private void Expect(char c)
        {
            if (!Peek(c))
            {
                throw new CaAuditCanonicalException($"canonical JSON expected '{c}'");
            }
            _index++;
        }
    }
}

/// <summary>A JSON document cannot be canonicalized under RFC 8785.</summary>
public sealed class CaAuditCanonicalException(string message, Exception? inner = null)
    : CaException(message, inner);
