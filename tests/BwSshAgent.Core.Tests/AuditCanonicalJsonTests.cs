using System.Text;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

/// <summary>RFC 8785 JCS vectors exercised through the same canonicalizer the audit batch uses.</summary>
public class AuditCanonicalJsonTests
{
    [Theory]
    [InlineData("1", "1")]
    [InlineData("1.0", "1")]
    [InlineData("-0", "0")]
    [InlineData("0.1", "0.1")]
    [InlineData("0.000001", "0.000001")]
    [InlineData("1e-7", "1e-7")]
    [InlineData("1e21", "1e+21")]
    [InlineData("1e20", "100000000000000000000")]
    [InlineData("1.5e-7", "1.5e-7")]
    [InlineData("1E+30", "1e+30")]
    [InlineData("5e-324", "5e-324")]
    [InlineData("1.7976931348623157e308", "1.7976931348623157e+308")]
    [InlineData("9007199254740993", "9007199254740992")]
    [InlineData("123.456", "123.456")]
    public void NumbersUseEcmaScriptFormatting(string raw, string canonical) =>
        Assert.Equal(canonical, CaAuditCanonicalJson.CanonicalNumber(raw));

    [Fact]
    public void KeysSortByUtf16CodeUnits()
    {
        var canonical = Encoding.UTF8.GetString(
            CaAuditCanonicalJson.Canonicalize("{\"\\uFFFF\":1,\"\\uD800\\uDC00\":2,\"z\":3}"));

        // U+10000 encodes as D800 DC00, so it sorts before U+FFFF in UTF-16 order.
        Assert.Equal("{\"z\":3,\"𐀀\":2,\"￿\":1}", canonical);
    }

    [Fact]
    public void StringsUseMinimalEscapesAndNoHtmlEscaping()
    {
        var canonical = Encoding.UTF8.GetString(CaAuditCanonicalJson.Canonicalize(
            "{\"s\":\"<&>\\\"\\\\\\b\\f\\n\\r\\t\\u0000\\u001f\\u00e9\"}"));

        Assert.Equal("{\"s\":\"<&>\\\"\\\\\\b\\f\\n\\r\\t\\u0000\\u001fé\"}", canonical);
    }

    [Fact]
    public void OutputHasNoInsignificantWhitespace()
    {
        var canonical = Encoding.UTF8.GetString(
            CaAuditCanonicalJson.Canonicalize("{ \"b\" : [ 1 , 2 ] , \"a\" : true }"));
        Assert.Equal("{\"a\":true,\"b\":[1,2]}", canonical);
    }

    [Theory]
    [InlineData("{\"a\":1,\"a\":2}")]
    [InlineData("{} trailing")]
    [InlineData("{\"a\":01}")]
    [InlineData("{\"a\":1,}")]
    [InlineData("{\"a\":\"\\uD800\"}")]
    [InlineData("{\"a\":\"raw\ncontrol\"}")]
    public void MalformedOrAmbiguousDocumentsAreRejected(string json) =>
        Assert.Throws<CaAuditCanonicalException>(() => CaAuditCanonicalJson.Canonicalize(json));

    [Fact]
    public void TrailingJsonValueIsRejected() =>
        Assert.Throws<CaAuditCanonicalException>(() => CaAuditCanonicalJson.Canonicalize("{}[]"));
}
