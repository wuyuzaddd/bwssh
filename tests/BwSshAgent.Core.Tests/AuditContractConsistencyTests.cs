using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// Contract-v1.4.0 audit consistency: the copied golden examples validate against the copied
/// schemas, invalid audit examples fail closed, and both Windows and Linux client audit records
/// share the same field golden fixture without approval/grant fields.
/// </summary>
public class AuditContractConsistencyTests
{
    private static string ExamplesDir => Path.Combine(AppContext.BaseDirectory, "contract-schemas", "examples");

    private static string SchemaFor(string fileName) => fileName switch
    {
        _ when fileName.StartsWith("audit-event.", StringComparison.Ordinal) => "audit-event.schema.json",
        _ when fileName.StartsWith("audit-batch.", StringComparison.Ordinal) => "audit-batch.schema.json",
        _ when fileName.StartsWith("certificate-request.", StringComparison.Ordinal) => "certificate-request.schema.json",
        _ when fileName.StartsWith("certificate-status.", StringComparison.Ordinal) => "certificate-status.schema.json",
        _ when fileName.StartsWith("device-lifecycle-event.", StringComparison.Ordinal) => "device-lifecycle-event.schema.json",
        _ when fileName.StartsWith("local-grant.", StringComparison.Ordinal) => "local-grant.schema.json",
        _ when fileName.StartsWith("approval-decision.", StringComparison.Ordinal) => "approval-decision.schema.json",
        _ when fileName.StartsWith("ca-public-key-bundle.", StringComparison.Ordinal) => "ca-public-key.schema.json",
        _ when fileName.StartsWith("device-enrollment.", StringComparison.Ordinal) => "device-enrollment.schema.json",
        _ when fileName.StartsWith("device-status.", StringComparison.Ordinal) => "device-status.schema.json",
        _ when fileName.StartsWith("pending-approval.", StringComparison.Ordinal) => "pending-approval.schema.json",
        _ => throw new InvalidOperationException($"No schema mapping for golden example {fileName}"),
    };

    [Fact]
    public void GoldenExamplesValidateAgainstV140Schemas()
    {
        var validated = 0;
        foreach (var path in Directory.GetFiles(ExamplesDir, "*.json").OrderBy(p => p, StringComparer.Ordinal))
        {
            var name = Path.GetFileName(path);
            if (name.EndsWith(".list.json", StringComparison.Ordinal))
            {
                continue;
            }
            AuditSchema.ValidateNamed(SchemaFor(name), File.ReadAllText(path));
            validated++;
        }
        Assert.True(validated >= 12, $"validated only {validated} golden examples");
    }

    [Fact]
    public void InvalidAuditExamplesAreRejectedByV140Schema()
    {
        var invalidDir = Path.Combine(ExamplesDir, "invalid");
        var rejected = 0;
        foreach (var path in Directory.GetFiles(invalidDir, "audit-event.*.json").OrderBy(p => p, StringComparer.Ordinal))
        {
            var name = Path.GetFileName(path);
            Assert.ThrowsAny<Exception>(() => AuditSchema.ValidateNamed(SchemaFor(name), File.ReadAllText(path)));
            rejected++;
        }
        Assert.True(rejected >= 4, $"rejected only {rejected} invalid audit examples");
    }

    [Fact]
    public void ClientGoldenFieldFixtureMatchesWindowsFactoryEvents()
    {
        var request = AuditTestSupport.Event(1);
        var issued = AuditTestSupport.IssuedEvent(2);
        AuditSchema.ValidateEvent(request);
        AuditSchema.ValidateEvent(issued);
        AuditGolden.AssertClientEventFields(request);
        AuditGolden.AssertClientEventFields(issued);

        Assert.Equal("STANDARD", issued.CertificatePurpose);
        foreach (var e in new[] { request, issued })
        {
            var wire = AuditSchema.Serialize(e);
            Assert.DoesNotContain("APPROVAL_", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Grant_ID", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Grant_Type", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Local_Grant_Status", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Auto_Sign", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("LOCAL_GRANT", wire, StringComparison.Ordinal);
        }
    }
}
