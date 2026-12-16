using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

/// <summary>
/// Contract-v1.5.0 audit consistency: the copied golden examples validate against the copied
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
        "break-glass-entitlement.json" => "break-glass-entitlement.schema.json#/$defs/BreakGlassEntitlement",
        "break-glass-entitlement.revoke.json" => "break-glass-entitlement.schema.json#/$defs/BreakGlassEntitlementRevokeRequest",
        "break-glass-entitlement.revocation-response.json" =>
            "break-glass-entitlement.schema.json#/$defs/BreakGlassEntitlementRevocationResponse",
        _ when fileName.StartsWith("break-glass-entitlement.", StringComparison.Ordinal) =>
            "break-glass-entitlement.schema.json",
        _ => throw new InvalidOperationException($"No schema mapping for golden example {fileName}"),
    };

    private static readonly HashSet<string> SemanticOnlyInvalidExamples = new(StringComparer.Ordinal)
    {
        "audit-batch.break-glass-recorded-after-sent.json",
        "audit-event.break-glass-event-time-after-recorded.json",
        "audit-event.break-glass-non-strict-timestamp.json",
        "break-glass-entitlement.window-inverted.json",
        "break-glass-entitlement.window-non-strict-timestamp.json",
        "break-glass-entitlement.window-too-long.json",
    };

    [Fact]
    public void GoldenExamplesValidateAgainstV150Schemas()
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
        Assert.True(validated >= 25, $"validated only {validated} golden examples");
    }

    [Fact]
    public void InvalidAuditExamplesAreRejectedByV150Schema()
    {
        var invalidDir = Path.Combine(ExamplesDir, "invalid");
        var rejected = 0;
        foreach (var path in Directory.GetFiles(invalidDir, "*.json").OrderBy(p => p, StringComparer.Ordinal))
        {
            var name = Path.GetFileName(path);
            if (SemanticOnlyInvalidExamples.Contains(name))
            {
                continue;
            }
            Assert.ThrowsAny<Exception>(() => AuditSchema.ValidateNamed(SchemaFor(name), File.ReadAllText(path)));
            rejected++;
        }
        Assert.True(rejected >= 20, $"rejected only {rejected} invalid audit examples");
    }

    [Fact]
    public void BreakGlassSemanticInvalidExamplesAreRejectedByClientRules()
    {
        var invalidDir = Path.Combine(ExamplesDir, "invalid");

        var eventJson = File.ReadAllText(Path.Combine(invalidDir, "audit-event.break-glass-event-time-after-recorded.json"));
        var eventNode = System.Text.Json.JsonSerializer.Deserialize<CaAuditEvent>(eventJson, CaAuditJson.Options)!;
        Assert.ThrowsAny<CaException>(() => CaAuditEventValidator.Validate(eventNode));

        var batchJson = File.ReadAllText(Path.Combine(invalidDir, "audit-batch.break-glass-recorded-after-sent.json"));
        var batch = System.Text.Json.JsonSerializer.Deserialize<CaAuditEventBatch>(batchJson, CaAuditJson.Options)!;
        using var identity = new TestIdentityHandle(AuditTestSupport.Identity());
        using var signer = new CaAuditSigner(identity.Identity);
        Assert.ThrowsAny<CaException>(() =>
            signer.Sign(batch.BatchId, batch.SentAt, batch.Events));

        foreach (var name in new[]
                 {
                     "break-glass-entitlement.window-inverted.json",
                     "break-glass-entitlement.window-too-long.json",
                 })
        {
            var json = File.ReadAllText(Path.Combine(invalidDir, name));
            var entitlement = System.Text.Json.JsonSerializer.Deserialize<CaBreakGlassEntitlement>(
                json, CaJson.Options)!;
            Assert.ThrowsAny<CaException>(() => CaBreakGlassValidation.ValidateEntitlement(entitlement));
        }
    }

    private sealed class TestIdentityHandle(CaDeviceIdentity identity) : IDisposable
    {
        public CaDeviceIdentity Identity { get; } = identity;
        public void Dispose() => Identity.Clear();
    }

    [Fact]
    public void ClientGoldenFieldFixtureMatchesWindowsFactoryEventsForAllFiveLists()
    {
        var request = AuditTestSupport.Event(1);
        var issued = AuditTestSupport.IssuedEvent(2);
        var failed = AuditTestSupport.FailedEvent(3);
        var cancelled = AuditTestSupport.CancelledEvent(4);
        var expired = AuditTestSupport.ExpiredEvent(5);
        var events = new[] { request, issued, failed, cancelled, expired };
        Assert.Equal(
            [
                CaAuditEventTypes.RequestReceived,
                CaAuditEventTypes.CertificateIssued,
                CaAuditEventTypes.IssuanceFailed,
                CaAuditEventTypes.RequestCancelled,
                CaAuditEventTypes.RequestExpired,
            ],
            events.Select(e => e.EventType).ToArray());

        foreach (var e in events)
        {
            AuditSchema.ValidateEvent(e);
            AuditGolden.AssertClientEventFields(e);
        }

        Assert.Equal("STANDARD", issued.CertificatePurpose);
        foreach (var e in events)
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

    [Fact]
    public void BreakGlassGoldenFieldsMatchEmittedActivationEvents()
    {
        var succeeded = AuditTestSupport.BreakGlassSucceededEvent();
        var failed = AuditTestSupport.BreakGlassFailedEvent();
        var failedWithMethod = AuditTestSupport.BreakGlassFailedEvent(
            minute: 1, reauthenticated: true, method: "WINDOWS_HELLO");

        foreach (var e in new[] { succeeded, failed, failedWithMethod })
        {
            AuditSchema.ValidateEvent(e);
            AuditGolden.AssertClientEventFields(e);
            var wire = AuditSchema.Serialize(e);
            Assert.DoesNotContain("APPROVAL_", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Grant_ID", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Grant_Type", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Local_Grant_Status", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("Auto_Sign", wire, StringComparison.Ordinal);
            Assert.DoesNotContain("LOCAL_GRANT", wire, StringComparison.Ordinal);
            Assert.Null(e.CertificateSerial);
        }

        Assert.Equal(
            AuditGolden.BreakGlassSucceededExpected,
            JsonNode.Parse(AuditSchema.Serialize(succeeded))!.AsObject()
                .Select(p => p.Key).OrderBy(k => k, StringComparer.Ordinal).ToList());
        Assert.Equal(
            AuditGolden.BreakGlassFailedExpected,
            JsonNode.Parse(AuditSchema.Serialize(failed))!.AsObject()
                .Select(p => p.Key).OrderBy(k => k, StringComparer.Ordinal).ToList());
        Assert.NotNull(failedWithMethod.ReauthMethod);
        Assert.Null(failed.ReauthMethod);
    }
}
