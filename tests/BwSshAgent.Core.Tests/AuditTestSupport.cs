using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;
using Json.Schema;

namespace BwSshAgent.Core.Tests;

/// <summary>Shared fixtures for the T78 audit tests; no secret ever leaves the temp directory.</summary>
internal static class AuditTestSupport
{
    public const string RequestId = "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123";

    // Outbox retention uses the system clock, so fixture events must stay inside the 7-day window
    // regardless of the calendar date on which the test suite runs.
    private static readonly DateTimeOffset FixtureStart = CreateFixtureStart();

    private static DateTimeOffset CreateFixtureStart()
    {
        var now = DateTimeOffset.UtcNow;
        return new DateTimeOffset(
            now.Year, now.Month, now.Day, now.Hour, now.Minute, 0, TimeSpan.Zero).AddMinutes(-30);
    }

    public static CaAuditContext Context(bool viaHop = false)
    {
        var context = CaTestData.Audit();
        if (!viaHop)
        {
            return context;
        }
        var hop = CaTestData.Targets().Resolve("prod-db-01", 22, true);
        return CaProvenance.Build(
            CaTestData.Profile(), CaTestData.DeviceUuid, "win-alice-01", "WINDOWS",
            new CaSshContext("prod-db-01", "alice", 22, "bastion-a", "vscode", "PROCESS_TREE"),
            hop);
    }

    public static CaAuditEvent Event(int minute = 0, bool viaHop = false)
    {
        var now = FixtureStart.AddMinutes(minute);
        return CaAuditEventFactory.RequestReceived(Context(viaHop), RequestId, ["deploy"], 300, now);
    }

    public static CaAuditEvent IssuedEvent(int minute = 0)
    {
        var now = FixtureStart.AddMinutes(minute);
        return CaAuditEventFactory.CertificateIssued(
            Context(), RequestId, Certificate(), 300, now);
    }

    public static CaAuditEvent FailedEvent(int minute = 0)
    {
        var now = FixtureStart.AddMinutes(minute);
        return CaAuditEventFactory.IssuanceFailed(
            Context(), RequestId, ["deploy"], 300, now, "issuance timed out");
    }

    public static CaAuditEvent CancelledEvent(int minute = 0)
    {
        var now = FixtureStart.AddMinutes(minute);
        return CaAuditEventFactory.RequestCancelled(
            Context(), RequestId, ["deploy"], 300, now, "cancelled by subject");
    }

    public static CaAuditEvent ExpiredEvent(int minute = 0)
    {
        var now = FixtureStart.AddMinutes(minute);
        return CaAuditEventFactory.RequestExpired(
            Context(), RequestId, ["deploy"], 300, now);
    }

    public static CaAuditEvent BreakGlassSucceededEvent(int minute = 0)
    {
        var now = new DateTimeOffset(2026, 12, 15, 6, minute, 0, TimeSpan.Zero);
        return CaAuditEventFactory.BreakGlassActivationSucceeded(
            Context(), RequestId, ["deploy"], 86400, "bge-2026-12-15-001",
            "1844674407370955162", "SHA256:" + new string('A', 43),
            "Primary CA outage; emergency maintenance access", "WINDOWS_HELLO",
            now, now.AddSeconds(5));
    }

    public static CaAuditEvent BreakGlassFailedEvent(int minute = 0, bool reauthenticated = false, string? method = null)
    {
        var now = new DateTimeOffset(2026, 12, 15, 6, minute, 0, TimeSpan.Zero);
        return CaAuditEventFactory.BreakGlassActivationFailed(
            Context(), RequestId, ["deploy"], 86400, "bge-2026-12-15-001",
            "1844674407370955162", "SHA256:" + new string('A', 43),
            "Primary CA outage; emergency maintenance access",
            reauthenticated, reauthenticated, reauthenticated ? method ?? "WINDOWS_HELLO" : null,
            "Local re-authentication failed", now, now.AddSeconds(2));
    }

    public static CaIssuedCertificate Certificate() => new()
    {
        Certificate = "ssh-ed25519-cert-v01@openssh.com AAAA",
        CaKeyId = "ca-test",
        Serial = "42",
        KeyId = "sshca:" + RequestId,
        Principals = ["deploy"],
        ValidAfter = new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.Zero),
        ValidBefore = new DateTimeOffset(2026, 12, 9, 8, 5, 0, TimeSpan.Zero),
        FingerprintSha256 = "SHA256:" + new string('A', 43),
        CertificateType = "user",
        CertificatePurpose = "STANDARD",
        IssuedAt = new DateTimeOffset(2026, 12, 9, 8, 0, 1, TimeSpan.Zero),
    };


    /// <summary>Builds a self-contained enrolled identity without the fake CA or ssh-keygen.</summary>
    public static CaDeviceIdentity Identity(
        string? deviceUuid = null,
        string clientType = "WINDOWS_GUI",
        bool approvalCapable = true)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=bwssh-device", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var uuid = deviceUuid ?? CaTestData.DeviceUuid;
        return new CaDeviceIdentity
        {
            DeviceUuid = uuid,
            Hostname = "win-alice-01",
            Platform = "WINDOWS",
            ClientType = clientType,
            SubjectUuid = CaTestData.SubjectUuid,
            SubjectAccount = "alice@corp.example.com",
            ApprovalCapable = approvalCapable,
            DeviceToken = "device-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"),
            TokenExpiresAt = DateTimeOffset.UtcNow.AddHours(8),
            RegisteredAt = DateTimeOffset.UtcNow,
            CaChainPem = [],
            Pfx = certificate.Export(X509ContentType.Pfx),
        };
    }

    public static CaTrustBundle Trust()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test-root", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var pem = Encoding.UTF8.GetBytes(certificate.ExportCertificatePem());
        return CaTrustBundle.FromPem(pem, Convert.ToHexString(SHA256.HashData(pem)).ToLowerInvariant());
    }

    public static async Task<CaDeviceIdentity> EnrollAsync(FakeCaServer ca, DeviceIdentityStore store)
    {
        using var client = ca.CreateClient();
        return await new CaEnrollmentService(client, store).EnrollAsync(
            CaTestData.Spec(), new CaEnrollmentToken(ca.EnrollmentToken, null, null), default);
    }

    public static string OutboxDirectory(CaTempDirectory directory) =>
        Path.Combine(directory.Path, "outbox");

    public static CaAuditOutbox CreateOutbox(
        CaTempDirectory directory,
        TimeProvider? time = null,
        ISecretProtector? protector = null,
        int maxEvents = 5000,
        long maxBytes = 4 << 20,
        TimeSpan? retention = null,
        bool plainText = false) =>
        new(new CaAuditOutboxOptions
        {
            Directory = OutboxDirectory(directory),
            Time = time ?? TimeProvider.System,
            Protector = protector,
            PlainText = plainText,
            MaxEvents = maxEvents,
            MaxBytes = maxBytes,
            Retention = retention ?? TimeSpan.FromDays(7),
        });
}

/// <summary>Loads the frozen contract schemas copied under <c>contract-schemas/</c>.</summary>
internal static class AuditSchema
{
    private const string BaseUri = "https://contract.local/schemas/";
    private static readonly IReadOnlyDictionary<string, JsonSchema> Schemas = LoadAll();
    private static readonly JsonSchema EventSchema = Schemas["audit-event.schema.json"];
    private static readonly JsonSchema BatchSchema = Schemas["audit-batch.schema.json"];
    private static readonly JsonSchema ContextSchema = Schemas["audit-context.schema.json"];
    private static readonly JsonSchema CertificateRequestSchema = Schemas["certificate-request.schema.json"];
    private static readonly JsonSchema LocalGrantSchema = Schemas["local-grant.schema.json"];
    private static readonly JsonSchema DeviceStatusSchema = Schemas["device-status.schema.json"];
    private static readonly JsonSchema DeviceLifecycleEventSchema = Schemas["device-lifecycle-event.schema.json"];

    private static Dictionary<string, JsonSchema> LoadAll()
    {
        var directory = Path.Combine(AppContext.BaseDirectory, "contract-schemas");
        var schemas = new Dictionary<string, JsonSchema>(StringComparer.Ordinal);
        foreach (var file in Directory.GetFiles(directory, "*.schema.json"))
        {
            var uri = new Uri(BaseUri + Path.GetFileName(file));
            var schema = JsonSchema.FromFile(file);
            SchemaRegistry.Global.Initialize(uri, schema);
            SchemaRegistry.Global.Register(uri, schema);
            schemas[Path.GetFileName(file)] = schema;
        }
        return schemas;
    }

    private static void Validate(JsonSchema schema, JsonNode instance, string what)
    {
        var result = schema.Evaluate(instance, new EvaluationOptions { OutputFormat = OutputFormat.List });
        Assert.True(result.IsValid, $"{what} does not match its contract schema: {result}");
    }

    public static void ValidateEvent(CaAuditEvent e) =>
        Validate(EventSchema, JsonNode.Parse(Serialize(e))!, "AuditEvent");

    public static void ValidateBatch(CaAuditEventBatch batch) =>
        Validate(BatchSchema, JsonNode.Parse(Serialize(batch))!, "AuditEventBatch");

    public static void ValidateContext(CaAuditContext context) =>
        Validate(ContextSchema, JsonNode.Parse(Serialize(context))!, "AuditContext");

    public static void ValidateCertificateRequest(CaCertificateRequestBody request, System.Text.Json.JsonSerializerOptions options) =>
        Validate(CertificateRequestSchema, JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(request, options))!,
            "CertificateRequest");

    public static void ValidateLocalGrant(CaLocalGrant grant, System.Text.Json.JsonSerializerOptions options) =>
        Validate(LocalGrantSchema, JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(grant, options))!,
            "LocalGrant");

    public static void ValidateDeviceStatus(CaDeviceStatus status) =>
        Validate(DeviceStatusSchema, JsonNode.Parse(Serialize(status))!, "DeviceStatus");

    public static void ValidateDeviceLifecycleEvent(CaDeviceLifecycleEvent evt) =>
        Validate(DeviceLifecycleEventSchema, JsonNode.Parse(Serialize(evt))!, "DeviceLifecycleEvent");

    public static void ValidateNamed(string schemaFile, string rawJson)
    {
        var hash = schemaFile.IndexOf('#');
        var file = hash < 0 ? schemaFile : schemaFile[..hash];
        var fragment = hash < 0 ? null : schemaFile[hash..];
        if (!Schemas.ContainsKey(file))
        {
            throw new InvalidOperationException($"Unknown contract schema {schemaFile}");
        }
        if (fragment != null)
        {
            var wrapper = JsonSchema.FromText(
                "{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"$ref\":\"" +
                BaseUri + file + fragment + "\"}");
            Validate(wrapper, JsonNode.Parse(rawJson)!, schemaFile);
            return;
        }
        Validate(Schemas[file], JsonNode.Parse(rawJson)!, schemaFile);
    }

    public static string Serialize<T>(T value) =>
        System.Text.Json.JsonSerializer.Serialize(value, CaAuditJson.Options);
}

/// <summary>
/// Shared Windows/Linux client AuditEvent field-name golden fixture. Both clients must emit exactly
/// the contract-visible client fields for REQUEST_RECEIVED and CERTIFICATE_ISSUED, never approval
/// or grant fields.
/// </summary>
internal static class AuditGolden
{
    private static readonly IReadOnlyList<string> RequestFields;
    private static readonly IReadOnlyList<string> IssuedFields;
    private static readonly IReadOnlyList<string> IssuanceFailedFields;
    private static readonly IReadOnlyList<string> RequestCancelledFields;
    private static readonly IReadOnlyList<string> RequestExpiredFields;
    private static readonly IReadOnlyList<string> BreakGlassSucceededFields;
    private static readonly IReadOnlyList<string> BreakGlassFailedFields;

    static AuditGolden()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "golden", "client-audit-fields.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        RequestFields = ReadFields(doc, "request_received_fields");
        IssuedFields = ReadFields(doc, "certificate_issued_fields");
        IssuanceFailedFields = ReadFields(doc, "issuance_failed_fields");
        RequestCancelledFields = ReadFields(doc, "request_cancelled_fields");
        RequestExpiredFields = ReadFields(doc, "request_expired_fields");
        BreakGlassSucceededFields = ReadFields(doc, "break_glass_activation_succeeded_fields");
        BreakGlassFailedFields = ReadFields(doc, "break_glass_activation_failed_fields");
    }

    private static IReadOnlyList<string> ReadFields(JsonDocument doc, string property) =>
        Sorted(doc.RootElement.GetProperty(property).EnumerateArray()
            .Select(e => e.GetString()!).ToList());

    private static IReadOnlyList<string> Sorted(IEnumerable<string> values) =>
        values.OrderBy(v => v, StringComparer.Ordinal).ToList();

    public static IReadOnlyList<string> FieldsFor(string eventType) => eventType switch
    {
        CaAuditEventTypes.RequestReceived => RequestFields,
        CaAuditEventTypes.CertificateIssued => IssuedFields,
        CaAuditEventTypes.IssuanceFailed => IssuanceFailedFields,
        CaAuditEventTypes.RequestCancelled => RequestCancelledFields,
        CaAuditEventTypes.RequestExpired => RequestExpiredFields,
        CaAuditEventTypes.BreakGlassActivation => BreakGlassFailedFields,
        _ => throw new InvalidOperationException($"No golden field list for client event {eventType}"),
    };

    public static IReadOnlyList<string> BreakGlassSucceededExpected => BreakGlassSucceededFields;

    public static IReadOnlyList<string> BreakGlassFailedExpected => BreakGlassFailedFields;

    public static void AssertClientEventFields(CaAuditEvent e)
    {
        var node = JsonNode.Parse(AuditSchema.Serialize(e))!.AsObject();
        var actual = Sorted(node.Select(p => p.Key));
        IReadOnlyList<string> expected;
        if (e.EventType == CaAuditEventTypes.BreakGlassActivation)
        {
            if (e.ActivationResult == CaBreakGlassConstants.ActivationResultSucceeded)
            {
                expected = BreakGlassSucceededFields;
            }
            else
            {
                expected = e.Reauthenticated == true && !string.IsNullOrEmpty(e.ReauthMethod)
                    ? Sorted(BreakGlassFailedFields.Concat(new[] { "Reauth_Method" }))
                    : BreakGlassFailedFields;
            }
        }
        else
        {
            expected = FieldsFor(e.EventType);
        }
        Assert.Equal(expected, actual);
        foreach (var forbidden in new[]
                 {
                     "Grant_ID", "Grant_Type", "Local_Grant_Status", "Auto_Sign", "Approver_UUID",
                     "Approval_Method", "ApprovedAt", "Approval_Assertion_Verified", "Approval_Authenticated_At",
                 })
        {
            Assert.False(node.ContainsKey(forbidden), $"client event must not contain {forbidden}");
        }
        Assert.False(e.EventType.StartsWith("APPROVAL_", StringComparison.Ordinal));
        Assert.DoesNotContain("LOCAL_GRANT", node.ToJsonString(), StringComparison.Ordinal);
    }
}

internal sealed class AuditHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    public List<(string Method, string Path, string? Idempotency, string Body)> Requests { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content?.ReadAsStringAsync(cancellationToken).GetAwaiter().GetResult() ?? "";
        request.Headers.TryGetValues("Idempotency-Key", out var keys);
        Requests.Add((
            request.Method.Method,
            request.RequestUri!.PathAndQuery,
            keys?.FirstOrDefault(),
            body));
        return Task.FromResult(respond(request));
    }
}
