using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// Wire models for contract v1.5.0 <c>AuditEvent</c>, <c>AuditEventBatch</c> and the batch receipt.
/// The schema is strict (<c>additionalProperties=false</c>); nullable fields are omitted rather than
/// serialized as null. No certificate blob, private key or bearer token is ever part of these models.
/// </summary>
public static class CaAuditJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    static CaAuditJson()
    {
        Options.Converters.Add(new UtcTimestampConverter());
        Options.Converters.Add(new NullableUtcTimestampConverter());
    }
}

/// <summary>RFC 3339 UTC with <c>Z</c> and trailing-zero-free fractional seconds (Go <c>time.RFC3339Nano</c>).</summary>
public sealed class UtcTimestampConverter : JsonConverter<DateTimeOffset>
{
    public const string Format = "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'";

    public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        if (value == null ||
            !DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed))
        {
            throw new JsonException("timestamp is not RFC 3339");
        }
        return parsed.ToUniversalTime();
    }

    public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options) =>
        writer.WriteStringValue(FormatTimestamp(value));

    public static string FormatTimestamp(DateTimeOffset value) =>
        value.UtcDateTime.ToString(Format, CultureInfo.InvariantCulture);
}

/// <summary>Nullable timestamp converter so omitted optional fields stay omitted.</summary>
public sealed class NullableUtcTimestampConverter : JsonConverter<DateTimeOffset?>
{
    private static readonly UtcTimestampConverter Inner = new();

    public override bool HandleNull => true;

    public override DateTimeOffset? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        return Inner.Read(ref reader, typeof(DateTimeOffset), options);
    }

    public override void Write(Utf8JsonWriter writer, DateTimeOffset? value, JsonSerializerOptions options)
    {
        if (value is null)
        {
            writer.WriteNullValue();
            return;
        }
        Inner.Write(writer, value.Value, options);
    }
}

/// <summary>One contract <c>AuditEvent</c>. Field names are frozen by the schema.</summary>
public sealed record CaAuditEvent
{
    [JsonPropertyName("SchemaVersion")] public string SchemaVersion { get; init; } = CaAuditEventRules.SchemaVersion;
    [JsonPropertyName("EventID")] public required string EventId { get; init; }
    [JsonPropertyName("RequestID")] public required string RequestId { get; init; }
    [JsonPropertyName("EventType")] public required string EventType { get; init; }
    [JsonPropertyName("EventTime")] public required DateTimeOffset EventTime { get; init; }
    [JsonPropertyName("RecordedAt")] public required DateTimeOffset RecordedAt { get; init; }
    [JsonPropertyName("ConnectionMode")] public required string ConnectionMode { get; init; }
    [JsonPropertyName("Subject_UUID")] public required string SubjectUuid { get; init; }
    [JsonPropertyName("Subject_Account")] public required string SubjectAccount { get; init; }
    [JsonPropertyName("Subject_Type")] public required string SubjectType { get; init; }
    [JsonPropertyName("Subject_Owner_UUID")] public string? SubjectOwnerUuid { get; init; }
    [JsonPropertyName("Approver_Device_UUID")] public string? ApproverDeviceUuid { get; init; }
    [JsonPropertyName("Initiator_UUID")] public required string InitiatorUuid { get; init; }
    [JsonPropertyName("Initiator_Hostname")] public required string InitiatorHostname { get; init; }
    [JsonPropertyName("Initiator_IP")] public required string InitiatorIp { get; init; }
    [JsonPropertyName("Initiator_Platform")] public string? InitiatorPlatform { get; init; }
    [JsonPropertyName("Initiator_Account")] public string? InitiatorAccount { get; init; }
    [JsonPropertyName("Target_UUID")] public required string TargetUuid { get; init; }
    [JsonPropertyName("Target_Hostname")] public required string TargetHostname { get; init; }
    [JsonPropertyName("Target_IP")] public required string TargetIp { get; init; }
    [JsonPropertyName("App_Context")] public required string AppContext { get; init; }
    [JsonPropertyName("App_Context_Source")] public required string AppContextSource { get; init; }
    [JsonPropertyName("TransportHop_UUID")] public string? TransportHopUuid { get; init; }
    [JsonPropertyName("TransportHop_Hostname")] public string? TransportHopHostname { get; init; }
    [JsonPropertyName("TransportHop_IP")] public string? TransportHopIp { get; init; }
    [JsonPropertyName("TransportHop_Session_ID")] public string? TransportHopSessionId { get; init; }
    [JsonPropertyName("Observed_Source_IP")] public string? ObservedSourceIp { get; init; }
    [JsonPropertyName("Declared_Initiator_IP")] public string? DeclaredInitiatorIp { get; init; }
    [JsonPropertyName("Declared_TransportHop_IP")] public string? DeclaredTransportHopIp { get; init; }
    [JsonPropertyName("Effective_Public_IP")] public string? EffectivePublicIp { get; init; }
    [JsonPropertyName("IP_Resolution")] public string? IpResolution { get; init; }
    [JsonPropertyName("Declared_IP_Class")] public string? DeclaredIpClass { get; init; }
    [JsonPropertyName("Observed_IP_Class")] public string? ObservedIpClass { get; init; }
    [JsonPropertyName("Principals")] public required IReadOnlyList<string> Principals { get; init; }
    [JsonPropertyName("Certificate_Purpose")] public string? CertificatePurpose { get; init; }
    [JsonPropertyName("TTL_Seconds")] public required int TtlSeconds { get; init; }
    [JsonPropertyName("PublicKey_Algorithm")] public string? PublicKeyAlgorithm { get; init; }
    [JsonPropertyName("PublicKey_Fingerprint_SHA256")] public string? PublicKeyFingerprintSha256 { get; init; }
    [JsonPropertyName("Certificate_Serial")] public string? CertificateSerial { get; init; }
    [JsonPropertyName("Break_Glass_Entitlement_ID")] public string? BreakGlassEntitlementId { get; init; }
    [JsonPropertyName("Cached_Certificate_Serial")] public string? CachedCertificateSerial { get; init; }
    [JsonPropertyName("Activation_Result")] public string? ActivationResult { get; init; }
    [JsonPropertyName("Activation_Mode")] public string? ActivationMode { get; init; }
    [JsonPropertyName("Activation_Reason")] public string? ActivationReason { get; init; }
    [JsonPropertyName("Failure_Reason")] public string? FailureReason { get; init; }
    [JsonPropertyName("Reauthenticated")] public bool? Reauthenticated { get; init; }
    [JsonPropertyName("Explicit_Confirmed")] public bool? ExplicitConfirmed { get; init; }
    [JsonPropertyName("Reauth_Method")] public string? ReauthMethod { get; init; }
    [JsonPropertyName("Certificate_Key_ID")] public string? CertificateKeyId { get; init; }
    [JsonPropertyName("CA_Key_ID")] public string? CaKeyId { get; init; }
    [JsonPropertyName("Certificate_Valid_After")] public DateTimeOffset? CertificateValidAfter { get; init; }
    [JsonPropertyName("Certificate_Valid_Before")] public DateTimeOffset? CertificateValidBefore { get; init; }
    [JsonPropertyName("Approver_UUID")] public string? ApproverUuid { get; init; }
    [JsonPropertyName("Approver_Account")] public string? ApproverAccount { get; init; }
    [JsonPropertyName("Approval_Method")] public string? ApprovalMethod { get; init; }
    [JsonPropertyName("ApprovedAt")] public DateTimeOffset? ApprovedAt { get; init; }
    [JsonPropertyName("Grant_ID")] public string? GrantId { get; init; }
    [JsonPropertyName("Grant_Type")] public string? GrantType { get; init; }
    [JsonPropertyName("Local_Grant_Status")] public string? LocalGrantStatus { get; init; }
    [JsonPropertyName("Auto_Sign")] public bool? AutoSign { get; init; }
    [JsonPropertyName("Approval_Assertion_Verified")] public bool? ApprovalAssertionVerified { get; init; }
    [JsonPropertyName("Approval_Authenticated_At")] public DateTimeOffset? ApprovalAuthenticatedAt { get; init; }
    [JsonPropertyName("AttemptedAt")] public DateTimeOffset? AttemptedAt { get; init; }
    [JsonPropertyName("Decision_Reason")] public string? DecisionReason { get; init; }
    [JsonPropertyName("Routing_Denial_Reason")] public string? RoutingDenialReason { get; init; }
    [JsonPropertyName("Remembered_Authorization")] public bool? RememberedAuthorization { get; init; }
    [JsonPropertyName("Policy_ID")] public string? PolicyId { get; init; }
    [JsonPropertyName("Policy_Decision")] public string? PolicyDecision { get; init; }
    [JsonPropertyName("Policy_Reasons")] public IReadOnlyList<string>? PolicyReasons { get; init; }
    [JsonPropertyName("Request_Origin")] public required string RequestOrigin { get; init; }
    [JsonPropertyName("Attestation_Verified")] public bool? AttestationVerified { get; init; }
    [JsonPropertyName("Prev_Record_Hash")] public string? PrevRecordHash { get; init; }
    [JsonPropertyName("Record_Hash")] public string? RecordHash { get; init; }
}

public sealed class CaAuditEventBatch
{
    [JsonPropertyName("batch_id")] public required string BatchId { get; init; }
    [JsonPropertyName("device_uuid")] public required string DeviceUuid { get; init; }
    [JsonPropertyName("sent_at")] public required DateTimeOffset SentAt { get; init; }
    [JsonPropertyName("events")] public required IReadOnlyList<CaAuditEvent> Events { get; init; }
    [JsonPropertyName("signature")] public required CaAuditBatchSignature Signature { get; init; }
}

public sealed class CaAuditBatchSignature
{
    [JsonPropertyName("algorithm")] public required string Algorithm { get; init; }
    [JsonPropertyName("key_id")] public required string KeyId { get; init; }
    [JsonPropertyName("signature")] public required string Signature { get; init; }
    [JsonPropertyName("signed_at")] public required DateTimeOffset SignedAt { get; init; }
    [JsonPropertyName("batch_hash")] public required string BatchHash { get; init; }
}

public sealed class CaAuditBatchReceipt
{
    [JsonPropertyName("batch_id")] public required string BatchId { get; init; }
    [JsonPropertyName("accepted")] public required int Accepted { get; init; }
    [JsonPropertyName("duplicates")] public required int Duplicates { get; init; }
    [JsonPropertyName("rejected")] public required IReadOnlyList<CaAuditBatchRejection> Rejected { get; init; }
}

public sealed class CaAuditBatchRejection
{
    [JsonPropertyName("event_id")] public required string EventId { get; init; }
    [JsonPropertyName("code")] public required string Code { get; init; }
    [JsonPropertyName("message")] public required string Message { get; init; }
}

/// <summary>Stable event type values from <c>schemas/audit-event.schema.json</c>.</summary>
public static class CaAuditEventTypes
{
    public const string RequestReceived = "REQUEST_RECEIVED";
    public const string ApprovalGranted = "APPROVAL_GRANTED";
    public const string ApprovalDenied = "APPROVAL_DENIED";
    public const string ApprovalRoutingDenied = "APPROVAL_ROUTING_DENIED";
    public const string CertificateIssued = "CERTIFICATE_ISSUED";
    public const string IssuanceFailed = "ISSUANCE_FAILED";
    public const string RequestExpired = "REQUEST_EXPIRED";
    public const string RequestCancelled = "REQUEST_CANCELLED";
    public const string CertificateRevoked = "CERTIFICATE_REVOKED";
    public const string BreakGlassActivation = "BREAK_GLASS_ACTIVATION";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        RequestReceived, ApprovalGranted, ApprovalDenied, ApprovalRoutingDenied, CertificateIssued,
        IssuanceFailed, RequestExpired, RequestCancelled, CertificateRevoked, BreakGlassActivation,
    };
}
