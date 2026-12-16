using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace BwSshAgent.Core.Ca;

/// <summary>Contract constants and validation rules for <c>schemas/audit-event.schema.json</c>.</summary>
public static partial class CaAuditEventRules
{
    public const string SchemaVersion = "1.0";
    public const int MinTtlSeconds = 60;
    public const int MaxTtlSeconds = 604800;
    public const int MaxPrincipals = 16;
    public const int MaxEventBytes = 64 * 1024;
    public const int MaxDecisionReason = 1024;
    public const int MaxRejectionMessage = 512;

    [GeneratedRegex(@"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$")]
    private static partial Regex UuidPattern();

    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")]
    private static partial Regex HostnamePattern();

    [GeneratedRegex(@"^[a-z0-9][a-z0-9._-]{0,63}$")]
    private static partial Regex AppContextPattern();

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9._-]{0,63}$")]
    private static partial Regex PrincipalPattern();

    [GeneratedRegex(@"^SHA256:[A-Za-z0-9+/]{43}=?$")]
    private static partial Regex FingerprintPattern();

    [GeneratedRegex(@"^[0-9]{1,40}$")]
    private static partial Regex CertificateSerialPattern();

    [GeneratedRegex(@"^[A-Z][A-Z0-9_]{1,63}$")]
    private static partial Regex RoutingDenialPattern();

    [GeneratedRegex(@"^(VERIFIED|REJECTED:[A-Z0-9_]+)$")]
    private static partial Regex LocalGrantStatusPattern();

    public static bool IsUuid(string? value) => value != null && UuidPattern().IsMatch(value);

    public static bool IsHostname(string? value) =>
        value != null && value.Length is >= 1 and <= 253 && HostnamePattern().IsMatch(value);

    public static bool IsIpAddress(string? value)
    {
        if (value == null || value.Length > 45 || value.Contains('/'))
        {
            return false;
        }
        return IPAddress.TryParse(value, out var address) &&
               address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6;
    }

    public static bool IsPrincipal(string? value) =>
        value != null && PrincipalPattern().IsMatch(value) && !IsUuid(value);

    public static bool IsAppContext(string? value) =>
        value != null && value.Length is >= 1 and <= 64 && AppContextPattern().IsMatch(value);

    public static bool IsFingerprint(string? value) =>
        value != null && value.Length <= 128 && FingerprintPattern().IsMatch(value);

    public static bool IsCertificateSerial(string? value) =>
        value != null && CertificateSerialPattern().IsMatch(value);

    public static bool IsRoutingDenialReason(string? value) =>
        value != null && RoutingDenialPattern().IsMatch(value);

    public static bool IsLocalGrantStatus(string? value) =>
        value != null && LocalGrantStatusPattern().IsMatch(value);
}

/// <summary>Rejects events the CA would answer with 400/422 so bad records never enter the retry queue.</summary>
public static class CaAuditEventValidator
{
    private static readonly HashSet<string> SubjectTypes = new(StringComparer.Ordinal) { "HUMAN", "SERVICE" };
    private static readonly HashSet<string> AppContextSources = new(StringComparer.Ordinal)
        { "DECLARED", "PROCESS_TREE", "UNAVAILABLE" };
    private static readonly HashSet<string> RequestOrigins = new(StringComparer.Ordinal)
        { "CLI", "WINDOWS_APPROVAL", "SYSTEM", "BREAK_GLASS" };
    private static readonly HashSet<string> PublicKeyAlgorithms = new(StringComparer.Ordinal)
    {
        "ssh-ed25519", "ecdsa-sha2-nistp256", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    };
    private static readonly HashSet<string> CertificatePurposes = new(StringComparer.Ordinal)
        { "STANDARD", "BREAK_GLASS_CACHE" };
    private static readonly HashSet<string> ApprovalMethods = new(StringComparer.Ordinal)
        { "WINDOWS_HELLO", "FIDO2", "TPM", "PASSWORD", "SSO", "LOCAL_GRANT" };
    private static readonly HashSet<string> PolicyDecisions = new(StringComparer.Ordinal) { "ALLOW", "DENY" };
    private static readonly HashSet<string> ActivationResults = new(StringComparer.Ordinal)
        { "SUCCEEDED", "FAILED" };
    private static readonly HashSet<string> ActivationModes = new(StringComparer.Ordinal) { "OFFLINE" };

    public static void Validate(CaAuditEvent e)
    {
        if (e.SchemaVersion != CaAuditEventRules.SchemaVersion)
        {
            throw Invalid($"SchemaVersion must be '{CaAuditEventRules.SchemaVersion}'");
        }
        if (!CaAuditEventRules.IsUuid(e.EventId)) throw Invalid("EventID must be a canonical UUID");
        if (!CaAuditEventRules.IsUuid(e.RequestId)) throw Invalid("RequestID must be a canonical UUID");
        if (!CaAuditEventTypes.All.Contains(e.EventType)) throw Invalid($"EventType '{e.EventType}' is not in the contract enum");
        if (e.EventTime == default || e.RecordedAt == default) throw Invalid("EventTime and RecordedAt are required");
        if (e.ConnectionMode is not (CaProvenance.Direct or CaProvenance.ViaTransportHop))
        {
            throw Invalid($"ConnectionMode '{e.ConnectionMode}' is invalid");
        }

        if (!CaAuditEventRules.IsUuid(e.SubjectUuid)) throw Invalid("Subject_UUID is required");
        RequiredText("Subject_Account", e.SubjectAccount, 256);
        if (!SubjectTypes.Contains(e.SubjectType)) throw Invalid($"Subject_Type '{e.SubjectType}' is invalid");
        if (e.SubjectType == "SERVICE")
        {
            if (!CaAuditEventRules.IsUuid(e.SubjectOwnerUuid))
            {
                throw Invalid("Subject_Owner_UUID is required for SERVICE subjects");
            }
        }
        else if (e.SubjectOwnerUuid != null)
        {
            throw Invalid("HUMAN subjects must not carry Subject_Owner_UUID");
        }
        if (e.ApproverDeviceUuid != null && !CaAuditEventRules.IsUuid(e.ApproverDeviceUuid))
        {
            throw Invalid("Approver_Device_UUID is not a canonical UUID");
        }

        if (!CaAuditEventRules.IsUuid(e.InitiatorUuid)) throw Invalid("Initiator_UUID is required");
        RequiredHostname("Initiator_Hostname", e.InitiatorHostname);
        RequiredIp("Initiator_IP", e.InitiatorIp);
        OptionalText("Initiator_Platform", e.InitiatorPlatform, 16);
        if (e.InitiatorPlatform != null &&
            e.InitiatorPlatform is not ("LINUX" or "WINDOWS" or "MACOS" or "OTHER"))
        {
            throw Invalid("Initiator_Platform is invalid");
        }
        OptionalText("Initiator_Account", e.InitiatorAccount, 256);

        if (!CaAuditEventRules.IsUuid(e.TargetUuid)) throw Invalid("Target_UUID is required");
        RequiredHostname("Target_Hostname", e.TargetHostname);
        RequiredIp("Target_IP", e.TargetIp);

        RequiredText("App_Context", e.AppContext, 64);
        if (!CaAuditEventRules.IsAppContext(e.AppContext)) throw Invalid("App_Context format is invalid");
        if (!AppContextSources.Contains(e.AppContextSource))
        {
            throw Invalid($"App_Context_Source '{e.AppContextSource}' is invalid");
        }

        if (e.ConnectionMode == CaProvenance.ViaTransportHop)
        {
            if (!CaAuditEventRules.IsUuid(e.TransportHopUuid) ||
                !CaAuditEventRules.IsHostname(e.TransportHopHostname) ||
                !CaAuditEventRules.IsIpAddress(e.TransportHopIp))
            {
                throw Invalid("TransportHop fields are required for VIA_TRANSPORT_HOP");
            }
            if (e.TransportHopSessionId != null &&
                (e.TransportHopSessionId.Length is < 8 or > 128 ||
                 !e.TransportHopSessionId.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or ':' or '-')))
            {
                throw Invalid("TransportHop_Session_ID is invalid");
            }
        }
        else if (e.TransportHopUuid != null || e.TransportHopHostname != null || e.TransportHopIp != null ||
                 e.TransportHopSessionId != null)
        {
            throw Invalid("TransportHop fields are only valid for VIA_TRANSPORT_HOP");
        }

        if (e.ObservedSourceIp != null) RequiredIp("Observed_Source_IP", e.ObservedSourceIp);
        if (e.DeclaredInitiatorIp != null) RequiredIp("Declared_Initiator_IP", e.DeclaredInitiatorIp);
        if (e.DeclaredTransportHopIp != null) RequiredIp("Declared_TransportHop_IP", e.DeclaredTransportHopIp);
        if (e.EffectivePublicIp != null) RequiredIp("Effective_Public_IP", e.EffectivePublicIp);
        OptionalText("IP_Resolution", e.IpResolution, 64);
        OptionalText("Declared_IP_Class", e.DeclaredIpClass, 32);
        OptionalText("Observed_IP_Class", e.ObservedIpClass, 32);

        if (e.Principals is not { Count: > 0 and <= CaAuditEventRules.MaxPrincipals })
        {
            throw Invalid($"Principals must contain 1-{CaAuditEventRules.MaxPrincipals} entries");
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var principal in e.Principals)
        {
            if (!CaAuditEventRules.IsPrincipal(principal))
            {
                throw Invalid($"Principal '{principal}' is invalid");
            }
            if (!seen.Add(principal))
            {
                throw Invalid($"Principal '{principal}' is duplicated");
            }
        }
        if (e.CertificatePurpose != null && !CertificatePurposes.Contains(e.CertificatePurpose))
        {
            throw Invalid("Certificate_Purpose is invalid");
        }
        if (e.TtlSeconds is < CaAuditEventRules.MinTtlSeconds or > CaAuditEventRules.MaxTtlSeconds)
        {
            throw Invalid($"TTL_Seconds must be between {CaAuditEventRules.MinTtlSeconds} and {CaAuditEventRules.MaxTtlSeconds}");
        }
        if (!RequestOrigins.Contains(e.RequestOrigin))
        {
            throw Invalid($"Request_Origin '{e.RequestOrigin}' is invalid");
        }

        if (e.PublicKeyAlgorithm != null && !PublicKeyAlgorithms.Contains(e.PublicKeyAlgorithm))
        {
            throw Invalid("PublicKey_Algorithm is invalid");
        }
        if (e.PublicKeyFingerprintSha256 != null && !CaAuditEventRules.IsFingerprint(e.PublicKeyFingerprintSha256))
        {
            throw Invalid("PublicKey_Fingerprint_SHA256 is invalid");
        }
        if (e.CertificateSerial != null && !CaAuditEventRules.IsCertificateSerial(e.CertificateSerial))
        {
            throw Invalid("Certificate_Serial must be a decimal string of at most 40 digits");
        }
        if (e.BreakGlassEntitlementId != null && !CaBreakGlassValidation.IsEntitlementId(e.BreakGlassEntitlementId))
        {
            throw Invalid("Break_Glass_Entitlement_ID is invalid");
        }
        if (e.CachedCertificateSerial != null && !CaAuditEventRules.IsCertificateSerial(e.CachedCertificateSerial))
        {
            throw Invalid("Cached_Certificate_Serial must be a decimal string of at most 40 digits");
        }
        if (e.ActivationResult != null && !ActivationResults.Contains(e.ActivationResult))
        {
            throw Invalid("Activation_Result is invalid");
        }
        if (e.ActivationMode != null && !ActivationModes.Contains(e.ActivationMode))
        {
            throw Invalid("Activation_Mode is invalid");
        }
        if (e.ActivationReason != null && !CaBreakGlassValidation.IsSafeReason(e.ActivationReason))
        {
            throw Invalid("Activation_Reason must be 1-1024 characters without NUL/CR/LF");
        }
        if (e.FailureReason != null && !CaBreakGlassValidation.IsSafeReason(e.FailureReason))
        {
            throw Invalid("Failure_Reason must be 1-1024 characters without NUL/CR/LF");
        }
        if (e.ReauthMethod != null &&
            (!ApprovalMethods.Contains(e.ReauthMethod) || e.ReauthMethod == "LOCAL_GRANT"))
        {
            throw Invalid("Reauth_Method must be an AuthMethod other than LOCAL_GRANT");
        }
        OptionalText("Certificate_Key_ID", e.CertificateKeyId, 128);
        OptionalText("CA_Key_ID", e.CaKeyId, 128);
        OptionalText("Approver_Account", e.ApproverAccount, 256);
        OptionalText("Decision_Reason", e.DecisionReason, CaAuditEventRules.MaxDecisionReason);
        if (e.RoutingDenialReason != null && !CaAuditEventRules.IsRoutingDenialReason(e.RoutingDenialReason))
        {
            throw Invalid("Routing_Denial_Reason is invalid");
        }
        OptionalText("Policy_ID", e.PolicyId, 128);
        if (e.PolicyDecision != null && !PolicyDecisions.Contains(e.PolicyDecision))
        {
            throw Invalid("Policy_Decision is invalid");
        }
        if (e.PolicyReasons is { Count: > 32 })
        {
            throw Invalid("Policy_Reasons may contain at most 32 entries");
        }
        if (e.PolicyReasons != null)
        {
            foreach (var reason in e.PolicyReasons)
            {
                if (CaBreakGlassValidation.CodePointCount(reason) > 256)
                {
                    throw Invalid("A Policy_Reasons entry is longer than 256 characters");
                }
            }
        }
        if (e.ApprovalMethod != null && !ApprovalMethods.Contains(e.ApprovalMethod))
        {
            throw Invalid("Approval_Method is invalid");
        }
        if (e.GrantId != null && !CaAuditEventRules.IsUuid(e.GrantId))
        {
            throw Invalid("Grant_ID must be a canonical UUID");
        }
        if (e.GrantType != null && e.GrantType != "LOCAL_GRANT")
        {
            throw Invalid("Grant_Type must be LOCAL_GRANT");
        }
        if (e.LocalGrantStatus != null && !CaAuditEventRules.IsLocalGrantStatus(e.LocalGrantStatus))
        {
            throw Invalid("Local_Grant_Status is invalid");
        }
        if (e.ApprovalAuthenticatedAt is { } approvalAuthenticatedAt && approvalAuthenticatedAt == default)
        {
            throw Invalid("Approval_Authenticated_At must be a valid timestamp when present");
        }
        if (e.PrevRecordHash != null && !Hex64(e.PrevRecordHash)) throw Invalid("Prev_Record_Hash is invalid");
        if (e.RecordHash != null && !Hex64(e.RecordHash)) throw Invalid("Record_Hash is invalid");

        if (e.EventType == CaAuditEventTypes.CertificateIssued)
        {
            if (string.IsNullOrEmpty(e.CertificateSerial) || string.IsNullOrEmpty(e.CertificateKeyId) ||
                string.IsNullOrEmpty(e.CaKeyId) || e.CertificateValidAfter == null ||
                e.CertificateValidBefore == null || string.IsNullOrEmpty(e.PublicKeyAlgorithm) ||
                string.IsNullOrEmpty(e.PublicKeyFingerprintSha256))
            {
                throw Invalid("CERTIFICATE_ISSUED requires the certificate fields");
            }
        }
        if (e.EventType is CaAuditEventTypes.ApprovalGranted or CaAuditEventTypes.ApprovalDenied)
        {
            if (!CaAuditEventRules.IsUuid(e.ApproverUuid) || string.IsNullOrEmpty(e.ApproverAccount) ||
                string.IsNullOrEmpty(e.ApprovalMethod) || e.ApprovedAt == null)
            {
                throw Invalid($"{e.EventType} requires approver UUID/account/method/ApprovedAt");
            }
        }
        if (e.EventType == CaAuditEventTypes.ApprovalRoutingDenied)
        {
            if (!CaAuditEventRules.IsUuid(e.ApproverUuid) || string.IsNullOrEmpty(e.ApproverAccount) ||
                !CaAuditEventRules.IsUuid(e.ApproverDeviceUuid) || string.IsNullOrEmpty(e.ApprovalMethod) ||
                e.AttemptedAt == null || string.IsNullOrEmpty(e.RoutingDenialReason) ||
                e.ApprovedAt != null || e.DecisionReason != null)
            {
                throw Invalid("APPROVAL_ROUTING_DENIED requires approver fields, AttemptedAt and Routing_Denial_Reason, and no ApprovedAt/Decision_Reason");
            }
        }
        if (e.GrantId != null && (e.GrantType != "LOCAL_GRANT" || e.LocalGrantStatus == null))
        {
            throw Invalid("Grant_ID requires Grant_Type=LOCAL_GRANT and Local_Grant_Status");
        }
        if (e.AutoSign == true &&
            (e.EventType != CaAuditEventTypes.ApprovalGranted || e.GrantId == null ||
             e.GrantType != "LOCAL_GRANT" || e.LocalGrantStatus != "VERIFIED" ||
             e.ApprovalMethod != "LOCAL_GRANT"))
        {
            throw Invalid(
                "Auto_Sign=true requires EventType=APPROVAL_GRANTED, Grant_ID, Grant_Type=LOCAL_GRANT, Local_Grant_Status=VERIFIED and Approval_Method=LOCAL_GRANT");
        }
        if (e.LocalGrantStatus is { } localGrantStatus &&
            localGrantStatus.StartsWith("REJECTED:", StringComparison.Ordinal) &&
            (e.EventType != CaAuditEventTypes.IssuanceFailed || e.GrantId == null ||
             e.GrantType != "LOCAL_GRANT" || e.AutoSign == true))
        {
            throw Invalid(
                "Local_Grant_Status=REJECTED:<REASON> requires EventType=ISSUANCE_FAILED, Grant_ID, Grant_Type=LOCAL_GRANT and Auto_Sign not true");
        }
        if (e.ApprovalMethod == "LOCAL_GRANT" &&
            (e.ApprovalAssertionVerified != null || e.ApprovalAuthenticatedAt != null))
        {
            throw Invalid(
                "Approval_Assertion_Verified and Approval_Authenticated_At must be omitted for LOCAL_GRANT");
        }

        var isActivation = e.EventType == CaAuditEventTypes.BreakGlassActivation;
        var breakGlassFieldsPresent =
            e.BreakGlassEntitlementId != null || e.CachedCertificateSerial != null ||
            e.ActivationResult != null || e.ActivationMode != null || e.ActivationReason != null ||
            e.FailureReason != null || e.Reauthenticated != null || e.ExplicitConfirmed != null ||
            e.ReauthMethod != null;
        if (!isActivation)
        {
            if (breakGlassFieldsPresent)
            {
                throw Invalid("BreakGlass activation fields are only valid for BREAK_GLASS_ACTIVATION");
            }
            if (e.RequestOrigin == "BREAK_GLASS")
            {
                throw Invalid("Request_Origin=BREAK_GLASS is only valid for BREAK_GLASS_ACTIVATION");
            }
            return;
        }

        if (e.RequestOrigin != "BREAK_GLASS")
        {
            throw Invalid("BREAK_GLASS_ACTIVATION requires Request_Origin=BREAK_GLASS");
        }
        if (e.CertificatePurpose != "BREAK_GLASS_CACHE")
        {
            throw Invalid("BREAK_GLASS_ACTIVATION requires Certificate_Purpose=BREAK_GLASS_CACHE");
        }
        if (e.ActivationMode != "OFFLINE")
        {
            throw Invalid("BREAK_GLASS_ACTIVATION requires Activation_Mode=OFFLINE");
        }
        if (string.IsNullOrEmpty(e.BreakGlassEntitlementId) ||
            string.IsNullOrEmpty(e.CachedCertificateSerial) ||
            string.IsNullOrEmpty(e.PublicKeyFingerprintSha256) ||
            string.IsNullOrEmpty(e.ActivationResult) ||
            string.IsNullOrEmpty(e.ActivationReason) ||
            e.Reauthenticated == null || e.ExplicitConfirmed == null)
        {
            throw Invalid("BREAK_GLASS_ACTIVATION is missing required activation fields");
        }
        if (e.CertificateSerial != null)
        {
            throw Invalid("Certificate_Serial is forbidden on BREAK_GLASS_ACTIVATION");
        }
        if (e.EventTime.ToUniversalTime() > e.RecordedAt.ToUniversalTime())
        {
            throw Invalid("EventTime must be <= RecordedAt");
        }
        if (e.ActivationResult == "SUCCEEDED")
        {
            if (e.Reauthenticated != true || e.ExplicitConfirmed != true)
            {
                throw Invalid("SUCCEEDED activation requires Reauthenticated=true and Explicit_Confirmed=true");
            }
            if (string.IsNullOrEmpty(e.ReauthMethod) || e.ReauthMethod == "LOCAL_GRANT")
            {
                throw Invalid("SUCCEEDED activation requires Reauth_Method other than LOCAL_GRANT");
            }
            if (e.FailureReason != null)
            {
                throw Invalid("Failure_Reason is forbidden for SUCCEEDED activation");
            }
        }
        else
        {
            if (string.IsNullOrEmpty(e.FailureReason))
            {
                throw Invalid("FAILED activation requires Failure_Reason");
            }
            if (e.Reauthenticated == true &&
                (string.IsNullOrEmpty(e.ReauthMethod) || e.ReauthMethod == "LOCAL_GRANT"))
            {
                throw Invalid("FAILED activation with Reauthenticated=true requires Reauth_Method other than LOCAL_GRANT");
            }
        }
    }

    private static bool Hex64(string value) =>
        value.Length == 64 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static void RequiredText(string field, string? value, int max)
    {
        if (string.IsNullOrWhiteSpace(value)) throw Invalid($"{field} is required");
        if (CaBreakGlassValidation.CodePointCount(value) > max)
        {
            throw Invalid($"{field} is longer than {max} characters");
        }
    }

    private static void OptionalText(string field, string? value, int max)
    {
        if (value != null && CaBreakGlassValidation.CodePointCount(value) > max)
        {
            throw Invalid($"{field} is longer than {max} characters");
        }
    }

    private static void RequiredHostname(string field, string? value)
    {
        if (!CaAuditEventRules.IsHostname(value)) throw Invalid($"{field} is not a valid hostname");
    }

    private static void RequiredIp(string field, string? value)
    {
        if (!CaAuditEventRules.IsIpAddress(value)) throw Invalid($"{field} is not a valid IP address");
    }

    private static CaAuditValidationException Invalid(string message) => new(message);
}

public sealed class CaAuditValidationException(string message) : CaException(message);

/// <summary>Builds contract-shaped events from the same provenance the certificate request used.</summary>
public static class CaAuditEventFactory
{
    public const string PublicKeyAlgorithmEd25519 = "ssh-ed25519";

    public static CaAuditEvent RequestReceived(
        CaAuditContext context,
        string requestId,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        DateTimeOffset now) =>
        Base(CaAuditEventTypes.RequestReceived, context, requestId, principals, ttlSeconds, now);

    public static CaAuditEvent CertificateIssued(
        CaAuditContext context,
        string requestId,
        CaIssuedCertificate certificate,
        int requestedTtlSeconds,
        DateTimeOffset now)
    {
        var ttl = EffectiveTtl(certificate, requestedTtlSeconds);
        var e = Base(CaAuditEventTypes.CertificateIssued, context, requestId, certificate.Principals, ttl, now);
        return Copy(e,
            certificateSerial: certificate.Serial,
            certificateKeyId: certificate.KeyId,
            caKeyId: certificate.CaKeyId,
            certificateValidAfter: certificate.ValidAfter.ToUniversalTime(),
            certificateValidBefore: certificate.ValidBefore.ToUniversalTime(),
            publicKeyAlgorithm: PublicKeyAlgorithmEd25519,
            publicKeyFingerprint: certificate.FingerprintSha256,
            certificatePurpose: certificate.CertificatePurpose ?? "STANDARD");
    }

    public static CaAuditEvent IssuanceFailed(
        CaAuditContext context,
        string requestId,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        DateTimeOffset now,
        string? reason)
    {
        var e = Base(CaAuditEventTypes.IssuanceFailed, context, requestId, principals, ttlSeconds, now);
        return Copy(e, decisionReason: RedactReason(reason));
    }

    public static CaAuditEvent RequestExpired(
        CaAuditContext context,
        string requestId,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        DateTimeOffset now)
    {
        var e = Base(CaAuditEventTypes.RequestExpired, context, requestId, principals, ttlSeconds, now);
        return Copy(e, decisionReason: "request expired before issuance");
    }

    public static CaAuditEvent IssuanceTimedOut(
        CaAuditContext context,
        string requestId,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        DateTimeOffset now) =>
        IssuanceFailed(context, requestId, principals, ttlSeconds, now, "issuance timed out");

    public static CaAuditEvent RequestCancelled(
        CaAuditContext context,
        string requestId,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        DateTimeOffset now,
        string? reason)
    {
        var e = Base(CaAuditEventTypes.RequestCancelled, context, requestId, principals, ttlSeconds, now);
        return Copy(e, decisionReason: RedactReason(reason));
    }

    public static CaAuditEvent BreakGlassActivationSucceeded(
        CaAuditContext context,
        string requestId,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        string entitlementId,
        string cachedCertificateSerial,
        string publicKeyFingerprintSha256,
        string activationReason,
        string reauthMethod,
        DateTimeOffset eventTime,
        DateTimeOffset recordedAt) =>
        BreakGlassActivation(
            context, requestId, principals, ttlSeconds, entitlementId, cachedCertificateSerial,
            publicKeyFingerprintSha256, activationReason, true, true, reauthMethod, null,
            CaBreakGlassConstants.ActivationResultSucceeded, eventTime, recordedAt);

    public static CaAuditEvent BreakGlassActivationFailed(
        CaAuditContext context,
        string requestId,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        string entitlementId,
        string cachedCertificateSerial,
        string publicKeyFingerprintSha256,
        string activationReason,
        bool reauthenticated,
        bool explicitConfirmed,
        string? reauthMethod,
        string failureReason,
        DateTimeOffset eventTime,
        DateTimeOffset recordedAt) =>
        BreakGlassActivation(
            context, requestId, principals, ttlSeconds, entitlementId, cachedCertificateSerial,
            publicKeyFingerprintSha256, activationReason, reauthenticated, explicitConfirmed,
            reauthenticated ? reauthMethod : null, failureReason,
            CaBreakGlassConstants.ActivationResultFailed, eventTime, recordedAt);

    private static CaAuditEvent BreakGlassActivation(
        CaAuditContext context,
        string requestId,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        string entitlementId,
        string cachedCertificateSerial,
        string publicKeyFingerprintSha256,
        string activationReason,
        bool reauthenticated,
        bool explicitConfirmed,
        string? reauthMethod,
        string? failureReason,
        string activationResult,
        DateTimeOffset eventTime,
        DateTimeOffset recordedAt)
    {
        var recorded = recordedAt.ToUniversalTime();
        var occurred = eventTime.ToUniversalTime();
        if (occurred > recorded)
        {
            recorded = occurred;
        }
        var viaHop = context.ConnectionMode == CaProvenance.ViaTransportHop;
        return new CaAuditEvent
        {
            SchemaVersion = CaAuditEventRules.SchemaVersion,
            EventId = Guid.NewGuid().ToString("D"),
            RequestId = requestId,
            EventType = CaAuditEventTypes.BreakGlassActivation,
            EventTime = occurred,
            RecordedAt = recorded,
            ConnectionMode = context.ConnectionMode,
            SubjectUuid = context.SubjectUuid,
            SubjectAccount = context.SubjectAccount,
            SubjectType = context.SubjectType,
            SubjectOwnerUuid = context.SubjectType == "SERVICE" ? context.SubjectOwnerUuid : null,
            InitiatorUuid = context.InitiatorUuid,
            InitiatorHostname = context.InitiatorHostname,
            InitiatorIp = context.InitiatorIp,
            TargetUuid = context.TargetUuid,
            TargetHostname = context.TargetHostname,
            TargetIp = context.TargetIp,
            AppContext = context.AppContext,
            AppContextSource = context.AppContextSource,
            TransportHopUuid = viaHop ? context.TransportHopUuid : null,
            TransportHopHostname = viaHop ? context.TransportHopHostname : null,
            TransportHopIp = viaHop ? context.TransportHopIp : null,
            TransportHopSessionId = viaHop ? context.TransportHopSessionId : null,
            Principals = [.. principals],
            TtlSeconds = Math.Clamp(ttlSeconds, CaAuditEventRules.MinTtlSeconds, CaAuditEventRules.MaxTtlSeconds),
            CertificatePurpose = CaPolicy.BreakGlassCachePurpose,
            PublicKeyFingerprintSha256 = publicKeyFingerprintSha256,
            BreakGlassEntitlementId = entitlementId,
            CachedCertificateSerial = cachedCertificateSerial,
            ActivationResult = activationResult,
            ActivationMode = CaBreakGlassConstants.ActivationModeOffline,
            ActivationReason = activationReason,
            FailureReason = failureReason,
            Reauthenticated = reauthenticated,
            ExplicitConfirmed = explicitConfirmed,
            ReauthMethod = reauthMethod,
            RequestOrigin = CaBreakGlassConstants.RequestOriginBreakGlass,
        };
    }

    private static CaAuditEvent Base(
        string eventType,
        CaAuditContext context,
        string requestId,
        IReadOnlyList<string> principals,
        int ttlSeconds,
        DateTimeOffset now) =>
        new()
        {
            SchemaVersion = CaAuditEventRules.SchemaVersion,
            EventId = Guid.NewGuid().ToString("D"),
            RequestId = requestId,
            EventType = eventType,
            EventTime = now.ToUniversalTime(),
            RecordedAt = now.ToUniversalTime(),
            ConnectionMode = context.ConnectionMode,
            SubjectUuid = context.SubjectUuid,
            SubjectAccount = context.SubjectAccount,
            SubjectType = context.SubjectType,
            SubjectOwnerUuid = context.SubjectOwnerUuid,
            ApproverDeviceUuid = context.ApproverDeviceUuid,
            InitiatorUuid = context.InitiatorUuid,
            InitiatorHostname = context.InitiatorHostname,
            InitiatorIp = context.InitiatorIp,
            InitiatorPlatform = context.InitiatorPlatform,
            InitiatorAccount = context.InitiatorAccount,
            TargetUuid = context.TargetUuid,
            TargetHostname = context.TargetHostname,
            TargetIp = context.TargetIp,
            AppContext = context.AppContext,
            AppContextSource = context.AppContextSource,
            TransportHopUuid = context.TransportHopUuid,
            TransportHopHostname = context.TransportHopHostname,
            TransportHopIp = context.TransportHopIp,
            TransportHopSessionId = context.TransportHopSessionId,
            Principals = [.. principals],
            TtlSeconds = Math.Clamp(ttlSeconds, CaAuditEventRules.MinTtlSeconds, CaAuditEventRules.MaxTtlSeconds),
            RequestOrigin = "CLI",
        };

    private static CaAuditEvent Copy(
        CaAuditEvent source,
        string? certificateSerial = null,
        string? certificateKeyId = null,
        string? caKeyId = null,
        DateTimeOffset? certificateValidAfter = null,
        DateTimeOffset? certificateValidBefore = null,
        string? publicKeyAlgorithm = null,
        string? publicKeyFingerprint = null,
        string? certificatePurpose = null,
        string? decisionReason = null) =>
        new()
        {
            SchemaVersion = source.SchemaVersion,
            EventId = source.EventId,
            RequestId = source.RequestId,
            EventType = source.EventType,
            EventTime = source.EventTime,
            RecordedAt = source.RecordedAt,
            ConnectionMode = source.ConnectionMode,
            SubjectUuid = source.SubjectUuid,
            SubjectAccount = source.SubjectAccount,
            SubjectType = source.SubjectType,
            SubjectOwnerUuid = source.SubjectOwnerUuid,
            ApproverDeviceUuid = source.ApproverDeviceUuid,
            InitiatorUuid = source.InitiatorUuid,
            InitiatorHostname = source.InitiatorHostname,
            InitiatorIp = source.InitiatorIp,
            InitiatorPlatform = source.InitiatorPlatform,
            InitiatorAccount = source.InitiatorAccount,
            TargetUuid = source.TargetUuid,
            TargetHostname = source.TargetHostname,
            TargetIp = source.TargetIp,
            AppContext = source.AppContext,
            AppContextSource = source.AppContextSource,
            TransportHopUuid = source.TransportHopUuid,
            TransportHopHostname = source.TransportHopHostname,
            TransportHopIp = source.TransportHopIp,
            TransportHopSessionId = source.TransportHopSessionId,
            Principals = source.Principals,
            TtlSeconds = source.TtlSeconds,
            RequestOrigin = source.RequestOrigin,
            CertificateSerial = certificateSerial,
            CertificateKeyId = certificateKeyId,
            CaKeyId = caKeyId,
            CertificateValidAfter = certificateValidAfter,
            CertificateValidBefore = certificateValidBefore,
            PublicKeyAlgorithm = publicKeyAlgorithm,
            PublicKeyFingerprintSha256 = publicKeyFingerprint,
            CertificatePurpose = certificatePurpose,
            DecisionReason = decisionReason,
        };

    private static int EffectiveTtl(CaIssuedCertificate certificate, int requested)
    {
        if (certificate.ValidBefore > certificate.ValidAfter)
        {
            var seconds = (int)(certificate.ValidBefore - certificate.ValidAfter).TotalSeconds;
            if (seconds is >= CaAuditEventRules.MinTtlSeconds and <= CaAuditEventRules.MaxTtlSeconds)
            {
                return seconds;
            }
        }
        return Math.Clamp(requested, CaAuditEventRules.MinTtlSeconds, CaAuditEventRules.MaxTtlSeconds);
    }

    private static string? RedactReason(string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            return null;
        }
        var redacted = CaRedaction.Redact(reason);
        if (CaBreakGlassValidation.CodePointCount(redacted) <= CaAuditEventRules.MaxDecisionReason)
        {
            return redacted;
        }
        var builder = new StringBuilder(CaAuditEventRules.MaxDecisionReason);
        var count = 0;
        foreach (var rune in redacted.EnumerateRunes())
        {
            if (count >= CaAuditEventRules.MaxDecisionReason)
            {
                break;
            }
            builder.Append(rune.ToString());
            count++;
        }
        return builder.ToString();
    }
}
