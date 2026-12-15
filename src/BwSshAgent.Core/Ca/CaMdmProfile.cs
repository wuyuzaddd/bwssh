using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// MDM-owned local identity facts that are <b>not</b> part of the enrollment schema:
/// <c>Subject_Type</c> and <c>Subject_Owner_UUID</c> live only in the MDM payload and are used solely
/// for the audit context. <c>approval_capable</c> is never configured here; it comes from the enroll response.
/// </summary>
public sealed record CaMdmProfile
{
    public required string SubjectUuid { get; init; }
    public required string SubjectAccount { get; init; }
    public required string SubjectType { get; init; }
    public string? SubjectOwnerUuid { get; init; }
    public required string InitiatorIp { get; init; }
    public string? InitiatorAccount { get; init; }
    public string? ApproverDeviceUuid { get; init; }
    public int TtlSeconds { get; init; } = CaPolicy.DefaultTtlSeconds;
    public IReadOnlyList<string>? DefaultPrincipals { get; init; }

    /// <summary>Parses the <c>profile</c> object of an MDM manifest and enforces contract invariants.</summary>
    public static CaMdmProfile Load(string json) =>
        Load(JsonSerializer.Deserialize<CaMdmProfileDto>(CaJson.StripBom(json), CaJson.Options)
             ?? throw new CaConfigurationException("MDM profile is empty."));

    internal static CaMdmProfile Load(CaMdmProfileDto dto)
    {
        if (!Guid.TryParseExact(dto.SubjectUuid, "D", out var subjectUuid))
        {
            throw new CaConfigurationException("MDM profile subject_uuid must be a canonical UUID.");
        }
        if (string.IsNullOrWhiteSpace(dto.SubjectAccount) || dto.SubjectAccount.Length > 256)
        {
            throw new CaConfigurationException("MDM profile subject_account must be 1-256 characters.");
        }
        var subjectType = dto.SubjectType switch
        {
            "HUMAN" => "HUMAN",
            "SERVICE" => "SERVICE",
            _ => throw new CaConfigurationException("MDM profile subject_type must be HUMAN or SERVICE."),
        };
        Guid? owner = null;
        if (subjectType == "SERVICE")
        {
            if (!Guid.TryParseExact(dto.SubjectOwnerUuid, "D", out var parsedOwner))
            {
                throw new CaConfigurationException("SERVICE subjects require a subject_owner_uuid.");
            }
            owner = parsedOwner;
        }
        else if (!string.IsNullOrEmpty(dto.SubjectOwnerUuid))
        {
            throw new CaConfigurationException("HUMAN subjects must not set subject_owner_uuid.");
        }
        if (!IPAddress.TryParse(dto.InitiatorIp, out _))
        {
            throw new CaConfigurationException("MDM profile initiator_ip must be an IPv4/IPv6 address.");
        }
        Guid? approver = null;
        if (!string.IsNullOrEmpty(dto.ApproverDeviceUuid))
        {
            if (!Guid.TryParseExact(dto.ApproverDeviceUuid, "D", out var parsedApprover))
            {
                throw new CaConfigurationException("MDM profile approver_device_uuid must be a canonical UUID.");
            }
            approver = parsedApprover;
        }
        IReadOnlyList<string>? principals = null;
        if (dto.Principals is { Count: > 0 })
        {
            principals = CaPrincipal.RequireList(dto.Principals, "MDM principals");
        }

        return new CaMdmProfile
        {
            SubjectUuid = subjectUuid.ToString("D"),
            SubjectAccount = dto.SubjectAccount,
            SubjectType = subjectType,
            SubjectOwnerUuid = owner?.ToString("D"),
            InitiatorIp = dto.InitiatorIp,
            InitiatorAccount = dto.InitiatorAccount,
            ApproverDeviceUuid = approver?.ToString("D"),
            TtlSeconds = CaPolicy.ClampTtl(dto.TtlSeconds),
            DefaultPrincipals = principals,
        };
    }

    internal sealed class CaMdmProfileDto
    {
        [JsonPropertyName("subject_uuid")]
        public string? SubjectUuid { get; init; }

        [JsonPropertyName("subject_account")]
        public string? SubjectAccount { get; init; }

        [JsonPropertyName("subject_type")]
        public string? SubjectType { get; init; }

        [JsonPropertyName("subject_owner_uuid")]
        public string? SubjectOwnerUuid { get; init; }

        [JsonPropertyName("initiator_ip")]
        public string? InitiatorIp { get; init; }

        [JsonPropertyName("initiator_account")]
        public string? InitiatorAccount { get; init; }

        [JsonPropertyName("approver_device_uuid")]
        public string? ApproverDeviceUuid { get; init; }

        [JsonPropertyName("ttl_seconds")]
        public int? TtlSeconds { get; init; }

        [JsonPropertyName("principals")]
        public List<string>? Principals { get; init; }
    }
}

/// <summary>
/// MDM payload that tells the CA-mode client where everything lives. Paths are relative to the manifest file.
/// The enrollment token is owner-only; config files and the TLS bundle must not be writable by untrusted
/// principals (an admin-managed ProgramData deployment is allowed). The digest pins the CA bundle (no TOFU).
/// </summary>
public sealed record CaMdmManifest
{
    public required Uri BaseUrl { get; init; }
    public required string TrustBundlePath { get; init; }
    public string? TrustBundleSha256 { get; init; }
    public required string TargetsPath { get; init; }
    public string? TargetsSha256 { get; init; }
    public string? EnrollmentTokenFile { get; init; }
    public string? EnrollmentTokenEnvironmentVariable { get; init; }
    public string? ApproverTokenFile { get; init; }
    public string? ApproverTokenEnvironmentVariable { get; init; }
    public string? DeviceUuid { get; init; }
    public string? Hostname { get; init; }
    public required CaMdmProfile Profile { get; init; }

    public static CaMdmManifest LoadFile(string path)
    {
        string json;
        try
        {
            json = System.Text.Encoding.UTF8.GetString(CaSecretFile.ReadTrustedConfiguration(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException("Cannot read the MDM manifest.", ex);
        }
        var directory = Path.GetDirectoryName(Path.GetFullPath(path)) ?? ".";
        return Load(json, directory);
    }

    public static CaMdmManifest Load(string json, string? baseDirectory = null)
    {
        json = CaJson.StripBom(json);
        CaMdmManifestDto? dto;
        try
        {
            dto = JsonSerializer.Deserialize<CaMdmManifestDto>(json, CaJson.Options);
        }
        catch (JsonException ex)
        {
            throw new CaConfigurationException("MDM manifest is not valid JSON.", ex);
        }
        if (dto == null)
        {
            throw new CaConfigurationException("MDM manifest is empty.");
        }
        if (!Uri.TryCreate(dto.CaBaseUrl, UriKind.Absolute, out var baseUrl) ||
            baseUrl.Scheme != Uri.UriSchemeHttps)
        {
            throw new CaConfigurationException("MDM manifest ca_base_url must be an absolute https URL.");
        }
        if (string.IsNullOrWhiteSpace(dto.TlsCaBundle))
        {
            throw new CaConfigurationException("MDM manifest tls_ca_bundle is required.");
        }
        if (!CaHex.IsSha256Hex(dto.TlsCaBundleSha256))
        {
            throw new CaConfigurationException(
                "MDM manifest tls_ca_bundle_sha256 is required and must be 64 hex characters (no TOFU).");
        }
        if (string.IsNullOrWhiteSpace(dto.Targets))
        {
            throw new CaConfigurationException("MDM manifest targets is required.");
        }
        if (!string.IsNullOrWhiteSpace(dto.TargetsSha256) && !CaHex.IsSha256Hex(dto.TargetsSha256))
        {
            throw new CaConfigurationException(
                "MDM manifest targets_sha256 must be 64 hex characters when present.");
        }
        if (!string.IsNullOrWhiteSpace(dto.EnrollmentTokenFile) &&
            !string.IsNullOrWhiteSpace(dto.EnrollmentTokenEnvironment))
        {
            throw new CaConfigurationException(
                "MDM manifest must choose one enrollment token source (file or environment variable).");
        }
        if (!string.IsNullOrWhiteSpace(dto.ApproverTokenFile) &&
            !string.IsNullOrWhiteSpace(dto.ApproverTokenEnvironment))
        {
            throw new CaConfigurationException(
                "MDM manifest must choose at most one approver token source (file or environment variable).");
        }
        if (!string.IsNullOrWhiteSpace(dto.StartupDeviceUuid) &&
            !Guid.TryParseExact(dto.StartupDeviceUuid, "D", out _))
        {
            throw new CaConfigurationException("MDM manifest device_uuid must be a canonical UUID.");
        }
        if (!string.IsNullOrWhiteSpace(dto.Hostname) && !CaHostname.IsValid(dto.Hostname))
        {
            throw new CaConfigurationException("MDM manifest hostname is not a valid hostname.");
        }
        if (dto.Profile == null)
        {
            throw new CaConfigurationException("MDM manifest profile is required.");
        }

        var root = baseDirectory ?? ".";
        return new CaMdmManifest
        {
            BaseUrl = baseUrl,
            TrustBundlePath = Path.GetFullPath(Path.Combine(root, dto.TlsCaBundle)),
            TrustBundleSha256 = dto.TlsCaBundleSha256?.ToLowerInvariant(),
            TargetsPath = Path.GetFullPath(Path.Combine(root, dto.Targets)),
            TargetsSha256 = dto.TargetsSha256?.ToLowerInvariant(),
            EnrollmentTokenFile = string.IsNullOrWhiteSpace(dto.EnrollmentTokenFile)
                ? null
                : Path.GetFullPath(Path.Combine(root, dto.EnrollmentTokenFile)),
            EnrollmentTokenEnvironmentVariable = string.IsNullOrWhiteSpace(dto.EnrollmentTokenEnvironment)
                ? null
                : dto.EnrollmentTokenEnvironment,
            ApproverTokenFile = string.IsNullOrWhiteSpace(dto.ApproverTokenFile)
                ? null
                : Path.GetFullPath(Path.Combine(root, dto.ApproverTokenFile)),
            ApproverTokenEnvironmentVariable = string.IsNullOrWhiteSpace(dto.ApproverTokenEnvironment)
                ? null
                : dto.ApproverTokenEnvironment,
            DeviceUuid = Guid.TryParseExact(dto.StartupDeviceUuid, "D", out var deviceUuid)
                ? deviceUuid.ToString("D")
                : null,
            Hostname = dto.Hostname,
            Profile = CaMdmProfile.Load(dto.Profile),
        };
    }

    private sealed class CaMdmManifestDto
    {
        [JsonPropertyName("ca_base_url")]
        public string? CaBaseUrl { get; init; }

        [JsonPropertyName("tls_ca_bundle")]
        public string? TlsCaBundle { get; init; }

        [JsonPropertyName("tls_ca_bundle_sha256")]
        public string? TlsCaBundleSha256 { get; init; }

        [JsonPropertyName("targets")]
        public string? Targets { get; init; }

        [JsonPropertyName("targets_sha256")]
        public string? TargetsSha256 { get; init; }

        [JsonPropertyName("enrollment_token_file")]
        public string? EnrollmentTokenFile { get; init; }

        [JsonPropertyName("enrollment_token_env")]
        public string? EnrollmentTokenEnvironment { get; init; }

        [JsonPropertyName("approver_token_file")]
        public string? ApproverTokenFile { get; init; }

        [JsonPropertyName("approver_token_env")]
        public string? ApproverTokenEnvironment { get; init; }

        [JsonPropertyName("device_uuid")]
        public string? StartupDeviceUuid { get; init; }

        [JsonPropertyName("hostname")]
        public string? Hostname { get; init; }

        [JsonPropertyName("profile")]
        public CaMdmProfile.CaMdmProfileDto? Profile { get; init; }
    }
}

public static class CaHex
{
    public static bool IsSha256Hex(string? value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit);

    /// <summary>Case-insensitive, constant-time comparison of hex digests.</summary>
    public static bool FixedTimeEqualsHex(string expected, ReadOnlySpan<byte> actual)
    {
        var expectedBytes = Convert.FromHexString(expected);
        return expectedBytes.Length == actual.Length &&
               System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(expectedBytes, actual);
    }
}
