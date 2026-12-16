using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Credentials;

namespace BwSshAgent.Core.Tests;

/// <summary>Isolated directory for CA files; never touches the real app-data folder.</summary>
internal sealed class CaTempDirectory : IDisposable
{
    public CaTempDirectory()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "bwssh-ca-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
        if (!OperatingSystem.IsWindows())
        {
            // Secure fixture root: the trusted-config reader rejects group/other-writable parents.
            File.SetUnixFileMode(Path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    public string Path { get; }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Path, recursive: true);
        }
        catch (Exception)
        {
        }
    }
}

internal sealed class MutableTimeProvider : TimeProvider
{
    private DateTimeOffset _now = DateTimeOffset.UtcNow;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan delta) => _now += delta;
}

/// <summary>
/// Injectable LocalGrant store delete callback that fails while armed, so fail-closed clear paths
/// can be tested deterministically without depending on file permissions (which root bypasses).
/// </summary>
internal sealed class CaDeleteBlock
{
    private int _failing;

    public void Delete(string path)
    {
        if (Volatile.Read(ref _failing) != 0)
        {
            throw new IOException("Simulated LocalGrant store delete failure.");
        }
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    /// <summary>Arms the callback to fail until the returned scope is disposed.</summary>
    public IDisposable Block()
    {
        Volatile.Write(ref _failing, 1);
        return new Scope(this);
    }

    private sealed class Scope(CaDeleteBlock owner) : IDisposable
    {
        public void Dispose() => Volatile.Write(ref owner._failing, 0);
    }
}

/// <summary>AES-GCM protector so store logic can be tested without the DPAPI service.</summary>
internal sealed class TestSecretProtector : ISecretProtector
{
    private static readonly byte[] Key = SHA256.HashData("bwssh-tests-ca"u8);

    public byte[] Protect(ReadOnlySpan<byte> plaintext)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var cipher = new byte[plaintext.Length];
        var tag = new byte[16];
        using var gcm = new AesGcm(Key, 16);
        gcm.Encrypt(nonce, plaintext, cipher, tag);
        return [.. "CAOPAQUE"u8, .. nonce, .. tag, .. cipher];
    }

    public byte[] Unprotect(ReadOnlySpan<byte> ciphertext)
    {
        if (!ciphertext.StartsWith("CAOPAQUE"u8))
        {
            throw new CryptographicException("Not a test CA blob.");
        }
        var nonce = ciphertext.Slice(8, 12).ToArray();
        var tag = ciphertext.Slice(20, 16).ToArray();
        var cipher = ciphertext[36..].ToArray();
        var plain = new byte[cipher.Length];
        using var gcm = new AesGcm(Key, 16);
        gcm.Decrypt(nonce, cipher, tag, plain);
        return plain;
    }
}

internal static class CaFileScan
{
    public static bool DirectoryContains(string directory, ReadOnlySpan<byte> needle)
    {
        foreach (var file in Directory.GetFiles(directory, "*", SearchOption.AllDirectories))
        {
            if (File.ReadAllBytes(file).AsSpan().IndexOf(needle) >= 0)
            {
                return true;
            }
        }
        return false;
    }

    public static bool DirectoryContainsText(string directory, string text) =>
        DirectoryContains(directory, Encoding.UTF8.GetBytes(text));
}

internal static class CaTestData
{
    public const string DeviceUuid = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b";
    public const string SubjectUuid = "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f";
    public const string TargetUuid = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    public const string HopUuid = "1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d";

    public const string TargetsJson = """
    {
      "version": 1,
      "targets": [
        {
          "target_uuid": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
          "hostname": "prod-db-01",
          "ip": "10.0.30.8",
          "match": ["prod-db-01", "prod-db-01.corp.example.com"],
          "principals": ["deploy"],
          "principal_map": {"alice": "deploy"},
          "transport_hop": {
            "uuid": "1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d",
            "hostname": "bastion-a",
            "ip": "10.0.40.5",
            "match": ["bastion-a", "jump.corp.example.com"]
          }
        }
      ]
    }
    """;

    public static CaMdmProfile Profile() => CaMdmProfile.Load("""
    {
      "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
      "subject_account": "alice@corp.example.com",
      "subject_type": "HUMAN",
      "initiator_ip": "10.10.20.15",
      "approver_device_uuid": "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
      "ttl_seconds": 300
    }
    """);

    public static CaTargetSet Targets() => CaTargetSet.Load(TargetsJson);

    public static CaSshContext DirectSsh() =>
        new("prod-db-01", "alice", 22, null, "vscode", "PROCESS_TREE");

    public static CaAuditContext Audit(CaSshContext? ssh = null, CaTarget? target = null)
    {
        var profile = Profile();
        var set = Targets();
        var resolved = target ?? set.Resolve("prod-db-01", 22, false);
        return CaProvenance.Build(
            profile, DeviceUuid, "win-alice-01", "WINDOWS", ssh ?? DirectSsh(), resolved);
    }

    public static CaEnrollmentSpec Spec() => new()
    {
        Hostname = "win-alice-01",
        SubjectUuid = SubjectUuid,
        SubjectAccount = "alice@corp.example.com",
    };
}

internal sealed class SshCertificateAuthority : IDisposable
{
    private readonly string _directory;
    private readonly string _keyPath;

    public SshCertificateAuthority(string directory)
    {
        _directory = directory;
        Directory.CreateDirectory(directory);
        _keyPath = System.IO.Path.Combine(directory, "ca");
        var (code, output) = TestEnv.Run(
            TestEnv.SshKeygenPath, $"-q -t ed25519 -N \"\" -C test-ca -f \"{_keyPath}\"");
        Assert.True(code == 0, output);
    }

    /// <summary>Signs a user key and returns the certificate line plus the parsed certificate.</summary>
    public (string Line, OpenSshCertificate Certificate) Sign(
        string publicKeyLine,
        string[] principals,
        string keyId,
        string validity = "-1m:+5m",
        ulong? serial = null)
    {
        var pub = System.IO.Path.Combine(_directory, "user-" + Guid.NewGuid().ToString("N") + ".pub");
        File.WriteAllText(pub, publicKeyLine + "\n");
        var serialArg = serial is { } serialValue ? $"-z {serialValue} " : "";
        var (code, output) = TestEnv.Run(
            TestEnv.SshKeygenPath,
            $"-q -s \"{_keyPath}\" {serialArg}-I \"{keyId}\" -n {string.Join(',', principals)} -V {validity} \"{pub}\"");
        Assert.True(code == 0, output);
        var line = File.ReadAllText(pub.Replace(".pub", "-cert.pub")).Trim();
        return (line, OpenSshCertificate.Parse(line));
    }

    public void Dispose()
    {
    }
}

/// <summary>
/// In-process CA: handles enroll, certificate request and status polling, and signs real OpenSSH
/// certificates with ssh-keygen so the tests exercise the same wire format as production.
/// </summary>
internal sealed class FakeCaServer : IDisposable
{
    private readonly string _directory;
    private readonly X509Certificate2 _root;
    private readonly SshCertificateAuthority _sshCa;
    private string _requestId = Guid.NewGuid().ToString("D");
    private ulong _nextSerial = 1000;
    private string? _issuedLine;
    private string? _issuedPurpose;
    private string? _issuedEntitlementId;
    private Queue<string> _statuses = new();
    private ECParameters? _devicePublicKey;

    public FakeCaServer(string directory)
    {
        _directory = System.IO.Path.Combine(directory, "fake-ca-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_directory);
        _sshCa = new SshCertificateAuthority(_directory);
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Fake Device CA", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        _root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        Handler = new HandlerImpl(this);
    }

    public string RootPem => _root.ExportCertificatePem();

    public byte[] TrustPem() => Encoding.UTF8.GetBytes(RootPem);

    public string EnrollmentToken { get; } = "enroll-" + Guid.NewGuid().ToString("N");
    public HttpMessageHandler Handler { get; }
    public bool ForceUnauthorized { get; set; }
    public bool ForceForbidden { get; set; }
    public bool ReturnNotModified { get; set; }
    public bool IncludeEtag { get; set; } = true;
    public bool ApprovalCapable { get; set; } = true;
    public string? EnrollmentDeviceUuidOverride { get; set; }
    public string? DeviceTokenOverride { get; set; }
    public bool MismatchDeviceCertificate { get; set; }
    public ManualResetEventSlim? CertificateRequestEntered { get; set; }
    public ManualResetEventSlim? CertificateRequestGate { get; set; }
    public ManualResetEventSlim? PollEntered { get; set; }
    public ManualResetEventSlim? PollGate { get; set; }
    public ManualResetEventSlim? AuditRequestEntered { get; set; }
    public ManualResetEventSlim? AuditRequestGate { get; set; }
    public (HttpStatusCode Status, string Code)? CertificateRequestProblem { get; set; }
    public CaBreakGlassEntitlement? BreakGlassEntitlement { get; set; }
    public (HttpStatusCode Status, string Code)? BreakGlassEntitlementProblem { get; set; }
    public int TransientCertificateFailures { get; set; }
    public (HttpStatusCode Status, string Code)? AuditProblem { get; set; }
    public int AuditTransientFailures { get; set; }
    public List<CaAuditEventBatch> AuditBatches { get; } = [];
    public bool AuditSignatureValid { get; private set; } = true;

    public int EnrollCount { get; private set; }
    public int CertificateRequestCount { get; private set; }
    public int PollCount { get; private set; }
    public List<(string Method, string Path, Dictionary<string, string> Headers, string Body)> Requests { get; } = [];

    public void StatusSequence(params string[] statuses) => _statuses = new Queue<string>(statuses);

    public CaClient CreateClient(CaDeviceIdentity? identity = null)
    {
        var options = new CaClientOptions
        {
            BaseUri = new Uri("https://ca.test"),
            Trust = TrustBundle(),
            MaxRetries = 0,
        };
        if (identity != null)
        {
            return new CaClient(options.WithClientCertificate(identity.CreateClientCertificate()), Handler);
        }
        return new CaClient(options, Handler);
    }

    public CaClientOptions BaseOptions() => new()
    {
        BaseUri = new Uri("https://ca.test"),
        Trust = TrustBundle(),
        MaxRetries = 0,
    };

    /// <summary>Provider factory that keeps the fake transport (a real TLS handler would hit DNS).</summary>
    public Func<CaDeviceIdentity, CaClient> ClientFactory()
    {
        var options = BaseOptions();
        return identity => new CaClient(
            options.WithClientCertificate(identity.CreateClientCertificate()), Handler);
    }

    public CaTrustBundle TrustBundle()
    {
        var pem = Encoding.UTF8.GetBytes(_root.ExportCertificatePem());
        return CaTrustBundle.FromPem(pem, Convert.ToHexString(SHA256.HashData(pem)).ToLowerInvariant());
    }

    public CaDeviceEnrollmentResponse BuildEnrollment(CaPendingEnrollment pending)
    {
        var csr = DeviceCsr.ParseAndVerify(pending.CsrPem);
        var bcPublic = DeviceCsr.PublicKey(csr);
        var encoded = bcPublic.Q.GetEncoded(false);
        _devicePublicKey = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = encoded[1..33], Y = encoded[33..65] },
        };
        using var deviceKey = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = encoded[1..33], Y = encoded[33..65] },
        });
        using var mismatchKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var certificateKey = MismatchDeviceCertificate ? mismatchKey : deviceKey;
        var request = new CertificateRequest("CN=bwssh-device", certificateKey, HashAlgorithmName.SHA256);
        using var certificate = request.Create(
            _root, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(12),
            RandomNumberGenerator.GetBytes(8));
        return new CaDeviceEnrollmentResponse
        {
            DeviceUuid = EnrollmentDeviceUuidOverride ?? pending.DeviceUuid,
            ClientType = "WINDOWS_GUI",
            ApprovalCapable = ApprovalCapable,
            MtlsCertificatePem = certificate.ExportCertificatePem(),
            MtlsCaChainPem = [_root.ExportCertificatePem()],
            DeviceToken = DeviceTokenOverride ??
                          "device-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"),
            TokenExpiresAt = DateTimeOffset.UtcNow.AddHours(8),
            RegisteredAt = DateTimeOffset.UtcNow,
        };
    }

    internal HttpResponseMessage Handle(HttpRequestMessage request)
    {
        var body = request.Content == null ? "" : request.Content.ReadAsStringAsync().Result;
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in request.Headers)
        {
            headers[header.Key] = string.Join(",", header.Value);
        }
        Requests.Add((request.Method.Method, request.RequestUri!.PathAndQuery, headers, body));

        if (ForceUnauthorized)
        {
            return Problem(HttpStatusCode.Unauthorized, "UNAUTHENTICATED", "token rejected");
        }
        if (ForceForbidden)
        {
            return Problem(HttpStatusCode.Forbidden, "FORBIDDEN", "device mismatch");
        }

        var path = request.RequestUri.AbsolutePath;
        if (path == "/v1/devices/enroll")
        {
            return Enroll(body);
        }
        if (path.StartsWith("/v1/break-glass/entitlements/", StringComparison.Ordinal) &&
            request.Method == HttpMethod.Get)
        {
            return GetBreakGlassEntitlement(path);
        }
        if (path == "/v1/certificates")
        {
            CertificateRequestEntered?.Set();
            CertificateRequestGate?.Wait(TimeSpan.FromSeconds(10));
            return RequestCertificate(body);
        }
        if (path == "/v1/audit/events")
        {
            AuditRequestEntered?.Set();
            AuditRequestGate?.Wait(TimeSpan.FromSeconds(10));
            return UploadAuditBatch(body, headers);
        }
        if (path.StartsWith("/v1/certificates/", StringComparison.Ordinal))
        {
            return PollStatus(request);
        }
        return new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    private HttpResponseMessage UploadAuditBatch(
        string body,
        Dictionary<string, string> headers)
    {
        if (AuditTransientFailures > 0)
        {
            AuditTransientFailures--;
            return Problem(HttpStatusCode.ServiceUnavailable, "SERVICE_UNAVAILABLE", "try later");
        }
        if (AuditProblem is { } problem)
        {
            return Problem(problem.Status, problem.Code, "audit rejected");
        }
        if (!headers.TryGetValue("Idempotency-Key", out var idempotency) ||
            idempotency.Length is < 16 or > 128)
        {
            return Problem(HttpStatusCode.BadRequest, "VALIDATION_FAILED", "missing Idempotency-Key");
        }
        CaAuditEventBatch batch;
        try
        {
            batch = JsonSerializer.Deserialize<CaAuditEventBatch>(body, CaAuditJson.Options)
                    ?? throw new JsonException("empty batch");
        }
        catch (JsonException)
        {
            return Problem(HttpStatusCode.BadRequest, "VALIDATION_FAILED", "malformed batch");
        }
        if (batch.BatchId != idempotency)
        {
            return Problem(HttpStatusCode.BadRequest, "VALIDATION_FAILED", "Idempotency-Key mismatch");
        }
        try
        {
            using var key = _devicePublicKey is { } parameters ? ECDsa.Create(parameters) : null;
            AuditSignatureValid = key != null && CaAuditSigner.Verify(batch, key);
        }
        catch (CryptographicException)
        {
            AuditSignatureValid = false;
        }
        if (!AuditSignatureValid)
        {
            return Problem(HttpStatusCode.UnprocessableEntity, "VALIDATION_FAILED", "signature invalid");
        }
        AuditBatches.Add(batch);
        return Json((HttpStatusCode)202, new JsonObject
        {
            ["batch_id"] = batch.BatchId,
            ["accepted"] = batch.Events.Count,
            ["duplicates"] = 0,
            ["rejected"] = new JsonArray(),
        });
    }

    private HttpResponseMessage Enroll(string body)
    {
        EnrollCount++;
        var node = JsonNode.Parse(body)!;
        var pending = new CaPendingEnrollment
        {
            DeviceUuid = node["device_uuid"]!.GetValue<string>(),
            Hostname = node["hostname"]!.GetValue<string>(),
            Platform = node["platform"]!.GetValue<string>(),
            ClientType = node["client_type"]!.GetValue<string>(),
            SubjectUuid = node["subject_uuid"]!.GetValue<string>(),
            SubjectAccount = node["subject_account"]!.GetValue<string>(),
            CsrPem = node["csr_pem"]!.GetValue<string>(),
            PrivateKeyPkcs8 = [],
            IdempotencyKey = "unused",
            CreatedAt = DateTimeOffset.UtcNow,
        };
        var response = BuildEnrollment(pending);
        return Json(HttpStatusCode.Created, new JsonObject
        {
            ["device_uuid"] = response.DeviceUuid,
            ["client_type"] = response.ClientType,
            ["approval_capable"] = response.ApprovalCapable,
            ["mtls_certificate_pem"] = response.MtlsCertificatePem,
            ["mtls_ca_chain_pem"] = new JsonArray(
                response.MtlsCaChainPem.Select(p => (JsonNode?)JsonValue.Create(p)).ToArray()),
            ["device_token"] = response.DeviceToken,
            ["token_expires_at"] = response.TokenExpiresAt,
            ["registered_at"] = response.RegisteredAt,
        });
    }

    private HttpResponseMessage GetBreakGlassEntitlement(string path)
    {
        if (BreakGlassEntitlementProblem is { } problem)
        {
            return Problem(problem.Status, problem.Code, "entitlement rejected");
        }
        var entitlement = BreakGlassEntitlement;
        var expectedId = path["/v1/break-glass/entitlements/".Length..];
        if (entitlement == null ||
            !string.Equals(entitlement.EntitlementId, expectedId, StringComparison.Ordinal))
        {
            return Problem(HttpStatusCode.NotFound, "BREAK_GLASS_ENTITLEMENT_NOT_FOUND", "not found");
        }
        var options = new JsonSerializerOptions(CaAuditJson.Options)
        {
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.Never,
        };
        return Json(HttpStatusCode.OK, JsonSerializer.SerializeToNode(entitlement, options)!);
    }

    private HttpResponseMessage RequestCertificate(string body)
    {
        CertificateRequestCount++;
        if (TransientCertificateFailures > 0)
        {
            TransientCertificateFailures--;
            return Problem(HttpStatusCode.ServiceUnavailable, "SERVICE_UNAVAILABLE", "try later");
        }
        if (CertificateRequestProblem is { } problem)
        {
            return Problem(problem.Status, problem.Code, "request rejected");
        }
        var node = JsonNode.Parse(body)!;
        var publicKey = node["public_key"]!.GetValue<string>();
        var principals = node["principals"]!.AsArray().Select(p => p!.GetValue<string>()).ToArray();
        var purpose = node["certificate_purpose"]?.GetValue<string>() ?? CaPolicy.StandardPurpose;
        var entitlementId = node["break_glass_entitlement_id"]?.GetValue<string>();
        var ttl = node["ttl_seconds"]?.GetValue<int>() ?? CaPolicy.DefaultTtlSeconds;
        if (purpose == CaPolicy.BreakGlassCachePurpose)
        {
            if (BreakGlassEntitlement == null ||
                !string.Equals(entitlementId, BreakGlassEntitlement.EntitlementId, StringComparison.Ordinal))
            {
                return Problem(HttpStatusCode.UnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_INVALID",
                    "entitlement invalid");
            }
            if (principals.Length != 1 || ttl is < CaPolicy.BreakGlassMinTtlSeconds or > CaPolicy.BreakGlassMaxTtlSeconds)
            {
                return Problem(HttpStatusCode.BadRequest, "VALIDATION_FAILED", "invalid break-glass request");
            }
        }
        var validity = purpose == CaPolicy.BreakGlassCachePurpose ? $"-1m:+{ttl}s" : "-1m:+5m";
        var newRequestId = Guid.NewGuid().ToString("D");
        var (line, _) = _sshCa.Sign(
            publicKey, principals, "sshca:" + newRequestId, validity, _nextSerial++);
        _requestId = newRequestId;
        _issuedLine = line;
        _issuedPurpose = purpose == CaPolicy.BreakGlassCachePurpose ? purpose : null;
        _issuedEntitlementId = purpose == CaPolicy.BreakGlassCachePurpose ? entitlementId : null;
        if (_statuses.Count == 0)
        {
            _statuses.Enqueue(CaRequestStatus.Issued);
        }
        return Json((HttpStatusCode)202, new JsonObject
        {
            ["request_id"] = _requestId,
            ["status"] = "PENDING",
            ["revision"] = 0,
            ["created_at"] = DateTimeOffset.UtcNow,
            ["expires_at"] = DateTimeOffset.UtcNow.AddMinutes(2),
            ["poll_after_seconds"] = 0,
            ["poll_url"] = "/v1/certificates/" + _requestId,
        });
    }

    private HttpResponseMessage PollStatus(HttpRequestMessage request)
    {
        PollCount++;
        PollEntered?.Set();
        PollGate?.Wait(TimeSpan.FromSeconds(10));
        if (ReturnNotModified && request.Headers.TryGetValues("If-None-Match", out var values) &&
            values.Contains("\"1\""))
        {
            var notModified = new HttpResponseMessage(HttpStatusCode.NotModified);
            notModified.Headers.ETag = new EntityTagHeaderValue("\"1\"");
            return notModified;
        }

        var status = _statuses.Count > 0 ? _statuses.Dequeue() : CaRequestStatus.Issued;
        var node = new JsonObject
        {
            ["request_id"] = _requestId,
            ["status"] = status,
            ["revision"] = PollCount,
            ["created_at"] = DateTimeOffset.UtcNow,
            ["updated_at"] = DateTimeOffset.UtcNow,
            ["expires_at"] = DateTimeOffset.UtcNow.AddMinutes(2),
            ["poll_after_seconds"] = status is CaRequestStatus.Pending or CaRequestStatus.Approved ? 0 : 60,
        };
        if (status == CaRequestStatus.Issued)
        {
            Assert.NotNull(_issuedLine);
            var parsed = OpenSshCertificate.Parse(_issuedLine);
            var certificateNode = new JsonObject
            {
                ["certificate"] = _issuedLine,
                ["ca_key_id"] = "ca-test",
                ["serial"] = parsed.Serial.ToString(),
                ["key_id"] = parsed.KeyId,
                ["principals"] = new JsonArray(parsed.Principals.Select(p => (JsonNode?)JsonValue.Create(p)).ToArray()),
                ["valid_after"] = parsed.ValidAfter,
                ["valid_before"] = parsed.ValidBefore,
                ["fingerprint_sha256"] = parsed.Fingerprint,
                ["certificate_type"] = "user",
                ["issued_at"] = DateTimeOffset.UtcNow,
            };
            if (_issuedPurpose != null)
            {
                certificateNode["certificate_purpose"] = _issuedPurpose;
                certificateNode["break_glass_entitlement_id"] = _issuedEntitlementId;
            }
            node["certificate"] = certificateNode;
        }
        else if (status == CaRequestStatus.Failed)
        {
            node["failure"] = new JsonObject
            {
                ["code"] = "INTERNAL_ERROR",
                ["message"] = "signer unavailable",
                ["retryable"] = false,
            };
        }
        else if (status == CaRequestStatus.Denied)
        {
            node["decision"] = new JsonObject
            {
                ["decision"] = "DENY",
                ["decided_at"] = DateTimeOffset.UtcNow,
                ["approver_account"] = "approver@corp.example.com",
            };
        }

        var response = Json(HttpStatusCode.OK, node);
        if (IncludeEtag)
        {
            response.Headers.ETag = new EntityTagHeaderValue("\"1\"");
        }
        return response;
    }

    private static HttpResponseMessage Json(HttpStatusCode status, JsonNode body) =>
        new(status) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };

    private static HttpResponseMessage Problem(HttpStatusCode status, string code, string detail) =>
        new(status)
        {
            Content = new StringContent(new JsonObject
            {
                ["type"] = "about:blank",
                ["title"] = code,
                ["status"] = (int)status,
                ["code"] = code,
                ["detail"] = detail,
                ["request_id"] = "req-1",
            }.ToJsonString(), Encoding.UTF8, "application/problem+json"),
        };

    public void Dispose() => _root.Dispose();

    private sealed class HandlerImpl(FakeCaServer server) : HttpMessageHandler
    {
        // Run the fake transport off the caller's thread: gates in Handle() model a long poll or a
        // slow upload, and production HttpClient.SendAsync never blocks the thread that awaits it.
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.Run(() => server.Handle(request));
    }
}
