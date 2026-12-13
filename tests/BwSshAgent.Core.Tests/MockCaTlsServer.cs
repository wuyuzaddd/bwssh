using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Ca;

namespace BwSshAgent.Core.Tests;

/// <summary>One request observed by <see cref="MockCaTlsServer"/>; secrets stay in the test process.</summary>
internal sealed record MockCaRequest(
    string Method,
    string PathAndQuery,
    IReadOnlyDictionary<string, string> Headers,
    string Body,
    bool ClientCertificatePresented);

/// <summary>
/// A real loopback HTTPS CA used by the S9 end-to-end test. It listens with <see cref="SslStream"/>,
/// serves a self-signed root that the client pins by SHA-256, requests an mTLS certificate and rejects
/// certificate/poll/audit calls without one. Enrollment, certificates and audit batches are parsed and
/// verified independently of the production code paths.
/// </summary>
internal sealed class MockCaTlsServer : IAsyncDisposable
{
    private static readonly JsonSerializerOptions WireJson = new() { WriteIndented = false };

    private readonly TcpListener _enrollListener;
    private readonly TcpListener _deviceListener;
    private readonly X509Certificate2 _root;
    private readonly X509Certificate2 _serverCertificate;
    private readonly SslStreamCertificateContext _serverContext;
    private readonly string? _serverKeyContainerPath;
    private readonly SshCertificateAuthority _sshCa;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _enrollLoop;
    private readonly Task _deviceLoop;
    private readonly Lock _gate = new();
    private readonly List<MockCaRequest> _requests = [];
    private readonly List<CaAuditEventBatch> _auditBatches = [];
    private readonly List<string> _auditRawBatches = [];
    private readonly List<string> _auditVerificationErrors = [];
    private readonly List<string> _serverErrors = [];
    private ECParameters? _devicePublicKey;
    private string _deviceUuid = "";
    private string _deviceToken = "";
    private string _requestId = "";
    private string? _issuedCertificate;
    private string? _certificateRequestPublicKey;
    private readonly int _enrollPort;
    private readonly int _devicePort;
    private bool _disposed;

    private MockCaTlsServer(string directory)
    {
        Directory = directory;
        _sshCa = new SshCertificateAuthority(directory);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Mock CA Root", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var createdRoot = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        // Keep every private key ephemeral: on Windows an unflaged PFX import would land in the user
        // profile, which would defeat the "CA signing key is not on disk" assertion.
        _root = X509CertificateLoader.LoadPkcs12(
            createdRoot.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.EphemeralKeySet);

        // A real CA root does not serve TLS itself: issue a short-lived server leaf for loopback.
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var serverRequest = new CertificateRequest("CN=mock-ca.local", serverKey, HashAlgorithmName.SHA256);
        serverRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        serverRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        serverRequest.CertificateExtensions.Add(san.Build());
        serverRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var createdServer = serverRequest.Create(
            _root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1),
            RandomNumberGenerator.GetBytes(8));
        using var serverWithKey = createdServer.CopyWithPrivateKey(serverKey);
        // SChannel cannot use ephemeral CNG keys for a TLS server certificate. On Windows the key goes
        // into a temporary current-user container (not PersistKeySet) owned by this test process; on
        // other platforms it stays ephemeral. This is the mock CA's key, never the client's.
        var serverFlags = OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
            : X509KeyStorageFlags.EphemeralKeySet;
        _serverCertificate = X509CertificateLoader.LoadPkcs12(
            serverWithKey.Export(X509ContentType.Pfx), null, serverFlags);
        _serverKeyContainerPath = FindWindowsKeyContainer(_serverCertificate);
        // Send the pinned root as part of the handshake so the client can build the custom-root chain.
        _serverContext = SslStreamCertificateContext.Create(
            _serverCertificate, new X509Certificate2Collection(_root), offline: true);

        // SChannel's server-side client-certificate request is mandatory, so enrollment (which has no
        // certificate yet) gets its own loopback endpoint. The device endpoint requires mTLS.
        _enrollListener = new TcpListener(IPAddress.Loopback, 0);
        _enrollListener.Start();
        _enrollPort = ((IPEndPoint)_enrollListener.LocalEndpoint).Port;
        _deviceListener = new TcpListener(IPAddress.Loopback, 0);
        _deviceListener.Start();
        _devicePort = ((IPEndPoint)_deviceListener.LocalEndpoint).Port;
        _enrollLoop = AcceptLoopAsync(_enrollListener, requireClientCertificate: false, _cts.Token);
        _deviceLoop = AcceptLoopAsync(_deviceListener, requireClientCertificate: true, _cts.Token);
    }

    public string Directory { get; }
    public string BaseUrl => $"https://127.0.0.1:{_devicePort}/";
    public string EnrollmentBaseUrl => $"https://127.0.0.1:{_enrollPort}/";

    /// <summary>Windows key-container file for the mock TLS leaf, or null off-Windows/ephemeral keys.</summary>
    internal string? ServerKeyContainerPath => _serverKeyContainerPath;
    public string EnrollmentToken { get; } = "enroll-" + Guid.NewGuid().ToString("N");
    public byte[] RootPem => Encoding.UTF8.GetBytes(_root.ExportCertificatePem());

    public IReadOnlyList<MockCaRequest> Requests
    {
        get
        {
            lock (_gate)
            {
                return [.. _requests];
            }
        }
    }

    public IReadOnlyList<CaAuditEventBatch> AuditBatches
    {
        get
        {
            lock (_gate)
            {
                return [.. _auditBatches];
            }
        }
    }

    public IReadOnlyList<string> AuditRawBatches
    {
        get
        {
            lock (_gate)
            {
                return [.. _auditRawBatches];
            }
        }
    }

    public IReadOnlyList<string> AuditVerificationErrors
    {
        get
        {
            lock (_gate)
            {
                return [.. _auditVerificationErrors];
            }
        }
    }

    public IReadOnlyList<string> ServerErrors
    {
        get
        {
            lock (_gate)
            {
                return [.. _serverErrors];
            }
        }
    }

    public string DeviceUuid
    {
        get
        {
            lock (_gate)
            {
                return _deviceUuid;
            }
        }
    }

    public string? IssuedCertificate
    {
        get
        {
            lock (_gate)
            {
                return _issuedCertificate;
            }
        }
    }

    public string? CertificateRequestPublicKey
    {
        get
        {
            lock (_gate)
            {
                return _certificateRequestPublicKey;
            }
        }
    }

    public static Task<MockCaTlsServer> StartAsync(CaTempDirectory directory) =>
        Task.FromResult(new MockCaTlsServer(directory.Path));

    public static string? Header(IReadOnlyDictionary<string, string> headers, string name) =>
        headers.TryGetValue(name, out var value) ? value : null;

    private async Task AcceptLoopAsync(
        TcpListener listener,
        bool requireClientCertificate,
        CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                return;
            }
            _ = Task.Run(
                () => ServeAsync(client, requireClientCertificate, ct), CancellationToken.None);
        }
    }

    private async Task ServeAsync(TcpClient client, bool requireClientCertificate, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                await using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false,
                    (_, _, _, _) => true);
                await ssl.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificateContext = _serverContext,
                        ClientCertificateRequired = requireClientCertificate,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    },
                    ct);

                using var clientCertificate = ssl.RemoteCertificate == null
                    ? null
                    : X509CertificateLoader.LoadCertificate(ssl.RemoteCertificate.GetRawCertData());
                var request = await ReadRequestAsync(ssl, ct);
                if (request == null)
                {
                    return;
                }
                var (method, target, headers, body) = request.Value;
                var response = Handle(method, target, headers, body, clientCertificate);
                await WriteResponseAsync(ssl, response, ct);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                lock (_gate)
                {
                    _serverErrors.Add(ex.GetType().Name + ": " + ex.Message);
                }
            }
        }
    }

    private static async Task<(string Method, string Target, IReadOnlyDictionary<string, string> Headers, string Body)?>
        ReadRequestAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new List<byte>(2048);
        var chunk = new byte[2048];
        var headerEnd = -1;
        while (headerEnd < 0)
        {
            var read = await stream.ReadAsync(chunk, ct);
            if (read == 0)
            {
                return null;
            }
            buffer.AddRange(chunk.AsSpan(0, read).ToArray());
            headerEnd = IndexOfHeaderEnd(buffer);
            if (buffer.Count > 128 * 1024)
            {
                return null;
            }
        }

        var head = Encoding.Latin1.GetString(buffer.ToArray(), 0, headerEnd);
        var lines = head.Split("\r\n");
        var requestLine = lines[0].Split(' ');
        if (requestLine.Length < 2)
        {
            return null;
        }
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }
            headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
        }

        var bodyStart = headerEnd + 4;
        var length = headers.TryGetValue("Content-Length", out var raw) && int.TryParse(raw, out var parsed)
            ? parsed
            : 0;
        var bodyBytes = buffer.Skip(bodyStart).ToList();
        while (bodyBytes.Count < length)
        {
            var read = await stream.ReadAsync(chunk, ct);
            if (read == 0)
            {
                break;
            }
            bodyBytes.AddRange(chunk.AsSpan(0, read).ToArray());
        }
        var body = Encoding.UTF8.GetString(bodyBytes.ToArray(), 0, Math.Min(length, bodyBytes.Count));
        return (requestLine[0], requestLine[1], headers, body);
    }

    private static int IndexOfHeaderEnd(List<byte> buffer)
    {
        for (var i = 3; i < buffer.Count; i++)
        {
            if (buffer[i - 3] == '\r' && buffer[i - 2] == '\n' && buffer[i - 1] == '\r' && buffer[i] == '\n')
            {
                return i - 3;
            }
        }
        return -1;
    }

    private static async Task WriteResponseAsync(Stream stream, MockResponse response, CancellationToken ct)
    {
        var reason = response.Status switch
        {
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            304 => "Not Modified",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            422 => "Unprocessable Entity",
            500 => "Internal Server Error",
            _ => "OK",
        };
        var body = response.Body ?? [];
        var head = new StringBuilder()
            .Append("HTTP/1.1 ").Append(response.Status).Append(' ').Append(reason).Append("\r\n")
            .Append("Content-Length: ").Append(body.Length).Append("\r\n")
            .Append("Connection: close\r\n");
        if (response.ContentType != null)
        {
            head.Append("Content-Type: ").Append(response.ContentType).Append("\r\n");
        }
        foreach (var (name, value) in response.Headers)
        {
            head.Append(name).Append(": ").Append(value).Append("\r\n");
        }
        head.Append("\r\n");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(head.ToString()), ct);
        if (body.Length > 0)
        {
            await stream.WriteAsync(body, ct);
        }
        await stream.FlushAsync(ct);
    }

    private MockResponse Handle(
        string method,
        string target,
        IReadOnlyDictionary<string, string> headers,
        string body,
        X509Certificate2? clientCertificate)
    {
        var uri = new Uri("http://localhost" + target);
        var path = uri.AbsolutePath;

        lock (_gate)
        {
            _requests.Add(new MockCaRequest(method, target, headers, body, clientCertificate != null));
        }

        if (path == "/v1/devices/enroll" && method == "POST")
        {
            return Enroll(headers, body);
        }

        if (clientCertificate == null || !ValidateClientCertificate(clientCertificate))
        {
            return Problem(401, "UNAUTHENTICATED", "mTLS client certificate required");
        }

        var authorization = Header(headers, "Authorization");
        if (authorization != "Bearer " + _deviceToken)
        {
            return Problem(401, "UNAUTHENTICATED", "device token rejected");
        }

        if (path == "/v1/certificates" && method == "POST")
        {
            return RequestCertificate(body);
        }
        if (path.StartsWith("/v1/certificates/", StringComparison.Ordinal) && method == "GET")
        {
            return PollCertificate(path);
        }
        if (path == "/v1/audit/events" && method == "POST")
        {
            return UploadAudit(headers, body);
        }
        return Problem(404, "NOT_FOUND", "no such route");
    }

    private bool ValidateClientCertificate(X509Certificate2 certificate)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.CustomTrustStore.Add(_root);
        return chain.Build(certificate) && chain.ChainElements.Count >= 2;
    }

    private MockResponse Enroll(IReadOnlyDictionary<string, string> headers, string body)
    {
        if (Header(headers, "Authorization") != "Bearer " + EnrollmentToken)
        {
            return Problem(401, "UNAUTHENTICATED", "enrollment token rejected");
        }
        if (Header(headers, "Idempotency-Key") is not { Length: >= 16 and <= 128 })
        {
            return Problem(400, "VALIDATION_FAILED", "missing Idempotency-Key");
        }
        JsonNode request;
        try
        {
            request = JsonNode.Parse(body) ?? throw new JsonException("empty");
        }
        catch (JsonException)
        {
            return Problem(400, "VALIDATION_FAILED", "malformed enrollment request");
        }

        var uuid = request["device_uuid"]?.GetValue<string>() ?? "";
        var csrPem = request["csr_pem"]?.GetValue<string>() ?? "";
        if (!Guid.TryParseExact(uuid, "D", out _) || !csrPem.Contains("CERTIFICATE REQUEST", StringComparison.Ordinal))
        {
            return Problem(400, "VALIDATION_FAILED", "invalid enrollment request");
        }

        try
        {
            var csr = DeviceCsr.ParseAndVerify(csrPem);
            var publicKey = DeviceCsr.PublicKey(csr);
            var encoded = publicKey.Q.GetEncoded(false);
            var parameters = new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = encoded[1..33], Y = encoded[33..65] },
            };
            using var deviceKey = ECDsa.Create(parameters);
            var certificateRequest = new CertificateRequest("CN=bwssh-device", deviceKey, HashAlgorithmName.SHA256);
            certificateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            certificateRequest.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false)); // clientAuth
            using var deviceCertificate = certificateRequest.Create(
                _root, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(8),
                RandomNumberGenerator.GetBytes(8));

            var deviceToken = "device-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
            lock (_gate)
            {
                _devicePublicKey = parameters;
                _deviceUuid = uuid;
                _deviceToken = deviceToken;
                _requestId = Guid.NewGuid().ToString("D");
            }

            return Json(201, new JsonObject
            {
                ["device_uuid"] = uuid,
                ["client_type"] = request["client_type"]?.GetValue<string>() ?? "WINDOWS_GUI",
                ["approval_capable"] = true,
                ["mtls_certificate_pem"] = deviceCertificate.ExportCertificatePem(),
                ["mtls_ca_chain_pem"] = new JsonArray(_root.ExportCertificatePem()),
                ["device_token"] = deviceToken,
                ["token_expires_at"] = DateTimeOffset.UtcNow.AddHours(8),
                ["registered_at"] = DateTimeOffset.UtcNow,
            });
        }
        catch (Exception ex) when (ex is CaException or CryptographicException)
        {
            return Problem(400, "VALIDATION_FAILED", "CSR rejected");
        }
    }

    private MockResponse RequestCertificate(string body)
    {
        JsonNode request;
        try
        {
            request = JsonNode.Parse(body) ?? throw new JsonException("empty");
        }
        catch (JsonException)
        {
            return Problem(400, "VALIDATION_FAILED", "malformed certificate request");
        }
        var publicKey = request["public_key"]?.GetValue<string>() ?? "";
        var principals = request["principals"]?.AsArray().Select(p => p!.GetValue<string>()).ToArray() ?? [];
        var ttl = request["ttl_seconds"]?.GetValue<int>() ?? 0;
        if (publicKey.Length < 32 || principals.Length == 0 || ttl is < 60 or > 3600)
        {
            return Problem(400, "VALIDATION_FAILED", "invalid certificate request");
        }

        var (line, _) = _sshCa.Sign(
            publicKey, principals, "sshca:" + _requestId, $"-1m:+{ttl}s");
        lock (_gate)
        {
            _issuedCertificate = line;
            _certificateRequestPublicKey = publicKey;
        }
        return Json(202, new JsonObject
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

    private MockResponse PollCertificate(string path)
    {
        if (!path.EndsWith(_requestId, StringComparison.OrdinalIgnoreCase))
        {
            return Problem(404, "NOT_FOUND", "unknown request");
        }
        var line = _issuedCertificate;
        if (line == null)
        {
            return Problem(404, "NOT_FOUND", "no certificate");
        }
        var parsed = OpenSshCertificate.Parse(line);
        var response = Json(200, new JsonObject
        {
            ["request_id"] = _requestId,
            ["status"] = "ISSUED",
            ["revision"] = 1,
            ["created_at"] = DateTimeOffset.UtcNow,
            ["updated_at"] = DateTimeOffset.UtcNow,
            ["expires_at"] = DateTimeOffset.UtcNow.AddMinutes(2),
            ["poll_after_seconds"] = 60,
            ["certificate"] = new JsonObject
            {
                ["certificate"] = line,
                ["ca_key_id"] = "mock-ca",
                ["serial"] = parsed.Serial.ToString(),
                ["key_id"] = parsed.KeyId,
                ["principals"] = new JsonArray(parsed.Principals.Select(p => (JsonNode?)JsonValue.Create(p)).ToArray()),
                ["valid_after"] = parsed.ValidAfter,
                ["valid_before"] = parsed.ValidBefore,
                ["fingerprint_sha256"] = parsed.Fingerprint,
                ["certificate_type"] = "user",
                ["issued_at"] = DateTimeOffset.UtcNow,
            },
        });
        response.Headers.Add(("ETag", "\"1\""));
        return response;
    }

    private MockResponse UploadAudit(IReadOnlyDictionary<string, string> headers, string body)
    {
        var idempotency = Header(headers, "Idempotency-Key");
        CaAuditEventBatch batch;
        try
        {
            batch = JsonSerializer.Deserialize<CaAuditEventBatch>(body, CaAuditJson.Options)
                    ?? throw new JsonException("empty batch");
        }
        catch (JsonException)
        {
            return Problem(400, "VALIDATION_FAILED", "malformed batch");
        }
        if (batch.BatchId != idempotency)
        {
            return Problem(400, "VALIDATION_FAILED", "Idempotency-Key must equal batch_id");
        }

        string? error = null;
        try
        {
            AuditSchema.ValidateBatch(batch);
        }
        catch (Exception ex)
        {
            error = "schema: " + ex.Message;
        }

        var canonicalNode = JsonNode.Parse(body)!.AsObject();
        canonicalNode.Remove("signature");
        var canonical = Canonicalize(canonicalNode);
        var expectedHash = Convert.ToHexStringLower(SHA256.HashData(canonical));
        if (error == null && !string.Equals(expectedHash, batch.Signature.BatchHash, StringComparison.Ordinal))
        {
            error = $"batch_hash mismatch: canonical={expectedHash} wire={batch.Signature.BatchHash}";
        }
        if (error == null)
        {
            try
            {
                using var key = _devicePublicKey is { } parameters ? ECDsa.Create(parameters) : null;
                if (key == null)
                {
                    error = "no enrollment public key";
                }
                else if (!key.VerifyData(
                             canonical,
                             Convert.FromBase64String(batch.Signature.Signature),
                             HashAlgorithmName.SHA256,
                             DSASignatureFormat.Rfc3279DerSequence))
                {
                    error = "ECDSA signature does not verify over the canonical bytes";
                }
            }
            catch (Exception ex) when (ex is CryptographicException or FormatException)
            {
                error = "signature parse: " + ex.Message;
            }
        }
        if (error == null && (batch.DeviceUuid != _deviceUuid ||
                              batch.Signature.KeyId != _deviceUuid ||
                              batch.Signature.Algorithm != "ECDSA_P256"))
        {
            error = "device_uuid/key_id/algorithm mismatch";
        }
        if (error != null)
        {
            lock (_gate)
            {
                _auditVerificationErrors.Add(error);
            }
            return Problem(422, "VALIDATION_FAILED", error);
        }

        lock (_gate)
        {
            _auditBatches.Add(batch);
            _auditRawBatches.Add(body);
        }
        return Json(202, new JsonObject
        {
            ["batch_id"] = batch.BatchId,
            ["accepted"] = batch.Events.Count,
            ["duplicates"] = 0,
            ["rejected"] = new JsonArray(),
        });
    }

    /// <summary>
    /// Test-local RFC 8785 subset: sort object keys by UTF-16 code units and use minimal escaping.
    /// It is deliberately independent of <see cref="CaAuditSigner"/> / <see cref="CaAuditCanonicalJson"/>.
    /// </summary>
    internal static byte[] Canonicalize(JsonNode node)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions
               {
                   Indented = false,
                   Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
               }))
        {
            Write(writer, node);
        }
        return stream.ToArray();
    }

    private static void Write(Utf8JsonWriter writer, JsonNode? node)
    {
        switch (node)
        {
            case null:
                writer.WriteNullValue();
                break;
            case JsonObject obj:
                writer.WriteStartObject();
                foreach (var property in obj.OrderBy(p => p.Key, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(property.Key);
                    Write(writer, property.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonArray array:
                writer.WriteStartArray();
                foreach (var item in array)
                {
                    Write(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                node.WriteTo(writer);
                break;
        }
    }

    private static MockResponse Json(int status, JsonNode body) => new(
        status,
        Encoding.UTF8.GetBytes(body.ToJsonString(WireJson)),
        "application/json");

    private static MockResponse Problem(int status, string code, string detail) => new(
        status,
        Encoding.UTF8.GetBytes(new JsonObject
        {
            ["type"] = "about:blank",
            ["title"] = code,
            ["status"] = status,
            ["code"] = code,
            ["detail"] = detail,
            ["request_id"] = "req-1",
        }.ToJsonString(WireJson)),
        "application/problem+json");

    private static string? FindWindowsKeyContainer(X509Certificate2 certificate)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }
        try
        {
            using var key = certificate.GetECDsaPrivateKey();
            if (key is not ECDsaCng cng)
            {
                return null;
            }
            var name = cng.Key.KeyName;
            if (string.IsNullOrEmpty(name))
            {
                return null;
            }
            var directory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Microsoft", "Crypto", "Keys");
            return Path.Combine(directory, name);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or
                                       InvalidOperationException)
        {
            return null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        await _cts.CancelAsync();
        _enrollListener.Stop();
        _deviceListener.Stop();
        try
        {
            await Task.WhenAll(_enrollLoop, _deviceLoop).WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (Exception)
        {
        }
        _serverCertificate.Dispose();
        // SChannel requires a non-ephemeral key on Windows; a non-persisted UserKeySet container is
        // deleted with the certificate, and this explicit best-effort delete covers driver-era leftovers.
        if (_serverKeyContainerPath != null)
        {
            try
            {
                if (File.Exists(_serverKeyContainerPath))
                {
                    File.Delete(_serverKeyContainerPath);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
        _root.Dispose();
        _sshCa.Dispose();
        _cts.Dispose();
    }

    private sealed class MockResponse(int status, byte[] body, string? contentType)
    {
        public int Status { get; } = status;
        public byte[] Body { get; } = body;
        public string? ContentType { get; } = contentType;
        public List<(string Name, string Value)> Headers { get; } = [];
    }
}
