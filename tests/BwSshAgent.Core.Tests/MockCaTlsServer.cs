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
    private readonly List<CaAuditEvent> _caAuditEvents = [];
    private readonly List<string> _caAuditErrors = [];
    private readonly List<JsonObject> _deviceEvents = [];
    private ECParameters? _devicePublicKey;
    private string _deviceUuid = "";
    private string _deviceToken = "";
    private string _requestId = "";
    private string? _issuedCertificate;
    private string? _certificateRequestPublicKey;
    private CaAuditContext? _pendingCertificateAudit;
    private IReadOnlyList<string>? _pendingCertificatePrincipals;
    private int _pendingCertificateTtl;
    private readonly List<string> _approvalErrors = [];
    private bool _approvalDecided;
    private bool _approvalExpired;
    private int _approvalRevision = 1;
    private bool _approvalSignatureValid = true;
    private string _approvalDecidedStatus = "APPROVED";
    private string? _approvalDecisionReason;
    private bool _rejectLocalGrantOnce;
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

    public IReadOnlyList<CaAuditEvent> CaAuditEvents
    {
        get
        {
            lock (_gate)
            {
                return [.. _caAuditEvents];
            }
        }
    }

    public IReadOnlyList<string> CaAuditErrors
    {
        get
        {
            lock (_gate)
            {
                return [.. _caAuditErrors];
            }
        }
    }

    public string ApprovalRequestId { get; } = Guid.NewGuid().ToString("D");
    public string? ApproverTokenOverride { get; set; }
    public MockApproverIdp? ApproverIdp { get; set; }
    public bool RequireApprovalForCertificates { get; set; }
    public bool UseDesignatedApproverDevice { get; set; }
    public string? DesignatedApproverDeviceUuid { get; set; }
    public DateTimeOffset? ApprovalFallbackAt { get; set; }
    public bool EnforceRoutingFallback { get; set; }
    public (int Status, string Code, string Detail)? DecisionProblemOverride { get; set; }
    public bool ExpirePendingApproval
    {
        get
        {
            lock (_gate)
            {
                return _approvalExpired;
            }
        }
        set
        {
            lock (_gate)
            {
                _approvalExpired = value;
            }
        }
    }
    public bool EnrollApprovalCapable { get; set; } = true;
    public bool RejectLocalGrantOnce
    {
        get
        {
            lock (_gate)
            {
                return _rejectLocalGrantOnce;
            }
        }
        set
        {
            lock (_gate)
            {
                _rejectLocalGrantOnce = value;
            }
        }
    }
    public string LocalGrantRejectionReason { get; set; } = "GRANT_REJECTED_BY_POLICY";
    public bool DeviceApprovalCapable { get; set; } = true;
    public DateTimeOffset DeviceCreatedAt { get; set; } = DateTimeOffset.UtcNow.AddDays(-1);
    public DateTimeOffset? LastSeenAt { get; set; }
    public DateTimeOffset? LastApprovalAt { get; set; }
    public DateTimeOffset? ApprovalRevokedAt { get; set; }
    public DateTimeOffset? DeviceRevokedAt { get; set; }
    public string? DeviceRevocationReason { get; set; }
    public long DeviceRevision { get; set; } = 1;
    public long ApprovalIdleRevokeAfterSeconds { get; set; } = 60L * 24 * 3600;
    public long HeartbeatIdleRevokeAfterSeconds { get; set; } = 30L * 24 * 3600;
    public int DeviceEventsPageSize { get; set; } = 50;
    public string ApprovalDecidedStatus
    {
        get
        {
            lock (_gate)
            {
                return _approvalDecidedStatus;
            }
        }
    }
    public bool ApprovalDecided
    {
        get
        {
            lock (_gate)
            {
                return _approvalDecided;
            }
        }
    }
    public bool ApprovalSignatureValid
    {
        get
        {
            lock (_gate)
            {
                return _approvalSignatureValid;
            }
        }
    }
    public IReadOnlyList<string> ApprovalErrors
    {
        get
        {
            lock (_gate)
            {
                return [.. _approvalErrors];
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
            409 => "Conflict",
            410 => "Gone",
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

        if (path.StartsWith("/v1/approvals/", StringComparison.Ordinal) ||
            path == "/v1/approvals/pending")
        {
            return HandleApproval(method, path, headers, body, uri.Query);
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
        if (path.StartsWith("/v1/devices/", StringComparison.Ordinal) && method == "GET")
        {
            return HandleDevice(path, uri.Query);
        }
        return Problem(404, "NOT_FOUND", "no such route");
    }

    private MockResponse HandleDevice(string path, string query)
    {
        var deviceUuid = DeviceUuid;
        if (path == $"/v1/devices/{deviceUuid}")
        {
            return Json(200, new JsonObject
            {
                ["device_uuid"] = deviceUuid,
                ["subject_uuid"] = CaTestData.SubjectUuid,
                ["subject_account"] = "alice@corp.example.com",
                ["client_type"] = "WINDOWS_GUI",
                ["platform"] = "WINDOWS",
                ["hostname"] = "win-alice-01",
                ["approval_capable"] = DeviceApprovalCapable,
                ["approval_revoked_at"] = TimeNode(ApprovalRevokedAt),
                ["last_seen_at"] = TimeNode(LastSeenAt),
                ["last_approval_at"] = TimeNode(LastApprovalAt),
                ["revoked_at"] = TimeNode(DeviceRevokedAt),
                ["revocation_reason"] = DeviceRevocationReason is null ? null : JsonValue.Create(DeviceRevocationReason),
                ["revision"] = DeviceRevision,
                ["created_at"] = DeviceCreatedAt,
                ["updated_at"] = DateTimeOffset.UtcNow,
                ["approval_idle_revoke_after_seconds"] = ApprovalIdleRevokeAfterSeconds,
                ["heartbeat_idle_revoke_after_seconds"] = HeartbeatIdleRevokeAfterSeconds,
            });
        }
        if (path == $"/v1/devices/{deviceUuid}/events")
        {
            var limit = 50;
            string? cursor = null;
            foreach (var part in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var kv = part.Split('=', 2);
                var name = Uri.UnescapeDataString(kv[0]);
                var value = kv.Length > 1 ? Uri.UnescapeDataString(kv[1]) : "";
                if (name == "limit")
                {
                    if (!int.TryParse(value, out limit) || limit is < 1 or > 200)
                    {
                        return Problem(400, "VALIDATION_FAILED", "invalid limit");
                    }
                }
                else if (name == "cursor")
                {
                    cursor = value;
                }
            }
            var offset = 0;
            if (!string.IsNullOrEmpty(cursor) && (!int.TryParse(cursor, out offset) || offset < 0))
            {
                return Problem(400, "VALIDATION_FAILED", "invalid cursor");
            }
            List<JsonObject> snapshot;
            lock (_gate)
            {
                snapshot = _deviceEvents.Select(e => (JsonObject)e.DeepClone()).ToList();
            }
            var pageSize = Math.Clamp(DeviceEventsPageSize, 1, limit);
            var page = snapshot.Skip(offset).Take(pageSize).ToList();
            var next = offset + page.Count < snapshot.Count ? (offset + page.Count).ToString() : null;
            return Json(200, new JsonObject
            {
                ["items"] = new JsonArray(page.Select(p => (JsonNode?)p).ToArray()),
                ["next_cursor"] = next is null ? null : JsonValue.Create(next),
                ["server_time"] = DateTimeOffset.UtcNow,
            });
        }
        return Problem(404, "NOT_FOUND", "device not found");
    }

    public void AddDeviceEvent(
        string eventType,
        string actor,
        string reason,
        JsonObject? details = null,
        DateTimeOffset? eventTime = null)
    {
        var now = eventTime ?? DateTimeOffset.UtcNow;
        var deviceUuid = DeviceUuid;
        var node = new JsonObject
        {
            ["SchemaVersion"] = "1.0",
            ["EventID"] = Guid.NewGuid().ToString("D"),
            ["DeviceUUID"] = deviceUuid,
            ["SubjectUUID"] = CaTestData.SubjectUuid,
            ["EventType"] = eventType,
            ["Actor"] = actor,
            ["Reason"] = reason,
            ["EventTime"] = now,
            ["RecordedAt"] = now,
        };
        if (details is not null)
        {
            node["Details"] = details.DeepClone();
        }
        lock (_gate)
        {
            _deviceEvents.Add(node);
        }
    }

    private static JsonNode? TimeNode(DateTimeOffset? value) =>
        value is { } timestamp ? JsonValue.Create(timestamp) : null;

    private void RecordCaAuditEvent(CaAuditEvent e)
    {
        try
        {
            CaAuditEventValidator.Validate(e);
            lock (_gate)
            {
                _caAuditEvents.Add(e);
            }
        }
        catch (CaException ex)
        {
            lock (_gate)
            {
                _caAuditErrors.Add(ex.Message);
            }
        }
    }

    private MockResponse HandleApproval(
        string method,
        string path,
        IReadOnlyDictionary<string, string> headers,
        string body,
        string query)
    {
        var authorization = Header(headers, "Authorization");
        var idp = ApproverIdp;
        if (idp != null)
        {
            var bearer = authorization != null && authorization.StartsWith("Bearer ", StringComparison.Ordinal)
                ? authorization["Bearer ".Length..]
                : null;
            if (bearer == null || !idp.ValidateToken(bearer, DeviceUuid))
            {
                return Problem(401, "UNAUTHENTICATED", "approver token rejected");
            }
        }
        else
        {
            var approverToken = ApproverTokenOverride;
            if (string.IsNullOrEmpty(approverToken) || authorization != "Bearer " + approverToken)
            {
                return Problem(401, "UNAUTHENTICATED", "approver token rejected");
            }
        }
        if (path == "/v1/approvals/pending" && method == "GET")
        {
            var items = new JsonArray();
            bool decided;
            bool expired;
            int revision;
            lock (_gate)
            {
                decided = _approvalDecided;
                expired = _approvalExpired;
                revision = _approvalRevision;
            }
            if (!decided && !expired)
            {
                items.Add(PendingApprovalNode(revision));
            }
            return Json(200, new JsonObject
            {
                ["items"] = items,
                ["next_cursor"] = null,
                ["server_time"] = DateTimeOffset.UtcNow,
                ["poll_after_seconds"] = 2,
            });
        }
        if (path == $"/v1/approvals/{ApprovalRequestId}" && method == "GET")
        {
            bool decided;
            bool expired;
            int revision;
            lock (_gate)
            {
                decided = _approvalDecided || _approvalExpired;
                expired = _approvalExpired;
                revision = _approvalRevision;
            }
            if (expired)
            {
                return Problem(410, "APPROVAL_EXPIRED", "request has expired");
            }
            if (decided)
            {
                return Problem(409, "APPROVAL_ALREADY_DECIDED", "request is no longer pending");
            }
            return Json(200, PendingApprovalNode(revision));
        }
        if (path == $"/v1/approvals/{ApprovalRequestId}/decision" && method == "POST")
        {
            return DecideApproval(headers, body);
        }
        return Problem(404, "NOT_FOUND", "no such approval route");
    }

    private JsonObject PendingApprovalNode(int revision)
    {
        string deviceUuid;
        lock (_gate)
        {
            deviceUuid = _deviceUuid;
        }
        var approverDeviceUuid = UseDesignatedApproverDevice
            ? DesignatedApproverDeviceUuid
            : deviceUuid;
        var fallbackAt = ApprovalFallbackAt;
        return new JsonObject
        {
            ["request_id"] = ApprovalRequestId,
            ["revision"] = revision,
            ["status"] = "PENDING",
            ["created_at"] = DateTimeOffset.UtcNow.AddSeconds(-5),
            ["expires_at"] = DateTimeOffset.UtcNow.AddMinutes(2),
            ["requested_ttl_seconds"] = 300,
            ["effective_ttl_seconds"] = 300,
            ["certificate_purpose"] = "STANDARD",
            ["connection_mode"] = "DIRECT",
            ["subject"] = new JsonObject
            {
                ["subject_uuid"] = CaTestData.SubjectUuid,
                ["subject_account"] = "alice@corp.example.com",
                ["subject_type"] = "HUMAN",
                ["owner_subject_uuid"] = null,
            },
            ["approver_device_uuid"] = string.IsNullOrEmpty(approverDeviceUuid)
                ? null
                : JsonValue.Create(approverDeviceUuid),
            ["approval_fallback_at"] = TimeNode(fallbackAt),
            ["initiator"] = new JsonObject
            {
                ["device_uuid"] = deviceUuid,
                ["hostname"] = "win-alice-01",
                ["ip"] = "10.10.20.15",
                ["platform"] = "WINDOWS",
                ["client_type"] = "WINDOWS_GUI",
                ["approval_capable"] = true,
            },
            ["target"] = new JsonObject
            {
                ["device_uuid"] = CaTestData.TargetUuid,
                ["hostname"] = "prod-db-01",
                ["ip"] = "10.0.30.8",
            },
            ["transport_hop"] = null,
            ["initiator_account"] = "CORP\\alice",
            ["app_context"] = "vscode",
            ["app_context_source"] = "PROCESS_TREE",
            ["principals"] = new JsonArray(JsonValue.Create("deploy")),
            ["public_key"] = new JsonObject
            {
                ["algorithm"] = "ssh-ed25519",
                ["fingerprint_sha256"] = "SHA256:" + new string('A', 43),
                ["comment"] = "alice@win-alice-01",
            },
            ["risk"] = new JsonObject
            {
                ["level"] = "LOW",
                ["flags"] = new JsonArray(),
            },
            ["attestation_verified"] = true,
            ["policy_id"] = "sshca-prod-v3",
            ["policy_reasons"] = new JsonArray(JsonValue.Create("principal allowed")),
            ["remembered_authorization"] = new JsonObject
            {
                ["matched"] = false,
                ["scope"] = "APP_AND_TARGET",
            },
        };
    }

    private MockResponse DecideApproval(
        IReadOnlyDictionary<string, string> headers,
        string body)
    {
        var idempotency = Header(headers, "Idempotency-Key");
        if (idempotency is not { Length: >= 16 and <= 128 })
        {
            return Problem(400, "VALIDATION_FAILED", "missing Idempotency-Key");
        }
        CaApprovalDecisionRequest request;
        try
        {
            request = JsonSerializer.Deserialize<CaApprovalDecisionRequest>(body, CaJson.Options)
                      ?? throw new JsonException("empty");
        }
        catch (JsonException)
        {
            return Problem(400, "VALIDATION_FAILED", "malformed decision");
        }
        bool decided;
        bool expired;
        int revision;
        lock (_gate)
        {
            decided = _approvalDecided;
            expired = _approvalExpired;
            revision = _approvalRevision;
        }
        if (expired)
        {
            return Problem(410, "APPROVAL_EXPIRED", "request has expired");
        }
        if (decided)
        {
            return Problem(409, "APPROVAL_ALREADY_DECIDED", "request is no longer pending");
        }
        if (DecisionProblemOverride is { } problemOverride)
        {
            return Problem(problemOverride.Status, problemOverride.Code, problemOverride.Detail);
        }
        if (request.ExpectedRevision != revision)
        {
            return Problem(409, "REVISION_CONFLICT", "expected_revision does not match");
        }
        if (request.Decision is not ("APPROVE" or "DENY") ||
            (request.Decision == "DENY" && string.IsNullOrWhiteSpace(request.Reason)))
        {
            return Problem(422, "VALIDATION_FAILED", "invalid decision");
        }
        if (request.Approver.AuthMethod == "LOCAL_GRANT")
        {
            lock (_gate)
            {
                _approvalErrors.Add("client sent LOCAL_GRANT");
            }
            return Problem(403, "FORBIDDEN", "LOCAL_GRANT is CA-only");
        }
        if (request.Approver.AuthMethod != "WINDOWS_HELLO" ||
            !string.Equals(request.Approver.DeviceUuid, DeviceUuid, StringComparison.OrdinalIgnoreCase))
        {
            return Problem(403, "FORBIDDEN", "approver identity does not match");
        }
        if (EnforceRoutingFallback && ApprovalFallbackAt is { } fallbackAt &&
            fallbackAt > DateTimeOffset.UtcNow)
        {
            RecordRoutingDenial(request, "APPROVAL_FALLBACK_NOT_OPEN");
            return Problem(403, "APPROVAL_ROUTING_DENIED",
                "approval is routed to the designated device; Approval Fallback is not open");
        }
        var payload = CaApprovalAssertion.CanonicalPayload(
            ApprovalRequestId, request.ExpectedRevision, request.Decision);
        bool signatureValid;
        try
        {
            using var key = _devicePublicKey is { } parameters ? ECDsa.Create(parameters) : null;
            signatureValid = key != null && key.VerifyData(
                payload,
                Convert.FromBase64String(request.Approver.Assertion ?? ""),
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            signatureValid = false;
        }
        if (!signatureValid)
        {
            lock (_gate)
            {
                _approvalSignatureValid = false;
                _approvalErrors.Add("approval assertion did not verify");
            }
            return Problem(403, "FORBIDDEN", "ASSERTION_INVALID");
        }
        var now = DateTimeOffset.UtcNow;
        string status;
        lock (_gate)
        {
            _approvalDecided = true;
            _approvalRevision = revision + 1;
            _approvalDecisionReason = request.Reason;
            _approvalDecidedStatus = request.Decision == "DENY" ? "DENIED" : "APPROVED";
            status = _approvalDecidedStatus;
        }
        RecordHumanDecisionAudit(request, status, now);
        return Json(200, new JsonObject
        {
            ["request_id"] = ApprovalRequestId,
            ["status"] = status,
            ["revision"] = revision + 1,
            ["decided_at"] = now,
            ["decided_by"] = request.Approver.Account,
            ["certificate_ready"] = false,
            ["poll_after_seconds"] = 0,
        });
    }

    private CaAuditEvent PendingAuditBase(string eventIdSourceRequest)
    {
        CaAuditContext context;
        IReadOnlyList<string> principals;
        int ttl;
        lock (_gate)
        {
            context = _pendingCertificateAudit ?? CaTestData.Audit();
            principals = _pendingCertificatePrincipals ?? ["deploy"];
            ttl = _pendingCertificateTtl is >= 60 and <= 3600 ? _pendingCertificateTtl : 300;
        }
        return CaAuditEventFactory.RequestReceived(
            context, eventIdSourceRequest, principals, ttl, DateTimeOffset.UtcNow);
    }

    private void RecordRoutingDenial(CaApprovalDecisionRequest request, string reason)
    {
        var e = PendingAuditBase(ApprovalRequestId) with
        {
            EventId = Guid.NewGuid().ToString("D"),
            EventType = CaAuditEventTypes.ApprovalRoutingDenied,
            RequestOrigin = "WINDOWS_APPROVAL",
            ApproverUuid = CaTestData.SubjectUuid,
            ApproverAccount = request.Approver.Account,
            ApproverDeviceUuid = request.Approver.DeviceUuid,
            ApprovalMethod = request.Approver.AuthMethod,
            AttemptedAt = DateTimeOffset.UtcNow,
            RoutingDenialReason = reason,
        };
        RecordCaAuditEvent(e);
    }

    private void RecordHumanDecisionAudit(
        CaApprovalDecisionRequest request,
        string status,
        DateTimeOffset decidedAt)
    {
        var e = PendingAuditBase(ApprovalRequestId) with
        {
            EventId = Guid.NewGuid().ToString("D"),
            EventType = status == "DENIED"
                ? CaAuditEventTypes.ApprovalDenied
                : CaAuditEventTypes.ApprovalGranted,
            RequestOrigin = "WINDOWS_APPROVAL",
            ApproverUuid = CaTestData.SubjectUuid,
            ApproverAccount = request.Approver.Account,
            ApproverDeviceUuid = request.Approver.DeviceUuid,
            ApprovalMethod = request.Approver.AuthMethod,
            ApprovedAt = decidedAt,
            ApprovalAssertionVerified = true,
            ApprovalAuthenticatedAt = request.Approver.AuthenticatedAt,
            DecisionReason = request.Decision == "DENY" ? request.Reason : null,
        };
        RecordCaAuditEvent(e);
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
                ["approval_capable"] = EnrollApprovalCapable,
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

        CaCertificateRequestBody? typedRequest = null;
        try
        {
            typedRequest = JsonSerializer.Deserialize<CaCertificateRequestBody>(body, CaJson.Options);
        }
        catch (JsonException)
        {
        }
        var requiresApproval = RequireApprovalForCertificates;
        var requestId = requiresApproval ? ApprovalRequestId : Guid.NewGuid().ToString("D");

        if (typedRequest?.LocalGrant is { } grant)
        {
            var verification = VerifyLocalGrant(typedRequest, grant);
            if (!verification.Verified)
            {
                var reason = NormalizeGrantReason(verification.Reason ?? "GRANT_INVALID");
                if (CaAuditEventRules.IsUuid(grant.GrantId))
                {
                    var rejectedEvent = CaAuditEventFactory.RequestReceived(
                        typedRequest.Audit, requestId, typedRequest.Principals, ttl, DateTimeOffset.UtcNow) with
                    {
                        EventId = Guid.NewGuid().ToString("D"),
                        EventType = CaAuditEventTypes.IssuanceFailed,
                        GrantId = grant.GrantId,
                        GrantType = "LOCAL_GRANT",
                        LocalGrantStatus = "REJECTED:" + reason,
                        DecisionReason = "local_grant rejected: " + reason,
                    };
                    RecordCaAuditEvent(rejectedEvent);
                }
                return Problem(422, "LOCAL_GRANT_REJECTED", "local_grant rejected: " + reason);
            }
            if (typedRequest is not null)
            {
                var verifiedEvent = CaAuditEventFactory.RequestReceived(
                    typedRequest.Audit, requestId, typedRequest.Principals, ttl, DateTimeOffset.UtcNow) with
                {
                    EventId = Guid.NewGuid().ToString("D"),
                    EventType = CaAuditEventTypes.ApprovalGranted,
                    RequestOrigin = "WINDOWS_APPROVAL",
                    ApproverDeviceUuid = typedRequest.Audit.InitiatorUuid,
                    ApproverUuid = typedRequest.Audit.SubjectUuid,
                    ApproverAccount = typedRequest.Audit.SubjectAccount,
                    ApprovalMethod = "LOCAL_GRANT",
                    ApprovedAt = DateTimeOffset.UtcNow,
                    GrantId = grant.GrantId,
                    GrantType = "LOCAL_GRANT",
                    LocalGrantStatus = "VERIFIED",
                    AutoSign = true,
                };
                RecordCaAuditEvent(verifiedEvent);
            }
            requiresApproval = false;
        }

        var (line, _) = _sshCa.Sign(
            publicKey, principals, "sshca:" + requestId, $"-1m:+{ttl}s");
        lock (_gate)
        {
            _requestId = requestId;
            _issuedCertificate = line;
            _certificateRequestPublicKey = publicKey;
            _pendingCertificateAudit = typedRequest?.Audit;
            _pendingCertificatePrincipals = typedRequest?.Principals ?? principals;
            _pendingCertificateTtl = ttl;
            if (!requiresApproval)
            {
                _approvalDecided = true;
                _approvalDecidedStatus = "APPROVED";
            }
        }
        return Json(202, new JsonObject
        {
            ["request_id"] = requestId,
            ["status"] = "PENDING",
            ["revision"] = 0,
            ["created_at"] = DateTimeOffset.UtcNow,
            ["expires_at"] = DateTimeOffset.UtcNow.AddMinutes(2),
            ["poll_after_seconds"] = 0,
            ["poll_url"] = "/v1/certificates/" + requestId,
        });
    }

    private (bool Verified, string? Reason) VerifyLocalGrant(
        CaCertificateRequestBody request,
        CaLocalGrant grant)
    {
        var forceReject = false;
        string rejectionReason = "GRANT_REJECTED_BY_POLICY";
        lock (_gate)
        {
            if (_rejectLocalGrantOnce)
            {
                _rejectLocalGrantOnce = false;
                forceReject = true;
                rejectionReason = LocalGrantRejectionReason;
            }
        }
        if (forceReject)
        {
            return (false, NormalizeGrantReason(rejectionReason));
        }
        try
        {
            CaLocalGrantRules.ValidateForRequest(grant, request);
            if (!string.Equals(grant.DeviceUuid, _deviceUuid, StringComparison.Ordinal))
            {
                return (false, "GRANT_DEVICE_MISMATCH");
            }
            var now = DateTimeOffset.UtcNow;
            if (grant.ExpiresAt <= now)
            {
                return (false, "GRANT_EXPIRED");
            }
            if (grant.IssuedAt > now.AddMinutes(5))
            {
                return (false, "GRANT_NOT_YET_VALID");
            }
            using var key = _devicePublicKey is { } parameters ? ECDsa.Create(parameters) : null;
            if (key == null || !CaLocalGrantSigner.Verify(grant, key))
            {
                return (false, "GRANT_SIGNATURE_INVALID");
            }
            return (true, null);
        }
        catch (CaException)
        {
            return (false, "GRANT_SHAPE_INVALID");
        }
    }

    private static string NormalizeGrantReason(string reason)
    {
        var chars = reason.Trim().ToUpperInvariant()
            .Select(c => char.IsAsciiLetterOrDigit(c) ? c : '_')
            .ToArray();
        var normalized = new string(chars).Trim('_');
        return normalized.Length == 0 ? "GRANT_INVALID" : normalized;
    }

    private MockResponse PollCertificate(string path)
    {
        string requestId;
        string? line;
        bool requireApproval;
        bool decided;
        bool expired;
        string decidedStatus;
        string? decisionReason;
        lock (_gate)
        {
            requestId = _requestId;
            line = _issuedCertificate;
            requireApproval = RequireApprovalForCertificates;
            decided = _approvalDecided;
            expired = _approvalExpired;
            decidedStatus = _approvalDecidedStatus;
            decisionReason = _approvalDecisionReason;
        }
        if (!path.EndsWith(requestId, StringComparison.OrdinalIgnoreCase))
        {
            return Problem(404, "NOT_FOUND", "unknown request");
        }
        if (expired)
        {
            return Json(200, new JsonObject
            {
                ["request_id"] = requestId,
                ["status"] = "EXPIRED",
                ["revision"] = 2,
                ["created_at"] = DateTimeOffset.UtcNow.AddMinutes(-1),
                ["updated_at"] = DateTimeOffset.UtcNow,
                ["expires_at"] = DateTimeOffset.UtcNow.AddMinutes(-1),
                ["poll_after_seconds"] = 60,
            });
        }
        if (requireApproval && !decided)
        {
            return Json(200, new JsonObject
            {
                ["request_id"] = requestId,
                ["status"] = "PENDING",
                ["revision"] = 0,
                ["created_at"] = DateTimeOffset.UtcNow.AddMinutes(-1),
                ["updated_at"] = DateTimeOffset.UtcNow,
                ["expires_at"] = DateTimeOffset.UtcNow.AddMinutes(2),
                ["poll_after_seconds"] = 0,
            });
        }
        if (requireApproval && decidedStatus == "DENIED")
        {
            return Json(200, new JsonObject
            {
                ["request_id"] = requestId,
                ["status"] = "DENIED",
                ["revision"] = 2,
                ["created_at"] = DateTimeOffset.UtcNow.AddMinutes(-1),
                ["updated_at"] = DateTimeOffset.UtcNow,
                ["expires_at"] = DateTimeOffset.UtcNow.AddMinutes(2),
                ["poll_after_seconds"] = 60,
                ["decision"] = new JsonObject
                {
                    ["decision"] = "DENY",
                    ["decided_at"] = DateTimeOffset.UtcNow,
                    ["approver_account"] = "CORP\\alice",
                    ["reason"] = decisionReason is null ? "denied" : JsonValue.Create(decisionReason),
                },
            });
        }
        if (line == null)
        {
            return Problem(404, "NOT_FOUND", "no certificate");
        }
        var parsed = OpenSshCertificate.Parse(line);
        var response = Json(200, new JsonObject
        {
            ["request_id"] = requestId,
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
