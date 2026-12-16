using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BwSshAgent.Linux.Rpc;

public interface IDaemonRpcClient
{
    string SocketPath { get; }

    Task<T> CallAsync<T>(string method, object? parameters, CancellationToken cancellationToken = default);
}

/// <summary>
/// Minimal newline-delimited JSON-RPC 2.0 client for the per-OS-user ssh-ca
/// daemon Unix socket. Each call opens a fresh same-OS-user socket connection,
/// enforces connect/request timeouts, validates the JSON-RPC 2.0 envelope and
/// closes the connection. It never touches credential files or tokens.
/// </summary>
public sealed class DaemonRpcClient : IDaemonRpcClient, IAsyncDisposable
{
    public const int MaxMessageBytes = 64 * 1024;

    private readonly DaemonClientOptions _options;
    private long _nextId;

    public string SocketPath => _options.SocketPath;

    public DaemonRpcClient(DaemonClientOptions options)
    {
        _options = options;
    }

    public async Task<T> CallAsync<T>(string method, object? parameters, CancellationToken cancellationToken = default)
    {
        if (!string.IsNullOrEmpty(_options.ConfigurationError))
        {
            throw new DaemonRpcException(DaemonErrorKind.Configuration, _options.ConfigurationError);
        }
        if (string.IsNullOrWhiteSpace(method))
        {
            throw new ArgumentException("RPC method is required", nameof(method));
        }
        if (string.IsNullOrWhiteSpace(_options.SocketPath))
        {
            throw new DaemonRpcException(DaemonErrorKind.Configuration, "ssh-ca daemon socket path is not configured");
        }

        cancellationToken.ThrowIfCancellationRequested();

        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await ConnectAsync(socket, cancellationToken).ConfigureAwait(false);

        using var stream = new NetworkStream(socket, ownsSocket: true);
        var requestId = Interlocked.Increment(ref _nextId);
        var requestLine = SerializeRequest(requestId, method, parameters);
        var requestBytes = Encoding.UTF8.GetBytes(requestLine + "\n");

        using var requestCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        requestCts.CancelAfter(_options.RequestTimeout);
        try
        {
            await stream.WriteAsync(requestBytes, requestCts.Token).ConfigureAwait(false);
            await stream.FlushAsync(requestCts.Token).ConfigureAwait(false);
            var responseLine = await ReadLineAsync(stream, requestCts.Token).ConfigureAwait(false);
            return ParseResponse<T>(responseLine, requestId);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new DaemonRpcException(
                DaemonErrorKind.Timeout,
                $"Timed out waiting for ssh-ca daemon at {_options.SocketPath}");
        }
        catch (DaemonRpcException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (IOException ex)
        {
            throw new DaemonRpcException(
                DaemonErrorKind.Disconnected,
                "ssh-ca daemon closed the connection",
                innerException: ex);
        }
        catch (SocketException ex)
        {
            throw new DaemonRpcException(
                DaemonErrorKind.Disconnected,
                "ssh-ca daemon connection failed: " + ex.SocketErrorCode,
                innerException: ex);
        }
    }

    private async Task ConnectAsync(Socket socket, CancellationToken cancellationToken)
    {
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectCts.CancelAfter(_options.ConnectTimeout);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(_options.SocketPath), connectCts.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new DaemonRpcException(
                DaemonErrorKind.Timeout,
                $"Timed out connecting to ssh-ca daemon at {_options.SocketPath}");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (SocketException ex)
        {
            throw new DaemonRpcException(
                DaemonErrorKind.ConnectionFailed,
                $"Cannot connect to ssh-ca daemon at {_options.SocketPath}",
                innerException: ex);
        }
        catch (ArgumentException ex)
        {
            throw new DaemonRpcException(
                DaemonErrorKind.Configuration,
                $"Invalid ssh-ca daemon socket path {_options.SocketPath}",
                innerException: ex);
        }
    }

    private static string SerializeRequest(long id, string method, object? parameters)
    {
        var request = new RpcRequest
        {
            JsonRpc = "2.0",
            Id = id,
            Method = method,
            Params = parameters ?? new Dictionary<string, object>(),
        };
        string line;
        try
        {
            line = JsonSerializer.Serialize(request);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            throw new DaemonRpcException(DaemonErrorKind.Protocol, "failed to encode daemon RPC request");
        }
        if (Encoding.UTF8.GetByteCount(line) + 1 > MaxMessageBytes)
        {
            throw new DaemonRpcException(
                DaemonErrorKind.Protocol,
                $"daemon RPC request exceeds {MaxMessageBytes} bytes");
        }
        return line;
    }

    private static async Task<string> ReadLineAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[4096];
        using var memory = new MemoryStream();
        while (true)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                throw new DaemonRpcException(DaemonErrorKind.Disconnected, "ssh-ca daemon closed the connection");
            }
            var span = buffer.AsSpan(0, read);
            var newline = span.IndexOf((byte)'\n');
            if (newline >= 0)
            {
                if (memory.Length + newline > MaxMessageBytes)
                {
                    throw new DaemonRpcException(
                        DaemonErrorKind.Protocol,
                        $"daemon response exceeds {MaxMessageBytes} bytes");
                }
                memory.Write(span[..newline]);
                return Encoding.UTF8.GetString(memory.GetBuffer(), 0, (int)memory.Length).TrimEnd('\r');
            }
            if (memory.Length + read > MaxMessageBytes)
            {
                throw new DaemonRpcException(
                    DaemonErrorKind.Protocol,
                    $"daemon response exceeds {MaxMessageBytes} bytes");
            }
            memory.Write(span);
        }
    }

    private static T ParseResponse<T>(string line, long expectedId)
    {
        using var document = ParseDocument(line);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new DaemonRpcException(DaemonErrorKind.Protocol, "daemon response is not a JSON-RPC object");
        }
        if (!root.TryGetProperty("jsonrpc", out var version) ||
            version.ValueKind != JsonValueKind.String ||
            version.GetString() != "2.0")
        {
            throw new DaemonRpcException(DaemonErrorKind.Protocol, "daemon response has unsupported JSON-RPC version");
        }

        var hasId = root.TryGetProperty("id", out var idElement);
        var idMatches = hasId &&
            idElement.ValueKind == JsonValueKind.Number &&
            idElement.TryGetInt64(out var idValue) &&
            idValue == expectedId;

        if (root.TryGetProperty("error", out var errorElement) && errorElement.ValueKind != JsonValueKind.Null)
        {
            if (hasId && idElement.ValueKind != JsonValueKind.Null && !idMatches)
            {
                throw new DaemonRpcException(DaemonErrorKind.Protocol, "daemon response id does not match request");
            }
            if (errorElement.ValueKind != JsonValueKind.Object ||
                !errorElement.TryGetProperty("code", out var codeElement) ||
                codeElement.ValueKind != JsonValueKind.Number ||
                !codeElement.TryGetInt32(out var code))
            {
                throw new DaemonRpcException(DaemonErrorKind.Protocol, "daemon returned malformed JSON-RPC error");
            }
            var message = errorElement.TryGetProperty("message", out var messageElement) &&
                messageElement.ValueKind == JsonValueKind.String
                ? SanitizePeerMessage(messageElement.GetString())
                : "";
            if (string.IsNullOrWhiteSpace(message))
            {
                message = "daemon RPC error " + code;
            }
            throw new DaemonRpcException(
                DaemonErrorKind.Rpc,
                message,
                rpcCode: code,
                rpcErrorKind: MapErrorCode(code));
        }

        if (!idMatches)
        {
            throw new DaemonRpcException(DaemonErrorKind.Protocol, "daemon response id does not match request");
        }
        if (!root.TryGetProperty("result", out var resultElement) || resultElement.ValueKind == JsonValueKind.Null)
        {
            throw new DaemonRpcException(DaemonErrorKind.Protocol, "daemon response is missing result");
        }
        try
        {
            var result = resultElement.Deserialize<T>();
            if (result is null)
            {
                throw new DaemonRpcException(DaemonErrorKind.Protocol, "daemon response result is null");
            }
            return result;
        }
        catch (JsonException ex)
        {
            throw new DaemonRpcException(DaemonErrorKind.Protocol, "daemon response result has an unexpected shape", innerException: ex);
        }
    }

    private static JsonDocument ParseDocument(string line)
    {
        try
        {
            return JsonDocument.Parse(line);
        }
        catch (JsonException)
        {
            throw new DaemonRpcException(DaemonErrorKind.Protocol, "daemon returned malformed JSON-RPC response");
        }
    }

    public static DaemonRpcErrorKind MapErrorCode(int code) => code switch
    {
        -32700 => DaemonRpcErrorKind.ParseError,
        -32600 => DaemonRpcErrorKind.InvalidRequest,
        -32601 => DaemonRpcErrorKind.MethodNotFound,
        -32602 => DaemonRpcErrorKind.InvalidParams,
        -32603 => DaemonRpcErrorKind.InternalError,
        -32000 => DaemonRpcErrorKind.Unavailable,
        -32001 => DaemonRpcErrorKind.Unauthorized,
        -32003 => DaemonRpcErrorKind.Forbidden,
        -32004 => DaemonRpcErrorKind.NotFound,
        -32010 => DaemonRpcErrorKind.AuthFailed,
        -32011 => DaemonRpcErrorKind.AuthCancelled,
        -32012 => DaemonRpcErrorKind.AuthTimeout,
        -32013 => DaemonRpcErrorKind.AuthRateLimited,
        -32014 => DaemonRpcErrorKind.AuthBackoff,
        -32015 => DaemonRpcErrorKind.AuthHelperUnavailable,
        -32016 => DaemonRpcErrorKind.AuthInvalidState,
        -32017 => DaemonRpcErrorKind.AuthError,
        -32020 => DaemonRpcErrorKind.ApprovalReauthRequired,
        -32021 => DaemonRpcErrorKind.ApprovalConflict,
        -32022 => DaemonRpcErrorKind.ApprovalTimeout,
        -32030 => DaemonRpcErrorKind.LocalGrantReauthRequired,
        -32031 => DaemonRpcErrorKind.BreakGlassReauthRequired,
        -32032 => DaemonRpcErrorKind.BreakGlassInvalidRequest,
        -32033 => DaemonRpcErrorKind.BreakGlassUnavailable,
        -32034 => DaemonRpcErrorKind.BreakGlassNoCache,
        _ => DaemonRpcErrorKind.Unknown,
    };

    private static string SanitizePeerMessage(string? message)
    {
        if (string.IsNullOrEmpty(message))
        {
            return "";
        }
        var builder = new StringBuilder(Math.Min(message.Length, 512));
        var lastSpace = false;
        foreach (var rune in message.EnumerateRunes())
        {
            if (builder.Length >= 512)
            {
                break;
            }
            if (rune.Value == '\n' || rune.Value == '\r' || rune.Value == '\t' || Rune.IsControl(rune))
            {
                if (!lastSpace)
                {
                    builder.Append(' ');
                    lastSpace = true;
                }
                continue;
            }
            if (Rune.IsWhiteSpace(rune))
            {
                if (!lastSpace)
                {
                    builder.Append(' ');
                    lastSpace = true;
                }
                continue;
            }
            builder.Append(rune);
            lastSpace = false;
        }
        return builder.ToString().Trim();
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    private sealed class RpcRequest
    {
        [JsonPropertyName("jsonrpc")]
        public string JsonRpc { get; init; } = "2.0";

        [JsonPropertyName("id")]
        public long Id { get; init; }

        [JsonPropertyName("method")]
        public string Method { get; init; } = "";

        [JsonPropertyName("params")]
        public object Params { get; init; } = new Dictionary<string, object>();
    }
}
