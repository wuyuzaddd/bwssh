using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace BwSshAgent.Linux.Tests;

internal enum FakeReplyKind
{
    Result,
    Error,
    Raw,
    Close,
    Hang,
}

internal sealed record FakeReply(FakeReplyKind Kind, object? Payload = null, int ErrorCode = 0, string? ErrorMessage = null)
{
    public static FakeReply Result(object result) => new(FakeReplyKind.Result, result);

    public static FakeReply Error(int code, string message) =>
        new(FakeReplyKind.Error, ErrorCode: code, ErrorMessage: message);

    public static FakeReply Raw(string line) => new(FakeReplyKind.Raw, line);

    public static FakeReply Close() => new(FakeReplyKind.Close);

    public static FakeReply Hang() => new(FakeReplyKind.Hang);
}

internal sealed record FakeRequest(string Method, JsonElement? Params, string RawLine);

/// <summary>
/// Newline-delimited JSON-RPC 2.0 server bound to a real Unix domain socket.
/// Tests exercise the production client/view model over the same transport as
/// the ssh-ca daemon.
/// </summary>
internal sealed class FakeDaemon : IAsyncDisposable
{
    private readonly Socket _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly Func<string, JsonElement?, FakeReply> _handler;
    private readonly List<FakeRequest> _requests = [];
    private readonly List<Task> _connections = [];

    public string SocketPath { get; }

    public IReadOnlyList<FakeRequest> Requests
    {
        get
        {
            lock (_requests)
            {
                return _requests.ToArray();
            }
        }
    }

    public FakeDaemon(Func<string, JsonElement?, FakeReply> handler)
    {
        _handler = handler;
        SocketPath = Path.Combine(Path.GetTempPath(), $"bwssh-linux-{Guid.NewGuid():N}"[..36] + ".sock");
        File.Delete(SocketPath);
        _listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        _listener.Bind(new UnixDomainSocketEndPoint(SocketPath));
        _listener.Listen(16);
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            Socket connection;
            try
            {
                connection = await _listener.AcceptAsync(_cts.Token);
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
            var task = Task.Run(() => ServeConnectionAsync(connection));
            lock (_connections)
            {
                _connections.Add(task);
            }
        }
    }

    private async Task ServeConnectionAsync(Socket connection)
    {
        using (connection)
        using (var stream = new NetworkStream(connection, ownsSocket: false))
        {
            try
            {
                var line = await ReadLineAsync(stream, _cts.Token);
                if (line is null)
                {
                    return;
                }
                using var document = JsonDocument.Parse(line);
                var root = document.RootElement;
                var method = root.GetProperty("method").GetString() ?? "";
                JsonElement? parameters = null;
                if (root.TryGetProperty("params", out var paramsElement))
                {
                    parameters = paramsElement.Clone();
                }
                var id = root.GetProperty("id").GetRawText();
                lock (_requests)
                {
                    _requests.Add(new FakeRequest(method, parameters, line));
                }

                var reply = _handler(method, parameters);
                switch (reply.Kind)
                {
                    case FakeReplyKind.Result:
                    {
                        var result = reply.Payload switch
                        {
                            JsonElement element => element,
                            JsonNode node => JsonDocument.Parse(node.ToJsonString()).RootElement.Clone(),
                            _ => JsonSerializer.SerializeToElement(reply.Payload, reply.Payload?.GetType() ?? typeof(object)),
                        };
                        var response = new JsonObject
                        {
                            ["jsonrpc"] = "2.0",
                            ["id"] = JsonNode.Parse(id),
                            ["result"] = JsonNode.Parse(result.GetRawText()),
                        };
                        await WriteLineAsync(stream, response.ToJsonString(), _cts.Token);
                        break;
                    }
                    case FakeReplyKind.Error:
                    {
                        var response = new JsonObject
                        {
                            ["jsonrpc"] = "2.0",
                            ["id"] = JsonNode.Parse(id),
                            ["error"] = new JsonObject
                            {
                                ["code"] = reply.ErrorCode,
                                ["message"] = reply.ErrorMessage ?? "",
                            },
                        };
                        await WriteLineAsync(stream, response.ToJsonString(), _cts.Token);
                        break;
                    }
                    case FakeReplyKind.Raw:
                        await WriteLineAsync(stream, reply.Payload as string ?? "", _cts.Token);
                        break;
                    case FakeReplyKind.Close:
                        return;
                    case FakeReplyKind.Hang:
                        await Task.Delay(Timeout.Infinite, _cts.Token);
                        break;
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
            }
        }
    }

    private static async Task WriteLineAsync(NetworkStream stream, string line, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(line + "\n");
        await stream.WriteAsync(bytes, ct);
        await stream.FlushAsync(ct);
    }

    private static async Task<string?> ReadLineAsync(NetworkStream stream, CancellationToken ct)
    {
        var buffer = new byte[4096];
        using var memory = new MemoryStream();
        while (memory.Length <= 64 * 1024)
        {
            var read = await stream.ReadAsync(buffer, ct);
            if (read == 0)
            {
                return memory.Length == 0 ? null : Encoding.UTF8.GetString(memory.ToArray());
            }
            var span = buffer.AsSpan(0, read);
            var newline = span.IndexOf((byte)'\n');
            if (newline >= 0)
            {
                memory.Write(span[..newline]);
                return Encoding.UTF8.GetString(memory.ToArray());
            }
            memory.Write(span);
        }
        throw new IOException("request line too long");
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Dispose();
        try
        {
            await _acceptLoop;
        }
        catch
        {
        }
        Task[] connections;
        lock (_connections)
        {
            connections = _connections.ToArray();
        }
        try
        {
            await Task.WhenAll(connections);
        }
        catch
        {
        }
        _cts.Dispose();
        try
        {
            File.Delete(SocketPath);
        }
        catch
        {
        }
    }
}
