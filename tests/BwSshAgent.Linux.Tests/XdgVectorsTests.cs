using System.Runtime.Versioning;
using System.Text.Json;
using BwSshAgent.Linux.Rpc;

namespace BwSshAgent.Linux.Tests;

[SupportedOSPlatform("linux")]
public sealed class XdgVectorsTests
{
    [Fact]
    public void Socket_path_resolution_matches_shared_canonical_vectors()
    {
        var vectorPath = Path.Combine(AppContext.BaseDirectory, "testdata", "xdg-vectors.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(vectorPath));
        var rootElement = doc.RootElement;
        Assert.Equal(1, rootElement.GetProperty("version").GetInt32());
        var vectors = rootElement.GetProperty("vectors");
        Assert.True(vectors.GetArrayLength() >= 12);
        var checkedVectors = 0;

        foreach (var vector in vectors.EnumerateArray())
        {
            var name = vector.GetProperty("name").GetString()!;
            var root = Path.Combine(Path.GetTempPath(), $"bwssh-xdg-vec-{Guid.NewGuid():N}");
            Directory.CreateDirectory(root);
            try
            {
                File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                string Replace(string value) => value.Replace("{ROOT}", root, StringComparison.Ordinal);
                if (vector.TryGetProperty("prepare", out var prepares))
                {
                    foreach (var op in prepares.EnumerateArray())
                    {
                        var kind = op.GetProperty("op").GetString()!;
                        var path = Replace(op.GetProperty("path").GetString()!);
                        if (kind == "mkdir")
                        {
                            Directory.CreateDirectory(path);
                            var mode = Convert.ToInt32(op.GetProperty("mode").GetInt32());
                            File.SetUnixFileMode(path, (UnixFileMode)mode);
                        }
                        else if (kind == "symlink")
                        {
                            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                            Directory.CreateSymbolicLink(path, Replace(op.GetProperty("target").GetString()!));
                        }
                        else
                        {
                            throw new InvalidOperationException($"unknown prepare op {kind}");
                        }
                    }
                }

                var env = new Dictionary<string, string?>();
                foreach (var property in vector.GetProperty("env").EnumerateObject())
                {
                    env[property.Name] = Replace(property.Value.GetString()!);
                }

                if (vector.TryGetProperty("error_contains", out var errorContains))
                {
                    var expected = errorContains.GetString()!;
                    var ex = Assert.Throws<DaemonConfigurationException>(() =>
                        DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null));
                    Assert.Contains(expected, ex.Message, StringComparison.Ordinal);
                    checkedVectors++;
                    continue;
                }

                var pathResult = DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null);
                var expect = vector.GetProperty("expect");
                if (expect.TryGetProperty("socket_path", out var socketPath))
                {
                    Assert.Equal(Replace(socketPath.GetString()!), pathResult);
                    checkedVectors++;
                }
                else if (expect.TryGetProperty("runtime_dir", out var runtimeDir))
                {
                    Assert.Equal(
                        Path.Combine(Replace(runtimeDir.GetString()!), "daemon.sock"),
                        pathResult);
                    checkedVectors++;
                }
                else
                {
                    throw new InvalidOperationException($"vector {name} has no socket expectation");
                }
            }
            finally
            {
                File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                Directory.Delete(root, recursive: true);
            }
        }

        Assert.Equal(vectors.GetArrayLength(), checkedVectors);
    }
}
