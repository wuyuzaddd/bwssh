using BwSshAgent.Linux.Rpc;

namespace BwSshAgent.Linux.Tests;

public sealed class DaemonSocketPathTests
{
    [Fact]
    public void Resolve_uses_xdg_runtime_dir()
    {
        var env = new Dictionary<string, string?>
        {
            ["XDG_RUNTIME_DIR"] = "/run/user/1000",
            ["HOME"] = "/home/alice",
        };

        var path = DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null);

        Assert.Equal("/run/user/1000/ssh-ca/daemon.sock", path);
    }

    [Fact]
    public void Resolve_falls_back_to_xdg_state_home_when_runtime_dir_is_unset()
    {
        var env = new Dictionary<string, string?>
        {
            ["XDG_STATE_HOME"] = "/home/alice/.state",
            ["HOME"] = "/home/alice",
        };

        var path = DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null);

        Assert.Equal("/home/alice/.state/ssh-ca/run/daemon.sock", path);
    }

    [Fact]
    public void Resolve_falls_back_to_home_state_when_xdg_dirs_are_unset()
    {
        var env = new Dictionary<string, string?>
        {
            ["HOME"] = "/home/alice",
        };

        var path = DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null);

        Assert.Equal("/home/alice/.local/state/ssh-ca/run/daemon.sock", path);
    }

    [Theory]
    [InlineData("relative/run")]
    [InlineData("/tmp")]
    [InlineData("/tmp/user-runtime")]
    public void Resolve_rejects_relative_or_tmp_runtime_dir(string runtimeDir)
    {
        var env = new Dictionary<string, string?>
        {
            ["XDG_RUNTIME_DIR"] = runtimeDir,
            ["HOME"] = "/home/alice",
        };

        Assert.Throws<DaemonConfigurationException>(() =>
            DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null));
    }

    [Fact]
    public void Resolve_accepts_explicit_absolute_override()
    {
        var path = DaemonSocketPath.Resolve(_ => null, overridePath: "/tmp/test-daemon.sock");

        Assert.Equal("/tmp/test-daemon.sock", path);
    }

    [Fact]
    public void Resolve_rejects_relative_override_and_empty_socket_result()
    {
        Assert.Throws<DaemonConfigurationException>(() =>
            DaemonSocketPath.Resolve(_ => null, overridePath: "daemon.sock"));
        var env = new Dictionary<string, string?> { ["XDG_RUNTIME_DIR"] = "/run/user/1000" };
        Assert.Equal("/run/user/1000/ssh-ca/daemon.sock", DaemonSocketPath.Resolve(env.GetValueOrDefault, null));
    }
}
