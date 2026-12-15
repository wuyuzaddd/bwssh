using System.Text.Json;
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
    public void Resolve_trims_whitespace_around_xdg_values()
    {
        var env = new Dictionary<string, string?>
        {
            ["XDG_RUNTIME_DIR"] = "  /run/user/1000  ",
            ["HOME"] = " /home/alice ",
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
    public void Resolve_falls_back_when_runtime_and_state_are_blank()
    {
        var env = new Dictionary<string, string?>
        {
            ["XDG_RUNTIME_DIR"] = "   ",
            ["XDG_STATE_HOME"] = " ",
            ["HOME"] = "/home/alice",
        };

        var path = DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null);

        Assert.Equal("/home/alice/.local/state/ssh-ca/run/daemon.sock", path);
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
    [InlineData("/")]
    [InlineData(" / ")]
    [InlineData("/tmp")]
    [InlineData("/tmp/user-runtime-nonexistent")]
    public void Resolve_rejects_relative_root_or_world_writable_runtime_dir(string runtimeDir)
    {
        var env = new Dictionary<string, string?>
        {
            ["XDG_RUNTIME_DIR"] = runtimeDir,
            ["HOME"] = "/home/alice",
        };

        Assert.Throws<DaemonConfigurationException>(() =>
            DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null));
    }

    [Theory]
    [InlineData("relative/state", "/home/alice")]
    [InlineData("/", "/home/alice")]
    [InlineData("  /  ", "/home/alice")]
    public void Resolve_rejects_relative_or_root_state_home(string stateHome, string home)
    {
        var env = new Dictionary<string, string?>
        {
            ["XDG_STATE_HOME"] = stateHome,
            ["HOME"] = home,
        };

        Assert.Throws<DaemonConfigurationException>(() =>
            DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null));
    }

    [Theory]
    [InlineData("relative-home")]
    [InlineData("/")]
    public void Resolve_rejects_relative_or_root_home_fallback(string home)
    {
        var env = new Dictionary<string, string?>
        {
            ["HOME"] = home,
        };

        Assert.Throws<DaemonConfigurationException>(() =>
            DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null));
    }

    [Fact]
    public void Resolve_allows_private_0700_directory_under_tmp()
    {
        var root = Path.Combine(Path.GetTempPath(), $"bwssh-xdg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        try
        {
            File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var env = new Dictionary<string, string?>
            {
                ["XDG_RUNTIME_DIR"] = root,
                ["HOME"] = "/home/alice",
            };

            var path = DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null);

            Assert.Equal(Path.Combine(root, "ssh-ca", "daemon.sock"), path);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Resolve_uses_nearest_existing_ancestor_and_rejects_world_writable_ancestor()
    {
        var root = Path.Combine(Path.GetTempPath(), $"bwssh-xdg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        try
        {
            File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var nested = Path.Combine(root, "a", "b");
            var env = new Dictionary<string, string?>
            {
                ["XDG_RUNTIME_DIR"] = nested,
                ["HOME"] = "/home/alice",
            };
            Assert.Equal(Path.Combine(nested, "ssh-ca", "daemon.sock"),
                DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null));

            File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                UnixFileMode.UserExecute | UnixFileMode.OtherWrite);
            Assert.Throws<DaemonConfigurationException>(() =>
                DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null));
        }
        finally
        {
            File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Resolve_rejects_symlink_component_in_runtime_base()
    {
        var root = Path.Combine(Path.GetTempPath(), $"bwssh-xdg-{Guid.NewGuid():N}");
        var real = Path.Combine(root, "real");
        var link = Path.Combine(root, "link");
        Directory.CreateDirectory(real);
        try
        {
            File.SetUnixFileMode(real, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.CreateSymbolicLink(link, real);
            var env = new Dictionary<string, string?>
            {
                ["XDG_RUNTIME_DIR"] = Path.Combine(link, "nested"),
                ["HOME"] = "/home/alice",
            };

            Assert.Throws<DaemonConfigurationException>(() =>
                DaemonSocketPath.Resolve(env.GetValueOrDefault, overridePath: null));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Resolve_accepts_explicit_absolute_override()
    {
        var path = DaemonSocketPath.Resolve(_ => null, overridePath: "/tmp/test-daemon.sock");

        Assert.Equal("/tmp/test-daemon.sock", path);
    }

    [Fact]
    public void Resolve_rejects_relative_and_root_override()
    {
        Assert.Throws<DaemonConfigurationException>(() =>
            DaemonSocketPath.Resolve(_ => null, overridePath: "daemon.sock"));
        Assert.Throws<DaemonConfigurationException>(() =>
            DaemonSocketPath.Resolve(_ => null, overridePath: "/"));
        var env = new Dictionary<string, string?> { ["XDG_RUNTIME_DIR"] = "/run/user/1000" };
        Assert.Equal("/run/user/1000/ssh-ca/daemon.sock", DaemonSocketPath.Resolve(env.GetValueOrDefault, null));
    }
}
