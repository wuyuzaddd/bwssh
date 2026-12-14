using System.Text;
using BwSshAgent.Core.Native;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// The ssh invocation the agent request belongs to: destination, ssh user, explicit port and
/// <c>-J</c> transport hop. Derived only from the observed process chain.
/// </summary>
public sealed record CaSshContext(
    string Host,
    string? User,
    int? Port,
    string? JumpHost,
    string AppContext,
    string AppContextSource)
{
    public bool ViaTransportHop => !string.IsNullOrEmpty(JumpHost);
}

public static class CaProcessContext
{
    private const string SourceProcessTree = "PROCESS_TREE";
    private const string SourceUnavailable = "UNAVAILABLE";

    private static readonly Dictionary<string, string> Apps = new(StringComparer.OrdinalIgnoreCase)
    {
        ["code.exe"] = "vscode",
        ["code-insiders.exe"] = "vscode",
        ["cursor.exe"] = "cursor",
        ["windsurf.exe"] = "windsurf",
        ["devenv.exe"] = "visualstudio",
        ["idea64.exe"] = "intellij",
        ["windowsterminal.exe"] = "windows-terminal",
        ["wt.exe"] = "windows-terminal",
        ["mintty.exe"] = "mintty",
        ["wsl.exe"] = "wsl",
        ["wslhost.exe"] = "wsl",
        ["bash.exe"] = "bash",
        ["pwsh.exe"] = "powershell",
        ["powershell.exe"] = "powershell",
        ["cmd.exe"] = "cmd",
        ["gradle.exe"] = "gradle",
        ["mvn.cmd"] = "maven",
        ["ansible.exe"] = "ansible",
        ["python.exe"] = "python",
        ["python3.exe"] = "python",
        ["node.exe"] = "node",
        ["claude.exe"] = "claude",
        ["opencode.exe"] = "opencode",
    };

    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase)
    {
        // Explorer is deliberately absent: it is not in Apps, so it can never match and its previous
        // entry here was unreachable. A shell launched from Explorer still reports the shell.
        "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "wsl.exe", "windowsterminal.exe", "wt.exe",
    };

    /// <summary>Terminal hosts preferred over the inner shell when no non-shell parent exists.</summary>
    private static readonly HashSet<string> TerminalHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "windowsterminal.exe", "wt.exe",
    };

    /// <summary>Relay tools that sit between the application and ssh; they are not the app context.</summary>
    private static readonly HashSet<string> Relays = new(StringComparer.OrdinalIgnoreCase)
    {
        "git.exe", "git-remote-http.exe", "git-remote-https.exe", "git-lfs.exe",
        "ssh.exe", "scp.exe", "sftp.exe", "ssh-keygen.exe", "ssh-add.exe", "rsync.exe",
        "conhost.exe", "openconsole.exe", "env.exe",
    };

    /// <summary>Resolves the ssh context, or null when the chain has no ssh/scp/sftp process.</summary>
    public static CaSshContext? TryResolve(IReadOnlyList<ProcessNode> chain)
    {
        var node = FindSshNode(chain);
        if (node == null)
        {
            return null;
        }
        var (destination, user, port, jump) = ParseCommandLine(node);
        var parsed = CaSshDestination.Parse(StripRemotePath(destination, node.Name));
        if (parsed == null)
        {
            return null;
        }
        var (app, source) = InferAppContext(chain);
        return new CaSshContext(
            parsed.Host,
            parsed.User ?? user,
            parsed.Port ?? port,
            jump,
            app,
            source);
    }

    /// <summary>Pure-managed tokenizer (CommandLineToArgvW semantics for the subset we need).</summary>
    internal static List<string> SplitArguments(string commandLine)
    {
        var args = new List<string>();
        var current = new StringBuilder();
        var inQuotes = false;
        var hasToken = false;
        for (var i = 0; i < commandLine.Length; i++)
        {
            var c = commandLine[i];
            if (c == '"')
            {
                inQuotes = !inQuotes;
                hasToken = true;
                continue;
            }
            if (!inQuotes && char.IsWhiteSpace(c))
            {
                if (hasToken)
                {
                    args.Add(current.ToString());
                    current.Clear();
                    hasToken = false;
                }
                continue;
            }
            current.Append(c);
            hasToken = true;
        }
        if (hasToken)
        {
            args.Add(current.ToString());
        }
        return args;
    }

    private static ProcessNode? FindSshNode(IReadOnlyList<ProcessNode> chain)
    {
        foreach (var node in chain)
        {
            if (ProcessInfo.IsSshClient(node))
            {
                return node;
            }
        }
        return null;
    }

    internal static (string? Destination, string? User, int? Port, string? JumpHost) ParseCommandLine(
        ProcessNode node)
    {
        var args = SplitArguments(node.CommandLine ?? "");
        if (args.Count == 0)
        {
            return (null, null, null, null);
        }

        string? user = null;
        int? port = null;
        string? jump = null;
        var positional = new List<string>();
        const string withArgument = "BbcDEeFIiJLlmOoPpQRSWw";

        for (var i = 1; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg == "--")
            {
                positional.AddRange(args.Skip(i + 1));
                break;
            }

            if (arg.Length >= 2 && arg[0] == '-')
            {
                var body = arg[1..];
                if (body[0] == 'o')
                {
                    var value = body.Length > 1 ? body[1..] : (i + 1 < args.Count ? args[++i] : "");
                    var eq = value.IndexOf('=');
                    if (eq > 0 && value[..eq].Equals("ProxyJump", StringComparison.OrdinalIgnoreCase))
                    {
                        jump = NormalizeJump(value[(eq + 1)..]);
                    }
                    continue;
                }

                for (var j = 0; j < body.Length; j++)
                {
                    var flag = body[j];
                    if (withArgument.IndexOf(flag) >= 0)
                    {
                        var value = j + 1 < body.Length ? body[(j + 1)..]
                            : i + 1 < args.Count ? args[++i] : null;
                        if (flag == 'l')
                        {
                            user = value;
                        }
                        else if (flag == 'p' && int.TryParse(value, out var parsedPort))
                        {
                            port = parsedPort;
                        }
                        else if (flag == 'J')
                        {
                            jump = NormalizeJump(value);
                        }
                        break;
                    }
                }
                continue;
            }

            positional.Add(arg);
        }

        // scp/sftp put the remote destination last; ssh puts it first.
        var destination = node.Name.EndsWith("ssh.exe", StringComparison.OrdinalIgnoreCase)
            ? positional.FirstOrDefault()
            : positional.LastOrDefault();
        return (destination, user, port, jump);
    }

    /// <summary><c>-J none</c> / <c>-o ProxyJump=none</c> disables the jump host; it is not a hop.</summary>
    private static string? NormalizeJump(string? value) =>
        string.IsNullOrEmpty(value) || value.Equals("none", StringComparison.OrdinalIgnoreCase)
            ? null
            : value;

    private static string? StripRemotePath(string? destination, string processName)
    {
        if (string.IsNullOrEmpty(destination))
        {
            return destination;
        }
        if (processName.EndsWith("ssh.exe", StringComparison.OrdinalIgnoreCase))
        {
            return destination;
        }
        // scp/sftp: user@host:/path (but keep bracketed IPv6 intact).
        var colon = destination.LastIndexOf(':');
        if (colon > 0 && !destination.StartsWith('[') && !destination[..colon].Contains(':'))
        {
            return destination[..colon];
        }
        return destination;
    }

    internal static (string AppContext, string Source) InferAppContext(IReadOnlyList<ProcessNode> chain)
    {
        string? terminalFallback = null;
        string? shellFallback = null;
        foreach (var node in chain)
        {
            var name = node.Name;
            if (Relays.Contains(name) && !Shells.Contains(name))
            {
                continue;
            }
            if (Apps.TryGetValue(name, out var app))
            {
                if (!Shells.Contains(name))
                {
                    return (app, SourceProcessTree);
                }
                if (TerminalHosts.Contains(name))
                {
                    terminalFallback ??= app;
                }
                else
                {
                    shellFallback ??= app;
                }
            }
        }
        // A shell launched from Explorer reports the shell (cmd/powershell) or, when present, the real
        // terminal host; Explorer itself is never reported as the application.
        if (terminalFallback != null)
        {
            return (terminalFallback, SourceProcessTree);
        }
        if (shellFallback != null)
        {
            return (shellFallback, SourceProcessTree);
        }
        return ("unknown", SourceUnavailable);
    }
}
