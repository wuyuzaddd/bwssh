using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace BwSshAgent.Core.Ca;

/// <summary>Local MDM configuration is missing or invalid. Never retried; fix the MDM payload.</summary>
public sealed class CaConfigurationException(string message, Exception? inner = null) : CaException(message, inner);

/// <summary>A request would violate the contract (principal/TTL/audit invariants). Never sent.</summary>
public sealed class CaValidationException(string message) : CaException(message);

/// <summary>The ssh destination has no MDM <c>targets.json</c> entry. UUIDs are never invented.</summary>
public sealed class CaTargetUnknownException(string destination)
    : CaException($"SSH destination '{destination}' is not mapped in the MDM targets file.")
{
    public string Destination { get; } = destination;
}

public sealed record CaTransportHop(string Uuid, string Hostname, string Ip)
{
    /// <summary>Values a <c>-J</c> argument may use for this hop (hostname/ip/alias).</summary>
    public IReadOnlyList<string> Match { get; init; } = [];
}

/// <summary>One MDM-managed SSH target. Every identifier comes from <c>targets.json</c>.</summary>
public sealed record CaTarget
{
    public required string Uuid { get; init; }
    public required string Hostname { get; init; }
    public required string Ip { get; init; }
    public IReadOnlyList<string> Match { get; init; } = [];
    public IReadOnlyList<string>? DefaultPrincipals { get; init; }
    public IReadOnlyDictionary<string, string> PrincipalMap { get; init; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public CaTransportHop? TransportHop { get; init; }

    /// <summary>Resolves the certificate principals for the ssh user, using the MDM map when present.</summary>
    public IReadOnlyList<string> ResolvePrincipals(string? sshUser)
    {
        if (!string.IsNullOrEmpty(sshUser))
        {
            return [ResolvePrincipal(sshUser)];
        }
        if (DefaultPrincipals is { Count: > 0 })
        {
            return CaPrincipal.RequireList(DefaultPrincipals, "targets.json principals");
        }
        throw new CaValidationException(
            $"No SSH user in the command line and no MDM principal for target '{Hostname}'.");
    }

    /// <summary>Resolves the certificate principal for the ssh user, using the MDM map when present.</summary>
    public string ResolvePrincipal(string? sshUser)
    {
        if (!string.IsNullOrEmpty(sshUser))
        {
            if (PrincipalMap.TryGetValue(sshUser, out var mapped))
            {
                return CaPrincipal.Require(mapped, $"principal_map[{sshUser}]");
            }
            return CaPrincipal.Require(sshUser, "principal");
        }
        if (DefaultPrincipals is { Count: > 0 })
        {
            return CaPrincipal.Require(DefaultPrincipals[0], "principals");
        }
        throw new CaValidationException(
            $"No SSH user in the command line and no MDM principal for target '{Hostname}'.");
    }
}

public sealed class CaTargetSet
{
    private readonly Dictionary<string, CaTarget> _byHost = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, CaTarget> _byHostPort = new(StringComparer.OrdinalIgnoreCase);

    private CaTargetSet(IReadOnlyList<CaTarget> targets, string? sourcePath)
    {
        Targets = targets;
        SourcePath = sourcePath;
    }

    public IReadOnlyList<CaTarget> Targets { get; }
    public string? SourcePath { get; }
    public int Count => Targets.Count;

    public static CaTargetSet LoadFile(string path) =>
        Load(CaSecretFile.ReadTrustedConfiguration(path), path);

    public static CaTargetSet Load(string json, string? sourcePath = null) =>
        Load(System.Text.Encoding.UTF8.GetBytes(json), sourcePath);

    public static CaTargetSet Load(ReadOnlySpan<byte> json, string? sourcePath = null)
    {
        CaTargetsFile? file;
        try
        {
            file = JsonSerializer.Deserialize<CaTargetsFile>(CaJson.StripUtf8Bom(json), CaJson.Options);
        }
        catch (JsonException ex)
        {
            throw new CaConfigurationException("targets.json is not valid JSON.", ex);
        }
        if (file == null)
        {
            throw new CaConfigurationException("targets.json is empty.");
        }
        if (file.Version != 1)
        {
            throw new CaConfigurationException($"Unsupported targets.json version {file.Version}.");
        }
        if (file.Targets is not { Count: > 0 })
        {
            throw new CaConfigurationException("targets.json must contain at least one target.");
        }

        var targets = new List<CaTarget>(file.Targets.Count);
        var seenUuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in file.Targets)
        {
            var target = Validate(entry);
            if (!seenUuids.Add(target.Uuid))
            {
                throw new CaConfigurationException($"Duplicate target_uuid '{target.Uuid}' in targets.json.");
            }
            targets.Add(target);
        }

        var set = new CaTargetSet(targets, sourcePath);
        foreach (var target in targets)
        {
            foreach (var match in target.Match)
            {
                var (host, port) = SplitMatch(match);
                if (set._byHost.TryGetValue(host, out var existing) && existing.Uuid != target.Uuid && port == null)
                {
                    throw new CaConfigurationException(
                        $"Ambiguous targets.json match '{host}' for '{existing.Hostname}' and '{target.Hostname}'.");
                }
                if (port is { } p)
                {
                    var key = host + ":" + p;
                    if (set._byHostPort.TryGetValue(key, out var existingPort) && existingPort.Uuid != target.Uuid)
                    {
                        throw new CaConfigurationException($"Ambiguous targets.json match '{key}'.");
                    }
                    set._byHostPort[key] = target;
                }
                else
                {
                    set._byHost[host] = target;
                }
            }
        }
        return set;
    }

    /// <summary>
    /// Resolves an ssh destination (already parsed into host/port/user) to its MDM target.
    /// Throws <see cref="CaTargetUnknownException"/> instead of inventing a UUID.
    /// </summary>
    public CaTarget Resolve(string host, int? port, bool viaTransportHop)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            throw new CaTargetUnknownException("");
        }
        var normalized = NormalizeHost(host);
        CaTarget? target = null;
        if (port is { } p && _byHostPort.TryGetValue(normalized + ":" + p, out var byPort))
        {
            target = byPort;
        }
        else if (port is null or 22 && _byHostPort.TryGetValue(normalized + ":22", out var byDefaultPort))
        {
            target = byDefaultPort;
        }
        target ??= _byHost.TryGetValue(normalized, out var byHost) ? byHost : null;
        if (target == null)
        {
            throw new CaTargetUnknownException(host);
        }
        if (viaTransportHop && target.TransportHop == null)
        {
            throw new CaTargetUnknownException(host + " (no transport hop mapping)");
        }
        return target;
    }

    public CaTarget ResolveDestination(string destination, bool viaTransportHop)
    {
        var parsed = CaSshDestination.Parse(destination);
        if (parsed == null)
        {
            throw new CaTargetUnknownException(destination);
        }
        return Resolve(parsed.Host, parsed.Port, viaTransportHop);
    }

    private static (string Host, int? Port) SplitMatch(string match)
    {
        var value = match.Trim();
        // Bracketed IPv6 with an optional port: [2001:db8::1] or [2001:db8::1]:2222.
        if (value.StartsWith('['))
        {
            var close = value.IndexOf(']');
            if (close > 0)
            {
                var host = NormalizeHost(value[1..close]);
                if (close + 1 < value.Length && value[close + 1] == ':' &&
                    int.TryParse(value[(close + 2)..], out var bracketedPort) &&
                    bracketedPort is > 0 and <= 65535)
                {
                    return (host, bracketedPort);
                }
                return (host, null);
            }
        }
        if (IPAddress.TryParse(value, out var ip))
        {
            return (NormalizeHost(ip.ToString()), null);
        }
        var colon = value.LastIndexOf(':');
        if (colon > 0 && int.TryParse(value[(colon + 1)..], out var port) && port is > 0 and <= 65535 &&
            !value[..colon].Contains(':'))
        {
            return (NormalizeHost(value[..colon]), port);
        }
        return (NormalizeHost(value), null);
    }

    /// <summary>Canonicalizes a host match/destination: strips IPv6 brackets and lower-cases IPv6/name.</summary>
    internal static string NormalizeHost(string value)
    {
        var host = value.Trim();
        if (host.Length >= 2 && host[0] == '[' && host[^1] == ']')
        {
            host = host[1..^1];
        }
        if (IPAddress.TryParse(host, out var ip))
        {
            return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? ip.ToString().ToLowerInvariant()
                : ip.ToString();
        }
        return host.ToLowerInvariant();
    }

    private static CaTarget Validate(CaTargetEntry entry)
    {
        if (string.IsNullOrWhiteSpace(entry.TargetUuid) ||
            !Guid.TryParseExact(entry.TargetUuid, "D", out var uuid))
        {
            throw new CaConfigurationException($"targets.json entry has an invalid target_uuid '{entry.TargetUuid}'.");
        }
        if (!CaHostname.IsValid(entry.Hostname))
        {
            throw new CaConfigurationException($"targets.json target '{entry.TargetUuid}' has an invalid hostname.");
        }
        if (!IPAddress.TryParse(entry.Ip, out _))
        {
            throw new CaConfigurationException($"targets.json target '{entry.TargetUuid}' has an invalid ip.");
        }

        var match = new List<string>();
        foreach (var value in entry.Match ?? [entry.Hostname!, entry.Ip!])
        {
            var trimmed = value?.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.Any(char.IsWhiteSpace))
            {
                throw new CaConfigurationException($"targets.json target '{entry.TargetUuid}' has an invalid match.");
            }
            if (!match.Contains(trimmed, StringComparer.OrdinalIgnoreCase))
            {
                match.Add(trimmed);
            }
        }
        if (match.Count == 0)
        {
            throw new CaConfigurationException($"targets.json target '{entry.TargetUuid}' has no match entries.");
        }

        var defaults = entry.Principals == null
            ? null
            : CaPrincipal.RequireList(entry.Principals, "targets.json principals").ToArray();

        CaTransportHop? hop = null;
        if (entry.TransportHop is { } h)
        {
            if (!Guid.TryParseExact(h.Uuid, "D", out _))
            {
                throw new CaConfigurationException($"targets.json transport hop for '{entry.TargetUuid}' has an invalid uuid.");
            }
            if (!CaHostname.IsValid(h.Hostname))
            {
                throw new CaConfigurationException($"targets.json transport hop for '{entry.TargetUuid}' has an invalid hostname.");
            }
            if (!IPAddress.TryParse(h.Ip, out _))
            {
                throw new CaConfigurationException($"targets.json transport hop for '{entry.TargetUuid}' has an invalid ip.");
            }
            var hopMatch = new List<string>();
            foreach (var value in h.Match ?? [h.Hostname!, h.Ip!])
            {
                var trimmed = value?.Trim();
                if (string.IsNullOrEmpty(trimmed) || trimmed.Any(char.IsWhiteSpace))
                {
                    throw new CaConfigurationException(
                        $"targets.json transport hop for '{entry.TargetUuid}' has an invalid match.");
                }
                hopMatch.Add(trimmed);
            }
            hop = new CaTransportHop(h.Uuid.ToLowerInvariant(), h.Hostname!, h.Ip!)
            {
                Match = hopMatch,
            };
        }

        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (entry.PrincipalMap != null)
        {
            foreach (var (from, to) in entry.PrincipalMap)
            {
                _ = CaPrincipal.Require(from, "targets.json principal_map key");
                map[from] = CaPrincipal.Require(to, "targets.json principal_map value");
            }
        }

        return new CaTarget
        {
            Uuid = uuid.ToString("D"),
            Hostname = entry.Hostname!,
            Ip = entry.Ip!,
            Match = match,
            DefaultPrincipals = defaults,
            PrincipalMap = map,
            TransportHop = hop,
        };
    }

    private sealed class CaTargetsFile
    {
        [JsonPropertyName("version")]
        public int Version { get; init; }

        [JsonPropertyName("targets")]
        public List<CaTargetEntry>? Targets { get; init; }
    }

    private sealed class CaTargetEntry
    {
        [JsonPropertyName("target_uuid")]
        public string? TargetUuid { get; init; }

        [JsonPropertyName("hostname")]
        public string? Hostname { get; init; }

        [JsonPropertyName("ip")]
        public string? Ip { get; init; }

        [JsonPropertyName("match")]
        public List<string>? Match { get; init; }

        [JsonPropertyName("principals")]
        public List<string>? Principals { get; init; }

        [JsonPropertyName("principal_map")]
        public Dictionary<string, string>? PrincipalMap { get; init; }

        [JsonPropertyName("transport_hop")]
        public CaTransportHopEntry? TransportHop { get; init; }
    }

    private sealed class CaTransportHopEntry
    {
        [JsonPropertyName("uuid")]
        public string? Uuid { get; init; }

        [JsonPropertyName("hostname")]
        public string? Hostname { get; init; }

        [JsonPropertyName("ip")]
        public string? Ip { get; init; }

        [JsonPropertyName("match")]
        public List<string>? Match { get; init; }
    }
}

/// <summary>Hostname rules from the contract (RFC 1123 labels, 1-253 chars).</summary>
public static partial class CaHostname
{
    [GeneratedRegex("^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$", RegexOptions.CultureInvariant)]
    private static partial Regex HostnamePattern();

    public static bool IsValid(string? value) =>
        !string.IsNullOrEmpty(value) && value.Length <= 253 && HostnamePattern().IsMatch(value);
}

/// <summary>Parsed ssh destination (<c>user@host[:port]</c>, <c>ssh://user@host:port</c>).</summary>
public sealed record CaSshDestination(string Host, string? User, int? Port)
{
    public static CaSshDestination? Parse(string? destination)
    {
        if (string.IsNullOrWhiteSpace(destination))
        {
            return null;
        }
        var value = destination.Trim();
        if (value.Contains("://", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
            {
                return null;
            }
            var user = string.IsNullOrEmpty(uri.UserInfo) ? null : uri.UserInfo.Split('@')[0];
            return new CaSshDestination(uri.Host, user, uri.IsDefaultPort ? null : uri.Port);
        }

        string? parsedUser = null;
        var at = value.LastIndexOf('@');
        if (at >= 0)
        {
            parsedUser = value[..at];
            value = value[(at + 1)..];
        }

        string host;
        int? port = null;
        if (value.StartsWith('['))
        {
            var close = value.IndexOf(']');
            if (close < 0)
            {
                return null;
            }
            host = value[1..close];
            if (close + 1 < value.Length && value[close + 1] == ':' &&
                int.TryParse(value[(close + 2)..], out var bracketedPort))
            {
                port = bracketedPort;
            }
        }
        else if (value.Count(c => c == ':') == 1)
        {
            var colon = value.IndexOf(':');
            if (!int.TryParse(value[(colon + 1)..], out var parsedPort))
            {
                return null;
            }
            host = value[..colon];
            port = parsedPort;
        }
        else
        {
            host = value;
        }

        if (string.IsNullOrWhiteSpace(host) || host.Any(char.IsWhiteSpace))
        {
            return null;
        }
        if (port is not null and (< 1 or > 65535))
        {
            return null;
        }
        return new CaSshDestination(host, parsedUser, port);
    }
}
