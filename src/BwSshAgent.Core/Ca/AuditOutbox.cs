using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BwSshAgent.Core.Ca;

/// <summary>One permanently rejected event kept locally for operator review.</summary>
public sealed class CaAuditRejection
{
    [JsonPropertyName("event_id")] public required string EventId { get; init; }
    [JsonPropertyName("batch_id")] public string? BatchId { get; init; }
    [JsonPropertyName("code")] public required string Code { get; init; }
    [JsonPropertyName("message")] public string? Message { get; init; }
    [JsonPropertyName("recorded_at")] public required DateTimeOffset RecordedAt { get; init; }
}

/// <summary>
/// Pins the batch_id, sent_at and event IDs of an upload that may already have reached the CA.
/// Persisting it makes a crash between the 202 and the local delete safe: the next run replays the
/// identical canonical bytes and the CA returns its stored receipt.
/// </summary>
public sealed class CaAuditBatchState
{
    [JsonPropertyName("batch_id")] public required string BatchId { get; init; }
    [JsonPropertyName("sent_at")] public required DateTimeOffset SentAt { get; init; }
    [JsonPropertyName("event_ids")] public required IReadOnlyList<string> EventIds { get; init; }
}

public sealed record CaAuditOutboxStats(
    int Pending,
    long PendingBytes,
    int Rejected,
    int Corrupt,
    DateTimeOffset? OldestEventAt);

public sealed class CaAuditOutboxOptions
{
    /// <summary>Absolute directory; defaults to <c>&lt;ca-data&gt;/audit-outbox</c> in production.</summary>
    public required string Directory { get; init; }
    public int MaxEvents { get; init; } = 5000;
    public long MaxBytes { get; init; } = 4 << 20;
    public TimeSpan Retention { get; init; } = TimeSpan.FromDays(7);

    /// <summary>
    /// At-rest protector. Windows defaults to DPAPI CurrentUser; Unix defaults to plain 0600 JSONL
    /// because the records contain no secrets. Tests inject a deterministic protector.
    /// </summary>
    public ISecretProtector? Protector { get; init; }

    /// <summary>Forces plain JSONL even on Windows (tests only).</summary>
    public bool PlainText { get; init; }

    public TimeProvider Time { get; init; } = TimeProvider.System;
}

public sealed class CaAuditEventTooLargeException(string message) : CaException(message);

/// <summary>
/// Crash-safe local audit buffer. Appends are written through to the JSONL file under an exclusive lock;
/// count/byte/retention limits trigger a bounded atomic compaction. On Windows records are DPAPI-protected;
/// elsewhere the directory is 0700 and files 0600. Records are deduplicated by EventID.
/// </summary>
public sealed class CaAuditOutbox : IDisposable
{
    public const string PendingFile = "pending.jsonl";
    public const string RejectedFile = "rejected.jsonl";
    public const string InflightFile = "inflight.json";
    public const string LockFile = "outbox.lock";
    private const int MaxRejected = 1000;
    private const long MaxRejectedBytes = 1 << 20;
    private const long MaxFileBytes = 512L << 20;

    private static readonly JsonSerializerOptions StateJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = false,
    };

    private readonly string _directory;
    private readonly int _maxEvents;
    private readonly long _maxBytes;
    private readonly TimeSpan _retention;
    private readonly ISecretProtector? _protector;
    private readonly TimeProvider _time;
    private readonly Lock _gate = new();
    private bool _disposed;

    public CaAuditOutbox(CaAuditOutboxOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.Directory))
        {
            throw new CaConfigurationException("An audit outbox directory is required.");
        }
        var directory = Path.GetFullPath(options.Directory);
        if (directory == Path.GetPathRoot(directory))
        {
            throw new CaConfigurationException("The audit outbox directory must not be the filesystem root.");
        }
        if (options.MaxEvents is < 1 or > 1_000_000)
        {
            throw new CaConfigurationException("Audit MaxEvents must be between 1 and 1000000.");
        }
        if (options.MaxBytes < CaAuditEventRules.MaxEventBytes || options.MaxBytes > (512L << 20))
        {
            throw new CaConfigurationException(
                $"Audit MaxBytes must be between {CaAuditEventRules.MaxEventBytes} and {512L << 20}.");
        }
        if (options.Retention < TimeSpan.FromHours(1) || options.Retention > TimeSpan.FromDays(365))
        {
            throw new CaConfigurationException("Audit retention must be between 1h and 8760h.");
        }

        _directory = directory;
        _maxEvents = options.MaxEvents;
        _maxBytes = options.MaxBytes;
        _retention = options.Retention;
        _protector = options.PlainText
            ? null
            : options.Protector ?? (OperatingSystem.IsWindows() ? new DpapiSecretProtector() : null);
        _time = options.Time;
        EnsureDirectory();
        EnsureFiles();
    }

    public string DirectoryPath => _directory;

    public int Append(params CaAuditEvent[] events) => Append((IEnumerable<CaAuditEvent>)events);

    /// <summary>Appends events not already buffered. Duplicate EventIDs are ignored.</summary>
    public int Append(IEnumerable<CaAuditEvent> events)
    {
        var incoming = events as IReadOnlyList<CaAuditEvent> ?? events.ToList();
        if (incoming.Count == 0)
        {
            return 0;
        }
        foreach (var e in incoming)
        {
            CaAuditEventValidator.Validate(e);
        }

        var added = 0;
        WithLock(() =>
        {
            var lines = ReadLines(PendingFile, _maxBytes + CaAuditEventRules.MaxEventBytes);
            var (kept, seen, dropped, corrupt) = ReadExisting(lines);
            var cutoff = _time.GetUtcNow().ToUniversalTime() - _retention;
            var appended = new List<string>();
            foreach (var e in incoming)
            {
                var at = e.RecordedAt == default ? e.EventTime : e.RecordedAt;
                if (at != default && at.ToUniversalTime() < cutoff)
                {
                    continue;
                }
                var id = e.EventId.ToLowerInvariant();
                if (seen.Contains(id))
                {
                    continue;
                }
                seen.Add(id);
                var line = EncodeEvent(e);
                if (line.Length > CaAuditEventRules.MaxEventBytes)
                {
                    throw new CaAuditEventTooLargeException(
                        $"Audit event {e.EventId} exceeds the {CaAuditEventRules.MaxEventBytes}-byte record limit.");
                }
                appended.Add(line);
                added++;
            }

            if (corrupt.Count > 0)
            {
                AppendRejectedLocked(corrupt);
            }

            var totalBytes = kept.Sum(line => (long)Encoding.UTF8.GetByteCount(line) + 1);
            totalBytes += appended.Sum(line => (long)Encoding.UTF8.GetByteCount(line) + 1);
            var needsCompaction = dropped > 0 || corrupt.Count > 0 ||
                                  kept.Count + appended.Count > _maxEvents ||
                                  totalBytes > _maxBytes;
            if (needsCompaction)
            {
                kept.AddRange(appended);
                WriteLines(PendingFile, EnforceLimits(kept));
            }
            else if (appended.Count > 0)
            {
                AppendLines(PendingFile, appended);
            }
        });
        return added;
    }

    /// <summary>Returns up to <paramref name="limit"/> events in insertion order, skipping corrupt lines.</summary>
    public IReadOnlyList<CaAuditEvent> Peek(int limit)
    {
        limit = Math.Clamp(limit, 0, CaAuditUploader.MaxBatchEvents);
        if (limit == 0)
        {
            return [];
        }
        var result = new List<CaAuditEvent>(limit);
        WithLock(() =>
        {
            foreach (var line in ReadLines(PendingFile, _maxBytes + CaAuditEventRules.MaxEventBytes))
            {
                if (!TryDecodeEvent(line, out var e))
                {
                    continue;
                }
                result.Add(e);
                if (result.Count == limit)
                {
                    break;
                }
            }
        });
        return result;
    }

    /// <summary>Returns buffered events with the supplied IDs in the requested order.</summary>
    public IReadOnlyList<CaAuditEvent> Get(IReadOnlyList<string> eventIds)
    {
        if (eventIds.Count == 0)
        {
            return [];
        }
        var result = new List<CaAuditEvent>(eventIds.Count);
        WithLock(() =>
        {
            var index = new Dictionary<string, CaAuditEvent>(StringComparer.OrdinalIgnoreCase);
            foreach (var line in ReadLines(PendingFile, _maxBytes + CaAuditEventRules.MaxEventBytes))
            {
                if (TryDecodeEvent(line, out var e))
                {
                    index[e.EventId] = e;
                }
            }
            foreach (var id in eventIds)
            {
                if (index.TryGetValue(id, out var e))
                {
                    result.Add(e);
                }
            }
        });
        return result;
    }

    /// <summary>Deletes the supplied EventIDs. Removing an unknown ID is not an error.</summary>
    public int Remove(IReadOnlyCollection<string> eventIds)
    {
        if (eventIds.Count == 0)
        {
            return 0;
        }
        var drop = new HashSet<string>(eventIds, StringComparer.OrdinalIgnoreCase);
        var removed = 0;
        WithLock(() =>
        {
            var kept = new List<string>();
            foreach (var line in ReadLines(PendingFile, _maxBytes + CaAuditEventRules.MaxEventBytes))
            {
                if (TryDecodeEvent(line, out var e) && drop.Contains(e.EventId))
                {
                    removed++;
                    continue;
                }
                kept.Add(line);
            }
            if (removed > 0)
            {
                WriteLines(PendingFile, EnforceLimits(kept));
            }
        });
        return removed;
    }

    public void Reject(params CaAuditRejection[] rejections)
    {
        if (rejections.Length == 0)
        {
            return;
        }
        WithLock(() => AppendRejectedLocked(rejections));
    }

    public IReadOnlyList<CaAuditRejection> Rejected()
    {
        var result = new List<CaAuditRejection>();
        WithLock(() =>
        {
            foreach (var line in ReadLines(RejectedFile, MaxRejectedBytes))
            {
                try
                {
                    var rejection = JsonSerializer.Deserialize<CaAuditRejection>(line, CaAuditJson.Options);
                    if (rejection != null)
                    {
                        result.Add(rejection);
                    }
                }
                catch (JsonException)
                {
                }
            }
        });
        return result;
    }

    public void BeginBatch(CaAuditBatchState state)
    {
        if (string.IsNullOrEmpty(state.BatchId) || state.EventIds.Count == 0)
        {
            throw new CaConfigurationException("An in-flight batch needs a batch_id and event IDs.");
        }
        var copy = new CaAuditBatchState
        {
            BatchId = state.BatchId,
            SentAt = state.SentAt.ToUniversalTime(),
            EventIds = [.. state.EventIds],
        };
        var data = JsonSerializer.SerializeToUtf8Bytes(copy, StateJson);
        var line = new byte[data.Length + 1];
        data.CopyTo(line, 0);
        line[^1] = (byte)'\n';
        WithLock(() => WriteAtomic(Path.Combine(_directory, InflightFile), line));
    }

    public CaAuditBatchState? Inflight()
    {
        CaAuditBatchState? state = null;
        WithLock(() =>
        {
            var lines = ReadLines(InflightFile, 1 << 20);
            if (lines.Count == 0)
            {
                return;
            }
            try
            {
                var decoded = JsonSerializer.Deserialize<CaAuditBatchState>(lines[0], StateJson)
                              ?? throw new JsonException("empty in-flight state");
                state = new CaAuditBatchState
                {
                    BatchId = decoded.BatchId,
                    SentAt = decoded.SentAt.ToUniversalTime(),
                    EventIds = decoded.EventIds,
                };
            }
            catch (JsonException ex)
            {
                throw new CaConfigurationException("The in-flight audit batch marker is unreadable.", ex);
            }
        });
        return state;
    }

    /// <summary>
    /// Removes the in-flight marker. When <paramref name="expectedBatchId"/> is supplied the marker is
    /// deleted only if it still names that batch, so an uploader from a disposed pipeline cannot clear
    /// a marker written by its successor (and replay an already-accepted batch).
    /// </summary>
    public void ClearBatch(string? expectedBatchId = null)
    {
        WithLock(() =>
        {
            var path = Path.Combine(_directory, InflightFile);
            try
            {
                if (!File.Exists(path))
                {
                    return;
                }
                if (expectedBatchId != null)
                {
                    var lines = ReadLines(InflightFile, 1 << 20);
                    if (lines.Count == 0)
                    {
                        return;
                    }
                    CaAuditBatchState? state;
                    try
                    {
                        state = JsonSerializer.Deserialize<CaAuditBatchState>(lines[0], StateJson);
                    }
                    catch (JsonException)
                    {
                        // Unreadable marker: never delete it on behalf of an older uploader.
                        return;
                    }
                    if (state == null ||
                        !string.Equals(state.BatchId, expectedBatchId, StringComparison.Ordinal))
                    {
                        return;
                    }
                }
                File.Delete(path);
            }
            catch (IOException ex)
            {
                throw new CaConfigurationException("Cannot remove the in-flight audit batch marker.", ex);
            }
        });
    }

    public CaAuditOutboxStats Stats()
    {
        var pending = 0;
        long bytes = 0;
        var corrupt = 0;
        DateTimeOffset? oldest = null;
        var rejected = 0;
        WithLock(() =>
        {
            foreach (var line in ReadLines(PendingFile, _maxBytes + CaAuditEventRules.MaxEventBytes))
            {
                bytes += Encoding.UTF8.GetByteCount(line) + 1;
                if (!TryDecodeEvent(line, out var e))
                {
                    corrupt++;
                    continue;
                }
                pending++;
                var at = e.RecordedAt == default ? e.EventTime : e.RecordedAt;
                if (at != default && (oldest == null || at < oldest))
                {
                    oldest = at;
                }
            }
            rejected = ReadLines(RejectedFile, MaxRejectedBytes).Count;
        });
        return new CaAuditOutboxStats(pending, bytes, rejected, corrupt, oldest);
    }

    /// <summary>Drops expired pending events and trims the rejected log. Never touches in-flight events.</summary>
    public int Cleanup()
    {
        var dropped = 0;
        WithLock(() =>
        {
            var (kept, _, removed, corrupt) = ReadExisting(
                ReadLines(PendingFile, _maxBytes + CaAuditEventRules.MaxEventBytes));
            dropped = removed;
            if (corrupt.Count > 0)
            {
                AppendRejectedLocked(corrupt);
            }
            if (dropped > 0 || corrupt.Count > 0)
            {
                WriteLines(PendingFile, EnforceLimits(kept));
            }
            TrimRejectedLocked();
        });
        return dropped;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
        }
    }

    private (List<string> Kept, HashSet<string> Seen, int Dropped, List<CaAuditRejection> Corrupt) ReadExisting(
        IReadOnlyList<string> lines)
    {
        var kept = new List<string>(lines.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var corrupt = new List<CaAuditRejection>();
        var dropped = 0;
        var cutoff = _time.GetUtcNow().ToUniversalTime() - _retention;
        foreach (var line in lines)
        {
            if (!TryDecodeEvent(line, out var e))
            {
                corrupt.Add(new CaAuditRejection
                {
                    EventId = "",
                    Code = "CORRUPT_LINE",
                    Message = "unreadable audit record quarantined",
                    RecordedAt = _time.GetUtcNow().ToUniversalTime(),
                });
                dropped++;
                continue;
            }
            var at = e.RecordedAt == default ? e.EventTime : e.RecordedAt;
            if (at != default && at.ToUniversalTime() < cutoff)
            {
                dropped++;
                continue;
            }
            if (!seen.Add(e.EventId))
            {
                dropped++;
                continue;
            }
            kept.Add(line);
        }
        return (kept, seen, dropped, corrupt);
    }

    private List<string> EnforceLimits(List<string> lines)
    {
        if (lines.Count > _maxEvents)
        {
            lines = lines[^_maxEvents..];
        }
        long total = 0;
        foreach (var line in lines)
        {
            total += Encoding.UTF8.GetByteCount(line) + 1;
        }
        var skip = 0;
        while (skip < lines.Count && total > _maxBytes)
        {
            total -= Encoding.UTF8.GetByteCount(lines[skip]) + 1;
            skip++;
        }
        return skip == 0 ? lines : lines[skip..];
    }

    private string EncodeEvent(CaAuditEvent e)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(e, CaAuditJson.Options);
        if (_protector == null)
        {
            return Encoding.UTF8.GetString(plain);
        }
        var protectedBytes = _protector.Protect(plain);
        var wrapper = new ProtectedRecord { V = 1, P = Convert.ToBase64String(protectedBytes) };
        CryptographicOperations.ZeroMemory(plain);
        return JsonSerializer.Serialize(wrapper, CaAuditJson.Options);
    }

    private bool TryDecodeEvent(string line, out CaAuditEvent e)
    {
        e = null!;
        try
        {
            byte[] plain;
            if (_protector != null && TryReadProtected(line, out var cipher))
            {
                plain = _protector.Unprotect(cipher);
            }
            else
            {
                plain = Encoding.UTF8.GetBytes(line);
            }
            try
            {
                var decoded = JsonSerializer.Deserialize<CaAuditEvent>(plain, CaAuditJson.Options);
                if (decoded == null)
                {
                    return false;
                }
                e = decoded;
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch (Exception ex) when (ex is JsonException or CryptographicException or FormatException or
                                       ArgumentException)
        {
            return false;
        }
    }

    private static bool TryReadProtected(string line, out byte[] cipher)
    {
        cipher = [];
        try
        {
            var wrapper = JsonSerializer.Deserialize<ProtectedRecord>(line, CaAuditJson.Options);
            if (wrapper == null || wrapper.V != 1 || string.IsNullOrEmpty(wrapper.P))
            {
                return false;
            }
            cipher = Convert.FromBase64String(wrapper.P);
            return true;
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            return false;
        }
    }

    private void AppendRejectedLocked(IEnumerable<CaAuditRejection> rejections)
    {
        var lines = ReadLines(RejectedFile, MaxRejectedBytes).ToList();
        var now = _time.GetUtcNow().ToUniversalTime();
        foreach (var rejection in rejections)
        {
            var copy = new CaAuditRejection
            {
                EventId = rejection.EventId,
                BatchId = rejection.BatchId,
                Code = rejection.Code,
                Message = rejection.Message == null ? null : CaRedaction.Redact(rejection.Message),
                RecordedAt = rejection.RecordedAt == default ? now : rejection.RecordedAt.ToUniversalTime(),
            };
            lines.Add(JsonSerializer.Serialize(copy, CaAuditJson.Options));
        }
        while (lines.Count > MaxRejected)
        {
            lines.RemoveAt(0);
        }
        while (lines.Count > 0 && lines.Sum(l => Encoding.UTF8.GetByteCount(l) + 1L) > MaxRejectedBytes)
        {
            lines.RemoveAt(0);
        }
        WriteLines(RejectedFile, lines);
    }

    private void TrimRejectedLocked()
    {
        var lines = ReadLines(RejectedFile, MaxRejectedBytes).ToList();
        var cutoff = _time.GetUtcNow().ToUniversalTime() - _retention;
        var kept = new List<string>(lines.Count);
        foreach (var line in lines)
        {
            try
            {
                var rejection = JsonSerializer.Deserialize<CaAuditRejection>(line, CaAuditJson.Options);
                if (rejection != null && rejection.RecordedAt >= cutoff)
                {
                    kept.Add(line);
                }
            }
            catch (JsonException)
            {
            }
        }
        if (kept.Count != lines.Count)
        {
            WriteLines(RejectedFile, kept);
        }
    }

    private void EnsureDirectory()
    {
        System.IO.Directory.CreateDirectory(_directory);
        if (OperatingSystem.IsWindows())
        {
            TryHardenDirectoryAcl(_directory);
            return;
        }
        File.SetUnixFileMode(_directory,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private void EnsureFiles()
    {
        foreach (var name in new[] { PendingFile, RejectedFile })
        {
            var path = Path.Combine(_directory, name);
            if (!File.Exists(path))
            {
                WriteAtomic(path, []);
            }
            else
            {
                ProtectFile(path);
            }
        }
    }

    private void WithLock(Action action)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var path = Path.Combine(_directory, LockFile);
            using var stream = AcquireLockFile(path);
            action();
        }
    }

    private FileStream AcquireLockFile(string path)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (true)
        {
            try
            {
                var stream = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                ProtectFile(path);
                return stream;
            }
            catch (IOException) when (DateTime.UtcNow < deadline)
            {
                Thread.Sleep(25);
            }
            catch (IOException ex)
            {
                throw new CaConfigurationException("The audit outbox is locked by another process.", ex);
            }
        }
    }

    private IReadOnlyList<string> ReadLines(string name, long limit)
    {
        var path = Path.Combine(_directory, name);
        if (!File.Exists(path))
        {
            return [];
        }
        ProtectFile(path);
        var info = new FileInfo(path);
        if (info.Length > limit || info.Length > MaxFileBytes)
        {
            throw new CaConfigurationException($"Audit file '{name}' is larger than its {limit}-byte limit.");
        }
        var lines = new List<string>();
        foreach (var raw in File.ReadAllText(path, Encoding.UTF8).Split('\n'))
        {
            var line = raw.TrimEnd('\r').Trim();
            if (line.Length > 0)
            {
                lines.Add(line);
            }
        }
        return lines;
    }

    private void AppendLines(string name, IReadOnlyList<string> lines)
    {
        var path = Path.Combine(_directory, name);
        var builder = new StringBuilder();
        foreach (var line in lines)
        {
            builder.Append(line).Append('\n');
        }
        try
        {
            var needsNewline = false;
            if (File.Exists(path))
            {
                using var probe = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                if (probe.Length > 0)
                {
                    probe.Seek(-1, SeekOrigin.End);
                    needsNewline = probe.ReadByte() != '\n';
                }
            }
            using var stream = new FileStream(
                path, FileMode.Append, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.WriteThrough);
            var prefix = needsNewline ? "\n" : "";
            var bytes = Encoding.UTF8.GetBytes(prefix + builder.ToString());
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException($"Cannot append to audit file '{name}'.", ex);
        }
        ProtectFile(path);
    }

    private void WriteLines(string name, IReadOnlyList<string> lines)
    {
        var builder = new StringBuilder();
        foreach (var line in lines)
        {
            builder.Append(line).Append('\n');
        }
        WriteAtomic(Path.Combine(_directory, name), Encoding.UTF8.GetBytes(builder.ToString()));
    }

    private void WriteAtomic(string path, ReadOnlySpan<byte> data)
    {
        var temp = path + ".tmp." + Guid.NewGuid().ToString("N");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(data);
                stream.Flush(flushToDisk: true);
            }
            ProtectFile(temp);
            File.Move(temp, path, overwrite: true);
            ProtectFile(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaConfigurationException($"Cannot write audit file '{Path.GetFileName(path)}'.", ex);
        }
        finally
        {
            try
            {
                if (File.Exists(temp))
                {
                    File.Delete(temp);
                }
            }
            catch (IOException)
            {
            }
        }
    }

    private static void ProtectFile(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }
        if (OperatingSystem.IsWindows())
        {
            TryHardenWindowsAcl(path);
            return;
        }
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private static void TryHardenWindowsAcl(string path)
    {
        try
        {
            var info = new FileInfo(path);
            var security = info.GetAccessControl();
            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner == null)
            {
                return;
            }
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(
                         includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier)))
            {
                security.RemoveAccessRule(rule);
            }
            security.AddAccessRule(new FileSystemAccessRule(
                owner, FileSystemRights.FullControl, AccessControlType.Allow));
            info.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       PlatformNotSupportedException or InvalidOperationException)
        {
            // DPAPI still protects the contents; never fail an audit append on ACL hardening.
        }
    }

    private static void TryHardenDirectoryAcl(string path)
    {
        try
        {
            var info = new DirectoryInfo(path);
            var security = info.GetAccessControl();
            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner == null)
            {
                return;
            }
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(
                         includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier)))
            {
                security.RemoveAccessRule(rule);
            }
            security.AddAccessRule(new FileSystemAccessRule(
                owner, FileSystemRights.FullControl, AccessControlType.Allow));
            info.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       PlatformNotSupportedException or InvalidOperationException)
        {
        }
    }

    private sealed class ProtectedRecord
    {
        [JsonPropertyName("v")] public int V { get; init; }
        [JsonPropertyName("p")] public string P { get; init; } = "";
    }
}
