using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using BwSshAgent.Core.Storage;
using Microsoft.Win32;

namespace BwSshAgent.Core.Settings;

/// <summary>Same three modes as the Bitwarden desktop app (SshAgentPromptType).</summary>
public enum PromptMode
{
    Always,
    RememberUntilLock,
    Never,
}

public enum ApprovalUi
{
    Toast,
    Window,
}

/// <summary>Credential backend selected at startup.</summary>
public enum AppMode
{
    Bitwarden,
    CA,
}

/// <summary>
/// Reads known mode names case-insensitively and tolerates unknown ones so the rest of settings.json still loads.
/// <see cref="AppSettings.Load"/> records the raw value in <see cref="AppSettings.ModeRaw"/> for validation.
/// </summary>
internal sealed class AppModeJsonConverter : JsonConverter<AppMode>
{
    public override AppMode Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String &&
            Enum.TryParse<AppMode>(reader.GetString(), ignoreCase: true, out var mode) &&
            Enum.IsDefined(mode))
        {
            return mode;
        }
        reader.Skip();
        return AppMode.Bitwarden;
    }

    public override void Write(Utf8JsonWriter writer, AppMode value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.ToString());
}

public sealed class AppSettings
{
    private const string FileName = "settings.json";

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Converters = { new AppModeJsonConverter(), new JsonStringEnumConverter() },
    };

    private AppMode _mode = AppMode.Bitwarden;

    public AppMode Mode
    {
        get => _mode;
        set
        {
            _mode = value;
            ModeRaw = null;
        }
    }

    /// <summary>Raw persisted Mode when settings.json holds a value this build does not know; otherwise null.</summary>
    [JsonIgnore]
    public string? ModeRaw { get; private set; }

    /// <summary>False when the persisted mode is unknown. A CA build must not treat that as Bitwarden.</summary>
    [JsonIgnore]
    public bool ModeValid => ModeRaw == null;

    public PromptMode PromptMode { get; set; } = PromptMode.Always;
    public ApprovalUi ApprovalUi { get; set; } = ApprovalUi.Toast;
    public int GrantMinutes { get; set; } = 15;

    /// <summary>LocalGrant/auto-sign TTL in minutes: 1-1440, default 15, maximum 24h.</summary>
    public int LocalGrantMinutes { get; set; } = 15;
    public int ApprovalTimeoutSeconds { get; set; } = 60;
    public int LockAfterIdleMinutes { get; set; }
    public bool LockOnSystemLock { get; set; }
    public bool LockOnSleep { get; set; }
    public int SyncIntervalMinutes { get; set; } = 30;
    public string PipeName { get; set; } = "openssh-ssh-agent";

    /// <summary>MDM manifest file that configures CA mode; empty until an administrator provisions it.</summary>
    public string CaManifestPath { get; set; } = "";

    public static AppSettings Load()
    {
        try
        {
            var path = AppPaths.File(FileName);
            if (File.Exists(path))
            {
                var text = File.ReadAllText(path);
                var settings = JsonSerializer.Deserialize<AppSettings>(text, Options);
                if (settings != null)
                {
                    settings.CaptureRawMode(text);
                    settings.Clamp();
                    return settings;
                }
            }
        }
        catch (Exception ex)
        {
            Log.Error("Failed to load settings", ex);
        }
        return new AppSettings();
    }

    /// <summary>
    /// Keeps an unknown Mode string visible instead of letting the tolerant converter hide it as Bitwarden.
    /// </summary>
    private void CaptureRawMode(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty(nameof(Mode), out var mode) &&
                mode.ValueKind == JsonValueKind.String)
            {
                var raw = mode.GetString();
                if (raw != null && (!Enum.TryParse<AppMode>(raw, ignoreCase: true, out var parsed) || !Enum.IsDefined(parsed)))
                {
                    ModeRaw = raw;
                }
            }
        }
        catch (JsonException)
        {
            // Malformed JSON is reported by Load; there is no raw mode to preserve.
        }
    }

    public void Save()
    {
        Clamp();
        var json = JsonSerializer.SerializeToUtf8Bytes(this, Options);
        if (ModeRaw != null)
        {
            // A newer build picked this mode; do not silently rewrite it while the user edits other settings.
            var node = JsonNode.Parse(json)!.AsObject();
            node[nameof(Mode)] = ModeRaw;
            json = JsonSerializer.SerializeToUtf8Bytes(node, Options);
        }
        SecureFile.WriteAtomic(AppPaths.File(FileName), json);
    }

    private void Clamp()
    {
        GrantMinutes = Math.Clamp(GrantMinutes, 1, 24 * 60);
        LocalGrantMinutes = Math.Clamp(LocalGrantMinutes, 1, 24 * 60);
        ApprovalTimeoutSeconds = Math.Clamp(ApprovalTimeoutSeconds, 15, 300);
        LockAfterIdleMinutes = Math.Clamp(LockAfterIdleMinutes, 0, 24 * 60);
        SyncIntervalMinutes = Math.Clamp(SyncIntervalMinutes, 0, 24 * 60);
        if (string.IsNullOrWhiteSpace(PipeName) || PipeName.Contains('\\'))
        {
            PipeName = "openssh-ssh-agent";
        }
    }
}

/// <summary>Start with Windows via HKCU\...\Run.</summary>
public static class AutoStart
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "BwSshAgent";

    public static bool IsEnabled
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey);
            return key?.GetValue(ValueName) is string;
        }
    }

    public static void Set(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enabled)
        {
            key.SetValue(ValueName, $"\"{Environment.ProcessPath}\" --background");
        }
        else if (key.GetValue(ValueName) != null)
        {
            key.DeleteValue(ValueName);
        }
    }

    /// <summary>Keeps the registered path current when the app is moved or updated.</summary>
    public static void RefreshPath()
    {
        if (IsEnabled)
        {
            Set(true);
        }
    }
}
