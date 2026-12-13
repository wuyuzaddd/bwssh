using BwSshAgent.Core.Security;
using BwSshAgent.Core.Settings;

namespace BwSshAgent.Core.Credentials;

/// <summary>The credential backend a process runs with. <see cref="Disabled"/> is the fail-closed state.</summary>
public enum CredentialBackend
{
    Bitwarden,
    Ca,
    Disabled,
}

/// <summary>
/// Maps <see cref="AppSettings.Mode"/> to a backend. An unknown mode or incomplete CA configuration never
/// falls back to Bitwarden: the backend is disabled and the reason is shown in the UI.
/// </summary>
public sealed record CredentialBackendSelection(CredentialBackend Backend, string? Error)
{
    public bool IsValid => Error == null && Backend != CredentialBackend.Disabled;

    public static CredentialBackendSelection Resolve(AppSettings settings)
    {
        if (!settings.ModeValid)
        {
            return new(CredentialBackend.Disabled, L.T(
                $"未知的凭证模式“{settings.ModeRaw}”。为避免意外回退到 Bitwarden，bwssh 不会启动任何签名后端；请修正 settings.json 中的 Mode。",
                $"Unknown credential mode \"{settings.ModeRaw}\". To avoid an accidental fallback to Bitwarden, bwssh starts no signing backend; fix Mode in settings.json."));
        }
        if (settings.Mode == AppMode.CA)
        {
            if (string.IsNullOrWhiteSpace(settings.CaManifestPath))
            {
                return new(CredentialBackend.Disabled, L.T(
                    "CA 模式需要 MDM manifest 路径。请在“设置”中填写路径后重启 bwssh。",
                    "CA mode needs an MDM manifest path. Set it in Settings and restart bwssh."));
            }
            return new(CredentialBackend.Ca, null);
        }
        return new(CredentialBackend.Bitwarden, null);
    }
}

/// <summary>Top-level page chosen by <see cref="AppNavigationPolicy"/>.</summary>
public enum AppStartupPage
{
    Login,
    Unlock,
    Shell,
    ConfigurationError,
}

/// <summary>
/// Decides the startup page for a backend. CA mode never requires a Bitwarden sign-in and an invalid
/// configuration always lands on the error page instead of falling through to the login page.
/// </summary>
public static class AppNavigationPolicy
{
    public static AppStartupPage Target(
        CredentialBackend backend,
        string? configurationError,
        VaultState vaultState,
        bool forceLogin)
    {
        if (configurationError != null || backend == CredentialBackend.Disabled)
        {
            return AppStartupPage.ConfigurationError;
        }
        if (backend == CredentialBackend.Ca)
        {
            // Certificates, not a vault password, gate CA mode; the shell shows the CA status instead.
            return AppStartupPage.Shell;
        }
        if (forceLogin)
        {
            return AppStartupPage.Login;
        }
        return vaultState switch
        {
            VaultState.LoggedOut => AppStartupPage.Login,
            VaultState.Locked => AppStartupPage.Unlock,
            _ => AppStartupPage.Shell,
        };
    }
}
