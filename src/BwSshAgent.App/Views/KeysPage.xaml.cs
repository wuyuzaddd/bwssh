using BwSshAgent.Core;
using BwSshAgent.App.Services;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Settings;
using BwSshAgent.Core.Ssh;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace BwSshAgent.App.Views;

public sealed class KeyRow
{
    public required string CipherId { get; init; }
    public required string Name { get; init; }
    public required string Detail { get; init; }
    public required string PublicKeyLine { get; init; }
    public Visibility MenuVisibility { get; init; } = Visibility.Visible;
}

public sealed partial class KeysPage : Page, IRefreshable
{
    private MainWindow? _window;
    private AppHost Host => _window!.Host;

    public KeysPage()
    {
        InitializeComponent();
        InfoBars.CollapseWhenClosed(ReauthBar, CaBar, LocalGrantBar, PipeBar, SyncErrorBar, DecryptBar, ActionBar);
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        _window = (MainWindow)e.Parameter;
        Refresh();
    }

    public void Refresh()
    {
        if (_window == null)
        {
            return;
        }
        var caMode = Host.IsCaMode;
        var session = Host.Session;
        var account = session.Account;
        var provider = Host.Credentials;
        if (caMode)
        {
            AccountText.Text = Host.Ca is { EnrollmentRequired: false } ca
                ? L.T($"CA 模式 · 设备 {ca.DeviceUuid}", $"CA mode · device {ca.DeviceUuid}")
                : L.T("CA 模式 · 设备尚未注册", "CA mode · device not enrolled");
        }
        else
        {
            AccountText.Text = account == null ? "" : $"{account.Email} · {account.Environment.DisplayName}";
        }

        PipeText.Text = Host.Pipe.State switch
        {
            PipeState.Listening => L.T($"SSH agent 正在监听 {Host.Pipe.PipePath}", $"SSH agent is listening on {Host.Pipe.PipePath}"),
            PipeState.Busy => L.T($"管道 {Host.Pipe.PipePath} 被占用，每 5 秒自动重试", $"Pipe {Host.Pipe.PipePath} is in use, retrying every 5 seconds"),
            _ => L.T("SSH agent 未运行", "SSH agent is not running"),
        };
        PipeBar.IsOpen = Host.Pipe.State == PipeState.Busy;
        PipeBar.Message = L.T($"占用者：{Host.Pipe.BusyOwner ?? "未知进程"}。请关闭官方 Bitwarden 客户端的 SSH agent，或停止 Windows 的 OpenSSH Authentication Agent 服务，详见“诊断”页。", $"Used by: {Host.Pipe.BusyOwner ?? "unknown process"}. Turn off the SSH agent in the Bitwarden desktop app or stop the Windows OpenSSH Authentication Agent service. See Diagnostics.");

        var last = Host.Accounts.LastSync;
        SyncText.Visibility = caMode ? Visibility.Collapsed : Visibility.Visible;
        SyncButton.Visibility = caMode ? Visibility.Collapsed : Visibility.Visible;
        SyncText.Text = Host.Accounts.Syncing ? L.T("正在同步…", "Syncing…") :
            last == null ? L.T("尚未同步", "Not synced yet") : L.T($"上次同步：{last.Value.LocalDateTime:yyyy-MM-dd HH:mm:ss}", $"Last sync: {last.Value.LocalDateTime:yyyy-MM-dd HH:mm:ss}");
        SyncButton.IsEnabled = !Host.Accounts.Syncing;
        SyncErrorBar.IsOpen = !caMode && Host.Accounts.LastSyncError != null && account?.NeedsReauth != true;
        SyncErrorBar.Message = Host.Accounts.LastSyncError ?? "";
        ReauthBar.IsOpen = !caMode && account?.NeedsReauth == true;
        ReauthBar.Message = L.T("登录令牌已失效，暂时无法同步。已缓存的密钥仍然可以使用。", "Your session expired, so syncing is paused. Cached keys still work.");

        if (caMode)
        {
            ModeText.Text = L.T("批准：由 CA 在服务端完成，证书签发后本地不再弹出批准提示。",
                "Approval: decided by the CA; no local prompt is shown once the certificate is issued.");
        }
        else
        {
            ModeText.Text = L.T("批准方式：", "Approval: ") + Host.Settings.PromptMode switch
            {
                PromptMode.Always => L.T("每次都询问", "Always ask"),
                PromptMode.RememberUntilLock => L.T("锁定密码库前记住", "Remember until lock"),
                _ => L.T("从不询问", "Never ask"),
            };
        }

        var errors = session.DecryptErrors;
        DecryptBar.IsOpen = !caMode && errors.Count > 0;
        DecryptBar.Message = string.Join("\n", errors);

        var keys = provider.PublicKeys;
        KeysHeader.Text = caMode ? L.T($"证书（{keys.Count}）", $"Certificates ({keys.Count})") : L.T($"密钥（{keys.Count}）", $"Keys ({keys.Count})");
        EmptyText.Text = caMode
            ? L.T("当前没有 CA 证书。下一次 SSH 连接会按 MDM targets 自动申请（证书只保存在内存中）。",
                "No CA certificate right now. The next SSH connection requests one according to the MDM targets (certificates live in memory only).")
            : L.T("密码库里还没有 SSH 密钥。点右上角“添加密钥”生成或导入一把。",
                "No SSH keys in your vault yet. Use Add key to generate or import one.");
        EmptyText.Visibility = keys.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        AddButton.Visibility = caMode ? Visibility.Collapsed : Visibility.Visible;
        UnlockButton.Visibility = caMode && provider.State == CredentialState.Locked ? Visibility.Visible : Visibility.Collapsed;
        KeysList.ItemsSource = keys.Select(k => new KeyRow
        {
            CipherId = k.CipherId,
            Name = k.Name,
            Detail = caMode ? DescribeCertificate(k) : $"{k.KeyType}  {k.Fingerprint}",
            PublicKeyLine = k.PublicKeyLine,
            MenuVisibility = caMode ? Visibility.Collapsed : Visibility.Visible,
        }).ToList();

        RefreshCaBar(caMode);
        RefreshLocalGrantBar(caMode);

        var names = keys.ToDictionary(k => k.CipherId, k => k.Name, StringComparer.OrdinalIgnoreCase);
        var grants = Host.Agent.ActiveGrants.Select(g => DescribeGrant(g.Identity, g.Expires, names)).ToList();
        GrantsPanel.Visibility = grants.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        GrantsList.ItemsSource = grants;
    }

    private static string DescribeCertificate(PublicKeyEntry key)
    {
        if (key.CertificateValidBefore is not { } expires)
        {
            return $"{key.KeyType}  {key.Fingerprint}";
        }
        var remaining = expires - DateTimeOffset.Now;
        var left = remaining <= TimeSpan.Zero
            ? L.T("已过期", "expired")
            : remaining.TotalHours >= 1
                ? L.T($"剩余 {Math.Ceiling(remaining.TotalHours)} 小时", $"{Math.Ceiling(remaining.TotalHours)} h left")
                : L.T($"剩余 {Math.Max(1, Math.Ceiling(remaining.TotalMinutes))} 分钟", $"{Math.Max(1, Math.Ceiling(remaining.TotalMinutes))} min left");
        return L.T(
            $"证书 · 到期 {expires.LocalDateTime:yyyy-MM-dd HH:mm:ss}（{left}） · {key.Fingerprint}",
            $"Certificate · expires {expires.LocalDateTime:yyyy-MM-dd HH:mm:ss} ({left}) · {key.Fingerprint}");
    }

    private void RefreshLocalGrantBar(bool caMode)
    {
        var grants = Host.LocalGrants;
        var show = caMode && grants != null && grants.AutoSignEnabled && grants.RequiresReauth;
        LocalGrantBar.Message = CaUiCopy.LocalGrantReauthRequired;
        LocalGrantBar.IsOpen = show;
    }

    private async void OnLocalGrantReauth(object sender, RoutedEventArgs e)
    {
        var grants = Host.LocalGrants;
        if (grants == null)
        {
            return;
        }
        try
        {
            await grants.ReauthenticateAsync(LocalGrantReauthPurposes.Manual, CancellationToken.None);
            ShowAction(InfoBarSeverity.Success, L.T("已重新认证", "Re-authenticated"),
                L.T("自动签发已恢复，直到下一次锁屏、退出、撤销、解锁或恢复。",
                    "Auto-sign is available again until the next lock, exit, revocation, unlock or resume."));
        }
        catch (Exception ex)
        {
            ShowAction(InfoBarSeverity.Error, L.T("再认证失败", "Re-authentication failed"), ex.Message);
        }
        Refresh();
    }

    private void RefreshCaBar(bool caMode)
    {
        if (!caMode || Host.Ca is not { } ca)
        {
            CaBar.IsOpen = false;
            return;
        }
        if (ca.EnrollmentRequired)
        {
            CaBar.Severity = InfoBarSeverity.Warning;
            CaBar.Title = CaUiCopy.ReenrollmentRequiredTitle;
            CaBar.Message = ca.LastError ?? CaUiCopy.ReenrollmentBarMessage;
            CaBar.IsOpen = true;
            return;
        }
        var status = ca.Status;
        CaBar.Severity = status.Phase switch
        {
            CaRunPhase.Issuing => InfoBarSeverity.Informational,
            CaRunPhase.Issued => InfoBarSeverity.Success,
            CaRunPhase.Denied or CaRunPhase.Expired or CaRunPhase.Failed => InfoBarSeverity.Error,
            CaRunPhase.EnrollmentRequired => InfoBarSeverity.Warning,
            _ => InfoBarSeverity.Informational,
        };
        CaBar.Title = status.Phase switch
        {
            CaRunPhase.Issuing => L.T("正在申请证书", "Requesting a certificate"),
            CaRunPhase.Issued => L.T("证书已签发", "Certificate issued"),
            CaRunPhase.Denied => L.T("证书申请被拒绝", "Certificate request denied"),
            CaRunPhase.Expired => L.T("证书已过期", "Certificate expired"),
            CaRunPhase.Failed => L.T("证书申请失败", "Certificate request failed"),
            _ => L.T("CA 状态", "CA status"),
        };
        CaBar.Message = ca.LastError ?? status.Message ?? "";
        CaBar.IsOpen = status.Phase != CaRunPhase.Idle || ca.LastError != null;
    }

    private static string DescribeGrant(string identity, DateTimeOffset expires, Dictionary<string, string> names)
    {
        // Format: cipherId|image path|pid|creation time
        var parts = identity.Split('|');
        var key = parts.Length > 0 && names.TryGetValue(parts[0], out var n) ? n : "?";
        var process = parts.Length > 1 ? Path.GetFileName(parts[1]) : identity;
        var pid = parts.Length > 2 ? parts[2] : "?";
        var minutes = Math.Max(0, (int)Math.Ceiling((expires - DateTimeOffset.Now).TotalMinutes));
        return L.T($"{process}（PID {pid}） · 密钥 {key} · 剩余约 {minutes} 分钟", $"{process} (PID {pid}) · key {key} · about {minutes} min left");
    }

    private async void OnSync(object sender, RoutedEventArgs e)
    {
        await Host.SyncNowAsync();
        Refresh();
    }

    private void OnLock(object sender, RoutedEventArgs e) => Host.Lock(L.T("手动锁定", "manual lock"));

    private void OnUnlockCa(object sender, RoutedEventArgs e)
    {
        if (!Host.UnlockCa())
        {
            ShowAction(InfoBarSeverity.Warning, L.T("无法启用 CA 签名", "Could not enable CA signing"),
                CaUiCopy.UnlockFailureMessage);
        }
        Refresh();
    }

    private void OnRevoke(object sender, RoutedEventArgs e) => Host.Agent.RevokeAllGrants();

    private void OnRelogin(object sender, RoutedEventArgs e) => _window!.ShowLogin();

    private async void OnAdd(object sender, RoutedEventArgs e)
    {
        var dialog = new AddKeyDialog(Host, WinRT.Interop.WindowNative.GetWindowHandle(_window)) { XamlRoot = XamlRoot };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary && dialog.SavedPublicKey != null)
        {
            Dialogs.CopyText(dialog.SavedPublicKey);
            ShowAction(InfoBarSeverity.Success, L.T($"已添加“{dialog.SavedName}”", $"Added \"{dialog.SavedName}\""), L.T("公钥已复制到剪贴板，可以直接粘贴到服务器的 authorized_keys 或 GitHub 等平台。", "The public key is on the clipboard. Paste it into authorized_keys on your server or into GitHub."));
        }
        Refresh();
    }

    private async void OnRename(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: string cipherId })
        {
            return;
        }
        var key = Host.Session.PublicKeys.FirstOrDefault(k => k.CipherId == cipherId);
        if (key == null)
        {
            return;
        }
        var box = new TextBox { Text = key.Name, Header = L.T("新名称", "New name") };
        box.SelectAll();
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = L.T("改名", "Rename"),
            Content = box,
            PrimaryButtonText = L.T("保存", "Save"),
            CloseButtonText = L.T("取消", "Cancel"),
            DefaultButton = ContentDialogButton.Primary,
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }
        var name = box.Text.Trim();
        if (name.Length == 0 || name == key.Name)
        {
            return;
        }
        var error = await Host.Accounts.RenameSshKeyAsync(cipherId, name);
        ShowResult(error, L.T("已改名", "Renamed"), L.T($"“{key.Name}”已改名为“{name}”。", $"\"{key.Name}\" was renamed to \"{name}\"."));
    }

    private async void OnDelete(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: string cipherId })
        {
            return;
        }
        var key = Host.Session.PublicKeys.FirstOrDefault(k => k.CipherId == cipherId);
        if (key == null)
        {
            return;
        }
        var confirmed = await Dialogs.ConfirmAsync(XamlRoot, L.T($"把“{key.Name}”移到回收站？", $"Move \"{key.Name}\" to the trash?"),
            L.T("移到回收站后，这把密钥不再提供给 SSH agent。需要时可以在 Bitwarden 网页版的回收站里恢复。", "The key will no longer be offered by the SSH agent. You can restore it from the trash in the Bitwarden web vault."), L.T("移到回收站", "Move to trash"));
        if (!confirmed)
        {
            return;
        }
        var error = await Host.Accounts.DeleteSshKeyAsync(cipherId);
        ShowResult(error, L.T("已移到回收站", "Moved to trash"), L.T($"“{key.Name}”已移到回收站。", $"\"{key.Name}\" was moved to the trash."));
    }

    private void ShowResult(string? error, string title, string message)
    {
        if (error == null)
        {
            ShowAction(InfoBarSeverity.Success, title, message);
        }
        else
        {
            ShowAction(InfoBarSeverity.Error, L.T("操作失败", "Operation failed"), error);
        }
        Refresh();
    }

    private void ShowAction(InfoBarSeverity severity, string title, string message)
    {
        ActionBar.Severity = severity;
        ActionBar.Title = title;
        ActionBar.Message = message;
        ActionBar.IsOpen = true;
    }

    private void OnCopy(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string line })
        {
            Dialogs.CopyText(line);
        }
    }
}
