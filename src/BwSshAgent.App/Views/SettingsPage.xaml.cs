using BwSshAgent.App.Services;
using BwSshAgent.Core;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Settings;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace BwSshAgent.App.Views;

public sealed partial class SettingsPage : Page, IRefreshable
{
    private MainWindow? _window;
    private bool _loading;
    private bool _localGrantToggleBusy;
    private AppHost Host => _window!.Host;

    public SettingsPage()
    {
        InitializeComponent();
        InfoBars.CollapseWhenClosed(MessageBar);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        _window = (MainWindow)e.Parameter;
        _loading = true;
        var s = Host.Settings;
        ModeBox.SelectedIndex = s.Mode == AppMode.CA ? 1 : 0;
        CaManifestBox.Text = s.CaManifestPath;
        LocalGrantMinutesBox.Value = s.LocalGrantMinutes;
        LocalGrantScopeText.Text = CaUiCopy.LocalGrantScopeDescription;
        LocalGrantNoteText.Text = CaUiCopy.LocalGrantAutoSignNote;
        CaPanel.Visibility = s.Mode == AppMode.CA ? Visibility.Visible : Visibility.Collapsed;
        PromptModeBox.SelectedIndex = (int)s.PromptMode;
        ApprovalUiBox.SelectedIndex = (int)s.ApprovalUi;
        GrantBox.Value = s.GrantMinutes;
        TimeoutBox.Value = s.ApprovalTimeoutSeconds;
        IdleBox.Value = s.LockAfterIdleMinutes;
        SyncBox.Value = s.SyncIntervalMinutes;
        LockOnSystemLockSwitch.IsOn = s.LockOnSystemLock;
        LockOnSleepSwitch.IsOn = s.LockOnSleep;
        PipeNameBox.Text = s.PipeName;
        AutoStartSwitch.IsOn = AutoStart.IsEnabled;
        VersionText.Text = L.T($"bwssh {typeof(SettingsPage).Assembly.GetName().Version?.ToString(3)} · 数据目录 {Core.Storage.AppPaths.Root}", $"bwssh {typeof(SettingsPage).Assembly.GetName().Version?.ToString(3)} · data folder {Core.Storage.AppPaths.Root}");
        _loading = false;
        Refresh();
        HelloSwitch.IsEnabled = HelloSwitch.IsEnabled && await HelloProtector.IsSupportedAsync();
    }

    public void Refresh()
    {
        if (_window == null)
        {
            return;
        }
        _loading = true;
        var session = Host.Session;
        var unlocked = session.State == VaultState.Unlocked;
        HelloSwitch.IsOn = session.Hello.IsEnrolled;
        PinSwitch.IsOn = session.Pin.IsEnabled;
        RequirePrimaryUnlockSwitch.IsOn = !session.Pin.IsPersistent;
        RequirePrimaryUnlockSwitch.IsEnabled = unlocked && session.Pin.IsEnabled && session.Pin.IsAvailable;
        HelloSwitch.IsEnabled = unlocked || session.Hello.IsEnrolled;
        PinSwitch.IsEnabled = unlocked || session.Pin.IsEnabled;
        UnlockHint.Text = unlocked
            ? L.T("Windows Hello 和 PIN 只保存在这台电脑上，用来代替输入主密码。", "Windows Hello and PIN stay on this computer and replace typing your master password.")
            : L.T("开启 Windows Hello 或 PIN 需要先解锁密码库。", "Unlock the vault to turn on Windows Hello or PIN.");
        PinModeText.Text = !session.Pin.IsEnabled ? "" :
            session.Pin.IsPersistent ? L.T("PIN 在重启后仍可使用。", "The PIN keeps working after a restart.") : L.T("每次启动后需要先用主密码或 Windows Hello 解锁一次，之后才能用 PIN。", "After each start, unlock once with your master password or Windows Hello before the PIN works.");
        ToastStatusText.Text = Host.Toasts.ToastStatus;
        var account = session.Account;
        if (Host.Settings.Mode == AppMode.CA)
        {
            AccountText.Text = L.T("CA 模式不使用 Bitwarden 账户。", "CA mode does not use a Bitwarden account.");
        }
        else if (account == null)
        {
            AccountText.Text = L.T("未登录", "Signed out");
        }
        else
        {
            AccountText.Text = $"{account.Email} · {account.Environment.DisplayName}" +
                (account.ApiClientId != null ? L.T(" · API Key 登录", " · API key sign-in") : "");
        }
        LogoutButton.IsEnabled = Host.Settings.Mode != AppMode.CA;
        CaStatusText.Text = DescribeCaStatus();
        RefreshLocalGrant();
        _loading = false;
    }

    private string DescribeCaStatus()
    {
        if (!Host.Settings.ModeValid)
        {
            return Host.ModeError ?? L.T("未知的运行模式。", "Unknown run mode.");
        }
        if (Host.Settings.Mode != AppMode.CA)
        {
            return "";
        }
        if (Host.ModeError != null)
        {
            return Host.ModeError;
        }
        if (Host.Ca is not { } ca)
        {
            return L.T("CA 后端未加载；修改配置路径后需要重启 bwssh 才会生效。", "The CA backend is not loaded; changing the manifest path takes effect after restarting bwssh.");
        }
        if (ca.EnrollmentRequired)
        {
            return ca.LastError ?? CaUiCopy.ReenrollmentSettingsMessage;
        }
        var approval = ca.ApprovalCapable ? L.T(" · 支持审批", " · approval capable") : "";
        return L.T(
            $"已注册 · 设备 {ca.DeviceUuid} · 当前证书 {ca.PublicKeys.Count} 张{approval}",
            $"Enrolled · device {ca.DeviceUuid} · {ca.PublicKeys.Count} certificate(s){approval}");
    }

    private void RefreshLocalGrant()
    {
        var service = Host.LocalGrants;
        LocalGrantMinutesBox.Value = Host.Settings.LocalGrantMinutes;
        LocalGrantAutoSignSwitch.IsOn = service?.AutoSignEnabled == true;
        if (service == null)
        {
            LocalGrantStatusText.Text = L.T("CA 后端未加载；LocalGrant 不可用。", "The CA backend is not loaded; LocalGrant is unavailable.");
            LocalGrantReauthButton.IsEnabled = false;
            ClearLocalGrantsButton.IsEnabled = false;
            return;
        }
        var ttl = service.TtlMinutes;
        var status = service.AutoSignEnabled
            ? service.RequiresReauth ? CaUiCopy.LocalGrantReauthRequired : CaUiCopy.LocalGrantEnabled
            : L.T("自动签发未启用。", "Auto-sign is disabled.");
        LocalGrantStatusText.Text = L.T(
            $"{status} · TTL {ttl} 分钟（默认 15，最大 24h） · 当前本地授权 {service.ActiveGrantCount} 条",
            $"{status} · TTL {ttl} min (default 15, max 24h) · {service.ActiveGrantCount} active local grant(s)");
        LocalGrantReauthButton.IsEnabled = service.AutoSignEnabled && service.RequiresReauth;
        ClearLocalGrantsButton.IsEnabled = service.ActiveGrantCount > 0 || service.AutoSignEnabled;
    }

    private async void OnLocalGrantAutoSignToggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _localGrantToggleBusy)
        {
            return;
        }
        var service = Host.LocalGrants;
        if (LocalGrantAutoSignSwitch.IsOn && service == null)
        {
            RevertLocalGrantToggle(false);
            ShowMessage(InfoBarSeverity.Warning, L.T("LocalGrant 不可用", "LocalGrant unavailable"),
                L.T("CA 后端未加载，无法启用自动签发。", "The CA backend is not loaded; auto-sign cannot be enabled."));
            return;
        }
        if (!LocalGrantAutoSignSwitch.IsOn)
        {
            service?.DisableAutoSign();
            Refresh();
            return;
        }
        var confirm = new CheckBox
        {
            Content = L.T(
                "我确认启用自动签发，并理解其作用域为设备 + 进程实例 + 目标 + Principal + 公钥指纹，不会改变证书 TTL，也不允许离线签发。",
                "I confirm enabling auto-sign and understand it is bound to device + process instance + target + principal + public-key fingerprint, never changes certificate TTL and never permits offline issuance."),
            IsChecked = false,
        };
        var panel = new StackPanel
        {
            Spacing = 10,
            Children =
            {
                new TextBlock { Text = CaUiCopy.LocalGrantAutoSignNote, TextWrapping = TextWrapping.Wrap },
                confirm,
            },
        };
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = L.T("确认启用自动签发", "Confirm enabling auto-sign"),
            Content = panel,
            PrimaryButtonText = L.T("确认并验证 Windows Hello", "Confirm and verify Windows Hello"),
            CloseButtonText = L.T("取消", "Cancel"),
            DefaultButton = ContentDialogButton.Close,
            IsPrimaryButtonEnabled = false,
        };
        confirm.Checked += (_, _) => dialog.IsPrimaryButtonEnabled = true;
        confirm.Unchecked += (_, _) => dialog.IsPrimaryButtonEnabled = false;
        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            RevertLocalGrantToggle(false);
            return;
        }
        _localGrantToggleBusy = true;
        try
        {
            var ttl = double.IsNaN(LocalGrantMinutesBox.Value)
                ? Host.Settings.LocalGrantMinutes
                : (int)LocalGrantMinutesBox.Value;
            Host.Settings.LocalGrantMinutes = ttl;
            service!.TtlMinutes = ttl;
            Host.SaveSettings();
            await service.EnableAutoSignAsync(confirmed: true, ttl, CancellationToken.None);
            ShowMessage(InfoBarSeverity.Success, L.T("已启用自动签发", "Auto-sign enabled"),
                L.T("Windows Hello 已再认证。锁屏、退出、重启、撤销、解锁或恢复后会清除或要求重新认证。",
                    "Windows Hello re-authenticated. Lock, exit, restart, revocation, unlock or resume will clear grants or require re-authentication."));
        }
        catch (Exception ex)
        {
            Log.Warn("Enabling LocalGrant auto-sign failed: " + ex.Message);
            RevertLocalGrantToggle(false);
            ShowMessage(InfoBarSeverity.Error, L.T("无法启用自动签发", "Could not enable auto-sign"), ex.Message);
        }
        finally
        {
            _localGrantToggleBusy = false;
            Refresh();
        }
    }

    private void RevertLocalGrantToggle(bool isOn)
    {
        _loading = true;
        LocalGrantAutoSignSwitch.IsOn = isOn;
        _loading = false;
    }

    private async void OnLocalGrantReauth(object sender, RoutedEventArgs e)
    {
        var service = Host.LocalGrants;
        if (service == null)
        {
            return;
        }
        try
        {
            await service.ReauthenticateAsync(LocalGrantReauthPurposes.Manual, CancellationToken.None);
            ShowMessage(InfoBarSeverity.Success, L.T("已重新认证", "Re-authenticated"),
                L.T("自动签发已恢复，直到下一次锁屏、退出、撤销、解锁或恢复。",
                    "Auto-sign is available again until the next lock, exit, revocation, unlock or resume."));
        }
        catch (Exception ex)
        {
            ShowMessage(InfoBarSeverity.Error, L.T("再认证失败", "Re-authentication failed"), ex.Message);
        }
        Refresh();
    }

    private async void OnClearLocalGrants(object sender, RoutedEventArgs e)
    {
        var service = Host.LocalGrants;
        if (service == null)
        {
            return;
        }
        if (!await Dialogs.ConfirmAsync(XamlRoot,
                L.T("清除本地授权？", "Clear local grants?"),
                L.T("所有 LocalGrant 将立即删除，自动签发需要重新进行 Windows Hello 再认证。",
                    "All LocalGrants are removed immediately and auto-sign requires Windows Hello re-authentication."),
                L.T("清除", "Clear")))
        {
            return;
        }
        service.RevokeAllGrants();
        ShowMessage(InfoBarSeverity.Success, L.T("已清除本地授权", "Local grants cleared"),
            L.T("自动签发已暂停，请重新认证以继续。", "Auto-sign is paused; re-authenticate to continue."));
        Refresh();
    }

    private void OnModeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || ModeBox.SelectedIndex < 0)
        {
            return;
        }
        var mode = ModeBox.SelectedIndex == 1 ? AppMode.CA : AppMode.Bitwarden;
        CaPanel.Visibility = mode == AppMode.CA ? Visibility.Visible : Visibility.Collapsed;
        if (Host.Settings.Mode == mode)
        {
            return;
        }
        Host.Settings.Mode = mode;
        Host.SaveSettings();
        ShowMessage(InfoBarSeverity.Informational, L.T("已保存运行模式", "Run mode saved"),
            L.T("重启 bwssh 后生效。", "Restart bwssh to apply it."));
        Refresh();
    }

    private void OnSaveCaPath(object sender, RoutedEventArgs e)
    {
        Host.Settings.CaManifestPath = CaManifestBox.Text.Trim();
        Save();
        ShowMessage(InfoBarSeverity.Success, L.T("已保存", "Saved"),
            L.T("如果填写或修改了路径，请重启 bwssh 后让 CA 模式重新加载。",
                "If you entered or changed the path, restart bwssh so CA mode reloads it."));
        Refresh();
    }

    private async void OnEnrollCa(object sender, RoutedEventArgs e)
    {
        Host.Settings.CaManifestPath = CaManifestBox.Text.Trim();
        Save();
        if (Host.Settings.CaManifestPath.Length == 0)
        {
            ShowMessage(InfoBarSeverity.Error, L.T("缺少 manifest 路径", "Manifest path required"),
                L.T("请填写 MDM manifest 的完整路径。", "Enter the full path of the MDM manifest."));
            return;
        }
        if (Host.Ca is { EnrollmentRequired: false } &&
            !await Dialogs.ConfirmAsync(XamlRoot,
                L.T("重新注册设备？", "Re-enroll this device?"),
                L.T("重新注册会替换当前设备身份，并消耗一个新的注册令牌。",
                    "Re-enrolling replaces the current device identity and consumes a new one-time token."),
                L.T("重新注册", "Re-enroll")))
        {
            return;
        }
        EnrollBusy.IsActive = true;
        EnrollButton.IsEnabled = false;
        try
        {
            var identity = await Host.EnrollCaAsync(CancellationToken.None);
            var suffix = Host.Backend == CredentialBackend.Ca
                ? ""
                : L.T("。重启 bwssh 后生效。", ". Restart bwssh to apply it.");
            ShowMessage(InfoBarSeverity.Success, L.T("注册成功", "Enrolled"),
                L.T($"设备 UUID：{identity.DeviceUuid}", $"Device UUID: {identity.DeviceUuid}") + suffix);
        }
        catch (Exception ex)
        {
            Log.Warn("CA enrollment failed: " + ex.Message);
            ShowMessage(InfoBarSeverity.Error, L.T("注册失败", "Enrollment failed"), ex.Message);
        }
        finally
        {
            EnrollBusy.IsActive = false;
            EnrollButton.IsEnabled = true;
            Refresh();
        }
    }

    private void Save()
    {
        if (!_loading)
        {
            Host.SaveSettings();
        }
    }

    private void OnPromptModeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || PromptModeBox.SelectedIndex < 0)
        {
            return;
        }
        Host.Settings.PromptMode = (PromptMode)PromptModeBox.SelectedIndex;
        Save();
    }

    private void OnApprovalUiChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || ApprovalUiBox.SelectedIndex < 0)
        {
            return;
        }
        Host.Settings.ApprovalUi = (ApprovalUi)ApprovalUiBox.SelectedIndex;
        Save();
    }

    private void OnNumberChanged(NumberBox sender, NumberBoxValueChangedEventArgs args)
    {
        if (_loading || double.IsNaN(args.NewValue))
        {
            return;
        }
        var s = Host.Settings;
        var value = (int)args.NewValue;
        if (sender == GrantBox)
        {
            s.GrantMinutes = value;
        }
        else if (sender == TimeoutBox)
        {
            s.ApprovalTimeoutSeconds = value;
        }
        else if (sender == LocalGrantMinutesBox)
        {
            s.LocalGrantMinutes = Math.Clamp(value, 1, 1440);
            if (Host.LocalGrants != null)
            {
                Host.LocalGrants.TtlMinutes = s.LocalGrantMinutes;
            }
        }
        else if (sender == IdleBox)
        {
            s.LockAfterIdleMinutes = value;
        }
        else if (sender == SyncBox)
        {
            s.SyncIntervalMinutes = value;
        }
        Save();
    }

    private void OnToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
        {
            return;
        }
        Host.Settings.LockOnSystemLock = LockOnSystemLockSwitch.IsOn;
        Host.Settings.LockOnSleep = LockOnSleepSwitch.IsOn;
        Save();
    }

    private void OnAutoStartToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
        {
            return;
        }
        try
        {
            AutoStart.Set(AutoStartSwitch.IsOn);
        }
        catch (Exception ex)
        {
            ShowMessage(InfoBarSeverity.Error, L.T("无法修改开机启动", "Could not change startup setting"), ex.Message);
        }
    }

    private async void OnHelloToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
        {
            return;
        }
        var session = Host.Session;
        if (HelloSwitch.IsOn && !session.Hello.IsEnrolled)
        {
            using var userKey = session.CopyUserKey();
            if (userKey == null)
            {
                Refresh();
                return;
            }
            try
            {
                await session.Hello.EnrollAsync(userKey);
                ShowMessage(InfoBarSeverity.Success, L.T("已启用 Windows Hello", "Windows Hello enabled"), L.T("之后可以用 Windows Hello 解锁，锁定状态下的签名请求也可以直接在通知里用 Windows Hello 批准。", "You can now unlock with Windows Hello, and approve requests from the notification while locked."));
            }
            catch (Exception ex)
            {
                ShowMessage(InfoBarSeverity.Error, L.T("启用失败", "Could not enable"), ex.Message);
            }
        }
        else if (!HelloSwitch.IsOn && session.Hello.IsEnrolled)
        {
            await session.Hello.DisableAsync();
        }
        Refresh();
    }

    private async void OnPinToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
        {
            return;
        }
        var session = Host.Session;
        if (PinSwitch.IsOn && !session.Pin.IsEnabled)
        {
            await SetPinAsync();
        }
        else if (!PinSwitch.IsOn && session.Pin.IsEnabled)
        {
            session.Pin.Disable();
        }
        Refresh();
    }

    private void OnRequirePrimaryUnlockToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
        {
            return;
        }
        var session = Host.Session;
        if (session.State != VaultState.Unlocked || !session.Pin.IsAvailable)
        {
            Refresh();
            return;
        }
        try
        {
            session.Pin.SetPersistent(!RequirePrimaryUnlockSwitch.IsOn);
        }
        catch (Exception ex)
        {
            Log.Error("Changing PIN restart setting failed", ex);
            ShowMessage(InfoBarSeverity.Error, L.T("修改 PIN 设置失败", "Could not change PIN setting"), ex.Message);
        }
        Refresh();
    }

    private async Task SetPinAsync()
    {
        var pin = new PasswordBox { Header = L.T("PIN（至少 4 位）", "PIN (at least 4 characters)") };
        var confirm = new PasswordBox { Header = L.T("再次输入 PIN", "Confirm PIN") };
        var requireMaster = new CheckBox { Content = L.T("重启程序后需要先用主密码或 Windows Hello 解锁", "After restarting, require the master password or Windows Hello first"), IsChecked = true };
        var error = new TextBlock { Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.IndianRed), TextWrapping = TextWrapping.Wrap };
        var panel = new StackPanel { Spacing = 10, Children = { pin, confirm, requireMaster, error } };
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = L.T("设置 PIN", "Set PIN"),
            Content = panel,
            PrimaryButtonText = L.T("保存", "Save"),
            CloseButtonText = L.T("取消", "Cancel"),
            DefaultButton = ContentDialogButton.Primary,
        };
        dialog.PrimaryButtonClick += (_, args) =>
        {
            if (pin.Password.Length < 4)
            {
                error.Text = L.T("PIN 至少需要 4 位。", "The PIN needs at least 4 characters.");
                args.Cancel = true;
            }
            else if (pin.Password != confirm.Password)
            {
                error.Text = L.T("两次输入的 PIN 不一致。", "The PINs do not match.");
                args.Cancel = true;
            }
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }
        using var userKey = Host.Session.CopyUserKey();
        if (userKey == null)
        {
            ShowMessage(InfoBarSeverity.Warning, L.T("请先解锁", "Unlock first"), L.T("设置 PIN 需要先解锁密码库。", "Unlock the vault to set a PIN."));
            return;
        }
        try
        {
            await Host.Session.Pin.EnableAsync(pin.Password, persistent: requireMaster.IsChecked != true, userKey);
            ShowMessage(InfoBarSeverity.Success, L.T("已设置 PIN", "PIN set"), "");
        }
        catch (Exception ex)
        {
            Log.Error("Setting PIN failed", ex);
            ShowMessage(InfoBarSeverity.Error, L.T("设置 PIN 失败", "Could not set PIN"), ex.Message);
        }
    }

    private async void OnApplyPipe(object sender, RoutedEventArgs e)
    {
        var name = PipeNameBox.Text.Trim();
        if (name.Length == 0 || name.Contains('\\') || name.Contains('/'))
        {
            ShowMessage(InfoBarSeverity.Error, L.T("管道名称无效", "Invalid pipe name"), L.T("只填写名称部分，例如 openssh-ssh-agent。", "Enter only the name, e.g. openssh-ssh-agent."));
            return;
        }
        await Host.ApplyPipeNameAsync(name);
        ShowMessage(InfoBarSeverity.Success, L.T("已应用", "Applied"), L.T($"现在监听 \\\\.\\pipe\\{name}", $"Now listening on \\\\.\\pipe\\{name}"));
    }

    private async void OnLogout(object sender, RoutedEventArgs e)
    {
        if (await Dialogs.ConfirmAsync(XamlRoot, L.T("退出登录？", "Sign out?"), L.T("将删除本地缓存的密码库数据、PIN 和 Windows Hello 设置。", "This deletes the local vault cache, PIN and Windows Hello settings."), L.T("退出登录", "Sign out")))
        {
            Host.Session.Logout();
        }
    }

    private void OnExit(object sender, RoutedEventArgs e) => Host.Exit();

    private void ShowMessage(InfoBarSeverity severity, string title, string message)
    {
        MessageBar.Severity = severity;
        MessageBar.Title = title;
        MessageBar.Message = message;
        MessageBar.IsOpen = true;
    }
}
