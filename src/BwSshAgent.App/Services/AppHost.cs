using System.Runtime.InteropServices;
using System.Diagnostics;
using BwSshAgent.Core.Updates;
using BwSshAgent.Core;
using BwSshAgent.Core.Approval;
using BwSshAgent.Core.Audit;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Credentials;
using BwSshAgent.Core.Native;
using BwSshAgent.Core.Security;
using BwSshAgent.Core.Settings;
using BwSshAgent.Core.Ssh;
using BwSshAgent.Core.Storage;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace BwSshAgent.App.Services;

/// <summary>Owns all long-lived services. Lives on the UI thread; the window is created on demand.</summary>
public sealed class AppHost
{
    private readonly InstanceControlPipe _controlPipe;
    private MainWindow? _mainWindow;
    private Timer? _periodicTimer;
    private CredentialBackend _backend;
    private string? _modeError;
    private CaRuntime? _caRuntime;
    private CaCredentialProvider? _caProvider;
    private CaApprovalService? _approvals;
    private LocalGrantService? _localGrants;
    private BreakGlassService? _breakGlass;
    private BreakGlassHostCoordinator? _breakGlassHost;
    private CaDeviceLifecycleService? _deviceLifecycle;
    private DateTimeOffset _lastSyncAttempt = DateTimeOffset.MinValue;
    private bool _exiting;

    private AppHost(DispatcherQueue dispatcher)
    {
        Dispatcher = dispatcher;
        Desktop = SessionDesktop.Current();
        Settings = AppSettings.Load();
        Session = new VaultSession();
        Accounts = new AccountManager(Session);
        Audit = new AuditLog();

        var selection = CredentialBackendSelection.Resolve(Settings);
        _backend = selection.Backend;
        _modeError = selection.Error;
        Credentials = CreateCredentials();

        Agent = new AgentService(Credentials, () => Settings, Audit);
        Pipe = new AgentPipeServer(Agent, Settings.PipeName);
        OnDemand = new OnDemandLaunch();
        Toasts = new ToastPresenter(this);
        Tray = new TrayIcon(this);
        _controlPipe = new InstanceControlPipe(HandleControlRequest);

        if (!Settings.ModeValid)
        {
            Log.Error($"Unknown credential mode '{Settings.ModeRaw}'; signing is disabled.");
        }
        else if (_modeError != null)
        {
            Log.Error("CA mode is misconfigured; signing is disabled: " + _modeError);
        }
    }

    /// <summary>Builds the configured backend, or the fail-closed backend with a UI-visible reason.</summary>
    private ICredentialProvider CreateCredentials()
    {
        if (_backend == CredentialBackend.Bitwarden)
        {
            return new BitwardenCredentialProvider(Session);
        }
        if (_backend != CredentialBackend.Ca)
        {
            return DisabledCredentialProvider.Instance;
        }
        try
        {
            _caRuntime = CaRuntime.Load(Settings.CaManifestPath, Path.Combine(AppPaths.Root, "ca"));
            _localGrants?.Dispose();
            var grantStore = new LocalGrantStore(Path.Combine(AppPaths.Root, "ca"));
            _localGrants = new LocalGrantService(
                grantStore,
                () => _caRuntime?.Store.LoadIdentity(),
                new WindowsHelloApprovalGate())
            {
                TtlMinutes = Settings.LocalGrantMinutes,
            };
            _caProvider = _caRuntime.CreateProvider(
                Log.Warn,
                clientVersion: AppVersion,
                localGrants: _localGrants);
            _approvals = _caRuntime.CreateApprovalService(
                _caRuntime.CreateApproverTokenProvider(),
                new WindowsHelloApprovalGate(),
                Log.Warn);
            var breakGlassStore = new BreakGlassStore(Path.Combine(AppPaths.Root, "ca"));
            _breakGlass = new BreakGlassService(
                breakGlassStore,
                () => _caRuntime?.Store.LoadIdentity(),
                _caRuntime.Manifest.Profile,
                _caRuntime.Targets,
                CaClients.CreateDeviceFactory(_caRuntime.ClientOptions(Log.Warn)),
                new WindowsHelloApprovalGate(),
                _caProvider,
                _caProvider.RecordAuditEvent,
                (timeout, ct) => _caProvider!.FlushAuditAsync(timeout, ct),
                diagnostics: Log.Warn);
            _breakGlassHost = new BreakGlassHostCoordinator(_breakGlass);
            _deviceLifecycle = _caRuntime.CreateDeviceLifecycleService(
                Log.Warn, localGrants: _localGrants, breakGlass: _breakGlass);
            return _caProvider;
        }
        catch (Exception ex)
        {
            Log.Error("Loading the CA configuration failed", ex);
            _modeError = L.T("CA 配置无效：", "Invalid CA configuration: ") + ex.Message;
            _backend = CredentialBackend.Disabled;
            _caRuntime?.Dispose();
            _localGrants?.Dispose();
            _caRuntime = null;
            _caProvider = null;
            _approvals = null;
            _localGrants = null;
            _breakGlass?.Dispose();
            _breakGlass = null;
            _breakGlassHost = null;
            _deviceLifecycle = null;
            return DisabledCredentialProvider.Instance;
        }
    }

    private static string AppVersion =>
        typeof(AppHost).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    public static AppHost? Current { get; private set; }

    public DispatcherQueue Dispatcher { get; }
    public string Desktop { get; }
    public AppSettings Settings { get; }
    public VaultSession Session { get; }

    /// <summary>Credential backend AgentService signs with; fail-closed when the mode is invalid.</summary>
    public ICredentialProvider Credentials { get; }

    /// <summary>Backend selected at startup. A mode change takes effect after a restart.</summary>
    public CredentialBackend Backend => _backend;

    public bool IsCaMode => _backend == CredentialBackend.Ca;

    /// <summary>Non-null when the configured mode is unknown or its CA configuration is invalid.</summary>
    public string? ModeError => _modeError;

    public CaRuntime? CaConfig => _caRuntime;

    public CaCredentialProvider? Ca => _caProvider;

    /// <summary>CA approval inbox service; non-null only when CA mode loaded successfully.</summary>
    public CaApprovalService? Approvals => _approvals;

    /// <summary>LocalGrant/auto-sign lifecycle service; non-null only when CA mode loaded successfully.</summary>
    public LocalGrantService? LocalGrants => _localGrants;

    /// <summary>BreakGlass emergency cache/activation service; non-null only when CA mode loaded successfully.</summary>
    public BreakGlassService? BreakGlass => _breakGlass;

    /// <summary>Read-only device lifecycle status/event service; non-null only when CA mode loaded successfully.</summary>
    public CaDeviceLifecycleService? DeviceLifecycle => _deviceLifecycle;

    public AccountManager Accounts { get; }
    public AuditLog Audit { get; }
    public AgentService Agent { get; }
    public AgentPipeServer Pipe { get; }
    public OnDemandLaunch OnDemand { get; }
    public ToastPresenter Toasts { get; }
    public TrayIcon Tray { get; }
    public ReleaseUpdate? AvailableUpdate { get; private set; }

    /// <summary>Raised on the UI thread whenever anything shown in the UI may have changed.</summary>
    public event Action? StateChanged;

    public static void Start(bool background, bool launchedByToast = false, (string? Action, string Id)? initialToast = null)
    {
        var host = new AppHost(DispatcherQueue.GetForCurrentThread());
        host.Initialize(background, launchedByToast, initialToast);
        Current = host;
        Program.DrainPendingActivations(host);
    }

    private void Initialize(bool background, bool launchedByToast, (string? Action, string Id)? initialToast)
    {
        Log.Info($"Starting bwssh (background={background}, toast={launchedByToast}, desktop={Desktop})");
        if (!SessionDesktop.IsInteractiveDefault(Desktop))
        {
            Log.Warn($"Running on non-default desktop '{Desktop}'; windows and tray icon will not be visible on {SessionDesktop.InteractiveDefault}.");
        }
        Session.Initialize();
        Audit.Cleanup();
        Agent.Presenter = Toasts;
        Toasts.Register();
        Tray.Create();
        _controlPipe.Start();

        Session.Changed += RaiseStateChanged;
        Session.Unlocked += OnUnlocked;
        Session.Pin.Changed += RaiseStateChanged;
        Session.Hello.Changed += RaiseStateChanged;
        Credentials.Unlocked += OnCredentialsUnlocked;
        Credentials.LockedOrLoggedOut += OnCredentialsLocked;
        _localGrants?.Changed += RaiseStateChanged;
        _breakGlass?.Changed += RaiseStateChanged;
        if (_caProvider != null)
        {
            _caProvider.StatusChanged += RaiseStateChanged;
        }
        Accounts.SyncStateChanged += RaiseStateChanged;
        Agent.GrantsChanged += RaiseStateChanged;
        Pipe.StateChanged += RaiseStateChanged;
        Tray.SessionLocked += () =>
        {
            _localGrants?.OnLocked();
            _breakGlassHost?.OnSessionLocked();
            LockIf(Settings.LockOnSystemLock, L.T("系统锁屏", "system lock"));
        };
        Tray.SessionUnlocked += () =>
        {
            _localGrants?.OnUnlocked();
            _breakGlassHost?.OnSessionUnlocked();
            RaiseStateChanged();
        };
        Tray.Suspending += () =>
        {
            _localGrants?.OnSuspended();
            _breakGlassHost?.OnSessionSuspended();
            LockIf(Settings.LockOnSleep, L.T("系统睡眠", "system sleep"));
        };
        Tray.Resuming += () =>
        {
            _localGrants?.OnResumed();
            _breakGlassHost?.OnSessionResumed();
            RaiseStateChanged();
        };

        if (_backend == CredentialBackend.Disabled)
        {
            Log.Warn("Signing backend is disabled; the SSH agent pipe will not start.");
        }
        else
        {
            Pipe.Start();
        }
        try
        {
            AutoStart.RefreshPath();
        }
        catch (Exception ex)
        {
            Log.Error("Auto start refresh failed", ex);
        }
        try
        {
            OnDemand.RefreshPath(Environment.ProcessPath!);
        }
        catch (Exception ex)
        {
            Log.Error("Start on demand refresh failed", ex);
        }

        _ = CheckForUpdatesAsync();
        _periodicTimer = new Timer(_ => Dispatcher.TryEnqueue(OnTimer), null, TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(30));
        if (_backend == CredentialBackend.Bitwarden && Session.State != VaultState.LoggedOut)
        {
            _ = SyncNowAsync();
        }

        if (initialToast is { } toast)
        {
            Toasts.HandleAction(toast.Action, toast.Id);
            if (background)
            {
                _ = TrimMemoryLaterAsync();
            }
        }
        else if (launchedByToast)
        {
            _ = HandleColdStartToastAsync();
            _ = TrimMemoryLaterAsync();
        }
        else if (background)
        {
            _ = TrimMemoryLaterAsync();
        }
        else
        {
            ShowMainWindow();
        }
    }

    private async Task HandleColdStartToastAsync()
    {
        if (!Toasts.IsRegistered)
        {
            ShowMainWindow();
            return;
        }
        var captured = await Task.Run(() => Program.TryReadToastActivatedArgs(() => Toasts.HasReceivedInvocation));
        if (_exiting || Toasts.HasReceivedInvocation)
        {
            return;
        }
        if (captured is { } toast)
        {
            Toasts.HandleAction(toast.Action, toast.Id);
        }
        else
        {
            Dispatcher.TryEnqueue(ShowMainWindow);
        }
    }

    private async Task CheckForUpdatesAsync()
    {
        try
        {
            var update = await ReleaseChecker.CheckAsync(AppVersion);
            if (update == null) { return; }
            Dispatcher.TryEnqueue(() =>
            {
                if (_exiting) { return; }
                AvailableUpdate = update;
                RaiseStateChanged();
                Toasts.ShowUpdate(update);
            });
        }
        catch (Exception ex) { Log.Error("Update check failed", ex); }
    }

    public void OpenUpdateRelease()
    {
        try { Process.Start(new ProcessStartInfo((AvailableUpdate?.Url ?? ReleaseUpdate.LatestUrl).AbsoluteUri) { UseShellExecute = true }); }
        catch (Exception ex) { Log.Error("Opening release page failed", ex); }
    }

    public void OnRedirectedActivation(string? action = null, string? id = null)
    {
        if (action != null)
        {
            Toasts.HandleAction(action, id);
            return;
        }
        Dispatcher.TryEnqueue(ShowMainWindow);
    }

    private ControlResponse HandleControlRequest(ControlRequest request)
    {
        var pid = Environment.ProcessId;
        var isHidden = !SessionDesktop.IsInteractiveDefault(Desktop);
        var callerIsDefault = SessionDesktop.IsInteractiveDefault(request.CallerDesktop);

        if (string.Equals(request.Command, "show", StringComparison.OrdinalIgnoreCase))
        {
            if (isHidden && callerIsDefault)
            {
                Log.Warn($"Yielding hidden-desktop instance ({Desktop}) to {request.CallerDesktop}");
                Dispatcher.TryEnqueue(Exit);
                return new ControlResponse { Ok = true, Desktop = Desktop, Pid = pid, Yielding = true };
            }
            Dispatcher.TryEnqueue(ShowMainWindow);
            return new ControlResponse { Ok = true, Desktop = Desktop, Pid = pid };
        }

        if (string.Equals(request.Command, "toast", StringComparison.OrdinalIgnoreCase))
        {
            if (isHidden && callerIsDefault && Agent.Pending.Count == 0 &&
                request.Action is null or "" or "open" or "start" or "start-unlock")
            {
                Log.Warn($"Yielding idle hidden-desktop instance ({Desktop}) for toast action '{request.Action}' on {request.CallerDesktop}");
                Dispatcher.TryEnqueue(Exit);
                return new ControlResponse { Ok = true, Desktop = Desktop, Pid = pid, Yielding = true };
            }
            Toasts.HandleAction(request.Action, request.Id);
            return new ControlResponse { Ok = true, Desktop = Desktop, Pid = pid };
        }

        return new ControlResponse { Ok = false, Desktop = Desktop, Pid = pid };
    }

    public void ShowMainWindow()
    {
        if (_exiting)
        {
            return;
        }
        if (_mainWindow == null)
        {
            _mainWindow = new MainWindow(this);
            _mainWindow.Closed += (_, _) =>
            {
                _mainWindow = null;
                _ = TrimMemoryLaterAsync();
            };
        }
        _mainWindow.BringToFront();
    }

    public void SaveSettings()
    {
        try
        {
            if (_localGrants != null)
            {
                _localGrants.TtlMinutes = Settings.LocalGrantMinutes;
            }
            Settings.Save();
        }
        catch (Exception ex)
        {
            Log.Error("Saving settings failed", ex);
        }
        RaiseStateChanged();
    }

    public async Task ApplyPipeNameAsync(string pipeName)
    {
        Settings.PipeName = pipeName;
        SaveSettings();
        await Pipe.RestartAsync(Settings.PipeName);
    }

    public async Task<bool> SyncNowAsync()
    {
        _lastSyncAttempt = DateTimeOffset.Now;
        return await Accounts.SyncAsync();
    }

    public void Lock(string reason)
    {
        if (_backend == CredentialBackend.Ca)
        {
            // Locking a CA session destroys every in-memory key and certificate and clears LocalGrants;
            // auto-sign requires a fresh re-authentication after unlock.
            _localGrants?.OnLocked();
            _breakGlassHost?.OnSessionLocked();
            _caProvider?.Lock();
            RaiseStateChanged();
            return;
        }
        Session.Lock(reason);
    }

    /// <summary>Re-enables CA signing after a manual, idle or system lock. No-op outside CA mode.</summary>
    public bool UnlockCa()
    {
        if (_backend != CredentialBackend.Ca || _caProvider == null)
        {
            return false;
        }
        _caProvider.Unlock();
        RaiseStateChanged();
        return _caProvider.State == CredentialState.Unlocked;
    }

    /// <summary>
    /// Runs device enrollment for the configured MDM manifest and reloads the in-memory identity.
    /// The call is network-bound, so it is moved off the UI thread.
    /// </summary>
    public async Task<CaDeviceIdentity> EnrollCaAsync(CancellationToken ct)
    {
        var path = Settings.CaManifestPath.Trim();
        if (path.Length == 0)
        {
            throw new CaConfigurationException(
                L.T("请先填写 MDM manifest 路径。", "Set the MDM manifest path first."));
        }

        var runtime = _caRuntime ?? CaRuntime.Load(path, Path.Combine(AppPaths.Root, "ca"));
        var ownsRuntime = _caRuntime == null;
        try
        {
            var identity = await Task.Run(() => runtime.EnrollAsync(ct), ct).ConfigureAwait(true);
            if (_caProvider != null && !await _caProvider.ReloadIdentityAsync().ConfigureAwait(true))
            {
                throw new CaConfigurationException(_caProvider.LastError ??
                    L.T("注册已返回，但本机无法读取新的设备身份。", "Enrollment returned, but the new device identity could not be read."));
            }
            _localGrants?.OnDeviceRevoked();
            try
            {
                if (_breakGlassHost != null)
                {
                    await _breakGlassHost.OnEnrollmentCompletedAsync(ct).ConfigureAwait(true);
                }
            }
            catch (Exception ex)
            {
                Log.Warn("Clearing BreakGlass cache after enrollment failed: " + ex.Message);
            }
            RaiseStateChanged();
            return identity;
        }
        finally
        {
            if (ownsRuntime)
            {
                runtime.Dispose();
            }
        }
    }

    private void LockIf(bool enabled, string reason)
    {
        if (enabled)
        {
            Lock(reason);
        }
    }

    private void OnUnlocked()
    {
        RaiseStateChanged();
        if (_backend != CredentialBackend.Bitwarden)
        {
            return;
        }
        if (DateTimeOffset.Now - _lastSyncAttempt > TimeSpan.FromMinutes(1))
        {
            Dispatcher.TryEnqueue(() => _ = SyncNowAsync());
        }
    }

    private void OnCredentialsUnlocked()
    {
        if (_backend == CredentialBackend.Ca)
        {
            _localGrants?.OnUnlocked();
            _breakGlassHost?.OnSessionUnlocked();
        }
        RaiseStateChanged();
    }

    private void OnCredentialsLocked()
    {
        if (_backend == CredentialBackend.Ca)
        {
            _localGrants?.OnLocked();
            _breakGlassHost?.OnSessionLocked();
        }
        RaiseStateChanged();
    }

    private void OnTimer()
    {
        if (Settings.LockAfterIdleMinutes > 0 && Credentials.State == CredentialState.Unlocked &&
            IdleTime() >= TimeSpan.FromMinutes(Settings.LockAfterIdleMinutes))
        {
            Lock(L.T($"空闲 {Settings.LockAfterIdleMinutes} 分钟", $"idle for {Settings.LockAfterIdleMinutes} min"));
        }

        _caProvider?.ExpireDue();
        if (_breakGlassHost != null)
        {
            _ = RenewBreakGlassAsync(_breakGlassHost);
        }

        if (_backend == CredentialBackend.Bitwarden && Settings.SyncIntervalMinutes > 0 &&
            Session.State != VaultState.LoggedOut && !Accounts.Syncing &&
            DateTimeOffset.Now - _lastSyncAttempt >= TimeSpan.FromMinutes(Settings.SyncIntervalMinutes))
        {
            _ = SyncNowAsync();
        }

        // Keeps grant countdowns fresh in the UI.
        if (_mainWindow != null && Agent.ActiveGrants.Count > 0)
        {
            RaiseStateChanged();
        }
    }

    private static async Task RenewBreakGlassAsync(BreakGlassHostCoordinator coordinator)
    {
        try
        {
            await coordinator.RenewIfDueAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Log.Warn("BreakGlass automatic renewal failed (" + ex.GetType().Name + ").");
        }
    }

    private void RaiseStateChanged()
    {
        if (Dispatcher.HasThreadAccess)
        {
            Tray.Update();
            StateChanged?.Invoke();
        }
        else
        {
            Dispatcher.TryEnqueue(RaiseStateChanged);
        }
    }

    public async void Exit()
    {
        if (_exiting)
        {
            return;
        }
        _exiting = true;
        Log.Info("Exiting");
        _periodicTimer?.Dispose();
        _mainWindow?.Close();
        if (_caProvider != null)
        {
            try
            {
                await _caProvider.FlushAuditAsync(TimeSpan.FromSeconds(3), CancellationToken.None);
            }
            catch (Exception)
            {
            }
        }
        Session.Lock(L.T("退出", "Exit"));
        _localGrants?.OnLoggedOut();
        _breakGlassHost?.OnLoggedOut();
        _caProvider?.Lock();
        try
        {
            await _controlPipe.StopAsync().WaitAsync(TimeSpan.FromSeconds(1));
        }
        catch (Exception)
        {
        }
        try
        {
            await Pipe.StopAsync().WaitAsync(TimeSpan.FromSeconds(3));
        }
        catch (Exception)
        {
        }
        _caProvider?.Dispose();
        _localGrants?.Dispose();
        _breakGlass?.Dispose();
        _caRuntime?.Dispose();
        Toasts.Unregister();
        Tray.Dispose();
        Application.Current.Exit();
    }

    private static async Task TrimMemoryLaterAsync()
    {
        await Task.Delay(TimeSpan.FromSeconds(5));
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        EmptyWorkingSet(GetCurrentProcess());
    }

    private static TimeSpan IdleTime()
    {
        var info = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
        if (!GetLastInputInfo(ref info))
        {
            return TimeSpan.Zero;
        }
        return TimeSpan.FromMilliseconds(unchecked((uint)Environment.TickCount - info.dwTime));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO info);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("psapi.dll")]
    private static extern bool EmptyWorkingSet(IntPtr process);
}
