namespace BwSshAgent.Core.Ca;

/// <summary>
/// Testable host-lifecycle wiring for BreakGlass: session lock/suspend/unlock/resume/logout,
/// device revocation/enrollment reset and the periodic auto-renewal timer all route through here so
/// AppHost keeps one auditable call path that Core tests can cover headlessly.
/// </summary>
public sealed class BreakGlassHostCoordinator
{
    public BreakGlassHostCoordinator(IBreakGlassService service)
    {
        Service = service ?? throw new ArgumentNullException(nameof(service));
    }

    public IBreakGlassService Service { get; }

    public void OnSessionLocked() => Service.OnLocked();

    public void OnSessionSuspended() => Service.OnSuspended();

    public void OnSessionUnlocked() => Service.OnUnlocked();

    public void OnSessionResumed() => Service.OnResumed();

    public void OnLoggedOut() => Service.OnLoggedOut();

    public Task<BreakGlassStatus> OnDeviceRevokedAsync(CancellationToken ct = default) =>
        Service.OnDeviceRevokedAsync(ct);

    /// <summary>Enrollment replaces the device identity; the local BreakGlass cache is cleared.</summary>
    public Task<BreakGlassStatus> OnEnrollmentCompletedAsync(CancellationToken ct = default) =>
        Service.OnDeviceRevokedAsync(ct);

    public Task<BreakGlassRenewalResult> RenewIfDueAsync(CancellationToken ct = default) =>
        Service.RenewIfDueAsync(ct);
}
