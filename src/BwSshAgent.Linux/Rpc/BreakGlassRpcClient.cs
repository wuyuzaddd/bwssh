using BwSshAgent.Linux.Models;

namespace BwSshAgent.Linux.Rpc;

/// <summary>
/// Typed wrapper for the T136 daemon BreakGlass JSON-RPC methods. Every method
/// only talks to the per-OS-user daemon socket; the GUI never contacts the CA or
/// reads/writes BreakGlass key/cache files directly.
/// </summary>
public sealed class BreakGlassRpcClient
{
    public const string StatusMethod = "breakglass.status";
    public const string RequestMethod = "breakglass.request";
    public const string RenewMethod = "breakglass.renew";
    public const string ReauthMethod = "breakglass.reauth";
    public const string ActivateMethod = "breakglass.activate";
    public const string ActivationResultMethod = "breakglass.activation_result";
    public const string ClearMethod = "breakglass.clear";

    private readonly IDaemonRpcClient _client;

    public BreakGlassRpcClient(IDaemonRpcClient client)
    {
        _client = client;
    }

    public Task<BreakGlassStatusResult> StatusAsync(CancellationToken cancellationToken = default) =>
        _client.CallAsync<BreakGlassStatusResult>(StatusMethod, new BreakGlassStatusParams(), cancellationToken);

    public Task<BreakGlassStatusResult> RequestAsync(
        BreakGlassRequestParams parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        return _client.CallAsync<BreakGlassStatusResult>(RequestMethod, parameters, cancellationToken);
    }

    public Task<BreakGlassStatusResult> RenewAsync(
        bool confirmed,
        CancellationToken cancellationToken = default) =>
        _client.CallAsync<BreakGlassStatusResult>(
            RenewMethod,
            new BreakGlassRenewParams { Confirmed = confirmed },
            cancellationToken);

    public Task<BreakGlassStatusResult> ReauthAsync(CancellationToken cancellationToken = default) =>
        _client.CallAsync<BreakGlassStatusResult>(ReauthMethod, new BreakGlassReauthParams(), cancellationToken);

    public Task<BreakGlassActivationResult> ActivateAsync(
        string reason,
        bool confirmed,
        CancellationToken cancellationToken = default) =>
        _client.CallAsync<BreakGlassActivationResult>(
            ActivateMethod,
            new BreakGlassActivateParams { Reason = reason, Confirmed = confirmed },
            cancellationToken);

    public Task<BreakGlassActivationResult> ActivationResultAsync(
        string activationId,
        CancellationToken cancellationToken = default) =>
        _client.CallAsync<BreakGlassActivationResult>(
            ActivationResultMethod,
            new BreakGlassActivationResultParams { ActivationId = activationId },
            cancellationToken);

    public Task<BreakGlassStatusResult> ClearAsync(CancellationToken cancellationToken = default) =>
        _client.CallAsync<BreakGlassStatusResult>(ClearMethod, new BreakGlassClearParams(), cancellationToken);
}
