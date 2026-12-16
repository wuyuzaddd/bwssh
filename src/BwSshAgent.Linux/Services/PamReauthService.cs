using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;

namespace BwSshAgent.Linux.Services;

public enum PamReauthOutcomeKind
{
    Success,
    Cancelled,
    Failed,
}

public sealed record PamReauthOutcome(
    PamReauthOutcomeKind Kind,
    string Message,
    string? Hint = null,
    string? AuthMethod = null,
    DateTimeOffset? AuthenticatedAt = null)
{
    public bool IsSuccess => Kind == PamReauthOutcomeKind.Success;
    public bool IsCancelled => Kind == PamReauthOutcomeKind.Cancelled;
}

/// <summary>
/// Drives the daemon auth.start/auth.respond/auth.cancel JSON-RPC state machine
/// for an interactive PAM PASSWORD re-authentication. The PAM response is sent
/// straight to the daemon socket and is never stored, logged or returned.
/// </summary>
public sealed class PamReauthService
{
    public const int MaxChallenges = 8;

    private readonly IDaemonRpcClient _client;
    private readonly IUiDispatcher _ui;

    public PamReauthService(IDaemonRpcClient client, IUiDispatcher? uiDispatcher = null)
    {
        _client = client;
        _ui = uiDispatcher ?? InlineUiDispatcher.Instance;
    }

    public async Task<PamReauthOutcome> ReauthenticateAsync(
        IPasswordPrompt prompt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prompt);

        AuthResult result;
        try
        {
            result = await _client.CallAsync<AuthResult>("auth.start", null, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (DaemonRpcException ex)
        {
            return FromRpcFailure(ex);
        }
        catch (OperationCanceledException)
        {
            return new PamReauthOutcome(PamReauthOutcomeKind.Cancelled, "PAM re-authentication was cancelled.");
        }

        for (var step = 0; step <= MaxChallenges; step++)
        {
            if (result.Authenticated || string.Equals(result.Status, "SUCCESS", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(result.AuthMethod) &&
                    !string.Equals(result.AuthMethod, "PASSWORD", StringComparison.OrdinalIgnoreCase))
                {
                    return new PamReauthOutcome(
                        PamReauthOutcomeKind.Failed,
                        $"PAM re-authentication returned unsupported auth method '{result.AuthMethod}'; PASSWORD is required.");
                }
                return new PamReauthOutcome(
                    PamReauthOutcomeKind.Success,
                    "PAM re-authentication succeeded.",
                    AuthMethod: string.IsNullOrWhiteSpace(result.AuthMethod) ? "PASSWORD" : result.AuthMethod);
            }

            if (!string.Equals(result.Status, "CHALLENGE", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrWhiteSpace(result.AuthId) ||
                result.Challenge is null)
            {
                if (!string.IsNullOrWhiteSpace(result.AuthId))
                {
                    await TryCancelAsync(result.AuthId!).ConfigureAwait(false);
                }
                return new PamReauthOutcome(
                    PamReauthOutcomeKind.Failed,
                    "PAM re-authentication returned an unexpected response state.");
            }

            if (step == MaxChallenges)
            {
                await TryCancelAsync(result.AuthId!).ConfigureAwait(false);
                return new PamReauthOutcome(
                    PamReauthOutcomeKind.Failed,
                    "PAM re-authentication exceeded the maximum number of challenge prompts.");
            }

            PasswordPromptResult response;
            try
            {
                var promptTask = await _ui
                    .InvokeAsync(() => prompt.PromptAsync(result.Challenge, cancellationToken))
                    .ConfigureAwait(false);
                response = await promptTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await TryCancelAsync(result.AuthId!).ConfigureAwait(false);
                return new PamReauthOutcome(PamReauthOutcomeKind.Cancelled, "PAM re-authentication was cancelled.");
            }

            if (response.Cancelled)
            {
                await TryCancelAsync(result.AuthId!).ConfigureAwait(false);
                return new PamReauthOutcome(PamReauthOutcomeKind.Cancelled, "PAM re-authentication was cancelled.");
            }

            // The secret stays in this local scope only. It is sent directly to
            // the same-OS-user daemon socket and never persisted or logged.
            var secret = response.Secret ?? "";
            try
            {
                result = await _client.CallAsync<AuthResult>(
                        "auth.respond",
                        new AuthRespondParams { AuthId = result.AuthId, Response = secret },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (DaemonRpcException ex)
            {
                return FromRpcFailure(ex);
            }
            catch (OperationCanceledException)
            {
                await TryCancelAsync(result.AuthId!).ConfigureAwait(false);
                return new PamReauthOutcome(PamReauthOutcomeKind.Cancelled, "PAM re-authentication was cancelled.");
            }
            finally
            {
                secret = "";
            }
        }

        return new PamReauthOutcome(PamReauthOutcomeKind.Failed, "PAM re-authentication did not complete.");
    }

    private async Task TryCancelAsync(string authId)
    {
        try
        {
            await _client.CallAsync<AuthResult>(
                    "auth.cancel",
                    new AuthCancelParams { AuthId = authId },
                    CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup; the daemon also expires pending challenges.
        }
    }

    public static PamReauthOutcome FromRpcFailure(DaemonRpcException ex)
    {
        var description = RpcErrorMapper.DescribePam(ex);
        var kind = description.Cancelled ? PamReauthOutcomeKind.Cancelled : PamReauthOutcomeKind.Failed;
        return new PamReauthOutcome(kind, description.Message, description.Hint);
    }

}
