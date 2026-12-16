using BwSshAgent.Linux.Models;

namespace BwSshAgent.Linux.Services;

public sealed record PasswordPromptResult(bool Cancelled, string? Secret);

/// <summary>
/// Prompts the OS user for one PAM challenge response. Implementations must
/// disable echo when <see cref="AuthChallenge.Echo"/> is false and must never
/// log, persist or queue the response.
/// </summary>
public interface IPasswordPrompt
{
    Task<PasswordPromptResult> PromptAsync(AuthChallenge challenge, CancellationToken cancellationToken = default);
}

/// <summary>Fail-closed prompt used when no interactive dialog is available.</summary>
public sealed class CancellingPasswordPrompt : IPasswordPrompt
{
    public Task<PasswordPromptResult> PromptAsync(AuthChallenge challenge, CancellationToken cancellationToken = default) =>
        Task.FromResult(new PasswordPromptResult(true, null));
}
