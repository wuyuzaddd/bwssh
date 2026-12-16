using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using System.Text;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Native;
using Windows.Security.Credentials;

namespace BwSshAgent.Core.Security;

/// <summary>
/// Windows Hello local gate for CA approval decisions. It signs a fresh challenge bound to the request
/// revision and decision (so the prompt is tied to this decision) and discards the signature; the CA
/// assertion is separately signed by the enrolled device key. It works in CA mode without needing a
/// Bitwarden vault or hello.dat.
/// </summary>
public sealed class WindowsHelloApprovalGate : IApprovalLocalGate, ILocalGrantReauthGate, IBreakGlassReauthGate
{
    private const string CredentialName = "BwSshAgent.Approval";
    private const string LocalGrantCredentialName = "BwSshAgent.LocalGrant";

    public async Task<DateTimeOffset> AuthenticateAsync(
        string requestId,
        long expectedRevision,
        string decision,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (!await HelloProtector.IsSupportedAsync())
        {
            throw new CaApprovalGateException(
                L.T("此设备未设置 Windows Hello，无法批准。", "Windows Hello is not set up on this device."));
        }
        using var focus = new CancellationTokenSource();
        WindowFocus.FocusSecurityPromptWhile(focus.Token);
        try
        {
            var opened = await KeyCredentialManager.OpenAsync(CredentialName);
            KeyCredential credential;
            if (opened.Status == KeyCredentialStatus.Success)
            {
                credential = opened.Credential;
            }
            else if (opened.Status == KeyCredentialStatus.NotFound)
            {
                var created = await KeyCredentialManager.RequestCreateAsync(
                    CredentialName, KeyCredentialCreationOption.FailIfExists);
                if (created.Status != KeyCredentialStatus.Success)
                {
                    throw new CaApprovalGateException(StatusMessage(created.Status));
                }
                credential = created.Credential;
            }
            else
            {
                throw new CaApprovalGateException(StatusMessage(opened.Status));
            }

            var challengePayload = Encoding.UTF8.GetBytes(
                "approval\n" + requestId + "\n" + expectedRevision.ToString(
                    System.Globalization.CultureInfo.InvariantCulture) + "\n" + decision);
            var challenge = SHA256.HashData(challengePayload);
            var result = await credential.RequestSignAsync(challenge.AsBuffer());
            if (result.Status != KeyCredentialStatus.Success)
            {
                throw new CaApprovalGateException(StatusMessage(result.Status));
            }
            return DateTimeOffset.UtcNow;
        }
        catch (CaApprovalGateException)
        {
            throw;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new CaApprovalGateException(
                L.T("Windows Hello 验证失败：", "Windows Hello verification failed: ") + ex.Message, ex);
        }
        finally
        {
            await focus.CancelAsync();
        }
    }


    /// <summary>
    /// Fresh Windows Hello proof for enabling/re-authenticating LocalGrant auto-sign. The signed
    /// challenge is bound to the purpose and discarded; it does not authorize any individual issuance.
    /// </summary>
    public async Task<DateTimeOffset> ReauthenticateAsync(string purpose, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(purpose) || purpose.Length > 64)
        {
            throw new CaApprovalGateException("LocalGrant re-authentication purpose is invalid.");
        }
        if (!await HelloProtector.IsSupportedAsync())
        {
            throw new CaApprovalGateException(
                L.T("此设备未设置 Windows Hello，无法启用自动签发。",
                    "Windows Hello is not set up on this device; auto-sign cannot be enabled."));
        }
        using var focus = new CancellationTokenSource();
        WindowFocus.FocusSecurityPromptWhile(focus.Token);
        try
        {
            var opened = await KeyCredentialManager.OpenAsync(LocalGrantCredentialName);
            KeyCredential credential;
            if (opened.Status == KeyCredentialStatus.Success)
            {
                credential = opened.Credential;
            }
            else if (opened.Status == KeyCredentialStatus.NotFound)
            {
                var created = await KeyCredentialManager.RequestCreateAsync(
                    LocalGrantCredentialName, KeyCredentialCreationOption.FailIfExists);
                if (created.Status != KeyCredentialStatus.Success)
                {
                    throw new CaApprovalGateException(StatusMessage(created.Status));
                }
                credential = created.Credential;
            }
            else
            {
                throw new CaApprovalGateException(StatusMessage(opened.Status));
            }

            var challenge = SHA256.HashData(Encoding.UTF8.GetBytes("local_grant\n" + purpose));
            var result = await credential.RequestSignAsync(challenge.AsBuffer());
            if (result.Status != KeyCredentialStatus.Success)
            {
                throw new CaApprovalGateException(StatusMessage(result.Status));
            }
            return DateTimeOffset.UtcNow;
        }
        catch (CaApprovalGateException)
        {
            throw;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new CaApprovalGateException(
                L.T("Windows Hello 验证失败：", "Windows Hello verification failed: ") + ex.Message, ex);
        }
        finally
        {
            await focus.CancelAsync();
        }
    }

    /// <summary>
    /// Fresh Windows Hello proof for BreakGlass cache request, manual renewal, re-authentication and
    /// offline activation. The signed challenge is bound to the purpose and discarded.
    /// </summary>
    public async Task<BreakGlassReauthProof> ReauthenticateForBreakGlassAsync(
        string purpose,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(purpose) || purpose.Length > 64)
        {
            throw new CaApprovalGateException("BreakGlass re-authentication purpose is invalid.");
        }
        if (!await HelloProtector.IsSupportedAsync())
        {
            throw new CaApprovalGateException(
                L.T("此设备未设置 Windows Hello，无法执行 BreakGlass 操作。",
                    "Windows Hello is not set up on this device; the BreakGlass operation cannot continue."));
        }
        using var focus = new CancellationTokenSource();
        WindowFocus.FocusSecurityPromptWhile(focus.Token);
        try
        {
            const string credentialName = "BwSshAgent.BreakGlass";
            var opened = await KeyCredentialManager.OpenAsync(credentialName);
            KeyCredential credential;
            if (opened.Status == KeyCredentialStatus.Success)
            {
                credential = opened.Credential;
            }
            else if (opened.Status == KeyCredentialStatus.NotFound)
            {
                var created = await KeyCredentialManager.RequestCreateAsync(
                    credentialName, KeyCredentialCreationOption.FailIfExists);
                if (created.Status != KeyCredentialStatus.Success)
                {
                    throw new CaApprovalGateException(StatusMessage(created.Status));
                }
                credential = created.Credential;
            }
            else
            {
                throw new CaApprovalGateException(StatusMessage(opened.Status));
            }

            var challenge = SHA256.HashData(Encoding.UTF8.GetBytes("break_glass\n" + purpose));
            var result = await credential.RequestSignAsync(challenge.AsBuffer());
            if (result.Status != KeyCredentialStatus.Success)
            {
                throw new CaApprovalGateException(StatusMessage(result.Status));
            }
            return new BreakGlassReauthProof(
                DateTimeOffset.UtcNow, CaBreakGlassConstants.ReauthMethodWindowsHello);
        }
        catch (CaApprovalGateException)
        {
            throw;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new CaApprovalGateException(
                L.T("Windows Hello 验证失败：", "Windows Hello verification failed: ") + ex.Message, ex);
        }
        finally
        {
            await focus.CancelAsync();
        }
    }

    private static string StatusMessage(KeyCredentialStatus status) => status switch
    {
        KeyCredentialStatus.UserCanceled => L.T("已取消 Windows Hello 验证。", "Windows Hello was cancelled."),
        KeyCredentialStatus.UserPrefersPassword => L.T("已选择改用密码；请使用 Windows Hello。", "Password chosen instead; use Windows Hello."),
        KeyCredentialStatus.NotFound => L.T("未找到 Windows Hello 凭据。", "Windows Hello credential not found."),
        KeyCredentialStatus.SecurityDeviceLocked => L.T("安全设备已锁定，请稍后再试。", "The security device is locked, try again later."),
        _ => L.T($"Windows Hello 验证失败 ({status})。", $"Windows Hello failed ({status})."),
    };
}
