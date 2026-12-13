namespace BwSshAgent.Core.Ca;

/// <summary>
/// Builds certificate-request provenance. Every value is copied from the authenticated device identity,
/// the MDM profile, the MDM targets file or the observed process chain. Nothing is invented and no
/// device UUID is allowed to become a certificate principal.
/// </summary>
public static class CaProvenance
{
    public const string Direct = "DIRECT";
    public const string ViaTransportHop = "VIA_TRANSPORT_HOP";

    public static CaAuditContext Build(
        CaMdmProfile profile,
        string deviceUuid,
        string deviceHostname,
        string devicePlatform,
        CaSshContext ssh,
        CaTarget target)
    {
        if (string.IsNullOrEmpty(deviceUuid) || !Guid.TryParseExact(deviceUuid, "D", out _))
        {
            throw new CaValidationException("The authenticated device UUID is invalid.");
        }
        if (!CaHostname.IsValid(deviceHostname))
        {
            throw new CaValidationException("Enrolled device hostname is not a valid hostname.");
        }
        if (string.Equals(profile.SubjectUuid, deviceUuid, StringComparison.OrdinalIgnoreCase))
        {
            throw new CaValidationException("Subject_UUID must never be the device UUID.");
        }

        var mode = ssh.ViaTransportHop ? ViaTransportHop : Direct;
        CaTransportHop? hop = null;
        if (mode == ViaTransportHop)
        {
            hop = target.TransportHop
                  ?? throw new CaTargetUnknownException(ssh.Host + " (no transport hop mapping)");
            if (!HopMatchesJump(hop, ssh.JumpHost))
            {
                throw new CaValidationException(
                    $"ssh -J '{ssh.JumpHost}' does not match the MDM transport hop for target '{target.Hostname}'.");
            }
        }

        return new CaAuditContext
        {
            ConnectionMode = mode,
            SubjectUuid = profile.SubjectUuid,
            SubjectAccount = profile.SubjectAccount,
            SubjectType = profile.SubjectType,
            SubjectOwnerUuid = profile.SubjectOwnerUuid,
            ApproverDeviceUuid = profile.ApproverDeviceUuid,
            InitiatorUuid = deviceUuid,
            InitiatorHostname = deviceHostname,
            InitiatorIp = profile.InitiatorIp,
            InitiatorPlatform = devicePlatform,
            InitiatorAccount = profile.InitiatorAccount,
            TargetUuid = target.Uuid,
            TargetHostname = target.Hostname,
            TargetIp = target.Ip,
            AppContext = ssh.AppContext,
            AppContextSource = ssh.AppContextSource,
            TransportHopUuid = hop?.Uuid,
            TransportHopHostname = hop?.Hostname,
            TransportHopIp = hop?.Ip,
            TransportHopSessionId = null,
        };
    }

    /// <summary>1-16 principals from the ssh user or the MDM mapping; never a UUID.</summary>
    public static IReadOnlyList<string> Principals(
        CaMdmProfile profile,
        CaSshContext ssh,
        CaTarget target)
    {
        IReadOnlyList<string> principals;
        if (!string.IsNullOrEmpty(ssh.User) || target.DefaultPrincipals is { Count: > 0 })
        {
            principals = target.ResolvePrincipals(ssh.User);
        }
        else if (profile.DefaultPrincipals is { Count: > 0 })
        {
            principals = CaPrincipal.RequireList(profile.DefaultPrincipals, "MDM principals");
        }
        else
        {
            throw new CaValidationException(
                $"No SSH user and no MDM principal mapping for target '{target.Hostname}'.");
        }

        foreach (var principal in principals)
        {
            if (CaPrincipal.IsUuid(principal))
            {
                throw new CaValidationException("Certificate principals must not be device UUIDs.");
            }
        }
        return CaPrincipal.RequireList(principals, "principals");
    }

    internal static bool HopMatchesJump(CaTransportHop hop, string? jumpHost)
    {
        if (string.IsNullOrEmpty(jumpHost))
        {
            return false;
        }
        var parsed = CaSshDestination.Parse(jumpHost);
        if (parsed == null)
        {
            return false;
        }
        return hop.Match.Any(m => string.Equals(m, parsed.Host, StringComparison.OrdinalIgnoreCase))
               || string.Equals(hop.Hostname, parsed.Host, StringComparison.OrdinalIgnoreCase)
               || string.Equals(hop.Ip, parsed.Host, StringComparison.OrdinalIgnoreCase);
    }
}
