using System.Globalization;
using BwSshAgent.Linux.Models;

namespace BwSshAgent.Linux.ViewModels;

/// <summary>
/// Read-only presentation of one pending approval snapshot. Every value comes
/// from the daemon RPC response; this class never invents routing/fallback or
/// single-device/two-person fields.
/// </summary>
public sealed class ApprovalItemViewModel
{
    public ApprovalItemViewModel(ApprovalItem item)
    {
        Item = item;
    }

    public ApprovalItem Item { get; }

    public string RequestId => Item.RequestId;
    public int Revision => Item.Revision;
    public string Status => Item.Status;
    public DateTimeOffset ExpiresAt => Item.ExpiresAt;

    public string RevisionText => $"Revision {Item.Revision}";
    public string ExpiresText => FormatTimestamp(Item.ExpiresAt);
    public string CreatedText => FormatTimestamp(Item.CreatedAt);

    public string SubjectText
    {
        get
        {
            var subject = Item.Subject;
            var name = string.IsNullOrWhiteSpace(subject.DisplayName)
                ? subject.SubjectAccount
                : $"{subject.DisplayName} ({subject.SubjectAccount})";
            return $"{name} [{subject.SubjectUuid}]";
        }
    }

    public string SubjectAccountText => Item.Subject.SubjectAccount;

    public string InitiatorText
    {
        get
        {
            var initiator = Item.Initiator;
            var text = $"{initiator.Hostname} ({initiator.Ip})";
            if (!string.IsNullOrWhiteSpace(Item.InitiatorAccount))
            {
                text += $" · account {Item.InitiatorAccount}";
            }
            if (!string.IsNullOrWhiteSpace(initiator.DeviceUuid))
            {
                text += $" · {initiator.DeviceUuid}";
            }
            return text;
        }
    }

    public string TargetText
    {
        get
        {
            var target = Item.Target;
            return $"{target.Hostname} ({target.Ip}) · {target.DeviceUuid}";
        }
    }

    public string TransportHopText
    {
        get
        {
            var hop = Item.TransportHop;
            if (hop is null)
            {
                return "None (DIRECT)";
            }
            return $"{hop.Hostname} ({hop.Ip}) · {hop.DeviceUuid}";
        }
    }

    public string AppContextText => $"{Item.AppContext} ({Item.AppContextSource})";

    public string RiskText
    {
        get
        {
            var flags = Item.Risk.Flags.Count == 0 ? "no flags" : string.Join(", ", Item.Risk.Flags);
            return $"{Item.Risk.Level} · {flags}";
        }
    }

    public string RiskLevelText => Item.Risk.Level;

    public string RememberedAuthorizationText
    {
        get
        {
            var hint = Item.RememberedAuthorization;
            if (hint is null)
            {
                return "not provided";
            }
            return hint.Matched
                ? $"matched ({hint.Scope ?? "unspecified scope"}) — local hint only"
                : $"not matched ({hint.Scope ?? "unspecified scope"}) — local hint only";
        }
    }

    public string RoutingText => string.IsNullOrWhiteSpace(Item.Routing.ApproverDeviceText)
        ? "Approval routing unavailable"
        : Item.Routing.ApproverDeviceText;

    public string FallbackText => string.IsNullOrWhiteSpace(Item.Routing.FallbackText)
        ? "Approval Fallback: not scheduled by the CA"
        : Item.Routing.FallbackText;

    public string FallbackPhase => string.IsNullOrWhiteSpace(Item.Routing.FallbackPhase)
        ? "NOT_SCHEDULED"
        : Item.Routing.FallbackPhase;

    public int FallbackRemainingSeconds => Item.Routing.FallbackRemainingSeconds;

    public string ApproverDeviceText => Item.Routing.HasDesignatedApproverDevice
        ? Item.Routing.DesignatedDeviceIsLocal
            ? $"{Item.Routing.ApproverDeviceUuid} (this device)"
            : $"{Item.Routing.ApproverDeviceUuid} (designated approver device)"
        : "none (self-approve default / pending routing)";

    public string ConnectionModeText => string.IsNullOrWhiteSpace(Item.TransportHop?.Hostname)
        ? $"{Item.ConnectionMode} · transport_hop none"
        : $"{Item.ConnectionMode} · via {Item.TransportHop!.Hostname}";

    public string PrincipalsText => Item.Principals.Count == 0
        ? "—"
        : string.Join(", ", Item.Principals);

    public string PublicKeyText
    {
        get
        {
            var key = Item.PublicKey;
            var text = $"{key.Algorithm} {key.FingerprintSha256}";
            return string.IsNullOrWhiteSpace(key.Comment) ? text : $"{text} · {key.Comment}";
        }
    }

    public string TtlText
    {
        get
        {
            var text = $"requested {Item.RequestedTtlSeconds}s";
            if (Item.EffectiveTtlSeconds is > 0)
            {
                text += $" · effective {Item.EffectiveTtlSeconds}s";
            }
            return text;
        }
    }

    public string CertificatePurposeText => Item.CertificatePurpose;

    public string PolicyText
    {
        get
        {
            if (string.IsNullOrWhiteSpace(Item.PolicyId) && Item.PolicyReasons.Count == 0)
            {
                return "not provided";
            }
            var reasons = Item.PolicyReasons.Count == 0
                ? ""
                : " · " + string.Join("; ", Item.PolicyReasons);
            return $"{Item.PolicyId ?? "policy"}{reasons}";
        }
    }

    public string AttestationText => Item.AttestationVerified ? "verified" : "not verified";

    public string SummaryText =>
        $"{Item.Subject.SubjectAccount} → {Item.Target.Hostname} · {Item.AppContext} · risk {Item.Risk.Level}" +
        $" · rev {Item.Revision} · expires {FormatTimestamp(Item.ExpiresAt)} · {Item.Routing.FallbackPhase}";

    public string DecisionsNotice => "Permanent approval is not a permanent certificate.";

    private static string FormatTimestamp(DateTimeOffset timestamp) =>
        timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
}
