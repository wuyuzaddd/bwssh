using System.Net;
using BwSshAgent.Core.Ca;
using BwSshAgent.Core.Native;

namespace BwSshAgent.Core.Tests;

public class CaTargetsTests
{
    [Fact]
    public void ResolvesMdmTargetWithoutInventingIdentifiers()
    {
        var set = CaTestData.Targets();
        var target = set.Resolve("prod-db-01", 22, false);
        Assert.Equal(CaTestData.TargetUuid, target.Uuid);
        Assert.Equal("10.0.30.8", target.Ip);
        Assert.Equal("prod-db-01", target.Hostname);
        Assert.NotNull(target.TransportHop); // mapped, but DIRECT requests must not emit it
    }

    [Fact]
    public void ResolvesFqdnAliasAndPort()
    {
        var set = CaTestData.Targets();
        Assert.Equal(CaTestData.TargetUuid, set.Resolve("PROD-DB-01.CORP.EXAMPLE.COM", 22, false).Uuid);
        Assert.Equal(CaTestData.TargetUuid, set.ResolveDestination("alice@prod-db-01:2222", false).Uuid);
        Assert.Equal(CaTestData.TargetUuid, set.ResolveDestination("ssh://alice@prod-db-01:2200", false).Uuid);
    }

    [Fact]
    public void UnknownDestinationIsRejected()
    {
        var set = CaTestData.Targets();
        var ex = Assert.Throws<CaTargetUnknownException>(() => set.Resolve("not-in-mdm", 22, false));
        Assert.Contains("not-in-mdm", ex.Message);
        Assert.DoesNotContain("0000", ex.Message);
    }

    [Fact]
    public void TransportHopIsRequiredForViaModeAndForbiddenForDirect()
    {
        var set = CaTargetSet.Load("""
        {"version":1,"targets":[{"target_uuid":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d","hostname":"prod-db-01","ip":"10.0.30.8","principals":["deploy"]}]}
        """);
        Assert.Throws<CaTargetUnknownException>(() => set.Resolve("prod-db-01", 22, true));

        var target = CaTestData.Targets().Resolve("prod-db-01", 22, true);
        Assert.Equal(CaTestData.HopUuid, target.TransportHop!.Uuid);
    }

    [Fact]
    public void InvalidOrAmbiguousTargetFilesAreRejected()
    {
        Assert.Throws<CaConfigurationException>(() => CaTargetSet.Load(
            """{"version":1,"targets":[{"target_uuid":"not-a-uuid","hostname":"a","ip":"10.0.0.1"}]}"""));
        Assert.Throws<CaConfigurationException>(() => CaTargetSet.Load(
            """{"version":1,"targets":[{"target_uuid":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d","hostname":"a","ip":"10.0.0.1"},{"target_uuid":"1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d","hostname":"b","ip":"10.0.0.2","match":["a"]}]}"""));
        Assert.Throws<CaConfigurationException>(() => CaTargetSet.Load("""{"version":9,"targets":[]}"""));
    }

    [Fact]
    public void PrincipalsComeFromSshUserOrMdmMap()
    {
        var set = CaTestData.Targets();
        var target = set.Resolve("prod-db-01", 22, false);
        Assert.Equal("deploy", target.ResolvePrincipal("alice"));
        Assert.Equal("bob", target.ResolvePrincipal("bob"));
        Assert.Equal(["deploy"], target.ResolvePrincipals(null));

        var profile = CaTestData.Profile();
        var ssh = CaTestData.DirectSsh();
        Assert.Equal(["deploy"], CaProvenance.Principals(profile, ssh, target));
    }

    [Theory]
    [InlineData("has space")]
    [InlineData("has,comma")]
    [InlineData("0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b")]
    [InlineData("")]
    [InlineData("-leading")]
    public void InvalidPrincipalsAreRejected(string principal)
    {
        Assert.Throws<CaValidationException>(() => CaPrincipal.Require(principal, "principal"));
    }

    [Fact]
    public void TtlDefaultsAndIsClampedToStandardWindow()
    {
        Assert.Equal(300, CaPolicy.ClampTtl(null));
        Assert.Equal(3600, CaPolicy.ClampTtl(99999));
        Assert.Equal(60, CaPolicy.ClampTtl(1));
        Assert.Equal(900, CaPolicy.ClampTtl(900));
    }

    [Fact]
    public void Ipv6MatchesAreNormalizedLikeSshDestinations()
    {
        const string uuid = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
        var set = CaTargetSet.Load($$"""
        {"version":1,"targets":[{"target_uuid":"{{uuid}}","hostname":"v6-host","ip":"2001:db8::1",
          "match":["[2001:DB8::1]","[2001:db8::1]:2222"]}]}
        """);

        Assert.Equal(uuid, set.Resolve("2001:db8::1", null, false).Uuid);
        Assert.Equal(uuid, set.Resolve("[2001:DB8::1]", null, false).Uuid);
        Assert.Equal(uuid, set.Resolve("2001:db8::1", 2222, false).Uuid);
        Assert.Equal(uuid, set.ResolveDestination("[2001:DB8::1]:2222", false).Uuid);
        Assert.Equal("2001:db8::1", CaTargetSet.NormalizeHost("[2001:DB8::1]"));
    }
}

public class CaProcessContextTests
{
    [Fact]
    public void ResolvesDestinationUserPortJumpAndAppContext()
    {
        var chain = new List<ProcessNode>
        {
            new(3, "ssh.exe", @"C:\Windows\System32\OpenSSH\ssh.exe", 3,
                "ssh.exe -J bastion-a -p 2222 deploy@prod-db-01"),
            new(2, "git.exe", @"C:\Program Files\Git\cmd\git.exe", 2, "git fetch"),
            new(1, "code.exe", @"C:\Program Files\Microsoft VS Code\code.exe", 1, "code"),
        };
        var context = CaProcessContext.TryResolve(chain);
        Assert.NotNull(context);
        Assert.Equal("prod-db-01", context!.Host);
        Assert.Equal("deploy", context.User);
        Assert.Equal(2222, context.Port);
        Assert.Equal("bastion-a", context.JumpHost);
        Assert.True(context.ViaTransportHop);
        Assert.Equal("vscode", context.AppContext);
        Assert.Equal("PROCESS_TREE", context.AppContextSource);
    }

    [Fact]
    public void GitRelayIsTransparentAndNeverBecomesTheAppContext()
    {
        var context = CaProcessContext.TryResolve(
        [
            new ProcessNode(2, "ssh.exe", null, 2, "ssh.exe alice@prod-db-01"),
            new ProcessNode(1, "git.exe", @"C:\Program Files\Git\cmd\git.exe", 1, "git fetch"),
        ]);
        Assert.NotNull(context);
        Assert.Equal("unknown", context!.AppContext);
        Assert.Equal("UNAVAILABLE", context.AppContextSource);
    }

    [Fact]
    public void DirectSshUriHasNoJumpHost()
    {
        var context = CaProcessContext.TryResolve(
        [
            new ProcessNode(1, "ssh.exe", null, 1, "ssh.exe ssh://alice@prod-db-01:2200"),
            new ProcessNode(2, "claude.exe", null, 2, "claude"),
        ]);
        Assert.NotNull(context);
        Assert.False(context!.ViaTransportHop);
        Assert.Equal(2200, context.Port);
        Assert.Equal("alice", context.User);
        Assert.Equal("claude", context.AppContext);
    }

    [Fact]
    public void ChainWithoutSshHasNoContext()
    {
        Assert.Null(CaProcessContext.TryResolve([new ProcessNode(1, "cmd.exe", null, 1, "cmd")]));
    }

    [Fact]
    public void ExplorerLaunchedShellIsTheAppContextNotExplorer()
    {
        var context = CaProcessContext.TryResolve(
        [
            new ProcessNode(3, "ssh.exe", null, 3, "ssh.exe alice@prod-db-01"),
            new ProcessNode(2, "cmd.exe", null, 2, "cmd"),
            new ProcessNode(1, "explorer.exe", null, 1, "explorer"),
        ]);
        Assert.NotNull(context);
        Assert.Equal("cmd", context!.AppContext);
        Assert.Equal("PROCESS_TREE", context.AppContextSource);
    }

    [Fact]
    public void WindowsTerminalChainPrefersTheTerminalOverTheInnerShell()
    {
        var context = CaProcessContext.TryResolve(
        [
            new ProcessNode(4, "ssh.exe", null, 4, "ssh.exe alice@prod-db-01"),
            new ProcessNode(3, "pwsh.exe", null, 3, "pwsh"),
            new ProcessNode(2, "WindowsTerminal.exe", null, 2, "WindowsTerminal"),
            new ProcessNode(1, "explorer.exe", null, 1, "explorer"),
        ]);
        Assert.NotNull(context);
        Assert.Equal("windows-terminal", context!.AppContext);
    }

    [Fact]
    public void ExplorerAloneIsNeverReportedAsTheApplication()
    {
        var context = CaProcessContext.TryResolve(
        [
            new ProcessNode(2, "ssh.exe", null, 2, "ssh.exe alice@prod-db-01"),
            new ProcessNode(1, "explorer.exe", null, 1, "explorer"),
        ]);
        Assert.NotNull(context);
        Assert.Equal("unknown", context!.AppContext);
        Assert.Equal("UNAVAILABLE", context.AppContextSource);
    }

    [Fact]
    public void ProxyJumpOptionAndNoneAreHandled()
    {
        var viaOption = CaProcessContext.TryResolve(
        [
            new ProcessNode(1, "ssh.exe", null, 1, "ssh.exe -o ProxyJump=jump.corp.example.com alice@prod-db-01"),
        ]);
        Assert.NotNull(viaOption);
        Assert.True(viaOption!.ViaTransportHop);
        Assert.Equal("jump.corp.example.com", viaOption.JumpHost);

        var disabled = CaProcessContext.TryResolve(
        [
            new ProcessNode(1, "ssh.exe", null, 1, "ssh.exe -J none alice@prod-db-01"),
        ]);
        Assert.NotNull(disabled);
        Assert.False(disabled!.ViaTransportHop);
        Assert.Null(disabled.JumpHost);

        var optionDisabled = CaProcessContext.TryResolve(
        [
            new ProcessNode(1, "ssh.exe", null, 1, "ssh.exe -oProxyJump=none alice@prod-db-01"),
        ]);
        Assert.NotNull(optionDisabled);
        Assert.False(optionDisabled!.ViaTransportHop);
    }

    [Fact]
    public void ProxyJumpOptionMapsToViaTransportHopOnly()
    {
        var context = CaProcessContext.TryResolve(
        [
            new ProcessNode(1, "ssh.exe", null, 1, "ssh.exe -o ProxyJump=jump.corp.example.com alice@prod-db-01"),
        ]);
        Assert.NotNull(context);
        var audit = CaTestData.Audit(context);
        Assert.Equal("VIA_TRANSPORT_HOP", audit.ConnectionMode);
        Assert.Equal(CaTestData.HopUuid, audit.TransportHopUuid);
        Assert.Null(CaTestData.Audit(CaTestData.DirectSsh()).TransportHopUuid);
    }
}

public class CaProvenanceTests
{
    [Fact]
    public void DirectAuditUsesAuthenticatedDeviceAndMdmTarget()
    {
        var audit = CaTestData.Audit();
        Assert.Equal("DIRECT", audit.ConnectionMode);
        Assert.Equal(CaTestData.DeviceUuid, audit.InitiatorUuid);
        Assert.Equal("win-alice-01", audit.InitiatorHostname);
        Assert.Equal("WINDOWS", audit.InitiatorPlatform);
        Assert.Equal("10.10.20.15", audit.InitiatorIp);
        Assert.Equal(CaTestData.SubjectUuid, audit.SubjectUuid);
        Assert.Equal(CaTestData.TargetUuid, audit.TargetUuid);
        Assert.Equal("10.0.30.8", audit.TargetIp);
        Assert.Equal("vscode", audit.AppContext);
        Assert.Null(audit.TransportHopUuid);
        Assert.Null(audit.SubjectOwnerUuid);
    }

    [Fact]
    public void SubjectUuidMustNotBeTheDeviceUuid()
    {
        var profile = CaTestData.Profile() with { SubjectUuid = CaTestData.DeviceUuid };
        Assert.Throws<CaValidationException>(() => CaProvenance.Build(
            profile, CaTestData.DeviceUuid, "win-alice-01", "WINDOWS", CaTestData.DirectSsh(),
            CaTestData.Targets().Resolve("prod-db-01", 22, false)));
    }

    [Fact]
    public void ViaHopAuditUsesMdmHopAndRejectsUnknownJumpHost()
    {
        var ssh = CaTestData.DirectSsh() with { JumpHost = "jump.corp.example.com" };
        var audit = CaTestData.Audit(ssh);
        Assert.Equal("VIA_TRANSPORT_HOP", audit.ConnectionMode);
        Assert.Equal(CaTestData.HopUuid, audit.TransportHopUuid);
        Assert.Equal("bastion-a", audit.TransportHopHostname);
        Assert.Equal("10.0.40.5", audit.TransportHopIp);

        Assert.Throws<CaValidationException>(() =>
            CaTestData.Audit(CaTestData.DirectSsh() with { JumpHost = "evil.example.com" }));
    }

    [Fact]
    public void ServiceSubjectsRequireAnOwnerAndHumansForbidOne()
    {
        Assert.Throws<CaConfigurationException>(() => CaMdmProfile.Load("""
        {"subject_uuid":"c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f","subject_account":"svc","subject_type":"SERVICE","initiator_ip":"10.0.0.1"}
        """));
        Assert.Throws<CaConfigurationException>(() => CaMdmProfile.Load("""
        {"subject_uuid":"c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f","subject_account":"a","subject_type":"HUMAN","subject_owner_uuid":"1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d","initiator_ip":"10.0.0.1"}
        """));
    }

    [Fact]
    public void MdmManifestResolvesRelativePathsWithoutCopyingSubjectIntoSchema()
    {
        var manifest = CaMdmManifest.Load("""
        {
          "ca_base_url": "https://ca.corp.example.com",
          "tls_ca_bundle": "trust/ca.pem",
          "tls_ca_bundle_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          "targets": "targets.json",
          "enrollment_token_file": "enroll.token",
          "hostname": "win-alice-01",
          "profile": {
            "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
            "subject_account": "alice@corp.example.com",
            "subject_type": "HUMAN",
            "initiator_ip": "10.10.20.15"
          }
        }
        """, @"C:\mdm");
        Assert.Equal("https://ca.corp.example.com/", manifest.BaseUrl.ToString());
        Assert.EndsWith(System.IO.Path.Combine("trust", "ca.pem"), manifest.TrustBundlePath);
        Assert.EndsWith("enroll.token", manifest.EnrollmentTokenFile);
        Assert.Equal("HUMAN", manifest.Profile.SubjectType);
        Assert.Equal(300, manifest.Profile.TtlSeconds);
    }

    [Fact]
    public void ManifestRejectsPlainHttpAndInvalidDigest()
    {
        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.Load("""
        {"ca_base_url":"http://ca","tls_ca_bundle":"a.pem","targets":"t.json","profile":{"subject_uuid":"c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f","subject_account":"a","subject_type":"HUMAN","initiator_ip":"10.0.0.1"}}
        """));
        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.Load("""
        {"ca_base_url":"https://ca","tls_ca_bundle":"a.pem","tls_ca_bundle_sha256":"abc","targets":"t.json","profile":{"subject_uuid":"c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f","subject_account":"a","subject_type":"HUMAN","initiator_ip":"10.0.0.1"}}
        """));
        Assert.Throws<CaConfigurationException>(() => CaMdmManifest.Load("""
        {"ca_base_url":"https://ca","tls_ca_bundle":"a.pem","targets":"t.json","profile":{"subject_uuid":"c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f","subject_account":"a","subject_type":"HUMAN","initiator_ip":"10.0.0.1"}}
        """));
    }
}
