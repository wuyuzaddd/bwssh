using System.Net.Http;
using BwSshAgent.Core.Storage;

namespace BwSshAgent.Core.Ca;

/// <summary>
/// Loads one MDM manifest and everything CA mode needs at runtime: pinned TLS trust, the MDM targets
/// file, the protected device identity store and the enrollment entry point.
/// Every path comes from the manifest; nothing here trusts the machine store or invents identifiers.
/// </summary>
public sealed class CaRuntime : IDisposable
{
    private readonly HttpMessageHandler? _enrollmentHandler;

    private CaRuntime(
        CaMdmManifest manifest,
        CaTargetSet targets,
        DeviceIdentityStore store,
        CaTrustBundle trust,
        string manifestPath,
        string dataDirectory,
        HttpMessageHandler? enrollmentHandler)
    {
        Manifest = manifest;
        Targets = targets;
        Store = store;
        Trust = trust;
        ManifestPath = manifestPath;
        DataDirectory = dataDirectory;
        _enrollmentHandler = enrollmentHandler;
    }

    public CaMdmManifest Manifest { get; }
    public CaTargetSet Targets { get; }
    public DeviceIdentityStore Store { get; }
    public CaTrustBundle Trust { get; }
    public string ManifestPath { get; }
    public string DataDirectory { get; }

    public bool HasIdentity => Store.HasIdentity;

    /// <summary>Loads the manifest, its targets file and the pinned trust bundle (fails closed on any error).</summary>
    public static CaRuntime Load(string manifestPath, string? dataDirectory = null) =>
        Load(manifestPath, dataDirectory, null);

    /// <summary>Test seam: supplies a fake transport for enrollment only.</summary>
    internal static CaRuntime Load(
        string manifestPath,
        string? dataDirectory,
        HttpMessageHandler? enrollmentHandler,
        ISecretProtector? protector = null)
    {
        if (string.IsNullOrWhiteSpace(manifestPath))
        {
            throw new CaConfigurationException("CA mode needs an MDM manifest path.");
        }
        var manifest = CaMdmManifest.LoadFile(manifestPath);
        var targetsBytes = CaSecretFile.ReadTrustedConfiguration(
            manifest.TargetsPath, manifest.TargetsSha256);
        var targets = CaTargetSet.Load(targetsBytes, manifest.TargetsPath);
        var trust = CaTrustBundle.FromPemFile(
            manifest.TrustBundlePath,
            manifest.TrustBundleSha256
            ?? throw new CaConfigurationException("The MDM manifest has no pinned CA bundle digest."));
        var directory = dataDirectory ?? Path.Combine(AppPaths.Root, "ca");
        return new CaRuntime(
            manifest,
            targets,
            new DeviceIdentityStore(directory, protector),
            trust,
            Path.GetFullPath(manifestPath),
            directory,
            enrollmentHandler);
    }

    public CaClientOptions ClientOptions(Action<string>? diagnostics = null) => new()
    {
        BaseUri = Manifest.BaseUrl,
        Trust = Trust,
        Diagnostics = diagnostics,
    };

    /// <summary>
    /// Production approver-token source. The short-lived JWT is read fresh from the IdP/MDM provisioned
    /// owner-only file or environment variable on each call; it is never cached or written by bwssh.
    /// </summary>
    public IApproverTokenProvider CreateApproverTokenProvider(TimeProvider? timeProvider = null)
    {
        if (!string.IsNullOrEmpty(Manifest.ApproverTokenFile))
        {
            return new MdmApproverTokenProvider(
                _ => Task.FromResult<string?>(CaSecretFile.ReadOwnerOnlyText(Manifest.ApproverTokenFile)),
                timeProvider);
        }
        if (!string.IsNullOrEmpty(Manifest.ApproverTokenEnvironmentVariable))
        {
            var name = Manifest.ApproverTokenEnvironmentVariable;
            return new MdmApproverTokenProvider(
                _ => Task.FromResult(Environment.GetEnvironmentVariable(name)),
                timeProvider);
        }
        return new MissingApproverTokenProvider();
    }

    /// <summary>Builds the approval inbox service over this runtime's store and pinned mTLS client factory.</summary>
    public CaApprovalService CreateApprovalService(
        IApproverTokenProvider tokenProvider,
        IApprovalLocalGate gate,
        Action<string>? diagnostics = null,
        TimeProvider? timeProvider = null) =>
        new(
            Store,
            Manifest.Profile,
            CaClients.CreateDeviceFactory(ClientOptions(diagnostics)),
            tokenProvider,
            gate,
            timeProvider,
            diagnostics);

    /// <summary>Builds the device lifecycle status/event reader over this runtime's store and pinned mTLS client factory.</summary>
    public CaDeviceLifecycleService CreateDeviceLifecycleService(
        Action<string>? diagnostics = null,
        TimeProvider? timeProvider = null,
        LocalGrantService? localGrants = null,
        BreakGlassService? breakGlass = null) =>
        new(
            Store,
            CaClients.CreateDeviceFactory(ClientOptions(diagnostics)),
            timeProvider,
            diagnostics,
            localGrants,
            breakGlass);

    /// <summary>Builds the credential provider over this runtime's store, targets and MDM profile.</summary>
    public CaCredentialProvider CreateProvider(
        Action<string>? diagnostics = null,
        TimeProvider? timeProvider = null,
        string? clientVersion = null,
        LocalGrantService? localGrants = null) =>
        new(
            Store,
            Manifest.Profile,
            Targets,
            CaClients.CreateDeviceFactory(ClientOptions(diagnostics)),
            timeProvider: timeProvider,
            diagnostics: diagnostics,
            clientVersion: clientVersion,
            localGrants: localGrants);

    /// <summary>Enrollment inputs: all identifiers come from the manifest and MDM profile.</summary>
    public CaEnrollmentSpec EnrollmentSpec() => new()
    {
        Hostname = Manifest.Hostname ?? Environment.MachineName,
        SubjectUuid = Manifest.Profile.SubjectUuid,
        SubjectAccount = Manifest.Profile.SubjectAccount,
        DeviceUuid = Manifest.DeviceUuid,
        OsVersion = Environment.OSVersion.VersionString,
    };

    /// <summary>The one-time token source declared by the manifest (file or environment variable).</summary>
    public CaEnrollmentTokenSource TokenSource()
    {
        if (!string.IsNullOrEmpty(Manifest.EnrollmentTokenFile))
        {
            return CaEnrollmentTokenSource.FromFile(Manifest.EnrollmentTokenFile);
        }
        if (!string.IsNullOrEmpty(Manifest.EnrollmentTokenEnvironmentVariable))
        {
            return CaEnrollmentTokenSource.FromEnvironment(Manifest.EnrollmentTokenEnvironmentVariable);
        }
        throw new CaConfigurationException("The MDM manifest has no enrollment token source.");
    }

    /// <summary>Consumes the one-time token and enrolls this device; the token file is removed afterwards.</summary>
    public async Task<CaDeviceIdentity> EnrollAsync(CancellationToken ct)
    {
        var token = TokenSource().Consume();
        var options = ClientOptions();
        using var client = _enrollmentHandler == null
            ? CaEnrollmentService.CreateEnrollmentClient(options)
            : CaEnrollmentService.CreateEnrollmentClient(options, _enrollmentHandler);
        return await new CaEnrollmentService(client, Store, Environment.OSVersion.VersionString)
            .EnrollAsync(EnrollmentSpec(), token, ct);
    }

    public void Dispose() => Trust.Dispose();
}
