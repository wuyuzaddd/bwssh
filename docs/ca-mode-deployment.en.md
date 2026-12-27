# Windows installer, upgrade, rollback and CA mode deployment (S13 / T155)

This document covers installing, deploying, upgrading and rolling back the
`wuyuzaddd/bwssh` Windows app, while preserving the default **non-CA**
Bitwarden mode. Protocol fields, approval/device lifecycle, LocalGrant,
BreakGlass and audit semantics remain authoritative in
[CA mode configuration and operations](ca-mode.en.md) (repository path
`docs/ca-mode.en.md`); non-secret samples live in
[`ca-mode-samples/`](ca-mode-samples/README.md). macOS remains
**deferred/manual** (push/PR CI does not run it; `ci.yml` only runs the
macOS job when manually dispatched with `run_macos=true`, and `release.yml`
includes the macOS job on a published release or manual `platform=all|macos`
dispatch); this release does not claim macOS green and does not claim CA mode
on macOS.

## 1. Installer and CI artifacts

- Windows installers are built by GitHub Actions:
  - CI (`.github/workflows/ci.yml`) runs tests on native Windows x64 and
    arm64 runners, publishes the app, installs Inno Setup 6, runs
    `./build.ps1 -Version 0.0.0 -Architecture <arch> -Configuration Release`
    to build `bwssh-setup-0.0.0-<arch>.exe`, performs a silent
    install/uninstall smoke test (after install checks `bwssh.exe` and
    `unins000.exe`; after silent uninstall asserts app files and
    `unins000.exe` are removed while pre-created
    `%LOCALAPPDATA%\BwSshAgent` data is preserved), and uploads the artifact
    as `bwssh-win-<arch>-installer`. Silent uninstall does not purge data;
    `--purge` only runs on interactive confirmation or explicit
    `bwssh.exe --uninstall-cleanup --purge`, which this smoke does not trigger.
  - Release (`.github/workflows/release.yml`) builds and attaches
    `bwssh-setup-<version>-x64.exe` / `bwssh-setup-<version>-arm64.exe`; its
    macOS job runs on a published release or manual `platform=all|macos`
    dispatch (not a claim that macOS is verified green).
  - Linux CI runs the Linux solution/tests, `python3
    scripts/check_contract_sync.py`, and `python3
    scripts/check_release_docs.py` validating these docs, samples,
    installer/CI coverage and deployment honesty. Push/PR CI does not run the
    macOS job; `ci.yml` runs macOS only on manual `workflow_dispatch` with
    `run_macos=true`.
- `installer/bwssh.iss` defines the package:
  `PrivilegesRequired=lowest` (per-user install into
  `%LOCALAPPDATA%\Programs\bwssh`, no administrator rights),
  `AppMutex=BwSshAgent-AppMutex` (installer detects/closes a running app) and
  optional autostart. The installer is **not code-signed**, so first run may
  show a SmartScreen prompt: confirm the source and choose "More info → Run
  anyway".
- Requirements: Windows 10 2004 (build 19041) or later, x64 or arm64. Stop
  other programs owning `\\.\pipe\openssh-ssh-agent` (Windows OpenSSH agent
  service / Bitwarden SSH agent) as described in the
  [README](../README.en.md).
- Local `dotnet build/test` is refused by `scripts/agent-test.sh` unless
  `ALLOW_LOCAL_DOTNET=1` is explicitly set for a CPU-bounded local run; use
  GitHub Actions CI for normal validation. Never commit `bin/`, `obj/`,
  `artifacts/`, `dist/`, installer `.exe` files, keys or tokens.

## 2. Bitwarden non-CA mode retained

- Default `Mode=Bitwarden` behavior is unchanged: keys are read from
  Bitwarden (official or self-hosted), with local approval notifications,
  audit log, Windows Hello/PIN unlock, tray and on-demand launch independent of
  any CA. Installing, upgrading or rolling back the app never deletes the
  Bitwarden vault cache, settings or local audit log.
- CA mode and Bitwarden mode are separate configurations. A misspelled `Mode`
  never falls back to Bitwarden: signing is disabled and a configuration error
  is shown. CA mode never asks for a Bitwarden login; CA identity/outbox data
  and Bitwarden data are stored separately.
- Non-CA sample:
  [settings.bitwarden.example.json](ca-mode-samples/settings.bitwarden.example.json).

## 3. Prerequisites and CA/target setup

- A reachable CA service (see the cross-component guide
  [zero-to-deploy.md](https://github.com/wuyuzaddd/ssh-ca-center/blob/main/docs/zero-to-deploy.md)
  and CA repository docs). The wire contract is frozen at
  `contract-v1.5.0` (docs-only tag `contract-v1.5.3`, no field changes).
- MDM/CMDB provisions restricted files (for example under an admin/SYSTEM
  managed `C:\ProgramData\bwssh\`):
  - `manifest.json`: `ca_base_url` (must be https), pinned TLS trust bundle
    `ca-bundle.pem` plus its SHA-256 (64 lowercase hex, no TOFU), `targets`
    (`targets.json`) and optional `targets_sha256`, one of
    `enrollment_token_file` / `enrollment_token_env`, optional
    `approver_token_file` / `approver_token_env`, `hostname`, optional
    `device_uuid`, and required `profile`.
  - `targets.json`: target UUID/hostname/IP/match aliases/principals and
    optional `transport_hop`; targets are never guessed and unmapped targets
    fail closed.
  - One-time enrollment token file (current-user/admin readable, restrictive
    ACL; the client deletes it after reading it on registration and never logs
    it; never commit it). Optional short-lived approver JWT is maintained
    externally by the enterprise IdP/MDM; it is re-read per approval and never
    cached, written to disk or logged.
- CA side: configure policy, approval routing/two-person or Single-Device
  Mode, BreakGlass entitlements and audit export per the CA docs. Target sshd
  trusts only the CA public key and KRL (`TrustedUserCAKeys`, `RevokedKeys`).
- Non-secret samples (all-zero SHA-256 digests are placeholders; replace them
  with the real lowercase hex from `Get-FileHash -Algorithm SHA256`):
  - [manifest.example.json](ca-mode-samples/manifest.example.json)
  - [targets.example.json](ca-mode-samples/targets.example.json)
  - [settings.ca.example.json](ca-mode-samples/settings.ca.example.json)
  - ACL/permission rules, token charset and one-time lifecycle are in
    `docs/ca-mode.en.md`.

## 4. Zero-to-deploy install and CA mode setup

```powershell
# 1. Download from CI artifact or GitHub Release and verify source/arch
#    bwssh-setup-<version>-x64.exe or bwssh-setup-<version>-arm64.exe
$installer = "$env:USERPROFILE\Downloads\bwssh-setup-1.0.0-x64.exe"
Get-FileHash -Algorithm SHA256 $installer

# 2. Install per-user without admin (optional /DIR)
Start-Process -FilePath $installer -Wait -ArgumentList "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART"
# or run interactively and handle the SmartScreen prompt

# 3. Deploy CA configuration via MDM (paths shown as examples):
#    C:\ProgramData\bwssh\manifest.json
#    C:\ProgramData\bwssh\targets.json
#    C:\ProgramData\bwssh\ca-bundle.pem
#    C:\ProgramData\bwssh\enroll.token (one-time token, deleted after enroll)
#    optional approver.token (short-lived JWT refreshed externally)
$bundleHash = (Get-FileHash -Algorithm SHA256 C:\ProgramData\bwssh\ca-bundle.pem).Hash.ToLowerInvariant()
$targetsHash = (Get-FileHash -Algorithm SHA256 C:\ProgramData\bwssh\targets.json).Hash.ToLowerInvariant()
# put the real digests into manifest.json tls_ca_bundle_sha256 / targets_sha256

# 4. Write settings.json (%LOCALAPPDATA%\BwSshAgent\settings.json)
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\BwSshAgent" | Out-Null
Copy-Item docs\ca-mode-samples\settings.ca.example.json "$env:LOCALAPPDATA\BwSshAgent\settings.json"
# adjust CaManifestPath to the real manifest location
# (default C:\ProgramData\bwssh\manifest.json)

# 5. Start bwssh (first registration consumes the MDM one-time token file
#    and removes it)
& "$env:LOCALAPPDATA\Programs\bwssh\bwssh.exe"
ssh-add -L
```

- Startup validates the manifest/targets/TLS bundle and file ACLs; any
  missing file, invalid path, digest mismatch or configuration error fails
  closed (no signing, `ssh-add -L` empty). A configured CA mode never falls
  back to Bitwarden.
- After enrollment the client creates an ephemeral in-memory Ed25519 key per
  target/connection mode and requests a short-lived (60–3600s, default 300s)
  certificate over mTLS + device token. The CA enforces approval; the client
  only displays/submits decisions. Identity, device token and outbox are
  protected with DPAPI (CurrentUser) under `%LOCALAPPDATA%\BwSshAgent\ca\`.
- Approval: a GUI device with `approval_capable=true` and
  `approver_token_file` or `approver_token_env` configured uses the Approval
  page; decisions require the local Windows Hello gate and a signature with
  the enrolled device key. `403`/`409` routing/two-person/Single-Device/
  fallback denials come from the CA; **permanent approval ≠ permanent
  certificate**.
- BreakGlass emergency cache/request/renewal/offline activation, LocalGrant
  auto-sign/clear, device lifecycle events and 60/30-day prompts, local audit
  (30 days) and CA outbox (7 days/5000 events/4 MiB) are specified in
  `docs/ca-mode.en.md`. The client never forges approval/grant/device-event
  audit; the CA is the sole source of approval/grant audit.
- Real target-host sshd manual acceptance and real CA + client BreakGlass
  offline activation manual acceptance are currently **not executed** (see
  §7); CI results do not replace those gates.

## 5. Upgrade

1. Obtain the new `bwssh-setup-<new>-<arch>.exe` for the machine architecture
   from CI/Release; verify its source and SHA-256. Quit bwssh from the tray/menu
   bar; the installer also uses `AppMutex=BwSshAgent-AppMutex` to detect/close
   a running app.
2. Run the new installer to upgrade in place (`PrivilegesRequired=lowest`,
   default `%LOCALAPPDATA%\Programs\bwssh`). Upgrades **preserve** data under
   `%LOCALAPPDATA%\BwSshAgent` and do not lose:
   - Bitwarden-mode encrypted vault cache, settings and local audit (30 days);
   - CA-mode `ca\ca-identity.dat`, `ca\local-grants.dat`,
     `ca\break-glass.dat`, `ca\audit-outbox\`, desktop audit and settings.
   The installer never deletes user data; after upgrade Bitwarden does not need
   re-login, and CA mode normally does not need re-enrollment (the existing
   identity/token stays valid) unless the token expired, the device was revoked
   or MDM requires re-registration with a fresh one-time token.
3. When MDM updates manifest/targets/TLS bundle, replace files atomically and
   update the pinned SHA-256 digests; restart the app to validate them. CA
   server upgrades follow the CA repository
   [deployment.md](https://github.com/wuyuzaddd/ssh-cert-authority/blob/main/docs/deployment.md)
   while keeping wire contract `contract-v1.5.0` frozen.
4. Verify after upgrade: app starts, mode/settings are correct (CA or
   Bitwarden), `ssh-add -L`, approval inbox/device events, audit outbox upload,
   and `%LOCALAPPDATA%\BwSshAgent` data is intact.

## 6. Rollback and uninstall

- There is **no automatic rollback**: client rollback means running the
  previous validated installer over the current install, preserving
  `%LOCALAPPDATA%\BwSshAgent` data. CA server data/schema/KMS rollback is not
  automatic either; see the CA repository deployment doc (backup/restore, no
  automatic migration rollback claim). Before rollback confirm the old client
  is compatible with the current CA/manifest/targets fields and have MDM
  re-issue a manifest/token if needed.
- If rollback requires a clean state or data is purged during uninstall: the
  uninstaller (`installer/bwssh.iss`) asks whether to delete local data
  (`PurgeData`). Silent uninstall defaults to **not** purging
  (`PurgeData=False` when `UninstallSilent`), so silent uninstall + reinstall
  of the old version preserves data. `bwssh.exe --uninstall-cleanup` removes
  toast/autostart/on-demand entries; only the explicit `--purge` removes local
  data. Choosing purge deletes the encrypted vault cache, settings, CA
  identity/outbox/settings, PIN and Windows Hello data; login/re-enrollment is
  then required and old outbox/cache data cannot be recovered.
- DPAPI encrypted data is bound to the same Windows user; copying
  `%LOCALAPPDATA%\BwSshAgent` to another user/machine neither decrypts nor
  meets security rules. Never copy it to a repository/NAS/shared directory.
- Switching back to Bitwarden via Settings → credential source does not delete
  CA data; both modes keep their data across old/new installers. Lock/exit/
  restart intentionally clears runtime LocalGrant and ephemeral certificates.
- Troubleshooting: SmartScreen/unsigned prompt confirms source; architecture
  mismatch downloads the matching x64/arm64 installer; app-in-use errors quit
  the tray app; manifest/TLS digest failures fail closed and must be fixed in
  MDM files rather than bypassing verification; 401/403 enrollment token
  expiry/replay needs MDM re-issue; approval 403/409 follows
  routing/fallback/Single-Device/two-person rules; BreakGlass/re-auth/
  LocalGrant issues are in `docs/ca-mode.en.md` §8. Never include tokens,
  private keys or audit event bodies in diagnostic logs.

## 7. Verification evidence, boundaries and known gaps

- **Automation**: Windows x64/arm64 CI runs `.NET` tests and builds plus
  silent-install smoke-verifies the Inno Setup installer
  (`bwssh-setup-0.0.0-<arch>.exe`); after silent uninstall it asserts app
  files/`unins000.exe` are removed and `%LOCALAPPDATA%\BwSshAgent` data is
  preserved (silent uninstall does not pass `--purge`). Linux CI runs the Linux
  solution/tests, `check_contract_sync.py` and
  `scripts/check_release_docs.py`. Installer artifacts come from
  CI/Release; binaries are never committed.
- **Contract sync**: contract pin/copies/golden remain `contract-v1.5.3`
  (wire `contract-v1.5.0` frozen) with no wire/API/schema changes.
- **macOS**: remains **deferred/manual**: push/PR CI does not run macOS;
  `ci.yml` only runs it manually with `run_macos=true`, while `release.yml`
  includes the macOS job on a published release or `platform=all|macos`
  dispatch. This release does not claim macOS green and does not claim CA mode
  on macOS. macOS remains the non-CA Bitwarden client.
- **Manual acceptance gates**: real target-host sshd manual end-to-end
  acceptance and real CA + Linux/Windows client mTLS BreakGlass offline
  activation manual acceptance are **not executed** (`not executed`; T156
  confirmed no evidence exists). Once performed, record
  date/operator/commit/tag/environment/evidence path/deviations in the S13
  handoff/release record; CI or compose mock results do not replace them.
- **Cross-component honest status (2026-12-27 closeout)**: product v1.0.0
  keeps wire contract `contract-v1.5.0` frozen and unchanged; this
  documentation-only tag is `contract-v1.5.3` at commit
  `64c110d713f2c2c538900bc425860a11a4d6ea69`. The CA final `integration/s13`
  integration point before the T156 documentation closeout is
  `687b19d242444558b67c9102e59a3b13612ab423`, including T171
  (`wuyuzaddd/ssh-cert-authority#20`, `bb887e0`) and T172
  (`wuyuzaddd/ssh-cert-authority#21`, `c4d574e`).
  - **T164 official staged acceptance PASSED on 2026-12-27** on CA
    `c4d574ef35032c70848f4f704534f277854a0210` with `contract-v1.5.3` in the
    quiet VM reference environment (16 vCPU / 16 GiB / no swap / local
    ext4): **S0 PASS, S1 PASS, S2 PASS (3/3 rounds)**. S2 rounds reached
    299998/299998/299997 legal requests, 0 failed and 0 5xx,
    999.993/999.993/999.990 req/s, 5000 audit/s, and 1.8M audit events
    accepted/exported per round (1,980,000 chain) with zero timeout, loss,
    duplicate or error and `export_verified=true`; interactive p95/p99 were
    14.549/24.212, 15.954/26.381 and 13.257/21.483 ms; audit p95/p99 were
    53.675/72.682, 55.987/88.990 and 48.977/77.460 ms; Postgres RSS stayed
    ≤3,489,660,928 B (<3,758,096,384 B), Postgres CPU was 2.91/3.27/2.95 of
    4.0, storage was 6,092,086,485–6,095,846,613 B (<6,442,450,944 B), and
    ETag/cleanup checks passed. Host compact evidence lives at
    `/data/sshca-loadtest/evidence/t164-official-stage0-5k-20261227T080211Z/`
    and sibling stage directories `t164-official-stage1-20k-*` and
    `t164-official-stage2-50k-*`; S2 report SHA-256 is
    `757a480d439adfbf0ded07d2ff2d436be9b9cf14ad615677a52b9bf3e52a80b0`
    and summary SHA-256 is
    `68d5b6aa0f1fe642c690d7524430c20827e20db2c93ad04f75fbf239d2678b03`.
  - **S3/S4 boundaries**: S3 100k was **not run** and remains pending
    explicit user confirmation; S4 200k is non-blocking legacy stretch; no
    S3 or S4 pass is claimed. Earlier stale query-plan failure evidence is
    historical and was fixed by T171/T172; external htop/console interference
    was a separate environment event avoided by the quiet-VM official rerun;
    the T154 200k CI-scale run failed thresholds and is not a staged/full
    capacity pass.
  - **Remaining deferred/TODO items**: production KMS/HSM automatic key swap
    remains an operator follow-up; macOS remains deferred/manual and is not
    claimed green; Android S14 is not started; manual gates above are not
    executed; Emergency CA remains an optional product v1.1 milestone with
    no v1.5/v1 contract version or endpoints.
  - T156 final verification, CI results and PR merge outcomes are tracked in
    the local `.scratch/s13-handoff.md` handoff and issue
    `https://github.com/wuyuzaddd/ssh-ca-center/issues/175` (final results
    recorded at completion); this document does not claim future T156 branch
    CI or PR merge already ran.
