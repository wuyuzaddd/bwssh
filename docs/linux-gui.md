# Linux GUI (Avalonia): status, approvals, LocalGrant, BreakGlass and notifications

`src/BwSshAgent.Linux` is a standalone `net10.0` Avalonia desktop app for
Linux. It is a thin UI on top of the per-OS-user `ssh-ca-daemon` Unix-socket
JSON-RPC daemon. It does **not** reference `BwSshAgent.Core`, the Windows-only
agent/vault code, and it never reads or persists mTLS private keys, device
certificates, device tokens, approver tokens, LocalGrant signatures or PAM
responses. Windows projects are unchanged (x64/arm64 non-regression); macOS CI
remains deferred/manual (`run_macos=true`) and is not claimed green.

## Vocabulary

- **OS user (uid)**: the local Unix account shown as `name (uid N)`. The uid is
  reported by `daemon.status`.
- **Subject**: the SSH CA identity (`subject_account` / `subject_uuid`) bound to
  the OS user's enrolled device, reported by `device.status`.
- **PAM re-authentication**: an interactive no-echo PASSWORD challenge proxied
  through the daemon `auth.start`/`auth.respond`/`auth.cancel` RPC to the root
  `ssh-ca-pam-helper`. The password is sent only over the same-OS-user Unix
  socket and is never logged, persisted or cached in the GUI.

## Build and test

The Linux solution is independent from `BwSshAgent.sln`:

```sh
dotnet restore BwSshAgent.Linux.sln
dotnet build BwSshAgent.Linux.sln -c Release --no-restore
dotnet test --project tests/BwSshAgent.Linux.Tests/BwSshAgent.Linux.Tests.csproj -c Release
```

The tests are headless and require no display. Windows Core tests also include
the contract-v1.5.0 audit consistency/golden-fixture suite; Linux tests start a
fake daemon on a real Unix domain socket and exercise the production JSON-RPC
client, PAM flow, notification sink and view models: status/trust/device
errors, approval
list/detail display fields, `poll_after_seconds`/`next_cursor` polling, 409
refreshes, APPROVE/DENY PAM challenge/cancel/failure/timeout, remembered
authorization, routing/fallback and single-device/two-person 403/409
classification, LocalGrant list/get/status/enable/reenable/reauth/clear and
confirmation/TTL validation, BreakGlass status/request/renew/reauth/activate/
clear RPC parameters and stable error-code mapping (`-32031`..`-32034`), full
pre-PAM field-format validation, offline activation reason/confirmation/PAM
challenge/cancel/failure and bounded backoff `breakglass.activation_result`
polling (slow success/failure and explicit timeout), confirmation-reset flows,
device-revoked/entitlement-expired/revoked/not-yet-valid disabled states, device lifecycle history/empty state/server
thresholds, nullable `approval_enabled` gating, notifications, UI dispatcher
marshaling/recording-dispatcher guards, action-gate concurrency/reentrancy,
poller lifecycle/auto-refresh/backoff (lock/clear/expiry/revocation without
manual Refresh), shared canonical XDG vectors, PAM dialog close/clear behavior,
and no-secret / no-client-audit checks.

### Linux runtime dependencies

For running/publishing on Ubuntu, install the Avalonia/X11/Skia runtime
libraries (the CI job does the same):

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libfontconfig1 libx11-6 libice6 libsm6 libgl1 libxext6 libxrender1 \
  libxi6 libxcursor1 libxrandr2 libxinerama1 libgtk-3-0t64
```

On releases where the GTK package is still named `libgtk-3-0`, install that
instead. These libraries are not needed for the headless tests.

## Package / run

Self-contained `linux-x64` publish (the same command used by CI):

```sh
dotnet publish src/BwSshAgent.Linux/BwSshAgent.Linux.csproj \
  -c Release -r linux-x64 --self-contained true -p:Version=0.0.0 \
  -o artifacts/linux-x64
./artifacts/linux-x64/BwSshAgent.Linux
```

The CI `linux` job builds the Linux solution, runs the headless tests and uploads
`artifacts/linux-x64` as artifact `bwssh-linux-x64`.

## Daemon connection

The GUI connects only to the same-OS-user daemon socket with newline-delimited
JSON-RPC 2.0 (max 64 KiB per line), opening a fresh connection per call. It
resolves the socket the same way as the daemon:

1. `$XDG_RUNTIME_DIR/ssh-ca/daemon.sock` (the normal systemd `--user` path);
2. if `XDG_RUNTIME_DIR` is unset, `$XDG_STATE_HOME/ssh-ca/run/daemon.sock`;
3. if both are unset, `~/.local/state/ssh-ca/run/daemon.sock`.

The resolver uses the same canonical XDG rules as `ssh-ca-linux` (shared
`testdata/xdg-vectors.json`): environment values are trimmed, non-empty
`HOME`/`XDG_STATE_HOME`/`XDG_RUNTIME_DIR` must be absolute non-root paths,
existing components of `XDG_RUNTIME_DIR` must not be symlinks, an existing
runtime base must be owned by the current OS user (uid), and the nearest
existing ancestor must not be world-writable (`0002`). A private `0700`
directory beneath `/tmp` is allowed; an uncreated path under a world-writable
ancestor such as `/tmp` is rejected. Without `XDG_RUNTIME_DIR` the fallback is
`$XDG_STATE_HOME/ssh-ca/run/daemon.sock` or
`$HOME/.local/state/ssh-ca/run/daemon.sock`. For testing/custom setups, pass an
explicit absolute socket path:

```sh
./artifacts/linux-x64/BwSshAgent.Linux --socket /run/user/1000/ssh-ca/daemon.sock
```

The client enforces a 2 s connect timeout and a 10 s request timeout, validates
the JSON-RPC `2.0` envelope and response id, and maps transport/protocol
failures separately from daemon RPC error codes:

| Daemon RPC code | Client mapping |
|---|---|
| `-32700` | Parse error |
| `-32600` | Invalid request |
| `-32601` | Method not found |
| `-32602` | Invalid params |
| `-32603` | Internal error |
| `-32000` | Application/unavailable error (includes "not enrolled") |
| `-32001` | Unauthorized (HTTP 401 / expired token) |
| `-32003` | Forbidden (HTTP 403) |
| `-32004` | Not found (HTTP 404 / self-only rejection) |
| `-32010`..`-32017` | PAM failure/cancel/timeout/rate-limit/backoff/helper unavailable/invalid state/error |
| `-32020` | PAM re-authentication required or stale for approval decisions |
| `-32021` | Approval conflict (HTTP 409): stale revision, already decided, no longer pending |
| `-32022` | Approval request to the CA timed out |
| `-32030` | PAM re-authentication required for LocalGrant enable/reauth |
| `-32031` | BreakGlass PAM re-authentication required or stale |
| `-32032` | BreakGlass invalid request/confirmation/reason or inactive/revoked/expired entitlement/target/TTL rejection |
| `-32033` | BreakGlass unavailable (CA/cache/PAM/device context unavailable or protected cache state unsafe/corrupt) |
| `-32034` | BreakGlass cache metadata or executable cached certificate unavailable |

RPC methods used by the GUI:

- `daemon.status`, `trust.status` — daemon/contract/trust metadata;
- `device.status`, `device.events` — Subject/device status, server idle
  thresholds, revocation flags and read-only lifecycle history;
- `approval.pending`, `approval.detail` — pending inbox/detail;
- `auth.start`, `auth.respond`, `auth.cancel` — interactive PAM challenge;
- `approval.decide` — signed APPROVE/DENY through the daemon;
- `localgrant.list`, `localgrant.status`, `localgrant.get`,
  `localgrant.enable`, `localgrant.reenable`, `localgrant.reauth`,
  `localgrant.clear` — LocalGrant/auto-sign management;
- `breakglass.status`, `breakglass.request`, `breakglass.renew`,
  `breakglass.reauth`, `breakglass.activate`, `breakglass.activation_result`,
  `breakglass.clear` — BreakGlass status, online cache issuance/renewal,
  re-authentication, daemon-orchestrated offline activation, final activation
  result and cache clear.

The GUI never sends `LOCAL_GRANT`, never writes approval/grant/BreakGlass
activation audit records or device heartbeat/status events, and never calls
`audit.upload`. The GUI does not contact the CA over HTTP and does not read or
write BreakGlass keys/cache files; all BreakGlass state and actions go through
the same-OS-user daemon JSON-RPC socket. The CA/daemon remain the sole authority
for approval/grant/activation audit, routing/fallback, Single-Device Mode,
two-person rules, BreakGlass cache issuance and certificate signing.

## Status, device lifecycle and entry gating

- **Daemon unavailable / empty**: socket missing, connect/request timeout, or
  disconnect, with the `systemctl --user start ssh-ca-daemon.service` hint. OS
  user is still shown with `uid unknown`.
- **Not registered**: `device.status` reports this OS user is not enrolled; the
  UI shows the `ssh-ca enroll --token-file ...` hint and disables approval.
- **Registered**: daemon, OS user (uid), Subject, `device_uuid`,
  `approval_capable`, hostname, last seen/approval, and CA/KRL/trust metadata.
- **Idle thresholds**: prompts and labels use the daemon/server fields
  `approval_idle_revoke_after_seconds` and
  `heartbeat_idle_revoke_after_seconds` with their quotas/assessments
  (`NONE`/`APPROACHING`/`EXPIRED`); 60/30-day defaults are never hard-coded.
  There is no heartbeat endpoint: the GUI only reads server status and never
  writes status/heartbeat/lifecycle events.
- **Revoked / approval_revoked**: the device card shows a clear alert with the
  reason/time, disables the approval entry, and LocalGrant shows that grants
  were cleared and auto-sign disabled.
- **`approval_capable=false`**: the approval entry is disabled with an
  explanation (server reason if present) and no `approval.pending` RPC is
  attempted.
- **`approval_enabled=false`**: explicit false always disables approval even
  without an `approval_disabled_reason`; the server reason is shown when
  present. A missing field remains backward-compatible (allowed unless a
  disabled reason is present).
- **Device event history**: `device.events` is shown newest-first with
  pagination via `next_cursor`; an empty stream shows
  `No device lifecycle events.` as a valid empty state.

## Approvals

The approvals card shows pending requests and a detail panel. Every field is
from the daemon snapshot:

- Subject, Initiator (hostname/IP/account/device), Target, TransportHop,
  App_Context/source, Principals, PublicKey algorithm/fingerprint, risk
  level/flags, attestation, policy ID/reasons, TTL/effective TTL,
  certificate purpose, connection mode, status, **revision**, **expiry** and
  **remembered_authorization** (`matched`/scope, local hint only);
- display-only **routing** (`approver_device_text`, designated device/this
  device/no designated device) and **Approval Fallback** phase/countdown from
  `approval_fallback_at`/`routing`, computed with the server-aligned time. The
  GUI never opens fallback locally and never invents broadcast targets,
  `required_approvals` or `single_device_mode`.

Polling follows the daemon `poll_after_seconds` (1–60) and `next_cursor`: the
next poll uses the returned cursor and refreshes from the first page after the
cursor reaches `none`. A detail or decision 409 conflict refreshes the pending
list (and detail) and asks the user to review the latest revision before
retrying; stale revision decisions are never silently overwritten.

The main window owns a single polling loop started on `Opened` and cancelled on
`Closed` (the CTS is created before the first await and disposed by the loop; a
closed flag prevents late starts or RPCs after close). While open it polls
`device.status` and `localgrant.status` every 5 s (configurable) and approvals
per `poll_after_seconds`; failures back off from 5 s up to 30 s. Lock/clear,
expiry and device revocation therefore update the UI without manual Refresh,
and successful approval/LocalGrant actions trigger an immediate refresh.
Background loading/polling is reported separately from the action gate
(`Approval.IsLoading`/`IsActionBusy`, `LocalGrant` buttons bound to
`ActionButtonsEnabled`), so a poll never disables APPROVE/DENY or drops a
decision; concurrent mutations are rejected early while the action semaphore is
held. All UI-bound ViewModel/collection/property updates are marshaled through
the injectable `IUiDispatcher` seam (Avalonia `Dispatcher.UIThread` in
production, recording dispatcher in tests); transport calls may keep
`ConfigureAwait(false)`. `approval_enabled` is nullable: explicit `false`
always disables the approval entry, explicit `true` allows it (subject to
`approval_capable`/revocation gates), and a missing field keeps compatibility
(allow unless `approval_disabled_reason` is present).

### APPROVE / DENY and PAM re-authentication

- **APPROVE** uses the selected revision and optional reason; the optional
  "Remember this approval" sends audit-only `remembered_authorization`
  (`enabled`, scope, TTL). **DENY** requires a non-empty reason client-side.
- Every decision first runs the daemon PAM PASSWORD challenge. The dialog uses
  no-echo input for non-echo challenges; cancel sends `auth.cancel` and
  failure/cancel/timeout/helper-unavailable stops before any
  `approval.decide` RPC. The password is never written to disk, logs, UI state
  or notifications.
- `approval.decide` goes only through the daemon, which signs
  `request_id + "\n" + revision + "\n" + decision` with the enrolled device key
  and adds the idempotency key. The GUI displays clear messages for:
  - routing/fallback 403/409 (designated device exclusive window, fallback
    eligibility);
  - Single-Device Mode and two-person 403/409;
  - revision conflict / no longer pending / 404 refresh;
  - 401 approver token errors (refresh short-lived IdP/MDM token);
  - `-32020` re-authentication required/stale;
  - `-32022` timeout with outcome unknown and a refreshed list.
- The UI explicitly states **永久批准 ≠ 永久证书** — approval and remembered
  authorization never extend certificate TTL or bypass CA policy.

## LocalGrant and auto-sign

The LocalGrant card manages remembered authorization without exposing secrets:

- Shows non-secret `auto_sign_enabled`, `requires_reauth`/reauthenticated,
  current/default/min/max TTL (1–1440 min, default 15, max 24h), active grant
  count, last clear reason/time, last re-auth purpose/time, runtime store path,
  and grants with exact scope (device/process/Target/Principal/key fingerprint),
  issued/expiry and remaining time. Signature material, private keys and tokens
  are never returned to or displayed by the GUI.
- **Enable / Re-enable auto-sign** requires an explicit secondary confirmation
  dialog plus PAM re-authentication and a valid TTL before calling
  `localgrant.enable`/`localgrant.reenable` with `confirmed=true`. Cancel,
  failure or invalid TTL changes nothing.
- **Re-authenticate** (`manual`, `unlock`, `resume`) runs PAM then
  `localgrant.reauth`; it satisfies the post-clear requirement without
  re-enabling disabled auto-sign by itself.
- **Clear / Clear + disable auto-sign** calls `localgrant.clear`
  (`disable_auto_sign`), removes grants from the list, reports
  `cleared_grants`, and reminds the user that PAM re-authentication is required
  before auto-sign is used again.
- Runtime-only and expiry notices are always shown; lock/idle/suspend/unlock/
  resume/logout/device-revocation/identity-change/manual-clear reasons are
  explained. Manual clear and lock/revoke hints also mark that PAM is needed.
- Auto-sign scope is exact; a new process/Target/Principal/key fingerprint
  mints a new grant. The UI states **永久批准 ≠ 永久证书**.

## BreakGlass emergency cache and offline activation

The BreakGlass card is a thin Avalonia UI over the T136 daemon RPC contract
(contract v1.5.0). Emergency CA is an optional product v1.1 milestone (not a
contract version; no endpoints in v1.5/v1) and is not used; the GUI never calls
CA HTTP endpoints, never reads/writes keys or the encrypted cache, and never
creates BreakGlass activation audit events itself.

- **Status**: displays non-secret `initialized`/`cached`, cache state (no cache,
  valid, expired, revoked, unavailable/error), entitlement ID/status/window/
  source/enabled, allowed target UUIDs, target UUID/hostname/IP, principal,
  cached `request_id`, serial, public-key fingerprint, validity, issued/last
  renewed/next renewal timestamps, `last_reauth_at`, `reauth_required` and
  sanitized `last_error`. Private keys, master keys, bearer tokens and
  certificate lines never cross RPC or appear in the UI/logs/notifications.
- **Disabled/alert states**: device revocation (from `device.status`) disables
  request, renewal, re-auth and activation and shows an alert with the reason;
  entitlement `REVOKED`/`EXPIRED`/`SCHEDULED` or an expired/not-yet-valid
  cached certificate disables renewal and activation with an explanatory alert.
  Normal activation is enabled only for an effective ACTIVE entitlement plus an
  executable, unexpired cached certificate; the daemon/service layer still
  records contract failure events when called directly. `Clear` remains
  available as the local recovery action. Daemon unavailable/transport errors
  and `-32031`..`-32034` are classified with safe messages.
- **Request**: the form takes `entitlement_id` (1–128 chars matching
  `^[A-Za-z0-9._:-]+$`), canonical target UUID, target hostname (1–253),
  target IPv4/IPv6, SSH principal (not a UUID), optional TTL (default `86400`,
  validated `300..604800`) and an explicit confirmation checkbox. Unchecked
  confirmation or any invalid field/TTL is rejected before any PAM prompt or
  RPC. The GUI runs the existing PAM `auth.start`/`auth.respond`/`auth.cancel`
  flow, then calls `breakglass.request` with `confirmed=true` and exact
  parameters, applies the returned status and refreshes.
- **Renew**: requires explicit confirmation plus fresh PAM re-authentication
  before calling `breakglass.renew{confirmed:true}`; the button and pre-PAM
  gate require an initialized, cached executable certificate with an ACTIVE
  entitlement and no expired/not-yet-valid certificate. Automatic 6-hour renewal
  runs inside the daemon; the UI only displays `next_renewal_at` and
  `reauth_required` (paused when local re-auth is older than 24h or
  locked/suspended). `breakglass.reauth` refreshes local re-auth metadata after
  PAM without contacting the CA; lock/idle is handled by the daemon and shown
  via `reauth_required`. Request, renewal and activation attempts reset both
  confirmation flags/checkboxes after success, failure or cancellation.
- **Offline activation**: the reason must be 1–1024 Unicode characters with no
  NUL/CR/LF; invalid reasons are rejected client-side before PAM/RPC. The
  activation checkbox is passed as `confirmed`; declining confirmation with a
  valid reason and eligible cache still calls
  `breakglass.activate{reason, confirmed:false}` so the daemon can record a
  FAILED `BREAK_GLASS_ACTIVATION` audit event when cache metadata exists (no
  cache returns `-32034` with no event, and no PAM prompt is started). With
  confirmation accepted, `breakglass.activate` returns either a final result or
  a daemon-orchestrated PENDING PAM challenge (`activation_id`, `auth_id`,
  `challenge`); the GUI reuses the no-echo PAM dialog and drives
  `auth.respond`/`auth.cancel`, then polls `breakglass.activation_result` until
  a final `SUCCEEDED`/`FAILED` result or an explicit bounded deadline. Polling
  uses configurable/testable exponential backoff rather than a fixed ~500 ms
  cap, so a slow daemon that is still `PENDING` is never misreported as
  `FAILED`; an exceeded deadline is displayed as an explicit `TIMEOUT` while
  the daemon retains ownership of the activation outcome. Success displays the
  agent socket, certificate file, serial, validity and fingerprint for SSH;
  failure/cancel/timeout displays the safe daemon-reported reason and refreshes
  status. The GUI never self-reports `Reauthenticated=true` and never writes
  activation events.
- **Clear**: confirmed in the UI, calls `breakglass.clear`, removes the
  emergency key/cache/agent entry through the daemon and refreshes to
  `initialized=false`/`cached=false`; all mutating actions are gated by the
  action-busy state.
- **Polling/notifications**: the main open-window poller also polls
  `breakglass.status` every 5s (with backoff) and action completions trigger an
  immediate refresh; toasts report request/renew/reauth/activation/clear
  success and PAM/daemon failures without secrets.

## Notifications

An in-window toast/banner (with window title prefix) is shown for:

- new pending approvals (each request ID notifies once; pagination does not
  duplicate), and
- decision outcomes (approved/denied/issued, certificate ready/pending);
- decision failures, PAM cancel/failure/timeout, LocalGrant enable/clear
  results, BreakGlass request/renew/re-auth/activation/clear outcomes and
  failures, and device lifecycle warnings (revoked/approval_revoked/idle
  approaching/expired).

Notifications are informational only, contain no secrets/tokens/private keys,
and never trigger or repeat approval/grant/BreakGlass audit writes.

## S11 acceptance, headless operation and platform scope

- The Linux GUI is optional. When it is closed or absent, the per-OS-user
  `ssh-ca-daemon`, `ssh-ca` headless CLI, system `ssh` through the daemon
  agent, approval/PAM re-auth, LocalGrant auto-sign, audit upload and read-only
  trust status all continue to work. GUI processes never own or unlock daemon
  state.
- Windows and Linux audit field consistency is checked in
  `tests/BwSshAgent.Core.Tests/AuditContractConsistencyTests.cs`: actual
  client-emitted `AuditEvent`s validate against the copied contract-v1.5.3
  schemas (wire frozen at contract-v1.5.0) and golden examples, and against the shared
  `golden/client-audit-fields.json` field fixture. Clients emit only
  request/issuance/terminal events with no `APPROVAL_*` event types and no
  `Grant_ID`/`Grant_Type`/`Local_Grant_Status`/`Auto_Sign` fields; the CA is
  the sole approval/grant audit source.
- Linux systemd user/root-helper unit installation, upgrade/rollback and
  troubleshooting live in the sibling `wuyuzaddd/ssh-ca-linux` repository
  (`docs/systemd.md`); the GUI only connects to
  `$XDG_RUNTIME_DIR/ssh-ca/daemon.sock` as the same OS user (uid).
- **macOS remains deferred**: S11/S12 do not change or claim the macOS app or
  macOS CI. The macOS CI job stays manual (`run_macos=true`) and is not
  required or claimed green for Linux GUI BreakGlass acceptance; Emergency CA
  remains an optional product v1.1 milestone (not a contract version, no
  endpoints in v1.5/v1) and is not used by Linux BreakGlass.

## Troubleshooting

| Symptom | Likely cause | Resolution |
|---|---|---|
| Daemon unavailable / timeouts | `ssh-ca-daemon` not running, socket path mismatch, config error | `systemctl --user status ssh-ca-daemon.service`; `ssh-ca daemon status`; confirm `$XDG_RUNTIME_DIR/ssh-ca/daemon.sock` or pass `--socket` |
| Approval card disabled with explanation | `approval_capable=false`, non-GUI device, device revoked, approval capability revoked | ask CA/MDM to designate/reassign an approval device and re-enroll/refresh; do not bypass locally |
| Pending approvals error `401` | missing/invalid/expired short-lived approver token or fingerprint mismatch | provision a fresh PASSWORD approver JWT bound to this device UUID/mTLS fingerprint; check clock |
| Pending/detail/decision `403` | routing/fallback exclusive window, Single-Device Mode, two-person rule, capability denied | follow the routing/fallback text and CA policy; use the designated device or wait for server fallback |
| Decision `409` / revision conflict | request changed, already decided, expired/purged | the list refreshes automatically; select the request again, review the latest revision and retry |
| Decision `-32020` | PAM auth missing/stale or session locked/suspended | unlock/resume and complete the PAM dialog; re-auth if needed |
| PAM dialog fails/cancels/times out | wrong password, user cancel, timeout, rate limit/backoff, helper down | check `systemctl status ssh-ca-pam-helper.service`, `ssh-ca auth status`; wait for retry window; no decision/grant change was sent |
| Decision timeout `-32022` | CA slow/unreachable or timeout too short | outcome unknown: review refreshed pending list/CA before retrying; do not blindly repeat |
| LocalGrant auto-sign disabled after restart/lock | runtime-only grants are cleared on daemon start/reboot/lock/suspend/logout/revocation | unlock/resume, re-authenticate, then confirm Re-enable/Enable with PAM |
| LocalGrant `-32030` | PAM re-authentication required/stale for enable/reauth | complete the PAM dialog (unlock/resume first if locked) |
| LocalGrant rejection `LOCAL_GRANT_INVALID: ...` | CA rejected expired/changed scope, signature or policy | check clock/scope; clear grants and re-enable/re-authenticate; inspect CA audit reasons |
| BreakGlass `-32031` | fresh PAM re-authentication missing/stale (>5m) or locked/suspended | unlock/resume, complete the PAM dialog and retry; after 24h use `ssh-ca breakglass reauth` |
| BreakGlass `-32032` | invalid parameters/confirmation/reason, inactive/revoked/expired entitlement, target/TTL rejection | verify entitlement ACTIVE, target UUID allowed, TTL 300–604800, reason 1–1024 without NUL/CR/LF and confirmation checked |
| BreakGlass `-32033` | CA/cache/PAM/device context unavailable or protected cache state unsafe/corrupt | check `$XDG_STATE_HOME/ssh-ca/breakglass` ownership/modes (0700/0600), `systemctl status ssh-ca-pam-helper.service`; clear and re-request after investigating |
| BreakGlass `-32034` | no cache metadata or no executable cached certificate | request a BreakGlass cache while the CA is online first; clear/request again after revocation |
| Device revoked/approval_revoked or idle prompts | server revoked device/capability or server thresholds reached | re-enroll/reassign device; event history is read-only — the GUI never forges heartbeat/status |
| Trust unavailable | system `ssh-ca-trust-sync` has not written `/var/lib/ssh-ca/trust/status/status.json` | check `ssh-ca-trust-sync.service` and `ssh-ca trust status` |
| GUI fails to start on minimal Ubuntu | missing Avalonia/X11/GTK runtime libraries | install the packages listed above |
| Custom socket needed | non-default daemon socket | pass absolute `--socket PATH` |

If the GUI shows **Not registered**, enroll as this OS user:
`ssh-ca enroll --token-file /run/secrets/ssh-ca-enrollment-token`.
