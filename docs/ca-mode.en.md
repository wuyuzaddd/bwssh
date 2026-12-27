# CA mode configuration and operations (Windows)

> Windows installer, upgrade/rollback and samples: see [ca-mode-deployment.en.md](ca-mode-deployment.en.md).

[中文](ca-mode.md)

In CA mode bwssh stops reading long-lived private keys from Bitwarden. Instead it:

1. enrolls the device with a one-time MDM token and receives an mTLS device certificate and a short-lived device token;
2. generates a **memory-only Ed25519 key** for the connection (or when the cached certificate is about to expire);
3. requests a 60–3600 second user certificate from the enterprise CA;
4. hands the certificate to `ssh` and signs authentication with the ephemeral key;
5. writes issuance/denial/timeout events to a local audit outbox, signs batches and uploads them to the CA.

Contract version: CA API / audit events **v1.5.0** (`ssh-ca-center`, including BreakGlass). CA mode ships in the Windows desktop app; the macOS app still uses Bitwarden.

> Scope: the S9/S10 automated end-to-end tests stop at **agent sign** (CI does not start a real `sshd`). A real SSH login is covered by the [manual acceptance](#manual-ssh-acceptance) steps below.

## 1. Configuration at a glance

| Location | Contents |
| --- | --- |
| `%LOCALAPPDATA%\BwSshAgent\settings.json` | `Mode` = `CA`, `CaManifestPath` = path to the manifest, `LocalGrantMinutes` = LocalGrant lifetime (1-1440 minutes, default 15) |
| manifest (provisioned by MDM) | CA URL, pinned TLS CA bundle + SHA-256, targets.json, enrollment token source, optional approver token source, Subject profile |
| `targets.json` (provisioned by MDM) | SSH destination → `Target_UUID` / IP / Principal / transport hop |
| `%LOCALAPPDATA%\BwSshAgent\ca\ca-identity.dat` | DPAPI (CurrentUser) protected identity blob: mTLS PFX, device token, device UUID |
| `%LOCALAPPDATA%\BwSshAgent\ca\local-grants.dat` | DPAPI (CurrentUser) protected LocalGrant ciphertext (never survives a process restart; cleared immediately on lock/exit/revocation) |
| `%LOCALAPPDATA%\BwSshAgent\ca\break-glass.dat` | DPAPI (CurrentUser) protected BreakGlass dedicated emergency Ed25519 key, cached certificate and metadata (persists across restarts; deleted on explicit clear/revocation) |
| `%LOCALAPPDATA%\BwSshAgent\ca\audit-outbox\` | CA audit outbox (DPAPI-protected JSONL/JSON on Windows) |
| `%LOCALAPPDATA%\BwSshAgent\audit\` | Local desktop approval/signing audit JSONL (30-day retention by default; separate from the CA outbox, never uploaded) |

`settings.json` example:

```json
{
  "Mode": "CA",
  "CaManifestPath": "C:\\ProgramData\\bwssh\\manifest.json",
  "LocalGrantMinutes": 15
}
```

S10 approval inbox/routing, LocalGrant auto-sign and device lifecycle all work under the same CA configuration; there is no extra server URL or token-issuance endpoint. `approver_token_file`/`approver_token_env` only supplies short-lived approver JWTs maintained externally by enterprise IdP/MDM. The client reads them fresh for each approval and never caches, writes or logs them. S10 automated tests use a mock IdP to issue test JWTs; production IdP integration is out of scope for S10.

You can also choose CA under Settings → credential source, enter the manifest path and press “Enroll / re-enroll device”. A misspelled mode never falls back to Bitwarden: signing is disabled and the configuration error page is shown.

### Startup and fail-closed behaviour

- CA mode never asks for a Bitwarden login.
- A missing manifest, invalid paths, a bundle digest mismatch or unparsable targets leads to the configuration error page; no certificate is issued.
- With no device identity, an expired token, or a CA 401/403, the UI says enrollment is required and every signing request fails closed (`ssh-add -L` is empty).

## 2. Manifest format

Path fields resolve relative to the manifest directory.

```json
{
  "ca_base_url": "https://ca.corp.example.com",
  "tls_ca_bundle": "ca-bundle.pem",
  "tls_ca_bundle_sha256": "9f2c...64-hex...",
  "targets": "targets.json",
  "targets_sha256": "4a7d...64-hex...",
  "enrollment_token_file": "enroll.token",
  "hostname": "win-alice-01.corp.example.com",
  "device_uuid": "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
  "profile": {
    "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
    "subject_account": "alice@corp.example.com",
    "subject_type": "HUMAN",
    "initiator_ip": "10.10.20.15",
    "initiator_account": "CORP\\alice",
    "approver_device_uuid": "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
    "ttl_seconds": 300
  }
}
```

| Field | Required | Description |
| --- | --- | --- |
| `ca_base_url` | yes | Must be `https://`; embedded credentials are rejected |
| `tls_ca_bundle` | yes | PEM with one or more roots; relative to the manifest |
| `tls_ca_bundle_sha256` | yes | SHA-256 over the **raw bundle bytes**, 64 lowercase/uppercase hex; no TOFU |
| `targets` | yes | Path to targets.json |
| `targets_sha256` | no (recommended) | SHA-256 over the **raw targets.json bytes**; when present a mismatch fails closed so the target map cannot be swapped |
| `enrollment_token_file` | one of | One-time token file; deleted after it is read |
| `enrollment_token_env` | one of | Read the one-time token from an environment variable; mutually exclusive with the file |
| `approver_token_file` | no | Short-lived approver JWT maintained by the enterprise IdP/MDM (owner-only); read fresh for each approval, never cached or written by bwssh |
| `approver_token_env` | no | Read the short-lived approver JWT from an environment variable; at most one of file/env may be set |
| `device_uuid` | no | MDM-assigned device UUID; generated and persisted on first enrollment when omitted |
| `hostname` | no | Hostname used for enrollment; defaults to `Environment.MachineName` |
| `profile` | yes | Audit Subject configuration, see below |

`profile` fields:

| Field | Required | Description |
| --- | --- | --- |
| `subject_uuid` | yes | Real user/service UUID for audit; must **not** equal the device UUID |
| `subject_account` | yes | For example `alice@corp.example.com` |
| `subject_type` | yes | `HUMAN` or `SERVICE` |
| `subject_owner_uuid` | SERVICE only | Required for SERVICE, forbidden for HUMAN |
| `initiator_ip` | yes | This machine's workspace IP (audit `Initiator_IP`) |
| `initiator_account` | no | Local account name |
| `approver_device_uuid` | no | Approval device UUID (audit only) |
| `ttl_seconds` | no | Requested TTL, default 300; clamped to 60–3600 |
| `principals` | no | Default principals when the SSH command has no user and the target has none |

### TLS trust and pinned digest

- Only certificates under `tls_ca_bundle` are trusted, using a custom-root chain build. There is no fallback to the Windows machine store.
- The bundle SHA-256 must match the MDM value byte for byte (line endings, BOM or encoding changes fail the check).
- Compute the digest in lower-case hex:

  PowerShell:

  ```powershell
  (Get-FileHash -Algorithm SHA256 .\ca-bundle.pem).Hash.ToLowerInvariant()
  ```

  Linux/macOS:

  ```sh
  sha256sum ca-bundle.pem
  ```

### File permissions

- manifest, targets.json and the TLS bundle must be readable by the client but **not writable by ordinary users**:
  - Windows: the file itself must not be a symlink/reparse point, and no ancestor directory may be a reparse point. The file DACL must not grant rights that can replace its contents (`WriteData`/`AppendData`/`Delete`/`ChangePermissions`/`TakeOwnership` and similar) to `Everyone`, `Authenticated Users`, `Users` or `Anonymous`. For a **directory** only entry-replacement rights are dangerous (`Delete`/`DeleteSubdirectoriesAndFiles`/`ChangePermissions`/`TakeOwnership`); `CreateFiles`/`WriteData`/`CreateDirectories`/`AppendData` only add entries inside the directory and cannot delete or rename the directory itself, so the `WD` inherited from `C:\Users` and the `AD` inherited from `C:\ProgramData` are accepted. `Modify`/`FullControl` are **composite rights**: they are rejected because they include `Delete`/`ChangePermissions`, not because a composite value is confused with the primitive bits. An administrator or SYSTEM may own and provision the file, so an admin-owned `C:\ProgramData\bwssh\` deployment is expected; the client validates the ACL through the opened handle, walks every ancestor directory, and does not require the file owner to be the logged-in user.
  - Linux/macOS: the file itself must not be a symlink; legitimate system symlink ancestors (for example macOS `/var` → `/private/var` or the `/tmp` link) are resolved to the real path and the real chain is validated. Ancestor directories must not be group/other writable unless the directory has the sticky bit, and a sticky ancestor must be owned by the current user or root. **Sticky detection follows the resolved chain**: only when a sticky ancestor (for example `/tmp`) exists on the resolved chain must every component below that sticky boundary — all intermediate directories and the trust-root **file itself** — also be owned by the current user or root, so another account cannot replace an entry or file it controls. A link inside `/tmp` that resolves to an external non-sticky path is judged by the plain non-sticky rules; the link's own location does not impose the owner rule on that external path. Non-sticky ancestors only need the group/other write bits clear, so a root-, admin- or service-owned `0755` MDM directory is valid — an **accepted trade-off**: that owner (usually an administrator or service account) can still rename or replace directory entries it owns; the client treats “owned and provisioned by an admin/service account” as a trusted deployment instead of claiming no replacement is possible. Symlinks owned by another user are still rejected so they cannot be retargeted (`chmod 644` or stricter for files, `chmod 755` or stricter for directories). The token still requires `0600`.
- The bundle uses the same trusted-configuration rule as the manifest and targets: an MDM-managed admin directory is valid, but writes by untrusted principals are rejected, and the pinned `tls_ca_bundle_sha256` is still mandatory.
- Windows: the token file referenced by the manifest has its ACL tightened to the current account before reading; the token is readable only by the current user.
- Linux/macOS (tests and troubleshooting): the token must be `0600` or startup fails closed.
- Set `targets_sha256` in the manifest to pin the targets.json contents as well.

### Enrollment token formats

Two forms are accepted:

1. **Opaque token**: a single string (32–8192 printable ASCII visible characters, `0x21`–`0x7E`) with no internal structure. The token is sent verbatim in the HTTP `Authorization` header, so non-ASCII characters, control characters, whitespace, U+FFFD replacement characters and invisible format characters are rejected; the length is counted in Unicode code points, not UTF-16 code units.
2. **JSON token descriptor**, for MDM that also binds a Subject:

   ```json
   {
     "token": "opaque-token-value-at-least-32-chars",
     "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
     "expires_at": "2026-12-13T12:00:00Z"
   }
   ```

   - `subject_uuid` is optional; when present it must equal the manifest `profile.subject_uuid` or the client refuses locally before any request.
   - `expires_at` is optional; an already-expired descriptor is refused locally.
   - The descriptor is only a local consistency/expiry check; the CA still validates the token itself.
   - File encoding: UTF-8 (a BOM is tolerated), and UTF-16LE/BE with an `FF FE`/`FE FF` BOM so PowerShell 5.1 `Set-Content -Encoding Unicode` can write the descriptor directly; truncated or invalid UTF-16 fails with a clear error and the token file is not deleted.
   - Both forms are single-use: the file is deleted or the environment variable cleared immediately after reading, and the value is never logged or written to settings.
   - The client does not support token refresh, revocation or reuse; after a 401/403 or expiry, MDM must provision a new token.

> **Client token charset constraint (retained in contract v1.5.0 from v1.4.0)**: both the enrollment token and the CA-issued device token are sent verbatim in the HTTP `Authorization: Bearer` header, so the client accepts only **printable ASCII visible characters (`0x21`–`0x7E`, 32–8192 code points)**. If the CA returns a `device_token` containing non-ASCII characters, whitespace or control characters, enrollment is rejected before anything is persisted (`device_token is malformed`); a malformed token already stored in `ca-identity.dat` is treated as an unsupported record and re-enrollment is required. The contract now documents this restriction via the description-only follow-up wuyuzaddd/ssh-ca-center#107 (no semantic version change).

### Enrollment token lifecycle

- Provisioned by MDM/CMDB and **single-use**. The token file is deleted and the in-memory value cleared whether enrollment succeeds or fails.
- A CA 401/403 means the token was already used, expired or bound to another subject. MDM must issue a new token; the client never retries or refreshes it.
- The device token has its own expiry. Once it expires, `EnrollmentRequired` becomes true and the device must enroll again.

## 3. targets.json format

CA mode never invents target UUIDs or IPs. An unmapped destination fails the SSH connection with an explicit error.

```json
{
  "version": 1,
  "targets": [
    {
      "target_uuid": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
      "hostname": "prod-db-01.corp.example.com",
      "ip": "10.0.30.8",
      "match": ["prod-db-01", "prod-db-01.corp.example.com", "10.0.30.8"],
      "principals": ["deploy"],
      "principal_map": { "alice": "deploy" },
      "transport_hop": {
        "uuid": "1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d",
        "hostname": "bastion-a.corp.example.com",
        "ip": "10.0.40.5",
        "match": ["bastion-a", "jump.corp.example.com"]
      }
    }
  ]
}
```

| Field | Required | Description |
| --- | --- | --- |
| `version` | yes | Only `1` is supported |
| `target_uuid` | yes | Canonical UUID shared with CMDB/CA; never generated locally |
| `hostname` | yes | Target hostname for audit/certificate (RFC 1123) |
| `ip` | yes | Target IP for audit |
| `match` | no | Hostnames/IPs/aliases the `ssh` command may use; `host:port` is supported; defaults to `[hostname, ip]` |
| `principals` | no | Default principals when no SSH user is present |
| `principal_map` | no | SSH user → certificate principal, e.g. `alice → deploy` |
| `transport_hop` | no | `ssh -J` mapping; required when `-J` is used |
| `transport_hop.uuid/hostname/ip` | required with a hop | Audit `TransportHop_*` |
| `transport_hop.match` | no | Hostnames/IPs accepted for `-J`; defaults to `[hostname, ip]` |

Matching rules:

- `match` is case-insensitive; the same hostname mapped to two different `target_uuid`s is a configuration error.
- Ports can be written as `prod-db-01:2222`; the default is 22.
- The `ssh -J` host must match `transport_hop.match`, otherwise issuance is refused (audit fields are never fabricated).
- Principals are target account names, never UUIDs. Certificate principals, Key ID and Comment never contain the device UUID.

## 4. Certificate lifecycle

1. When `ssh` asks for identities (`ListAsync`), bwssh resolves the destination from the process chain (`user@host[:port]`, `ssh://`, `-J`).
2. It resolves the target in `targets.json`, generates an ephemeral in-memory Ed25519 key, sends `POST /v1/certificates` and polls `GET /v1/certificates/{request_id}` (ETag / 304 / long polling).
3. Only `ISSUED` installs a certificate. `DENIED` / `EXPIRED` / `CANCELLED` / `FAILED` end the request with a UI status and nothing is installed.
4. A certificate is reused for the same target, connection mode and principal set while it has more than 60 seconds left.
5. Certificates are no longer used 30 seconds before expiry; the next connection requests a new one.
6. Manual, idle or screen-lock locking destroys every ephemeral key and certificate immediately. `ssh-add -L` becomes empty and signing fails.
7. An expired device token or a CA 401/403 destroys all ephemeral keys and enters “enrollment required” until MDM re-enrolls the device.

Requested TTLs are clamped to the contract window (60–3600 s); the CA may return a stricter validity. bwssh verifies the returned key id, fingerprint, validity and principals against the response and discards mismatches.

## 5. Audit outbox, upload and retention

- Location: `%LOCALAPPDATA%\BwSshAgent\ca\audit-outbox\` (`pending.jsonl`, `rejected.jsonl`, `inflight.json`). On Windows records are DPAPI-protected; tokens, private keys and certificate blobs are never written.
- The client records only its own state transitions: `REQUEST_RECEIVED`, `CERTIFICATE_ISSUED`, `ISSUANCE_FAILED`, `REQUEST_EXPIRED`, `REQUEST_CANCELLED` (fields follow `audit-event.schema.json`, SchemaVersion `1.0`). Approval/authorization/revocation audit is authoritative only on the CA; the client never sends or forges `APPROVAL_*`, `LOCAL_GRANT` or `AUTO_SIGN` events and never adds `Grant_*`/`Auto_Sign` fields to its own events.
- Outbox limits: **5000 events / 4 MiB / 7 days**. The oldest events are dropped first; corrupt records go to `rejected.jsonl` (max 1000 events / 1 MiB).
- Each batch:
  - `batch_id` doubles as the `Idempotency-Key`;
  - the registered device ECDSA P-256 key signs the RFC 8785 canonical `{batch_id, device_uuid, sent_at, events}`;
  - `signature.key_id` = device UUID, algorithm `ECDSA_P256`, `batch_hash` = SHA-256 of the canonical bytes;
  - retries reuse the same `batch_id`, so a crash/restart cannot upload two different bodies under one id.
- Upload points: before the first issuance of a connection, after each recorded event, on lock, on exit and during the minute timer. Transport failures use exponential backoff (max 3 attempts); a 413 splits the batch and retries.
- The CA deduplicates by `batch_id` / `event_id`; successfully uploaded events are removed locally.

### 5.1 Retention: the 30-day local audit log and the 7-day CA outbox are distinct stores

The architecture's “local audit log 30 days” and “CA audit outbox 7 days / 5000 events / 4 MiB” describe two separate local stores and must not be conflated:

| Store | Purpose/content | Retention and limits | Uploaded? |
| --- | --- | --- | --- |
| `%LOCALAPPDATA%\BwSshAgent\audit\audit-YYYYMMDD.jsonl` | Local desktop approval/signing history (including non-CA Bitwarden mode) shown in the in-app Audit page | **30 days** (`AuditLog.RetentionDays`), daily files, cleaned locally | No |
| `%LOCALAPPDATA%\BwSshAgent\ca\audit-outbox\` | CA-mode pending upload queue, only `REQUEST_RECEIVED`/`CERTIFICATE_ISSUED`/terminal events | **7 days / 5000 events / 4 MiB** (oldest dropped); `rejected.jsonl` 1000 events / 1 MiB | Yes, signed batch upload to the CA |

CA-side retention for approval, LocalGrant/auto-sign and device lifecycle belongs to the CA/WORM (architecture hot 1 year, WORM 7 years); the client outbox is only a 7-day offline buffer and deletes events after upload. Neither local store contains tokens, private keys or plaintext certificates. Check which directory you are inspecting when troubleshooting audit retention.

## 6. Approval inbox, routing and device lifecycle (Windows)

> **Permanent approval ≠ permanent certificate**: remembering an authorization only affects local prompting; it never extends or changes the CA-issued certificate TTL and is not a server-side long-lived grant.

In CA mode, a device with `approval_capable=true` shows an Approvals page in the navigation (configure `approver_token_file` or `approver_token_env` in the manifest). The enrollment response's `client_type` and `approval_capable` are decided only by the CA; local configuration cannot turn a non-GUI or revoked device into an approval device.

### 6.1 Inbox and decisions

- List: `GET /v1/approvals/pending`, following `next_cursor` through every page and refreshing automatically after the server's `poll_after_seconds` (1–60 s); detail `GET /v1/approvals/{request_id}` refreshes the latest `revision`.
- Detail shows Subject, Initiator, Target, TransportHop, App_Context/Source, principals, the public-key algorithm and SHA-256 fingerprint (never the full public key or private key), risk, revision, expiry, policy and `remembered_authorization` matched/scope, and displays “Permanent approval ≠ permanent certificate”.
- Decision: `POST /v1/approvals/{request_id}/decision` is gated by a Windows Hello local prompt first. The body always carries `approver.auth_method=WINDOWS_HELLO`, a base64 signature assertion made with the enrolled device key over UTF-8 `request_id + "\n" + decimal(expected_revision) + "\n" + decision`, and `Idempotency-Key`. DENY requires a reason. The client never sends `LOCAL_GRANT`.
- The short-lived JWT from `approver_token_file`/`approver_token_env` must carry `sub`, `device_uuid`, `amr=WINDOWS_HELLO`, `auth_time`, `aud` and `exp`, TTL ≤ 5 minutes and may bind to the device mTLS certificate fingerprint; it is read fresh for each approval. bwssh never persists or logs it and adds no CA token endpoint. S10 tests use a mock IdP/provider to issue test JWTs; production IdP integration is out of scope for S10.
- 401 (invalid/expired approver token), 403, 409, 422, timeout and CA-unreachable all produce distinct safe errors that never contain tokens or key material.

### 6.2 Routing, Approval Fallback and Single-Device / two-person rules

- Routing display: shows `approver_device_uuid` and `approval_fallback_at`. When no Approver Device is designated, the UI shows the self-approve default / pending-routing state; otherwise it shows the designated UUID and whether it is this device, without broadcast wording.
- **15-second fallback window**: by default the CA opens Approval Fallback to other GUI Clients of the same Subject after the designated Approver Device has not responded for 15 seconds (countdown against `approval_fallback_at` aligned via `server_time`). Decisions inside the window are rejected by the CA with 403 and show an explicit routing/fallback error; after the window the UI shows Approval Fallback open and other GUI Clients of the same Subject may approve. Whether fallback is allowed and its actual window are CA policy; the client never allows it locally.
- **Single-Device Mode and two-person approval**: enforced entirely CA-side; the client neither sends nor parses `required_approvals`/`single_device_mode` (absent from v1.5.0) and only renders server status and errors. 403 (routing, fallback not open/disabled, cross-Subject, no permission, Single-Device/two-person rejection) and 409 (revision conflict/already decided/duplicate approval/Single-Device or two-person conflict) all show clear messages; 409 refreshes the list/detail so the user acts on the latest revision.
- **Non-GUI / not approval-capable**: a device whose `client_type` is not a GUI Client or whose `approval_capable=false` is refused before any network request with a clear reason; only the CA enrollment result grants approval capability.

### 6.3 Device lifecycle, 60/30-day prompts and event stream (contract v1.5.0)

- The Device page reads `GET /v1/devices/{device_uuid}` and `GET /v1/devices/{device_uuid}/events` with the device token + mTLS; a device token may query only its own device (other devices return 404).
- Status shows `approval_capable`, `last_seen_at`, `last_approval_at`, `approval_revoked_at`, `revoked_at`/reason, `revision`, and the server-provided no-approval idle threshold (default **60 days** / 5184000 seconds) and no-authentication-activity idle threshold (default **30 days** / 2592000 seconds). v1 has no heartbeat write endpoint; the client cannot forge heartbeats or events.
- Fallback and prompts: null `last_seen_at`/`last_approval_at` fall back to `created_at` and are marked unknown; exactly reaching a threshold counts as expired; approaching a threshold (within 7 days), revocation or `approval_capable=false` prompts to re-designate an approval device while disabling the approval entry and explaining why. The Approvals page refreshes device status on every poll and after decisions so device revocation or approval-capability revocation disables approval entry immediately.
- Event history: `DEVICE_ENROLLED` / `DEVICE_REVOKED` / `APPROVAL_CAPABILITY_REVOKED`, a separate stream from certificate `AuditEvent`; read-only, `next_cursor` pagination (`limit` 1–200, default 50, newest first), explicit empty state, and only safe fields are displayed (never tokens/private keys or other sensitive material).
- Approval/grant audit events are produced only by the CA; the client never fabricates `APPROVAL_*`, device lifecycle events or LocalGrant audit, and Bitwarden mode is unchanged.

### 6.4 BreakGlass emergency cache and offline activation (contract v1.5.0)

The Windows app's “BreakGlass” navigation page provides status, request/manual renewal, entitlement refresh, re-authentication, offline activation and clear actions. BreakGlass uses a **pre-issued cached certificate** as the only v1 offline capability; **it never issues a new certificate offline and never bypasses certificate or entitlement expiry**. v1.5/v1 has no Emergency CA endpoints; Emergency CA is only an optional product v1.1 milestone (not a contract version and with no contract version or endpoints in v1.5/v1; offline HSM/smart card + Shamir k-of-n + two-person physical authorization, TTL ≤ 15 minutes) and is not enabled in this release.

- **Dedicated emergency key and protected cache**: an independent Ed25519 emergency key (never reused from device mTLS, daily ephemeral keys or LocalGrant) and the cached certificate/metadata live in one DPAPI (CurrentUser) protected blob at `ca\break-glass.dat`; file/directory permissions are owner-only, private keys and certificate blobs never land on disk in plaintext and never appear in logs, models or UI (UI shows only status/serial/validity/fingerprint metadata). Metadata includes entitlement snapshot/status/window, target/principal, original `request_id`, serial, certificate, fingerprint, `valid_after`/`valid_before`, `last_renewal_at` and `last_reauth_at`. Writes use a protected temp file followed by atomic replace; a failed replace preserves the old cache.
- **First issuance / manual renewal**: requires explicit confirmation and fresh local re-authentication (Windows Hello proof ≤ 5 minutes old); refreshes `GET /v1/break-glass/entitlements/{id}` (deviceToken + mTLS), then submits `POST /v1/certificates` with `certificate_purpose=BREAK_GLASS_CACHE`, `break_glass_entitlement_id`, the dedicated emergency public key, `ttl_seconds` (client default 86400, 300–604800), real device/Subject/Initiator/Target/App_Context audit context and `client.component=bwssh` (never LocalGrant). It polls `GET /v1/certificates/{request_id}` until `ISSUED`, verifies response `break_glass_entitlement_id`, serial, validity, fingerprint, public key, principals and entitlement window, then replaces the cache atomically. Failure keeps the old cache; success updates `last_reauth_at`/`last_renewal_at`.
- **6-hour automatic renewal**: when an executable cache exists, the CA is reachable, the app is not locked/suspended, `last_reauth_at` is younger than 24 hours and the entitlement is still `ACTIVE`, every 6 hours it sends a fresh `POST /v1/certificates` renewal without user confirmation or another Windows Hello prompt. Failures keep the old cache and use bounded exponential backoff (5 minutes base, capped at 1 hour) without crashing. There is no independent renewal endpoint and no `replaces_request_id` field.
- **24-hour re-authentication gate**: `last_reauth_at` is persisted protected with the cache metadata across restarts; at/after 24 hours automatic renewal pauses and re-authentication is required. Lock/logout/suspend clear in-memory authentication state and pause automatic renewal while retaining protected cache metadata; after unlock/resume, a fresh re-authentication or a successful operation requiring re-authentication resumes automatic renewal. `Reauth_Method` is a real local method (`WINDOWS_HELLO` etc.), never `LOCAL_GRANT`.
- **Entitlement/device revocation**: online entitlement refresh stops renewal on `REVOKED`/`EXPIRED`; `REVOKED` also clears the executable cache immediately (removes the emergency private key/cached certificate and cleared the agent entry, retaining only non-executable metadata needed for truthful offline-activation failure events); `EXPIRED` stops renewal and existing certificates naturally expire at `not_after`. Device revocation (non-null `revoked_at` during device status refresh, following `clear_break_glass_cache`) and manual Clear wipe the emergency key, cache file and agent entry. The CA adds unexpired cached certificate serials under a revoked entitlement to the KRL.
- **Clear timeout quarantine**: when `ClearAsync`/`OnDeviceRevokedAsync` cannot acquire the operation gate within `ClearWaitTimeout`, it immediately increments the generation/epoch so in-flight operations cannot commit or install, and atomically persists a protected `break-glass.clear-pending` quarantine marker. Subsequent BreakGlass operations and startup/restart initialization must complete pending cleanup before continuing; background or next-call retries keep going until store key/cache/agent are fully cleared, then remove the marker. Callers get a stable `clear_timeout` error and diagnostics record it.
- **Offline activation (service-level orchestration)**: the UI only supplies reason, explicit confirmation and the request; it cannot spoof `Reauthenticated=true`. Core `BreakGlassService` validates the reason (1–1024 characters, no NUL/CR/LF; invalid input returns a stable error without an invalid event), checks that cache metadata exists (absent/cleared returns a stable error without an event), enforces explicit confirmation and performs fresh Windows Hello re-authentication inside the service (≤ 5 minutes). Failure paths (confirmation declined, re-authentication failed/cancelled, cache metadata present but certificate expired/not yet valid or last-known entitlement expired/revoked/not active, persistence/install failure) also record a single `FAILED` event with truthful `Reauthenticated`/`Explicit_Confirmed`, a non-`LOCAL_GRANT` `Reauth_Method` when `Reauthenticated=true`, no `Certificate_Serial`, and a safe readable `Failure_Reason` (no tokens/keys). Success validates certificate validity/entitlement window/last-known state, installs the cached emergency key and certificate into the local agent for SSH signing, and records a single `SUCCEEDED` event. Offline activation makes no CA calls and never issues a new certificate.
- **Activation audit and time chain**: a single `EventType=BREAK_GLASS_ACTIVATION` event enters the existing `CaAuditPipeline` outbox and is uploaded in batches signed by the registered device key (no per-event signatures, no approval/grant events). `EventTime` is activation/failure time (historical times allowed), `RecordedAt` is local write time and batch `sent_at` is upload time, satisfying `EventTime <= RecordedAt <= sent_at`; upload resumes when online and replay is idempotent by `event_id`/`batch_id`. Fields follow the v1.5.0 schema (`Request_Origin=BREAK_GLASS`, `Certificate_Purpose=BREAK_GLASS_CACHE`, `Activation_Mode=OFFLINE`, `Break_Glass_Entitlement_ID`, `Cached_Certificate_Serial`, `PublicKey_Fingerprint_SHA256`, `Activation_Reason`, `Failure_Reason` only for FAILED, etc.) with `RequestID` set to the original cache request ID. The client never emits approval/grant events.

> **Integration boundary**: automated tests for this ticket use a mock CA to cover all BreakGlass client behavior; real CA integration (T139) is an explicit manual gate and is not claimed in automated tests. Emergency CA provides no endpoints in v1/v1.5.

## 7. LocalGrant and auto-sign (Windows)

Settings → CA shows the LocalGrant section (the lifetime `LocalGrantMinutes` is adjustable in Settings and saved in `settings.json`). LocalGrant is a client-local remembered authorization; it is not a server-side long-lived grant and never changes certificate TTL or permits offline issuance. **Permanent approval ≠ permanent certificate.**

- Scope is exact and fixed: device UUID + process instance (image path + PID + creation time) + Target UUID + single Principal + requested public-key SHA-256 fingerprint. A hit requires all five components to match exactly; a new process, target, principal or ephemeral key fingerprint is a miss and needs a new grant/approval.
- TTL is 1–1440 minutes (default 15, maximum 24h); expired grants are rejected locally and prune from the store.
- The store is one DPAPI (CurrentUser) protected blob (`ca\local-grants.dat`) with no private key or bearer token. A fresh process discards any prior blob, so grants never cross a restart.
- Lock, screen lock, suspend, logout, reboot, manual revoke and device revocation clear grants immediately. Unlock and resume require a fresh Windows Hello re-authentication; enabling auto-sign additionally requires an explicit secondary confirmation checkbox and Windows Hello re-authentication. Re-authentication is not required for every issuance. After a clear or a failed re-authentication auto-sign stays paused; it never falls back to “permanent approval”.
- When auto-sign is enabled and re-authenticated, bwssh signs a `local_grant` with the enrolled ECDSA P-256 device key (ASN.1 DER over SHA-256) over the contract canonical payload `grant_id|device_uuid|process_identity|target_uuid|principal|public_key_fingerprint_sha256|issued_at|expires_at` with UTC RFC3339Nano timestamps, and attaches it to `POST /v1/certificates`. There is no artificial `auto_sign` response field: the observable result is `ISSUED` or a Problem/issuance failure.
- CA audit fields (written only by the CA and observable in CA audit): a verified grant records `APPROVAL_GRANTED` with `Approval_Method=LOCAL_GRANT`, `Approver_Device_UUID`/request Subject, `ApprovedAt`, `Auto_Sign=true`, `Grant_ID`, `Grant_Type=LOCAL_GRANT` and `Local_Grant_Status=VERIFIED`, omitting human-only `Approval_Assertion_Verified`/`Approval_Authenticated_At`; a rejected grant records `ISSUANCE_FAILED` with `Grant_ID`, `Grant_Type=LOCAL_GRANT` and `Local_Grant_Status=REJECTED:<REASON>`, with `Auto_Sign` not true. The CA is the sole approval/grant audit source. bwssh never emits or uploads `LOCAL_GRANT` / `AUTO_SIGN` approval audit events or offline issuance.

## 8. Troubleshooting

| Symptom | Likely cause | Action |
| --- | --- | --- |
| “Enrollment required”, `ssh-add -L` empty | no identity, expired device token, CA 401/403, token already used | have MDM issue a new one-time token; enroll again from Settings; never reuse a token |
| Configuration error page at startup | misspelled `Mode`, empty manifest path, missing/invalid manifest or targets | fix `settings.json` `Mode` / `CaManifestPath`; check the app log for the exact error |
| `Pinned TLS CA bundle digest does not match` | bundle content or digest changed (CRLF/BOM/rotation) | re-provision the bundle, recompute SHA-256 over the raw bytes and update the manifest |
| Bundle is writable by an untrusted principal / cannot be read | file or ancestor permissions too broad, the final file is a link, a link has an untrusted owner, or the path is unreadable | tighten the Windows ACL (for directories only `Delete`/`DeleteSubdirectoriesAndFiles`/`ChangePermissions`/`TakeOwnership` are replacement rights; `CreateFiles`/`CreateDirectories`/`AppendData` are not; `Modify`/`FullControl` are rejected because they include those); `chmod 644` on Unix and `chmod 755` on ancestors, sticky directories must be owned by the current user/root, and links must be owned by a trusted user; verify the manifest path |
| `SSH destination ... is not mapped` | target missing from targets.json, or an unconfigured `-J` | add `match` / `transport_hop` in MDM; check `host:port` |
| `does not match the MDM transport hop` | `-J` differs from `transport_hop.match` | fix targets.json or use the provisioned jump alias |
| `No SSH user and no MDM principal` | no user in the command and no target principal | use `user@host` or add `principals` / `principal_map` |
| Audit backlog (`pending.jsonl` keeps growing) | CA unreachable, 401/403, sustained 5xx | restore connectivity/re-enroll first; 413 batches split automatically; do not delete `ca-identity.dat` or the signing identity is lost |
| CA pending events absent from the in-app Audit page, or apparent 30-day vs 7-day retention conflict | Two stores with different purposes: local audit log 30 days; CA outbox 7 days / 5000 events / 4 MiB | inspect `audit\audit-YYYYMMDD.jsonl` and `ca\audit-outbox\pending.jsonl` separately; see §5.1 |
| Approvals page missing or disabled | `approval_capable=false`, non-GUI Client, no `approver_token_file`/`approver_token_env`, or revoked device | have the CA re-designate an approval device and re-enroll/refresh; never bypass server capability checks locally |
| Approval returns 401 / token error | approver JWT expired, missing `sub`/`device_uuid`/`amr=WINDOWS_HELLO`/`auth_time`/`aud`/`exp`, TTL >5 minutes, or certificate-fingerprint mismatch | have IdP/MDM provision a fresh short-lived JWT; configure only one of file/env; the client never caches or logs tokens |
| Approval returns 403 (routing/fallback/Single-Device) or 409 | designated device did not respond and fallback is not open, cross-Subject, Single-Device/two-person rule, stale revision or already decided | follow the `approval_fallback_at` countdown or refresh the latest revision; rules are CA-enforced and the client never overrides them |
| LocalGrant auto-sign paused/misses | lock/suspend/exit/revocation without re-auth, missing secondary confirmation, any scope field changed (process/target/principal/new public-key fingerprint), or expired | unlock and re-authenticate with Windows Hello in Settings; confirm the exact scope; lock/restart clears the grant file |
| Device page shows revoked/approaching idle threshold | server 60-day no-approval or 30-day no-authentication-activity threshold, admin revoked `approval_capable`, or device revoked | re-designate an approval device and refresh status; the event stream is read-only and clients cannot write heartbeats |
| LocalGrant rejected by the CA (`REJECTED:<REASON>`) | CA signature/scope/lifetime/policy rejection; the client fails closed and installs nothing | inspect the CA audit `ISSUANCE_FAILED` `Local_Grant_Status` and reason; fix clock/grant or let the CA administrator act |
| Certificate denied/expired | approval missing, policy denial, request deadline passed | check the app status and CA audit; `DENIED` / `EXPIRED` install nothing and a retry starts a new request |
| BreakGlass auto-renewal paused/failing | more than 24 hours without re-authentication, locked/suspended, entitlement `EXPIRED`/`REVOKED`, CA unavailable or renewal failure backoff | re-authenticate with Windows Hello or refresh entitlement status on the BreakGlass page; failures keep the old cache; revoked/expired state follows the prompt |
| Offline activation fails | empty/invalid reason, confirmation unchecked, Windows Hello failed/cancelled, cached certificate/entitlement expired or revoked, no cache metadata | inspect BreakGlass status/errors; valid reason + present metadata records a FAILED audit event, while invalid reason/absent metadata writes no event |
| Signing fails after screen lock | locking destroys ephemeral keys | unlock and reconnect; CA mode never caches private keys |

Diagnostics:

- App log: `%LOCALAPPDATA%\BwSshAgent\app.log` (never contains tokens or private keys).
- Reproduce one connection and inspect the CA-side enroll / certificate / audit records.
- On the client, `ssh-add -L` shows the current certificate; `ssh-keygen -L -f <cert.pub>` shows principals, validity and Key ID.
- To start over: stop bwssh, delete `%LOCALAPPDATA%\BwSshAgent\ca` (old token and outbox included), then have MDM provision a new token. Unuploaded audit events are lost unless they were flushed first.

## 9. Security notes

- **No TOFU**: TLS trusts only the MDM bundle, pinned by SHA-256; a hostname mismatch fails immediately.
- **Ephemeral private keys never touch disk**: Ed25519 keys live in process memory only and are zeroed/destroyed on lock, expiry and exit. They never appear in logs, audit records, certificates or caches.
- **Device private key is DPAPI-protected**: the mTLS PFX, device token and device UUID are stored together in `ca-identity.dat`, decryptable only by the current Windows user. The file itself is ciphertext with no PEM/JSON plaintext. Approver JWTs, ephemeral private keys and LocalGrant tokens/private keys never land on disk in plaintext or in logs.
- **BreakGlass emergency key/cache is DPAPI-protected**: `ca\break-glass.dat` is one ciphertext blob decryptable only by the current Windows user; the dedicated Ed25519 emergency private key and cached certificate never land on disk in plaintext and never appear in logs/UI/models, and are not reused from session mTLS, daily ephemeral keys or LocalGrant. Clear, device revocation or entitlement revocation removes the executable key/cache and agent entry; offline activation requires local re-authentication and explicit confirmation and cannot issue offline or bypass expiry windows.
- **LocalGrant storage is DPAPI-protected and process-bound**: `ca\local-grants.dat` is ciphertext, cleared on lock/logout/revocation, and discarded on every restart; grants are bound to the exact device/process/target/principal/public-key fingerprint. Permanent approval ≠ permanent certificate.
- **Approval/authorization audit comes only from the CA**: the client produces no duplicate or forged `APPROVAL_*` / LocalGrant / auto-sign events; it uploads only its own request/issuance/terminal events and buffers them for 7 days / 5000 events / 4 MiB (separate from the 30-day local desktop audit log).
- **Least-privilege certificates**: short-lived (default 5 minutes) and scoped to the target principal; they never contain the device UUID and cannot be reused for another target (CA policy + TTL).
- **Tamper-evident audit**: batches are signed by the registered device key; `key_id` binds them to the device UUID; the local buffer is not a user-queryable audit store.
- **Fail closed**: pin mismatch, unknown targets, expired tokens, 401/403, approval 403/409, non-GUI devices and LocalGrant/certificate-response mismatches all prevent signing.
- **Network**: HTTPS only; redirects, cookies, compression and embedded credentials are rejected; 401/403 are never retried.

## 10. Automated test scope and manual SSH acceptance

### Automated (CI)

`tests/BwSshAgent.Core.Tests/CaMockEndToEndTests.cs` (S9) and `CaS10EndToEndTests.cs` (S10) are built and run on native Windows x64/arm64 CI runners, and CI also runs Debug/Release publish; macOS CI is deferred behind manual dispatch.

- starts a loopback `SslStream` HTTPS mock CA with a self-signed root pinned by the client; enroll (without a client certificate) → certificate request/poll (mTLS + Bearer) → install → `AgentService` sign → audit upload;
- S10 E2E uses a mock IdP/provider to issue short-lived approver JWTs and covers inbox → APPROVE → CA issuance → certificate install → agent sign, plus DENY, timeout and 409 revision/duplicate decisions;
- routing/15-second Approval Fallback, Single-Device 403/409 errors, and non-GUI / `approval_capable=false` denial;
- LocalGrant hit/miss (scope/new public-key fingerprint), lock clear, re-authentication after unlock, and CA audit fields `Grant_*`/`Auto_Sign`/`Local_Grant_Status` (including `REJECTED:<REASON>`) generated and validated independently by the mock CA; client-uploaded audit has no approval/grant events, duplicate event IDs or forged fields;
- device status/event pagination, 60/30-day thresholds and approaching/expired/revoked prompts;
- BreakGlass dedicated emergency key and protected cache (permissions/no plaintext/replace failure preserves old cache/complete clear), first issuance and manual renewal request body/poll verification, 6h auto-renewal failure backoff, 24h re-authentication gate and cross-restart persistence, entitlement/device revocation cleanup, offline activation success/failure single events with full golden fields, `EventTime <= RecordedAt <= sent_at` signed-batch upload, replay idempotency and no per-event signatures;
- audit retention: asserts the local desktop audit log is 30 days and separately asserts the CA outbox defaults 7 days / 5000 events / 4 MiB and oldest-drop behavior;
- the mock CA independently verifies the audit signature with the **enrollment public key** over RFC 8785 canonical bytes and validates the full contract v1.5.0 schema copy; actual client-emitted events also match the shared Windows/Linux `golden/client-audit-fields.json` field fixture and golden audit examples, and contain no `APPROVAL_*` or `Grant_*`/`Auto_Sign` approval/grant audit fields (CA is the sole source);
- real `ssh-keygen -s` signs the certificate and `ssh-keygen -L` checks type/principals/validity/Key ID;
- asserts certificate and agent identity principal/Key ID/Comment contain no device UUID;
- scans client data directories, LocalGrant storage and logs for ephemeral keys, certificate blobs, plaintext device tokens/tokens and private material; identity/grant files are DPAPI/opaque ciphertext;
- a bundle with the wrong digest fails before any enrollment request is sent; non-CA (Bitwarden) regression is covered by the full suite.

CI does not start a real `sshd`, so “the server accepts the certificate and the login succeeds” is manual acceptance.

### Manual SSH acceptance

On a test server (performed by a CA administrator):

1. Install the CA user-certificate public key, e.g. `/etc/ssh/ca_user_keys.pub`:

   ```text
   # sshd_config
   PubkeyAuthentication yes
   TrustedUserCAKeys /etc/ssh/ca_user_keys.pub
   ```

2. Reload `sshd` (`sudo systemctl reload sshd`).
3. From the enrolled Windows client: `ssh alice@prod-db-01`.
4. With `ssh -vv alice@prod-db-01`, confirm the log contains
   `Server accepts key: ... ssh-ed25519-cert-v01@openssh.com` and the login succeeds.
5. Copy the certificate from `ssh-add -L` and run `ssh-keygen -L -f cert.pub`; check:
   - `Type:` is `ssh-ed25519-cert-v01@openssh.com`;
   - `Principals:` contains only the target account (e.g. `deploy`);
   - `Valid:` falls inside the TTL window;
   - `Key ID:` / `Comment:` contain no device UUID.
6. Wait for expiry (or set the manifest TTL to 60 seconds) and reconnect: a new certificate should be requested and the login should succeed.
7. Lock bwssh (tray/menu “Lock” or idle auto-lock); `ssh-add -L` should be empty and the old certificate must not be usable. Unlock and reconnect to recover.
8. Confirm the CA audit contains the matching `REQUEST_RECEIVED` / `CERTIFICATE_ISSUED` events with valid signatures.

Revocation, approval and policy live on the CA. bwssh does not cache long-lived certificates or implement a local revocation list.

## 12. BreakGlass real-CA manual acceptance gate

Automated S12 tests cover CA HTTP/Postgres/mTLS integration tests and the Linux/Windows clients against a mock CA validating the frozen contract-v1.5.0 schemas; the full **real CA + Linux/Windows client + mTLS + offline activation** run is a manual acceptance gate (not run in CI and not claimed green).

**Current status**: **NOT EXECUTED**; only the mock-CA automated tests are covered by CI.

When executed, record these evidence fields in the S12 handoff:

- date (UTC), operator, client commit/tag, CA version/commit/tag;
- CA base URL, CA bundle SHA-256 digest and mTLS environment notes;
- device UUID, Subject UUID, entitlement ID, target UUID, principal;
- first-issuance and renewal request IDs, cached certificate serial, emergency public-key SHA-256 fingerprint;
- offline activation outcome, `BREAK_GLASS_ACTIVATION` audit `EventID`, upload batch ID, CA HTTP status and WORM export evidence/reference;
- entitlement revocation `revoked_cache_certificates` count, next KRL version/serial, device-revocation cleanup result;
- environment deviations and known limitations (optional TPM/OS-keystore enhancement, real target-host sshd acceptance, macOS deferred, no Emergency CA endpoints).

1. Start the real `ssh-cert-authority` (Postgres + mTLS + file/KMS signer); prepare CA bundle and admin token.
2. Enroll the Windows device (mTLS certificate + device token).
3. As CA admin create an ACTIVE `BreakGlassEntitlement` for the device Subject (target UUID, TTL 86400, window ≤15 days) and confirm the client `GET` reports `ACTIVE`.
4. Online first issuance from the Windows BreakGlass page (entitlement/target/principal, explicit confirmation, Windows Hello/local re-auth): confirm the certificate carries `break_glass_entitlement_id` and `break_glass_cache` is populated; trigger or wait for 6h/manual renewal and confirm success.
5. Disconnect the CA network; enter reason, explicit confirmation and local re-auth to activate offline; confirm the cached certificate works for real SSH and exactly one schema-valid `BREAK_GLASS_ACTIVATION` SUCCEEDED event is buffered.
6. Restore connectivity and upload audit batches; confirm CA returns 202 with no rejection and WORM export retains the activation event; exercise a failed activation and confirm the FAILED event fields/reason.
7. Revoke the entitlement as CA admin; confirm `revoked_cache_certificates` count, the next KRL contains the cached serial, client online refresh stops renewal and clears executable cache; verify device revocation `clear_break_glass_cache` clears local key/cache/agent.
8. Record known limitations (optional TPM/OS-keystore enhancement, real target-host sshd acceptance, macOS deferred, no Emergency CA endpoints) and the evidence fields above in the handoff.

## 11. Non-CA mode

Bitwarden remains the default. Key management, approvals, audit and all existing behaviour are unchanged; the local desktop audit log remains 30 days and does not use the CA outbox. CA code is only constructed when `Mode=CA`. Switching modes does not migrate vault data. Non-CA regressions are covered by the full suite (`CredentialBackendTests`, `BitwardenCredentialProviderTests`, `CredentialProviderTests` plus the existing Vault/Agent tests).
