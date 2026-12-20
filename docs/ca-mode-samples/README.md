# CA mode configuration samples

These files are non-secret examples for Windows CA-mode deployment. They match
the field names in `src/BwSshAgent.Core/Ca/CaMdmProfile.cs` and
`src/BwSshAgent.Core/Settings/AppSettings.cs`.

| Sample | Purpose |
|---|---|
| `manifest.example.json` | MDM manifest shape (`ca_base_url`, pinned TLS bundle digest, `targets`, token file paths, `hostname`, `device_uuid`, `profile`) |
| `targets.example.json` | CMDB target and TransportHop mapping shape |
| `settings.ca.example.json` | `%LOCALAPPDATA%\BwSshAgent\settings.json` for CA mode |
| `settings.bitwarden.example.json` | default non-CA Bitwarden mode settings |

- The all-zero SHA-256 values are placeholders. Compute the real digest of the
  MDM bundle and targets file (PowerShell `Get-FileHash -Algorithm SHA256` and
  lowercase hex) before deployment; mismatches fail closed.
- Token file examples reference paths only. Never commit enrollment tokens,
  approver JWTs, private keys, device tokens or real CA certificates. Provision
  token files with restrictive ACLs (only the current user/admin/SYSTEM) and
  remove the one-time enrollment token after registration.
- See [ca-mode-deployment.md](../ca-mode-deployment.md) and
  [ca-mode.md](../ca-mode.md) for installation, upgrade/rollback and security
  rules.
