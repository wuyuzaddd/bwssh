# Documentation

| Document | Description |
| --- | --- |
| [CA mode (Windows)](ca-mode.md) · [English](ca-mode.en.md) | Enterprise CA mode (S10): manifest/approver-token configuration, pinned TLS bundle, `targets.json`, certificate lifecycle, approval inbox/decisions, routing/15s fallback, Single-Device and non-GUI rules, LocalGrant/auto-sign, device lifecycle and 60/30-day prompts, BreakGlass emergency cache/offline activation, audit upload and distinct 30-day/7-day retention, troubleshooting, security notes and manual SSH acceptance |
| [Windows installer, upgrade/rollback and CA mode deployment](ca-mode-deployment.md) · [English](ca-mode-deployment.en.md) | T155 release installer/CI artifacts, retained Bitwarden non-CA mode, CA mode zero-to-deploy with MDM manifest/targets/token files, upgrade/rollback data preservation and uninstall purge rules, honest macOS/manual-gate status and troubleshooting |
| [CA mode configuration samples](ca-mode-samples/README.md) | Non-secret manifest, targets, CA-mode and Bitwarden-mode settings examples (`ca-mode-samples/`) |
| [Linux GUI (Avalonia)](linux-gui.md) | Linux per-OS-user GUI: daemon status, approval inbox/decisions with PAM re-authentication and routing/fallback, LocalGrant/auto-sign management, device lifecycle events and notifications, BreakGlass status/online cache issuance/offline activation (contract v1.5.0), troubleshooting |
| [macOS development](../macos/README.md) | Building, testing and debugging the macOS app |
| [Demo assets](demo/) | Source files and render script for the README animations |

Product overviews live in [README.md](../README.md) (Chinese) and [README.en.md](../README.en.md) (English).

## S13 / T156 closeout status (2026-12-27)

- Product v1.0.0 keeps wire contract `contract-v1.5.0` frozen and unchanged;
  the documentation-only tag is `contract-v1.5.3` (commit
  `64c110d713f2c2c538900bc425860a11a4d6ea69`).
- T164 official staged acceptance passed on 2026-12-27 on CA
  `c4d574ef35032c70848f4f704534f277854a0210` with `contract-v1.5.3`:
  S0 PASS, S1 PASS, S2 PASS (3/3 rounds). Evidence, metrics, hashes and
  boundaries are recorded in
  [Windows installer and CA mode deployment](ca-mode-deployment.en.md) §7 and
  [中文部署文档](ca-mode-deployment.md) §7.
- S3 100k was not run (pending explicit user confirmation); S4 200k is
  non-blocking legacy stretch and is not claimed; no S3/S4 pass is claimed.
- Remaining deferred/TODO items: manual acceptance gates (real target-host
  sshd end-to-end; real CA + client mTLS BreakGlass offline activation) are
  not executed; production KMS/HSM automatic key swap is an operator
  follow-up; macOS remains deferred/manual and is not claimed green; Android
  S14 is not started; Emergency CA is an optional product v1.1 milestone
  (not a contract version; no endpoints in v1.5/v1); SIEM/WORM connectors and
  WORM purge/chain-head gaps remain deferred.
- T156 final verification, CI results and PR merge outcomes are tracked in the
  local `.scratch/s13-handoff.md` handoff and issue
  `https://github.com/wuyuzaddd/ssh-ca-center/issues/175` (final results
  recorded at completion); this page does not claim future T156 branch CI or
  PR merge already ran.
