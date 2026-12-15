# Linux GUI (Avalonia foundation)

`src/BwSshAgent.Linux` is a standalone `net10.0` Avalonia desktop status app for
Linux. It is a read-only thin UI on top of the per-OS-user `ssh-ca-daemon`
Unix-socket JSON-RPC daemon. It does **not** reference `BwSshAgent.Core`, the
Windows-only agent/vault code, and it never reads or persists mTLS private
keys, device certificates, device tokens or enrollment tokens. The Windows
projects and macOS build are unchanged; macOS CI remains deferred/manual
(`run_macos=true`) and is not claimed green.

## Vocabulary

- **OS user (uid)**: the local Unix account shown as `name (uid N)`. The uid is
  reported by `daemon.status`.
- **Subject**: the SSH CA identity (`subject_account` / `subject_uuid`) bound to
  the OS user's enrolled device, reported by `device.status`.

## Build and test

The Linux solution is independent from `BwSshAgent.sln`:

```sh
dotnet restore BwSshAgent.Linux.sln
dotnet build BwSshAgent.Linux.sln -c Release --no-restore
dotnet test --project tests/BwSshAgent.Linux.Tests/BwSshAgent.Linux.Tests.csproj -c Release
```

The tests are headless and require no display. They start a fake daemon on a
real Unix domain socket and exercise the production JSON-RPC client and view
model: normal status, unregistered device, unavailable daemon, timeout,
disconnect, malformed/oversized responses, JSON-RPC error-code mapping,
protocol-contract warning, trust unavailable, and threshold states.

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

The CI `linux` job uploads `artifacts/linux-x64` as artifact
`bwssh-linux-x64`. The publish output contains the app host and the bundled
.NET runtime; no system .NET installation is required at runtime.

## Daemon connection

The GUI connects only to the same-OS-user daemon socket with newline-delimited
JSON-RPC 2.0 (max 64 KiB per line), opening a fresh connection per call. It
resolves the socket the same way as the daemon:

1. `$XDG_RUNTIME_DIR/ssh-ca/daemon.sock` (the normal systemd `--user` path);
2. if `XDG_RUNTIME_DIR` is unset, `$XDG_STATE_HOME/ssh-ca/run/daemon.sock`;
3. if both are unset, `~/.local/state/ssh-ca/run/daemon.sock`.

A relative or unsafe (`/tmp`) `XDG_RUNTIME_DIR` is rejected with a
configuration error. For testing/custom setups, pass an explicit socket path:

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

The GUI calls only these read-only methods:

- `daemon.status` — daemon version, contract version, uid, pid, paths;
- `device.status` — Subject, `device_uuid`, `approval_capable`, hostname,
  last seen/approval, server-provided approval/activity idle thresholds and
  60/30-day assessments (`NONE` / `APPROACHING` / `EXPIRED`);
- `trust.status` — CA bundle/key fingerprint metadata, KRL version/ETag and
  trust sync result from the daemon's read-only status file.

It does not call `device.enroll`, `cert.request`, `audit.upload`, approval or
auth RPCs, and does not write any CA or local state. A daemon whose
`contract_version` major is not `v1` is shown as running with an unsupported
contract warning.

## UI states

- **Daemon unavailable / empty**: socket missing, connect/request timeout, or
  disconnect, with the `systemctl --user start ssh-ca-daemon.service` hint. OS
  user is still shown with `uid unknown`.
- **Not registered**: daemon reachable but `device.status` reports this OS user
  is not enrolled; the UI shows the `ssh-ca enroll --token-file ...` hint and
  leaves Subject/device fields empty.
- **Error**: protocol or RPC failures (401/403/404 etc.) are shown in the
  affected card with a sanitized message; other cards still render when
  possible.
- **Trust unavailable**: `trust.status` `available=false` shows the daemon's
  reason while device status remains visible.
- **Registered**: daemon, OS user (uid), Subject, `device_uuid`,
  `approval_capable`, approval/activity 60/30-day status, and CA/KRL/trust
  metadata are displayed read-only.

## Troubleshooting

1. Check the daemon: `systemctl --user status ssh-ca-daemon.service` and
   `ssh-ca daemon status`.
2. Confirm the socket path: `echo "$XDG_RUNTIME_DIR/ssh-ca/daemon.sock"`; if
   `XDG_RUNTIME_DIR` is unset, use `$XDG_STATE_HOME/ssh-ca/run/daemon.sock`.
3. If the daemon is down, start it:
   `systemctl --user start ssh-ca-daemon.service` (or run `ssh-ca-daemon`).
4. If the device shows **Not registered**, enroll as this OS user:
   `ssh-ca enroll --token-file /run/secrets/ssh-ca-enrollment-token`.
5. If trust is unavailable, check that the system `ssh-ca-trust-sync` service
   has written `/var/lib/ssh-ca/trust/status/status.json`.
6. If the GUI fails to start on a minimal Ubuntu image, install the Avalonia
   runtime libraries listed above.
7. If a custom socket is needed, pass `--socket PATH` (absolute path).
