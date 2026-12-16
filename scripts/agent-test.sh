#!/usr/bin/env bash
# Test wrapper for bwssh.
# Local dotnet builds/tests are refused by default (they previously exhausted
# CPU/memory and hung the developer environment). All normal verification runs
# in GitHub Actions CI. If a local run is truly required, set ALLOW_LOCAL_DOTNET=1
# to use a CPU-bounded invocation.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ "${GITHUB_ACTIONS:-}" = "true" ] || [ -n "${CI:-}" ]; then
  exec dotnet test --project tests/BwSshAgent.Core.Tests "$@"
fi

if [ "${ALLOW_LOCAL_DOTNET:-0}" != "1" ]; then
  cat >&2 <<'EOF'
Refusing local dotnet build/test: use GitHub Actions CI instead.
  - push the branch and wait for CI, or
  - run `gh workflow run ci.yml --repo wuyuzaddd/bwssh --ref <branch>`
For an explicitly CPU-bounded local run: ALLOW_LOCAL_DOTNET=1 scripts/agent-test.sh [extra args]
EOF
  exit 2
fi

cmd=(dotnet test --project tests/BwSshAgent.Core.Tests "$@" -m:4 -p:UseSharedCompilation=false)
if command -v taskset >/dev/null 2>&1; then
  exec taskset -c "${AGENT_CPUS:-0-3}" env \
    DOTNET_CLI_USE_MSBUILD_SERVER=0 MSBUILDDISABLENODEREUSE=1 \
    "${cmd[@]}"
fi
exec env DOTNET_CLI_USE_MSBUILD_SERVER=0 MSBUILDDISABLENODEREUSE=1 "${cmd[@]}"
