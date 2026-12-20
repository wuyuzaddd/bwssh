# Agent notes

Governance is the project-wide file:
https://github.com/wuyuzaddd/ssh-ca-center/blob/main/AGENTS.md

Repository-specific rules:

- Branch from `master` (project main branch); `main` mirrors the upstream repository only. Use `fix/tNN-slug`; open a PR.
- **Do not run local `dotnet build`/`dotnet test` by default.** Use GitHub Actions CI (`gh workflow run` or push the branch and wait with `scripts`/`wait-ci.sh`). `scripts/agent-test.sh` refuses local dotnet unless `ALLOW_LOCAL_DOTNET=1` is set (which applies `taskset` + `-m:4` + `UseSharedCompilation=false`); GitHub Actions runs without artificial CPU limits.
- Contract baseline: `contract-v1.5.3` (docs-only tag; wire contract remains `contract-v1.5.0`). Contract test copies live in `tests/BwSshAgent.Core.Tests/contract-schemas/` and must stay byte-identical; CI runs `python3 scripts/check_contract_sync.py --contract-dir sshCA-center` against the pinned contract checkout. Shared client audit golden fields are in `tests/BwSshAgent.Core.Tests/golden/client-audit-fields.json` (CI parity check with Linux runs in the Linux repo).
- Windows x64/arm64 and Linux x64 CI are required; macOS CI is deferred/manual (`run_macos=true`) and must not be claimed green.
- Ticket/review/handoff templates and security checklist live in the contract repo `docs/agents/`.
- Never commit secrets, private keys, device tokens, certificates, or local audit buffers.
