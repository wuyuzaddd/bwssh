# Contract schemas (test fixtures)

These JSON Schema files and examples are a read-only copy of the `ssh-ca-center` contract at
`contract-v1.5.1` (docs-only tag; the wire schemas remain frozen at `contract-v1.5.0`; `api/openapi.yaml` and every file in `schemas/`). The
approval, device lifecycle, audit, LocalGrant and BreakGlass tests validate serialized
wire objects against them; update the copies when the downstream contract
dependency is upgraded. Do not edit them locally.
