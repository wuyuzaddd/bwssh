# Contract schemas (test fixtures)

These JSON Schema files are a read-only copy of the `ssh-ca-center` contract at
`contract-v1.4.0` (`api/openapi.yaml` and every file in `schemas/`). The
approval, device lifecycle, audit and LocalGrant tests validate serialized
wire objects against them; update the copies when the downstream contract
dependency is upgraded. Do not edit them locally.
