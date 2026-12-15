# Contract schemas (test fixtures)

These JSON Schema files are a read-only copy of the `ssh-ca-center` contract at
`contract-v1.4.0` (`schemas/audit-event.schema.json`,
`audit-batch.schema.json`, `audit-context.schema.json`,
`certificate-request.schema.json`, `local-grant.schema.json`, and their
`common.schema.json` dependency). The audit and LocalGrant tests validate
serialized events, batches and certificate requests against them; update the
copies when the downstream contract dependency is upgraded. Do not edit them
locally.
