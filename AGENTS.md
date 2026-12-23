# Hayward contributor checks

Run `go test -count=1 -run '^TestLeastPrivilege' .` before handing off changes.
It runs offline with a fake token. Also run `go test -race ./...` for changes to Go code.

## GitHub permissions

- Keep validation offline. Default import and preview must work with
  `read:org` and `repo` when GitHub exposes enough data. A preview must
  remain read-only even when it detects removals. Only `--apply` permits writes.
- Keep organisation role assignments opt-in. Never infer an empty role list
  from an omitted field or missing permission. If the level of a direct grant
  is ambiguous, stop import or block reconciliation of that managed grant.
- Keep the composite action in preview mode by default. Start workflows with
  `permissions: {}` and scope grants to the job that needs them.
- If a permission test fails, inspect the reported request, GraphQL identifier
  or workflow grant. Remove unnecessary access first. For an intentional change,
  verify the GitHub permission requirements, document the reason and test the
  lower-privilege path. Do not expand an allowlist just to make CI pass.
- Never refresh credentials, request extra scopes or use a live organisation
  to make the offline tests pass.
