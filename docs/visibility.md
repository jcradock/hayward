# Visibility and auth diagnostics

If `GITHUB_TOKEN` cannot see part of an organisation, missing resources can look like drift or trigger unintended removals. Hayward fails safely on concrete evidence of partial or inconsistent data, without claiming that passing these checks proves complete visibility.

## What Hayward detects

Hayward stops with a visibility error when it observes:

- **SAML SSO restrictions (`X-GitHub-SSO`):** any REST or GraphQL response with `X-GitHub-SSO` (including HTTP 200 `partial-results`) fails immediately with raw header values redacted.
- **Insufficient classic scopes:** `X-OAuth-Scopes` on `GET /orgs/{org}` lacks `read:org` (or `write:org`/`admin:org`) or `repo` (`public_repo` is not enough), or has no scopes.
- **Repository count mismatch:** GraphQL returns fewer repositories than `public_repos + max(total_private_repos, owned_private_repos)` from `GET /orgs/{org}`.
- **Cross-dataset inconsistencies:** a team references a repository, parent team, or member missing from the organisation listings; an enabled organisation role references a missing team or user; or a resolved declared repository belongs to the org but was absent from the GraphQL listing.
- **Null or redacted data:** missing or `null` `organization`, connections, `nodes`/`edges` arrays, items, roles, or permissions (explicit empty arrays `[]` are allowed).
- **Zero visible members or owners:** `membersWithRole` returns no members or no `ADMIN`.
- **Unreadable collaborators:** `collaborators: null` (including missing or `null` responses while paginating repositories with more than 100 direct collaborators).
- **Invalid pagination or wrong account type:** empty/repeated GraphQL cursors, repeated or cross-origin REST `Link: rel="next"` URLs, or a non-`Organization` response from `GET /orgs/{org}`.

When GraphQL `permissionSources` is unavailable, ambiguous direct collaborator grants are kept as overall permissions: `hayward import` refuses to write YAML and previews block managed repositories.

## Known limitations

A clean read does not guarantee total visibility:

- **GitHub Apps and fine-grained PATs** do not send `X-OAuth-Scopes`.
- **Hidden private repositories** may be omitted from `GET /orgs/{org}` counts for non-owners; if unreferenced by visible teams or config, Hayward cannot detect them.
- **Unreferenced secret teams** are omitted silently by GitHub if the token cannot see them.
- **Plan and seat checks** are skipped (with a notice) if `GET /orgs/{org}` omits `plan`.
- **Organisation base permissions** (`default_repository_permission` on `GET /orgs/{org}`) default to unknown if omitted or unrecognised, preserving `org_base_permission` uncertainty in effective access, audit, and offboarding reports.
- **Organisation roles** are only read when `--include-roles` is passed or `org_roles`/`org_role` is configured.
- **Concurrent org changes** during a fetch can trigger transient cross-dataset errors; retry once changes settle.

## Auth and permission errors

Hayward does not retry auth or permission failures. Common fixes:

| Failure | Likely cause | Fix |
| --- | --- | --- |
| `401 Unauthorized` | Invalid, expired, or revoked token | Refresh or replace `GITHUB_TOKEN` |
| `X-GitHub-SSO` | Org enforces SAML SSO and token is not authorised | Authorise the token for SAML SSO in GitHub settings |
| `403` / `FORBIDDEN` mentioning IP allow list | Client IP is not allowed | Run from an allowed IP or runner |
| Classic scope error on `GET /orgs/{org}` | Missing `read:org` or `repo` | Grant `read:org` and `repo` (add `admin:org` only if needed) |
| `403` / `404` on `GET /orgs/{org}/invitations` | Not an org owner or missing org membership read | Classic: org owner + `read:org`. App/fine-grained: Org **Members: Read** |
| `403` / `404` on `GET /orgs/{org}/organization-roles*` | Cannot read org roles (only called when opted in) | Classic: `admin:org`. App/fine-grained: Org **Custom organization roles: Read** |
| `collaborators: null` or `403` on repo invitations | Missing repo collaborator/admin visibility | Classic: `repo` + repo admin or org owner. App/fine-grained: **All repositories** with **Metadata: Read** and **Administration: Read** |
| `403` on `hayward apply` write endpoints | Token is read-only or missing write scope | Classic: `admin:org` and `repo`. App/fine-grained: **Read and write** on Org **Members** and/or Repo **Administration** |
