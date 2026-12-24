# Organisation Visibility and Auth Diagnostics

Hayward compares your YAML configuration against a live snapshot of GitHub.
If the token cannot see part of the organisation, missing resources can look
like drift, produce an incomplete import, or trigger unintended removals.

Hayward follows two rules:

1. **Fail safely on concrete evidence** of partial, redacted, or inconsistent
   organisation data instead of continuing with a partial snapshot.
2. **Avoid false assurances.** GitHub's APIs do not always tell a caller when
   resources were hidden, so passing these checks does not prove complete
   visibility on its own.

These checks operate on the responses Hayward already fetches. They preserve
default low-scope reads (`read:org` and `repo` for classic tokens), keep
organisation role reads opt-in (`--include-roles` or configured
`org_roles`/`org_role`), and never silently skip ambiguous direct collaborator
grants.

## What Hayward detects

Hayward fails the run with a visibility error when it observes any of the
following concrete signals:

- **SAML SSO restrictions (`X-GitHub-SSO`)**: Any REST or GraphQL response
  carrying `X-GitHub-SSO` (including HTTP 200 `partial-results` responses)
  fails immediately, redacts raw `X-GitHub-SSO` details (such as organisation
  IDs and `authorization_request` URLs) from error output, and directs you to
  authorise the token in GitHub settings.
- **Insufficient classic OAuth scopes**: When `X-OAuth-Scopes` is present on
  `GET /orgs/{org}` and lacks `read:org` (satisfied by `read:org`,
  `write:org`, or `admin:org`) or `repo` (note that `public_repo` does not
  cover private repositories), or when a classic token has no scopes at all.
- **Repository count mismatch**: When `GET /orgs/{org}` reports `public_repos`,
  `total_private_repos`, or `owned_private_repos` and the GraphQL repository
  listing returns fewer repositories than `public_repos + max(total_private_repos, owned_private_repos)`.
- **Cross-dataset inconsistencies**:
  - A team grants access to a repository absent from the organisation
    repository listing.
  - A team references a parent team absent from the organisation team listing.
  - A team lists a member absent from the organisation member listing.
  - When organisation roles are enabled, a role assignment references a team
    or user absent from the organisation listings (for example, a hidden
    secret team).
  - During resolution, a declared repository fetched via `GET /repos/{org}/{name}`
    belongs to the target organisation but was absent from the GraphQL
    repository listing.
- **Missing, null, or redacted GraphQL data**: Missing or `null`
  `organization`, requested connections (`membersWithRole`, `teams`,
  `repositories`, `team`, `team.members`, `team.repositories`, `collaborators`),
  or `nodes`/`edges` arrays (including nested and paginated responses; explicit
  empty arrays `[]` are allowed), `null` nodes or edges, missing member/team
  roles (such as `role: null` on `membersWithRole`), or missing
  repository/collaborator permissions. REST list responses returning `null` or
  omitting `roles` are rejected the same way.
- **Missing members or owners**: Every GitHub organisation has at least one
  owner (`ADMIN`). Returning zero visible members or zero visible owners from
  `membersWithRole` fails safely.
- **Unreadable or truncated direct collaborators**: `collaborators: null` or a
  repository with more than 100 direct collaborators.
- **Invalid pagination**: GraphQL `hasNextPage: true` with an empty or
  repeated cursor, repeated REST `Link: rel="next"` URLs, or cross-origin
  pagination links.
- **Wrong account type**: `GET /orgs/{org}` returning a non-`Organization`
  `type`.

Ambiguous direct collaborator grants are preserved as overall permissions when
GraphQL `permissionSources` is unavailable (for example under `read:org` +
`repo` or when GitHub denies only the optional `permissionSources` field):
`--import` refuses to emit YAML and previews block managed repositories rather
than silently skipping them.

## Known limitations (what cannot be guaranteed)

Do not treat a successful read as proof that nothing in the organisation is
hidden from the token:

- **GitHub Apps and fine-grained PATs omit `X-OAuth-Scopes`**: Hayward cannot
  inspect their granted permissions from response headers ahead of time.
- **Omitted private repository counts**: For non-owner tokens, GitHub may omit
  `total_private_repos` and `owned_private_repos` from `GET /orgs/{org}`. If
  hidden private repositories are not referenced by any visible team or by the
  configuration, Hayward cannot prove they exist.
- **Unreferenced secret teams**: If a token cannot see a secret team and no
  visible child team or enabled organisation role references it, GitHub omits
  the team without error.
- **Access inside invisible repositories**: If a repository is invisible and
  uncounted, its collaborators and pending repository invitations are also
  invisible.
- **Plan and seat checks**: If `GET /orgs/{org}` omits `plan`, Hayward logs a
  notice and skips seat checks rather than failing.
- **Opt-in organisation roles**: Organisation roles are only read when
  `--include-roles` is passed or the configuration manages `org_roles` /
  `org_role`. Unmanaged role assignments are not inspected.
- **Concurrent organisation changes**: Adding or removing members, teams, or
  repositories while Hayward is fetching can produce transient cross-dataset
  mismatches; re-run once changes settle.

## Actionable auth and permission errors

When GitHub rejects a request, Hayward avoids retrying auth/permission errors
and includes targeted guidance for both classic tokens and GitHub Apps /
fine-grained PATs:

| Failure | Likely cause | Fix |
| --- | --- | --- |
| `401 Unauthorized` | Invalid, expired, or revoked `GITHUB_TOKEN` | Refresh or replace `GITHUB_TOKEN` |
| `X-GitHub-SSO` (`required` or `partial-results`) | Organisation enforces SAML SSO and the token is not authorised | Authorise the token for the organisation's SAML SSO in GitHub settings |
| `403` / GraphQL `FORBIDDEN` mentioning IP allow list | Runner or workstation IP is not on the organisation's allow list | Run Hayward from an allowed IP address or runner |
| Classic scope error on `GET /orgs/{org}` | Classic token missing `read:org` or `repo` (e.g. only `public_repo`) | Grant `read:org` and `repo` (do not add `admin:org` unless needed for roles, direct grant verification, or writes) |
| `403` / `404` on `GET /orgs/{org}/invitations` | Caller is not an org owner or lacks org membership read | Classic: org owner with `read:org`. App / fine-grained: Organisation **Members: Read** |
| `403` / `404` on `GET /orgs/{org}/organization-roles*` | Token cannot read organisation roles (only called when roles are opted in) | Classic: `admin:org`. App / fine-grained: Organisation **Custom organization roles: Read** |
| `collaborators: null` or `403` on `GET /repos/{org}/{repo}/invitations` | Token lacks repository collaborator/admin visibility | Classic: `repo` with repo admin or org owner access. App / fine-grained: **All repositories** with **Metadata: Read** and **Administration: Read** |
| `403` on `--apply` write endpoints | Token has read permissions only or lacks write scope for that target | Classic: `admin:org` (org/team/role writes) and `repo` (team repo grants, collaborators, repo invitations). App / fine-grained: **Read and write** on Organisation **Members** and/or Repository **Administration** as needed |
