# Configuration and permissions

## GitHub permissions

Import, preview, and apply all start by reading the organisation's members, teams, invitations, repositories, and collaborators (including `--strict` and `--only-invites` runs). Import also checks pending invitations on every active repository.

### GitHub CLI and classic personal access tokens

Start with an organisation owner's account and the `read:org` and `repo` [OAuth scopes](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps) (check with `gh auth status`). Although `repo` includes write access, Hayward writes to GitHub only when you run `hayward apply`.

Two features can require the broader `admin:org` scope:

- **Organisation role assignments** (opt-in): use `hayward import --org acme --include-roles` to export them. Plan and apply read roles only when the configuration manages `org_roles` or `org_role`. Ordinary `member` and `admin` membership roles are always managed without it.
- **Direct collaborator levels:** Hayward uses GraphQL `permissionSources` when available to separate direct grants from inherited team access. If a direct grant cannot be verified, `hayward import` stops without writing YAML and previews block the managed repository rather than guessing.

If you need `admin:org` with the GitHub CLI, run `gh auth refresh --hostname github.com --scopes admin:org` (this persists in your stored CLI credentials).

### GitHub Apps and fine-grained personal access tokens

Install the app on the target organisation (or choose it as the token's resource owner) and select **All repositories**.

| Scope | GitHub permission | Import and preview | Apply |
| --- | --- | --- | --- |
| Organisation | [Members](https://docs.github.com/en/rest/orgs/members) | Read | Read and write for members, invitations, teams, and role assignments |
| Organisation | [Custom organization roles](https://docs.github.com/en/rest/orgs/organization-roles) | Read if managing roles | Read if managing roles |
| Repository | [Metadata](https://docs.github.com/en/rest/collaborators/collaborators) | Read | Read |
| Repository | [Administration](https://docs.github.com/en/rest/collaborators/invitations) | Read | Read and write for [team grants](https://docs.github.com/en/rest/teams/teams#add-or-update-team-repository-permissions), collaborators, and invitations |

Keep the read permissions on every apply. Hayward assigns existing organisation roles through **Members** and never edits role definitions. If GraphQL still returns only overall collaborator access, retry with an organisation owner's token.

In GitHub Actions, the [built-in workflow token](https://docs.github.com/en/actions/concepts/security/github_token) is scoped to the workflow repository. Pass a separate organisation-authorised token via the `token` input.

## YAML reference

Validate the main file against [hayward.schema.json](../hayward.schema.json) (included fragment files omit `version` and `organization`). Each main file targets one organisation; pass `--config path/to/hayward.yaml` to select a different file.

- **Members:** default role is `member` (`admin` for organisation owners). Adding a numeric GitHub `id` lets Hayward detect renamed accounts across organisation membership, teams, organisation roles, and repository `collaborators` instead of planning a removal and new invitation or treating the old login as missing. New members must accept their invitation before Hayward can reconcile maintainer roles.
- **Teams:** keys must match GitHub's slugified form of `name` (lowercase letters, digits, and underscores separated by hyphens). Optional fields: numeric GitHub `id`, `description`, `parent`, `privacy` (`closed` or `secret`), and `notification_setting` (`notifications_enabled` or `notifications_disabled`). Set `management.members` to `unmanaged` to leave an externally controlled roster untouched (the default is `authoritative`). Adding a team `id` (exported automatically by `hayward import`) lets Hayward rename an existing team in place when its key and `name` change instead of deleting and recreating it, preserving memberships, repository grants, organisation roles, and child team links. Existing slug-only configurations without `id` remain compatible: omitting `id` matches by slug and does not block a slug change (which can plan creating the new team and deleting the old one under `authoritative` teams management, or creating the new team while preserving the old team as undeclared under `partial` management). A declared `id` with no matching live team, an ambiguous or conflicting team ID, or a slug collision blocks the plan before writes. Declare parents in the same configuration when `management.teams` is `authoritative`; in `partial` mode, `parent` may reference an existing undeclared team, which Hayward preserves without modification after validating existence, privacy, and cycles against the live hierarchy. Secret teams cannot be nested. List each login once per team.
- **Organisation roles:** set `org_roles` on members or teams (teams also accept `org_role` for a single role). Omitting the field leaves that entry's role assignments unmanaged; set `org_roles: []` to remove all direct role assignments. Deleting a member or team still removes its access.
- **Repository permissions** are `read`, `triage`, `write`, `maintain`, and `admin`. Reports display GitHub's API names `pull` and `push` for `read` and `write`. Team grants override `defaults.repositories.teams`. Use `collaborators` for direct user grants, including organisation members; entries accept a scalar permission, `none`, or a temporary grant mapping `{permission: write, expires: 2027-03-01}`. Repositories must already exist and archived repositories are read-only.

### Temporary collaborator grants

Direct entries under `repositories.<name>.collaborators` may specify an expiry date alongside the permission, and optionally the collaborator's numeric GitHub account `id` (team grants and `defaults.repositories.teams` remain scalar only):

```yaml
repositories:
  api:
    collaborators:
      alice: read
      bob: {permission: write, expires: 2027-03-01, id: 42}
```

- **Strict syntax:** the mapping form requires both `permission` (`read`, `triage`, `write`, `maintain`, or `admin`, never `none`) and `expires` as a valid calendar date in strict `YYYY-MM-DD` format (quoted or unquoted), with optional positive integer `id`. Timestamps, time zones, partial dates, invalid calendar dates, non-positive or non-integer IDs, nulls, conflicting account IDs across declarations, and unknown fields are rejected. `hayward validate` checks syntax and calendar validity offline and accepts already-expired dates so expired entries remain valid until you remove them.
- **Stable account identity (`id`):** adding the collaborator's numeric GitHub account `id` binds the temporary grant to that account across direct collaborator grants and pending repository invitations (even under `partial` repository management). If an outside collaborator renames their GitHub login, Hayward still resolves the rename, updates or revokes the renamed account on expiry, and cancels matching renamed invitations instead of preserving them as `UNDECLARED`. If `id` conflicts with a live account, a reclaimed login, a duplicate alias, or missing live identity evidence before a write or expiry verification, Hayward blocks before making any writes. Omitting `id` preserves login-only matching: active organisation members still follow `members.<login>.id` renames when declared, whereas login-only outside collaborator entries cannot track account renames under `partial` management.
- **Exclusive UTC date boundary:** `expires: 2027-03-01` is exclusive at `00:00:00Z` on that UTC date. The grant is active before `2027-03-01T00:00:00Z` and expired at and after `2027-03-01T00:00:00Z`.
- **Consistent run clock:** each `hayward plan`, `hayward apply`, or `hayward audit` run captures one UTC timestamp at startup and uses it consistently across invitation lookup, planning, `--base-config` comparison, and `--verify` post-apply verification.
- **Safe expiry and revocation:** once expired, an explicit collaborator grant plans `remove_collaborator` for direct access and `cancel_repo_invitation` for a pending repository invitation (checked automatically even without `--check-invitations`), on both `authoritative` and `partial` repositories. Cancelling an undeclared pending organisation invitation never suppresses revoking that user's expired or `none` direct collaborator access in the same run. Unrelated collaborators and invitations under `partial` management remain preserved under `UNDECLARED`, and `unmanaged` repositories (globally or per-repository) are never modified. Expired grants never trigger conversion to an outside collaborator under `management.members: authoritative`, never count as allowed retained access under `--verify --enforce-offboarding`, and still respect overall-only visibility blockers, archived repository blockers, `--max-changes`, `--max-removals`, and `--expect-review-id`. Once revoked, leaving the expired entry in YAML is a no-op until you remove it.
- **Import limitation:** GitHub does not store collaborator expiry dates, so `hayward import` exports scalar permissions only and cannot recover `expires` dates or collaborator `id` bindings. Replacing an existing configuration with `hayward import` output loses any declared expiry dates and ID bindings.

### Split configurations

```yaml
version: 1
organization: acme
include:
  - members.yaml
  - teams/*.yaml
  - repositories/*.yaml
```

Include paths are relative to the main file and must stay within its directory. Fragments may contain any combination of `members`, `teams`, `repositories`, and `defaults`. Defaults apply only to repositories declared in the same file. Unmatched globs, duplicate declarations, and unknown fields are rejected. See [examples/worked/README.md](../examples/worked/README.md).

## Management modes and removals

Omitting a section leaves it `unmanaged`. Declaring one makes it `authoritative` by default, even with an empty mapping such as `teams: {}`. Set each mode independently in the main file. Both `partial` and `authoritative` require the corresponding section in the main file or an included fragment.

| Section | `partial` | `authoritative` |
| --- | --- | --- |
| `members` | Unsupported. Omit the section to leave membership alone. | Reconcile the whole organisation, including removals, invitation cancellations and conversions to outside collaborators. Requires at least one declared `admin`. |
| `teams` | Manage declared teams fully, including their **entire roster** (unless `teams.<slug>.management.members: unmanaged` is set), settings, hierarchy (including `parent` references to existing undeclared teams), and explicitly managed roles. Preserve other teams. | Also delete undeclared teams. |
| `repositories` | Enforce named grants, including downgrades. Preserve omitted grants and invitations, even on named repositories. | Reconcile all grants on named repositories and remove declared teams' grants on omitted repositories. |

For example, this configuration manages the full roster of Engineering and its access to `api`. It also revokes Sam's direct access to `api` or cancels a matching invitation. Other teams can keep their existing grants.

```yaml
version: 1
organization: acme
management:
  teams: partial
  repositories: partial
teams:
  engineering:
    name: Engineering
    members: [lee]
repositories:
  api:
    teams: {engineering: write}
    collaborators: {sam: none}
```

To manage just one repository grant, omit both the `teams` section and `management.teams` and reference an existing team. Changing a roster can affect access on other repositories. Check the effective access preview before applying.

In partial repository mode, removing an entry from YAML stops managing that grant. Set the permission to `none` to remove it explicitly. A team entry of `none` also cancels a file-local default. A collaborator entry of `none` never triggers conversion to an outside collaborator. Other access paths, including inherited team grants, can still give someone access.

Hayward reports preserved entries it observes under `UNDECLARED`. These alone do not fail `--strict`. Use `--check-invitations` to inspect invitations on all active repositories. A matching invitation with a different requested permission blocks the run.

### Per-repository management overrides

Use `repositories.<name>.management` to migrate one repository at a time. Here Hayward manages all grants on `api`, just Engineering's grant on `web`, and no grants on `legacy`.

```yaml
version: 1
organization: acme
management:
  repositories: partial
repositories:
  api:
    management: authoritative
    teams: {engineering: write}
  web:
    teams: {engineering: read}
  legacy:
    management: unmanaged
```

Omitted repositories still follow the global policy. Under global `authoritative`, omitting a repository can remove declared teams' grants. Mark it `unmanaged` to preserve them instead. Hayward ignores grants and defaults on that repository, including for outside collaborator conversions. It still resolves renames, and `--check-invitations` still reads all active repositories.

Global `management.repositories: unmanaged` rejects local `partial` or `authoritative` overrides. Membership and team changes can still affect access on any repository.

### Externally managed team rosters

For teams whose membership is controlled outside Hayward (for example, by an identity provider or team sync), set `teams.<slug>.management.members: unmanaged`:

```yaml
version: 1
organization: acme
management:
  teams: partial
  repositories: partial
teams:
  sso-engineering:
    name: SSO Engineering
    description: Roster synced externally
    management:
      members: unmanaged
repositories:
  api:
    teams: {sso-engineering: write}
```

- **Roster preservation:** Hayward leaves all existing members and maintainers untouched, never emits team membership writes for that team, and never assigns that team on organisation invitations (including under `--only-invites`).
- **Conflicting declarations:** declaring `members` or `maintainers` (including empty lists) alongside `management.members: unmanaged` is rejected. Global `management.teams: unmanaged` rejects local `management.members: authoritative`.
- **Managed team attributes:** Hayward continues to manage the team's metadata, hierarchy (`parent`, including existing undeclared parents in `management.teams: partial`), organisation roles (`org_roles`/`org_role`), and repository grants. Other declared teams keep the default authoritative roster behaviour.
- **Organisation membership and projections:** top-level `management.members` semantics are unchanged (`management.members: authoritative` still removes or converts undeclared organisation members). Effective access previews, `--max-admin-exposures`, dependency ordering, and `review_id` all use the real observed roster on GitHub.

Hayward has no separate baseline or allowlist file. Import into a separate file (`hayward import --org <org> --output export.yaml`) and review the preview before adopting or upgrading.

## Change limits and operational limits

Both preview and apply exit non-zero without making writes if planned changes exceed either inclusive limit (in `--only-invites` mode, limits apply to the invite-only plan):

| CLI flag | Action input | Default | Counts |
| --- | --- | ---: | --- |
| `--max-changes` | `max-changes` | 25 | All additions, updates, and removals |
| `--max-removals` | `max-removals` | 10 | Every change marked `-`, including permission downgrades |

A single team deletion counts as one removal even if it affects many users. Any blocked change stops the entire apply before writes start. API failures mid-apply can leave partial changes; preview again before retrying.

Other operational limits:

- Repositories with more than 100 direct collaborators paginate per affected repository (one additional GraphQL request per extra page of 100 direct collaborators).
- Seat checks require visibility of the organisation's plan.
- Writes are spaced at least 1 second apart (capped at 450 per hour), with a default 10-minute rate-limit wait budget (`--max-wait`).

## GitHub Actions

See [action.yml](../action.yml) for all inputs and outputs. The action appends the report to `$GITHUB_STEP_SUMMARY` and exposes its file path in the `report` output.

- Enable `apply: true` only in trusted workflows running the reviewed default branch. When `apply: true`, the action enables post-apply verification (`--verify`) by default; set `verify: false` to opt out (`verify` is ignored on previews).
- Keep `concurrency.cancel-in-progress: false` per organisation so overlapping runs do not interrupt an apply mid-flight.
- Keep privileged tokens out of untrusted pull request workflows (forked PRs or `pull_request_target`). Run `hayward validate` offline on pull requests instead.
- **Scheduled applies for temporary grants:** Hayward has no built-in scheduler or background daemon, so expired collaborator grants are revoked only when `hayward apply` runs at or after `00:00:00Z` on the `expires` date. To enforce expiry automatically, run a trusted scheduled workflow on the default branch (for example, `cron: '15 0 * * *'` shortly after midnight UTC) with `apply: true`, `verify: true`, `concurrency.cancel-in-progress: false`, and conservative `max-changes` and `max-removals` limits. If you prefer manual approval, run a scheduled `hayward plan --strict` workflow to surface newly expired grants, then review and apply with `--expect-review-id`. GitHub Actions cron schedules can be delayed under load, so treat scheduled applies as prompt reconciliation after the UTC boundary rather than instant midnight revocation.
