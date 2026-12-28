# Configuration and permissions

## GitHub permissions

Import, preview, and apply all start by reading the organisation's members, teams, invitations, repositories, and collaborators (including `--strict` and `--only-invites` runs). Import also checks pending invitations on every active repository.

### GitHub CLI and classic personal access tokens

Start with an organisation owner's account and the `read:org` and `repo` [OAuth scopes](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps) (check with `gh auth status`). Although `repo` includes write access, Hayward writes to GitHub only with `--apply`.

Two features can require the broader `admin:org` scope:

- **Organisation role assignments** (opt-in): use `hayward --import --org acme --include-roles` to export them. Preview and apply read roles only when the configuration manages `org_roles` or `org_role`. Ordinary `member` and `admin` membership roles are always managed without it.
- **Direct collaborator levels:** Hayward uses GraphQL `permissionSources` when available to separate direct grants from inherited team access. If a direct grant cannot be verified, `--import` stops without writing YAML and previews block the managed repository rather than guessing.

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

- **Members:** default role is `member` (`admin` for organisation owners). Adding a numeric GitHub `id` lets Hayward detect renamed accounts instead of planning a removal and new invitation. New members must accept their invitation before Hayward can reconcile maintainer roles.
- **Teams:** keys must match GitHub's slugified form of `name` (lowercase letters, digits, and underscores separated by hyphens). Optional fields: `description`, `parent`, `privacy` (`closed` or `secret`), and `notification_setting` (`notifications_enabled` or `notifications_disabled`). Declare parents in the same configuration. Secret teams cannot be nested. List each login once per team.
- **Organisation roles:** set `org_roles` on members or teams (teams also accept `org_role` for a single role). Omitting the field leaves that entry's role assignments unmanaged; set `org_roles: []` to remove all direct role assignments. Deleting a member or team still removes its access.
- **Repository permissions** are `read`, `triage`, `write`, `maintain`, and `admin`. Reports display GitHub's API names `pull` and `push` for `read` and `write`. Team grants override `defaults.repositories.teams`. Use `collaborators` for direct user grants, including organisation members. Repositories must already exist and archived repositories are read-only.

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
| `teams` | Manage declared teams fully, including their **entire roster**, settings, hierarchy and explicitly managed roles. Preserve other teams. | Also delete undeclared teams. |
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

### Per-repository management overrides

Set `repositories.<name>.management` to `authoritative`, `partial`, or `unmanaged` to override `management.repositories` on that repository while keeping global omitted-repository behaviour and independent organisation and team lifecycles.

For example, keep most repositories in `partial` mode while managing one critical repository authoritatively:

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
    management: authoritative
    teams: {engineering: write}
  legacy:
    teams: {engineering: read}
```

- `authoritative` reconciles all team grants, direct collaborators, retained conversion access, and checked invitations on that repository, including external teams when `management.teams` is not `authoritative`, without changing how omitted repositories are handled.
- `partial` applies partial repository rules to that repository alone, including explicit `none` revocations, same-fragment `defaults.repositories.teams`, external teams, invitation checks, and preserved grants.
- `unmanaged` leaves that repository untouched and suppresses `UNDECLARED` findings for it. Unlike omitting a repository under global `authoritative`, a repository marked `management: unmanaged` is not stripped of grants held by declared teams. Any grants or same-fragment defaults on an unmanaged repository are ignored for planning, outside-collaborator conversion, user lookups, invitation checks, and direct-access verification, while renamed repositories are still resolved so renames cannot silently turn an unmanaged repository into an omitted one.
- Global `management.repositories: unmanaged` is a hard off switch: per-repository `authoritative` or `partial` overrides are rejected and no repository writes, lookups, or guest conversions occur.

Hayward reports preserved entries it observes under `UNDECLARED`. These alone do not fail `--strict`. Use `--check-invitations` to inspect invitations on all active repositories. A matching invitation with a different requested permission blocks the run.

Hayward has no separate baseline or allowlist file. Import into a separate file (`hayward --import --org <org> --output export.yaml`) and review the preview before adopting or upgrading.

## Change limits and operational limits

Both preview and apply exit non-zero without making writes if planned changes exceed either inclusive limit (in `--only-invites` mode, limits apply to the invite-only plan):

| CLI flag | Action input | Default | Counts |
| --- | --- | ---: | --- |
| `--max-changes` | `max-changes` | 25 | All additions, updates, and removals |
| `--max-removals` | `max-removals` | 10 | Every change marked `-`, including permission downgrades |

A single team deletion counts as one removal even if it affects many users. Any blocked change stops the entire apply before writes start. API failures mid-apply can leave partial changes; preview again before retrying.

Other operational limits:

- Repositories with more than 100 direct collaborators stop the run.
- Seat checks require visibility of the organisation's plan.
- Writes are spaced at least 1 second apart (capped at 450 per hour), with a default 10-minute rate-limit wait budget (`--max-wait`).

## GitHub Actions

See [action.yml](../action.yml) for all inputs and outputs. The action appends the report to `$GITHUB_STEP_SUMMARY` and exposes its file path in the `report` output.

- Enable `apply: true` only in trusted workflows running the reviewed default branch.
- Keep `concurrency.cancel-in-progress: false` per organisation so overlapping runs do not interrupt an apply mid-flight.
- Keep privileged tokens out of untrusted pull request workflows (forked PRs or `pull_request_target`). Run `hayward --validate` offline on pull requests instead.
