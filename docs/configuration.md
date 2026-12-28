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
- **Repositories:** permissions are `read`, `triage`, `write`, `maintain`, and `admin` (reports display GitHub's API names `pull` and `push` for `read` and `write`). Team grants override `defaults.repositories.teams`; `none` cancels a default (and in `partial` mode explicitly revokes a direct team grant). `collaborators` covers direct user grants, including organisation members; `none` revokes a direct grant or matching repository invitation in `partial` mode without converting organisation members to outside collaborators. Repositories must already exist; archived repositories are read-only.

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

Omitted sections are `unmanaged`. Declared sections default to `authoritative`, including empty mappings such as `teams: {}`. Override modes in the main file:

```yaml
management:
  members: unmanaged
  teams: partial
  repositories: partial
```

`teams` and `repositories` support `unmanaged`, `partial`, and `authoritative` independently; `members` supports only `unmanaged` and `authoritative`. Setting `authoritative` or `partial` requires the corresponding section to be present.

- **Members (`unmanaged` or `authoritative`):** requires at least one declared `admin`. Hayward can remove members, cancel invitations, convert members to outside collaborators, and reconcile explicitly managed organisation roles. Converting a member also reconciles retained access on managed repositories while leaving unmanaged or omitted partial access untouched. Pending invitations whose role or permission disagrees with the configuration block the run.
- **Teams (`authoritative` or `partial`):** Hayward reconciles settings, exact roster, roles, and hierarchy for declared teams. In `authoritative` mode, undeclared teams are deleted. In `partial` mode, undeclared teams (with their rosters, settings, hierarchy, and roles) are preserved and reported under `UNDECLARED` without writing, and repositories can grant access to existing external teams. Before reducing or removing a parent team's grant or reparenting a team, Hayward grants affected child teams their required direct access first and skips dependent removals if that prerequisite fails.
- **Repositories (`authoritative` or `partial`):** in `authoritative` mode, Hayward reconciles all team grants, direct collaborators, and invitations on declared repositories, and removes grants from declared teams on omitted repositories. In `partial` mode, Hayward enforces the exact declared grants on named repositories (including downgrades), while preserving omitted team grants, direct collaborators, invitations, and other repositories (even for declared teams) and reporting them under `UNDECLARED` without writing. Use explicit `none` under `teams` (including `defaults.repositories.teams`) or `collaborators` to revoke a direct team grant, direct collaborator grant, or matching repository invitation in `partial` mode; `none` never converts an organisation member to an outside collaborator.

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
