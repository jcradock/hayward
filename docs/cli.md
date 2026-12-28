# CLI reference

Hayward previews changes by default and writes to GitHub only when `--apply` is passed.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--config` | `hayward.yaml` | Path to the main configuration file |
| `--apply` | `false` | Apply planned changes to GitHub |
| `--validate` | `false` | Validate the configuration offline without `GITHUB_TOKEN` |
| `--import` | `false` | Export current GitHub access as YAML (requires `--org`; writes `hayward.yaml` by default) |
| `--output` | `hayward.yaml` | Output file for `--import`, or `-` for stdout (refuses to overwrite existing files) |
| `--org` | `""` | Organisation to export (only valid with `--import`) |
| `--include-roles` | `false` | Include direct organisation role assignments during `--import` |
| `--all` | `false` | Show full details for effective access and undeclared items in text output |
| `--strict` | `false` | Exit non-zero in preview mode if any managed changes or renames are detected (informational `UNDECLARED` findings alone do not fail) |
| `--only-invites` | `false` | Plan and apply only organisation invitations using actual free seats and existing teams |
| `--check-invitations` | `false` | Check every active repository for pending invitations |
| `--max-changes` | `25` | Maximum total planned changes per run |
| `--max-removals` | `10` | Maximum planned removals per run |
| `--max-wait` | `10m` | Total rate-limit wait budget |
| `--json` | `false` | Emit machine-readable JSON for preview or apply runs |
| `--no-color` | `false` | Disable ANSI colour output |
| `--version` | `false` | Print version and build information offline and exit |

### Flag compatibility

Incompatible flag combinations fail before reading configuration or contacting GitHub (stdout stays empty; the error goes to stderr):

- `--version` cannot be combined with any other flag.
- `--import` only accepts `--org`, `--output`, `--max-wait`, `--include-roles`, and `--no-color`.
- `--json` works only with preview and `--apply` (`--no-color` is accepted as a no-op).
- `--apply` cannot be combined with `--strict` or `--validate`.
- `--validate` cannot be combined with `--apply`, `--strict`, `--only-invites`, or `--json`.
- `--org`, `--output`, and `--include-roles` require `--import`.

## Version (`--version`)

Runs offline with no token or configuration file:

```sh
hayward --version
# hayward v0.1.0 (commit abc1234, committed 2026-12-23T10:00:00Z, go1.27.5, linux/amd64)
```

Release builds inject `main.version` and `main.commit` via `-ldflags`. Local builds fall back to `runtime/debug.ReadBuildInfo` (module version, VCS revision with `-dirty` if modified, commit timestamp, Go version, and `GOOS/GOARCH`).

## JSON output (`--json`)

Supported for preview and `--apply` runs:

```sh
hayward --json
hayward --json --strict
hayward --json --apply
```

- **Stdout:** exactly one deterministic JSON object terminated by a newline, with no ANSI codes or progress text. All arrays encode as `[]`, never `null`.
- **Stderr:** request statistics, rate-limit waits, and CLI errors.
- **Errors:** pre-plan errors (flags, config, auth, or GitHub read failures) leave stdout empty and exit non-zero. Post-plan failures (limits exceeded, blockers, `--strict` drift, or apply errors) still write the full JSON document with `"ok": false` and `"error"` set.

### Schema (`schema_version: 1`)

- `schema_version` (`1`), `mode` (`"preview"` or `"apply"`), `organization`, `ok`, optional `error`, `dry_run`, `strict`, `only_invites`.
- `limits`: `max_changes`, `max_removals`, `changes`, `removals`, `exceeded`, optional `error`. `limits.removals` counts every change with `removal: true` (which can exceed `summary.removals` when a modification such as a role downgrade counts towards `--max-removals`).
- `summary`: `total_changes`, `additions`, `modifications`, `removals`, `risky`, `blocked`, `renamed`, `waiting`, `undeclared`, `in_sync`. `additions`, `modifications`, and `removals` partition `total_changes` by semantic `kind`.
- `changes`: ordered list with `op`, `kind` (`"addition"`, `"modification"`, `"removal"`), `removal` (boolean), `risky`, optional `risk_reason`, `text`, and target fields (`team`, `user`, `repo`, `permission`, `teams`) when applicable.
  - Operations (`op`): `create_team`, `update_team`, `remove_member`, `convert_member`, `set_member_role`, `invite`, `set_team_member`, `remove_team_member`, `add_team_role`, `remove_team_role`, `add_user_role`, `remove_user_role`, `set_team_repo`, `remove_team_repo`, `set_collaborator`, `remove_collaborator`, `cancel_repo_invitation`, `delete_team`.
- `effective_access`: projected person-by-repository impact of the planned operations across known direct, immediate team, inherited ancestor, and organisation owner paths (including unmanaged repositories). Always included in preview and `--apply` JSON output with all entries, regardless of `--all`:
  - `summary`: `people`, `repositories`, `total`, `gains`, `upgrades`, `downgrades`, `losses`, `retained`, `changes`, `pending`, `admin_exposures`, `definite_admin_escalations`, `known_admin_paths`, `pending_admin_paths`, `possible_admin_paths`.
  - `changes`: deterministic list of person-repository projections (`user`, `repo`, `direction`, optional `before`, optional `after`, `pending`, `admin_exposure`, `possible_admin_exposure`, `certainty`, `before_sources`, `after_sources`, `uncertainties`).
    - `direction`: `"gain"`, `"upgrade"`, `"downgrade"`, `"loss"`, `"retained"`, or `"change"` (when rank cannot be compared or direct access is ambiguous).
    - `certainty`: `"definite"`, `"known_path"`, or `"pending"`.
    - `before_sources` / `after_sources`: source objects with `kind` (`"org_owner"`, `"direct"`, `"direct_retained"`, `"direct_overall"`, `"team"`, `"inherited_team"`, `"masked_team"`), optional `team`, `grant_team`, `path`, and human-readable `label`.
    - `uncertainties`: applicable caveat keys (`"org_base_permission"`, `"org_roles"`, `"repo_visibility"`, `"ambiguous_direct_access"`, `"masked_team_grant"`, `"custom_role"`, `"pending_invitation"`).
  - `notes`: human-readable caveats about unobserved permissions, ambiguous direct grants, custom roles, or planned organisation role changes.
- `blocked`, `renamed`, `waiting`: string arrays.
- `undeclared`: all undeclared findings (`kind`, `text`), regardless of `--all`.
- `apply` (present only with `--apply`):
  - `attempted`: `true` once at least one write starts; `false` if preflight stops the run.
  - `applied`, `failed`, `skipped`: counts. Mid-flight errors or rate-limit stops mark the current change `"failed"` and untouched ones `"skipped"`. Owner-protection or failed-prerequisite refusals are recorded as `"skipped"` with an `error` explanation.
  - `error` (omitted on success) and `results` (per-change `op`, `kind`, `risky`, optional `risk_reason`, `text`, `status`, optional `error`).

```json
{
  "schema_version": 1,
  "mode": "preview",
  "organization": "acme",
  "ok": true,
  "dry_run": true,
  "strict": false,
  "only_invites": false,
  "limits": {
    "max_changes": 25,
    "max_removals": 10,
    "changes": 2,
    "removals": 1,
    "exceeded": false
  },
  "summary": {
    "total_changes": 2,
    "additions": 1,
    "modifications": 0,
    "removals": 1,
    "risky": 1,
    "blocked": 0,
    "renamed": 0,
    "waiting": 0,
    "undeclared": 0,
    "in_sync": false
  },
  "changes": [
    {
      "op": "create_team",
      "kind": "addition",
      "removal": false,
      "risky": false,
      "text": "create team platform",
      "team": "platform"
    },
    {
      "op": "delete_team",
      "kind": "removal",
      "removal": true,
      "risky": true,
      "risk_reason": "deletes team and all its access",
      "text": "delete team legacy",
      "team": "legacy"
    }
  ],
  "effective_access": {
    "summary": {
      "people": 0,
      "repositories": 0,
      "total": 0,
      "gains": 0,
      "upgrades": 0,
      "downgrades": 0,
      "losses": 0,
      "retained": 0,
      "changes": 0,
      "pending": 0,
      "admin_exposures": 0,
      "definite_admin_escalations": 0,
      "known_admin_paths": 0,
      "pending_admin_paths": 0,
      "possible_admin_paths": 0
    },
    "changes": [],
    "notes": []
  },
  "blocked": [],
  "renamed": [],
  "waiting": [],
  "undeclared": []
}
```

## Colour and readable summaries

ANSI colour is enabled in text mode only when stdout is an interactive terminal. It is disabled by `--no-color`, any non-empty `NO_COLOR` ([no-color.org](https://no-color.org/)), `TERM=dumb`, non-TTY stdout (pipes, files, CI), `--json`, or `--import --output -`.

Text output never relies on colour alone. Every line uses an ASCII prefix, and any non-empty report ends with a `SUMMARY` section:

| Section | Prefix | Meaning |
| --- | --- | --- |
| `CHANGE` | `+` | Addition |
| `CHANGE` | `~` | Modification not counted towards `--max-removals` |
| `CHANGE` | `-` | Any change counted towards `--max-removals`, including downgrades |
| `BLOCKED` | `x` | Blocker that stops `--apply` before writes |
| `RENAMED` | `>` | Detected user or repository rename |
| `WAITING` | `~` | Matching pending invitation |
| `UNDECLARED` | `!` | Unmanaged or preserved access observed on GitHub (informational) |

High-impact changes are also tagged inline with `[risky: <reason>]`: deleting a team, removing or converting a member, promoting/demoting/inviting an organisation admin, granting an organisation role, or granting repository `admin`.

## Effective access preview

When planned changes affect repository access for people, Hayward prints an `EFFECTIVE ACCESS` section comparing known repository roles before and after the plan. It evaluates direct collaborator grants, immediate team grants, inherited ancestor grants, organisation owner status, member conversions, and pending invitations across all visible repositories (including unmanaged repositories).

For example, when only `teams` is managed and adding `lee` to `ops` exposes `admin` on 12 unmanaged repositories:

```text
acme

CHANGE (1: +1 add, ~0 modify, -0 remove)
  + add lee to team ops

EFFECTIVE ACCESS (1 person, 12 repositories; 12 known admin paths)
  lee: gains admin on 12 repositories (repo-01, repo-02, repo-03, +9 more) via team:ops [known admin path]
  Run with --all to list all affected people and repositories.
  Note: Projected from observed direct, team, and owner grants; organisation base permissions and organisation roles are not observed.

SUMMARY
  Changes: 1 total (1 addition, 0 modifications, 0 removals)
  Effective access: 1 person, 12 repositories (12 known admin paths)
  Review the 12 known admin paths in EFFECTIVE ACCESS before applying.
```

Default text output groups identical per-person effects and truncates long lists; pass `--all` to list every affected person and repository.

### Admin path vs definite privilege escalation

Hayward separates verified privilege escalations from newly created paths whose prior baseline cannot be proved from the snapshot:

- **`[definite admin escalation]` (`certainty: "definite"`):** verified increase to `admin` where unobserved organisation permissions cannot apply (for example, upgrading an existing outside collaborator from verified direct `pull` to `admin`).
- **`[known admin path]` (`certainty: "known_path"`):** a planned change creates a known `admin` route, but prior access through unobserved organisation base permissions or organisation roles cannot be ruled out (for example, adding an active organisation member to an admin team).
- **`[pending admin path]` (`certainty: "pending"`):** an invitation (`invite` or new outside collaborator) would grant `admin` only after acceptance.
- **`[possible masked admin path]` / `[pending possible masked admin path]` (`possible_admin_exposure: true`):** a user without known prior `admin` joins (or is invited to) a surviving child team whose ancestor's `admin` grant is removed or detached in the same plan without an explicit repository update on the child, so an unobserved direct `admin` grant on the child could remain. Unlike `admin_exposure`, this is not a confirmed `admin` route and does not invent a confirmed role.
- **`retains`:** a planned removal, downgrade, team move, or member conversion leaves the user with the same known role through another surviving route (such as a second team, organisation ownership, or direct access retained on conversion).

### Limitations

Effective access previews are bounded to ordinary GitHub account repository roles visible in the fetched snapshot and need no extra token scopes:

- **Projected final state only:** projections reflect the expected final result assuming every planned write succeeds, not intermediate access during `--apply` or actual post-apply state verified from GitHub. For example, if a plan adds a member to a team that currently holds `admin` and downgrades that team's repository grant later in the same run, the member may temporarily hold `admin` between writes even though the projected final role is lower; a partial apply failure or concurrent change on GitHub can also leave actual access different from the projection.
- **Organisation base permissions and organisation roles** are not observed (Hayward reads organisation role names and IDs only when configured, never their repository permission definitions), so member gains are reported as known paths rather than definite escalations, and member removals cannot prove zero remaining access.
- **Repository visibility** is not fetched, so public repositories remain readable regardless of account grants.
- **Shadowed child-team grants:** GitHub's GraphQL `team.repositories` returns a team's effective permission, so an equal or lower direct grant on a child team hidden beneath an ancestor's grant cannot be distinguished beforehand. When an inherited grant is removed or reduced and the child team survives without an explicit repository update, Hayward marks affected entries uncertain (`masked_team_grant`) rather than claiming a confirmed loss, downgrade, or confirmed role, and flags potential new `admin` exposure via `possible_admin_exposure` for both active and invited members joining that child team.
- **Ambiguous direct grants and custom repository roles:** repositories with overall-only collaborator data (`permissionSources` unavailable) or custom unranked roles are reported as uncertain changes rather than definite gains, losses, or retentions.
- **Non-account access** such as deploy keys, GitHub Apps, and enterprise owners is outside scope.
