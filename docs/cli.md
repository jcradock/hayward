# CLI reference

Running `hayward` with no arguments (or `--help`) prints command usage. Hayward previews changes with `hayward plan` and writes to GitHub only when you run `hayward apply`.

## Commands

| Command | Description |
| --- | --- |
| `hayward plan [flags]` | Compare configuration against GitHub and preview changes (read-only) |
| `hayward apply [flags]` | Apply planned changes to GitHub |
| `hayward validate [flags]` | Validate configuration offline without `GITHUB_TOKEN` |
| `hayward import --org <org> [flags]` | Export existing GitHub access as YAML (writes `hayward.yaml` by default) |
| `hayward audit (--user <login> \| --repo <repo>) [flags]` | Inspect observed GitHub access and pending invitations for one user or repository (read-only) |
| `hayward version` | Print version and build information offline (root `--version` is also supported) |

Run `hayward <command> --help` to see flags for a specific command.

## Command flags

### `hayward plan`

| Flag | Default | Description |
| --- | --- | --- |
| `--config` | `hayward.yaml` | Path to the main configuration file |
| `--base-config` | `""` | Base configuration file used to distinguish proposed changes from pre-existing drift (must be non-empty when set) |
| `--strict` | `false` | Exit non-zero if any managed changes or renames are detected (informational `UNDECLARED` findings alone do not fail) |
| `--only-invites` | `false` | Plan only organisation invitations using actual free seats and existing teams |
| `--check-invitations` | `false` | Check every active repository for pending invitations |
| `--max-changes` | `25` | Maximum total planned changes per run |
| `--max-removals` | `10` | Maximum planned removals per run |
| `--max-admin-exposures` | unset | Maximum planned new admin paths including pending and possible (non-negative; unset disables the cap) |
| `--max-wait` | `10m` | Total rate-limit wait budget |
| `--all` | `false` | Show full details for effective access and undeclared items in text output |
| `--json` | `false` | Emit machine-readable JSON |
| `--no-color` | `false` | Disable ANSI colour output |

### `hayward apply`

| Flag | Default | Description |
| --- | --- | --- |
| `--config` | `hayward.yaml` | Path to the main configuration file |
| `--verify` | `false` | Re-read GitHub after applying to verify managed state and report offboarding retained access |
| `--enforce-offboarding` | `false` | Fail verification if a removed or converted user retains unexpected access, invitations, or unverifiable visibility (requires `--verify`) |
| `--expect-review-id` | `""` | Require the fresh plan's `review_id` to match a reviewed preview before applying (must be non-empty when set) |
| `--only-invites` | `false` | Apply only organisation invitations using actual free seats and existing teams |
| `--check-invitations` | `false` | Check every active repository for pending invitations |
| `--max-changes` | `25` | Maximum total planned changes per run |
| `--max-removals` | `10` | Maximum planned removals per run |
| `--max-admin-exposures` | unset | Maximum planned new admin paths including pending and possible (non-negative; unset disables the cap) |
| `--max-wait` | `10m` | Total rate-limit wait budget |
| `--all` | `false` | Show full details for effective access and undeclared items in text output |
| `--json` | `false` | Emit machine-readable JSON |
| `--no-color` | `false` | Disable ANSI colour output |

### `hayward validate`

| Flag | Default | Description |
| --- | --- | --- |
| `--config` | `hayward.yaml` | Path to the main configuration file |
| `--no-color` | `false` | Disable ANSI colour output |

### `hayward import`

| Flag | Default | Description |
| --- | --- | --- |
| `--org` | `""` | Organisation to export (required) |
| `--output` | `hayward.yaml` | Output file, or `-` for stdout (refuses to overwrite existing files) |
| `--include-roles` | `false` | Include direct organisation role assignments during import |
| `--max-wait` | `10m` | Total rate-limit wait budget |
| `--no-color` | `false` | Disable ANSI colour output |

GitHub does not store collaborator expiry dates, so `hayward import` exports scalar grants only; replacing an existing configuration with its output drops declared `expires` dates.

### Flag validation

Unknown commands, unknown flags, unexpected positional arguments, and invalid flag combinations fail before reading configuration or contacting GitHub (stdout stays empty; the error goes to stderr):

- `--version` at the root accepts no other flags or arguments (neither does `hayward version`).
- `--base-config` requires a non-empty path when passed to `hayward plan`, and both configurations must target the same organisation.
- `--enforce-offboarding` requires `--verify` on `hayward apply`.
- `--expect-review-id` requires a non-empty value when passed to `hayward apply`.
- `hayward audit` requires exactly one of `--user` or `--repo`.
- `--json` is available on `hayward plan`, `hayward apply`, and `hayward audit` (`--no-color` is accepted as a no-op).

## Version (`hayward version`)

Runs offline with no token or configuration file:

```sh
hayward version
# hayward v0.1.0 (commit abc1234, committed 2026-12-23T10:00:00Z, go1.27.5, linux/amd64)
```

`hayward --version` is supported as a root convenience flag and prints the same line.

Release builds inject `main.version` and `main.commit` via `-ldflags`. Local builds fall back to `runtime/debug.ReadBuildInfo` (module version, VCS revision with `-dirty` if modified, commit timestamp, Go version, and `GOOS/GOARCH`).

## JSON output (`--json`)

Supported for `hayward plan`, `hayward apply`, and `hayward audit`:

```sh
hayward plan --json
hayward plan --json --strict
hayward apply --json
hayward apply --json --verify
hayward audit --user lee --json
hayward audit --repo payments --json
```

- **Stdout:** exactly one deterministic JSON object terminated by a newline, with no ANSI codes or progress text. All arrays encode as `[]`, never `null`.
- **Stderr:** request statistics, rate-limit waits, and CLI errors.
- **Errors:** pre-plan errors (flags, config, auth, or GitHub read failures) leave stdout empty and exit non-zero. Post-plan failures (limits exceeded, blockers, `--strict` drift, or apply errors) still write the full JSON document with `"ok": false` and `"error"` set.

### Schema (`schema_version: 1`)

- `schema_version` (`1`), `mode` (`"preview"` or `"apply"`), `organization`, optional `default_repository_permission` (`"none"`, `"pull"`, `"push"`, or `"admin"`, omitted when missing or unrecognised), `review_id`, optional `expected_review_id`, `ok`, optional `error`, `dry_run`, `strict`, `only_invites`, `verify`, optional `enforce_offboarding`.
  - `review_id` is a deterministic `sha256:...` digest of the semantic plan: organisation, observed organisation base permission (`default_repository_permission`), management scope (including per-repository and per-team member overrides, managed temporary collaborator grants even when live permissions already match, and `--only-invites`), planned operations (including resolved account IDs, team rename source slugs and live team IDs, target fields, temporary collaborator `expires` dates, and prerequisites), projected effective-access changes (including identities, permissions, repositories, source/inheritance paths, and uncertainties), structured renames, waiting invitations (including temporary collaborator `expires` dates), and blocker state. It does not depend on rendered prose or summary counts. Pass it back via `--expect-review-id` (or the `expect-review-id` Action input) to stop `hayward apply` before writes if the planned operations, targets, expiry state, or effective impact change after review. Keep the approved preview in a trusted location. For example, use <code>hayward apply --expect-review-id "$(jq -er '.review_id' approved.json)"</code>. Computing the expected ID from a new preview at apply time would bypass the review.
- `limits`: `max_changes`, `max_removals`, optional `max_admin_exposures`, `changes`, `removals`, `admin_exposures`, `exceeded`, optional `error`. `limits.removals` counts every change with `removal: true` (which can exceed `summary.removals` when a modification such as a role downgrade counts towards `--max-removals`). `limits.admin_exposures` counts `effective_access.summary.admin_exposures + effective_access.summary.possible_admin_paths` (definite, known, pending, and possible masked admin paths).
- `summary`: `total_changes`, `additions`, `modifications`, `removals`, `risky`, `blocked`, `renamed`, `waiting`, `undeclared`, `in_sync`. `additions`, `modifications`, and `removals` partition `total_changes` by semantic `kind`.
- `changes`: ordered list with `op`, `kind` (`"addition"`, `"modification"`, `"removal"`), optional `origin` (`"introduced"`, `"changed"`, or `"pre_existing"`, present only with `--base-config`), `removal` (boolean), `risky`, optional `risk_reason`, `text`, and target fields (`team`, optional `from_team` for in-place team renames, `user`, `repo`, `permission`, optional `expires` in `YYYY-MM-DD` format for temporary collaborator grants, `teams`) when applicable.
  - Operations (`op`): `create_team`, `update_team`, `remove_member`, `convert_member`, `set_member_role`, `invite`, `set_team_member`, `remove_team_member`, `add_team_role`, `remove_team_role`, `add_user_role`, `remove_user_role`, `set_team_repo`, `remove_team_repo`, `set_collaborator`, `remove_collaborator`, `cancel_repo_invitation`, `delete_team`.
- `effective_access`: projected person-by-repository impact of the planned operations across known direct, immediate team, inherited ancestor, organisation base permission (active members only), and organisation owner paths (including unmanaged repositories). Always included in `hayward plan` and `hayward apply` JSON output with all entries, regardless of `--all`:
  - `summary`: `people`, `repositories`, `total`, `gains`, `upgrades`, `downgrades`, `losses`, `retained`, `changes`, `pending`, `admin_exposures`, `definite_admin_escalations`, `known_admin_paths`, `pending_admin_paths`, `possible_admin_paths`.
  - `changes`: deterministic list of person-repository projections (`user`, optional `repo`, optional `repo_count`, optional `excluded_repos`, `direction`, optional `before`, optional `after`, `pending`, `admin_exposure`, `possible_admin_exposure`, `certainty`, `before_sources`, `after_sources`, `uncertainties`). On large plans where implicit organisation base permission changes would exceed 250 baseline-only entries, baseline-only entries are compacted to one entry per person with `repo` omitted, `repo_count` set, and any explicit exceptions listed in `excluded_repos`, while explicit repository exceptions remain evaluated individually and summary counts, `review_id`, and `--max-admin-exposures` reflect the exact repository coverage.
    - `direction`: `"gain"`, `"upgrade"`, `"downgrade"`, `"loss"`, `"retained"`, or `"change"` (when rank cannot be compared or direct access is ambiguous).
    - `certainty`: `"definite"`, `"known_path"`, or `"pending"`.
    - `before_sources` / `after_sources`: source objects with `kind` (`"org_owner"`, `"org_base"`, `"direct"`, `"direct_retained"`, `"direct_overall"`, `"team"`, `"inherited_team"`, `"masked_team"`), optional `team`, `grant_team`, `path`, and human-readable `label`.
    - `uncertainties`: applicable caveat keys (`"org_base_permission"` when missing or unrecognised, `"org_roles"`, `"repo_visibility"`, `"ambiguous_direct_access"`, `"masked_team_grant"`, `"custom_role"`, `"pending_invitation"`).
  - `notes`: human-readable caveats about unobserved permissions, ambiguous direct grants, custom roles, or planned organisation role changes.
- `warnings` (omitted when empty): advisory notices such as reminding you to check `CODEOWNERS` files when renaming a team (Hayward does not read repository contents).
- `blocked`, `renamed`, `waiting`: string arrays.
- `undeclared`: all undeclared findings (`kind`, `text`), regardless of `--all`.
- `base_comparison` (present only for `hayward plan --base-config <path>`): additive comparison of the proposed configuration plan against the base configuration plan evaluated on the same live snapshot:
  - `base_config`: the `--base-config` path.
  - `base_review_id`: semantic `review_id` of the base configuration's plan.
  - `summary`: `base_in_sync`, `introduced`, `changed`, `cancelled`, `pre_existing`, `risky` (risky operations among introduced and changed entries), optional `temporary_grant_changes`, `blocked_introduced`, `blocked_pre_existing`, `blocked_resolved`.
  - `introduced`, `cancelled`, `pre_existing`: lists of `JSONChange` entries.
  - `changed`: list of `{before, after, details?}` objects where an operation on the same target changed between the base and proposed plans (`details` lists changed team settings when the rendered operation text is unchanged).
  - `temporary_grants` (omitted when empty): deterministic list of temporary collaborator expiry changes (`kind`: `"added"`, `"extended"`, `"shortened"`, `"made_permanent"`, `"dropped_management"`, or `"revoked"`, plus `repo`, `user`, optional `user_id`, optional `before_expires`, optional `after_expires`, `before_state`, `after_state`). Reported even when live permissions already match and no immediate GitHub write is planned, distinguishing making a grant permanent from dropping management or revoking it.
  - `effective_access`: `{summary, introduced, changed, cancelled, pre_existing, notes}` partitioning projected effective-access changes against the base plan (`summary.admin_exposures` and `summary.possible_admin_paths` count exposures introduced or changed by the proposed configuration).
  - `warnings` (omitted when empty): `{introduced, pre_existing, resolved}` string arrays for advisory warnings such as `CODEOWNERS` notices on team renames.
  - `blocked`: `{introduced, pre_existing, resolved}` string arrays.
- `apply` (present only for `hayward apply`):
  - `attempted`: `true` once at least one write starts; `false` if preflight stops the run.
  - `applied`, `failed`, `skipped`: counts. Mid-flight errors or rate-limit stops mark the current change `"failed"` and untouched ones `"skipped"`. Owner-protection or failed-prerequisite refusals are recorded as `"skipped"` with an `error` explanation.
  - `error` (omitted on success) and `results` (per-change `op`, `kind`, `risky`, optional `risk_reason`, `text`, `status`, optional `error`).
- `verification` (present only with `--verify`):
  - `attempted` (`true` once post-apply reading starts; `false` if apply had no changes, was blocked, exceeded limits, or failed), optional `offboarding_enforced`, `ok`, optional `error`, optional `default_repository_permission`.
  - `summary`, `changes`, `blocked`, `renamed`, `waiting`, `undeclared`: results of the fresh post-apply live read, resolve, and plan (honouring management scope and `--only-invites`). Remaining managed `changes`, `blocked`, or read failures make `ok: false`; matching pending invitations (`waiting`) and preserved partial/unmanaged grants (`undeclared`) alone do not fail verification.
  - `offboarding`: live post-apply retained access reports for users targeted by `remove_member` or `convert_member` (`action`, `user`, `active_member`, `org_role`, optional `base_permission` for active members, `declared_in_config`, `teams`, `org_roles`, optional `pending_org_invitation`, `repositories`, `pending_repo_invitations`, `unchecked_repos`, `email_only_invitations`, `unknowns`, `notes`; when `--enforce-offboarding` is enabled, also `enforced`, `ok`, and optional `violations` and `unverifiable`).
  - `notes`: verification caveats (for example, that no further writes were made).

```json
{
  "schema_version": 1,
  "mode": "preview",
  "organization": "acme",
  "review_id": "sha256:...",
  "ok": true,
  "dry_run": true,
  "strict": false,
  "only_invites": false,
  "verify": false,
  "limits": {
    "max_changes": 25,
    "max_removals": 10,
    "changes": 2,
    "removals": 1,
    "admin_exposures": 0,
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

## Comparing against a base configuration (`--base-config`)

Pass `--base-config <path>` to `hayward plan` to review a proposed configuration change separately from pre-existing live drift:

```sh
hayward plan --config proposed/hayward.yaml --base-config base/hayward.yaml
hayward plan --config proposed/hayward.yaml --base-config base/hayward.yaml --json
```

- **Relative includes and organisation check:** each configuration resolves `include` globs relative to its own directory. Mismatched organisations fail offline before contacting GitHub.
- **Single live snapshot:** Hayward fetches the organisation snapshot once and evaluates both configurations against it (reusing resolved lookups without leaking base-only missing users or repository invitations into the proposed plan).
- **Clear separation of outcomes:** text output separates `PROPOSED CONFIG CHANGES` (introduced operations and operations replacing a base-plan operation on the same target), `TEMPORARY GRANT EXPIRY CHANGES` (added, extended, shortened, made permanent, dropped management, or revoked expiry schedules, shown even when no immediate GitHub write is needed), `CANCELLED FROM BASE PLAN` (base-plan operations eliminated by the proposed configuration, such as codifying live drift), and `PRE-EXISTING DRIFT` (operations unchanged from the base plan), alongside split `EFFECTIVE ACCESS` and `BLOCKED` sections.
- **Full reconciliation semantics preserved:** top-level `changes`, `effective_access`, `summary`, `review_id`, `--max-changes`, `--max-removals`, `--max-admin-exposures`, blockers, and `--strict` continue to reflect the full proposed reconciliation plan that `hayward apply` would execute. A `review_id` from `hayward plan --base-config ... --json` matches `hayward apply --expect-review-id` for the same proposed plan.
- **Trusted environments only:** `hayward plan --base-config` requires an organisation-authorised `GITHUB_TOKEN`. Run it locally or in a trusted workflow; never expose organisation tokens on untrusted pull requests.

## Colour and readable summaries

ANSI colour is enabled in text mode only when stdout is an interactive terminal. It is disabled by `--no-color`, any non-empty `NO_COLOR` ([no-color.org](https://no-color.org/)), `TERM=dumb`, non-TTY stdout (pipes, files, CI), `--json`, or `hayward import --output -`.

Text output never relies on colour alone. Every line uses an ASCII prefix, and any non-empty report ends with a `SUMMARY` section:

| Section | Prefix | Meaning |
| --- | --- | --- |
| `CHANGE` | `+` | Addition |
| `CHANGE` | `~` | Modification not counted towards `--max-removals` |
| `CHANGE` | `-` | Any change counted towards `--max-removals`, including downgrades |
| `BLOCKED` | `x` | Blocker that stops `hayward apply` before writes |
| `WARNING` | `!` | Advisory warning (such as checking `CODEOWNERS` after a team rename) |
| `RENAMED` | `>` | Detected user or repository rename |
| `WAITING` | `~` | Matching pending invitation |
| `UNDECLARED` | `!` | Unmanaged or preserved access observed on GitHub (informational) |

High-impact changes are also tagged inline with `[risky: <reason>]`: deleting a team, removing or converting a member, promoting/demoting/inviting an organisation admin, granting an organisation role, or granting repository `admin`.

## Effective access preview

When planned changes affect repository access for people, Hayward prints an `EFFECTIVE ACCESS` section comparing known repository roles before and after the plan. It evaluates direct collaborator grants, immediate team grants, inherited ancestor grants, organisation base permissions for active members (never outside collaborators), organisation owner status, member conversions, and pending invitations across all visible repositories (including unmanaged repositories). When an active member loses a team or direct source but keeps an equal or lower baseline permission through the organisation's `default_repository_permission`, Hayward reports retention (`retains`) or downgrade (`downgrades`) rather than loss of access. Hayward reads `default_repository_permission` from the existing organisation response without making extra API calls and never writes to the setting.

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
- **`[known admin path]` (`certainty: "known_path"`):** a planned change creates a known `admin` route, but prior access through unobserved organisation roles (or missing/unrecognised organisation base permissions) cannot be ruled out (for example, adding an active organisation member to an admin team).
- **`[pending admin path]` (`certainty: "pending"`):** an invitation (`invite` or new outside collaborator) would grant `admin` only after acceptance (including inviting a new organisation member when `default_repository_permission` is `admin`).
- **`[possible masked admin path]` / `[pending possible masked admin path]` (`possible_admin_exposure: true`):** a user without known prior `admin` joins (or is invited to) a surviving child team whose ancestor's `admin` grant is removed or detached in the same plan without an explicit repository update on the child, so an unobserved direct `admin` grant on the child could remain. Unlike `admin_exposure`, this is not a confirmed `admin` route and does not invent a confirmed role.
- **`retains`:** a planned removal, downgrade, team move, or member conversion leaves the user with the same known role through another surviving route (such as a second team, organisation base permission, organisation ownership, or direct access retained on conversion).

### Limitations

Effective access previews are bounded to ordinary GitHub account repository roles visible in the fetched snapshot and need no extra token scopes:

- **Projected final state only:** projections reflect the expected final result assuming every planned write succeeds, not actual post-apply state verified from GitHub. Hayward sequences privilege reductions and member removals ahead of dependent joins and grant increases (and refuses dependent writes if a prerequisite fails), but a partial apply failure or concurrent change on GitHub can still leave actual access different from the projection.
- **Organisation base permissions and organisation roles:** Hayward reads `default_repository_permission` from `GET /orgs/{org}` when present and recognised (`none`, `read`/`pull`, `write`/`push`, or `admin`) and applies it to active members only (never outside collaborators). When `default_repository_permission` is omitted or unrecognised, Hayward preserves `org_base_permission` uncertainty. Organisation role definitions are not read (Hayward reads role names and IDs only when configured), so member gains remain known paths rather than definite escalations, and member removals cannot prove zero remaining access while membership persists.
- **Repository visibility** is not fetched, so public repositories remain readable regardless of account grants.
- **Shadowed child-team grants:** GitHub's GraphQL `team.repositories` returns a team's effective permission, so an equal or lower direct grant on a child team hidden beneath an ancestor's grant cannot be distinguished beforehand. When an inherited grant is removed or reduced and the child team survives without an explicit repository update, Hayward marks affected entries uncertain (`masked_team_grant`) rather than claiming a confirmed loss, downgrade, or confirmed role, and flags potential new `admin` exposure via `possible_admin_exposure` for both active and invited members joining that child team.
- **Ambiguous direct grants and custom repository roles:** repositories with overall-only collaborator data (`permissionSources` unavailable) or custom unranked roles are reported as uncertain changes rather than definite gains, losses, or retentions.
- **Non-account access** such as deploy keys, GitHub Apps, and enterprise owners is outside scope.

## Post-apply verification (`--verify`)

With `hayward apply --verify`, Hayward reads GitHub again after a successful write run and rebuilds the plan. It rechecks cancelled repository invitations even without `--check-invitations`. If there are no changes to apply, it skips the second read.

```sh
hayward apply --verify
hayward apply --verify --check-invitations
hayward apply --verify --json
```

In the composite GitHub Action (`action.yml`), `verify` defaults to `'true'` whenever `apply: true` (opt out with `verify: false`).

- **Preserves the original apply report:** text output appends a `VERIFY` section after `APPLY`; `--json` keeps the original plan and `apply` object intact and adds `verification`.
- **Never auto-writes a second time:** if verification finds remaining managed drift (for example, when removing a parent team's `admin` grant reveals a previously masked direct `write` grant on a child team that was also set to `none`), Hayward reports the remaining drift and exits non-zero without making further writes.
- **Failure criteria:** verification fails on remaining managed `changes`, `blocked` findings, or post-apply read/visibility errors. Matching pending invitations (`WAITING`) and preserved partial or unmanaged grants (`UNDECLARED`) alone do not fail verification. Verification honours the configured management modes and `--only-invites`.
- **Offboarding retained access:** whenever an apply removes or converts organisation members, verification inspects the live post-apply snapshot for those users and reports any privilege retained on declared or undeclared repositories, pending invitations, and unknowns (such as unchecked repository invitations when `--check-invitations` is not set, or email-only invitations without a GitHub login). By default these findings are informational so ordinary `--verify` semantics are unchanged.
- **Opt-in offboarding enforcement (`--enforce-offboarding`):** pass `hayward apply --verify --enforce-offboarding` (or `enforce-offboarding: true` in `action.yml`) to require every removed or converted user to hold only their configured active retained direct grants at no greater permission (expired temporary collaborator grants are never allowed). When any user is removed or converted, Hayward performs the fresh post-apply read with full pending-invitation coverage across every active visible repository even without `--check-invitations`, using the same UTC run clock as the apply plan. Any active membership, team membership, organisation role, unexpected grant (including on unmanaged or archived repositories), over-privileged grant, unexpected or over-privileged pending invitation, or unverifiable visibility condition (such as email-only invitations, unchecked repository invitations, unranked custom roles on an allowed grant, or read errors) fails verification non-zero without making corrective writes. Enforcement covers departures in this apply only. Use `hayward audit --user <login>` for later checks. Organisation roles are checked when the configuration manages roles. Visibility is limited by the token and GitHub APIs. In particular, public repository visibility, hidden private repositories, secret teams invisible to the token, deploy keys, GitHub Apps, and enterprise owners are not observed.

## Access audit (`hayward audit`)

`hayward audit` is a standalone read-only command for inspecting observed GitHub access and pending invitations for either one user (`--user`) or one repository (`--repo`), including resources outside `hayward.yaml`:

```sh
hayward audit --user lee
hayward audit --user lee --config path/to/hayward.yaml --json
hayward audit --repo payments
hayward audit --repo payments --config path/to/hayward.yaml --json
```

| Flag | Default | Description |
| --- | --- | --- |
| `--user` | `""` | GitHub login to audit (mutually exclusive with `--repo`) |
| `--repo` | `""` | Repository name to audit (mutually exclusive with `--user`) |
| `--config` | `hayward.yaml` | Configuration file used for the organisation name, role opt-in, and declared/undeclared classification |
| `--all` | `false` | List all entries in text output without compact truncation |
| `--json` | `false` | Emit machine-readable JSON (`schema_version: 1`, `mode: "audit"`) |
| `--no-color` | `false` | Disable ANSI colour output |
| `--max-wait` | `10m` | Total rate-limit wait budget |

### User audit (`--user`)

`hayward audit --user <login>` checks pending invitations on every active visible repository (including undeclared repositories) and reports direct collaborator grants, immediate and inherited team paths, organisation base permissions for active members (never outside collaborators), organisation owner paths, and organisation roles (when the configuration manages `org_roles`/`org_role`). JSON output includes optional top-level `default_repository_permission` and per-user `base_permission` (set only when the user is an active member with a non-`none` base permission).

If the requested login has no observed grants, membership or invitations, Hayward uses its configured numeric member ID to find a renamed member. The report shows the current login.

### Repository audit (`--repo`)

`hayward audit --repo <repo>` inspects one repository without checking pending invitations on unrelated repositories or performing org-wide per-user scans. It reports:

- **Status and baseline access:** repository name, declared/undeclared and archived state, observed organisation roles (when configured), and `base_access` (`permission`, `active_members`, `additional_members`, and in `--json` / `--all` a deterministic sorted `additional_logins` list of active organisation members whose only observed access is the organisation base permission; default text output prints a compact count, and outside collaborators never receive base permissions).
- **Teams (`teams`):** teams with direct or inherited grants on the repository (including empty teams), with immediate member counts, source paths, and per-team uncertainties (such as `masked_team_grant` on child teams).
- **Users (`users`):** every direct collaborator (both active organisation members and outside collaborators, marked via `outside_collaborator`), member of a team with direct or inherited access, and organisation owner, with their effective permission, all observed source paths (`org_owner`, `org_base`, `direct`, `direct_overall`, `team`, `inherited_team`), and uncertainties.
- **Pending invitations:** `pending_repo_invitations` on the target repository (including email-only invitations) and `pending_org_invitations` that grant owner, baseline, or unknown-baseline access on acceptance. When a repository is archived, Hayward skips fetching repository invitations and reports `invitations_checked: false`, `invitations_skipped_reason: "archived"`, and `unchecked_repo_invitations`.

If the requested repository name was renamed in the organisation, Hayward resolves it to the current repository name. If the repository is not found in the organisation, `hayward audit --repo` exits non-zero with empty stdout.

### Audit and offboarding limitations

Audit and post-apply offboarding reports describe observed access in the fetched snapshot and never claim complete organisation visibility:

- **Organisation base permissions** are read from `GET /orgs/{org}` (`default_repository_permission`) and applied to active members only (never outside collaborators). If the field is omitted or unrecognised, Hayward preserves `org_base_permission` in `unknowns` for active members and repository audits (and reports it as unverifiable under `--enforce-offboarding` if a departed user remains an active member).
- **Organisation roles** are only read when `org_roles`/`org_role` is configured, and role definitions are not expanded into repository permissions.
- **Repository visibility** is not read; public repositories remain readable regardless of account grants.
- **Email-only invitations** have no GitHub login and cannot be matched to or ruled out for a specific username.
- **Organisation invitation team lists** are not read; for repository audits, non-admin pending organisation invitations are flagged with `pending_org_invitation_teams` whenever the organisation base permission is below `admin`.
- **Unchecked repository invitations** apply during `hayward apply --verify` unless `--check-invitations` is passed; `hayward audit --user` checks every active visible repository, and `hayward audit --repo` checks the target repository when it is not archived (reporting archived repositories honestly as skipped with `invitations_checked: false` and `invitations_skipped_reason: "archived"`).
- **Hidden private repositories, secret teams invisible to the token, deploy keys, GitHub Apps, and enterprise owners** are not observed.
