# Hayward CLI

Hayward compares a declarative YAML configuration against a GitHub organisation.
By default it runs a dry-run preview and makes no writes unless `--apply` is passed.

## Modes and flags

| Flag | Default | Description |
| --- | --- | --- |
| `--config` | `hayward.yaml` | Path to the configuration file |
| `--apply` | `false` | Apply planned changes to GitHub |
| `--validate` | `false` | Validate the configuration offline without `GITHUB_TOKEN` |
| `--import` | `false` | Export current GitHub access to stdout as YAML |
| `--org` | `""` | Organisation to export (only valid with `--import`) |
| `--include-roles` | `false` | Include direct organisation role assignments during `--import` |
| `--all` | `false` | Expand all undeclared access findings in text output |
| `--strict` | `false` | Exit non-zero in preview mode if there are changes or renames |
| `--only-invites` | `false` | Plan and apply only organisation invitations (using actual free seats and existing teams) |
| `--check-invitations` | `false` | Check every active repository for pending invitations |
| `--max-changes` | `25` | Maximum total planned changes per run |
| `--max-removals` | `10` | Maximum planned removals per run |
| `--max-wait` | `10m` | Total rate-limit wait budget |
| `--json` | `false` | Emit machine-readable JSON for preview or apply runs |
| `--no-color` | `false` | Disable ANSI colour output |
| `--version` | `false` | Print version and Go build information and exit |

### Flag compatibility

Hayward rejects incompatible flag combinations before reading configuration files
or contacting GitHub, leaving stdout empty and writing the error to stderr:

- `--version` cannot be combined with any other flag (including `--json`, `--apply`, `--validate`, or `--import`).
- `--import` only accepts `--org`, `--max-wait`, and `--include-roles`. Combining `--import` with `--json`, `--apply`, `--validate`, `--no-color`, or other preview flags fails explicitly.
- `--json` is supported for preview and `--apply` runs. Combining `--json` with `--validate`, `--import`, or `--version` fails explicitly. `--no-color` is accepted with `--json` as a no-op because JSON output never includes ANSI escape codes.
- `--apply` cannot be combined with `--strict` or `--validate`.
- `--validate` cannot be combined with `--apply`, `--strict`, `--only-invites`, or `--json`.
- `--org` and `--include-roles` require `--import`.

## Version information (`--version`)

`hayward --version` runs completely offline with no `GITHUB_TOKEN` and no configuration file:

```sh
hayward --version
# hayward v0.2.0 (commit abc1234, committed 2026-12-23T10:00:00Z, go1.27.5, linux/amd64)
```

Release builds inject version metadata at link time using Go `-ldflags`:

```sh
go build -ldflags "-X main.version=v0.2.0 -X main.commit=$(git rev-parse --short HEAD)" .
```

When those linker variables are left at their defaults (`version="dev"`, `commit="unknown"`),
Hayward falls back to Go's embedded build info (`runtime/debug.ReadBuildInfo`):

- Module version (`info.Main.Version`) when built via a versioned `go install`.
- VCS revision (`vcs.revision`, suffixed with `-dirty` when `vcs.modified=true`) and commit timestamp (`vcs.time`) when built from a Git checkout.
- Go toolchain version (`go1.x.y`) and target platform (`GOOS/GOARCH`).

## Machine-readable output (`--json`)

Use `--json` in preview or `--apply` runs for scripts, CI pipelines, and pull request automation:

```sh
hayward --json
hayward --json --strict
hayward --json --apply
```

### Stdout and stderr guarantees

- **Clean stdout:** When `--json` is active and a plan is built, stdout contains exactly one formatted JSON object terminated by a newline, with no ANSI colour escapes and no human-readable progress text.
- **Diagnostics on stderr:** API request statistics, rate-limit wait notices, and CLI error lines are written exclusively to stderr.
- **Pre-plan errors:** If flag validation, configuration loading, authentication, or GitHub read calls fail before a plan is built, stdout stays empty and the command exits non-zero.
- **Post-plan failures:** If a plan is built and the run exits non-zero (for example because `--max-changes` or `--max-removals` was exceeded, a change is blocked, `--strict` detected drift, or `--apply` encountered API errors), Hayward still writes the full JSON document to stdout with `"ok": false` and `"error"` populated before exiting non-zero.

### Schema (`schema_version: 1`)

Top-level fields are stable `snake_case`, deterministic for a given plan and outcome (no wall-clock durations), and all array fields are encoded as `[]` rather than `null`.

- `schema_version` (integer): Always `1`.
- `mode` (string): `"preview"` or `"apply"`.
- `organization` (string): Target GitHub organisation name.
- `ok` (boolean): `true` if the command exited with status 0, `false` otherwise.
- `error` (string, omitted when `ok` is `true`): Final error message.
- `dry_run` (boolean): `true` in preview mode, `false` when `--apply` is set.
- `strict` (boolean): Whether `--strict` was set.
- `only_invites` (boolean): Whether `--only-invites` was set.
- `limits` (object): `max_changes`, `max_removals`, `changes`, `removals`, `exceeded`, and optional `error`.
  - `limits.removals` counts every planned change with `removal: true` (matching `Plan.Removals()` and `--max-removals`). This can be higher than `summary.removals` when a privilege-reducing modification (such as a role downgrade with `kind: "modification"` and `removal: true`) counts against `--max-removals`.
- `summary` (object): `total_changes`, `additions`, `modifications`, `removals`, `risky`, `blocked`, `renamed`, `waiting`, `undeclared`, and `in_sync`.
  - `summary.additions`, `summary.modifications`, and `summary.removals` partition `summary.total_changes` by semantic `kind` (`"addition"`, `"modification"`, `"removal"`).
- `changes` (array): Ordered list of planned changes:
  - `op` (string): Stable operation name (`create_team`, `update_team`, `remove_member`, `convert_member`, `set_member_role`, `invite`, `set_team_member`, `remove_team_member`, `add_team_role`, `remove_team_role`, `add_user_role`, `remove_user_role`, `set_team_repo`, `remove_team_repo`, `set_collaborator`, `remove_collaborator`, `cancel_repo_invitation`, `delete_team`).
  - `kind` (string): `"addition"`, `"modification"`, or `"removal"`.
  - `removal` (boolean): Whether the change counts toward `--max-removals` (`limits.removals`).
  - `risky` (boolean): Whether the change is flagged as high-impact.
  - `risk_reason` (string, omitted when not risky): Short reason for the risk flag.
  - `text` (string): Human-readable description of the operation.
  - Optional target fields (`team`, `user`, `repo`, `permission`, `teams`) when applicable.
- `blocked` (array of strings): Blocking issues that prevent apply.
- `renamed` (array of strings): Detected user or repository renames.
- `waiting` (array of strings): Pending invitations waiting to be accepted.
- `undeclared` (array of objects): All undeclared access findings (`kind`, `text`), regardless of `--all`.
- `apply` (object, omitted in preview mode, present when `--apply` is set):
  - `attempted` (boolean): `true` once at least one write operation is attempted; `false` if apply stopped during preflight (no changes, blockers, exceeded limits, or preflight budget/policy refusals) before any write started.
  - `applied`, `failed`, `skipped` (integers): Per-change outcome counts. A write that hits a rate-limit stop or fails mid-flight is recorded as `"failed"` with its `error`, while later untouched changes remain `"skipped"`. If owner protection or a failed prerequisite refuses a dependent change, its status is `"skipped"` and its `error` explains the refusal.
  - `error` (string, omitted on success): Combined apply error message.
  - `results` (array): Per-change outcomes with `op`, `kind`, `risky`, optional `risk_reason`, `text`, `status` (`"applied"`, `"failed"`, or `"skipped"`), and optional `error`.

#### Example preview output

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
  "blocked": [],
  "renamed": [],
  "waiting": [],
  "undeclared": []
}
```

## Colour and terminal detection

Hayward adds restrained ANSI colours in human-readable mode (`preview`, `--apply`, and `--validate`) only when stdout is an interactive terminal.

Colour is automatically disabled when any of the following is true:

- `--no-color` is passed.
- The `NO_COLOR` environment variable is set to any non-empty value (following [no-color.org](https://no-color.org/)).
- `TERM` is set to `dumb`.
- Stdout is not an interactive terminal (pipes, redirected files, `/dev/null`, or CI job runners).
- `--json` or `--import` is used.

## Accessible summaries and risky changes

Text output never relies on colour alone. Every item has an explicit ASCII prefix and a plain-language `SUMMARY` section whenever the organisation is not already in sync:

| Section | Prefix | Meaning |
| --- | --- | --- |
| `CHANGE` | `+` | Addition (new team, invitation, membership, or grant) |
| `CHANGE` | `~` | Modification that does not count towards the removal limit |
| `CHANGE` | `-` | Any change counted towards `--max-removals`, including permission downgrades |
| `BLOCKED` | `x` | Blocker that stops `--apply` before any writes (including pending invitation permission mismatches) |
| `RENAMED` | `>` | Detected rename of a user or repository |
| `WAITING` | `~` | Matching pending invitation not yet accepted |
| `UNDECLARED` | `!` | Unmanaged access observed on GitHub |

High-impact changes are additionally tagged inline with `[risky: <reason>]` and highlighted in the `SUMMARY` section:

- Deleting a team (`deletes team and all its access`).
- Removing a member from the organisation (`removes organisation member`).
- Converting an organisation member to an outside collaborator (`removes organisation membership`).
- Promoting or demoting an organisation admin (`grants organisation admin`, `removes organisation admin`).
- Inviting a user as an organisation admin (`invites as organisation admin`).
- Granting an organisation role to a team or user (`grants organisation role`).
- Granting `admin` permission on a repository to a team or direct collaborator (`grants repository admin`).

Example text output:

```text
acme

CHANGE (3: +1 add, ~1 modify, -1 remove; 2 risky)
  + create team platform
  ~ give team core admin on app (was push) [risky: grants repository admin]
  - delete team legacy [risky: deletes team and all its access]

SUMMARY
  Changes: 3 total (1 addition, 1 modification, 1 removal; 2 risky)
  Review the 2 risky changes marked [risky: ...] before applying.

Dry run. Use --apply to make changes.
```
