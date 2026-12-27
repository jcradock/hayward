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
| `--all` | `false` | List individual undeclared items in text output |
| `--strict` | `false` | Exit non-zero in preview mode if any changes or renames are detected |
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
| `UNDECLARED` | `!` | Unmanaged access observed on GitHub |

High-impact changes are also tagged inline with `[risky: <reason>]`: deleting a team, removing or converting a member, promoting/demoting/inviting an organisation admin, granting an organisation role, or granting repository `admin`.
