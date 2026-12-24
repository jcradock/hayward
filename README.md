# Hayward

Manage GitHub organisation membership, teams and repository access in YAML.
Hayward compares the file with GitHub each time you run it. The default run
previews changes. Only `--apply` writes to GitHub.

## First run

With Go installed (see `go.mod` for the toolchain version), build and install
from a local checkout:

```sh
go install .
```

Set `GITHUB_TOKEN` using the [GitHub permissions](#github-permissions) below.
`hayward --validate` runs offline and needs no token.

For an existing organisation, start by importing into a **new file**.
Shell redirection truncates an existing file even if the command fails.

```sh
hayward --import --org acme > hayward.yaml
hayward --validate    # Check the file offline
hayward               # Preview changes using GITHUB_TOKEN
hayward --apply       # Fetch current access again and make changes
```

Import reads GitHub and writes YAML to stdout. It includes visible members,
IDs, team hierarchies, maintainers, repository grants and
pending invitations with logins. Email-only invitations remain unmanaged.
Use a token with full visibility of the organisation. If GitHub only returns
overall collaborator permissions, retry with an organisation owner's token.

Before emitting YAML, Hayward parses it and checks for changes and blockers
against the same snapshot. Review the result before applying. A token with
limited visibility can miss resources. A team grant matching its parent's
level is treated as inherited.

Each file targets one organisation. Use `--config path/to/hayward.yaml` to
choose a different file. For a new organisation, see the
[minimal example](examples/hayward.yaml) or the
[worked multi-file example](examples/worked/README.md).
**Declaring a section makes it authoritative.**
Applying a partial team list can delete other teams.

## GitHub permissions

Import, preview and apply all start by reading the organisation's members,
teams, invitations, repositories and collaborators. This includes
`--strict` and `--only-invites` runs, even if some sections are unmanaged.
Import also checks invitations on every active repository.

### GitHub CLI and classic personal access tokens

Start with an organisation owner's account and the usual GitHub CLI
[OAuth scopes](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps)
`read:org` and `repo`. Check the active account with `gh auth status`.
The `repo` scope covers private repositories and grants write access as well.
Hayward only writes to GitHub with `--apply`.

```sh
GITHUB_TOKEN="$(gh auth token --hostname github.com)" hayward --import --org acme > hayward.yaml
GITHUB_TOKEN="$(gh auth token --hostname github.com)" hayward --strict
```

Two features can require the broader `admin:org` scope.

- **Organisation role assignments** are optional. Use
  `hayward --import --org acme --include-roles` to include existing assignments.
  Hayward [reads roles](https://docs.github.com/en/rest/orgs/organization-roles#get-all-organization-roles-for-an-organization)
  during preview and apply only if the configuration explicitly manages them.
  The ordinary `member` and `admin` membership roles are always imported.
- **Direct collaborator levels** can differ from [overall access](https://docs.github.com/en/rest/collaborators/collaborators#list-repository-collaborators).
  Hayward uses GitHub's GraphQL `permissionSources` field when available.
  If a direct grant cannot be verified, import stops without emitting YAML.
  A preview flags ambiguous grants on managed repositories as blocked,
  preventing apply.

If you need these features, use an organisation owner's token with `admin:org`.
To [expand your stored CLI credentials](https://cli.github.com/manual/gh_auth_refresh),
run `gh auth refresh --hostname github.com --scopes admin:org`. This grants broad
organisation management access and persists beyond the current command.

### GitHub Apps and fine-grained personal access tokens

Install the app on the target organisation or choose it as the token's resource
owner. Select **All repositories** for an organisation-wide inventory. Use
these permissions for the REST endpoints Hayward calls.

| Scope | GitHub permission | Import and preview | Apply |
| --- | --- | --- | --- |
| Organisation | [Members](https://docs.github.com/en/rest/orgs/members) | Read | Read and write for members, invitations, teams and role assignments |
| Organisation | [Custom organization roles](https://docs.github.com/en/rest/orgs/organization-roles) | Read if managing roles | Read if managing roles |
| Repository | [Metadata](https://docs.github.com/en/rest/collaborators/collaborators) | Read | Read |
| Repository | [Administration](https://docs.github.com/en/rest/collaborators/invitations) | Read | Read and write for [team grants](https://docs.github.com/en/rest/teams/teams#add-or-update-team-repository-permissions), collaborators and invitations |

Keep the read permissions for every apply. Read-only preview workflows need
only the read column. Enable write access only for the operations you intend
to run. Hayward assigns existing organisation roles through **Members** and
never edits role definitions.

GraphQL can still return only a collaborator's overall access level. Import
stops if it cannot distinguish direct grants from inherited access. Retry with
an organisation owner's token using the scopes above.

In GitHub Actions, the [built-in workflow token](https://docs.github.com/en/actions/concepts/security/github_token)
is scoped to the workflow repository. Pass a separate organisation-authorised
token through the action's `token` input. Keep privileged tokens out of
untrusted pull request workflows (such as forked pull requests or
`pull_request_target`).

## Configuration

Use the [JSON Schema](hayward.schema.json) for editor completion and validation
in the main configuration file (included fragment files omit `version` and
`organization`).

```yaml
version: 1
organization: acme

members:
  alice: {role: admin, id: 123456}
  bob: {}

teams:
  engineering:
    name: Engineering
    maintainers: [alice]
  platform:
    name: Platform
    parent: engineering
    members: [bob]

defaults:
  repositories:
    teams: {engineering: read}

repositories:
  api:
    teams: {platform: maintain}
    collaborators: {guest: read}
  private-tools:
    teams: {engineering: none}
```

- Members default to `member`. An optional numeric GitHub `id` lets Hayward
  recognise a renamed member instead of treating the change as a removal and
  new invitation. A new member must accept their invitation before Hayward can
  reconcile their maintainer role.
- Team keys must match GitHub's slugified form of `name` (lowercase letters,
  digits and underscores separated by hyphens). Set `name` and optionally
  `description`, `parent`, `privacy` (`closed` or `secret`),
  `notification_setting` (`notifications_enabled` or `notifications_disabled`).
  Declare parents in the same configuration. Secret teams cannot be nested.
  List each login once per team.
- Use `org_roles` on members and teams for a list of direct organisation roles.
  A team can also use `org_role` for one role. Omission leaves that member's
  or team's assignments unmanaged, even if another entry specifies roles.
  Set `org_roles: []` explicitly to remove all direct role assignments.
  Deleting the member or team still removes its access.
- Repository permissions are `read`, `triage`, `write`, `maintain` and `admin`.
  Reports use GitHub's API names `pull` and `push` for read and write.
  Team grants override defaults. `none` cancels a default for that repository.
  Collaborators are users with direct access, including members. Repositories
  must already exist.

### Split a configuration

```yaml
version: 1
organization: acme
include:
  - members.yaml
  - teams/*.yaml
  - repositories/*.yaml
```

Paths are relative to the main file and must stay within its directory.
Included files contain any combination of `members`, `teams`, `repositories`
and `defaults`. Defaults apply only to repositories in the same file.
Hayward rejects unmatched patterns, duplicate declarations and unknown fields.
See the [worked example](examples/worked/README.md) for a complete multi-file
layout and walkthrough.

### Managing removals

Omitted sections are unmanaged. Declared sections are authoritative, including
empty mappings such as `teams: {}`. To skip a present section, set its mode
to `unmanaged` in the main file.

```yaml
management:
  members: unmanaged
  teams: authoritative
  repositories: authoritative
```

- **Members** require at least one declared admin. Hayward can remove members,
  cancel invitations, convert members to outside collaborators and reconcile
  explicitly managed organisation roles. Converting a member also reconciles
  direct and team-derived collaborator access they would retain on managed
  repositories while leaving unmanaged repositories untouched. Pending
  organisation or repository invitations whose role or permission differs from
  the configuration are blocked rather than left waiting.
- **Teams** can be deleted or reparented. Hayward also reconciles settings,
  membership and roles. Removing a member or team affects its other grants.
  When a parent team's repository grant is removed or reduced, or a team's
  parent changes, Hayward grants any affected child team its desired direct
  access before the destructive change and refuses dependent removals if that
  prerequisite fails.
- **Repositories** reconcile team grants and direct collaborators on declared
  repositories. Grants from declared teams are also reconciled on omitted
  repositories. Archived repositories are read-only.

Hayward does not use a separate baseline or allowlist file. Move any access
you want to keep into the configuration before applying. When adopting or
upgrading, import into a separate file and review the preview first.

### Change limits

Both the preview and apply exit unsuccessfully if the selected changes exceed
either limit. Hayward shows the proposed changes and makes no writes in that
case. The limits are inclusive and apply to the invite-only plan when
`--only-invites` is set.

| CLI | Action | Default | Counts |
| --- | --- | ---: | --- |
| `--max-changes` | `max-changes` | 25 | All operations, including additions, updates and removals |
| `--max-removals` | `max-removals` | 10 | Operations marked with a minus sign |

For example, `hayward --apply --max-changes 5 --max-removals 0` allows up to
five operations and refuses any removal. Permission downgrades count as removals.
A team deletion counts as one removal even if it affects many users.

A blocked change stops the whole apply before writes begin. API failures during
an apply can leave partial changes. Preview again before retrying.

## CLI reference

See [CLI output and automation](docs/cli.md) for the JSON format and
[access safeguards](docs/safety.md) for owner protection and removal limits.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--version` | `false` | Print version and build information offline |
| `--json` | `false` | Report preview or apply results as JSON |
| `--no-color` | `false` | Disable terminal colour |
| `--config` | `hayward.yaml` | Path to the main configuration file |
| `--validate` | `false` | Validate the configuration offline without contacting GitHub |
| `--import` | `false` | Write existing GitHub access to stdout as YAML (requires `--org`) |
| `--org` | `""` | Organisation to import (used only with `--import`) |
| `--include-roles` | `false` | Include direct organisation role assignments during `--import` |
| `--apply` | `false` | Apply planned changes to GitHub |
| `--strict` | `false` | Fail a preview if any changes or renames are detected |
| `--all` | `false` | List individual undeclared items in the preview report |
| `--only-invites` | `false` | Plan and apply only organisation invitations using actual seats and existing teams |
| `--check-invitations` | `false` | Check every active repository for pending invitations |
| `--max-changes` | `25` | Maximum total changes allowed in a run |
| `--max-removals` | `10` | Maximum removals allowed in a run |
| `--max-wait` | `10m` | Total rate-limit wait budget before stopping |

## Automation

Run `hayward --strict` to fail a preview on changes or renames. Use `--all`
to list undeclared access and `--check-invitations` to check every active
repository for pending invitations. Use `--only-invites` to preview missing
organisation invitations (planned against actual free seats and existing teams,
blocking if a new invitation requires a team not yet created on GitHub) and add
`--apply` to send them.

In a GitHub Actions workflow, use a trusted trigger (such as a schedule or
default-branch push), grant minimal workflow permissions, check out the
configuration and run the action with a token for the organisation. Replace
the placeholder with a reviewed commit SHA. For untrusted pull requests, run
`hayward --validate` offline without passing `HAYWARD_TOKEN`.

```yaml
name: Access drift check

on:
  schedule:
    - cron: '0 8 * * 1-5'
  workflow_dispatch:

permissions: {}

concurrency:
  group: hayward-acme
  cancel-in-progress: false

jobs:
  access:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - uses: jcradock/hayward@<commit SHA>
        with:
          token: ${{ secrets.HAYWARD_TOKEN }}
          config: hayward.yaml
          strict: true
```

Set `apply: true` only in a trusted workflow running the latest configuration.
Run one apply per organisation at a time (`cancel-in-progress: false` prevents
overlapping runs from interrupting an in-flight apply). The action adds the
report to the job summary and returns its file path in the `report` output.

## Limits

- A repository with more than 100 direct collaborators stops the run.
- GitHub App tokens may only expose overall access levels. See
  [GitHub permissions](#github-permissions) for how this affects direct grants.
- Seat checks require visibility of the organisation's plan.
- Writes are spaced at least a second apart and limited to 450 per hour.
  The default rate-limit wait budget is 10 minutes. Adjust it with `--max-wait`.

## Development

Run `./script/check` from the checkout with Bash, Git, OpenSSH and the Go
toolchain in `go.mod` (including a C compiler for the race detector).
It checks GitHub permissions, formatting, modules and workflow syntax, tests
the release script against a local remote, runs vet and race tests, and builds
a temporary binary. Go downloads the pinned Actionlint tool on first use.
CI runs the same command and scans for known vulnerabilities separately.

The CLI tests check outgoing REST requests against a pinned extract of
[GitHub’s OpenAPI description](https://github.com/github/rest-api-description).
They run offline and check the API version, method, path, declared parameters
and request body. Responses, GraphQL and live permission checks are outside
this contract.

To refresh the extract, update the revision and SHA-256 digest in
`script/update-rest-contract`, then run `python3 script/update-rest-contract`
and review the changes in `testdata/github`. Add the operation ID to the
script when Hayward starts using another REST endpoint.

## Releases

Maintainers can preview the next release candidate with `./script/release --print`.
See [Releasing Hayward](docs/releasing.md) for snapshot builds, signed tags and draft review.

## Security

See [SECURITY.md](SECURITY.md) for Hayward's security model and vulnerability
reporting policy.

## Licence

MIT. See [LICENSE](LICENSE).
