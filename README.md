# Hayward

Manage GitHub organisation membership, teams and repository access in YAML.
Hayward compares the file with GitHub each time you run it. The default run
previews changes. Only `--apply` writes to GitHub.

## First run

With Go installed, run `go install .` from this checkout.
Set `GITHUB_TOKEN` to a GitHub App installation token or a personal token with
access to the target organisation. Hayward reads members, teams, invitations,
organisation roles, repositories and collaborators even when managing a subset.
Grant access to all relevant repositories. Applying changes also requires write
access for the resources being managed. Keep write credentials out of untrusted
pull request workflows.

For an existing organisation, start by importing into a **new file**.
Shell redirection truncates an existing file even if the command fails.

```sh
hayward --import --org acme > hayward.yaml
hayward --validate    # Check the file offline
hayward               # Preview changes using GITHUB_TOKEN
hayward --apply       # Fetch current access again and make changes
```

Import reads GitHub and writes YAML to stdout. It includes visible members,
IDs, team hierarchies, maintainers, organisation roles, repository grants and
pending invitations with logins. Email-only invitations remain unmanaged.
Use a token with full visibility of the organisation. If GitHub only returns
overall collaborator permissions, retry with an organisation owner's token.

Before emitting YAML, Hayward parses it and checks for changes and blockers
against the same snapshot. Review the result before applying. A token with
limited visibility can miss resources. A team grant matching its parent's
level is treated as inherited.

Each file targets one organisation. Use `--config path/to/hayward.yaml` to
choose a different file. For a new organisation, see the
[example](examples/hayward.yaml). **Declaring a section makes it authoritative.**
Applying a partial team list can delete other teams.

## Configuration

Use the [JSON Schema](hayward.schema.json) for editor completion in the main file.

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
  recognise a renamed member. A new member must accept their invitation before
  Hayward can reconcile their maintainer role.
- Team keys are GitHub slugs. Set `name` and optionally `description`, `parent`,
  `privacy` (`closed` or `secret`), `notification_setting` (`notifications_enabled`
  or `notifications_disabled`). Declare parents in the same
  configuration. Secret teams cannot be nested. List each login once per team.
- Use `org_roles` on members and teams for a list of direct organisation roles.
  A team can also use `org_role` for one role.
- Repository permissions are `read`, `triage`, `write`, `maintain` and `admin`.
  Reports use GitHub's API names `pull` and `push` for read and write.
  Team grants override defaults. `none` cancels a default for that repository.
  Collaborators are users with direct access, including members. Repositories must already exist.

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
  cancel invitations, convert members to outside collaborators and revoke
  undeclared organisation roles.
- **Teams** can be deleted or reparented. Hayward also reconciles settings,
  membership and roles. Removing a member or team affects its other grants.
- **Repositories** reconcile team grants and direct collaborators on declared
  repositories. Grants from declared teams are also reconciled on omitted
  repositories. Archived repositories are read-only.

When upgrading, import into a separate file and review the preview. Prior
baseline files no longer protect exceptions. Move any access you want to keep
into the configuration before applying.

### Change limits

Both the preview and apply exit unsuccessfully if the selected changes exceed
either limit. Hayward shows the proposed changes and makes no writes in that
case. The limits are inclusive and apply after `--only-invites` filtering.

| CLI | Action | Default | Counts |
| --- | --- | ---: | --- |
| `--max-changes` | `max-changes` | 25 | All operations, including additions, updates and removals |
| `--max-removals` | `max-removals` | 10 | Operations marked with a minus sign |

For example, `hayward --apply --max-changes 5 --max-removals 0` allows up to
five operations and refuses any removal. A permission downgrade is an update.
A team deletion counts as one removal even if it affects many users.

A blocked change stops the whole apply before writes begin. API failures during
an apply can leave partial changes. Preview again before retrying.

## Automation

Run `hayward --strict` to fail a preview on changes or renames. Use `--all`
to list undeclared access and `--check-invitations` to check every active
repository for pending invitations. Use `--only-invites` to preview missing
organisation invitations and add `--apply` to send them.

In a GitHub Actions workflow, check out the configuration and run the action
with a token for the organisation. Replace the placeholder with a reviewed
commit SHA.

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
  with:
    persist-credentials: false
- uses: jcradock/hayward@<commit SHA>
  with:
    token: ${{ secrets.HAYWARD_TOKEN }}
    config: hayward.yaml
    strict: true
```

Set `apply: true` only in a trusted workflow running the latest configuration.
Run one apply per organisation at a time. The action adds the report to the job
summary and returns its file path in the `report` output.

## Limits

- A repository with more than 100 direct collaborators stops the run.
- GitHub App tokens may only expose overall access levels. Hayward reports
  ambiguous direct access as `at most` when team or role grants explain it.
- Seat checks require visibility of the organisation's plan.
- Writes are spaced at least a second apart and limited to 450 per hour.
  The default rate-limit wait budget is 10 minutes. Adjust it with `--max-wait`.
