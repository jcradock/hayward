# Worked example

This directory contains a realistic multi-file Hayward configuration for a
fictional organisation (`acme`) with seven members, four teams (including
nested teams and a secret team) and five repositories.

## Directory layout

```text
examples/worked/
├── hayward.yaml              # Main manifest, management modes and includes
├── members.yaml              # Organisation members and numeric IDs
├── teams.yaml                # Team hierarchy, settings and membership
└── repositories/
    ├── product.yaml          # Application repos with org-wide read default
    └── infra.yaml            # Infrastructure repos with restricted defaults
```

- [hayward.yaml](hayward.yaml) declares the organisation, enables authoritative
  management for `members`, `teams` and `repositories`, and loads the split
  files using relative globs.
- [members.yaml](members.yaml) lists every organisation member. Existing
  members include their numeric GitHub `id` so Hayward detects account renames
  instead of proposing a removal and new invitation. Newly onboarded member
  `priya` omits `id` until they accept their invitation.
- [teams.yaml](teams.yaml) defines a parent team (`engineering`), two child
  teams (`platform` and `product`) and a top-level `secret` team (`security`).
  Secret teams cannot have a parent or child teams.
- [repositories/product.yaml](repositories/product.yaml) sets a file-local
  default (`engineering: read`) that applies only to repositories declared in
  that file, overrides grants per repository and declares one outside
  collaborator (`sam-contractor`) on `docs`.
- [repositories/infra.yaml](repositories/infra.yaml) uses a separate file-local
  default (`platform: maintain`, `security: read`) and cancels the `platform`
  default on `audit-logs` with `platform: none`.

## Walkthrough

### 1. Validate the configuration offline

`--validate` parses the manifest and all included files, checks slugs, team
parents, member references and schema constraints without needing a GitHub
token:

```sh
hayward --validate --config examples/worked/hayward.yaml
```

Expected output:

```text
Valid configuration for acme
```

### 2. Preview changes against GitHub

Set `GITHUB_TOKEN` and run a dry-run preview. No writes happen without
`--apply`:

```sh
hayward --config examples/worked/hayward.yaml
```

For example, when onboarding `priya`, promoting `product` on `web-app` from
`write` (`push` in GitHub's API) to `maintain` and removing `platform` from
`audit-logs`, a preview report looks like:

```text
acme

CHANGE (3)
  + invite priya as a member, joining engineering, product
  + give team product maintain on web-app (was push)
  - take maintain on audit-logs from team platform

UNDECLARED (1)
  ! 1 direct access on undeclared repositories
  Run with --all to list them.

Dry run. Use --apply to make changes.
```

Notes on the preview:

- Reports use GitHub's API permission names `pull` and `push` for `read` and
  `write`.
- Additions and updates are prefixed with `+`; removals are prefixed with `-`.
- Run with `--all` to list individual undeclared items, and add
  `--check-invitations` to inspect pending invitations across all active
  repositories.

### 3. Apply safely with change limits

To send only the pending organisation invitation without applying other
changes:

```sh
hayward --config examples/worked/hayward.yaml --only-invites --apply
```

To apply additions and updates while refusing any removal:

```sh
hayward --config examples/worked/hayward.yaml --apply --max-changes 5 --max-removals 0
```

Once you have reviewed removals (such as taking `maintain` on `audit-logs`
from `platform`), apply with an explicit removal cap:

```sh
hayward --config examples/worked/hayward.yaml --apply --max-changes 5 --max-removals 1
```

While `priya` has not yet accepted their organisation invitation, subsequent
previews show them under `WAITING`:

```text
WAITING (1)
  ~ priya has not accepted the invitation sent 20 Dec
```

### 4. Enforce drift checks in CI

Run `--strict` in scheduled or pull-request checks so unexpected manual changes
in GitHub fail the job:

```sh
hayward --config examples/worked/hayward.yaml --strict
```

## Staged adoption and permissions notes

- **Adopt one section at a time:** If you are introducing Hayward to an
  existing organisation, start with `hayward --import --org <org> > hayward.yaml`,
  or set `management.members: unmanaged` (or `teams`/`repositories`) while you
  reconcile one area first.
- **Direct collaborators:** `docs` declares a direct collaborator
  (`sam-contractor`). Verifying direct collaborator levels separately from
  inherited team access requires GraphQL `permissionSources` visibility (for
  classic tokens, an organisation owner's token with `admin:org`). See
  [GitHub permissions](../../README.md#github-permissions).
- **Organisation roles:** This example omits `org_roles` and `org_role` so
  organisation role assignments stay unmanaged and Hayward does not request
  role endpoints. If you add `org_roles` to a member or `org_role`/`org_roles`
  to a team, ensure your token can read organisation roles.
