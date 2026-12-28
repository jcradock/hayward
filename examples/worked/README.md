# Worked multi-file example

A realistic split configuration for a fictional organisation (`acme`) with seven members, four teams (including nested teams and a secret team), and five repositories.

## Layout

```text
examples/worked/
├── hayward.yaml              # Main manifest, management modes, and includes
├── members.yaml              # Organisation members and numeric IDs
├── teams.yaml                # Team hierarchy, settings, and membership
└── repositories/
    ├── product.yaml          # App repos with org-wide read default
    └── infra.yaml            # Infra repos with restricted defaults
```

- [hayward.yaml](hayward.yaml): declares the organisation, sets authoritative management modes, and loads fragments via relative globs.
- [members.yaml](members.yaml): includes numeric GitHub `id` values for existing members (for rename detection) and omits `id` for newly onboarded `priya`.
- [teams.yaml](teams.yaml): defines parent `engineering`, children `platform` and `product`, and top-level `secret` team `security` (secret teams cannot be nested).
- [repositories/product.yaml](repositories/product.yaml): sets a file-local default (`engineering: read`), overrides grants per repo, and adds outside collaborator `sam-contractor` on `docs`.
- [repositories/infra.yaml](repositories/infra.yaml): sets file-local defaults (`platform: maintain`, `security: read`) and cancels `platform` on `audit-logs` with `platform: none`.

## Walkthrough

### 1. Validate offline

```sh
hayward --validate --config examples/worked/hayward.yaml
# Valid configuration for acme
```

### 2. Preview drift (read-only)

```sh
hayward --config examples/worked/hayward.yaml
```

Sample output when onboarding `priya`, raising `product` on `web-app` from `write` (`push` in GitHub's API) to `maintain`, and removing `platform` from `audit-logs`:

```text
acme

CHANGE (3: +1 add, ~1 modify, -1 remove)
  + invite priya as a member, joining engineering, product
  ~ give team product maintain on web-app (was push)
  - take maintain on audit-logs from team platform

UNDECLARED (1)
  ! 1 direct access on undeclared repositories
  Run with --all to list them.

SUMMARY
  Changes: 3 total (1 addition, 1 modification, 1 removal)
  Other: 1 undeclared

Dry run. Use --apply to make changes.
```

Add `--all` to list undeclared items, and `--check-invitations` to inspect pending invitations across all active repositories.

### 3. Apply with guardrails

Send only missing organisation invitations (checked against actual free seats and existing teams):

```sh
hayward --config examples/worked/hayward.yaml --only-invites --apply
```

Change limits are an all-or-nothing guardrail, not a filter. Passing `--max-removals 0` refuses the whole apply above (without making any writes) because it includes one removal:

```sh
hayward --config examples/worked/hayward.yaml --apply --max-changes 5 --max-removals 0
```

Once reviewed, apply with an explicit removal cap:

```sh
hayward --config examples/worked/hayward.yaml --apply --max-changes 5 --max-removals 1
```

Until `priya` accepts their invitation, subsequent previews report them under `WAITING`:

```text
WAITING (1)
  ~ priya has not accepted the invitation sent 20 Dec
```

### 4. Use in CI

On pull requests, validate offline without secrets:

```sh
hayward --validate --config examples/worked/hayward.yaml
```

In trusted scheduled or default-branch workflows, run `--strict` with an organisation token so manual drift fails the job:

```sh
hayward --config examples/worked/hayward.yaml --strict
```

## Notes

- **Staged adoption:** import into a new file (`hayward --import --org <org>`, or pass `--output <file>`), set `management.members: unmanaged` (or `teams`/`repositories`) while adopting one section at a time, or opt into `management.teams: partial` and `management.repositories: partial` to manage selected teams and repository grants without removing undeclared ones.
- **Direct collaborators:** verifying `sam-contractor` separately from inherited team access requires GraphQL `permissionSources` visibility (for classic tokens, an org owner token with `admin:org`). See [GitHub permissions](../../docs/configuration.md#github-permissions).
- **Organisation roles:** omitted here so Hayward does not request role endpoints. If you add `org_roles` or `org_role`, ensure your token can read organisation roles.
