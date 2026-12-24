# Safety Guarantees

Hayward enforces two core safety invariants across its planner
(`internal/access/plan.go`) and applier (`internal/access/apply.go`):

1. **Active organisation owner protection** — no planned or applied sequence
   can remove, convert, or demote every active organisation owner.
2. **Conservative removal limits (`--max-removals`)** — permission downgrades
   and access-reducing hierarchy changes are counted against `--max-removals`
   alongside explicit removals.

Both invariants work offline against the fetched snapshot and require no
additional GitHub permissions beyond Hayward's existing least-privilege scopes.

## Active organisation owner protection

Configuration validation checks that an authoritative `members` section
declares at least one `admin`. Static validation alone cannot prevent locking
out an organisation because a declared `admin` may not yet be an active
organisation member, may fail to resolve, or may fail to be promoted during
`--apply`.

Hayward enforces owner protection in both planning and applying.

### What counts as an active organisation owner

Only an **active organisation member** currently present in the live
organisation membership with role `admin` — or an active organisation member
with a known account ID whose identity matches and whose `PUT` membership
response positively confirms `state: "active"`, `role: "admin"`, and matching
account identity (`user.login` and `user.id`) earlier in the same run — counts
as an active organisation owner.

The following **never** count as active organisation owners:

- **Pending organisation invitations**, even when invited with `role: admin`,
  declared as `role: admin` in YAML, or returned as HTTP 200 `state: "pending"`
  from `PUT /orgs/{org}/memberships/{username}` against a stale snapshot.
- **New (uninvited) users** whose invitation will be created during the run.
- **Email-only invitations** without a GitHub login.
- **Missing GitHub accounts** (renamed or deleted users) and **unresolved user
  IDs** (including live member entries with no known account ID).
- **Identity mismatches**, where a declared member's `id` does not match the
  live account ID for that login, or where a `PUT` membership response returns
  a different `user.login` or `user.id`.
- **Absent or invalid promotion responses** (empty body, invalid JSON, missing
  `user` object or `user.id`, or a non-`admin` role in the `PUT` response).
- **Rename collisions**, where both the old login (matched by `id`) and the new
  login are declared in the same configuration.

### Planner guarantees

When `management.members` is authoritative and the live organisation has at
least one active owner:

1. **Zero-owner blocking**: If no active organisation owner would remain after
   applying eligible member changes, the planner refuses to emit any `remove`,
   `convert to outside collaborator`, or `demote to member` operation targeting
   active organisation owners and records blockers in `BLOCKED`.
2. **Accurate seat accounting**: Blocked owner removals are not treated as
   leaving members and do not free seats, preventing Hayward from planning
   invitations against seats that will not be freed.
3. **Safe execution ordering**: Active member promotions to `admin` are always
   ordered strictly before member removals, outside-collaborator conversions,
   and admin demotions. Member removals remain ordered before new invitations
   so departing non-owner (or safely replaced) members still free seats in time
   for invitations.

### Applier guarantees (defense in depth)

The applier enforces the same invariant independently of the planner:

1. **Pre-flight checks (before any GitHub API write)**:
   - Refuses if `--max-changes` or `--max-removals` is exceeded.
   - Refuses if the plan has any `BLOCKED` entries.
   - Simulates `plan.Changes` against live membership from start to finish and
     refuses immediately if any intermediate or final step would remove,
     convert, or demote the last active organisation owner (including
     hand-crafted plans, misordered sequences, duplicate promotions, or
     `SetMemberRole` calls targeting non-members, which on GitHub only send a
     pending invitation rather than creating an active owner).
2. **Runtime enforcement during `--apply`**:
   - Tracks active members, their known account IDs, and active owners
     dynamically as each change runs.
   - Parses the JSON response body returned by `PUT /orgs/{org}/memberships/{login}`
     (requiring no additional GitHub scopes or requests). Adds a member to the
     active-owner set **only** after the `PUT` response positively confirms
     `state == "active"`, `role == "admin"`, a case-insensitive `user.login`
     match, and a `user.id` match against the known account ID.
   - Fails closed if a promotion errors, is rate-limited or cancelled, returns
     `state: "pending"` (for example when a user left the organisation after
     the snapshot was fetched), returns a non-`admin` role, returns an absent
     or invalid body, or identifies a different account: the promotion is
     recorded as failed and that user is never added to active owners.
   - If an attempted removal, conversion, or demotion of an active owner fails
     (for example after a timeout or ambiguous server error), the applier
     conservatively assumes that owner may no longer be active so a subsequent
     step cannot risk removing the remaining owner.
   - Before executing any `RemoveMember`, `ConvertMember`, or non-admin
     `SetMemberRole` targeting an active owner, if that user is the last known
     active owner, the applier refuses the operation without calling GitHub,
     logs `refused:`, and returns a non-nil error.

### Safe owner rotation workflows

- **Handing over to an existing active member (single run)**: Declare the
  active member with `role: admin` and remove, convert, or demote the previous
  owner in the same change. Hayward promotes the active member first and only
  modifies the previous owner if the promotion succeeds.
- **Handing over to a new or pending user (two steps)**:
  1. Add the new user with `role: admin` while keeping the current active owner
     as `role: admin`, then run `hayward --apply` to send the invitation.
  2. Once the new owner accepts the invitation and appears as an active member,
     remove, convert, or demote the previous owner in a follow-up run.

## Removal limits and conservative counting

`--max-removals` (default `10`) bounds how many access-reducing operations a
single run may perform. Setting `--max-removals 0` enforces an additive-only
run that cannot revoke or downgrade access.

### Why permission downgrades count toward `--max-removals`

Previously, only full revocations were counted as removals while permission
downgrades were treated as ordinary updates. That allowed an accidental
configuration edit — such as omitting `role: admin`, demoting team maintainers,
lowering a default repository permission from `write` to `read`, or detaching a
child team from its parent — to strip privileges even under `--max-removals 0`.

Hayward now uses **conservative counting**: every operation that revokes,
downgrades, or may reduce access is marked as a removal (`-` in preview output)
and counts as `1` toward `--max-removals`.

### Operation classification

| Operation | Counted as removal (`-`)? | Rationale |
| --- | --- | --- |
| `RemoveMember` (remove member or cancel pending org invite) | Yes | Revokes organisation membership or cancels an outstanding invite |
| `ConvertMember` (member to outside collaborator) | Yes | Strips organisation membership, org ownership, team memberships and org roles |
| `RemoveTeamMember`, `RemoveTeamRole`, `RemoveUserRole`, `RemoveTeamRepo`, `RemoveCollaborator`, `CancelRepoInvitation`, `DeleteTeam` | Yes | Explicit access or resource revocation |
| `SetMemberRole`: `admin` -> `member` | Yes | Demotes an organisation owner to a regular member |
| `SetMemberRole`: `member` -> `admin` | No | Purely additive promotion |
| `SetTeamMember`: `maintainer` -> `member` | Yes | Demotes a team maintainer to a regular team member |
| `SetTeamMember`: add member or `member` -> `maintainer` | No | Purely additive grant or promotion |
| `SetTeamRepo` / `SetCollaborator`: lower standard rank | Yes | Downgrades along `pull < triage < moderate < push < maintain < admin` |
| `SetTeamRepo` / `SetCollaborator`: unknown or custom role | Yes (conservative) | Cannot prove replacement of a non-standard/custom role is strictly additive |
| `SetTeamRepo` / `SetCollaborator`: new grant or higher standard rank | No | Purely additive grant or upgrade |
| `UpdateTeam`: remove parent or reparent away from existing ancestor | Yes (conservative) | Detaching from an existing parent can drop inherited repository permissions |
| `UpdateTeam`: attach parent to top-level team or reparent under a descendant of existing parent | No | Existing ancestor chain (and its inherited grants) is preserved |
| `UpdateTeam`: name, description, notifications, privacy only | No | Metadata or visibility change without revoking repository or org permissions |
| `CreateTeam`, `Invite`, `AddTeamRole`, `AddUserRole` | No | Purely additive operations |

### Conservative counting rules and caveats

- **No overlap discounting**: Hayward counts each access-reducing change
  independently, even if the affected user or team retains equivalent access
  through another team, direct collaborator entry, or organisation admin role.
  This avoids fragile effective-access inference and keeps `--max-removals`
  predictable from the preview diff.
- **Unknown/custom repository roles**: GitHub's standard repository permission
  ladder is `pull < triage < moderate < push < maintain < admin`. If either the
  observed or target permission is outside that ladder (for example, a custom
  repository role), Hayward cannot prove the change is an upgrade and
  conservatively counts it as a removal.
- **Per-operation unit and blast radius**: Each counted operation contributes
  `1` to `--max-removals` (matching the count of `-` lines in preview output).
  A single high-impact operation — such as `DeleteTeam`, `RemoveMember`,
  `ConvertMember`, demoting an organisation `admin`, or detaching a parent team
  — still counts as `1` removal even though it may affect many members or
  repositories. Always review preview output and pair `--max-removals` with
  `--max-changes`.
- **Invitation limits**. In `--only-invites` mode, Hayward counts only new
  organisation invitations towards the change limit. These count as zero
  removals. When seat information is available, Hayward uses the current
  number of free seats. If an invitee needs a team that does not yet exist,
  the run stops before any writes. Unrelated missing teams do not block it.

## Reconciliation dependencies and invitation checks

### Converting a member to an outside collaborator

GitHub retains direct repository access and turns access through teams into
direct grants. Hayward converts members before moving teams or granting them
new access. This prevents a departing member from picking up extra permissions
during the move.

Hayward reconciles retained access on managed repositories. It reports access
on unmanaged repositories under `UNDECLARED`. If a conversion would leave
unwanted team access on an archived managed repository, Hayward blocks the
plan. If conversion fails, Hayward skips dependent collaborator changes for
that user.

### Pending invitations

When Hayward checks an invitation for a declared member or collaborator, it
compares the invitation's role or permission with the configuration. Matching
invitations remain in `WAITING`. A mismatch blocks the run before any writes.
Review the invitation and correct it or the configuration before retrying.

### Inherited repository access

A child team may rely on a parent's grant that is about to be removed or
reduced. The same access can disappear when a team moves. Hayward grants
access to the child or its new ancestor first. If a necessary grant or team
move fails, Hayward skips the changes that depend on it, including parent
team deletions.
