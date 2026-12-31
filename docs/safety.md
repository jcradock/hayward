# Safety guarantees

Hayward enforces core safety invariants across its planner (`internal/access/plan.go`) and applier (`internal/access/apply.go`):

1. **Active organisation owner protection:** no planned or applied sequence can remove, convert, or demote the last active organisation owner.
2. **Conservative removal limits (`--max-removals`):** permission downgrades and access-reducing hierarchy changes count against `--max-removals` alongside explicit removals.
3. **Opt-in admin exposure caps (`--max-admin-exposures`) and reviewed preview binding (`--expect-review-id`):** cap planned new `admin` paths (including pending paths from organisation base permissions and possible masked admin paths) or require a fresh apply to match a reviewed JSON preview's `review_id` (which binds observed organisation base permissions, temporary collaborator expiry dates, operations, and effective impact) before any writes.

All operate offline on the fetched snapshot and need no extra GitHub scopes.

## Active organisation owner protection

Static validation requires at least one declared `admin` when `members` is authoritative, but a declared admin might not yet be active or might fail to be promoted during `hayward apply`.

### What counts as an active owner

Only a live active organisation member with role `admin` counts, or an active member with a known account ID whose `PUT /orgs/{org}/memberships/{username}` response earlier in the same run positively confirms `state: "active"`, `role: "admin"`, and matching `user.login` and `user.id`.

Pending invitations, uninvited users, email-only invitations, missing or unresolved accounts, ID mismatches, invalid or non-active `PUT` responses, and rename collisions never count as active owners.

### Planner and applier enforcement

- **Planner:** if no active owner would remain after eligible member changes, the planner refuses to emit owner removals, conversions, or demotions and records `BLOCKED` entries. Blocked owner removals do not free seats. Active member promotions to `admin` always run before removals, conversions, and demotions; member removals run before new invitations.
- **Applier preflight:** before any write, the applier refuses plans that exceed change limits, contain blockers, or would leave zero active owners at any intermediate or final step (including hand-crafted or misordered plans).
- **Applier runtime:** tracks active members, IDs, and owners dynamically. Failed, rate-limited, or non-active promotion responses never add an owner. If an owner removal, conversion, or demotion fails ambiguously, the applier conservatively assumes that owner may no longer be active. Any step targeting the last known active owner is refused without calling GitHub.

### Owner rotation workflows

- **Existing active member (one run):** declare the member as `role: admin` and remove, convert, or demote the previous owner in the same change. Hayward promotes first and modifies the previous owner only if promotion succeeds.
- **New or pending user (two runs):** add the new user as `role: admin` while keeping the current owner, apply to send the invitation, then remove or demote the previous owner after they accept.

## Conservative removal limits (`--max-removals`)

Setting `--max-removals 0` enforces an additive-only run. Every operation that revokes, downgrades, or may reduce access is marked `-` and counts as `1` towards `--max-removals`:

| Operation | Counts as removal (`-`)? | Rationale |
| --- | --- | --- |
| `RemoveMember`, `ConvertMember` | Yes | Revokes membership, org roles, team access, or cancels a pending invite |
| `RemoveTeamMember`, `RemoveTeamRole`, `RemoveUserRole`, `RemoveTeamRepo`, `RemoveCollaborator`, `CancelRepoInvitation`, `DeleteTeam` | Yes | Explicit access or resource revocation |
| `SetMemberRole`: `admin` to `member` | Yes | Demotes an organisation owner |
| `SetMemberRole`: `member` to `admin` | No | Additive promotion |
| `SetTeamMember`: `maintainer` to `member` | Yes | Demotes a team maintainer |
| `SetTeamMember`: add or `member` to `maintainer` | No | Additive grant or promotion |
| `SetTeamRepo` / `SetCollaborator`: lower rank or unknown/custom role | Yes | Downgrades along `pull < triage < moderate < push < maintain < admin`, or cannot prove a custom role change is additive |
| `SetTeamRepo` / `SetCollaborator`: new grant or higher standard rank | No | Additive grant or upgrade |
| `UpdateTeam`: remove parent or move away from existing ancestor | Yes | Detaching from an ancestor can drop inherited grants |
| `UpdateTeam`: attach parent, move under descendant, or metadata/privacy only | No | Existing ancestor chain is preserved |
| `CreateTeam`, `Invite`, `AddTeamRole`, `AddUserRole` | No | Additive |

Caveats:

- **No overlap discounting:** each access-reducing operation counts independently, even if the user retains equivalent access elsewhere.
- **Blast radius:** a single `DeleteTeam`, `RemoveMember`, `ConvertMember`, or parent detachment counts as `1` removal even if it affects many users or repositories. Pair `--max-removals` with `--max-changes` and inspect the `EFFECTIVE ACCESS` section (and `effective_access` in `--json`) to review projected final per-person repository impact (assuming all planned writes succeed), including unmanaged repositories and admin exposure.
- **`--only-invites`:** counts only new organisation invitations towards `--max-changes` (zero removals), uses current free seats when available, and blocks if an invitee needs a team that does not yet exist on GitHub.

## Reconciliation dependencies

- **Membership verification** GitHub can briefly list someone as a member after removal or conversion to an outside collaborator. If the first verification read still shows the same account as a member, Hayward waits two seconds and reads the organisation again once. It verifies the fresh state without repeating any writes.
- **Member to outside collaborator:** GitHub converts team access into direct grants on conversion. Hayward converts members before modifying teams so departing members do not inherit new access, then reconciles retained access. For repositories managed in `partial` mode, only named grants and explicit revocations are reconciled, and unmanaged repositories are left untouched (their grants never trigger conversion). Hayward reports other retained grants on managed or omitted repositories under `UNDECLARED`, blocks changes that would leave unwanted access on archived repositories, and skips dependent writes if conversion fails. Use `hayward apply --verify` to see which grants and invitations remain after removal or conversion, or add `--enforce-offboarding` to fail verification non-zero (without extra corrective writes) if a departed user retains any unconfigured grant, higher permission, unexpected invitation, or unverifiable invitation visibility (such as email-only invitations) within observed GitHub account scope. Run `hayward audit --user <login>` for a read-only check across declared and undeclared repositories.
- **Pending invitations and temporary collaborator grants:** matching active invitations appear under `WAITING`, and invitations whose role or permission disagrees with the configuration block the run before any writes. Cancelling an undeclared pending organisation invitation does not suppress revoking that user's direct repository access in the same run. Temporary collaborator grants (`{permission: write, expires: 2027-03-01, id: 42}`) use one UTC clock captured at run startup with an exclusive `00:00:00Z` boundary on the `expires` date; optional numeric `id` binds direct grants and pending invitations across login renames (including under `partial` management) and blocks on ID conflicts, mismatches, reclaimed logins, or missing identity evidence before writes. Once expired, they plan `RemoveCollaborator` and `CancelRepoInvitation` (counting towards `--max-changes` and `--max-removals`) even under `partial` repository management, while preserving unrelated grants, unmanaged repositories, archived-repository blockers, and overall-only visibility blockers. Expired grants never convert members to outside collaborators and never qualify as allowed retained grants under `--verify --enforce-offboarding`.
- **Inherited repository access:** before removing or reducing a parent team's grant or reparenting a team, Hayward grants affected child teams (or their new ancestor) their required direct access first. If a prerequisite fails, dependent removals and team deletions are skipped. A parent permission can hide an equal or weaker direct child grant in GitHub's response. Pass `--verify` with `hayward apply` (or preview again with `hayward plan`) to identify any newly revealed child grant without auto-writing a second time.
- **Team renames:** when a team declares a numeric `id` matching a live team with a different slug, Hayward plans an in-place `UpdateTeam` rename instead of deleting and recreating the team, preserving memberships, repository grants, organisation roles, and child team links. Teams that omit `id` continue to match by slug (changing their slug can plan a create and delete under `authoritative` teams management, or create the new team while preserving the old team under `partial` management). A declared `id` with no matching live team, an ambiguous or conflicting ID, a slug collision with an existing live team, a duplicate declaration of the source slug, or a stale reference to the old slug in checked team parents or managed repositories blocks before any writes. Repositories marked `management: unmanaged` (or when `management.repositories` is `unmanaged`) are skipped during repository grant checks, so any stale team grants there must be updated before re-enabling management. Any pre-rename safety step (such as preserving an inherited grant before detaching or removing a departing member before moving under a higher-privilege parent) runs against the live slug first; all other writes targeting the renamed team or its new children depend on the rename and run against the new slug only if the `PATCH` response confirms the expected slug and team ID. If the rename fails or returns an unexpected slug or ID, dependent writes are refused locally while independent changes proceed. Plans containing a team rename also emit a `CODEOWNERS` warning without reading repository contents, and `review_id` binds the source slug, target slug, and live team ID.
- **Transient privilege escalation:** Hayward orders repository downgrades, repository removals, organisation role removals, and parent detachments ahead of team joins, invitations into those teams, and reparenting teams with surviving members. Likewise, member removals, conversions, team removals, and child detachments run before team grant increases, team organisation role grants, or attaching a team to a new ancestor. If a prerequisite fails, dependent grants or joins are refused while unrelated writes still run. Combinations that cannot be safely ordered without intermediate exposure or access loss (including cyclic dependencies or joining a surviving child team that may hold a hidden direct grant beneath a reduced ancestor) block before any writes.
