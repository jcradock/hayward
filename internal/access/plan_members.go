package access

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func (b *builder) members() {
	byID := map[int64]string{}
	for key, member := range b.live.Members {
		if member.ID != 0 {
			byID[member.ID] = key
		}
	}
	declared := map[string]config.Member{}
	conflicted := map[string]bool{}
	b.conflicted = conflicted
	for _, key := range slices.Sorted(maps.Keys(b.head.Members)) {
		member := b.head.Members[key]
		if current, exists := byID[member.ID]; member.ID != 0 && exists && current != key {
			if _, both := b.head.Members[current]; both {
				b.blocked("user %s was renamed to %s, which is also declared", member.Login, b.live.Members[current].Login)
				conflicted[current] = true
				conflicted[key] = true
				delete(declared, current)
				b.known[current] = true
				continue
			}
			b.users[key] = current
			b.recordUserRename(member.Login, b.live.Members[current].Login, key, current)
		}
		target := b.user(member.Login)
		if conflicted[target] {
			continue
		}
		declared[target] = member
		b.known[target] = true
	}
	pending := map[string]github.Invitation{}
	protectOwners := false
	guests := map[string]bool{}
	if !b.onlyInvites {
		for _, repo := range b.head.Repos {
			if b.head.RepoManagement(repo) == config.Unmanaged {
				continue
			}
			for key, collaborator := range repo.Collaborators {
				if collaborator.ExpiredAt(b.now) {
					continue
				}
				target := b.user(key)
				if collaborator.ID != 0 {
					if current, exists := byID[collaborator.ID]; exists {
						if other, collision := b.live.Members[key]; current != key && collision && other.ID != collaborator.ID {
							conflicted[key] = true
							conflicted[current] = true
							continue
						}
						target = current
					} else if m, collision := b.live.Members[key]; collision && (m.ID == 0 || m.ID != collaborator.ID) {
						continue
					}
				}
				if conflicted[key] || conflicted[target] {
					continue
				}
				b.known[target] = true
				guests[target] = true
			}
		}
	}
	for _, invitation := range b.live.Invitations {
		key := config.Key(invitation.Login)
		if invitation.Login == "" {
			b.undeclared("email-only invitations", "invitation %d, sent %s", invitation.ID, invitation.CreatedAt.Format("2 Jan"))
			continue
		}
		if _, wanted := declared[key]; wanted {
			pending[key] = invitation
			continue
		}
		if b.onlyInvites {
			continue
		}
		if !b.hold(invitation.Login) {
			b.seats++
			b.change(Change{Op: RemoveMember, User: invitation.Login, InvitationID: invitation.ID, Removal: true}, "cancel the invitation for %s", invitation.Login)
		}
	}
	if !b.onlyInvites {
		// Only active organisation members who remain admin or are eligible to be
		// promoted count toward surviving owners. Pending invitations, new invites,
		// missing accounts and identity mismatches are never active owners.
		liveOwners := 0
		projectedOwners := 0
		for key, member := range b.live.Members {
			if member.Admin {
				liveOwners++
			}
			if conflicted[key] {
				if member.Admin {
					projectedOwners++
				}
				continue
			}
			if want, wanted := declared[key]; wanted {
				if want.ID != 0 && want.ID != member.ID {
					if member.Admin {
						projectedOwners++
					}
					continue
				}
				if want.Admin && (member.Admin || member.ID > 0) {
					projectedOwners++
				}
				continue
			}
			if !guests[key] && len(b.missing) > 0 && !b.known[key] && member.Admin {
				projectedOwners++
			}
		}
		protectOwners = liveOwners > 0 && projectedOwners == 0
		for _, key := range slices.Sorted(maps.Keys(b.live.Members)) {
			member := b.live.Members[key]
			if conflicted[key] {
				continue
			}
			if _, wanted := declared[key]; wanted {
				continue
			}
			if guests[key] {
				if protectOwners && member.Admin {
					b.blocked("cannot convert %s to an outside collaborator: no active organisation owner would remain", member.Login)
					continue
				}
				b.converted[key] = true
				b.change(Change{Op: ConvertMember, User: member.Login, UserID: member.ID, Removal: true}, "make %s an outside collaborator instead of a member", member.Login)
				continue
			}
			if !b.hold(member.Login) {
				if protectOwners && member.Admin {
					b.blocked("cannot remove %s from the organisation: no active organisation owner would remain", member.Login)
					continue
				}
				b.leaving[key] = true
				b.seats++
				b.change(Change{Op: RemoveMember, User: member.Login, UserID: member.ID, Removal: true}, "remove %s from the organisation", member.Login)
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(declared)) {
		member := declared[key]
		if current, active := b.live.Members[key]; active {
			if member.ID != 0 && member.ID != current.ID {
				conflicted[key] = true
				b.blocked("login %s has a different id", member.Login)
				continue
			}
			if !b.onlyInvites && current.Admin != member.Admin {
				if protectOwners && current.Admin && !member.Admin {
					b.blocked("cannot demote %s to a member: no active organisation owner would remain", current.Login)
					continue
				}
				b.change(Change{
					Op:         SetMemberRole,
					User:       current.Login,
					UserID:     current.ID,
					Permission: orgRole(member.Admin),
					Removal:    current.Admin && !member.Admin,
				}, "make %s %s (was %s)", current.Login, role(member.Admin), role(current.Admin))
			}
			continue
		}
		if invitation, waiting := pending[key]; waiting {
			if invitation.Role != inviteRole(member.Admin) {
				b.blocked("pending invitation for %s has role %s, but declared %s", member.Login, invitation.Role, orgRole(member.Admin))
				continue
			}
			b.plan.Waiting = append(b.plan.Waiting, fmt.Sprintf("%s has not accepted the invitation sent %s", member.Login, invitation.CreatedAt.Format("2 Jan")))
			b.plan.waiting = append(b.plan.waiting, waitingRecord{Kind: "org", User: key, Permission: invitation.Role})
			continue
		}
		if b.live.MissingUsers[key] {
			b.blocked("user %s does not exist on GitHub, probably renamed or deleted", member.Login)
			continue
		}
		if member.ID != 0 && member.ID != b.live.UserIDs[key] {
			conflicted[key] = true
			b.blocked("login %s now belongs to a different account than id %d", member.Login, member.ID)
			continue
		}
		if b.live.UserIDs[key] == 0 {
			b.blocked("user %s could not be resolved to a GitHub account id", member.Login)
			continue
		}
		var teams, missingTeams, renamingTeams []string
		for _, slug := range slices.Sorted(maps.Keys(b.head.Teams)) {
			team := b.head.Teams[slug]
			if b.head.TeamMemberManagement(team) == config.Unmanaged {
				continue
			}
			if !slices.ContainsFunc(slices.Concat(team.Members, team.Maintainers), func(login string) bool { return b.user(login) == key }) {
				continue
			}
			if b.blockedTeams[slug] {
				continue
			}
			if b.onlyInvites {
				if liveSlug, renamed := b.teamLive[slug]; renamed {
					renamingTeams = append(renamingTeams, fmt.Sprintf("%s (from %s)", slug, liveSlug))
					continue
				}
				if b.liveTeam(slug) == nil {
					missingTeams = append(missingTeams, slug)
					continue
				}
			}
			teams = append(teams, slug)
		}
		if len(renamingTeams) > 0 {
			b.blocked("cannot invite %s with --only-invites: team %s is being renamed (apply team changes without --only-invites first)", member.Login, strings.Join(renamingTeams, ", "))
			continue
		}
		if len(missingTeams) == 1 {
			b.blocked("cannot invite %s with --only-invites: team %s does not exist on GitHub yet (create it without --only-invites first)", member.Login, missingTeams[0])
			continue
		}
		if len(missingTeams) > 1 {
			b.blocked("cannot invite %s with --only-invites: teams %s do not exist on GitHub yet (create them without --only-invites first)", member.Login, strings.Join(missingTeams, ", "))
			continue
		}
		if !b.takeSeat() {
			b.blocked("no seat left to invite %s", member.Login)
			continue
		}
		b.change(Change{Op: Invite, User: member.Login, UserID: b.live.UserIDs[key], Permission: inviteRole(member.Admin), Teams: teams}, "invite %s as %s%s", member.Login, role(member.Admin), into(teams))
	}
}

func (b *builder) takeSeat() bool {
	if !b.limited {
		return true
	}
	if b.seats <= 0 {
		return false
	}
	b.seats--
	return true
}

func role(admin bool) string {
	if admin {
		return "an admin"
	}
	return "a member"
}

func orgRole(admin bool) string {
	if admin {
		return "admin"
	}
	return "member"
}

func inviteRole(admin bool) string {
	if admin {
		return "admin"
	}
	return "direct_member"
}

func into(teams []string) string {
	if len(teams) == 0 {
		return ""
	}
	return ", joining " + strings.Join(teams, ", ")
}
