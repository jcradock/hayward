package access

import (
	"slices"

	"github.com/jcradock/hayward/internal/config"
)

func (b *builder) roles() {
	for slug, team := range b.head.Teams {
		if b.blockedTeams[slug] && b.live.Teams[slug] == nil {
			continue
		}
		have := b.live.TeamRoles[slug]
		want := team.OrgRoles
		if team.OrgRole != "" {
			want = []string{team.OrgRole}
		}
		if want == nil {
			continue
		}
		for _, name := range want {
			if slices.Contains(have, name) {
				continue
			}
			if _, exists := b.live.RoleIDs[name]; !exists {
				b.blocked("team %s: organisation role %s does not exist", slug, name)
				continue
			}
			b.change(Change{Op: AddTeamRole, Team: slug, Permission: name}, "give team %s the organisation role %s", slug, name)
		}
		for _, name := range have {
			if slices.Contains(want, name) {
				continue
			}
			b.change(Change{Op: RemoveTeamRole, Team: slug, Permission: name, Removal: true}, "take the organisation role %s from team %s", name, slug)
		}
	}
	if b.head.Management.Members != config.Authoritative {
		return
	}
	desired := map[string][]string{}
	for _, m := range b.head.Members {
		key := b.user(m.Login)
		desired[key] = m.OrgRoles
		current, active := b.live.Members[key]
		for _, name := range m.OrgRoles {
			if _, exists := b.live.RoleIDs[name]; !exists {
				b.blocked("user %s: organisation role %s does not exist", m.Login, name)
				continue
			}
			if active && !slices.Contains(b.live.UserRoles[current.Login], name) {
				b.change(Change{Op: AddUserRole, User: current.Login, UserID: current.ID, Permission: name}, "give user %s the organisation role %s", current.Login, name)
			}
		}
	}
	for login, names := range b.live.UserRoles {
		if b.leaving[config.Key(login)] || b.converted[config.Key(login)] || desired[config.Key(login)] == nil {
			continue
		}
		for _, name := range names {
			if slices.Contains(desired[config.Key(login)], name) {
				continue
			}
			if !b.hold(login) {
				b.change(Change{Op: RemoveUserRole, User: login, UserID: b.live.Members[config.Key(login)].ID, Permission: name, Removal: true}, "take the organisation role %s from user %s", name, login)
			}
		}
	}
}
