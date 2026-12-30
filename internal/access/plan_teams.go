package access

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func (b *builder) teams() {
	desired := b.head.Teams
	for slug, team := range desired {
		current, exists := b.live.Teams[slug]
		if team.Notifications == "" {
			team.Notifications = "notifications_enabled"
		}
		if team.Privacy == "" {
			team.Privacy = "closed"
		}
		depth, valid := b.validateTeamHierarchy(slug, team)
		if !valid {
			if b.blockedTeams == nil {
				b.blockedTeams = map[string]bool{}
			}
			b.blockedTeams[slug] = true
			continue
		}
		team.Depth = depth
		if !exists {
			b.change(Change{Op: CreateTeam, Team: slug, Settings: team}, "create team %s", slug)
			current = &github.Team{}
		} else if fields := teamDifferences(team, current); len(fields) > 0 {
			b.change(Change{
				Op:       UpdateTeam,
				Team:     slug,
				Settings: team,
				Removal:  b.losesTeamParent(current.Parent, team.Parent),
			}, "update team %s: %s", slug, strings.Join(fields, ", "))
		}
		b.teamMembers(slug, team, current)
	}
	for slug := range b.live.Teams {
		if _, wanted := desired[slug]; wanted {
			continue
		}
		if b.head.Management.Teams == config.Partial {
			b.undeclared("undeclared teams", "team %s", slug)
			continue
		}
		b.change(Change{Op: DeleteTeam, Team: slug, Removal: true}, "delete team %s", slug)
	}
}

func (b *builder) validateTeamHierarchy(slug string, team config.Team) (int, bool) {
	if b.head.Management.Teams != config.Partial {
		if _, ok := b.head.Teams[team.Parent]; team.Parent != "" && !ok {
			b.blocked("team %s: parent team %s is not declared", slug, team.Parent)
			return 0, false
		}
		return team.Depth, true
	}
	if team.Privacy == "secret" {
		valid := true
		for child, live := range b.live.Teams {
			if live.Parent == slug && b.targetParent(child) == slug {
				b.blocked("team %s: cannot be secret while child team %s has it as parent", slug, child)
				valid = false
			}
		}
		return 0, valid
	}
	depth := 0
	seen := map[string]bool{slug: true}
	for parent := team.Parent; parent != ""; parent = b.targetParent(parent) {
		if seen[parent] {
			b.blocked("team %s: parent %s creates a cycle in the team hierarchy", slug, team.Parent)
			return 0, false
		}
		seen[parent] = true
		depth++
		if _, declared := b.head.Teams[parent]; declared {
			continue
		}
		live := b.live.Teams[parent]
		if live == nil {
			b.blocked("team %s: parent team %s does not exist", slug, parent)
			return 0, false
		}
		if !live.Closed {
			b.blocked("team %s: parent team %s is secret", slug, parent)
			return 0, false
		}
	}
	return depth, true
}

func teamDifferences(want config.Team, have *github.Team) []string {
	var fields []string
	if want.Name != have.Name {
		fields = append(fields, fmt.Sprintf("name %q to %q", have.Name, want.Name))
	}
	if have.Closed != (want.Privacy != "secret") {
		fields = append(fields, "privacy to "+want.Privacy)
	}
	if want.Description != have.Description {
		fields = append(fields, "description")
	}
	if want.Notifications != have.Notifications {
		fields = append(fields, want.Notifications)
	}
	if have.Parent != want.Parent {
		if want.Parent == "" {
			fields = append(fields, "remove parent")
		} else {
			fields = append(fields, "parent to "+want.Parent)
		}
	}
	return fields
}

func (b *builder) teamMembers(slug string, team config.Team, current *github.Team) {
	if b.head.TeamMemberManagement(team) == config.Unmanaged {
		return
	}
	wanted := map[string]bool{}
	for _, login := range slices.Concat(team.Members, team.Maintainers) {
		key := b.user(login)
		wanted[key] = true
		member, active := b.live.Members[key]
		if !active {
			if _, declared := b.head.Members[config.Key(login)]; !declared {
				b.blocked("team %s: %s is not an organisation member", slug, login)
			}
			continue
		}
		role := "member"
		if slices.Contains(team.Maintainers, login) {
			role = "maintainer"
		}
		have, exists := current.Members[key]
		if !exists {
			b.change(Change{Op: SetTeamMember, Team: slug, User: member.Login, UserID: member.ID, Permission: role}, "add %s to team %s", member.Login, slug)
		} else if have.Maintainer != (role == "maintainer") {
			b.change(Change{
				Op:         SetTeamMember,
				Team:       slug,
				User:       member.Login,
				UserID:     member.ID,
				Permission: role,
				Removal:    have.Maintainer && role != "maintainer",
			}, "make %s a %s of team %s", member.Login, role, slug)
		}
	}
	for key, member := range current.Members {
		if wanted[key] || b.leaving[key] || b.converted[key] || b.hold(member.Login) {
			continue
		}
		b.change(Change{Op: RemoveTeamMember, Team: slug, User: member.Login, UserID: b.live.Members[key].ID, Removal: true}, "remove %s from team %s", member.Login, slug)
	}
}

func (b *builder) liveTeamDepth(slug string) int {
	team, exists := b.live.Teams[slug]
	if !exists {
		return 0
	}
	depth := 0
	seen := map[string]bool{slug: true}
	for cur := team.Parent; cur != "" && !seen[cur]; {
		seen[cur] = true
		parent, ok := b.live.Teams[cur]
		if !ok {
			break
		}
		depth++
		cur = parent.Parent
	}
	return depth
}

func (b *builder) targetParent(slug string) string {
	if b.head.Management.Teams != config.Unmanaged {
		if team, ok := b.head.Teams[slug]; ok {
			return team.Parent
		}
		if b.head.Management.Teams == config.Authoritative {
			return ""
		}
	}
	if team, ok := b.live.Teams[slug]; ok {
		return team.Parent
	}
	return ""
}

func (b *builder) losesTeamParent(haveParent, wantParent string) bool {
	if haveParent == "" || haveParent == wantParent {
		return false
	}
	if wantParent == "" {
		return true
	}
	seen := map[string]bool{}
	for cur := wantParent; cur != "" && !seen[cur]; {
		if cur == haveParent {
			return false
		}
		seen[cur] = true
		cur = b.targetParent(cur)
	}
	return true
}

func (b *builder) liveAncestors(slug string) map[string]bool {
	ancs := map[string]bool{}
	seen := map[string]bool{slug: true}
	t := b.live.Teams[slug]
	if t == nil {
		return ancs
	}
	for cur := t.Parent; cur != "" && !seen[cur]; {
		seen[cur] = true
		ancs[cur] = true
		p := b.live.Teams[cur]
		if p == nil {
			break
		}
		cur = p.Parent
	}
	return ancs
}

func (b *builder) targetAncestors(slug string) []string {
	var ancs []string
	seen := map[string]bool{slug: true}
	for cur := b.targetParent(slug); cur != "" && !seen[cur]; {
		seen[cur] = true
		ancs = append(ancs, cur)
		cur = b.targetParent(cur)
	}
	return ancs
}

func (b *builder) isLiveTeamMember(slug, userKey string) bool {
	t := b.live.Teams[slug]
	if t == nil {
		return false
	}
	_, ok := t.Members[userKey]
	return ok
}
