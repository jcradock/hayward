package access

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func (b *builder) markBlockedTeam(slug string) {
	if b.blockedTeams == nil {
		b.blockedTeams = map[string]bool{}
	}
	b.blockedTeams[slug] = true
}

func (b *builder) markBlockedLiveTeam(liveSlug string) {
	if b.blockedLiveTeams == nil {
		b.blockedLiveTeams = map[string]bool{}
	}
	b.blockedLiveTeams[liveSlug] = true
}

func (b *builder) liveTeamSlug(targetSlug string) string {
	if liveSlug, renamed := b.teamLive[targetSlug]; renamed {
		return liveSlug
	}
	return targetSlug
}

func (b *builder) targetTeamSlug(liveSlug string) string {
	if targetSlug, renamed := b.teamTarget[liveSlug]; renamed {
		return targetSlug
	}
	return liveSlug
}

func (b *builder) liveTeam(targetSlug string) *github.Team {
	return b.live.Teams[b.liveTeamSlug(targetSlug)]
}

func (b *builder) resolveTeams() {
	hasID := false
	for _, team := range b.head.Teams {
		if team.ID != 0 {
			hasID = true
			break
		}
	}
	if !hasID {
		return
	}
	liveByID := map[int64][]string{}
	for _, liveSlug := range slices.Sorted(maps.Keys(b.live.Teams)) {
		if team := b.live.Teams[liveSlug]; team != nil && team.ID != 0 {
			liveByID[team.ID] = append(liveByID[team.ID], liveSlug)
		}
	}
	for _, slug := range slices.Sorted(maps.Keys(b.head.Teams)) {
		team := b.head.Teams[slug]
		if team.ID == 0 {
			continue
		}
		matches := liveByID[team.ID]
		if len(matches) > 1 {
			b.blocked("team %s: id %d matches multiple live teams (%s)", slug, team.ID, strings.Join(matches, ", "))
			b.markBlockedTeam(slug)
			for _, m := range matches {
				b.markBlockedLiveTeam(m)
			}
			if b.live.Teams[slug] != nil {
				b.markBlockedLiveTeam(slug)
			}
			continue
		}
		if len(matches) == 0 {
			if existing := b.live.Teams[slug]; existing != nil {
				if existing.ID == 0 {
					b.blocked("team %s: declared id %d cannot be verified against live team %s without an id", slug, team.ID, slug)
				} else {
					b.blocked("team %s: declared id %d does not match live team %s (id %d)", slug, team.ID, slug, existing.ID)
				}
				b.markBlockedLiveTeam(slug)
			} else {
				b.blocked("team %s: no live team has id %d", slug, team.ID)
			}
			b.markBlockedTeam(slug)
			continue
		}
		liveSlug := matches[0]
		if liveSlug == slug {
			continue
		}
		if existing := b.live.Teams[slug]; existing != nil {
			if existing.ID != 0 {
				b.blocked("team %s (id %d): cannot rename team %s to %s because live team %s already exists (id %d)", slug, team.ID, liveSlug, slug, slug, existing.ID)
			} else {
				b.blocked("team %s (id %d): cannot rename team %s to %s because live team %s already exists", slug, team.ID, liveSlug, slug, slug)
			}
			b.markBlockedTeam(slug)
			b.markBlockedLiveTeam(liveSlug)
			b.markBlockedLiveTeam(slug)
			continue
		}
		if _, declared := b.head.Teams[liveSlug]; declared {
			b.blocked("team %s (id %d): cannot rename team %s because %s is also declared", slug, team.ID, liveSlug, liveSlug)
			b.markBlockedTeam(slug)
			b.markBlockedTeam(liveSlug)
			b.markBlockedLiveTeam(liveSlug)
			continue
		}
		if b.teamLive == nil {
			b.teamLive = map[string]string{}
			b.teamTarget = map[string]string{}
		}
		b.teamLive[slug] = liveSlug
		b.teamTarget[liveSlug] = slug
	}
	if len(b.blockedLiveTeams) > 0 {
		for slug := range b.head.Teams {
			if b.blockedLiveTeams[slug] {
				b.markBlockedTeam(slug)
			}
		}
	}
}

func (b *builder) recordRenameWarnings() {
	if len(b.teamLive) == 0 {
		return
	}
	var pairs []string
	for _, c := range b.plan.Changes {
		if c.Op == UpdateTeam && c.FromTeam != "" {
			pairs = append(pairs, fmt.Sprintf("@%s/%s to @%s/%s", b.head.Name, c.FromTeam, b.head.Name, c.Team))
		}
	}
	if len(pairs) == 0 {
		return
	}
	slices.Sort(pairs)
	if len(pairs) == 1 {
		b.plan.Warnings = append(b.plan.Warnings, fmt.Sprintf("Team rename changes %s; check CODEOWNERS files for stale references (Hayward does not read repository contents).", pairs[0]))
		return
	}
	b.plan.Warnings = append(b.plan.Warnings, fmt.Sprintf("Team renames change %s; check CODEOWNERS files for stale references (Hayward does not read repository contents).", strings.Join(pairs, ", ")))
}

func (b *builder) teams() {
	desired := b.head.Teams
	for slug, team := range desired {
		if b.blockedTeams[slug] {
			continue
		}
		liveSlug := b.liveTeamSlug(slug)
		current, exists := b.live.Teams[liveSlug]
		renamed := exists && liveSlug != slug
		if team.Notifications == "" {
			team.Notifications = "notifications_enabled"
		}
		if team.Privacy == "" {
			team.Privacy = "closed"
		}
		depth, valid := b.validateTeamHierarchy(slug, team)
		if !valid {
			b.markBlockedTeam(slug)
			if exists {
				b.markBlockedLiveTeam(liveSlug)
			}
			continue
		}
		team.Depth = depth
		if !exists {
			b.change(Change{Op: CreateTeam, Team: slug, Settings: team}, "create team %s", slug)
			current = &github.Team{}
		} else {
			fields := b.teamDifferences(team, current, renamed)
			if renamed {
				change := Change{
					Op:       UpdateTeam,
					Team:     slug,
					FromTeam: liveSlug,
					Settings: team,
					Removal:  b.losesTeamParent(b.targetTeamSlug(current.Parent), team.Parent),
				}
				if len(fields) == 0 {
					b.change(change, "rename team %s to %s", liveSlug, slug)
				} else {
					b.change(change, "rename team %s to %s: %s", liveSlug, slug, strings.Join(fields, ", "))
				}
			} else if len(fields) > 0 {
				b.change(Change{
					Op:       UpdateTeam,
					Team:     slug,
					Settings: team,
					Removal:  b.losesTeamParent(b.targetTeamSlug(current.Parent), team.Parent),
				}, "update team %s: %s", slug, strings.Join(fields, ", "))
			}
		}
		b.teamMembers(slug, team, current)
	}
	for liveSlug := range b.live.Teams {
		if b.blockedLiveTeams[liveSlug] {
			continue
		}
		if _, wanted := desired[b.targetTeamSlug(liveSlug)]; wanted {
			continue
		}
		if b.head.Management.Teams == config.Partial {
			b.undeclared("undeclared teams", "team %s", liveSlug)
			continue
		}
		b.change(Change{Op: DeleteTeam, Team: liveSlug, Removal: true}, "delete team %s", liveSlug)
	}
}

func (b *builder) validateTeamHierarchy(slug string, team config.Team) (int, bool) {
	if b.head.Management.Teams != config.Partial {
		if team.Parent != "" {
			if b.blockedTeams[team.Parent] {
				return 0, false
			}
			if _, ok := b.head.Teams[team.Parent]; !ok {
				b.blocked("team %s: parent team %s is not declared", slug, team.Parent)
				return 0, false
			}
		}
		return team.Depth, true
	}
	if team.Privacy == "secret" {
		valid := true
		for child, live := range b.live.Teams {
			targetChild := b.targetTeamSlug(child)
			if b.targetTeamSlug(live.Parent) == slug && b.targetParent(targetChild) == slug {
				b.blocked("team %s: cannot be secret while child team %s has it as parent", slug, targetChild)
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
		if target, renamed := b.teamTarget[parent]; renamed {
			b.blocked("team %s: parent team %s is being renamed to %s", slug, parent, target)
			return 0, false
		}
		if b.blockedTeams[parent] || b.blockedLiveTeams[parent] {
			return 0, false
		}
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

func (b *builder) teamDifferences(want config.Team, have *github.Team, renamed bool) []string {
	var fields []string
	if !renamed && want.Name != have.Name {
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
	haveParent := b.targetTeamSlug(have.Parent)
	if haveParent != want.Parent {
		if want.Parent == "" {
			fields = append(fields, "remove parent")
		} else {
			fields = append(fields, "parent to "+want.Parent)
		}
	}
	return fields
}

func (b *builder) teamMembers(slug string, team config.Team, current *github.Team) {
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
	liveSlug := b.liveTeamSlug(slug)
	team, exists := b.live.Teams[liveSlug]
	if !exists {
		return 0
	}
	depth := 0
	seen := map[string]bool{liveSlug: true}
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
	if team := b.liveTeam(slug); team != nil {
		return b.targetTeamSlug(team.Parent)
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
	liveSlug := b.liveTeamSlug(slug)
	seen := map[string]bool{liveSlug: true}
	t := b.live.Teams[liveSlug]
	if t == nil {
		return ancs
	}
	for cur := t.Parent; cur != "" && !seen[cur]; {
		seen[cur] = true
		ancs[b.targetTeamSlug(cur)] = true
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
	t := b.liveTeam(slug)
	if t == nil {
		return false
	}
	_, ok := t.Members[userKey]
	return ok
}
