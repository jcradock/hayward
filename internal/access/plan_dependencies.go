package access

import (
	"cmp"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
)

func changeKey(c Change) string {
	switch c.Op {
	case UpdateTeam, DeleteTeam:
		return c.Op.String() + ":" + c.Team
	case RemoveMember, ConvertMember:
		return c.Op.String() + ":" + config.Key(c.User)
	case RemoveTeamMember:
		return c.Op.String() + ":" + c.Team + ":" + config.Key(c.User)
	case RemoveTeamRole:
		return c.Op.String() + ":" + c.Team + ":" + c.Permission
	case SetTeamRepo, RemoveTeamRepo:
		return c.Op.String() + ":" + c.Team + ":" + config.Key(c.Repo)
	}
	return ""
}

func (b *builder) requireChange(prereq, dependent int) {
	if prereq < 0 || prereq == dependent {
		return
	}
	req := changeKey(b.plan.Changes[prereq])
	c := &b.plan.Changes[dependent]
	if !slices.Contains(c.requires, req) {
		c.requires = append(c.requires, req)
	}
}

func (b *builder) linkDependencies() {
	setTeamRepo := map[string]int{}
	removeTeamRepo := map[string]int{}
	updateTeam := map[string]int{}
	deleteTeam := map[string]int{}
	convertMember := map[string]int{}
	removeMember := map[string]int{}
	removeTeamMember := map[string]int{}
	teamReductions := map[string][]int{}

	for i, c := range b.plan.Changes {
		switch c.Op {
		case SetTeamRepo:
			setTeamRepo[c.Team+"\x00"+config.Key(c.Repo)] = i
			if c.Removal {
				teamReductions[c.Team] = append(teamReductions[c.Team], i)
			}
		case RemoveTeamRepo:
			removeTeamRepo[c.Team+"\x00"+config.Key(c.Repo)] = i
			teamReductions[c.Team] = append(teamReductions[c.Team], i)
		case RemoveTeamRole:
			teamReductions[c.Team] = append(teamReductions[c.Team], i)
		case UpdateTeam:
			updateTeam[c.Team] = i
		case DeleteTeam:
			deleteTeam[c.Team] = i
		case ConvertMember:
			convertMember[config.Key(c.User)] = i
		case RemoveMember:
			removeMember[config.Key(c.User)] = i
		case RemoveTeamMember:
			removeTeamMember[c.Team+"\x00"+config.Key(c.User)] = i
		}
	}

	for i, c := range b.plan.Changes {
		if c.Op == SetCollaborator || c.Op == RemoveCollaborator {
			if convIdx, ok := convertMember[config.Key(c.User)]; ok {
				b.requireChange(convIdx, i)
			}
		}
	}

	for slug, liveTeam := range b.live.Teams {
		if liveTeam.Parent == "" {
			continue
		}
		if delIdx, deleting := deleteTeam[liveTeam.Parent]; deleting {
			if updIdx, updating := updateTeam[slug]; updating {
				b.requireChange(updIdx, delIdx)
			}
		}
	}

	for slug, idx := range updateTeam {
		parent := b.targetParent(slug)
		if parent == b.live.Teams[slug].Parent {
			continue
		}
		detachIdx := -1
		seen := map[string]bool{}
		for cur := parent; cur != "" && !seen[cur]; {
			if cur == slug {
				b.requireChange(detachIdx, idx)
				break
			}
			seen[cur] = true
			live := b.live.Teams[cur]
			if live == nil {
				break
			}
			if step, ok := updateTeam[cur]; ok && detachIdx < 0 && live.Parent != b.targetParent(cur) {
				detachIdx = step
			}
			cur = live.Parent
		}
	}

	for repoKey, headRepo := range b.managedRepos {
		liveRepo := b.live.Repos[repoKey]
		if liveRepo == nil || liveRepo.Archived {
			continue
		}
		for slug, liveTeam := range b.live.Teams {
			have := liveTeam.Repos[repoKey]
			liveInh := b.liveInherited(slug, repoKey)
			if have == "" || have != liveInh {
				continue
			}
			targetInh := b.targetInherited(slug, repoKey, liveRepo, headRepo)
			needed := headRepo.Teams[slug]
			if needed == "" {
				needed = targetInh
			}
			if needed == "" {
				continue
			}

			providerIdx := -1
			var pathReqIdxs []int
			if idx, ok := setTeamRepo[slug+"\x00"+repoKey]; ok && permCovers(b.plan.Changes[idx].Permission, needed) {
				providerIdx = idx
			} else if permCovers(targetInh, needed) {
				coveredLive := false
				seen := map[string]bool{slug: true}
				step := slug
				for anc := b.targetParent(slug); anc != "" && !seen[anc]; {
					seen[anc] = true
					if updIdx, ok := updateTeam[step]; ok {
						pathReqIdxs = append(pathReqIdxs, updIdx)
					}
					if permCovers(b.targetTeamDirect(anc, repoKey, liveRepo, headRepo), needed) {
						if idx, ok := setTeamRepo[anc+"\x00"+repoKey]; ok {
							providerIdx = idx
						} else {
							coveredLive = true
						}
						break
					}
					step = anc
					anc = b.targetParent(anc)
				}
				if providerIdx < 0 && !coveredLive {
					continue
				}
			} else {
				continue
			}

			guard := func(targetIdx int, includePath bool) {
				if providerIdx >= 0 && targetIdx != providerIdx {
					b.plan.Changes[providerIdx].preserve = true
					b.requireChange(providerIdx, targetIdx)
				}
				if includePath {
					for _, reqIdx := range pathReqIdxs {
						b.requireChange(reqIdx, targetIdx)
					}
				}
			}

			seenLive := map[string]bool{slug: true}
			step := slug
			for anc := liveTeam.Parent; anc != "" && !seenLive[anc]; {
				seenLive[anc] = true
				if b.liveTeamEffective(anc, repoKey) == "" {
					break
				}
				if providerIdx >= 0 {
					if updIdx, ok := updateTeam[step]; ok && b.losesTeamParent(b.live.Teams[step].Parent, b.targetParent(step)) {
						guard(updIdx, false)
					}
				}
				if remIdx, ok := removeTeamRepo[anc+"\x00"+repoKey]; ok {
					guard(remIdx, true)
				}
				if ancSetIdx, ok := setTeamRepo[anc+"\x00"+repoKey]; ok && !permCovers(b.plan.Changes[ancSetIdx].Permission, needed) {
					guard(ancSetIdx, !b.plan.Changes[ancSetIdx].preserve)
				}
				if delIdx, ok := deleteTeam[anc]; ok {
					guard(delIdx, true)
				}
				step = anc
				if t, ok := b.live.Teams[anc]; ok {
					anc = t.Parent
				} else {
					break
				}
			}
		}
	}

	liveChildren := map[string][]string{}
	for slug, t := range b.live.Teams {
		if t != nil && t.Parent != "" {
			liveChildren[t.Parent] = append(liveChildren[t.Parent], slug)
		}
	}

	isMemberDeparting := func(teamSlug, uk string) (int, bool) {
		if idx, ok := removeTeamMember[teamSlug+"\x00"+uk]; ok {
			return idx, true
		}
		if idx, ok := removeMember[uk]; ok {
			return idx, true
		}
		if idx, ok := convertMember[uk]; ok {
			return idx, true
		}
		return -1, false
	}

	requireTeamReductions := func(teamSlug string, targetIdx int) {
		for _, slug := range append([]string{teamSlug}, b.targetAncestors(teamSlug)...) {
			for _, idx := range teamReductions[slug] {
				b.requireChange(idx, targetIdx)
			}
			if t := b.live.Teams[slug]; t != nil && t.Parent != "" {
				if idx, ok := updateTeam[slug]; ok && b.losesTeamParent(t.Parent, b.targetParent(slug)) {
					b.requireChange(idx, targetIdx)
				} else if idx, ok := deleteTeam[t.Parent]; ok {
					b.requireChange(idx, targetIdx)
				}
			}
		}
	}

	requireDepartingBeforeExpansion := func(root string, targetIdx int) bool {
		surviving := false
		seen := map[string]bool{root: true}
		for queue := []string{root}; len(queue) > 0; queue = queue[1:] {
			cur := queue[0]
			t := b.live.Teams[cur]
			if t == nil {
				continue
			}
			for uk := range t.Members {
				if depIdx, departing := isMemberDeparting(cur, uk); departing {
					b.requireChange(depIdx, targetIdx)
				} else {
					surviving = true
				}
			}
			for _, child := range liveChildren[cur] {
				if seen[child] {
					continue
				}
				if idx, removing := deleteTeam[child]; removing {
					b.requireChange(idx, targetIdx)
					continue
				}
				if idx, moving := updateTeam[child]; moving && !slices.Contains(b.targetAncestors(child), root) {
					b.requireChange(idx, targetIdx)
					continue
				}
				seen[child] = true
				queue = append(queue, child)
			}
		}
		return surviving
	}

	for i, c := range b.plan.Changes {
		switch c.Op {
		case SetTeamMember:
			if !b.isLiveTeamMember(c.Team, config.Key(c.User)) {
				requireTeamReductions(c.Team, i)
			}
		case Invite:
			for _, slug := range c.Teams {
				requireTeamReductions(slug, i)
			}
		case UpdateTeam:
			liveTeam := b.live.Teams[c.Team]
			if liveTeam == nil {
				continue
			}
			targetParent := b.targetParent(c.Team)
			if targetParent == "" || targetParent == liveTeam.Parent {
				continue
			}
			if !b.liveAncestors(c.Team)[targetParent] && requireDepartingBeforeExpansion(c.Team, i) {
				requireTeamReductions(targetParent, i)
			}
		case SetTeamRepo:
			if !permCovers(b.liveTeamEffective(c.Team, config.Key(c.Repo)), c.Permission) {
				requireDepartingBeforeExpansion(c.Team, i)
			}
		case AddTeamRole:
			requireDepartingBeforeExpansion(c.Team, i)
		}
	}
}

func (b *builder) checkMaskedJoins() {
	for _, effect := range b.plan.EffectiveAccess.Changes {
		if !slices.Contains(effect.Uncertainties, "masked_team_grant") {
			continue
		}
		for _, source := range effect.AfterSources {
			if source.Kind != "masked_team" {
				continue
			}
			grant := firstNonEmpty(source.GrantTeam, source.Team)
			if b.isLiveTeamMember(source.Team, config.Key(effect.User)) && (grant == source.Team || b.liveAncestors(source.Team)[grant]) {
				continue
			}
			b.blocked("cannot safely grant %s access through team %s on %s: team %s may retain a hidden direct grant. Apply the team or permission reduction first, then preview again", effect.User, source.Team, effect.Repo, grant)
			break
		}
	}
}

func compareChanges(x, y Change) int {
	if c := cmp.Compare(changeOrder(x), changeOrder(y)); c != 0 {
		return c
	}
	if x.Op == SetTeamRepo && x.preserve {
		if c := cmp.Compare(y.depth, x.depth); c != 0 {
			return c
		}
	}
	return cmp.Or(cmp.Compare(x.Settings.Depth, y.Settings.Depth), strings.Compare(x.Text, y.Text))
}

func (b *builder) orderChanges() {
	changes := b.plan.Changes
	slices.SortStableFunc(changes, compareChanges)
	if !slices.ContainsFunc(changes, func(c Change) bool { return len(c.requires) != 0 }) {
		return
	}
	index := make(map[string]int, len(changes))
	for i, c := range changes {
		if k := changeKey(c); k != "" {
			index[k] = i
		}
	}
	const (
		visiting = 1
		done     = 2
	)
	state := make([]int, len(changes))
	ordered := make([]Change, 0, len(changes))
	var visit func(int) bool
	visit = func(i int) bool {
		switch state[i] {
		case visiting:
			return false
		case done:
			return true
		}
		state[i] = visiting
		slices.Sort(changes[i].requires)
		for _, key := range changes[i].requires {
			if j, ok := index[key]; !ok || !visit(j) {
				return false
			}
		}
		state[i] = done
		ordered = append(ordered, changes[i])
		return true
	}
	for i := range changes {
		if !visit(i) {
			b.blocked("cannot safely sequence changes for %s. Split the changes across separate applies", changes[i].Text)
			return
		}
	}
	b.plan.Changes = ordered
}

func changeOrder(c Change) int {
	switch c.Op {
	case CreateTeam:
		return 0
	case SetMemberRole:
		if c.Permission == "admin" {
			return 1
		}
		return 6
	case RemoveMember:
		return 2
	case ConvertMember:
		return 3
	case SetTeamRepo:
		if c.preserve {
			return 4
		}
		if c.Removal {
			return 15
		}
		return 14
	case UpdateTeam:
		return 5
	case Invite:
		return 7
	case SetTeamMember:
		return 8
	case RemoveTeamMember:
		return 9
	case AddTeamRole:
		return 10
	case RemoveTeamRole:
		return 11
	case AddUserRole:
		return 12
	case RemoveUserRole:
		return 13
	case RemoveTeamRepo:
		return 16
	case SetCollaborator:
		return 17
	case RemoveCollaborator:
		return 18
	case CancelRepoInvitation:
		return 19
	case DeleteTeam:
		return 20
	default:
		return 21
	}
}
