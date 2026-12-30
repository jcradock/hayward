package access

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
)

func changeKey(c Change) string {
	switch c.Op {
	case CreateTeam, UpdateTeam, DeleteTeam:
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
	createTeam := map[string]int{}
	updateTeam := map[string]int{}
	deleteTeam := map[string]int{}
	convertMember := map[string]int{}
	removeMember := map[string]int{}
	removeTeamMember := map[string]int{}
	teamReductions := map[string][]int{}

	for i, c := range b.plan.Changes {
		switch c.Op {
		case CreateTeam:
			createTeam[c.Team] = i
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

	for liveSlug, liveTeam := range b.live.Teams {
		if liveTeam.Parent == "" {
			continue
		}
		slug := b.targetTeamSlug(liveSlug)
		parent := b.targetTeamSlug(liveTeam.Parent)
		if delIdx, deleting := deleteTeam[parent]; deleting {
			if updIdx, updating := updateTeam[slug]; updating {
				b.requireChange(updIdx, delIdx)
			}
		}
	}

	for slug, idx := range updateTeam {
		liveTeam := b.liveTeam(slug)
		if liveTeam == nil {
			continue
		}
		parent := b.targetParent(slug)
		if parent == b.targetTeamSlug(liveTeam.Parent) {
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
			live := b.liveTeam(cur)
			if live == nil {
				break
			}
			liveParent := b.targetTeamSlug(live.Parent)
			if step, ok := updateTeam[cur]; ok && detachIdx < 0 && liveParent != b.targetParent(cur) {
				detachIdx = step
			}
			cur = liveParent
		}
	}

	for repoKey, headRepo := range b.managedRepos {
		liveRepo := b.live.Repos[repoKey]
		if liveRepo == nil || liveRepo.Archived {
			continue
		}
		for liveSlug, liveTeam := range b.live.Teams {
			slug := b.targetTeamSlug(liveSlug)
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
			for anc := b.targetTeamSlug(liveTeam.Parent); anc != "" && !seenLive[anc]; {
				seenLive[anc] = true
				if b.liveTeamEffective(anc, repoKey) == "" {
					break
				}
				if providerIdx >= 0 {
					if updIdx, ok := updateTeam[step]; ok {
						if stepLive := b.liveTeam(step); stepLive != nil && b.losesTeamParent(b.targetTeamSlug(stepLive.Parent), b.targetParent(step)) {
							guard(updIdx, false)
						}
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
				if t := b.liveTeam(anc); t != nil {
					anc = b.targetTeamSlug(t.Parent)
				} else {
					break
				}
			}
		}
	}

	liveChildren := map[string][]string{}
	for liveSlug, t := range b.live.Teams {
		if t != nil && t.Parent != "" {
			parent := b.targetTeamSlug(t.Parent)
			liveChildren[parent] = append(liveChildren[parent], b.targetTeamSlug(liveSlug))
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
			if t := b.liveTeam(slug); t != nil && t.Parent != "" {
				liveParent := b.targetTeamSlug(t.Parent)
				if idx, ok := updateTeam[slug]; ok && b.losesTeamParent(liveParent, b.targetParent(slug)) {
					b.requireChange(idx, targetIdx)
				} else if idx, ok := deleteTeam[liveParent]; ok {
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
			t := b.liveTeam(cur)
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
			liveTeam := b.liveTeam(c.Team)
			if liveTeam == nil {
				continue
			}
			targetParent := b.targetParent(c.Team)
			if targetParent == "" || targetParent == b.targetTeamSlug(liveTeam.Parent) {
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

	if len(createTeam) > 0 {
		for i, c := range b.plan.Changes {
			switch c.Op {
			case CreateTeam, UpdateTeam:
				if parentIdx, ok := createTeam[c.Settings.Parent]; ok {
					b.requireChange(parentIdx, i)
				}
			case Invite:
				for _, slug := range c.Teams {
					if idx, ok := createTeam[slug]; ok {
						b.requireChange(idx, i)
					}
				}
			case SetTeamMember, AddTeamRole, SetTeamRepo:
				if idx, ok := createTeam[c.Team]; ok {
					b.requireChange(idx, i)
				}
			}
		}
	}

	if len(b.teamLive) > 0 {
		keyToIdx := make(map[string]int, len(b.plan.Changes))
		for i, c := range b.plan.Changes {
			if k := changeKey(c); k != "" {
				keyToIdx[k] = i
			}
		}
		var dependsOn func(from int, targetKey string, visited map[int]bool) bool
		dependsOn = func(from int, targetKey string, visited map[int]bool) bool {
			if visited[from] {
				return false
			}
			visited[from] = true
			for _, req := range b.plan.Changes[from].requires {
				if req == targetKey {
					return true
				}
				if next, ok := keyToIdx[req]; ok && dependsOn(next, targetKey, visited) {
					return true
				}
			}
			return false
		}
		for _, targetSlug := range slices.Sorted(maps.Keys(b.teamLive)) {
			updIdx, ok := updateTeam[targetSlug]
			if !ok {
				continue
			}
			hasPrereqs := len(b.plan.Changes[updIdx].requires) > 0
			for i, c := range b.plan.Changes {
				if i == updIdx {
					continue
				}
				touches := c.Team == targetSlug ||
					(c.Op == Invite && slices.Contains(c.Teams, targetSlug)) ||
					((c.Op == CreateTeam || c.Op == UpdateTeam) && c.Settings.Parent == targetSlug)
				if !touches {
					continue
				}
				if hasPrereqs {
					if ck := changeKey(c); ck != "" && dependsOn(updIdx, ck, map[int]bool{}) {
						continue
					}
				}
				b.requireChange(updIdx, i)
			}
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
	inDegree := make([]int, len(changes))
	dependents := make([][]int, len(changes))
	for i := range changes {
		if len(changes[i].requires) == 0 {
			continue
		}
		slices.Sort(changes[i].requires)
		changes[i].requires = slices.Compact(changes[i].requires)
		for _, key := range changes[i].requires {
			j, ok := index[key]
			if !ok {
				b.blocked("cannot safely sequence changes for %s. Split the changes across separate applies", changes[i].Text)
				return
			}
			inDegree[i]++
			dependents[j] = append(dependents[j], i)
		}
	}
	ready := make([]int, 0, len(changes))
	for i := range changes {
		if inDegree[i] == 0 {
			ready = append(ready, i)
		}
	}
	pushReady := func(v int) {
		ready = append(ready, v)
		for i := len(ready) - 1; i > 0; {
			p := (i - 1) / 2
			if ready[p] <= ready[i] {
				break
			}
			ready[p], ready[i] = ready[i], ready[p]
			i = p
		}
	}
	popReady := func() int {
		top := ready[0]
		last := ready[len(ready)-1]
		ready = ready[:len(ready)-1]
		if len(ready) > 0 {
			ready[0] = last
			for i := 0; ; {
				left := 2*i + 1
				if left >= len(ready) {
					break
				}
				smallest := left
				if right := left + 1; right < len(ready) && ready[right] < ready[left] {
					smallest = right
				}
				if ready[i] <= ready[smallest] {
					break
				}
				ready[i], ready[smallest] = ready[smallest], ready[i]
				i = smallest
			}
		}
		return top
	}
	ordered := make([]Change, 0, len(changes))
	for len(ready) > 0 {
		next := popReady()
		ordered = append(ordered, changes[next])
		for _, dep := range dependents[next] {
			inDegree[dep]--
			if inDegree[dep] == 0 {
				pushReady(dep)
			}
		}
	}
	if len(ordered) < len(changes) {
		for i := range changes {
			if inDegree[i] > 0 {
				b.blocked("cannot safely sequence changes for %s. Split the changes across separate applies", changes[i].Text)
				return
			}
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
