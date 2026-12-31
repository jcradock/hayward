package access

import (
	"fmt"
	"maps"
	"slices"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func (b *builder) repo(key string) string {
	if current := b.live.RepoAliases[key]; current != "" {
		return current
	}
	return key
}

func (b *builder) repos() {
	head := map[string]config.Repo{}
	for _, key := range slices.Sorted(maps.Keys(b.head.Repos)) {
		repo, current := b.head.Repos[key], b.repo(key)
		live, exists := b.live.Repos[current]
		if !exists {
			b.blocked("repository %s does not exist", repo.Name)
			continue
		}
		if previous, duplicate := head[current]; duplicate {
			b.blocked("repositories %s and %s both refer to %s", previous.Name, repo.Name, live.Name)
			continue
		}
		if current != key {
			if _, both := b.head.Repos[current]; both {
				b.blocked("repository %s was renamed to %s, which is also declared", repo.Name, live.Name)
				continue
			}
			b.plan.Renamed = append(b.plan.Renamed, fmt.Sprintf("repository %s is now %s", repo.Name, live.Name))
			b.plan.renames = append(b.plan.renames, renameRecord{Kind: "repo", From: key, To: current})
		}
		head[current] = repo
	}
	for _, key := range slices.Sorted(maps.Keys(b.live.Repos)) {
		live := b.live.Repos[key]
		repo, wanted := head[key]
		if wanted && b.head.RepoManagement(repo) == config.Unmanaged {
			continue
		}
		if wanted {
			b.plan.recordRepoMode(key, b.head.RepoManagement(repo))
		}
		if wanted && !live.Archived {
			b.managedRepos[key] = repo
		}
		start := len(b.plan.Changes)
		b.repoTeams(key, live, repo, wanted)
		b.repoCollaborators(key, live, repo, wanted)
		if count := len(b.plan.Changes) - start; live.Archived && count > 0 {
			b.plan.Changes = b.plan.Changes[:start]
			b.blocked("repository %s is archived, so %d access changes cannot be made", live.Name, count)
		}
	}
}

func (b *builder) repoTeams(key string, live *github.Repo, head config.Repo, managed bool) {
	for team, want := range head.Teams {
		if target, renamed := b.teamTarget[team]; renamed {
			b.blocked("repository %s: team %s is being renamed to %s", live.Name, team, target)
			continue
		}
		if b.blockedTeams[team] || b.blockedLiveTeams[team] {
			continue
		}
		if b.liveTeam(team) == nil {
			if _, declared := b.head.Teams[team]; !declared {
				b.blocked("repository %s: missing team %s", live.Name, team)
				continue
			}
		}
		have, inherited := b.teamAccess(team, key)
		if have != "" {
			if have != inherited {
				if have == want {
					continue
				}
			} else {
				targetInh := b.targetInherited(team, key, live, head)
				if permCovers(targetInh, want) && (have == want || config.Rank(want) < config.Rank(have)) {
					continue
				}
			}
		}
		b.change(Change{
			Op:         SetTeamRepo,
			Team:       team,
			Repo:       live.Name,
			Permission: want,
			Removal:    isPermissionDowngrade(have, want),
			depth:      b.liveTeamDepth(team),
		}, "give team %s %s on %s%s", team, want, live.Name, wasOther(have, want))
	}
	for slug := range head.RevokedTeams {
		if target, renamed := b.teamTarget[slug]; renamed {
			b.blocked("repository %s: team %s is being renamed to %s", live.Name, slug, target)
		}
	}
	for liveSlug := range b.live.Teams {
		if b.blockedLiveTeams[liveSlug] {
			continue
		}
		slug := b.targetTeamSlug(liveSlug)
		if b.blockedTeams[slug] {
			continue
		}
		if liveSlug != slug {
			if _, staleGrant := head.Teams[liveSlug]; staleGrant || head.RevokedTeams[liveSlug] {
				continue
			}
		}
		have, inherited := b.teamAccess(slug, key)
		_, wanted := head.Teams[slug]
		_, declared := b.head.Teams[slug]
		if have == "" || wanted || have == inherited {
			continue
		}
		if !declared && b.head.Management.Teams == config.Authoritative {
			continue
		}
		if b.head.RepoManagement(head) == config.Partial {
			if !managed {
				b.undeclared("team access on undeclared repositories", "%s: team %s has %s", live.Name, slug, have)
				continue
			}
			if !head.RevokedTeams[slug] {
				b.undeclared("team access", "%s: team %s has %s", live.Name, slug, have)
				continue
			}
		} else if !declared && !managed {
			continue
		} else if live.Archived {
			b.undeclared("team access", "%s: team %s has %s", live.Name, slug, have)
			continue
		}
		b.change(Change{Op: RemoveTeamRepo, Team: slug, Repo: live.Name, Removal: true}, "take %s on %s from team %s", have, live.Name, slug)
	}
}

func (b *builder) teamAccess(slug, repo string) (have, inherited string) {
	team := b.liveTeam(slug)
	if team == nil {
		return "", ""
	}
	return team.Repos[repo], b.liveInherited(slug, repo)
}

func (b *builder) liveInherited(slug, repo string) string {
	return liveInherited(b.live, b.liveTeamSlug(slug), repo)
}

func liveInherited(live *github.Live, slug, repo string) string {
	team, exists := live.Teams[slug]
	if !exists || team == nil {
		return ""
	}
	best := ""
	seen := map[string]bool{slug: true}
	for cur := team.Parent; cur != "" && !seen[cur]; {
		seen[cur] = true
		parent, ok := live.Teams[cur]
		if !ok || parent == nil {
			break
		}
		best = maxPerm(best, parent.Repos[repo])
		cur = parent.Parent
	}
	return best
}

func (b *builder) liveTeamEffective(slug, repo string) string {
	have, inh := b.teamAccess(slug, repo)
	return maxPerm(have, inh)
}

func (b *builder) targetTeamDirect(slug, repoKey string, live *github.Repo, head config.Repo) string {
	if want, wanted := head.Teams[slug]; wanted {
		if b.liveTeam(slug) == nil {
			if _, declared := b.head.Teams[slug]; !declared {
				return ""
			}
		}
		return want
	}
	if live.Archived || (b.head.RepoManagement(head) == config.Partial && !head.RevokedTeams[slug]) {
		have, inh := b.teamAccess(slug, repoKey)
		if have != inh {
			return have
		}
	}
	return ""
}

func (b *builder) targetInherited(slug, repoKey string, live *github.Repo, head config.Repo) string {
	best := ""
	seen := map[string]bool{slug: true}
	for cur := b.targetParent(slug); cur != "" && !seen[cur]; {
		seen[cur] = true
		best = maxPerm(best, b.targetTeamDirect(cur, repoKey, live, head))
		cur = b.targetParent(cur)
	}
	return best
}

func (b *builder) convertedTeamAccess(userKey, repoKey string) string {
	best := ""
	for liveSlug, team := range b.live.Teams {
		if _, member := team.Members[userKey]; member {
			best = maxPerm(best, b.liveTeamEffective(b.targetTeamSlug(liveSlug), repoKey))
		}
	}
	return best
}

func activePermChanged(have, retained, want string) (current string, changed bool) {
	if retained == "" {
		return have, have != want
	}
	if (config.Rank(have) < 0 || config.Rank(retained) < 0) && have != retained {
		if config.Rank(have) < 0 {
			return have, true
		}
		return retained, true
	}
	current = maxPerm(have, retained)
	return current, current != want
}

func hasCollaboratorID(collaborators map[string]config.Collaborator) bool {
	for _, grant := range collaborators {
		if grant.ID != 0 {
			return true
		}
	}
	return false
}

func (b *builder) resolveRepoCollaborators(live *github.Repo, invited map[string]github.RepoInvitation, repo *config.Repo) bool {
	grants := make(map[string]config.Collaborator, len(repo.Collaborators))
	revoked := make(map[string]bool, len(repo.RevokedCollaborators))
	var memberByID, directByID, invitedByID map[int64]string
	var duplicateLiveID map[int64]bool
	hasMissingLiveID := false
	if hasCollaboratorID(repo.Collaborators) {
		memberByID = make(map[int64]string, len(b.live.Members))
		for key, m := range b.live.Members {
			if m.ID != 0 {
				if prev, dup := memberByID[m.ID]; dup && prev != key {
					if duplicateLiveID == nil {
						duplicateLiveID = map[int64]bool{}
					}
					duplicateLiveID[m.ID] = true
				}
				memberByID[m.ID] = key
			}
		}
		directByID = make(map[int64]string, len(live.Direct))
		for key, d := range live.Direct {
			if d.ID == 0 {
				hasMissingLiveID = true
				continue
			}
			if prev, dup := directByID[d.ID]; dup && prev != key {
				if duplicateLiveID == nil {
					duplicateLiveID = map[int64]bool{}
				}
				duplicateLiveID[d.ID] = true
			}
			directByID[d.ID] = key
		}
		invitedByID = make(map[int64]string, len(invited))
		for key, inv := range invited {
			if inv.UserID == 0 {
				hasMissingLiveID = true
				continue
			}
			if prev, dup := invitedByID[inv.UserID]; dup && prev != key {
				if duplicateLiveID == nil {
					duplicateLiveID = map[int64]bool{}
				}
				duplicateLiveID[inv.UserID] = true
			}
			invitedByID[inv.UserID] = key
		}
	}
	ok := true
	for _, login := range slices.Sorted(maps.Keys(repo.Collaborators)) {
		grant := repo.Collaborators[login]
		if b.conflicted[login] {
			return false
		}
		if grant.ID == 0 {
			target := b.user(login)
			if _, duplicate := grants[target]; duplicate {
				b.blocked("repository %s: conflicting collaborator aliases for renamed user %s", live.Name, target)
				ok = false
				continue
			}
			if target != login {
				grant.Login = b.live.Members[target].Login
			}
			grants[target] = grant
			continue
		}
		if duplicateLiveID[grant.ID] {
			b.blocked("repository %s: conflicting live accounts for collaborator %s (id %d)", live.Name, grant.Login, grant.ID)
			ok = false
			continue
		}
		idTarget, idLogin := "", ""
		liveConflict := false
		recordMatch := func(k, display string) {
			if k == "" {
				return
			}
			if idTarget != "" && idTarget != k {
				liveConflict = true
				return
			}
			idTarget, idLogin = k, display
		}
		if k, found := memberByID[grant.ID]; found {
			recordMatch(k, b.live.Members[k].Login)
		}
		if k, found := directByID[grant.ID]; found {
			recordMatch(k, live.Direct[k].Login)
		}
		if k, found := invitedByID[grant.ID]; found {
			recordMatch(k, invited[k].Login)
		}
		if liveConflict {
			b.blocked("repository %s: conflicting live logins for collaborator %s (id %d)", live.Name, grant.Login, grant.ID)
			ok = false
			continue
		}
		if renamed, hasMemberRename := b.users[login]; hasMemberRename && idTarget != "" && renamed != idTarget {
			b.blocked("repository %s: collaborator %s (id %d) conflicts with renamed member %s", live.Name, grant.Login, grant.ID, renamed)
			ok = false
			continue
		}
		if idTarget != login {
			if d, exists := live.Direct[login]; exists {
				if d.ID == 0 {
					b.blocked("repository %s: cannot verify direct collaborator %s against id %d: missing account id", live.Name, d.Login, grant.ID)
				} else if d.ID != grant.ID {
					b.blocked("repository %s: direct collaborator %s has id %d, expected %d", live.Name, d.Login, d.ID, grant.ID)
				}
				if d.ID != grant.ID {
					ok = false
					continue
				}
			}
			if inv, exists := invited[login]; exists {
				if inv.UserID == 0 {
					b.blocked("repository %s: cannot verify pending invitation for %s against id %d: missing account id", live.Name, inv.Login, grant.ID)
				} else if inv.UserID != grant.ID {
					b.blocked("repository %s: pending invitation for %s has id %d, expected %d", live.Name, inv.Login, inv.UserID, grant.ID)
				}
				if inv.UserID != grant.ID {
					ok = false
					continue
				}
			}
		}
		if idTarget != "" {
			if idTarget != login {
				if _, alsoDeclared := repo.Collaborators[idTarget]; alsoDeclared || repo.RevokedCollaborators[idTarget] {
					b.blocked("repository %s: collaborator %s (id %d) was renamed to %s, which is also declared", live.Name, grant.Login, grant.ID, idLogin)
					ok = false
					continue
				}
				b.recordUserRename(grant.Login, idLogin, login, idTarget)
				grant.Login = idLogin
			}
			if _, duplicate := grants[idTarget]; duplicate {
				b.blocked("repository %s: conflicting collaborator aliases for renamed user %s", live.Name, idTarget)
				ok = false
				continue
			}
			grants[idTarget] = grant
			continue
		}
		if hasMissingLiveID {
			b.blocked("repository %s: cannot verify collaborator %s (id %d): missing account id on live collaborator or invitation", live.Name, grant.Login, grant.ID)
			ok = false
			continue
		}
		if !grant.ExpiredAt(b.now) {
			if m, exists := b.live.Members[login]; exists {
				if m.ID == 0 {
					b.blocked("repository %s: cannot verify collaborator %s against id %d: missing account id", live.Name, m.Login, grant.ID)
					ok = false
					continue
				}
				if m.ID != grant.ID {
					b.blocked("repository %s: collaborator %s has id %d, expected %d", live.Name, m.Login, m.ID, grant.ID)
					ok = false
					continue
				}
			}
			if b.live.MissingUsers[login] {
				b.blocked("collaborator %s (id %d) on %s does not exist on GitHub, probably renamed or deleted", grant.Login, grant.ID, live.Name)
				ok = false
				continue
			}
			resolvedID := b.live.UserIDs[login]
			if resolvedID == 0 {
				b.blocked("repository %s: collaborator %s could not be verified against id %d: missing GitHub account id", live.Name, grant.Login, grant.ID)
				ok = false
				continue
			}
			if resolvedID != grant.ID {
				b.blocked("repository %s: collaborator %s now belongs to account id %d, expected %d", live.Name, grant.Login, resolvedID, grant.ID)
				ok = false
				continue
			}
		}
		if _, duplicate := grants[login]; duplicate {
			b.blocked("repository %s: conflicting collaborator aliases for renamed user %s", live.Name, login)
			ok = false
			continue
		}
		grants[login] = grant
	}
	for _, login := range slices.Sorted(maps.Keys(repo.RevokedCollaborators)) {
		if b.conflicted[login] {
			return false
		}
		target := b.user(login)
		if _, granted := grants[target]; granted || revoked[target] {
			b.blocked("repository %s: conflicting collaborator aliases for renamed user %s", live.Name, target)
			ok = false
			continue
		}
		revoked[target] = true
	}
	if !ok {
		return false
	}
	repo.Collaborators, repo.RevokedCollaborators = grants, revoked
	return true
}

func wasAndExpires(have, want string, expires config.Date) string {
	changed := have != "" && have != want
	if !changed && !expires.IsSet() {
		return ""
	}
	if changed && expires.IsSet() {
		return fmt.Sprintf(" (was %s, expires %s)", have, expires.String())
	}
	if changed {
		return was(have)
	}
	return fmt.Sprintf(" (expires %s)", expires.String())
}

func (b *builder) repoCollaborators(key string, live *github.Repo, head config.Repo, managed bool) {
	invited := map[string]github.RepoInvitation{}
	for _, invitation := range b.live.RepoInvitations[key] {
		if invitation.Login == "" {
			b.undeclared("email-only invitations", "invitation %d to %s, sent %s", invitation.ID, live.Name, invitation.CreatedAt.Format("2 Jan"))
			continue
		}
		invited[config.Key(invitation.Login)] = invitation
	}
	partial := b.head.RepoManagement(head) == config.Partial
	if managed && (len(b.users) > 0 || len(b.conflicted) > 0 || hasCollaboratorID(head.Collaborators)) && !b.resolveRepoCollaborators(live, invited, &head) {
		return
	}
	if managed {
		for login, want := range head.Collaborators {
			b.plan.recordCollabState(key, login, collabState{
				repoName:   live.Name,
				userLogin:  want.Login,
				userID:     want.ID,
				permission: want.Permission,
				expires:    want.Expires.String(),
			})
		}
		for login := range head.RevokedCollaborators {
			b.plan.recordCollabState(key, login, collabState{
				repoName:  live.Name,
				userLogin: login,
				revoked:   true,
			})
		}
	}
	activeGrant := func(login string) bool {
		want, ok := head.Collaborators[login]
		return ok && !want.ExpiredAt(b.now)
	}
	expiredDate := func(login string) string {
		if want, ok := head.Collaborators[login]; ok && want.ExpiredAt(b.now) {
			return want.Expires.String()
		}
		return ""
	}
	isRevoked := func(login string) bool {
		return head.RevokedCollaborators[login] || expiredDate(login) != ""
	}
	expiredSuffix := func(login string) string {
		if d := expiredDate(login); d != "" {
			return fmt.Sprintf(" (expired %s)", d)
		}
		return ""
	}
	for login, want := range head.Collaborators {
		if managed && want.Expires.IsSet() {
			b.plan.Scope.TemporaryGrants = append(b.plan.Scope.TemporaryGrants, TemporaryGrantScope{
				Repo:    key,
				User:    login,
				UserID:  want.ID,
				Expires: want.Expires.String(),
			})
		}
		if want.ExpiredAt(b.now) {
			continue
		}
		have, active := live.Direct[login]
		if active && have.Overall {
			continue
		}
		retained := ""
		if b.converted[login] {
			retained = b.convertedTeamAccess(login, key)
		}
		if active {
			current, changed := activePermChanged(have.Permission, retained, want.Permission)
			if !changed {
				continue
			}
			b.change(Change{
				Op:         SetCollaborator,
				User:       want.Login,
				UserID:     b.lookupUserID(login, key),
				Repo:       live.Name,
				Permission: want.Permission,
				Expires:    want.Expires.String(),
				Removal:    isPermissionDowngrade(current, want.Permission),
			}, "give collaborator %s %s on %s%s", want.Login, want.Permission, live.Name, wasAndExpires(current, want.Permission, want.Expires))
			continue
		}
		if invitation, waiting := invited[login]; waiting {
			if invitation.Permission != want.Permission {
				b.blocked("pending invitation for %s on %s has %s, but declared %s", want.Login, live.Name, invitation.Permission, want.Permission)
				continue
			}
			if !b.converted[login] || retained == "" || permCovers(want.Permission, retained) {
				suffix := ""
				if want.Expires.IsSet() {
					suffix = fmt.Sprintf(" (expires %s)", want.Expires.String())
				}
				b.plan.Waiting = append(b.plan.Waiting, fmt.Sprintf("%s has not accepted access to %s, sent %s%s", want.Login, live.Name, invitation.CreatedAt.Format("2 Jan"), suffix))
				b.plan.waiting = append(b.plan.waiting, waitingRecord{Kind: "repo", User: login, UserID: invitation.UserID, Repo: key, Permission: invitation.Permission, Expires: want.Expires.String()})
				continue
			}
		}
		if !b.converted[login] && b.live.MissingUsers[login] {
			b.blocked("collaborator %s on %s does not exist on GitHub, probably renamed or deleted", want.Login, live.Name)
			continue
		}
		b.change(Change{
			Op:         SetCollaborator,
			User:       want.Login,
			UserID:     b.lookupUserID(login, key),
			Repo:       live.Name,
			Permission: want.Permission,
			Expires:    want.Expires.String(),
			Removal:    retained != "" && isPermissionDowngrade(retained, want.Permission),
		}, "give collaborator %s %s on %s%s", want.Login, want.Permission, live.Name, wasAndExpires(retained, want.Permission, want.Expires))
	}
	for login, have := range live.Direct {
		wanted := activeGrant(login)
		revoked := isRevoked(login)
		if managed && have.Overall && (!partial || wanted || revoked) {
			b.blocked("repository %s: cannot verify direct access for %s (classic tokens require admin:org)", live.Name, have.Login)
			continue
		}
		if wanted || b.leaving[login] {
			continue
		}
		text := have.Permission
		if have.Overall {
			text = "at most " + have.Permission
		} else if b.converted[login] {
			if retained := b.convertedTeamAccess(login, key); retained != "" {
				text = maxPerm(have.Permission, retained)
			}
		}
		switch {
		case !managed:
			b.undeclared("direct access on undeclared repositories", "%s: %s has %s", live.Name, have.Login, text)
		case (partial || live.Archived) && !revoked:
			b.undeclared("direct access", "%s: %s has %s", live.Name, have.Login, text)
		case revoked || !b.hold(have.Login):
			b.change(Change{Op: RemoveCollaborator, User: have.Login, UserID: b.lookupUserID(login, key), Repo: live.Name, Expires: expiredDate(login), Removal: true}, "take direct access to %s from %s, who has %s%s", live.Name, have.Login, text, expiredSuffix(login))
		}
	}
	for login := range b.converted {
		if activeGrant(login) {
			continue
		}
		if _, alreadyDirect := live.Direct[login]; alreadyDirect {
			continue
		}
		retained := b.convertedTeamAccess(login, key)
		if retained == "" {
			continue
		}
		memberLogin := b.live.Members[login].Login
		revoked := isRevoked(login)
		switch {
		case !managed:
			b.undeclared("direct access on undeclared repositories", "%s: %s would retain %s after conversion", live.Name, memberLogin, retained)
		case partial && !revoked:
			b.undeclared("direct access", "%s: %s would retain %s after conversion", live.Name, memberLogin, retained)
		case revoked || !b.hold(memberLogin):
			b.change(Change{Op: RemoveCollaborator, User: memberLogin, UserID: b.live.Members[login].ID, Repo: live.Name, Expires: expiredDate(login), Removal: true}, "take direct access to %s from %s, retained from team access (%s)%s", live.Name, memberLogin, retained, expiredSuffix(login))
		}
	}
	for login, invitation := range invited {
		if activeGrant(login) {
			continue
		}
		revoked := isRevoked(login)
		switch {
		case !managed:
			b.undeclared("invitations to undeclared repositories", "%s: %s is invited with %s", live.Name, invitation.Login, invitation.Permission)
		case partial && !revoked:
			b.undeclared("repository invitations", "%s: %s is invited with %s", live.Name, invitation.Login, invitation.Permission)
		case revoked || !b.hold(invitation.Login):
			b.change(Change{Op: CancelRepoInvitation, User: invitation.Login, UserID: invitation.UserID, Repo: live.Name, InvitationID: invitation.ID, Expires: expiredDate(login), Removal: true}, "cancel the invitation for %s to %s%s", invitation.Login, live.Name, expiredSuffix(login))
		}
	}
}
