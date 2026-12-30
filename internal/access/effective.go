package access

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type AccessDirection string

const (
	AccessGain      AccessDirection = "gain"
	AccessUpgrade   AccessDirection = "upgrade"
	AccessDowngrade AccessDirection = "downgrade"
	AccessLoss      AccessDirection = "loss"
	AccessRetained  AccessDirection = "retained"
	AccessChange    AccessDirection = "change"
)

type AccessCertainty string

const (
	CertaintyDefinite  AccessCertainty = "definite"
	CertaintyKnownPath AccessCertainty = "known_path"
	CertaintyPending   AccessCertainty = "pending"
)

type AccessSource struct {
	Kind      string   `json:"kind"`
	Team      string   `json:"team,omitempty"`
	GrantTeam string   `json:"grant_team,omitempty"`
	Path      []string `json:"path,omitempty"`
	Label     string   `json:"label"`
}

type EffectiveAccessChange struct {
	User                  string          `json:"user"`
	Repo                  string          `json:"repo,omitempty"`
	RepoCount             int             `json:"repo_count,omitempty"`
	ExcludedRepos         []string        `json:"excluded_repos,omitempty"`
	Direction             AccessDirection `json:"direction"`
	Before                string          `json:"before,omitempty"`
	After                 string          `json:"after,omitempty"`
	Pending               bool            `json:"pending"`
	AdminExposure         bool            `json:"admin_exposure"`
	PossibleAdminExposure bool            `json:"possible_admin_exposure"`
	Certainty             AccessCertainty `json:"certainty"`
	BeforeSources         []AccessSource  `json:"before_sources"`
	AfterSources          []AccessSource  `json:"after_sources"`
	Uncertainties         []string        `json:"uncertainties"`
}

type EffectiveAccessSummary struct {
	People                   int `json:"people"`
	Repositories             int `json:"repositories"`
	Total                    int `json:"total"`
	Gains                    int `json:"gains"`
	Upgrades                 int `json:"upgrades"`
	Downgrades               int `json:"downgrades"`
	Losses                   int `json:"losses"`
	Retained                 int `json:"retained"`
	Changes                  int `json:"changes"`
	Pending                  int `json:"pending"`
	AdminExposures           int `json:"admin_exposures"`
	DefiniteAdminEscalations int `json:"definite_admin_escalations"`
	KnownAdminPaths          int `json:"known_admin_paths"`
	PendingAdminPaths        int `json:"pending_admin_paths"`
	PossibleAdminPaths       int `json:"possible_admin_paths"`
}

type EffectiveAccess struct {
	Summary EffectiveAccessSummary  `json:"summary"`
	Changes []EffectiveAccessChange `json:"changes"`
	Notes   []string                `json:"notes"`
}

const maxExpandedBaselineRows = 250

func projectEffectiveAccess(live *github.Live, changes []Change) EffectiveAccess {
	if live == nil || len(changes) == 0 {
		return EffectiveAccess{}
	}

	before := newAccessState(live)
	after := before.clone()

	candidates := map[userRepoKey]bool{}
	touched := map[userRepoKey]bool{}
	mark := func(userKey, repoKey string, touch bool) {
		k := userRepoKey{userKey, repoKey}
		candidates[k] = true
		if touch {
			touched[k] = true
		}
	}
	markMany := func(users []string, repos map[string]bool, touch bool) {
		for rk := range repos {
			for _, uk := range users {
				mark(uk, rk, touch)
			}
		}
	}

	var pendingInvites, pendingCollabs []Change
	baselineLosses := map[string]bool{}
	orgRoleSet := map[string]bool{}
	var pendingRename map[string]string
	for _, c := range changes {
		if c.Op == UpdateTeam && c.FromTeam != "" {
			if pendingRename == nil {
				pendingRename = map[string]string{}
			}
			pendingRename[c.Team] = c.FromTeam
		}
	}
	resolveTeam := func(slug string) string {
		if liveSlug, ok := pendingRename[slug]; ok {
			return liveSlug
		}
		return slug
	}

	for _, c := range changes {
		switch c.Op {
		case CreateTeam:
			after.teams[c.Team] = &simTeam{parent: resolveTeam(c.Settings.Parent)}

		case UpdateTeam:
			slug := resolveTeam(c.Team)
			team := after.teams[slug]
			if team == nil {
				continue
			}
			if c.FromTeam != "" {
				delete(after.teams, slug)
				after.teams[c.Team] = team
				for mk := range team.members {
					delete(after.userTeams[mk], slug)
					if after.userTeams[mk] == nil {
						after.userTeams[mk] = map[string]bool{}
					}
					after.userTeams[mk][c.Team] = true
				}
				for _, other := range after.teams {
					if other.parent == slug {
						other.parent = c.Team
					}
				}
				delete(pendingRename, c.Team)
				slug = c.Team
			}
			wantParent := resolveTeam(c.Settings.Parent)
			if team.parent == wantParent {
				continue
			}
			members := after.subtreeMembers(slug)
			if team.parent != "" {
				markMany(members, after.teamAllRepos(team.parent), true)
			}
			team.parent = wantParent
			if team.parent != "" {
				markMany(members, after.teamAllRepos(team.parent), false)
			}

		case DeleteTeam:
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			markMany(after.subtreeMembers(c.Team), after.teamAllRepos(c.Team), true)
			for mk := range team.members {
				delete(after.userTeams[mk], c.Team)
			}
			delete(after.teams, c.Team)
			for _, other := range after.teams {
				if other.parent == c.Team {
					other.parent = ""
				}
			}

		case RemoveMember:
			uk := config.Key(c.User)
			member, active := after.members[uk]
			if !active {
				continue
			}
			if member.Admin {
				for rk := range after.repos {
					mark(uk, rk, true)
				}
			} else {
				for rk := range after.userExplicitRepos(uk) {
					mark(uk, rk, true)
				}
				if after.basePerm != "" {
					baselineLosses[uk] = true
				}
			}
			delete(after.members, uk)
			after.dropUserTeams(uk)
			delete(after.direct, uk)

		case ConvertMember:
			uk := config.Key(c.User)
			member, active := after.members[uk]
			if !active {
				continue
			}
			after.recordLogin(uk, member.Login)
			if member.Admin {
				for rk := range after.repos {
					mark(uk, rk, true)
				}
			} else if after.basePerm != "" {
				baselineLosses[uk] = true
			}
			for rk := range after.userExplicitRepos(uk) {
				mark(uk, rk, true)
				teamPerm := after.bestTeamPerm(uk, rk)
				if teamPerm == "" {
					continue
				}
				existing, hasDirect := after.direct[uk][rk]
				if !hasDirect || (existing.overall && permCovers(teamPerm, existing.perm)) || (!existing.overall && permOutranks(teamPerm, existing.perm)) {
					after.setDirect(uk, rk, simDirect{perm: teamPerm, retained: true})
				}
			}
			delete(after.members, uk)
			after.dropUserTeams(uk)

		case SetMemberRole:
			uk := config.Key(c.User)
			m, ok := after.members[uk]
			if !ok {
				continue
			}
			wantAdmin := c.Permission == "admin"
			if m.Admin != wantAdmin {
				for rk := range after.repos {
					mark(uk, rk, m.Admin && !wantAdmin)
				}
				m.Admin = wantAdmin
				after.members[uk] = m
			}

		case Invite:
			after.recordLogin(config.Key(c.User), c.User)
			pendingInvites = append(pendingInvites, c)

		case SetTeamMember:
			slug := resolveTeam(c.Team)
			team := after.teams[slug]
			if team == nil {
				continue
			}
			uk := config.Key(c.User)
			after.recordLogin(uk, c.User)
			if team.members[uk] {
				continue
			}
			after.addTeamMember(slug, uk)
			for rk := range after.teamAllRepos(slug) {
				mark(uk, rk, false)
			}

		case RemoveTeamMember:
			slug := resolveTeam(c.Team)
			team := after.teams[slug]
			if team == nil {
				continue
			}
			uk := config.Key(c.User)
			for rk := range after.teamAllRepos(slug) {
				mark(uk, rk, true)
			}
			delete(team.members, uk)
			delete(after.userTeams[uk], slug)

		case SetTeamRepo:
			slug := resolveTeam(c.Team)
			team := after.teams[slug]
			if team == nil {
				continue
			}
			rk := config.Key(c.Repo)
			after.ensureRepo(rk, c.Repo)
			oldPerm := team.direct[rk]
			downgrade := oldPerm != "" && isPermissionDowngrade(oldPerm, c.Permission)
			for _, mk := range after.subtreeMembers(slug) {
				mark(mk, rk, downgrade)
			}
			if team.direct == nil {
				team.direct = map[string]string{}
			}
			team.direct[rk] = c.Permission
			delete(team.masked, rk)

		case RemoveTeamRepo:
			slug := resolveTeam(c.Team)
			team := after.teams[slug]
			if team == nil {
				continue
			}
			rk := config.Key(c.Repo)
			for _, mk := range after.subtreeMembers(slug) {
				mark(mk, rk, true)
			}
			delete(team.direct, rk)
			delete(team.masked, rk)

		case SetCollaborator:
			rk := config.Key(c.Repo)
			uk := config.Key(c.User)
			after.ensureRepo(rk, c.Repo)
			after.recordLogin(uk, c.User)
			_, isMember := after.members[uk]
			existing, hasDirect := after.direct[uk][rk]
			if isMember || hasDirect {
				mark(uk, rk, hasDirect && isPermissionDowngrade(existing.perm, c.Permission))
				after.setDirect(uk, rk, simDirect{perm: c.Permission})
			} else {
				pendingCollabs = append(pendingCollabs, c)
			}

		case RemoveCollaborator:
			rk := config.Key(c.Repo)
			uk := config.Key(c.User)
			mark(uk, rk, true)
			delete(after.direct[uk], rk)

		case AddTeamRole, RemoveTeamRole, AddUserRole, RemoveUserRole:
			if c.Permission != "" {
				orgRoleSet[c.Permission] = true
			}
		}
	}

	var results []EffectiveAccessChange
	var explicitLossRepos map[string]map[string]bool
	if len(baselineLosses) > 0 && len(candidates) > 0 {
		explicitLossRepos = map[string]map[string]bool{}
	}
	for pair := range candidates {
		login := firstNonEmpty(after.logins[pair.user], before.logins[pair.user], pair.user)
		repo := firstNonEmpty(after.repos[pair.repo], before.repos[pair.repo], pair.repo)
		_, memberBefore := before.members[pair.user]
		_, memberAfter := after.members[pair.user]
		bEval := before.evaluate(pair.user, pair.repo, false)
		aEval := after.evaluate(pair.user, pair.repo, true)
		if ch, ok := compareEffective(login, repo, bEval, aEval, memberBefore, memberAfter, touched[pair], before.basePermKnown); ok {
			results = append(results, ch)
		}
		if baselineLosses[pair.user] {
			if _, inBase := before.repos[pair.repo]; inBase {
				if explicitLossRepos[pair.user] == nil {
					explicitLossRepos[pair.user] = map[string]bool{}
				}
				explicitLossRepos[pair.user][pair.repo] = true
			}
		}
	}

	hasPendingNonAdminInvite := false
	baselineInvites := map[string]bool{}
	var explicitInviteRepos map[string]map[string]bool
	if len(pendingInvites) > 0 || len(pendingCollabs) > 0 {
		pendingByPair := map[userRepoKey][]routeGrant{}
		pendingOrgMember := map[string]bool{}
		for _, inv := range pendingInvites {
			uk := config.Key(inv.User)
			pendingOrgMember[uk] = true
			if inv.Permission == "admin" {
				for rk := range after.repos {
					k := userRepoKey{uk, rk}
					pendingByPair[k] = append(pendingByPair[k], routeGrant{
						perm:   "admin",
						source: AccessSource{Kind: "org_owner", Label: "org owner"},
					})
					if after.basePerm == "admin" {
						pendingByPair[k] = append(pendingByPair[k], routeGrant{
							perm:   "admin",
							source: orgBaseSource(),
						})
					}
				}
			} else {
				hasPendingNonAdminInvite = true
				if after.basePerm != "" {
					baselineInvites[uk] = true
				}
			}
			for _, slug := range inv.Teams {
				if after.teams[slug] == nil {
					continue
				}
				for rk := range after.teamAllRepos(slug) {
					k := userRepoKey{uk, rk}
					pendingByPair[k] = append(pendingByPair[k], after.teamRoutes(slug, rk, true)...)
				}
			}
		}
		for _, col := range pendingCollabs {
			k := userRepoKey{config.Key(col.User), config.Key(col.Repo)}
			pendingByPair[k] = append(pendingByPair[k], routeGrant{
				perm:   col.Permission,
				source: AccessSource{Kind: "direct", Label: "direct"},
			})
		}
		for uk := range baselineInvites {
			for rk, d := range after.direct[uk] {
				if d.perm != "" {
					k := userRepoKey{uk, rk}
					if _, exists := pendingByPair[k]; !exists {
						pendingByPair[k] = nil
					}
				}
			}
		}
		if len(baselineInvites) > 0 && len(pendingByPair) > 0 {
			explicitInviteRepos = map[string]map[string]bool{}
		}
		for pair, routes := range pendingByPair {
			login := firstNonEmpty(after.logins[pair.user], before.logins[pair.user], pair.user)
			repo := firstNonEmpty(after.repos[pair.repo], before.repos[pair.repo], pair.repo)
			_, memberBefore := before.members[pair.user]
			if baselineInvites[pair.user] {
				routes = append(routes, routeGrant{perm: after.basePerm, source: orgBaseSource()})
			}
			activeRoutes := after.routes(pair.user, pair.repo, true)
			activeAfter := combineRoutes(activeRoutes, true)
			ifAccepted := combineRoutes(append(slices.Clone(activeRoutes), routes...), true)
			if ch, ok := comparePending(login, repo, activeAfter, ifAccepted, memberBefore, before.basePermKnown, pendingOrgMember[pair.user]); ok {
				results = append(results, ch)
			}
			if baselineInvites[pair.user] {
				if _, inBase := after.repos[pair.repo]; inBase {
					if explicitInviteRepos[pair.user] == nil {
						explicitInviteRepos[pair.user] = map[string]bool{}
					}
					explicitInviteRepos[pair.user][pair.repo] = true
				}
			}
		}
	}

	compactedBaseline := false
	if len(baselineLosses) > 0 || len(baselineInvites) > 0 {
		totalBaselineRows := 0
		for uk := range baselineLosses {
			totalBaselineRows += len(before.repos) - len(explicitLossRepos[uk])
		}
		for uk := range baselineInvites {
			totalBaselineRows += len(after.repos) - len(explicitInviteRepos[uk])
		}
		compactedBaseline = totalBaselineRows > maxExpandedBaselineRows
		lossSources := []AccessSource{orgBaseSource()}
		lossUnc := []string{"repo_visibility"}
		inviteSources := []AccessSource{orgBaseSource()}
		inviteUnc := []string{"pending_invitation"}
		if after.basePerm == "pull" {
			inviteUnc = []string{"pending_invitation", "repo_visibility"}
		}
		if compactedBaseline {
			results = slices.Grow(results, len(baselineLosses)+len(baselineInvites))
			for uk := range baselineLosses {
				remaining := len(before.repos) - len(explicitLossRepos[uk])
				if remaining <= 0 {
					continue
				}
				login := firstNonEmpty(after.logins[uk], before.logins[uk], uk)
				results = append(results, EffectiveAccessChange{
					User:          login,
					RepoCount:     remaining,
					ExcludedRepos: sortedExcludedRepos(explicitLossRepos[uk], before.repos),
					Direction:     AccessLoss,
					Before:        before.basePerm,
					Certainty:     CertaintyKnownPath,
					BeforeSources: lossSources,
					Uncertainties: lossUnc,
				})
			}
			for uk := range baselineInvites {
				remaining := len(after.repos) - len(explicitInviteRepos[uk])
				if remaining <= 0 {
					continue
				}
				login := firstNonEmpty(after.logins[uk], before.logins[uk], uk)
				results = append(results, EffectiveAccessChange{
					User:          login,
					RepoCount:     remaining,
					ExcludedRepos: sortedExcludedRepos(explicitInviteRepos[uk], after.repos),
					Direction:     AccessGain,
					After:         after.basePerm,
					Pending:       true,
					AdminExposure: after.basePerm == "admin",
					Certainty:     CertaintyPending,
					AfterSources:  inviteSources,
					Uncertainties: inviteUnc,
				})
			}
		} else if totalBaselineRows > 0 {
			results = slices.Grow(results, totalBaselineRows)
			for uk := range baselineLosses {
				login := firstNonEmpty(after.logins[uk], before.logins[uk], uk)
				excl := explicitLossRepos[uk]
				for rk, repoName := range before.repos {
					if excl[rk] {
						continue
					}
					results = append(results, EffectiveAccessChange{
						User:          login,
						Repo:          repoName,
						Direction:     AccessLoss,
						Before:        before.basePerm,
						Certainty:     CertaintyKnownPath,
						BeforeSources: lossSources,
						Uncertainties: lossUnc,
					})
				}
			}
			for uk := range baselineInvites {
				login := firstNonEmpty(after.logins[uk], before.logins[uk], uk)
				excl := explicitInviteRepos[uk]
				for rk, repoName := range after.repos {
					if excl[rk] {
						continue
					}
					results = append(results, EffectiveAccessChange{
						User:          login,
						Repo:          repoName,
						Direction:     AccessGain,
						After:         after.basePerm,
						Pending:       true,
						AdminExposure: after.basePerm == "admin",
						Certainty:     CertaintyPending,
						AfterSources:  inviteSources,
						Uncertainties: inviteUnc,
					})
				}
			}
		}
	}

	sortEffectiveChanges(results)
	return EffectiveAccess{
		Summary: summarizeEffectiveAccess(results),
		Changes: results,
		Notes:   buildEffectiveNotes(results, slices.Sorted(maps.Keys(orgRoleSet)), before.basePermKnown, hasPendingNonAdminInvite, compactedBaseline),
	}
}

func sortedExcludedRepos(excl map[string]bool, repos map[string]string) []string {
	if len(excl) == 0 {
		return nil
	}
	out := make([]string, 0, len(excl))
	for rk := range excl {
		out = append(out, firstNonEmpty(repos[rk], rk))
	}
	slices.SortFunc(out, func(a, b string) int {
		return cmp.Or(strings.Compare(config.Key(a), config.Key(b)), strings.Compare(a, b))
	})
	return out
}
