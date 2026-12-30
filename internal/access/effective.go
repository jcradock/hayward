package access

import (
	"maps"
	"slices"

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
	Repo                  string          `json:"repo"`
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
			for rk := range after.userRepos(uk, member.Admin) {
				mark(uk, rk, true)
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
			for rk := range after.userRepos(uk, member.Admin) {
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
	for pair := range candidates {
		login := firstNonEmpty(after.logins[pair.user], before.logins[pair.user], pair.user)
		repo := firstNonEmpty(after.repos[pair.repo], before.repos[pair.repo], pair.repo)
		_, memberBefore := before.members[pair.user]
		_, memberAfter := after.members[pair.user]
		bEval := before.evaluate(pair.user, pair.repo, false)
		aEval := after.evaluate(pair.user, pair.repo, true)
		if ch, ok := compareEffective(login, repo, bEval, aEval, memberBefore, memberAfter, touched[pair]); ok {
			results = append(results, ch)
		}
	}

	if len(pendingInvites) > 0 || len(pendingCollabs) > 0 {
		pendingByPair := map[userRepoKey][]routeGrant{}
		for _, inv := range pendingInvites {
			uk := config.Key(inv.User)
			if inv.Permission == "admin" {
				for rk := range after.repos {
					k := userRepoKey{uk, rk}
					pendingByPair[k] = append(pendingByPair[k], routeGrant{
						perm:   "admin",
						source: AccessSource{Kind: "org_owner", Label: "org owner"},
					})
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
		for pair, routes := range pendingByPair {
			login := firstNonEmpty(after.logins[pair.user], before.logins[pair.user], pair.user)
			repo := firstNonEmpty(after.repos[pair.repo], before.repos[pair.repo], pair.repo)
			_, memberBefore := before.members[pair.user]
			activeRoutes := after.routes(pair.user, pair.repo, true)
			activeAfter := combineRoutes(activeRoutes, true)
			ifAccepted := combineRoutes(append(slices.Clone(activeRoutes), routes...), true)
			if ch, ok := comparePending(login, repo, activeAfter, ifAccepted, memberBefore); ok {
				results = append(results, ch)
			}
		}
	}

	sortEffectiveChanges(results)
	return EffectiveAccess{
		Summary: summarizeEffectiveAccess(results),
		Changes: results,
		Notes:   buildEffectiveNotes(results, slices.Sorted(maps.Keys(orgRoleSet))),
	}
}
