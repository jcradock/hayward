package access

import (
	"cmp"
	"fmt"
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

type simDirect struct {
	perm     string
	overall  bool
	retained bool
}

type simTeam struct {
	parent  string
	members map[string]bool
	direct  map[string]string
	masked  map[string]string
}

type accessState struct {
	members   map[string]github.Member
	teams     map[string]*simTeam
	userTeams map[string]map[string]bool
	repos     map[string]string
	direct    map[string]map[string]simDirect
	logins    map[string]string
}

type userRepoKey struct{ user, repo string }

type routeGrant struct {
	perm    string
	source  AccessSource
	overall bool
	masked  bool
}

type evaluatedAccess struct {
	perm           string
	sources        []AccessSource
	hasCustom      bool
	hasOverall     bool
	hasMasked      bool
	uncertainBound string
	incomparable   bool
	uncertainAfter bool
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

	for _, c := range changes {
		switch c.Op {
		case CreateTeam:
			after.teams[c.Team] = &simTeam{parent: c.Settings.Parent}

		case UpdateTeam:
			team := after.teams[c.Team]
			if team == nil || team.parent == c.Settings.Parent {
				continue
			}
			members := after.subtreeMembers(c.Team)
			if team.parent != "" {
				markMany(members, after.teamAllRepos(team.parent), true)
			}
			team.parent = c.Settings.Parent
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
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			uk := config.Key(c.User)
			after.recordLogin(uk, c.User)
			if team.members[uk] {
				continue
			}
			after.addTeamMember(c.Team, uk)
			for rk := range after.teamAllRepos(c.Team) {
				mark(uk, rk, false)
			}

		case RemoveTeamMember:
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			uk := config.Key(c.User)
			for rk := range after.teamAllRepos(c.Team) {
				mark(uk, rk, true)
			}
			delete(team.members, uk)
			delete(after.userTeams[uk], c.Team)

		case SetTeamRepo:
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			rk := config.Key(c.Repo)
			after.ensureRepo(rk, c.Repo)
			oldPerm := team.direct[rk]
			downgrade := oldPerm != "" && isPermissionDowngrade(oldPerm, c.Permission)
			for _, mk := range after.subtreeMembers(c.Team) {
				mark(mk, rk, downgrade)
			}
			if team.direct == nil {
				team.direct = map[string]string{}
			}
			team.direct[rk] = c.Permission
			delete(team.masked, rk)

		case RemoveTeamRepo:
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			rk := config.Key(c.Repo)
			for _, mk := range after.subtreeMembers(c.Team) {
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

func newAccessState(live *github.Live) *accessState {
	s := &accessState{
		members:   make(map[string]github.Member, len(live.Members)),
		teams:     make(map[string]*simTeam, len(live.Teams)),
		userTeams: map[string]map[string]bool{},
		repos:     make(map[string]string, len(live.Repos)),
		direct:    map[string]map[string]simDirect{},
		logins:    make(map[string]string, len(live.Members)),
	}
	for k, m := range live.Members {
		key := config.Key(firstNonEmpty(m.Login, k))
		s.members[key] = m
		s.recordLogin(key, m.Login)
	}
	for k, r := range live.Repos {
		if r == nil {
			continue
		}
		rk := config.Key(k)
		s.repos[rk] = firstNonEmpty(r.Name, k)
		for uk, d := range r.Direct {
			login := firstNonEmpty(d.Login, uk)
			userKey := config.Key(login)
			s.setDirect(userKey, rk, simDirect{perm: d.Permission, overall: d.Overall})
			s.recordLogin(userKey, login)
		}
	}
	for slug, team := range live.Teams {
		if team == nil {
			continue
		}
		st := &simTeam{parent: team.Parent}
		s.teams[slug] = st
		for uk, tm := range team.Members {
			login := firstNonEmpty(tm.Login, uk)
			userKey := config.Key(login)
			s.addTeamMember(slug, userKey)
			s.recordLogin(userKey, login)
		}
		for rk, perm := range team.Repos {
			if perm == "" {
				continue
			}
			repoKey := config.Key(rk)
			s.ensureRepo(repoKey, rk)
			if team.Parent == "" {
				if st.direct == nil {
					st.direct = map[string]string{}
				}
				st.direct[repoKey] = perm
				continue
			}
			inh := liveInherited(live, slug, rk)
			if perm != inh {
				if st.direct == nil {
					st.direct = map[string]string{}
				}
				st.direct[repoKey] = perm
			} else if inh != "" {
				if st.masked == nil {
					st.masked = map[string]string{}
				}
				st.masked[repoKey] = inh
			}
		}
	}
	for slug, team := range live.Teams {
		if team == nil || team.Parent == "" {
			continue
		}
		st := s.teams[slug]
		seen := map[string]bool{slug: true}
		for cur := team.Parent; cur != "" && !seen[cur]; {
			seen[cur] = true
			anc := live.Teams[cur]
			if anc == nil {
				break
			}
			for rk, perm := range anc.Repos {
				if perm == "" {
					continue
				}
				repoKey := config.Key(rk)
				if st.direct[repoKey] == "" {
					if st.masked == nil {
						st.masked = map[string]string{}
					}
					st.masked[repoKey] = maxPerm(st.masked[repoKey], perm)
				}
			}
			cur = anc.Parent
		}
	}
	return s
}

func (s *accessState) clone() *accessState {
	c := &accessState{
		members:   maps.Clone(s.members),
		teams:     make(map[string]*simTeam, len(s.teams)),
		userTeams: make(map[string]map[string]bool, len(s.userTeams)),
		repos:     maps.Clone(s.repos),
		direct:    make(map[string]map[string]simDirect, len(s.direct)),
		logins:    maps.Clone(s.logins),
	}
	for slug, t := range s.teams {
		c.teams[slug] = &simTeam{
			parent:  t.parent,
			members: maps.Clone(t.members),
			direct:  maps.Clone(t.direct),
			masked:  maps.Clone(t.masked),
		}
	}
	for uk, ts := range s.userTeams {
		c.userTeams[uk] = maps.Clone(ts)
	}
	for uk, grants := range s.direct {
		c.direct[uk] = maps.Clone(grants)
	}
	return c
}

func (s *accessState) addTeamMember(slug, uk string) {
	t := s.teams[slug]
	if t.members == nil {
		t.members = map[string]bool{}
	}
	t.members[uk] = true
	if s.userTeams[uk] == nil {
		s.userTeams[uk] = map[string]bool{}
	}
	s.userTeams[uk][slug] = true
}

func (s *accessState) dropUserTeams(uk string) {
	for slug := range s.userTeams[uk] {
		if t := s.teams[slug]; t != nil {
			delete(t.members, uk)
		}
	}
	delete(s.userTeams, uk)
}

func (s *accessState) setDirect(uk, rk string, d simDirect) {
	if s.direct[uk] == nil {
		s.direct[uk] = map[string]simDirect{}
	}
	s.direct[uk][rk] = d
}

func (s *accessState) recordLogin(uk, login string) {
	if login != "" {
		s.logins[uk] = login
	} else if _, exists := s.logins[uk]; !exists {
		s.logins[uk] = uk
	}
}

func (s *accessState) ensureRepo(rk, name string) {
	if _, exists := s.repos[rk]; !exists {
		s.repos[rk] = firstNonEmpty(name, rk)
	}
}

func (s *accessState) teamAllRepos(slug string) map[string]bool {
	repos := map[string]bool{}
	seen := map[string]bool{}
	for cur := slug; cur != "" && !seen[cur]; {
		seen[cur] = true
		t := s.teams[cur]
		if t == nil {
			break
		}
		for rk, p := range t.direct {
			if p != "" {
				repos[rk] = true
			}
		}
		for rk, p := range t.masked {
			if p != "" {
				repos[rk] = true
			}
		}
		cur = t.parent
	}
	return repos
}

func (s *accessState) userRepos(uk string, isAdmin bool) map[string]bool {
	repos := map[string]bool{}
	if isAdmin {
		for rk := range s.repos {
			repos[rk] = true
		}
		return repos
	}
	for rk, d := range s.direct[uk] {
		if d.perm != "" {
			repos[rk] = true
		}
	}
	for slug := range s.userTeams[uk] {
		for rk := range s.teamAllRepos(slug) {
			repos[rk] = true
		}
	}
	return repos
}

func (s *accessState) subtreeMembers(rootSlug string) []string {
	children := map[string][]string{}
	for slug, t := range s.teams {
		if t.parent != "" {
			children[t.parent] = append(children[t.parent], slug)
		}
	}
	members := map[string]bool{}
	seen := map[string]bool{rootSlug: true}
	for queue := []string{rootSlug}; len(queue) > 0; queue = queue[1:] {
		if t := s.teams[queue[0]]; t != nil {
			for uk := range t.members {
				members[uk] = true
			}
		}
		for _, ch := range children[queue[0]] {
			if !seen[ch] {
				seen[ch] = true
				queue = append(queue, ch)
			}
		}
	}
	out := make([]string, 0, len(members))
	for uk := range members {
		out = append(out, uk)
	}
	return out
}

func (s *accessState) teamRoutes(slug, rk string, includeMasked bool) []routeGrant {
	t := s.teams[slug]
	if t == nil {
		return nil
	}
	var routes []routeGrant
	if p := t.direct[rk]; p != "" {
		routes = append(routes, routeGrant{perm: p, source: AccessSource{Kind: "team", Team: slug, Label: "team:" + slug}})
	} else if includeMasked && t.masked[rk] != "" {
		b := t.masked[rk]
		routes = append(routes, routeGrant{perm: b, source: AccessSource{Kind: "masked_team", Team: slug, Label: fmt.Sprintf("team:%s (at most %s)", slug, b)}, masked: true})
	}
	path := []string{slug}
	seen := map[string]bool{slug: true}
	for cur := t.parent; cur != "" && !seen[cur]; {
		seen[cur] = true
		anc := s.teams[cur]
		if anc == nil {
			break
		}
		path = append(path, cur)
		if p := anc.direct[rk]; p != "" {
			routes = append(routes, routeGrant{perm: p, source: teamChainSource("inherited_team", slug, cur, path, "")})
		} else if includeMasked && anc.masked[rk] != "" {
			b := anc.masked[rk]
			routes = append(routes, routeGrant{perm: b, source: teamChainSource("masked_team", slug, cur, path, b), masked: true})
		}
		cur = anc.parent
	}
	return routes
}

func teamChainSource(kind, team, grantTeam string, path []string, maskedBound string) AccessSource {
	p := slices.Clone(path)
	var label string
	if maskedBound == "" {
		label = fmt.Sprintf("team:%s (inherited from %s)", team, grantTeam)
		if len(p) > 2 {
			label = fmt.Sprintf("team:%s (inherited from %s via %s)", team, grantTeam, strings.Join(p[1:len(p)-1], ", "))
		}
	} else {
		label = fmt.Sprintf("team:%s (via %s, at most %s)", team, grantTeam, maskedBound)
		if len(p) > 2 {
			label = fmt.Sprintf("team:%s (via %s through %s, at most %s)", team, grantTeam, strings.Join(p[1:len(p)-1], ", "), maskedBound)
		}
	}
	return AccessSource{Kind: kind, Team: team, GrantTeam: grantTeam, Path: p, Label: label}
}

func (s *accessState) bestTeamPerm(uk, rk string) string {
	var routes []routeGrant
	for slug := range s.userTeams[uk] {
		routes = append(routes, s.teamRoutes(slug, rk, false)...)
	}
	return combineRoutes(routes, false).perm
}

func (s *accessState) routes(uk, rk string, postPlan bool) []routeGrant {
	var routes []routeGrant
	if m, ok := s.members[uk]; ok && m.Admin {
		routes = append(routes, routeGrant{perm: "admin", source: AccessSource{Kind: "org_owner", Label: "org owner"}})
	}
	if d, ok := s.direct[uk][rk]; ok && d.perm != "" {
		src := AccessSource{Kind: "direct", Label: "direct"}
		if d.overall {
			src = AccessSource{Kind: "direct_overall", Label: "direct (at most " + d.perm + ")"}
		} else if d.retained {
			src = AccessSource{Kind: "direct_retained", Label: "direct (retained on conversion)"}
		}
		routes = append(routes, routeGrant{perm: d.perm, source: src, overall: d.overall})
	}
	for slug := range s.userTeams[uk] {
		routes = append(routes, s.teamRoutes(slug, rk, postPlan)...)
	}
	return routes
}

func (s *accessState) evaluate(uk, rk string, postPlan bool) evaluatedAccess {
	return combineRoutes(s.routes(uk, rk, postPlan), postPlan)
}

func combineRoutes(routes []routeGrant, postPlan bool) evaluatedAccess {
	if len(routes) == 0 {
		return evaluatedAccess{}
	}
	var definite, overall, masked []routeGrant
	for _, r := range routes {
		switch {
		case r.overall:
			overall = append(overall, r)
		case r.masked:
			masked = append(masked, r)
		default:
			definite = append(definite, r)
		}
	}
	if postPlan && (len(overall) > 0 || len(masked) > 0) {
		defEval := combineConcrete(definite)
		var uncertain []routeGrant
		hasOverall, hasMasked := false, false
		for _, r := range overall {
			if defEval.perm == "" || !permCovers(defEval.perm, r.perm) {
				uncertain = append(uncertain, r)
				hasOverall = true
			}
		}
		for _, r := range masked {
			if defEval.perm == "" || !permCovers(defEval.perm, r.perm) {
				uncertain = append(uncertain, r)
				hasMasked = true
			}
		}
		if len(uncertain) == 0 {
			defEval.hasOverall = len(overall) > 0
			return defEval
		}
		uncEval := combineConcrete(uncertain)
		return evaluatedAccess{
			perm:           defEval.perm,
			sources:        dedupeSortSources(append(slices.Clone(defEval.sources), uncEval.sources...)),
			hasCustom:      defEval.hasCustom || uncEval.hasCustom,
			hasOverall:     hasOverall,
			hasMasked:      hasMasked,
			uncertainBound: uncEval.perm,
			uncertainAfter: true,
		}
	}
	res := combineConcrete(routes)
	if len(overall) > 0 {
		res.hasOverall = true
		res.uncertainBound = combineConcrete(overall).perm
	}
	return res
}

func combineConcrete(routes []routeGrant) evaluatedAccess {
	if len(routes) == 0 {
		return evaluatedAccess{}
	}
	hasCustom, hasAdmin, allSame := false, false, true
	firstPerm := routes[0].perm
	for _, r := range routes {
		allSame = allSame && r.perm == firstPerm
		hasCustom = hasCustom || config.Rank(r.perm) < 0
		hasAdmin = hasAdmin || r.perm == "admin"
	}
	pickPerm := func(target string, custom bool) evaluatedAccess {
		var sources []AccessSource
		for _, r := range routes {
			if r.perm == target {
				sources = append(sources, r.source)
			}
		}
		return evaluatedAccess{perm: target, sources: dedupeSortSources(sources), hasCustom: custom}
	}
	if !hasCustom {
		bestPerm := ""
		for _, r := range routes {
			bestPerm = maxPerm(bestPerm, r.perm)
		}
		return pickPerm(bestPerm, false)
	}
	if allSame {
		return pickPerm(firstPerm, true)
	}
	if hasAdmin {
		return pickPerm("admin", true)
	}
	perms := map[string]bool{}
	sources := make([]AccessSource, len(routes))
	for i, r := range routes {
		perms[r.perm] = true
		sources[i] = r.source
	}
	return evaluatedAccess{
		perm:         strings.Join(slices.Sorted(maps.Keys(perms)), "+"),
		sources:      dedupeSortSources(sources),
		hasCustom:    true,
		incomparable: true,
	}
}

func dedupeSortSources(sources []AccessSource) []AccessSource {
	if len(sources) == 0 {
		return nil
	}
	kindOrder := map[string]int{
		"org_owner": 0, "direct": 1, "direct_retained": 2, "direct_overall": 3,
		"team": 4, "inherited_team": 5, "masked_team": 6,
	}
	slices.SortFunc(sources, func(a, b AccessSource) int {
		return cmp.Or(cmp.Compare(kindOrder[a.Kind], kindOrder[b.Kind]), strings.Compare(a.Label, b.Label))
	})
	out := sources[:0]
	for _, s := range sources {
		if len(out) > 0 && out[len(out)-1].Label == s.Label && out[len(out)-1].Kind == s.Kind {
			continue
		}
		out = append(out, s)
	}
	return slices.Clone(out)
}

func permOutranks(a, b string) bool {
	if b == "" {
		return a != ""
	}
	ra, rb := config.Rank(a), config.Rank(b)
	return ra >= 0 && rb >= 0 && ra > rb
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func directionBetween(before, after evaluatedAccess) AccessDirection {
	switch {
	case before.perm == "":
		return AccessGain
	case after.perm == "":
		return AccessLoss
	case before.incomparable || after.incomparable || config.Rank(before.perm) < 0 || config.Rank(after.perm) < 0:
		return AccessChange
	case config.Rank(after.perm) > config.Rank(before.perm):
		return AccessUpgrade
	default:
		return AccessDowngrade
	}
}

func compareEffective(login, repo string, before, after evaluatedAccess, memberBefore, memberAfter, touched bool) (EffectiveAccessChange, bool) {
	if after.uncertainAfter {
		if !touched && before.perm == after.uncertainBound {
			return EffectiveAccessChange{}, false
		}
		return EffectiveAccessChange{
			User: login, Repo: repo, Direction: AccessChange,
			Before: before.perm, After: after.perm,
			AdminExposure:         after.perm == "admin" && before.perm != "admin",
			PossibleAdminExposure: after.perm != "admin" && before.perm != "admin" && after.uncertainBound == "admin",
			Certainty:             CertaintyKnownPath,
			BeforeSources:         before.sources, AfterSources: after.sources,
			Uncertainties: collectUncertainties(AccessChange, before, after, memberBefore, memberAfter),
		}, true
	}
	if before.perm == "" && after.perm == "" {
		return EffectiveAccessChange{}, false
	}
	if before.perm == after.perm {
		if !touched {
			return EffectiveAccessChange{}, false
		}
		unc := collectUncertainties(AccessRetained, before, after, memberBefore, memberAfter)
		certainty := CertaintyDefinite
		if len(unc) > 0 {
			certainty = CertaintyKnownPath
		}
		return EffectiveAccessChange{
			User: login, Repo: repo, Direction: AccessRetained,
			Before: before.perm, After: after.perm, Certainty: certainty,
			BeforeSources: before.sources, AfterSources: after.sources, Uncertainties: unc,
		}, true
	}
	dir := directionBetween(before, after)
	unc := collectUncertainties(dir, before, after, memberBefore, memberAfter)
	certainty := CertaintyDefinite
	if dir == AccessChange || len(unc) > 0 {
		certainty = CertaintyKnownPath
	}
	return EffectiveAccessChange{
		User: login, Repo: repo, Direction: dir,
		Before: before.perm, After: after.perm,
		AdminExposure: after.perm == "admin" && before.perm != "admin",
		Certainty:     certainty,
		BeforeSources: before.sources, AfterSources: after.sources, Uncertainties: unc,
	}, true
}

func comparePending(login, repo string, activeAfter, ifAccepted evaluatedAccess, memberBefore bool) (EffectiveAccessChange, bool) {
	if ifAccepted.uncertainAfter {
		if activeAfter.perm != "" && permCovers(activeAfter.perm, ifAccepted.uncertainBound) {
			return EffectiveAccessChange{}, false
		}
		if activeAfter.uncertainAfter && activeAfter.perm == ifAccepted.perm && activeAfter.uncertainBound == ifAccepted.uncertainBound && len(activeAfter.sources) == len(ifAccepted.sources) {
			return EffectiveAccessChange{}, false
		}
		unc := collectUncertainties(AccessChange, activeAfter, ifAccepted, memberBefore, false)
		unc = append(unc, "pending_invitation")
		slices.Sort(unc)
		return EffectiveAccessChange{
			User: login, Repo: repo, Direction: AccessChange,
			Before: activeAfter.perm, After: ifAccepted.perm, Pending: true,
			AdminExposure:         ifAccepted.perm == "admin" && activeAfter.perm != "admin",
			PossibleAdminExposure: ifAccepted.perm != "admin" && activeAfter.perm != "admin" && activeAfter.uncertainBound != "admin" && ifAccepted.uncertainBound == "admin",
			Certainty:             CertaintyPending,
			BeforeSources:         activeAfter.sources, AfterSources: ifAccepted.sources, Uncertainties: unc,
		}, true
	}
	if ifAccepted.perm == "" || (activeAfter.perm != "" && permCovers(activeAfter.perm, ifAccepted.perm)) {
		return EffectiveAccessChange{}, false
	}
	dir := directionBetween(activeAfter, ifAccepted)
	if dir == AccessDowngrade || dir == AccessLoss {
		return EffectiveAccessChange{}, false
	}
	unc := collectUncertainties(dir, activeAfter, ifAccepted, memberBefore, false)
	unc = append(unc, "pending_invitation")
	slices.Sort(unc)
	return EffectiveAccessChange{
		User: login, Repo: repo, Direction: dir,
		Before: activeAfter.perm, After: ifAccepted.perm, Pending: true,
		AdminExposure: ifAccepted.perm == "admin" && activeAfter.perm != "admin",
		Certainty:     CertaintyPending,
		BeforeSources: activeAfter.sources, AfterSources: ifAccepted.sources, Uncertainties: unc,
	}, true
}

func collectUncertainties(dir AccessDirection, before, after evaluatedAccess, memberBefore, memberAfter bool) []string {
	unc := map[string]bool{}
	switch dir {
	case AccessGain, AccessUpgrade:
		if memberBefore {
			unc["org_base_permission"] = true
			unc["org_roles"] = true
		}
		if before.perm == "" && after.perm == "pull" {
			unc["repo_visibility"] = true
		}
	case AccessDowngrade, AccessLoss:
		if memberAfter {
			unc["org_base_permission"] = true
			unc["org_roles"] = true
		}
		if after.perm == "" {
			unc["repo_visibility"] = true
		}
	case AccessChange:
		if memberBefore || memberAfter {
			unc["org_base_permission"] = true
			unc["org_roles"] = true
		}
		if after.perm == "" && (before.perm != "" || after.uncertainBound == "pull") {
			unc["repo_visibility"] = true
		}
	}
	if before.hasOverall || after.hasOverall {
		unc["ambiguous_direct_access"] = true
	}
	if after.hasMasked {
		unc["masked_team_grant"] = true
	}
	if before.hasCustom || after.hasCustom || (before.perm != "" && config.Rank(before.perm) < 0) || (after.perm != "" && config.Rank(after.perm) < 0) {
		unc["custom_role"] = true
	}
	if len(unc) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(unc))
}

func sortEffectiveChanges(changes []EffectiveAccessChange) {
	slices.SortFunc(changes, func(a, b EffectiveAccessChange) int {
		pA, pB := 0, 0
		if a.Pending {
			pA = 1
		}
		if b.Pending {
			pB = 1
		}
		return cmp.Or(
			cmp.Compare(effectivePriority(a), effectivePriority(b)),
			cmp.Compare(config.Rank(b.After), config.Rank(a.After)),
			cmp.Compare(config.Rank(b.Before), config.Rank(a.Before)),
			strings.Compare(config.Key(a.User), config.Key(b.User)),
			strings.Compare(a.User, b.User),
			strings.Compare(config.Key(a.Repo), config.Key(b.Repo)),
			strings.Compare(a.Repo, b.Repo),
			cmp.Compare(pA, pB),
		)
	})
}

func effectivePriority(c EffectiveAccessChange) int {
	if c.AdminExposure {
		switch c.Certainty {
		case CertaintyDefinite:
			return 0
		case CertaintyKnownPath:
			return 1
		case CertaintyPending:
			return 2
		}
	}
	if c.PossibleAdminExposure {
		if c.Pending {
			return 4
		}
		return 3
	}
	switch c.Direction {
	case AccessGain, AccessUpgrade:
		if c.Pending {
			return 6
		}
		return 5
	case AccessChange:
		return 7
	case AccessDowngrade, AccessLoss:
		return 8
	case AccessRetained:
		return 9
	default:
		return 10
	}
}

func summarizeEffectiveAccess(changes []EffectiveAccessChange) EffectiveAccessSummary {
	s := EffectiveAccessSummary{Total: len(changes)}
	people, repos := map[string]bool{}, map[string]bool{}
	for _, c := range changes {
		people[config.Key(c.User)] = true
		repos[config.Key(c.Repo)] = true
		switch c.Direction {
		case AccessGain:
			s.Gains++
		case AccessUpgrade:
			s.Upgrades++
		case AccessDowngrade:
			s.Downgrades++
		case AccessLoss:
			s.Losses++
		case AccessRetained:
			s.Retained++
		case AccessChange:
			s.Changes++
		}
		if c.Pending {
			s.Pending++
		}
		if c.AdminExposure {
			s.AdminExposures++
			switch c.Certainty {
			case CertaintyDefinite:
				s.DefiniteAdminEscalations++
			case CertaintyKnownPath:
				s.KnownAdminPaths++
			case CertaintyPending:
				s.PendingAdminPaths++
			}
		}
		if c.PossibleAdminExposure {
			s.PossibleAdminPaths++
		}
	}
	s.People, s.Repositories = len(people), len(repos)
	return s
}

func buildEffectiveNotes(changes []EffectiveAccessChange, orgRoles []string) []string {
	seen := map[string]bool{}
	for _, c := range changes {
		for _, u := range c.Uncertainties {
			seen[u] = true
		}
	}
	var notes, unobserved []string
	if seen["org_base_permission"] {
		unobserved = append(unobserved, "organisation base permissions")
	}
	if seen["org_roles"] {
		unobserved = append(unobserved, "organisation roles")
	}
	if seen["repo_visibility"] {
		unobserved = append(unobserved, "repository visibility")
	}
	if len(unobserved) > 0 {
		notes = append(notes, fmt.Sprintf("Projected from observed direct, team, and owner grants; %s are not observed.", joinList(unobserved)))
	}
	if seen["masked_team_grant"] {
		notes = append(notes, "Surviving child teams without an explicit repository update may retain direct grants that were previously masked by an ancestor's permission.")
	}
	if seen["ambiguous_direct_access"] {
		notes = append(notes, "Some repositories only report overall collaborator permissions (permissionSources unavailable), so exact direct access levels could not be verified.")
	}
	if seen["custom_role"] {
		notes = append(notes, "Custom repository roles cannot be ranked against standard roles, so net privilege direction is uncertain.")
	}
	if len(orgRoles) > 0 {
		notes = append(notes, fmt.Sprintf("Organisation role changes are planned (%s); Hayward does not read organisation role definitions, so their repository impact is not projected.", strings.Join(orgRoles, ", ")))
	}
	return notes
}

func joinList(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	case 2:
		return items[0] + " and " + items[1]
	default:
		return strings.Join(items[:len(items)-1], ", ") + ", and " + items[len(items)-1]
	}
}
