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
	User          string
	Repo          string
	Direction     AccessDirection
	Before        string
	After         string
	Pending       bool
	AdminExposure bool
	Certainty     AccessCertainty
	BeforeSources []AccessSource
	AfterSources  []AccessSource
	Uncertainties []string
}

type EffectiveAccessSummary struct {
	People                   int
	Repositories             int
	Total                    int
	Gains                    int
	Upgrades                 int
	Downgrades               int
	Losses                   int
	Retained                 int
	Changes                  int
	Pending                  int
	AdminExposures           int
	DefiniteAdminEscalations int
	KnownAdminPaths          int
	PendingAdminPaths        int
}

type EffectiveAccess struct {
	Summary EffectiveAccessSummary
	Changes []EffectiveAccessChange
	Notes   []string
}

type simDirectGrant struct {
	login    string
	perm     string
	overall  bool
	retained bool
}

type simTeamState struct {
	slug    string
	parent  string
	members map[string]string
	direct  map[string]string
}

type accessState struct {
	members map[string]github.Member
	teams   map[string]*simTeamState
	repos   map[string]string
	direct  map[string]map[string]simDirectGrant
	logins  map[string]string
}

type userRepoKey struct {
	user string
	repo string
}

type routeGrant struct {
	perm    string
	source  AccessSource
	overall bool
}

type evaluatedAccess struct {
	perm           string
	sources        []AccessSource
	hasCustom      bool
	hasOverall     bool
	overallBound   string
	incomparable   bool
	uncertainAfter bool
}

func projectEffectiveAccess(live *github.Live, changes []Change) EffectiveAccess {
	if live == nil || len(changes) == 0 {
		return EffectiveAccess{}
	}

	before := newAccessState(live)
	after := before.clone()

	touched := map[userRepoKey]bool{}
	var pendingInvites []Change
	var pendingCollabs []Change
	orgRoleSet := map[string]bool{}

	for _, c := range changes {
		switch c.Op {
		case CreateTeam:
			after.teams[c.Team] = &simTeamState{
				slug:    c.Team,
				parent:  c.Settings.Parent,
				members: map[string]string{},
				direct:  map[string]string{},
			}

		case UpdateTeam:
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			oldParent := team.parent
			newParent := c.Settings.Parent
			if oldParent != newParent {
				if oldParent != "" {
					ancRepos := after.ancestorRepos(oldParent)
					for _, memberKey := range after.subtreeMembers(c.Team) {
						for repoKey := range ancRepos {
							touched[userRepoKey{memberKey, repoKey}] = true
						}
					}
				}
				team.parent = newParent
			}

		case DeleteTeam:
			team := after.teams[c.Team]
			if team != nil {
				teamRepos := after.teamAllRepos(c.Team)
				for _, memberKey := range after.subtreeMembers(c.Team) {
					for repoKey := range teamRepos {
						touched[userRepoKey{memberKey, repoKey}] = true
					}
				}
				delete(after.teams, c.Team)
				for _, other := range after.teams {
					if other.parent == c.Team {
						other.parent = ""
					}
				}
			}

		case RemoveMember:
			userKey := config.Key(c.User)
			if _, active := after.members[userKey]; !active {
				continue
			}
			for repoKey := range after.repos {
				if after.hasAnyAccess(userKey, repoKey) {
					touched[userRepoKey{userKey, repoKey}] = true
				}
			}
			delete(after.members, userKey)
			for _, team := range after.teams {
				delete(team.members, userKey)
			}
			for _, grants := range after.direct {
				delete(grants, userKey)
			}

		case ConvertMember:
			userKey := config.Key(c.User)
			member, active := after.members[userKey]
			if !active {
				continue
			}
			after.recordLogin(userKey, member.Login)
			for repoKey := range after.repos {
				teamPerm := after.bestTeamPerm(userKey, repoKey)
				existing, hasDirect := after.direct[repoKey][userKey]
				if teamPerm != "" || hasDirect || member.Admin {
					touched[userRepoKey{userKey, repoKey}] = true
				}
				if teamPerm != "" {
					if after.direct[repoKey] == nil {
						after.direct[repoKey] = map[string]simDirectGrant{}
					}
					if !hasDirect || (existing.overall && permCovers(teamPerm, existing.perm)) || (!existing.overall && permOutranks(teamPerm, existing.perm)) {
						after.direct[repoKey][userKey] = simDirectGrant{
							login:    member.Login,
							perm:     teamPerm,
							retained: true,
						}
					}
				}
			}
			delete(after.members, userKey)
			for _, team := range after.teams {
				delete(team.members, userKey)
			}

		case SetMemberRole:
			userKey := config.Key(c.User)
			if m, ok := after.members[userKey]; ok {
				if m.Admin && c.Permission != "admin" {
					for repoKey := range after.repos {
						touched[userRepoKey{userKey, repoKey}] = true
					}
				}
				m.Admin = c.Permission == "admin"
				after.members[userKey] = m
			}

		case Invite:
			after.recordLogin(config.Key(c.User), c.User)
			pendingInvites = append(pendingInvites, c)

		case SetTeamMember:
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			userKey := config.Key(c.User)
			after.recordLogin(userKey, c.User)
			team.members[userKey] = c.User

		case RemoveTeamMember:
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			userKey := config.Key(c.User)
			for repoKey := range after.teamAllRepos(c.Team) {
				touched[userRepoKey{userKey, repoKey}] = true
			}
			delete(team.members, userKey)

		case SetTeamRepo:
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			repoKey := config.Key(c.Repo)
			after.ensureRepo(repoKey, c.Repo)
			oldPerm := team.direct[repoKey]
			if oldPerm != "" && isPermissionDowngrade(oldPerm, c.Permission) {
				for _, memberKey := range after.subtreeMembers(c.Team) {
					touched[userRepoKey{memberKey, repoKey}] = true
				}
			}
			team.direct[repoKey] = c.Permission

		case RemoveTeamRepo:
			team := after.teams[c.Team]
			if team == nil {
				continue
			}
			repoKey := config.Key(c.Repo)
			for _, memberKey := range after.subtreeMembers(c.Team) {
				touched[userRepoKey{memberKey, repoKey}] = true
			}
			delete(team.direct, repoKey)

		case SetCollaborator:
			repoKey := config.Key(c.Repo)
			userKey := config.Key(c.User)
			after.ensureRepo(repoKey, c.Repo)
			after.recordLogin(userKey, c.User)
			_, isMember := after.members[userKey]
			existing, hasDirect := after.direct[repoKey][userKey]
			if isMember || hasDirect {
				if hasDirect && isPermissionDowngrade(existing.perm, c.Permission) {
					touched[userRepoKey{userKey, repoKey}] = true
				}
				if after.direct[repoKey] == nil {
					after.direct[repoKey] = map[string]simDirectGrant{}
				}
				after.direct[repoKey][userKey] = simDirectGrant{
					login: c.User,
					perm:  c.Permission,
				}
			} else {
				pendingCollabs = append(pendingCollabs, c)
			}

		case RemoveCollaborator:
			repoKey := config.Key(c.Repo)
			userKey := config.Key(c.User)
			touched[userRepoKey{userKey, repoKey}] = true
			if grants := after.direct[repoKey]; grants != nil {
				delete(grants, userKey)
			}

		case AddTeamRole, RemoveTeamRole, AddUserRole, RemoveUserRole:
			if c.Permission != "" {
				orgRoleSet[c.Permission] = true
			}
		}
	}

	users := map[string]bool{}
	for u := range before.logins {
		users[u] = true
	}
	for u := range after.logins {
		users[u] = true
	}
	repos := map[string]string{}
	for k, name := range before.repos {
		repos[k] = name
	}
	for k, name := range after.repos {
		repos[k] = name
	}

	var results []EffectiveAccessChange

	for _, userKey := range slices.Sorted(maps.Keys(users)) {
		login := after.displayLogin(userKey, before)
		_, memberBefore := before.members[userKey]
		_, memberAfter := after.members[userKey]

		for _, repoKey := range slices.Sorted(maps.Keys(repos)) {
			repoName := repos[repoKey]
			wasTouched := touched[userRepoKey{userKey, repoKey}]

			bEval := before.evaluate(userKey, repoKey, false)
			aEval := after.evaluate(userKey, repoKey, true)

			if change, ok := compareEffective(login, repoName, bEval, aEval, memberBefore, memberAfter, wasTouched); ok {
				results = append(results, change)
			}
		}
	}

	pendingByPair := map[userRepoKey][]routeGrant{}
	for _, inv := range pendingInvites {
		userKey := config.Key(inv.User)
		if inv.Permission == "admin" {
			for repoKey := range repos {
				pendingByPair[userRepoKey{userKey, repoKey}] = append(
					pendingByPair[userRepoKey{userKey, repoKey}],
					routeGrant{
						perm:   "admin",
						source: AccessSource{Kind: "org_owner", Label: "org owner"},
					},
				)
			}
		}
		for _, slug := range inv.Teams {
			if after.teams[slug] == nil {
				continue
			}
			for repoKey := range repos {
				for _, rg := range after.teamRoutesForRepo(slug, repoKey) {
					pendingByPair[userRepoKey{userKey, repoKey}] = append(pendingByPair[userRepoKey{userKey, repoKey}], rg)
				}
			}
		}
	}
	for _, col := range pendingCollabs {
		userKey := config.Key(col.User)
		repoKey := config.Key(col.Repo)
		pendingByPair[userRepoKey{userKey, repoKey}] = append(
			pendingByPair[userRepoKey{userKey, repoKey}],
			routeGrant{
				perm:   col.Permission,
				source: AccessSource{Kind: "direct", Label: "direct"},
			},
		)
	}

	pendingKeys := slices.SortedFunc(maps.Keys(pendingByPair), func(a, b userRepoKey) int {
		return cmp.Or(strings.Compare(a.user, b.user), strings.Compare(a.repo, b.repo))
	})
	for _, pair := range pendingKeys {
		login := after.displayLogin(pair.user, before)
		repoName := repos[pair.repo]
		_, memberBefore := before.members[pair.user]
		activeAfter := after.evaluate(pair.user, pair.repo, false)
		pendingEval := combineRoutes(pendingByPair[pair], false)
		if change, ok := comparePending(login, repoName, activeAfter, pendingEval, memberBefore); ok {
			results = append(results, change)
		}
	}

	sortEffectiveChanges(results)
	summary := summarizeEffectiveAccess(results)
	notes := buildEffectiveNotes(results, slices.Sorted(maps.Keys(orgRoleSet)))

	return EffectiveAccess{
		Summary: summary,
		Changes: results,
		Notes:   notes,
	}
}

func newAccessState(live *github.Live) *accessState {
	s := &accessState{
		members: map[string]github.Member{},
		teams:   map[string]*simTeamState{},
		repos:   map[string]string{},
		direct:  map[string]map[string]simDirectGrant{},
		logins:  map[string]string{},
	}
	for k, m := range live.Members {
		key := config.Key(k)
		if m.Login != "" {
			key = config.Key(m.Login)
		}
		s.members[key] = m
		s.recordLogin(key, m.Login)
	}
	for k, r := range live.Repos {
		if r == nil {
			continue
		}
		repoKey := config.Key(k)
		name := r.Name
		if name == "" {
			name = k
		}
		s.repos[repoKey] = name
		if len(r.Direct) > 0 {
			s.direct[repoKey] = map[string]simDirectGrant{}
			for uk, d := range r.Direct {
				userKey := config.Key(uk)
				if d.Login != "" {
					userKey = config.Key(d.Login)
				}
				login := d.Login
				if login == "" {
					login = uk
				}
				s.direct[repoKey][userKey] = simDirectGrant{
					login:   login,
					perm:    d.Permission,
					overall: d.Overall,
				}
				s.recordLogin(userKey, login)
			}
		}
	}
	for slug, team := range live.Teams {
		if team == nil {
			continue
		}
		st := &simTeamState{
			slug:    slug,
			parent:  team.Parent,
			members: map[string]string{},
			direct:  map[string]string{},
		}
		for uk, tm := range team.Members {
			userKey := config.Key(uk)
			if tm.Login != "" {
				userKey = config.Key(tm.Login)
			}
			login := tm.Login
			if login == "" {
				login = uk
			}
			st.members[userKey] = login
			s.recordLogin(userKey, login)
		}
		for rk, perm := range team.Repos {
			if perm == "" {
				continue
			}
			repoKey := config.Key(rk)
			s.ensureRepo(repoKey, rk)
			inh := liveInheritedPerm(live, slug, rk)
			if perm != inh {
				st.direct[repoKey] = perm
			}
		}
		s.teams[slug] = st
	}
	return s
}

func liveInheritedPerm(live *github.Live, slug, repo string) string {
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

func (s *accessState) clone() *accessState {
	c := &accessState{
		members: maps.Clone(s.members),
		teams:   make(map[string]*simTeamState, len(s.teams)),
		repos:   maps.Clone(s.repos),
		direct:  make(map[string]map[string]simDirectGrant, len(s.direct)),
		logins:  maps.Clone(s.logins),
	}
	for slug, t := range s.teams {
		c.teams[slug] = &simTeamState{
			slug:    t.slug,
			parent:  t.parent,
			members: maps.Clone(t.members),
			direct:  maps.Clone(t.direct),
		}
	}
	for rk, grants := range s.direct {
		c.direct[rk] = maps.Clone(grants)
	}
	return c
}

func (s *accessState) recordLogin(userKey, login string) {
	if login == "" {
		if _, exists := s.logins[userKey]; !exists {
			s.logins[userKey] = userKey
		}
		return
	}
	s.logins[userKey] = login
}

func (s *accessState) displayLogin(userKey string, fallback *accessState) string {
	if login := s.logins[userKey]; login != "" {
		return login
	}
	if fallback != nil {
		if login := fallback.logins[userKey]; login != "" {
			return login
		}
	}
	return userKey
}

func (s *accessState) ensureRepo(repoKey, name string) {
	if _, exists := s.repos[repoKey]; !exists {
		if name == "" {
			name = repoKey
		}
		s.repos[repoKey] = name
	}
}

func (s *accessState) ancestorRepos(startSlug string) map[string]bool {
	repos := map[string]bool{}
	seen := map[string]bool{}
	for cur := startSlug; cur != "" && !seen[cur]; {
		seen[cur] = true
		t := s.teams[cur]
		if t == nil {
			break
		}
		for rk, perm := range t.direct {
			if perm != "" {
				repos[rk] = true
			}
		}
		cur = t.parent
	}
	return repos
}

func (s *accessState) teamAllRepos(slug string) map[string]bool {
	return s.ancestorRepos(slug)
}

func (s *accessState) subtreeMembers(rootSlug string) []string {
	children := map[string][]string{}
	for slug, t := range s.teams {
		if t.parent != "" {
			children[t.parent] = append(children[t.parent], slug)
		}
	}
	members := map[string]bool{}
	seenTeams := map[string]bool{rootSlug: true}
	queue := []string{rootSlug}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		t := s.teams[cur]
		if t != nil {
			for uk := range t.members {
				members[uk] = true
			}
		}
		for _, ch := range children[cur] {
			if !seenTeams[ch] {
				seenTeams[ch] = true
				queue = append(queue, ch)
			}
		}
	}
	return slices.Sorted(maps.Keys(members))
}

func (s *accessState) teamRoutesForRepo(slug, repoKey string) []routeGrant {
	t := s.teams[slug]
	if t == nil {
		return nil
	}
	var routes []routeGrant
	if perm := t.direct[repoKey]; perm != "" {
		routes = append(routes, routeGrant{
			perm:   perm,
			source: AccessSource{Kind: "team", Team: slug, Label: "team:" + slug},
		})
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
		if perm := anc.direct[repoKey]; perm != "" {
			routes = append(routes, routeGrant{
				perm:   perm,
				source: inheritedSource(slug, cur, path),
			})
		}
		cur = anc.parent
	}
	return routes
}

func inheritedSource(team, grantTeam string, path []string) AccessSource {
	p := slices.Clone(path)
	label := fmt.Sprintf("team:%s (inherited from %s)", team, grantTeam)
	if len(p) > 2 {
		label = fmt.Sprintf("team:%s (inherited from %s via %s)", team, grantTeam, strings.Join(p[1:len(p)-1], ", "))
	}
	return AccessSource{
		Kind:      "inherited_team",
		Team:      team,
		GrantTeam: grantTeam,
		Path:      p,
		Label:     label,
	}
}

func (s *accessState) bestTeamPerm(userKey, repoKey string) string {
	var routes []routeGrant
	for _, slug := range slices.Sorted(maps.Keys(s.teams)) {
		t := s.teams[slug]
		if _, member := t.members[userKey]; !member {
			continue
		}
		routes = append(routes, s.teamRoutesForRepo(slug, repoKey)...)
	}
	return combineRoutes(routes, false).perm
}

func (s *accessState) hasAnyAccess(userKey, repoKey string) bool {
	if m, ok := s.members[userKey]; ok && m.Admin {
		return true
	}
	if d, ok := s.direct[repoKey][userKey]; ok && d.perm != "" {
		return true
	}
	return s.bestTeamPerm(userKey, repoKey) != ""
}

func (s *accessState) evaluate(userKey, repoKey string, postPlan bool) evaluatedAccess {
	var routes []routeGrant
	if m, ok := s.members[userKey]; ok && m.Admin {
		routes = append(routes, routeGrant{
			perm:   "admin",
			source: AccessSource{Kind: "org_owner", Label: "org owner"},
		})
	}
	if d, ok := s.direct[repoKey][userKey]; ok && d.perm != "" {
		src := AccessSource{Kind: "direct", Label: "direct"}
		if d.overall {
			src = AccessSource{Kind: "direct_overall", Label: "direct (at most " + d.perm + ")"}
		} else if d.retained {
			src = AccessSource{Kind: "direct_retained", Label: "direct (retained on conversion)"}
		}
		routes = append(routes, routeGrant{
			perm:    d.perm,
			source:  src,
			overall: d.overall,
		})
	}
	for _, slug := range slices.Sorted(maps.Keys(s.teams)) {
		t := s.teams[slug]
		if _, member := t.members[userKey]; !member {
			continue
		}
		routes = append(routes, s.teamRoutesForRepo(slug, repoKey)...)
	}
	return combineRoutes(routes, postPlan)
}

func combineRoutes(routes []routeGrant, postPlan bool) evaluatedAccess {
	if len(routes) == 0 {
		return evaluatedAccess{}
	}

	var definite []routeGrant
	var overallRoutes []routeGrant
	for _, r := range routes {
		if r.overall {
			overallRoutes = append(overallRoutes, r)
		} else {
			definite = append(definite, r)
		}
	}

	if postPlan && len(overallRoutes) > 0 {
		defEval := combineConcrete(definite)
		ovEval := combineConcrete(overallRoutes)
		if defEval.perm != "" && permCovers(defEval.perm, ovEval.perm) {
			defEval.hasOverall = true
			return defEval
		}
		sources := append([]AccessSource(nil), defEval.sources...)
		sources = append(sources, ovEval.sources...)
		sources = dedupeSortSources(sources)
		return evaluatedAccess{
			perm:           defEval.perm,
			sources:        sources,
			hasCustom:      defEval.hasCustom || ovEval.hasCustom,
			hasOverall:     true,
			overallBound:   ovEval.perm,
			uncertainAfter: true,
		}
	}

	res := combineConcrete(routes)
	if len(overallRoutes) > 0 {
		res.hasOverall = true
		res.overallBound = combineConcrete(overallRoutes).perm
	}
	return res
}

func combineConcrete(routes []routeGrant) evaluatedAccess {
	if len(routes) == 0 {
		return evaluatedAccess{}
	}
	hasCustom := false
	hasAdmin := false
	allSame := true
	firstPerm := routes[0].perm
	for _, r := range routes {
		if r.perm != firstPerm {
			allSame = false
		}
		if config.Rank(r.perm) < 0 {
			hasCustom = true
		}
		if r.perm == "admin" {
			hasAdmin = true
		}
	}

	if !hasCustom {
		bestRank := -1
		bestPerm := ""
		for _, r := range routes {
			if rank := config.Rank(r.perm); rank > bestRank {
				bestRank = rank
				bestPerm = r.perm
			}
		}
		var sources []AccessSource
		for _, r := range routes {
			if r.perm == bestPerm {
				sources = append(sources, r.source)
			}
		}
		return evaluatedAccess{
			perm:    bestPerm,
			sources: dedupeSortSources(sources),
		}
	}

	if allSame {
		var sources []AccessSource
		for _, r := range routes {
			sources = append(sources, r.source)
		}
		return evaluatedAccess{
			perm:      firstPerm,
			sources:   dedupeSortSources(sources),
			hasCustom: true,
		}
	}

	if hasAdmin {
		var sources []AccessSource
		for _, r := range routes {
			if r.perm == "admin" {
				sources = append(sources, r.source)
			}
		}
		return evaluatedAccess{
			perm:      "admin",
			sources:   dedupeSortSources(sources),
			hasCustom: true,
		}
	}

	perms := map[string]bool{}
	var sources []AccessSource
	for _, r := range routes {
		perms[r.perm] = true
		sources = append(sources, r.source)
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
	slices.SortFunc(sources, func(a, b AccessSource) int {
		return cmp.Or(
			cmp.Compare(sourceKindOrder(a.Kind), sourceKindOrder(b.Kind)),
			strings.Compare(a.Label, b.Label),
		)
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

func sourceKindOrder(kind string) int {
	switch kind {
	case "org_owner":
		return 0
	case "direct":
		return 1
	case "direct_retained":
		return 2
	case "direct_overall":
		return 3
	case "team":
		return 4
	case "inherited_team":
		return 5
	default:
		return 6
	}
}

func permOutranks(a, b string) bool {
	if b == "" {
		return a != ""
	}
	ra, rb := config.Rank(a), config.Rank(b)
	return ra >= 0 && rb >= 0 && ra > rb
}

func compareEffective(login, repo string, before, after evaluatedAccess, memberBefore, memberAfter, touched bool) (EffectiveAccessChange, bool) {
	if after.uncertainAfter {
		if !touched && before.perm == after.overallBound {
			return EffectiveAccessChange{}, false
		}
		unc := collectUncertainties(AccessChange, before, after, memberBefore, memberAfter)
		return EffectiveAccessChange{
			User:          login,
			Repo:          repo,
			Direction:     AccessChange,
			Before:        before.perm,
			After:         after.perm,
			AdminExposure: after.perm == "admin" && before.perm != "admin",
			Certainty:     CertaintyKnownPath,
			BeforeSources: before.sources,
			AfterSources:  after.sources,
			Uncertainties: unc,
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
			User:          login,
			Repo:          repo,
			Direction:     AccessRetained,
			Before:        before.perm,
			After:         after.perm,
			Certainty:     certainty,
			BeforeSources: before.sources,
			AfterSources:  after.sources,
			Uncertainties: unc,
		}, true
	}

	var dir AccessDirection
	switch {
	case before.perm == "":
		dir = AccessGain
	case after.perm == "":
		dir = AccessLoss
	case before.incomparable || after.incomparable || config.Rank(before.perm) < 0 || config.Rank(after.perm) < 0:
		dir = AccessChange
	case config.Rank(after.perm) > config.Rank(before.perm):
		dir = AccessUpgrade
	default:
		dir = AccessDowngrade
	}

	unc := collectUncertainties(dir, before, after, memberBefore, memberAfter)
	certainty := CertaintyDefinite
	if dir == AccessChange || len(unc) > 0 {
		certainty = CertaintyKnownPath
	}

	return EffectiveAccessChange{
		User:          login,
		Repo:          repo,
		Direction:     dir,
		Before:        before.perm,
		After:         after.perm,
		AdminExposure: after.perm == "admin" && before.perm != "admin",
		Certainty:     certainty,
		BeforeSources: before.sources,
		AfterSources:  after.sources,
		Uncertainties: unc,
	}, true
}

func comparePending(login, repo string, activeAfter, pendingEval evaluatedAccess, memberBefore bool) (EffectiveAccessChange, bool) {
	if pendingEval.perm == "" {
		return EffectiveAccessChange{}, false
	}
	if activeAfter.perm != "" && permCovers(activeAfter.perm, pendingEval.perm) {
		return EffectiveAccessChange{}, false
	}

	var dir AccessDirection
	switch {
	case activeAfter.perm == "":
		dir = AccessGain
	case activeAfter.incomparable || pendingEval.incomparable || config.Rank(activeAfter.perm) < 0 || config.Rank(pendingEval.perm) < 0:
		dir = AccessChange
	case config.Rank(pendingEval.perm) > config.Rank(activeAfter.perm):
		dir = AccessUpgrade
	default:
		return EffectiveAccessChange{}, false
	}

	uncSet := map[string]bool{"pending_invitation": true}
	if memberBefore {
		uncSet["org_base_permission"] = true
		uncSet["org_roles"] = true
	}
	if activeAfter.perm == "" && pendingEval.perm == "pull" {
		uncSet["repo_visibility"] = true
	}
	if activeAfter.hasOverall || pendingEval.hasOverall {
		uncSet["ambiguous_direct_access"] = true
	}
	if activeAfter.hasCustom || pendingEval.hasCustom || config.Rank(pendingEval.perm) < 0 || (activeAfter.perm != "" && config.Rank(activeAfter.perm) < 0) {
		uncSet["custom_role"] = true
	}

	return EffectiveAccessChange{
		User:          login,
		Repo:          repo,
		Direction:     dir,
		Before:        activeAfter.perm,
		After:         pendingEval.perm,
		Pending:       true,
		AdminExposure: pendingEval.perm == "admin" && activeAfter.perm != "admin",
		Certainty:     CertaintyPending,
		BeforeSources: activeAfter.sources,
		AfterSources:  pendingEval.sources,
		Uncertainties: slices.Sorted(maps.Keys(uncSet)),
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
		if after.perm == "" {
			unc["repo_visibility"] = true
		}
	}
	if before.hasOverall || after.hasOverall {
		unc["ambiguous_direct_access"] = true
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
		return cmp.Or(
			cmp.Compare(effectivePriority(a), effectivePriority(b)),
			cmp.Compare(config.Rank(b.After), config.Rank(a.After)),
			cmp.Compare(config.Rank(b.Before), config.Rank(a.Before)),
			strings.Compare(config.Key(a.User), config.Key(b.User)),
			strings.Compare(a.User, b.User),
			strings.Compare(config.Key(a.Repo), config.Key(b.Repo)),
			strings.Compare(a.Repo, b.Repo),
			cmp.Compare(boolRank(a.Pending), boolRank(b.Pending)),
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
	switch c.Direction {
	case AccessGain, AccessUpgrade:
		if c.Pending {
			return 4
		}
		return 3
	case AccessChange:
		return 5
	case AccessDowngrade, AccessLoss:
		return 6
	case AccessRetained:
		return 7
	default:
		return 8
	}
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func summarizeEffectiveAccess(changes []EffectiveAccessChange) EffectiveAccessSummary {
	s := EffectiveAccessSummary{Total: len(changes)}
	people := map[string]bool{}
	repos := map[string]bool{}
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
	}
	s.People = len(people)
	s.Repositories = len(repos)
	return s
}

func buildEffectiveNotes(changes []EffectiveAccessChange, orgRoles []string) []string {
	hasOrgBase := false
	hasOrgRoles := false
	hasVisibility := false
	hasAmbiguous := false
	hasCustom := false
	for _, c := range changes {
		for _, u := range c.Uncertainties {
			switch u {
			case "org_base_permission":
				hasOrgBase = true
			case "org_roles":
				hasOrgRoles = true
			case "repo_visibility":
				hasVisibility = true
			case "ambiguous_direct_access":
				hasAmbiguous = true
			case "custom_role":
				hasCustom = true
			}
		}
	}

	var notes []string
	var unobserved []string
	if hasOrgBase {
		unobserved = append(unobserved, "organisation base permissions")
	}
	if hasOrgRoles {
		unobserved = append(unobserved, "organisation roles")
	}
	if hasVisibility {
		unobserved = append(unobserved, "repository visibility")
	}
	if len(unobserved) > 0 {
		notes = append(notes, fmt.Sprintf("Projected from observed direct, team, and owner grants; %s are not observed.", joinList(unobserved)))
	}
	if hasAmbiguous {
		notes = append(notes, "Some repositories only report overall collaborator permissions (permissionSources unavailable), so exact direct access levels could not be verified.")
	}
	if hasCustom {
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
