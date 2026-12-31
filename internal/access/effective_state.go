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
	members       map[string]github.Member
	teams         map[string]*simTeam
	userTeams     map[string]map[string]bool
	repos         map[string]string
	direct        map[string]map[string]simDirect
	logins        map[string]string
	basePerm      string
	basePermKnown bool
}

func parseBasePermission(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none":
		return "", true
	case "read", "pull":
		return "pull", true
	case "write", "push":
		return "push", true
	case "admin":
		return "admin", true
	default:
		return "", false
	}
}

func displayBasePermission(raw string) string {
	perm, known := parseBasePermission(raw)
	if !known {
		return ""
	}
	if perm == "" {
		return "none"
	}
	return perm
}

func orgBaseSource() AccessSource {
	return AccessSource{Kind: "org_base", Label: "org base permission"}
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

func newAccessState(live *github.Live) *accessState {
	basePerm, basePermKnown := parseBasePermission(live.DefaultRepoPermission)
	s := &accessState{
		members:       make(map[string]github.Member, len(live.Members)),
		teams:         make(map[string]*simTeam, len(live.Teams)),
		userTeams:     map[string]map[string]bool{},
		repos:         make(map[string]string, len(live.Repos)),
		direct:        map[string]map[string]simDirect{},
		logins:        make(map[string]string, len(live.Members)),
		basePerm:      basePerm,
		basePermKnown: basePermKnown,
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
		s.recordRepoDirect(config.Key(k), r)
	}
	for slug, team := range live.Teams {
		if team == nil {
			continue
		}
		s.teams[slug] = &simTeam{parent: team.Parent}
		s.recordTeamMembers(slug, team)
		for rk, perm := range team.Repos {
			s.recordTeamRepo(live, slug, team, rk, perm)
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

func (s *accessState) recordRepoDirect(rk string, repo *github.Repo) {
	s.repos[rk] = firstNonEmpty(repo.Name, rk)
	for uk, d := range repo.Direct {
		if d.Permission == "" {
			continue
		}
		login := firstNonEmpty(d.Login, uk)
		userKey := config.Key(login)
		s.setDirect(userKey, rk, simDirect{perm: d.Permission, overall: d.Overall})
		s.recordLogin(userKey, login)
	}
}

func (s *accessState) recordTeamMembers(slug string, team *github.Team) {
	for uk, tm := range team.Members {
		login := firstNonEmpty(tm.Login, uk)
		userKey := config.Key(login)
		s.addTeamMember(slug, userKey)
		s.recordLogin(userKey, login)
	}
}

func (s *accessState) recordTeamRepo(live *github.Live, slug string, team *github.Team, rk, perm string) {
	if perm == "" {
		return
	}
	st := s.teams[slug]
	repoKey := config.Key(rk)
	s.ensureRepo(repoKey, rk)
	if team.Parent == "" {
		if st.direct == nil {
			st.direct = map[string]string{}
		}
		st.direct[repoKey] = perm
		return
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

func newRepoAccessState(live *github.Live, rk string, repo *github.Repo, collectBaseLogins bool) (*accessState, int, []string) {
	basePerm, basePermKnown := parseBasePermission(live.DefaultRepoPermission)
	s := &accessState{
		members:       map[string]github.Member{},
		teams:         make(map[string]*simTeam, len(live.Teams)),
		userTeams:     map[string]map[string]bool{},
		repos:         map[string]string{},
		direct:        map[string]map[string]simDirect{},
		logins:        map[string]string{},
		basePerm:      basePerm,
		basePermKnown: basePermKnown,
	}
	s.recordRepoDirect(rk, repo)
	for slug, team := range live.Teams {
		if team == nil {
			continue
		}
		s.teams[slug] = &simTeam{parent: team.Parent}
		s.recordTeamRepo(live, slug, team, rk, team.Repos[rk])
	}
	for slug, team := range live.Teams {
		if team == nil || team.Parent == "" {
			continue
		}
		st := s.teams[slug]
		if st.direct[rk] == "" {
			if inh := liveInherited(live, slug, rk); inh != "" {
				st.masked = map[string]string{rk: maxPerm(st.masked[rk], inh)}
			}
		}
	}
	for slug, team := range live.Teams {
		if team == nil {
			continue
		}
		if st := s.teams[slug]; st.direct[rk] != "" || st.masked[rk] != "" {
			s.recordTeamMembers(slug, team)
		}
	}
	wantLogins := collectBaseLogins && s.basePerm != ""
	var baseOnlyLogins []string
	if wantLogins {
		baseOnlyLogins = make([]string, 0, len(live.Members))
	}
	totalActiveMembers := 0
	for k, m := range live.Members {
		login := firstNonEmpty(m.Login, k)
		key := config.Key(login)
		totalActiveMembers++
		if m.Admin || len(s.direct[key]) > 0 || len(s.userTeams[key]) > 0 {
			s.members[key] = m
			s.recordLogin(key, login)
		} else if wantLogins {
			baseOnlyLogins = append(baseOnlyLogins, login)
		}
	}
	if len(baseOnlyLogins) > 1 {
		slices.SortFunc(baseOnlyLogins, func(a, b string) int {
			return cmp.Or(strings.Compare(config.Key(a), config.Key(b)), strings.Compare(a, b))
		})
	}
	return s, totalActiveMembers, baseOnlyLogins
}

func (s *accessState) clone() *accessState {
	c := &accessState{
		members:       maps.Clone(s.members),
		teams:         make(map[string]*simTeam, len(s.teams)),
		userTeams:     make(map[string]map[string]bool, len(s.userTeams)),
		repos:         maps.Clone(s.repos),
		direct:        make(map[string]map[string]simDirect, len(s.direct)),
		logins:        maps.Clone(s.logins),
		basePerm:      s.basePerm,
		basePermKnown: s.basePermKnown,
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

func (s *accessState) userExplicitRepos(uk string) map[string]bool {
	repos := map[string]bool{}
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

func (s *accessState) userRepos(uk string, isAdmin bool) map[string]bool {
	_, active := s.members[uk]
	if isAdmin || (active && s.basePerm != "") {
		repos := make(map[string]bool, len(s.repos))
		for rk := range s.repos {
			repos[rk] = true
		}
		return repos
	}
	return s.userExplicitRepos(uk)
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
	if m, ok := s.members[uk]; ok {
		if m.Admin {
			routes = append(routes, routeGrant{perm: "admin", source: AccessSource{Kind: "org_owner", Label: "org owner"}})
		}
		if s.basePerm != "" {
			routes = append(routes, routeGrant{perm: s.basePerm, source: orgBaseSource()})
		}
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
		"org_owner": 0, "org_base": 1, "direct": 2, "direct_retained": 3, "direct_overall": 4,
		"team": 5, "inherited_team": 6, "masked_team": 7,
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
