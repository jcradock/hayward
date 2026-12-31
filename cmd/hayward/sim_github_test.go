package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
)

type simMember struct {
	login string
	id    int64
	admin bool
}

type simOrgInvite struct {
	id        int64
	login     string
	role      string
	teamIDs   []int64
	createdAt time.Time
}

type simTeamMember struct {
	login      string
	maintainer bool
}

type simTeam struct {
	id            int64
	slug          string
	name          string
	description   string
	closed        bool
	notifications string
	parent        string
	members       map[string]simTeamMember
	repos         map[string]string // repo key -> REST permission (pull, triage, push, maintain, admin)
}

type simCollaborator struct {
	login      string
	permission string // REST permission
}

type simRepoInvitation struct {
	id         int64
	login      string
	userID     int64
	permission string
	createdAt  time.Time
}

type simRepo struct {
	name          string
	archived      bool
	collaborators map[string]simCollaborator
	invitations   []simRepoInvitation
}

type simFault struct {
	match   func(method, path string, body []byte) bool
	status  int
	headers http.Header
	body    string
}

type simGitHub struct {
	t   *testing.T
	mu  sync.Mutex
	org string

	token                 string
	oauthScopes           string
	defaultRepoPermission string
	denyPermissionSources bool
	rateLimitRemaining    int
	seats                 int
	filledSeats           int

	nextID        int64
	members       map[string]simMember
	externalUsers map[string]simMember
	invitations   []simOrgInvite
	teams         map[string]*simTeam
	repos         map[string]*simRepo
	repoAliases   map[string]string
	faults        []simFault

	requests                []string
	writeAttempts           []string
	appliedWrites           []string
	roleReads               int
	rateLimitReads          int
	permissionSourceQueries int
}

var simSlugSep = regexp.MustCompile(`[^a-z0-9_]+`)

func simSlugify(name string) string {
	return strings.Trim(simSlugSep.ReplaceAllString(strings.ToLower(name), "-"), "-")
}

func simGraphQLPermission(perm string) string {
	switch perm {
	case "pull":
		return "READ"
	case "push":
		return "WRITE"
	default:
		return strings.ToUpper(perm)
	}
}

func simPublicPermission(perm string) string {
	switch perm {
	case "pull":
		return "read"
	case "push":
		return "write"
	default:
		return perm
	}
}

func newSimGitHub(t *testing.T, org string) *simGitHub {
	t.Helper()
	t.Chdir(t.TempDir())
	const fakeToken = "fake-token"
	t.Setenv("GITHUB_TOKEN", fakeToken)

	sim := &simGitHub{
		t:                  t,
		org:                org,
		token:              fakeToken,
		oauthScopes:        "read:org, repo",
		rateLimitRemaining: 500,
		nextID:             100,
		members:            map[string]simMember{},
		externalUsers:      map[string]simMember{},
		teams:              map[string]*simTeam{},
		repos:              map[string]*simRepo{},
		repoAliases:        map[string]string{},
	}

	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = checkedTransport(t, sim.roundTrip)
	return sim
}

func (s *simGitHub) addMember(login string, id int64, admin bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.members[config.Key(login)] = simMember{login: login, id: id, admin: admin}
}

func (s *simGitHub) addExternalUser(login string, id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.externalUsers[config.Key(login)] = simMember{login: login, id: id}
}

func (s *simGitHub) addTeam(slug, name, parent string, closed bool, notifications string) *simTeam {
	s.mu.Lock()
	defer s.mu.Unlock()
	if notifications == "" {
		notifications = "notifications_enabled"
	}
	s.nextID++
	team := &simTeam{
		id:            s.nextID,
		slug:          slug,
		name:          name,
		closed:        closed,
		notifications: notifications,
		parent:        parent,
		members:       map[string]simTeamMember{},
		repos:         map[string]string{},
	}
	s.teams[slug] = team
	return team
}

func (s *simGitHub) setTeamMember(slug, login string, maintainer bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.teams[slug].members[config.Key(login)] = simTeamMember{login: login, maintainer: maintainer}
}

func (s *simGitHub) addRepo(name string, archived bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.repos[config.Key(name)] = &simRepo{
		name:          name,
		archived:      archived,
		collaborators: map[string]simCollaborator{},
	}
}

func (s *simGitHub) setTeamGrant(slug, repo, permission string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.teams[slug].repos[config.Key(repo)] = permission
}

func (s *simGitHub) setCollaborator(repo, login, permission string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.repos[config.Key(repo)].collaborators[config.Key(login)] = simCollaborator{
		login:      login,
		permission: permission,
	}
}

func (s *simGitHub) failOnce(match func(method, path string, body []byte) bool, status int, headers http.Header, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = append(s.faults, simFault{match: match, status: status, headers: headers, body: body})
}

func (s *simGitHub) acceptOrgInvite(login string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := config.Key(login)
	idx := slices.IndexFunc(s.invitations, func(inv simOrgInvite) bool { return config.Key(inv.login) == key })
	if idx < 0 {
		s.t.Fatalf("no pending invitation for %s", login)
	}
	inv := s.invitations[idx]
	s.invitations = slices.Delete(s.invitations, idx, idx+1)
	id := s.externalUsers[key].id
	if id == 0 {
		s.nextID++
		id = s.nextID
	}
	s.members[key] = simMember{login: inv.login, id: id, admin: inv.role == "admin"}
	byID := map[int64]*simTeam{}
	for _, team := range s.teams {
		byID[team.id] = team
	}
	for _, teamID := range inv.teamIDs {
		if team, ok := byID[teamID]; ok {
			team.members[key] = simTeamMember{login: inv.login}
		}
	}
}

func (s *simGitHub) resetLog() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
	s.writeAttempts = nil
	s.appliedWrites = nil
	s.roleReads = 0
	s.rateLimitReads = 0
	s.permissionSourceQueries = 0
}

func (s *simGitHub) snapshotLogs() (requests, writeAttempts, appliedWrites []string, roleReads, rateLimitReads, permissionSourceQueries int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests), slices.Clone(s.writeAttempts), slices.Clone(s.appliedWrites), s.roleReads, s.rateLimitReads, s.permissionSourceQueries
}

// effectiveTeamRepoLocked computes a team's effective permission on a repository,
// matching GitHub's parent-to-child permission inheritance.
func (s *simGitHub) effectiveTeamRepoLocked(slug, repoKey string) string {
	best := ""
	seen := map[string]bool{}
	for cur := slug; cur != "" && !seen[cur]; {
		seen[cur] = true
		team, ok := s.teams[cur]
		if !ok {
			break
		}
		if perm := team.repos[repoKey]; perm != "" && (best == "" || config.Rank(perm) > config.Rank(best)) {
			best = perm
		}
		cur = team.parent
	}
	return best
}

func (s *simGitHub) effectiveTeamRepo(slug, repo string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.effectiveTeamRepoLocked(slug, config.Key(repo))
}

func (s *simGitHub) hasAdminOrgScopeLocked() bool {
	return slices.Contains(strings.Fields(strings.ReplaceAll(s.oauthScopes, ",", " ")), "admin:org")
}

func (s *simGitHub) roundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
		s.t.Errorf("unexpected GitHub destination: %s", r.URL.String())
		return nil, fmt.Errorf("unexpected destination %s", r.URL.String())
	}
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		s.t.Errorf("unexpected Authorization header on %s %s", r.Method, r.URL.Path)
		return nil, fmt.Errorf("unexpected credentials")
	}

	var reqBody []byte
	if r.Body != nil {
		var err error
		reqBody, err = io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key := r.Method + " " + r.URL.Path
	s.requests = append(s.requests, key)
	isWrite := r.Method != http.MethodGet && r.URL.Path != "/graphql"

	// Check injected one-shot faults before handling the request.
	for i, fault := range s.faults {
		if fault.match(r.Method, r.URL.Path, reqBody) {
			s.faults = slices.Delete(s.faults, i, i+1)
			if isWrite {
				s.writeAttempts = append(s.writeAttempts, fmt.Sprintf("%s -> %d", key, fault.status))
			}
			headers := make(http.Header)
			if s.oauthScopes != "" {
				headers.Set("X-OAuth-Scopes", s.oauthScopes)
			}
			for k, vals := range fault.headers {
				headers[k] = slices.Clone(vals)
			}
			return &http.Response{
				StatusCode: fault.status,
				Header:     headers,
				Body:       io.NopCloser(strings.NewReader(fault.body)),
			}, nil
		}
	}

	status, body, err := s.handleLocked(r.Method, r.URL.Path, reqBody)
	if err != nil {
		if isWrite {
			s.writeAttempts = append(s.writeAttempts, key+" -> err")
		}
		return nil, err
	}
	if isWrite {
		s.writeAttempts = append(s.writeAttempts, fmt.Sprintf("%s -> %d", key, status))
		if status >= 200 && status < 300 {
			s.appliedWrites = append(s.appliedWrites, key)
		}
	}

	headers := make(http.Header)
	if s.oauthScopes != "" {
		headers.Set("X-OAuth-Scopes", s.oauthScopes)
	}
	return &http.Response{
		StatusCode: status,
		Header:     headers,
		Body:       io.NopCloser(strings.NewReader(body)),
	}, nil
}

func (s *simGitHub) handleLocked(method, path string, reqBody []byte) (int, string, error) {
	orgPrefix := "/orgs/" + s.org
	reposPrefix := "/repos/" + s.org + "/"

	switch {
	case method == http.MethodGet && path == orgPrefix:
		resp := map[string]any{"plan": map[string]any{"name": "free"}}
		if s.seats > 0 {
			resp["plan"] = map[string]any{"name": "team", "seats": s.seats, "filled_seats": s.filledSeats}
		}
		if s.defaultRepoPermission != "" {
			resp["default_repository_permission"] = s.defaultRepoPermission
		}
		data, err := json.Marshal(resp)
		return http.StatusOK, string(data), err

	case method == http.MethodGet && path == "/rate_limit":
		s.rateLimitReads++
		return http.StatusOK, fmt.Sprintf(`{"resources":{"core":{"remaining":%d,"reset":%d}}}`, s.rateLimitRemaining, time.Now().Add(time.Hour).Unix()), nil

	case method == http.MethodGet && path == orgPrefix+"/organization-roles":
		s.roleReads++
		return http.StatusForbidden, `{"message":"Resource not accessible by token"}`, nil

	case method == http.MethodGet && path == orgPrefix+"/invitations":
		type wireInv struct {
			ID        int64     `json:"id"`
			Login     string    `json:"login"`
			Role      string    `json:"role"`
			CreatedAt time.Time `json:"created_at"`
		}
		out := make([]wireInv, 0, len(s.invitations))
		for _, inv := range s.invitations {
			out = append(out, wireInv{ID: inv.id, Login: inv.login, Role: inv.role, CreatedAt: inv.createdAt})
		}
		data, err := json.Marshal(out)
		return http.StatusOK, string(data), err

	case method == http.MethodPost && path == "/graphql":
		return s.handleGraphQLLocked(reqBody)

	case method == http.MethodGet && strings.HasPrefix(path, "/users/"):
		login := strings.TrimPrefix(path, "/users/")
		key := config.Key(login)
		if m, ok := s.members[key]; ok {
			return http.StatusOK, fmt.Sprintf(`{"id":%d}`, m.id), nil
		}
		if u, ok := s.externalUsers[key]; ok {
			return http.StatusOK, fmt.Sprintf(`{"id":%d}`, u.id), nil
		}
		return http.StatusNotFound, `{"message":"Not Found"}`, nil

	case method == http.MethodGet && strings.HasPrefix(path, reposPrefix) && !strings.Contains(strings.TrimPrefix(path, reposPrefix), "/"):
		repoName := strings.TrimPrefix(path, reposPrefix)
		key := config.Key(repoName)
		if alias := s.repoAliases[key]; alias != "" {
			key = config.Key(alias)
		}
		repo, ok := s.repos[key]
		if !ok {
			return http.StatusNotFound, `{"message":"Not Found"}`, nil
		}
		return http.StatusOK, fmt.Sprintf(`{"name":%q,"owner":{"login":%q}}`, repo.name, s.org), nil

	case method == http.MethodGet && strings.HasPrefix(path, reposPrefix) && strings.HasSuffix(path, "/invitations"):
		repoName := strings.TrimSuffix(strings.TrimPrefix(path, reposPrefix), "/invitations")
		repo, ok := s.repos[config.Key(repoName)]
		if !ok {
			return http.StatusNotFound, `{"message":"Not Found"}`, nil
		}
		type wireRepoInv struct {
			ID          int64     `json:"id"`
			Permissions string    `json:"permissions"`
			CreatedAt   time.Time `json:"created_at"`
			Invitee     *struct {
				ID    int64  `json:"id,omitempty"`
				Login string `json:"login"`
			} `json:"invitee"`
		}
		out := make([]wireRepoInv, 0, len(repo.invitations))
		for _, inv := range repo.invitations {
			entry := wireRepoInv{
				ID:          inv.id,
				Permissions: simPublicPermission(inv.permission),
				CreatedAt:   inv.createdAt,
			}
			if inv.login != "" {
				uid := inv.userID
				if uid == 0 {
					if m, ok := s.members[config.Key(inv.login)]; ok {
						uid = m.id
					} else if u, ok := s.externalUsers[config.Key(inv.login)]; ok {
						uid = u.id
					}
				}
				entry.Invitee = &struct {
					ID    int64  `json:"id,omitempty"`
					Login string `json:"login"`
				}{ID: uid, Login: inv.login}
			}
			out = append(out, entry)
		}
		data, err := json.Marshal(out)
		return http.StatusOK, string(data), err

	case method == http.MethodPut && strings.HasPrefix(path, orgPrefix+"/outside_collaborators/"):
		login := strings.TrimPrefix(path, orgPrefix+"/outside_collaborators/")
		key := config.Key(login)
		member, ok := s.members[key]
		if !ok {
			return http.StatusNotFound, `{"message":"member not found"}`, nil
		}
		for _, team := range s.teams {
			if _, inTeam := team.members[key]; !inTeam {
				continue
			}
			for repoKey, repo := range s.repos {
				eff := s.effectiveTeamRepoLocked(team.slug, repoKey)
				if eff == "" {
					continue
				}
				existing, has := repo.collaborators[key]
				if !has || config.Rank(eff) > config.Rank(existing.permission) {
					repo.collaborators[key] = simCollaborator{login: member.login, permission: eff}
				}
			}
			delete(team.members, key)
		}
		delete(s.members, key)
		s.externalUsers[key] = simMember{login: member.login, id: member.id}
		return http.StatusNoContent, "", nil

	case method == http.MethodDelete && strings.HasPrefix(path, orgPrefix+"/memberships/"):
		login := strings.TrimPrefix(path, orgPrefix+"/memberships/")
		key := config.Key(login)
		if _, ok := s.members[key]; ok {
			delete(s.members, key)
			for _, team := range s.teams {
				delete(team.members, key)
			}
			for _, repo := range s.repos {
				delete(repo.collaborators, key)
			}
			if s.filledSeats > 0 {
				s.filledSeats--
			}
			return http.StatusNoContent, "", nil
		}
		idx := slices.IndexFunc(s.invitations, func(inv simOrgInvite) bool { return config.Key(inv.login) == key })
		if idx >= 0 {
			s.invitations = slices.Delete(s.invitations, idx, idx+1)
			if s.filledSeats > 0 {
				s.filledSeats--
			}
			return http.StatusNoContent, "", nil
		}
		return http.StatusNotFound, `{"message":"Not Found"}`, nil

	case strings.HasPrefix(path, reposPrefix):
		rest := strings.TrimPrefix(path, reposPrefix)
		parts := strings.Split(rest, "/")
		if len(parts) == 3 && (parts[1] == "collaborators" || parts[1] == "invitations" && method == http.MethodDelete) {
			repo, ok := s.repos[config.Key(parts[0])]
			if !ok {
				return http.StatusNotFound, `{"message":"Not Found"}`, nil
			}
			if repo.archived {
				return http.StatusForbidden, `{"message":"Repository was archived so is read-only."}`, nil
			}
			if parts[1] == "invitations" {
				for i, inv := range repo.invitations {
					if fmt.Sprint(inv.id) == parts[2] {
						repo.invitations = slices.Delete(repo.invitations, i, i+1)
						return http.StatusNoContent, "", nil
					}
				}
				return http.StatusNotFound, `{"message":"Not Found"}`, nil
			}
			login := parts[2]
			key := config.Key(login)
			switch method {
			case http.MethodPut:
				var req struct {
					Permission string `json:"permission"`
				}
				if err := json.Unmarshal(reqBody, &req); err != nil {
					return http.StatusBadRequest, `{"message":"invalid json"}`, nil
				}
				repo.collaborators[key] = simCollaborator{login: login, permission: req.Permission}
				return http.StatusNoContent, "", nil
			case http.MethodDelete:
				delete(repo.collaborators, key)
				return http.StatusNoContent, "", nil
			}
		}

	case method == http.MethodPost && path == orgPrefix+"/teams":
		var req struct {
			Name          string `json:"name"`
			Description   string `json:"description"`
			Privacy       string `json:"privacy"`
			Notifications string `json:"notification_setting"`
			ParentID      *int64 `json:"parent_team_id"`
		}
		if err := json.Unmarshal(reqBody, &req); err != nil {
			return http.StatusBadRequest, `{"message":"invalid json"}`, nil
		}
		slug := simSlugify(req.Name)
		if _, exists := s.teams[slug]; exists {
			return http.StatusUnprocessableEntity, `{"message":"team already exists"}`, nil
		}
		parentSlug := ""
		if req.ParentID != nil {
			found := s.teamByIDLocked(*req.ParentID)
			if found == nil {
				return http.StatusUnprocessableEntity, `{"message":"parent team not found"}`, nil
			}
			parentSlug = found.slug
		}
		s.nextID++
		notifications := req.Notifications
		if notifications == "" {
			notifications = "notifications_enabled"
		}
		s.teams[slug] = &simTeam{
			id:            s.nextID,
			slug:          slug,
			name:          req.Name,
			description:   req.Description,
			closed:        req.Privacy != "secret",
			notifications: notifications,
			parent:        parentSlug,
			members:       map[string]simTeamMember{},
			repos:         map[string]string{},
		}
		return http.StatusCreated, fmt.Sprintf(`{"id":%d,"slug":%q}`, s.nextID, slug), nil

	case method == http.MethodPost && path == orgPrefix+"/invitations":
		var req struct {
			InviteeID int64   `json:"invitee_id"`
			Role      string  `json:"role"`
			TeamIDs   []int64 `json:"team_ids"`
		}
		if err := json.Unmarshal(reqBody, &req); err != nil {
			return http.StatusBadRequest, `{"message":"invalid json"}`, nil
		}
		login := ""
		for _, u := range s.externalUsers {
			if u.id == req.InviteeID {
				login = u.login
				break
			}
		}
		if login == "" {
			return http.StatusUnprocessableEntity, `{"message":"unknown invitee"}`, nil
		}
		for _, tid := range req.TeamIDs {
			if s.teamByIDLocked(tid) == nil {
				return http.StatusUnprocessableEntity, `{"message":"unknown team id"}`, nil
			}
		}
		if s.seats > 0 && s.filledSeats >= s.seats {
			return http.StatusUnprocessableEntity, `{"message":"no seats available"}`, nil
		}
		s.nextID++
		if s.seats > 0 {
			s.filledSeats++
		}
		s.invitations = append(s.invitations, simOrgInvite{
			id:        s.nextID,
			login:     login,
			role:      req.Role,
			teamIDs:   slices.Clone(req.TeamIDs),
			createdAt: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
		})
		return http.StatusCreated, `{}`, nil

	case strings.HasPrefix(path, orgPrefix+"/teams/"):
		return s.handleTeamWriteLocked(method, strings.TrimPrefix(path, orgPrefix+"/teams/"), reqBody)
	}

	s.t.Errorf("unexpected request %s %s", method, path)
	return http.StatusNotFound, `{"message":"unexpected request"}`, fmt.Errorf("unexpected request %s %s", method, path)
}

func (s *simGitHub) handleTeamWriteLocked(method, rest string, reqBody []byte) (int, string, error) {
	parts := strings.Split(rest, "/")
	slug := parts[0]
	team, ok := s.teams[slug]
	if !ok {
		return http.StatusNotFound, `{"message":"Not Found"}`, nil
	}

	switch {
	case len(parts) == 1 && method == http.MethodPatch:
		var req struct {
			Name          string `json:"name"`
			Description   string `json:"description"`
			Privacy       string `json:"privacy"`
			Notifications string `json:"notification_setting"`
			ParentID      *int64 `json:"parent_team_id"`
		}
		if err := json.Unmarshal(reqBody, &req); err != nil {
			return http.StatusBadRequest, `{"message":"invalid json"}`, nil
		}
		newSlug := slug
		if req.Name != "" {
			newSlug = simSlugify(req.Name)
		}
		if newSlug != slug {
			if _, exists := s.teams[newSlug]; exists {
				return http.StatusUnprocessableEntity, `{"message":"team already exists"}`, nil
			}
		}
		if req.ParentID == nil {
			team.parent = ""
		} else {
			parent := s.teamByIDLocked(*req.ParentID)
			if parent == nil {
				return http.StatusUnprocessableEntity, `{"message":"parent team not found"}`, nil
			}
			team.parent = parent.slug
		}
		team.name = req.Name
		team.description = req.Description
		team.closed = req.Privacy != "secret"
		if req.Notifications != "" {
			team.notifications = req.Notifications
		}
		if newSlug != slug {
			delete(s.teams, slug)
			team.slug = newSlug
			s.teams[newSlug] = team
			for _, other := range s.teams {
				if other.parent == slug {
					other.parent = newSlug
				}
			}
		}
		return http.StatusOK, fmt.Sprintf(`{"id":%d,"slug":%q}`, team.id, team.slug), nil

	case len(parts) == 3 && parts[1] == "memberships":
		login := parts[2]
		key := config.Key(login)
		switch method {
		case http.MethodPut:
			member, exists := s.members[key]
			if !exists {
				return http.StatusNotFound, `{"message":"member not found"}`, nil
			}
			var req struct {
				Role string `json:"role"`
			}
			if err := json.Unmarshal(reqBody, &req); err != nil {
				return http.StatusBadRequest, `{"message":"invalid json"}`, nil
			}
			team.members[key] = simTeamMember{login: member.login, maintainer: req.Role == "maintainer"}
			return http.StatusOK, `{}`, nil
		case http.MethodDelete:
			delete(team.members, key)
			return http.StatusNoContent, "", nil
		}

	case len(parts) == 4 && parts[1] == "repos" && parts[2] == s.org:
		repoKey := config.Key(parts[3])
		repo, exists := s.repos[repoKey]
		if !exists {
			return http.StatusNotFound, `{"message":"Not Found"}`, nil
		}
		if repo.archived {
			return http.StatusForbidden, `{"message":"Repository was archived so is read-only."}`, nil
		}
		switch method {
		case http.MethodPut:
			var req struct {
				Permission string `json:"permission"`
			}
			if err := json.Unmarshal(reqBody, &req); err != nil {
				return http.StatusBadRequest, `{"message":"invalid json"}`, nil
			}
			team.repos[repoKey] = req.Permission
			return http.StatusNoContent, "", nil
		case http.MethodDelete:
			delete(team.repos, repoKey)
			return http.StatusNoContent, "", nil
		}
	}

	s.t.Errorf("unexpected team request %s /orgs/%s/teams/%s", method, s.org, rest)
	return http.StatusNotFound, `{"message":"unexpected request"}`, fmt.Errorf("unexpected team request")
}

func (s *simGitHub) teamByIDLocked(id int64) *simTeam {
	for _, team := range s.teams {
		if team.id == id {
			return team
		}
	}
	return nil
}

func (s *simGitHub) userIDLocked(key string) int64 {
	if m, ok := s.members[key]; ok {
		return m.id
	}
	return s.externalUsers[key].id
}

func runCLI(t *testing.T, args ...string) string {
	t.Helper()
	var out strings.Builder
	if err := run(t.Context(), args, &out); err != nil {
		t.Fatalf("hayward %v: unexpected error: %v\n%s", args, err, out.String())
	}
	return out.String()
}

func runCLIErr(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	err := run(t.Context(), args, &out)
	if err == nil {
		t.Fatalf("hayward %v: expected error, succeeded\n%s", args, out.String())
	}
	return out.String(), err
}
