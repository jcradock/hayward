package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
)

// Offline stateful GitHub simulation for end-to-end CLI tests.
// All types, fixtures, and scenarios live in this file so the simulation is
// easy to amend or remove without touching production code.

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

func (s *simGitHub) addRepoInvitation(repo, login, permission string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	s.repos[config.Key(repo)].invitations = append(s.repos[config.Key(repo)].invitations, simRepoInvitation{
		id:         s.nextID,
		login:      login,
		permission: permission,
		createdAt:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	})
	return s.nextID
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
		if s.seats > 0 {
			return http.StatusOK, fmt.Sprintf(`{"plan":{"name":"team","seats":%d,"filled_seats":%d}}`, s.seats, s.filledSeats), nil
		}
		return http.StatusOK, `{"plan":{"name":"free"}}`, nil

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
				entry.Invitee = &struct {
					Login string `json:"login"`
				}{Login: inv.login}
			}
			out = append(out, entry)
		}
		data, err := json.Marshal(out)
		return http.StatusOK, string(data), err

	case method == http.MethodDelete && strings.HasPrefix(path, reposPrefix) && strings.Contains(path, "/invitations/"):
		rest := strings.TrimPrefix(path, reposPrefix)
		parts := strings.Split(rest, "/")
		if len(parts) == 3 && parts[1] == "invitations" {
			repo, ok := s.repos[config.Key(parts[0])]
			if !ok {
				return http.StatusNotFound, `{"message":"Not Found"}`, nil
			}
			if repo.archived {
				return http.StatusForbidden, `{"message":"Repository was archived so is read-only."}`, nil
			}
			var id int64
			if _, err := fmt.Sscanf(parts[2], "%d", &id); err != nil {
				return http.StatusBadRequest, `{"message":"invalid invitation id"}`, nil
			}
			idx := slices.IndexFunc(repo.invitations, func(inv simRepoInvitation) bool { return inv.id == id })
			if idx < 0 {
				return http.StatusNotFound, `{"message":"Not Found"}`, nil
			}
			repo.invitations = slices.Delete(repo.invitations, idx, idx+1)
			return http.StatusNoContent, "", nil
		}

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

	case strings.HasPrefix(path, reposPrefix) && strings.Contains(path, "/collaborators/"):
		rest := strings.TrimPrefix(path, reposPrefix)
		parts := strings.Split(rest, "/")
		if len(parts) == 3 && parts[1] == "collaborators" {
			repo, ok := s.repos[config.Key(parts[0])]
			if !ok {
				return http.StatusNotFound, `{"message":"Not Found"}`, nil
			}
			if repo.archived {
				return http.StatusForbidden, `{"message":"Repository was archived so is read-only."}`, nil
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
		return http.StatusOK, `{}`, nil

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

func (s *simGitHub) handleGraphQLLocked(reqBody []byte) (int, string, error) {
	var payload struct {
		Query     string
		Variables struct {
			Org string
		}
	}
	if err := json.Unmarshal(reqBody, &payload); err != nil {
		return http.StatusBadRequest, `{"message":"invalid graphql payload"}`, nil
	}
	if payload.Variables.Org != s.org {
		s.t.Errorf("unexpected GraphQL organisation %q, want %q", payload.Variables.Org, s.org)
		return http.StatusNotFound, `{"errors":[{"message":"org not found"}]}`, nil
	}

	wantsSources := strings.Contains(payload.Query, "permissionSources")
	if wantsSources {
		s.permissionSourceQueries++
	}
	// Classic tokens without admin:org must keep every GraphQL query within the
	// reviewed least-privilege field list.
	if s.oauthScopes != "" && !s.hasAdminOrgScopeLocked() {
		if err := checkReadQuery(payload.Query); err != nil {
			s.t.Errorf("least-privilege GraphQL regression: %v", err)
			return http.StatusForbidden, `{"errors":[{"message":"forbidden field"}]}`, nil
		}
	}

	switch {
	case strings.Contains(payload.Query, "membersWithRole("):
		type edge struct {
			Role string `json:"role"`
			Node struct {
				Login      string `json:"login"`
				DatabaseID int64  `json:"databaseId"`
			} `json:"node"`
		}
		edges := make([]edge, 0, len(s.members))
		for _, k := range slices.Sorted(maps.Keys(s.members)) {
			m := s.members[k]
			role := "MEMBER"
			if m.admin {
				role = "ADMIN"
			}
			e := edge{Role: role}
			e.Node.Login = m.login
			e.Node.DatabaseID = m.id
			edges = append(edges, e)
		}
		data, err := json.Marshal(map[string]any{
			"data": map[string]any{
				"organization": map[string]any{
					"membersWithRole": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						"edges":    edges,
					},
				},
			},
		})
		return http.StatusOK, string(data), err

	case strings.Contains(payload.Query, "teams("):
		nodes := make([]map[string]any, 0, len(s.teams))
		for _, slug := range slices.Sorted(maps.Keys(s.teams)) {
			team := s.teams[slug]
			privacy := "SECRET"
			if team.closed {
				privacy = "VISIBLE"
			}
			var parent any
			if team.parent != "" {
				parent = map[string]any{"slug": team.parent}
			}

			memberEdges := make([]map[string]any, 0, len(team.members))
			for _, mk := range slices.Sorted(maps.Keys(team.members)) {
				tm := team.members[mk]
				role := "MEMBER"
				if tm.maintainer {
					role = "MAINTAINER"
				}
				id := s.members[mk].id
				memberEdges = append(memberEdges, map[string]any{
					"role": role,
					"node": map[string]any{"login": tm.login, "databaseId": id},
				})
			}

			repoEdges := make([]map[string]any, 0, len(s.repos))
			for _, rk := range slices.Sorted(maps.Keys(s.repos)) {
				if eff := s.effectiveTeamRepoLocked(slug, rk); eff != "" {
					repoEdges = append(repoEdges, map[string]any{
						"permission": simGraphQLPermission(eff),
						"node":       map[string]any{"name": s.repos[rk].name},
					})
				}
			}

			nodes = append(nodes, map[string]any{
				"databaseId":          team.id,
				"slug":                team.slug,
				"name":                team.name,
				"description":         team.description,
				"privacy":             privacy,
				"notificationSetting": strings.ToUpper(team.notifications),
				"parentTeam":          parent,
				"members": map[string]any{
					"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
					"edges":    memberEdges,
				},
				"repositories": map[string]any{
					"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
					"edges":    repoEdges,
				},
			})
		}
		data, err := json.Marshal(map[string]any{
			"data": map[string]any{
				"organization": map[string]any{
					"teams": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						"nodes":    nodes,
					},
				},
			},
		})
		return http.StatusOK, string(data), err

	case strings.Contains(payload.Query, "collaborators(affiliation:DIRECT"):
		if wantsSources && s.denyPermissionSources {
			return http.StatusOK, `{"errors":[{"message":"permissionSources requires admin:org"}]}`, nil
		}
		if !wantsSources {
			if err := checkReadQuery(payload.Query); err != nil {
				s.t.Errorf("unreviewed fallback GraphQL query: %v", err)
				return http.StatusForbidden, `{"errors":[{"message":"forbidden field"}]}`, nil
			}
		}
		nodes := make([]map[string]any, 0, len(s.repos))
		for _, rk := range slices.Sorted(maps.Keys(s.repos)) {
			repo := s.repos[rk]
			edges := make([]map[string]any, 0, len(repo.collaborators))
			for _, ck := range slices.Sorted(maps.Keys(repo.collaborators)) {
				collab := repo.collaborators[ck]
				edge := map[string]any{
					"permission": simGraphQLPermission(collab.permission),
					"node":       map[string]any{"login": collab.login, "databaseId": s.userIDLocked(ck)},
				}
				if wantsSources {
					edge["permissionSources"] = []map[string]any{
						{
							"roleName": simPublicPermission(collab.permission),
							"source":   map[string]any{"__typename": "Repository"},
						},
					}
				}
				edges = append(edges, edge)
			}
			nodes = append(nodes, map[string]any{
				"name":       repo.name,
				"isArchived": repo.archived,
				"collaborators": map[string]any{
					"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
					"edges":    edges,
				},
			})
		}
		data, err := json.Marshal(map[string]any{
			"data": map[string]any{
				"organization": map[string]any{
					"repositories": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						"nodes":    nodes,
					},
				},
			},
		})
		return http.StatusOK, string(data), err
	}

	s.t.Errorf("unexpected GraphQL query: %s", payload.Query)
	return http.StatusBadRequest, `{"errors":[{"message":"unexpected query"}]}`, fmt.Errorf("unexpected graphql query")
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

func TestCLIReconcilesTeamGrant(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addTeam("core", "Core", "", true, "notifications_enabled")
	sim.addRepo("service", false)
	sim.setTeamGrant("core", "service", "push")

	runCLI(t, "--import", "--org", "acme")
	exported, err := os.ReadFile("hayward.yaml")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := config.ParseStandalone(exported)
	if err != nil {
		t.Fatalf("imported YAML invalid: %v\n%s", err, string(exported))
	}
	if got := parsed.Repos["service"].Teams["core"]; got != "push" {
		t.Fatalf("imported core grant on service = %q, want push", got)
	}
	runCLI(t, "--strict")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("import or preview wrote to GitHub: %v", writes)
	}

	// Simulate a manual elevation outside Hayward.
	sim.setTeamGrant("core", "service", "admin")
	runCLI(t)
	if _, err := runCLIErr(t, "--strict"); !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected strict error: %v", err)
	}
	if _, err := runCLIErr(t, "--apply", "--max-changes", "0"); !strings.Contains(err.Error(), "--max-changes=0") {
		t.Fatalf("expected --max-changes=0 failure, got: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 || sim.effectiveTeamRepo("core", "service") != "admin" {
		t.Fatalf("preview or blocked apply modified access: writes=%v grant=%s", writes, sim.effectiveTeamRepo("core", "service"))
	}

	runCLI(t, "--apply")
	_, attempts, applied, _, _, _ := sim.snapshotLogs()
	if len(attempts) != 1 || len(applied) != 1 || sim.effectiveTeamRepo("core", "service") != "push" {
		t.Fatalf("attempts=%v applied=%v grant=%s", attempts, applied, sim.effectiveTeamRepo("core", "service"))
	}

	sim.resetLog()
	runCLI(t, "--strict")
	runCLI(t, "--apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("rerun repeated writes: %v", writes)
	}
}

func TestCLIComplexOrgNestedTeamsAndPartialFailureRecovery(t *testing.T) {
	sim := newSimGitHub(t, "northwind")
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	sim.addMember("carol", 3, false)
	sim.addMember("dave", 4, false)
	sim.addExternalUser("eve", 5)

	// 3-level nested team hierarchy plus a secret unnested team.
	sim.addTeam("engineering", "Engineering", "", true, "notifications_enabled")
	sim.setTeamMember("engineering", "alice", true)
	sim.setTeamMember("engineering", "bob", false)

	sim.addTeam("platform", "Platform", "engineering", true, "notifications_enabled")
	sim.setTeamMember("platform", "bob", true)
	sim.setTeamMember("platform", "carol", false)

	sim.addTeam("storage", "Storage", "platform", true, "notifications_enabled")
	sim.setTeamMember("storage", "dave", false)

	sim.addTeam("security", "Security", "", false, "notifications_disabled")
	sim.setTeamMember("security", "alice", true)

	sim.addRepo("api", false)
	sim.addRepo("docs", false)
	sim.addRepo("legacy", true)

	// Parent/child/grandchild grants: docs is inherited through the hierarchy;
	// api has explicit overrides at each level.
	sim.setTeamGrant("engineering", "api", "pull")
	sim.setTeamGrant("platform", "api", "push")
	sim.setTeamGrant("storage", "api", "maintain")
	sim.setTeamGrant("engineering", "docs", "pull")
	sim.setTeamGrant("engineering", "legacy", "pull")

	// Phase 1: Import, verify structural hierarchy & inheritance elision, validate offline, strict preview.
	runCLI(t, "--import", "--org", "northwind")
	exported, err := os.ReadFile("hayward.yaml")
	if err != nil {
		t.Fatal(err)
	}
	imported, err := config.ParseStandalone(exported)
	if err != nil {
		t.Fatalf("imported YAML invalid: %v\n%s", err, string(exported))
	}
	if imported.Teams["platform"].Parent != "engineering" || imported.Teams["storage"].Parent != "platform" {
		t.Fatalf("nested team parents not preserved: %+v", imported.Teams)
	}
	if imported.Teams["security"].Privacy != "secret" || imported.Teams["security"].Notifications != "notifications_disabled" {
		t.Fatalf("secret team settings not preserved: %+v", imported.Teams["security"])
	}
	if got := imported.Repos["docs"].Teams; len(got) != 1 || got["engineering"] != "pull" {
		t.Fatalf("expected only root engineering grant on docs (inherited grants elided), got %v", got)
	}
	if got := imported.Repos["api"].Teams; got["engineering"] != "pull" || got["platform"] != "push" || got["storage"] != "maintain" {
		t.Fatalf("unexpected api grants: %v", got)
	}
	if got := imported.Repos["legacy"].Teams; got["engineering"] != "pull" {
		t.Fatalf("archived repo grant not imported: %v", got)
	}

	reqs, writes, _, roleReads, rateLimitReads, sourceQueries := sim.snapshotLogs()
	if len(writes) != 0 || roleReads != 0 || rateLimitReads != 0 || sourceQueries != 0 {
		t.Fatalf("import violated least-privilege reads: writes=%v roles=%d rateLimit=%d permissionSources=%d", writes, roleReads, rateLimitReads, sourceQueries)
	}
	if slices.Contains(reqs, "GET /repos/northwind/legacy/invitations") {
		t.Fatal("import requested invitations for an archived repository")
	}

	sim.resetLog()
	t.Setenv("GITHUB_TOKEN", "")
	runCLI(t, "--validate")
	if reqs, _, _, _, _, _ := sim.snapshotLogs(); len(reqs) != 0 {
		t.Fatalf("--validate contacted GitHub: %v", reqs)
	}
	t.Setenv("GITHUB_TOKEN", sim.token)
	runCLI(t, "--strict")
	if _, writes, _, roleReads, _, _ := sim.snapshotLogs(); len(writes) != 0 || roleReads != 0 {
		t.Fatalf("strict preview wrote or read roles: writes=%v roleReads=%d", writes, roleReads)
	}

	// Phase 2: Declare a new nested branch (engineering -> infra -> deploy),
	// invite eve into deploy, and inject live drift on existing teams/repos.
	desiredYAML := `version: 1
organization: northwind
members:
  alice: {role: admin, id: 1}
  bob: {id: 2}
  carol: {id: 3}
  dave: {id: 4}
  eve: {}
teams:
  engineering:
    name: Engineering
    maintainers: [alice]
    members: [bob]
  platform:
    name: Platform
    parent: engineering
    maintainers: [bob]
    members: [carol]
  storage:
    name: Storage
    parent: platform
    members: [dave]
  infra:
    name: Infra
    parent: engineering
    maintainers: [bob]
  deploy:
    name: Deploy
    parent: infra
    members: [carol, eve]
  security:
    name: Security
    privacy: secret
    notification_setting: notifications_disabled
    maintainers: [alice]
repositories:
  api:
    teams:
      engineering: read
      platform: write
      storage: maintain
      deploy: write
  docs:
    teams:
      engineering: read
  legacy:
    teams:
      engineering: read
`
	if err := os.WriteFile("hayward.yaml", []byte(desiredYAML), 0600); err != nil {
		t.Fatal(err)
	}
	// Live drift outside Hayward: storage elevated on api, platform given a direct
	// override on docs (which should revert to inherited read from engineering),
	// and dave added to secret security team.
	sim.setTeamGrant("storage", "api", "admin")
	sim.setTeamGrant("platform", "docs", "push")
	sim.setTeamMember("security", "dave", false)

	sim.resetLog()
	runCLI(t)
	if _, err := runCLIErr(t, "--strict"); !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected strict error: %v", err)
	}
	if _, err := runCLIErr(t, "--apply", "--max-removals", "0"); !strings.Contains(err.Error(), "--max-removals=0") {
		t.Fatalf("expected --max-removals=0 failure, got: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("preview or removal-capped apply wrote to GitHub: %v", writes)
	}

	// Phase 3: Partial failure during apply.
	// Inject a transient 502 on POST creating team "Deploy" (POST is not retried).
	// Parent "Infra" creation and independent drift fixes should succeed while
	// Deploy and its dependent changes (inviting eve, adding carol, api grant) fail.
	deployFaultHits := 0
	sim.failOnce(func(method, path string, body []byte) bool {
		if method == http.MethodPost && path == "/orgs/northwind/teams" && strings.Contains(string(body), `"Deploy"`) {
			deployFaultHits++
			return true
		}
		return false
	}, http.StatusBadGateway, nil, `{"message":"temporary upstream failure"}`)

	sim.resetLog()
	_, err = runCLIErr(t, "--apply")
	if !strings.Contains(err.Error(), "502") || strings.Count(err.Error(), "team deploy was not created") != 3 {
		t.Fatalf("expected 502 and 3 refused dependent writes for deploy, got: %v", err)
	}

	_, run1Attempts, run1Applied, _, _, _ := sim.snapshotLogs()
	if deployFaultHits != 1 {
		t.Fatalf("expected deploy creation 502 fault exactly once, got %d", deployFaultHits)
	}
	wantRun1Attempts := []string{
		"POST /orgs/northwind/teams -> 201",
		"POST /orgs/northwind/teams -> 502",
		"PUT /orgs/northwind/teams/infra/memberships/bob -> 200",
		"DELETE /orgs/northwind/teams/security/memberships/dave -> 204",
		"PUT /orgs/northwind/teams/storage/repos/northwind/api -> 204",
		"DELETE /orgs/northwind/teams/platform/repos/northwind/docs -> 204",
	}
	if !slices.Equal(run1Attempts, wantRun1Attempts) {
		t.Fatalf("run 1 attempted writes =\n  %v\nwant:\n  %v", run1Attempts, wantRun1Attempts)
	}
	wantRun1Applied := []string{
		"POST /orgs/northwind/teams",
		"PUT /orgs/northwind/teams/infra/memberships/bob",
		"DELETE /orgs/northwind/teams/security/memberships/dave",
		"PUT /orgs/northwind/teams/storage/repos/northwind/api",
		"DELETE /orgs/northwind/teams/platform/repos/northwind/docs",
	}
	if !slices.Equal(run1Applied, wantRun1Applied) {
		t.Fatalf("run 1 applied writes = %v, want %v", run1Applied, wantRun1Applied)
	}
	// Verify partial state persisted accurately, including platform falling back to
	// its inherited read grant on docs from engineering.
	sim.mu.Lock()
	infraTeam, hasInfra := sim.teams["infra"]
	_, hasDeploy := sim.teams["deploy"]
	_, daveInSecurity := sim.teams["security"].members["dave"]
	inviteCount := len(sim.invitations)
	sim.mu.Unlock()
	if !hasInfra || infraTeam.parent != "engineering" || !infraTeam.members["bob"].maintainer {
		t.Fatalf("infra team not partially reconciled: %+v", infraTeam)
	}
	if hasDeploy || daveInSecurity || inviteCount != 0 || sim.effectiveTeamRepo("storage", "api") != "maintain" || sim.effectiveTeamRepo("platform", "docs") != "pull" {
		t.Fatalf("unexpected partial state: hasDeploy=%v daveInSecurity=%v invites=%d storageOnAPI=%s platformOnDocs=%s", hasDeploy, daveInSecurity, inviteCount, sim.effectiveTeamRepo("storage", "api"), sim.effectiveTeamRepo("platform", "docs"))
	}

	// Preview must still report drift until recovery finishes.
	sim.resetLog()
	if _, err := runCLIErr(t, "--strict"); !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected strict error after partial failure: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("strict check after partial failure wrote: %v", writes)
	}

	// Phase 4: Recovery apply must complete only the remaining changes without repeating writes.
	sim.resetLog()
	runCLI(t, "--apply")
	_, run2Attempts, run2Applied, _, _, _ := sim.snapshotLogs()
	wantRun2Attempts := []string{
		"POST /orgs/northwind/teams -> 201",
		"POST /orgs/northwind/invitations -> 201",
		"PUT /orgs/northwind/teams/deploy/memberships/carol -> 200",
		"PUT /orgs/northwind/teams/deploy/repos/northwind/api -> 204",
	}
	wantRun2Applied := []string{
		"POST /orgs/northwind/teams",
		"POST /orgs/northwind/invitations",
		"PUT /orgs/northwind/teams/deploy/memberships/carol",
		"PUT /orgs/northwind/teams/deploy/repos/northwind/api",
	}
	if !slices.Equal(run2Attempts, wantRun2Attempts) || !slices.Equal(run2Applied, wantRun2Applied) {
		t.Fatalf("recovery writes repeated or unexpected:\n  attempts=%v (want %v)\n  applied=%v (want %v)", run2Attempts, wantRun2Attempts, run2Applied, wantRun2Applied)
	}

	sim.mu.Lock()
	deployTeam := sim.teams["deploy"]
	var eveInvite *simOrgInvite
	if len(sim.invitations) == 1 {
		inv := sim.invitations[0]
		eveInvite = &inv
	}
	sim.mu.Unlock()
	if deployTeam == nil || deployTeam.parent != "infra" || deployTeam.members["carol"].login != "carol" {
		t.Fatalf("deploy team not properly created/populated: %+v", deployTeam)
	}
	if eveInvite == nil || eveInvite.login != "eve" || !slices.Equal(eveInvite.teamIDs, []int64{deployTeam.id}) {
		t.Fatalf("unexpected eve invitation: %+v (deploy id=%d)", eveInvite, deployTeam.id)
	}
	if sim.effectiveTeamRepo("deploy", "api") != "push" || sim.effectiveTeamRepo("deploy", "docs") != "pull" {
		t.Fatalf("unexpected deploy repo permissions: api=%s docs=%s", sim.effectiveTeamRepo("deploy", "api"), sim.effectiveTeamRepo("deploy", "docs"))
	}

	// Phase 5: Convergence without repeat writes, both before and after invite acceptance.
	sim.resetLog()
	runCLI(t, "--strict")
	runCLI(t, "--apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("converged rerun wrote to GitHub: %v", writes)
	}

	sim.acceptOrgInvite("eve")
	sim.resetLog()
	runCLI(t, "--strict")
	runCLI(t, "--apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("post-acceptance rerun wrote to GitHub: %v", writes)
	}
	sim.mu.Lock()
	_, eveActive := sim.members["eve"]
	_, eveInDeploy := sim.teams["deploy"].members["eve"]
	sim.mu.Unlock()
	if !eveActive || !eveInDeploy {
		t.Fatalf("eve missing after acceptance: active=%v inDeploy=%v", eveActive, eveInDeploy)
	}
}

func TestCLIRateLimitPartialApplyAndRecovery(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	sim.addMember("carol", 3, false)
	sim.addMember("dave", 4, false)

	sim.addTeam("engineering", "Engineering", "", true, "notifications_enabled")
	sim.setTeamMember("engineering", "alice", true)

	sim.addTeam("platform", "Platform", "engineering", true, "notifications_enabled")
	sim.setTeamMember("platform", "bob", true)
	sim.setTeamMember("platform", "carol", false)

	sim.addTeam("storage", "Storage", "platform", true, "notifications_enabled")
	sim.setTeamMember("storage", "dave", false)

	sim.addRepo("service", false)
	sim.addRepo("docs", false)
	sim.setTeamGrant("engineering", "docs", "pull")
	sim.setTeamGrant("platform", "service", "push")

	// Start from a clean imported baseline.
	runCLI(t, "--import", "--org", "acme")
	runCLI(t, "--strict")

	// Reparent storage directly under engineering and promote carol on platform,
	// while live GitHub also drifts (dave added to platform, platform elevated on service).
	updatedYAML := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  bob: {id: 2}
  carol: {id: 3}
  dave: {id: 4}
teams:
  engineering:
    name: Engineering
    maintainers: [alice]
  platform:
    name: Platform
    parent: engineering
    maintainers: [bob, carol]
  storage:
    name: Storage
    parent: engineering
    members: [dave]
repositories:
  docs:
    teams:
      engineering: read
  service:
    teams:
      platform: write
`
	if err := os.WriteFile("hayward.yaml", []byte(updatedYAML), 0600); err != nil {
		t.Fatal(err)
	}
	sim.setTeamMember("platform", "dave", false)
	sim.setTeamGrant("platform", "service", "admin")

	// Safety limits block writes before any mutation starts.
	sim.resetLog()
	if _, err := runCLIErr(t, "--apply", "--max-changes", "2"); !strings.Contains(err.Error(), "--max-changes=2") {
		t.Fatalf("expected --max-changes=2 failure, got: %v", err)
	}
	if _, err := runCLIErr(t, "--apply", "--max-removals", "0"); !strings.Contains(err.Error(), "--max-removals=0") {
		t.Fatalf("expected --max-removals=0 failure, got: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("limit-blocked apply wrote to GitHub: %v", writes)
	}

	// Inject a rate limit exceeding --max-wait on the 2nd planned write so Apply
	// stops mid-plan without attempting the 3rd and 4th writes.
	rateLimitHeaders := http.Header{"Retry-After": []string{"120"}}
	sim.failOnce(func(method, path string, _ []byte) bool {
		return method == http.MethodPut && path == "/orgs/acme/teams/platform/memberships/carol"
	}, http.StatusTooManyRequests, rateLimitHeaders, `{"message":"API rate limit exceeded"}`)

	sim.resetLog()
	if _, err := runCLIErr(t, "--apply", "--max-wait", "1s"); !strings.Contains(err.Error(), "--max-wait") {
		t.Fatalf("expected rate-limit --max-wait stop error, got: %v", err)
	}

	_, run1Attempts, run1Applied, _, _, _ := sim.snapshotLogs()
	wantRun1Attempts := []string{
		"PATCH /orgs/acme/teams/storage -> 200",
		"PUT /orgs/acme/teams/platform/memberships/carol -> 429",
	}
	wantRun1Applied := []string{"PATCH /orgs/acme/teams/storage"}
	if !slices.Equal(run1Attempts, wantRun1Attempts) || !slices.Equal(run1Applied, wantRun1Applied) {
		t.Fatalf("rate-limited apply did not stop cleanly:\n  attempts=%v (want %v)\n  applied=%v (want %v)", run1Attempts, wantRun1Attempts, run1Applied, wantRun1Applied)
	}

	// Storage has already been reparented under engineering, so it still inherits
	// docs from engineering but no longer inherits service from platform.
	sim.mu.Lock()
	storageParent := sim.teams["storage"].parent
	carolMaintainer := sim.teams["platform"].members["carol"].maintainer
	_, daveStillInPlatform := sim.teams["platform"].members["dave"]
	sim.mu.Unlock()
	if storageParent != "engineering" || carolMaintainer || !daveStillInPlatform || sim.effectiveTeamRepo("platform", "service") != "admin" {
		t.Fatalf("unexpected mid-recovery state: storageParent=%s carolMaint=%v daveInPlatform=%v platformService=%s", storageParent, carolMaintainer, daveStillInPlatform, sim.effectiveTeamRepo("platform", "service"))
	}
	if sim.effectiveTeamRepo("storage", "docs") != "pull" || sim.effectiveTeamRepo("storage", "service") != "" {
		t.Fatalf("reparented inheritance mismatch: docs=%q service=%q", sim.effectiveTeamRepo("storage", "docs"), sim.effectiveTeamRepo("storage", "service"))
	}

	sim.resetLog()
	if _, err := runCLIErr(t, "--strict"); !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected strict error after rate-limit stop: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("strict check after rate-limit stop wrote: %v", writes)
	}

	// Recovery run completes only the 3 unfinished writes without repeating PATCH storage.
	sim.resetLog()
	runCLI(t, "--apply", "--max-wait", "1s")
	_, run2Attempts, run2Applied, _, _, _ := sim.snapshotLogs()
	wantRun2Attempts := []string{
		"PUT /orgs/acme/teams/platform/memberships/carol -> 200",
		"DELETE /orgs/acme/teams/platform/memberships/dave -> 204",
		"PUT /orgs/acme/teams/platform/repos/acme/service -> 204",
	}
	wantRun2Applied := []string{
		"PUT /orgs/acme/teams/platform/memberships/carol",
		"DELETE /orgs/acme/teams/platform/memberships/dave",
		"PUT /orgs/acme/teams/platform/repos/acme/service",
	}
	if !slices.Equal(run2Attempts, wantRun2Attempts) || !slices.Equal(run2Applied, wantRun2Applied) {
		t.Fatalf("recovery writes unexpected:\n  attempts=%v (want %v)\n  applied=%v (want %v)", run2Attempts, wantRun2Attempts, run2Applied, wantRun2Applied)
	}

	// Final convergence check: no writes on strict preview or repeated apply.
	sim.resetLog()
	runCLI(t, "--strict")
	runCLI(t, "--apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("converged rerun wrote to GitHub: %v", writes)
	}
	sim.mu.Lock()
	carolMaintainer = sim.teams["platform"].members["carol"].maintainer
	_, daveStillInPlatform = sim.teams["platform"].members["dave"]
	sim.mu.Unlock()
	if !carolMaintainer || daveStillInPlatform || sim.effectiveTeamRepo("platform", "service") != "push" {
		t.Fatalf("final state mismatch: carolMaint=%v daveInPlatform=%v platformService=%s", carolMaintainer, daveStillInPlatform, sim.effectiveTeamRepo("platform", "service"))
	}
}

func TestCLILeastPrivilegeReadsAndSafetyGuards(t *testing.T) {
	t.Run("classic read:org and repo token", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.oauthScopes = "read:org, repo"
		sim.addMember("alice", 1, true)
		sim.addTeam("engineering", "Engineering", "", true, "notifications_enabled")
		sim.addTeam("platform", "Platform", "engineering", true, "notifications_enabled")
		sim.setTeamMember("engineering", "alice", true)
		sim.addRepo("service", false)
		sim.addRepo("archive", true)
		sim.setTeamGrant("engineering", "service", "pull")
		sim.setTeamGrant("engineering", "archive", "pull")

		// Ordinary import never touches org roles, rate limit, permissionSources, or archived repo invitations.
		runCLI(t, "--import", "--org", "acme")
		reqs, writes, _, roleReads, rateLimitReads, sourceQueries := sim.snapshotLogs()
		if len(writes) != 0 || roleReads != 0 || rateLimitReads != 0 || sourceQueries != 0 {
			t.Fatalf("import exceeded least-privilege reads: writes=%v roles=%d rateLimit=%d permissionSources=%d", writes, roleReads, rateLimitReads, sourceQueries)
		}
		if slices.Contains(reqs, "GET /repos/acme/archive/invitations") {
			t.Fatal("import queried invitations for archived repository")
		}

		// Offline validation needs no token and makes zero HTTP calls.
		sim.resetLog()
		t.Setenv("GITHUB_TOKEN", "")
		runCLI(t, "--validate")
		if reqs, _, _, _, _, _ := sim.snapshotLogs(); len(reqs) != 0 {
			t.Fatalf("--validate made HTTP requests: %v", reqs)
		}
		t.Setenv("GITHUB_TOKEN", sim.token)

		// Strict preview with --check-invitations stays read-only and skips archived repos and org roles.
		sim.resetLog()
		runCLI(t, "--strict", "--check-invitations")
		reqs, writes, _, roleReads, rateLimitReads, sourceQueries = sim.snapshotLogs()
		if len(writes) != 0 || roleReads != 0 || rateLimitReads != 0 || sourceQueries != 0 {
			t.Fatalf("strict preview exceeded least-privilege reads: writes=%v roles=%d rateLimit=%d permissionSources=%d", writes, roleReads, rateLimitReads, sourceQueries)
		}
		if slices.Contains(reqs, "GET /repos/acme/archive/invitations") {
			t.Fatal("preview queried invitations for archived repository")
		}

		// Explicit --include-roles fails cleanly under a least-privilege token without emitting YAML.
		sim.resetLog()
		out, err := runCLIErr(t, "--import", "--org", "acme", "--include-roles", "--output", "roles.yaml")
		if out != "" || !strings.Contains(err.Error(), "organisation roles") {
			t.Fatalf("expected organisation roles error with empty stdout, got err=%v out=%q", err, out)
		}
		if _, statErr := os.Stat("roles.yaml"); !os.IsNotExist(statErr) {
			t.Fatalf("failed import created roles.yaml: %v", statErr)
		}
		if _, writes, _, roleReads, _, _ := sim.snapshotLogs(); len(writes) != 0 || roleReads == 0 {
			t.Fatalf("expected role read attempt and no writes: writes=%v roleReads=%d", writes, roleReads)
		}

		// Attempting to modify an archived repo blocks apply before any writes occur.
		blockedYAML := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
teams:
  engineering:
    name: Engineering
    maintainers: [alice]
  platform:
    name: Platform
    parent: engineering
repositories:
  service:
    teams:
      engineering: read
  archive:
    teams:
      engineering: write
`
		if err := os.WriteFile("hayward.yaml", []byte(blockedYAML), 0600); err != nil {
			t.Fatal(err)
		}
		sim.resetLog()
		out, err = runCLIErr(t, "--apply")
		if !strings.Contains(err.Error(), "blocked") || !strings.Contains(out, "repository archive is archived") {
			t.Fatalf("expected archived-repo blocker, got err=%v\n%s", err, out)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("archived-repo blocked apply wrote to GitHub: %v", writes)
		}
	})

	t.Run("scopeless token permissionSources fallback and ambiguous collaborator guard", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.oauthScopes = ""
		sim.denyPermissionSources = true
		sim.addMember("alice", 1, true)
		sim.addTeam("core", "Core", "", true, "notifications_enabled")
		sim.setTeamMember("core", "alice", true)
		sim.addRepo("service", false)
		sim.setTeamGrant("core", "service", "push")

		// Without direct collaborators, fallback without permissionSources succeeds for import and preview.
		runCLI(t, "--import", "--org", "acme")
		_, writes, _, roleReads, _, sourceQueries := sim.snapshotLogs()
		if len(writes) != 0 || roleReads != 0 || sourceQueries != 1 {
			t.Fatalf("unexpected fallback behavior: writes=%v roles=%d sourceQueries=%d", writes, roleReads, sourceQueries)
		}
		sim.resetLog()
		runCLI(t, "--strict")
		if _, writes, _, _, _, sourceQueries := sim.snapshotLogs(); len(writes) != 0 || sourceQueries != 1 {
			t.Fatalf("strict preview fallback mismatch: writes=%v sourceQueries=%d", writes, sourceQueries)
		}

		// When a direct collaborator exists and permissionSources is unavailable,
		// import refuses to emit ambiguous YAML and apply blocks with zero writes.
		sim.setCollaborator("service", "guest", "pull")
		sim.resetLog()
		out, err := runCLIErr(t, "--import", "--org", "acme", "--output", "ambiguous.yaml")
		if out != "" || !strings.Contains(err.Error(), "cannot verify direct access for guest") {
			t.Fatalf("expected ambiguous collaborator import error with empty stdout, got err=%v out=%q", err, out)
		}
		if _, statErr := os.Stat("ambiguous.yaml"); !os.IsNotExist(statErr) {
			t.Fatalf("failed import created ambiguous.yaml: %v", statErr)
		}
		out, err = runCLIErr(t, "--apply")
		if !strings.Contains(err.Error(), "blocked") || !strings.Contains(out, "cannot verify direct access for guest") {
			t.Fatalf("expected ambiguous collaborator blocker, got err=%v\n%s", err, out)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("ambiguous direct collaborator did not block writes: %v", writes)
		}
	})
}

func TestCLIConvertMemberConvergesAcrossManagedAndUnmanagedRepos(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("guest", 2, false)
	sim.addTeam("core", "Core", "", true, "notifications_enabled")
	sim.setTeamMember("core", "alice", true)
	sim.setTeamMember("core", "guest", false)
	sim.addRepo("app", false)
	sim.addRepo("secret", false)
	sim.addRepo("side", false)
	sim.setTeamGrant("core", "app", "push")
	sim.setTeamGrant("core", "secret", "admin")
	sim.setTeamGrant("core", "side", "pull")
	sim.setCollaborator("app", "guest", "pull")
	sim.setCollaborator("secret", "guest", "push")

	cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
teams:
  core:
    name: Core
    maintainers: [alice]
repositories:
  app:
    teams:
      core: write
    collaborators:
      guest: read
  secret:
    teams:
      core: admin
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	sim.resetLog()
	runCLI(t, "--apply")
	sim.mu.Lock()
	_, guestIsMember := sim.members["guest"]
	appCollab, hasApp := sim.repos["app"].collaborators["guest"]
	_, hasSecret := sim.repos["secret"].collaborators["guest"]
	_, hasSide := sim.repos["side"].collaborators["guest"]
	sim.mu.Unlock()
	if guestIsMember || !hasApp || appCollab.permission != "pull" || hasSecret || !hasSide {
		t.Fatalf("unexpected post-conversion state: member=%v app=%v/%q secret=%v side=%v", guestIsMember, hasApp, appCollab.permission, hasSecret, hasSide)
	}

	sim.resetLog()
	runCLI(t, "--strict")
	runCLI(t, "--apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("converged rerun wrote to GitHub: %v", writes)
	}

	sim2 := newSimGitHub(t, "acme")
	sim2.oauthScopes = "admin:org, repo"
	sim2.addMember("alice", 1, true)
	sim2.addMember("bob", 2, false)
	sim2.addTeam("a", "A", "", true, "notifications_enabled")
	sim2.addTeam("b", "B", "", true, "notifications_enabled")
	sim2.addTeam("z", "Z", "b", true, "notifications_enabled")
	sim2.setTeamMember("z", "bob", false)
	sim2.addRepo("app", false)
	sim2.setCollaborator("app", "bob", "pull")
	sim2.addRepo("secret", false)
	sim2.setTeamGrant("a", "secret", "admin")
	cfg2 := `version: 1
organization: acme
members:
  alice: {role: admin}
teams:
  a: {name: A}
  b: {name: B, parent: a}
  z: {name: Z, parent: b}
repositories:
  app:
    collaborators: {bob: read}
  secret:
    teams: {a: admin}
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg2), 0600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "--apply")
	sim2.mu.Lock()
	_, bobOnSecret := sim2.repos["secret"].collaborators["bob"]
	sim2.mu.Unlock()
	if bobOnSecret {
		t.Fatal("converted member retained admin on secret via ancestor reparenting")
	}
	sim2.resetLog()
	runCLI(t, "--strict")
	if _, writes, _, _, _, _ := sim2.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("converged rerun wrote to GitHub: %v", writes)
	}
}

func TestCLIPendingInvitationMismatchesBlockAndMatchingWaits(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addExternalUser("newuser", 2)
	sim.addExternalUser("guest", 3)
	sim.addRepo("app", false)
	sim.invitations = []simOrgInvite{{id: 10, login: "newuser", role: "admin", createdAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}
	sim.repos["app"].invitations = []simRepoInvitation{{id: 20, login: "guest", permission: "admin", createdAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}

	cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  newuser: {role: member}
repositories:
  app:
    collaborators:
      guest: read
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	sim.resetLog()
	out, err := runCLIErr(t, "--strict")
	if !strings.Contains(err.Error(), "blocked") || !strings.Contains(out, "newuser") || !strings.Contains(out, "guest") {
		t.Fatalf("expected strict preview to block on mismatched invitations, got err=%v\n%s", err, out)
	}
	out, err = runCLIErr(t, "--apply")
	if !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected apply to refuse mismatched invitations, got err=%v\n%s", err, out)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("blocked invitation mismatch wrote to GitHub: %v", writes)
	}

	sim.invitations[0].role = "direct_member"
	sim.repos["app"].invitations[0].permission = "pull"
	sim.resetLog()
	out = runCLI(t, "--strict")
	if !strings.Contains(out, "WAITING (2)") {
		t.Fatalf("expected matching invitations in WAITING, got:\n%s", out)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("matching invitations wrote to GitHub: %v", writes)
	}
}

func TestCLIOnlyInvitesUsesActualSeatsAndExistingTeams(t *testing.T) {
	t.Run("phantom seat from filtered removal blocks preview and apply identically", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.seats = 2
		sim.filledSeats = 2
		sim.addMember("alice", 1, true)
		sim.addMember("departing", 2, false)
		sim.addExternalUser("newuser", 3)

		cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  newuser: {}
`
		if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}

		sim.resetLog()
		previewOut, previewErr := runCLIErr(t, "--only-invites")
		if !strings.Contains(previewErr.Error(), "blocked") || !strings.Contains(previewOut, "no seat left to invite newuser") {
			t.Fatalf("expected --only-invites preview to block for 0 actual seats, got err=%v\n%s", previewErr, previewOut)
		}
		if strings.Contains(previewOut, "invite newuser as") {
			t.Fatalf("preview must not plan invite when 0 actual seats exist:\n%s", previewOut)
		}

		applyOut, applyErr := runCLIErr(t, "--only-invites", "--apply")
		if !strings.Contains(applyErr.Error(), "blocked") || !strings.Contains(applyOut, "no seat left to invite newuser") {
			t.Fatalf("expected --only-invites --apply to block identically, got err=%v\n%s", applyErr, applyOut)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("blocked --only-invites wrote to GitHub: %v", writes)
		}
	})

	t.Run("blocks missing team required by new invite and leaves unrelated missing teams out of scope", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.seats = 5
		sim.filledSeats = 1
		sim.addMember("alice", 1, true)
		sim.addExternalUser("newuser", 3)
		core := sim.addTeam("core", "Core", "", true, "notifications_enabled")
		sim.setTeamMember("core", "alice", true)

		blockedCfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  newuser: {}
teams:
  core:
    name: Core
    maintainers: [alice]
    members: [newuser]
  graviton:
    name: Graviton
    members: [newuser]
`
		if err := os.WriteFile("hayward.yaml", []byte(blockedCfg), 0600); err != nil {
			t.Fatal(err)
		}

		sim.resetLog()
		previewOut, previewErr := runCLIErr(t, "--only-invites")
		if !strings.Contains(previewErr.Error(), "blocked") || !strings.Contains(previewOut, "graviton") {
			t.Fatalf("expected --only-invites preview to block for missing team graviton, got err=%v\n%s", previewErr, previewOut)
		}
		applyOut, applyErr := runCLIErr(t, "--only-invites", "--json", "--apply")
		if !strings.Contains(applyErr.Error(), "blocked") || !strings.Contains(applyOut, "graviton") {
			t.Fatalf("expected --only-invites --json --apply to block identically, got err=%v\n%s", applyErr, applyOut)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("blocked --only-invites wrote to GitHub: %v", writes)
		}

		allowedCfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  newuser: {}
teams:
  core:
    name: Core
    maintainers: [alice]
    members: [newuser]
  unrelated:
    name: Unrelated
    maintainers: [alice]
`
		if err := os.WriteFile("hayward.yaml", []byte(allowedCfg), 0600); err != nil {
			t.Fatal(err)
		}

		sim.resetLog()
		previewOut = runCLI(t, "--only-invites")
		if !strings.Contains(previewOut, "+ invite newuser as a member, joining core") || strings.Contains(previewOut, "unrelated") {
			t.Fatalf("preview must list only existing team core, got:\n%s", previewOut)
		}
		previewJSON := runCLI(t, "--only-invites", "--json")
		if !strings.Contains(previewJSON, `"teams": [`) || !strings.Contains(previewJSON, `"core"`) || strings.Contains(previewJSON, "unrelated") {
			t.Fatalf("JSON preview must list only existing team core, got:\n%s", previewJSON)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("preview wrote to GitHub: %v", writes)
		}

		applyOut = runCLI(t, "--only-invites", "--apply")
		if !strings.Contains(applyOut, "done: invite newuser as a member, joining core") {
			t.Fatalf("apply output did not match preview:\n%s", applyOut)
		}
		sim.mu.Lock()
		invs := slices.Clone(sim.invitations)
		_, unrelatedCreated := sim.teams["unrelated"]
		sim.mu.Unlock()
		if unrelatedCreated || len(invs) != 1 || invs[0].login != "newuser" || !slices.Equal(invs[0].teamIDs, []int64{core.id}) {
			t.Fatalf("unexpected post-apply invite state: unrelatedCreated=%v invs=%+v", unrelatedCreated, invs)
		}
	})
}

func TestCLIInheritedTeamGrantsConvergeInOneRun(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addTeam("engineering", "Engineering", "", true, "notifications_enabled")
	sim.addTeam("platform", "Platform", "engineering", true, "notifications_enabled")
	sim.addTeam("storage", "Storage", "platform", true, "notifications_enabled")
	sim.setTeamMember("engineering", "alice", true)
	sim.addRepo("app", false)
	sim.addRepo("docs", false)
	sim.addRepo("infra", false)
	sim.setTeamGrant("engineering", "app", "push")
	sim.setTeamGrant("engineering", "docs", "admin")
	sim.setTeamGrant("engineering", "infra", "push")

	cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
teams:
  engineering:
    name: Engineering
    maintainers: [alice]
  platform:
    name: Platform
  storage:
    name: Storage
    parent: platform
repositories:
  app:
    teams:
      platform: write
  docs:
    teams:
      engineering: read
      storage: write
  infra:
    teams:
      engineering: write
      storage: write
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	sim.resetLog()
	runCLI(t, "--apply")
	if got := sim.effectiveTeamRepo("engineering", "app"); got != "" {
		t.Fatalf("engineering app = %q, want empty", got)
	}
	if got := sim.effectiveTeamRepo("platform", "app"); got != "push" {
		t.Fatalf("platform app = %q, want push", got)
	}
	if got := sim.effectiveTeamRepo("storage", "app"); got != "push" {
		t.Fatalf("storage app = %q, want push (inherited from platform)", got)
	}
	if got := sim.effectiveTeamRepo("engineering", "docs"); got != "pull" {
		t.Fatalf("engineering docs = %q, want pull", got)
	}
	if got := sim.effectiveTeamRepo("storage", "docs"); got != "push" {
		t.Fatalf("storage docs = %q, want push", got)
	}
	if got := sim.effectiveTeamRepo("engineering", "infra"); got != "push" {
		t.Fatalf("engineering infra = %q, want push", got)
	}
	if got := sim.effectiveTeamRepo("storage", "infra"); got != "push" {
		t.Fatalf("storage infra = %q, want push", got)
	}

	sim.resetLog()
	runCLI(t, "--strict")
	runCLI(t, "--apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("second run repeated writes after convergence: %v", writes)
	}
}

func TestCLIPartialManagementRoundTrip(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "read:org, admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	sim.addMember("carol", 3, false)
	sim.addExternalUser("guest-keep", 10)
	sim.addExternalUser("guest-drop", 11)
	sim.addExternalUser("inv-drop", 12)
	sim.addExternalUser("inv-keep", 13)

	sim.addTeam("platform", "Platform", "", true, "notifications_enabled")
	sim.setTeamMember("platform", "alice", true)
	sim.setTeamMember("platform", "carol", false)
	legacy := sim.addTeam("legacy", "Legacy", "", false, "notifications_disabled")
	legacy.description = "Preserved external team"
	sim.setTeamMember("legacy", "bob", true)
	sim.addTeam("external-ops", "External Ops", "", true, "notifications_enabled")
	sim.setTeamMember("external-ops", "carol", false)

	sim.addRepo("api", false)
	sim.addRepo("docs", false)
	sim.addRepo("other", false)
	sim.setTeamGrant("platform", "api", "admin")
	sim.setTeamGrant("legacy", "api", "maintain")
	sim.setTeamGrant("external-ops", "api", "push")
	sim.setTeamGrant("platform", "other", "push")
	sim.setTeamGrant("legacy", "other", "admin")
	sim.setCollaborator("api", "guest-keep", "pull")
	sim.setCollaborator("api", "guest-drop", "push")
	sim.setCollaborator("other", "guest-keep", "admin")
	sim.addRepoInvitation("api", "inv-drop", "push")
	sim.addRepoInvitation("api", "inv-keep", "pull")

	if err := os.MkdirAll("repos", 0700); err != nil {
		t.Fatal(err)
	}
	mainCfg := `version: 1
organization: acme
management:
  teams: partial
  repositories: partial
include:
  - repos/managed.yaml
teams:
  platform:
    name: Platform
    maintainers: [alice]
    members: [bob]
`
	reposCfg := `defaults:
  repositories:
    teams:
      external-ops: read
repositories:
  api:
    teams:
      platform: write
      external-ops: none
    collaborators:
      guest-drop: none
      inv-drop: none
  docs:
    teams:
      platform: read
`
	if err := os.WriteFile("hayward.yaml", []byte(mainCfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("repos/managed.yaml", []byte(reposCfg), 0600); err != nil {
		t.Fatal(err)
	}

	sim.resetLog()
	strictOut, strictErr := runCLIErr(t, "--strict", "--json")
	if strictErr == nil {
		t.Fatalf("expected --strict to fail before apply, stdout:\n%s", strictOut)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("preview made writes: %v", writes)
	}
	var preview struct {
		OK      bool `json:"ok"`
		Summary struct {
			TotalChanges int  `json:"total_changes"`
			Undeclared   int  `json:"undeclared"`
			InSync       bool `json:"in_sync"`
		} `json:"summary"`
		Undeclared []struct {
			Kind string `json:"kind"`
			Text string `json:"text"`
		} `json:"undeclared"`
	}
	if err := json.Unmarshal([]byte(strictOut), &preview); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, strictOut)
	}
	if preview.OK || preview.Summary.TotalChanges == 0 || preview.Summary.Undeclared == 0 {
		t.Fatalf("unexpected preview summary: %+v", preview)
	}

	sim.resetLog()
	applyOut := runCLI(t, "--apply", "--json")
	var applied struct {
		OK    bool `json:"ok"`
		Apply struct {
			Attempted bool `json:"attempted"`
			Failed    int  `json:"failed"`
			Applied   int  `json:"applied"`
		} `json:"apply"`
	}
	if err := json.Unmarshal([]byte(applyOut), &applied); err != nil {
		t.Fatalf("invalid apply json: %v\n%s", err, applyOut)
	}
	if !applied.OK || !applied.Apply.Attempted || applied.Apply.Failed != 0 || applied.Apply.Applied == 0 {
		t.Fatalf("unexpected apply report: %+v", applied)
	}

	sim.mu.Lock()
	if _, ok := sim.teams["legacy"]; !ok {
		sim.mu.Unlock()
		t.Fatal("undeclared team legacy was deleted")
	}
	if sim.teams["legacy"].description != "Preserved external team" || !sim.teams["legacy"].members["bob"].maintainer {
		sim.mu.Unlock()
		t.Fatalf("undeclared team legacy was modified: %+v", sim.teams["legacy"])
	}
	if sim.teams["platform"].repos["api"] != "push" {
		sim.mu.Unlock()
		t.Fatalf("platform api = %q, want push", sim.teams["platform"].repos["api"])
	}
	if sim.teams["platform"].repos["other"] != "push" {
		sim.mu.Unlock()
		t.Fatalf("platform other grant must be preserved, got %q", sim.teams["platform"].repos["other"])
	}
	if sim.teams["legacy"].repos["api"] != "maintain" || sim.teams["legacy"].repos["other"] != "admin" {
		sim.mu.Unlock()
		t.Fatalf("legacy repo grants must be preserved: %+v", sim.teams["legacy"].repos)
	}
	if _, exists := sim.teams["external-ops"].repos["api"]; exists {
		sim.mu.Unlock()
		t.Fatalf("external-ops api should be revoked via none: %+v", sim.teams["external-ops"].repos)
	}
	if sim.teams["external-ops"].repos["docs"] != "pull" {
		sim.mu.Unlock()
		t.Fatalf("external-ops docs should receive file-local default read, got %q", sim.teams["external-ops"].repos["docs"])
	}
	if _, exists := sim.repos["api"].collaborators["guest-drop"]; exists {
		sim.mu.Unlock()
		t.Fatal("guest-drop should be revoked on api")
	}
	if sim.repos["api"].collaborators["guest-keep"].permission != "pull" {
		sim.mu.Unlock()
		t.Fatalf("guest-keep should be preserved on api: %+v", sim.repos["api"].collaborators)
	}
	if len(sim.repos["api"].invitations) != 1 || sim.repos["api"].invitations[0].login != "inv-keep" {
		sim.mu.Unlock()
		t.Fatalf("expected only inv-keep to remain on api, got %+v", sim.repos["api"].invitations)
	}
	sim.mu.Unlock()

	sim.resetLog()
	postStrict := runCLI(t, "--strict", "--json")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("post-apply strict check made writes: %v", writes)
	}
	var after struct {
		OK      bool `json:"ok"`
		Summary struct {
			TotalChanges int  `json:"total_changes"`
			Undeclared   int  `json:"undeclared"`
			InSync       bool `json:"in_sync"`
		} `json:"summary"`
		Undeclared []struct {
			Kind string `json:"kind"`
			Text string `json:"text"`
		} `json:"undeclared"`
	}
	if err := json.Unmarshal([]byte(postStrict), &after); err != nil {
		t.Fatalf("invalid post-apply json: %v\n%s", err, postStrict)
	}
	if !after.OK || after.Summary.TotalChanges != 0 || after.Summary.Undeclared == 0 || after.Summary.InSync {
		t.Fatalf("expected strict ok with 0 changes and informational undeclared findings: %+v", after)
	}
}
