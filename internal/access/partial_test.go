package access

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestPartialTeamsOwnershipAndExternalGrants(t *testing.T) {
	head, live := declared(), matching()
	head.Management = config.Management{Members: config.Unmanaged, Teams: config.Partial, Repositories: config.Authoritative}
	head.Members = nil
	head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Members: []string{"ann"}, OrgRoles: []string{}}
	live.TeamRoles["core"] = []string{"all_repo_read"}
	live.TeamRoles["legacy"] = []string{"all_repo_read"}
	live.Teams["legacy"] = &github.Team{
		ID: 20, Slug: "legacy", Name: "Legacy", Closed: false, Notifications: "notifications_disabled",
		Members: map[string]github.TeamMember{"boss": {Login: "boss", Maintainer: true}},
		Repos:   map[string]string{"app": "admin", "side": "push"},
	}
	live.Teams["external"] = &github.Team{ID: 30, Slug: "external", Name: "External", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}
	live.Repos["side"] = &github.Repo{Name: "side", Direct: map[string]github.DirectAccess{}}
	live.Teams["core"].Repos["side"] = "push"
	head.Repos["app"].Teams["external"] = "pull"

	plan := Build(head, live)
	got := lines(plan)
	slices.Sort(got)
	want := slices.Sorted(slices.Values([]string{
		"- take the organisation role all_repo_read from team core",
		"+ give team external pull on app",
		"- take admin on app from team legacy",
		"- take push on side from team core",
		"! team external",
		"! team legacy",
	}))
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}

	head.Repos["app"].Teams["missing-ext"] = "push"
	if blocked := Build(head, live).Blocked; !slices.Contains(blocked, "repository app: missing team missing-ext") {
		t.Fatalf("expected missing external team blocker, got %v", blocked)
	}
}

func TestPartialRepositoriesNoneAndConversionSafety(t *testing.T) {
	t.Run("none does not convert members and respects renamed member id", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Partial}
		head.Teams = nil
		head.Members["ann"] = config.Member{Login: "ann", ID: 1}
		live.Members = map[string]github.Member{
			"ann-new": {Login: "ann-new", ID: 1},
			"boss":    live.Members["boss"],
			"eve":     {Login: "eve", ID: 9},
		}
		live.Repos["app"].Direct["ann-new"] = github.DirectAccess{Login: "ann-new", Permission: "admin"}
		live.Repos["app"].Direct["eve"] = github.DirectAccess{Login: "eve", Permission: "push"}
		head.Repos = map[string]config.Repo{
			"app": {
				Name:                 "app",
				Teams:                map[string]string{},
				Collaborators:        map[string]config.Collaborator{},
				RevokedCollaborators: map[string]string{"ann": "ann", "eve": "eve", "nobody": "nobody"},
			},
		}

		plan := Build(head, live)
		if slices.ContainsFunc(plan.Changes, func(c Change) bool { return c.Op == ConvertMember }) {
			t.Fatalf("none must never convert members: %v", lines(plan))
		}
		got := lines(plan)
		slices.Sort(got)
		want := slices.Sorted(slices.Values([]string{
			"- remove eve from the organisation",
			"- take direct access to app from ann-new, who has admin",
			"> user ann is now ann-new",
			"! app: team core has push",
			"! app: guest has pull",
		}))
		if !slices.Equal(got, want) {
			t.Fatalf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
	})

	t.Run("conversion preserves omitted repos and revokes explicit none after conversion", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Partial}
		head.Teams = nil
		live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		live.Teams["core"].Members["guest"] = github.TeamMember{Login: "guest"}
		live.Teams["core"].Repos["app"] = "push"
		live.Teams["core"].Repos["secret"] = "admin"
		live.Teams["core"].Repos["keep"] = "push"
		live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}
		live.Repos["keep"] = &github.Repo{Name: "keep", Direct: map[string]github.DirectAccess{}}
		head.Repos = map[string]config.Repo{
			"app": {
				Name:          "app",
				Teams:         map[string]string{"core": "push"},
				Collaborators: map[string]config.Collaborator{"guest": {Login: "guest", Permission: "pull"}},
			},
			"secret": {
				Name:                 "secret",
				Teams:                map[string]string{},
				Collaborators:        map[string]config.Collaborator{},
				RevokedCollaborators: map[string]string{"guest": "guest"},
			},
			"keep": {Name: "keep", Teams: map[string]string{}, Collaborators: map[string]config.Collaborator{}},
		}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		assertRequirementsOrdered(t, plan)
		conv := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == ConvertMember && c.User == "guest" })
		setApp := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == SetCollaborator && c.Repo == "app" && c.User == "guest" && c.Permission == "pull" && c.Removal
		})
		remSecret := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == RemoveCollaborator && c.Repo == "secret" && c.User == "guest"
		})
		if conv < 0 || setApp < 0 || remSecret < 0 || conv > setApp || conv > remSecret {
			t.Fatalf("expected ConvertMember before collaborator updates: %v", lines(plan))
		}
		if slices.ContainsFunc(plan.Changes, func(c Change) bool { return c.Repo == "keep" }) {
			t.Fatalf("omitted collaborator on keep must be preserved: %v", lines(plan))
		}
		if !slices.ContainsFunc(plan.Undeclared, func(f Finding) bool {
			return f.Kind == "direct access" && f.Text == "keep: guest would retain push after conversion"
		}) {
			t.Fatalf("expected undeclared retained access on keep, got %+v", plan.Undeclared)
		}
	})
}

func TestPartialInheritedAccessDependencies(t *testing.T) {
	t.Run("parent revoked via none preserves child first and guards revocation", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Unmanaged, Teams: config.Partial, Repositories: config.Partial}
		head.Members = nil
		live.Teams["engineering"].Repos["app"] = "push"
		head.Repos = map[string]config.Repo{
			"app": {
				Name:          "app",
				Teams:         map[string]string{"core": "push"},
				Collaborators: map[string]config.Collaborator{},
				RevokedTeams:  map[string]bool{"engineering": true},
			},
		}

		plan := Build(head, live)
		assertRequirementsOrdered(t, plan)
		setChild := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == SetTeamRepo && c.Team == "core" })
		remParent := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == RemoveTeamRepo && c.Team == "engineering" })
		if setChild < 0 || remParent < 0 || setChild > remParent {
			t.Fatalf("expected SetTeamRepo(core) before RemoveTeamRepo(engineering), got %v", lines(plan))
		}

		var calls []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rate_limit" {
				io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
				return
			}
			calls = append(calls, r.Method+" "+r.URL.Path)
			if r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/teams/core/repos/acme/app" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(server.Close)
		client := github.NewClient("token", time.Minute, io.Discard)
		client.BaseURL = server.URL
		if err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard); err == nil {
			t.Fatal("expected Apply to fail")
		}
		if slices.Contains(calls, "DELETE /orgs/acme/teams/engineering/repos/acme/app") {
			t.Fatalf("parent grant removed after child preservation failed: %v", calls)
		}
	})

	t.Run("preserved parent avoids gratuitous write and detaching child from external parent preserves child first", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Unmanaged, Teams: config.Partial, Repositories: config.Partial}
		head.Members = nil
		live.Teams["engineering"].Repos["app"] = "push"
		head.Repos = map[string]config.Repo{"app": {Name: "app", Teams: map[string]string{"core": "push"}, Collaborators: map[string]config.Collaborator{}}}

		if plan := Build(head, live); len(plan.Changes) != 0 || len(plan.Blocked) != 0 {
			t.Fatalf("expected no writes when preserved parent covers child, got %v", lines(plan))
		}

		head.Teams = map[string]config.Team{"core": {Name: "Core", Members: []string{"ann"}}}
		detachPlan := Build(head, live)
		assertRequirementsOrdered(t, detachPlan)
		setChild := slices.IndexFunc(detachPlan.Changes, func(c Change) bool { return c.Op == SetTeamRepo && c.Team == "core" })
		updChild := slices.IndexFunc(detachPlan.Changes, func(c Change) bool { return c.Op == UpdateTeam && c.Team == "core" })
		if setChild < 0 || updChild < 0 || setChild > updChild || slices.ContainsFunc(detachPlan.Changes, func(c Change) bool { return c.Op == DeleteTeam }) {
			t.Fatalf("expected SetTeamRepo(core) before UpdateTeam(core) without DeleteTeam, got %v", lines(detachPlan))
		}
	})
}

func TestPartialEdgeCasesArchivedAmbiguousAndOwnerProtection(t *testing.T) {
	t.Run("archived repository preserves omitted access and blocks explicit none", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Partial}
		head.Members, head.Teams = nil, nil
		live.Repos["app"].Archived = true
		live.Repos["app"].Direct["zed"] = github.DirectAccess{Login: "zed", Permission: "admin"}
		head.Repos = map[string]config.Repo{
			"app": {
				Name:                 "app",
				Teams:                map[string]string{"core": "push"},
				Collaborators:        map[string]config.Collaborator{"guest": {Login: "guest", Permission: "pull"}},
				RevokedCollaborators: map[string]string{"nobody": "nobody"},
			},
		}

		if p := Build(head, live); len(p.Blocked) != 0 || len(p.Changes) != 0 || !slices.ContainsFunc(p.Undeclared, func(f Finding) bool { return f.Text == "app: zed has admin" }) {
			t.Fatalf("unexpected archived preserved plan: %v", lines(p))
		}
		head.Repos["app"].RevokedCollaborators["zed"] = "zed"
		if p := Build(head, live); !slices.Contains(p.Blocked, "repository app is archived, so 1 access changes cannot be made") {
			t.Fatalf("expected archived blocker for explicit none, got %v", lines(p))
		}
	})

	t.Run("ambiguous direct access preserves omitted and blocks declared or revoked", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Partial}
		head.Members, head.Teams = nil, nil
		live.Repos["app"].Direct["zed"] = github.DirectAccess{Login: "zed", Permission: "admin", Overall: true}
		head.Repos = map[string]config.Repo{
			"app": {Name: "app", Teams: map[string]string{"core": "push"}, Collaborators: map[string]config.Collaborator{}, RevokedCollaborators: map[string]string{}},
		}

		if p := Build(head, live); len(p.Blocked) != 0 || len(p.Changes) != 0 || !slices.ContainsFunc(p.Undeclared, func(f Finding) bool { return f.Text == "app: zed has at most admin" }) {
			t.Fatalf("unexpected preserved ambiguous plan: %v", lines(p))
		}
		head.Repos["app"].RevokedCollaborators["zed"] = "zed"
		if p := Build(head, live); !slices.Contains(p.Blocked, "repository app: cannot verify direct access for zed (classic tokens require admin:org)") {
			t.Fatalf("expected ambiguous blocker on revoked collaborator, got %v", lines(p))
		}
		delete(head.Repos["app"].RevokedCollaborators, "zed")
		head.Repos["app"].Collaborators["zed"] = config.Collaborator{Login: "zed", Permission: "pull"}
		if p := Build(head, live); !slices.Contains(p.Blocked, "repository app: cannot verify direct access for zed (classic tokens require admin:org)") {
			t.Fatalf("expected ambiguous blocker on declared collaborator, got %v", lines(p))
		}
	})

	t.Run("owner protection remains active with partial teams and repositories", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Authoritative, Teams: config.Partial, Repositories: config.Partial}
		head.Members = map[string]config.Member{"ann": {Login: "ann"}, "new": {Login: "new", Admin: true}}
		head.Repos = map[string]config.Repo{
			"app": {Name: "app", Teams: map[string]string{}, Collaborators: map[string]config.Collaborator{}, RevokedCollaborators: map[string]string{"boss": "boss"}},
		}
		if p := Build(head, live); !slices.Contains(p.Blocked, "cannot remove boss from the organisation: no active organisation owner would remain") {
			t.Fatalf("expected owner protection blocker, got %v", lines(p))
		}
	})
}
