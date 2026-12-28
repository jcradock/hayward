package access

import (
	"context"
	"encoding/json"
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

func TestInheritedTeamGrantsChanging(t *testing.T) {
	t.Run("parent loses grant while child keeps desired grant in one run", func(t *testing.T) {
		head, live := declared(), matching()
		live.Teams["engineering"].Repos["app"] = "push"

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		setChild := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == SetTeamRepo && c.Team == "core" && c.Repo == "app" && c.Permission == "push"
		})
		remParent := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == RemoveTeamRepo && c.Team == "engineering" && c.Repo == "app"
		})
		if setChild < 0 || remParent < 0 || setChild > remParent {
			t.Fatalf("expected SetTeamRepo(core) before RemoveTeamRepo(engineering), got %v", lines(plan))
		}
		if plan.Changes[setChild].Removal {
			t.Fatalf("preserving child grant at same level should not count as removal: %+v", plan.Changes[setChild])
		}
	})

	t.Run("parent grant reduced below child desired grant orders child first regardless of name", func(t *testing.T) {
		head, live := declared(), matching()
		head.Teams = map[string]config.Team{
			"alpha": {Name: "Alpha"},
			"zeta":  {Name: "Zeta", Parent: "alpha", Depth: 1, Members: []string{"ann"}},
		}
		app := head.Repos["app"]
		app.Teams = map[string]string{"alpha": "pull", "zeta": "push"}
		head.Repos["app"] = app
		live.Teams = map[string]*github.Team{
			"alpha": {ID: 10, Slug: "alpha", Name: "Alpha", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{"app": "admin"}},
			"zeta": {
				ID: 11, Slug: "zeta", Name: "Zeta", Closed: true, Notifications: "notifications_enabled",
				Parent:  "alpha",
				Members: map[string]github.TeamMember{"ann": {Login: "ann"}},
				Repos:   map[string]string{"app": "admin"},
			},
		}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		setChild := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == SetTeamRepo && c.Team == "zeta" && c.Repo == "app" && c.Permission == "push"
		})
		setParent := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == SetTeamRepo && c.Team == "alpha" && c.Repo == "app" && c.Permission == "pull"
		})
		if setChild < 0 || setParent < 0 || setChild > setParent {
			t.Fatalf("expected SetTeamRepo(zeta, push) before SetTeamRepo(alpha, pull), got %v", lines(plan))
		}
		if !plan.Changes[setChild].Removal || !plan.Changes[setParent].Removal {
			t.Fatalf("both downgrades from admin should count as removals: %+v", plan.Changes)
		}
	})

	t.Run("detaching child or intermediate parent ensures child grant before reparenting", func(t *testing.T) {
		head, live := declared(), matching()
		head.Teams["platform"] = config.Team{Name: "Platform"}
		head.Teams["storage"] = config.Team{Name: "Storage", Parent: "platform", Depth: 1}
		app := head.Repos["app"]
		app.Teams = map[string]string{"engineering": "push", "core": "push", "storage": "push"}
		head.Repos["app"] = app
		live.Teams["engineering"].Repos["app"] = "push"
		live.Teams["platform"] = &github.Team{
			ID: 12, Slug: "platform", Name: "Platform", Closed: true, Notifications: "notifications_enabled",
			Parent: "engineering", Repos: map[string]string{"app": "push"},
		}
		live.Teams["storage"] = &github.Team{
			ID: 13, Slug: "storage", Name: "Storage", Closed: true, Notifications: "notifications_enabled",
			Parent: "platform", Repos: map[string]string{"app": "push"},
		}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		setStorage := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == SetTeamRepo && c.Team == "storage" && c.Repo == "app" && c.Permission == "push"
		})
		updPlatform := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == UpdateTeam && c.Team == "platform"
		})
		if setStorage < 0 || updPlatform < 0 || setStorage > updPlatform {
			t.Fatalf("expected SetTeamRepo(storage) before UpdateTeam(platform), got %v", lines(plan))
		}
		if slices.ContainsFunc(plan.Changes, func(c Change) bool {
			return c.Op == SetTeamRepo && c.Team == "core"
		}) {
			t.Fatalf("gratuitous write on unchanged inherited child core: %v", lines(plan))
		}
	})

	t.Run("avoids gratuitous writes when grant is already direct or still covered by target parent", func(t *testing.T) {
		head, live := declared(), matching()
		live.Teams["engineering"].Repos["app"] = "pull"
		plan := Build(head, live)
		if slices.ContainsFunc(plan.Changes, func(c Change) bool {
			return c.Op == SetTeamRepo && c.Team == "core"
		}) {
			t.Fatalf("gratuitous SetTeamRepo on direct child grant higher than live parent: %v", lines(plan))
		}

		head2, live2 := declared(), matching()
		head2.Teams["ops"] = config.Team{Name: "Ops"}
		core := head2.Teams["core"]
		core.Parent = "ops"
		head2.Teams["core"] = core
		app2 := head2.Repos["app"]
		app2.Teams = map[string]string{"engineering": "push", "ops": "push", "core": "push"}
		head2.Repos["app"] = app2
		live2.Teams["engineering"].Repos["app"] = "push"
		live2.Teams["ops"] = &github.Team{ID: 12, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{"app": "push"}}
		plan2 := Build(head2, live2)
		if slices.ContainsFunc(plan2.Changes, func(c Change) bool {
			return c.Op == SetTeamRepo && c.Team == "core"
		}) {
			t.Fatalf("gratuitous SetTeamRepo when new parent ops already holds push: %v", lines(plan2))
		}
	})

	t.Run("failed child preservation guards parent revocation, parent downgrade, and reparenting", func(t *testing.T) {
		t.Run("guards parent RemoveTeamRepo", func(t *testing.T) {
			head, live := declared(), matching()
			live.Teams["engineering"].Repos["app"] = "push"
			plan := Build(head, live)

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

			err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
			if err == nil {
				t.Fatal("expected Apply to fail")
			}
			for _, call := range calls {
				if strings.Contains(call, "/teams/engineering/repos/acme/app") {
					t.Fatalf("parent grant removed after child preservation failed: %v", calls)
				}
			}
		})

		t.Run("guards parent downgrade SetTeamRepo", func(t *testing.T) {
			head, live := declared(), matching()
			head.Teams = map[string]config.Team{
				"alpha": {Name: "Alpha"},
				"zeta":  {Name: "Zeta", Parent: "alpha", Depth: 1, Members: []string{"ann"}},
			}
			app := head.Repos["app"]
			app.Teams = map[string]string{"alpha": "pull", "zeta": "push"}
			head.Repos["app"] = app
			live.Teams = map[string]*github.Team{
				"alpha": {ID: 10, Slug: "alpha", Name: "Alpha", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{"app": "admin"}},
				"zeta": {
					ID: 11, Slug: "zeta", Name: "Zeta", Closed: true, Notifications: "notifications_enabled",
					Parent:  "alpha",
					Members: map[string]github.TeamMember{"ann": {Login: "ann"}},
					Repos:   map[string]string{"app": "admin"},
				},
			}
			plan := Build(head, live)

			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/rate_limit" {
					io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
					return
				}
				calls = append(calls, r.Method+" "+r.URL.Path)
				if r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/teams/zeta/repos/acme/app" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(server.Close)
			client := github.NewClient("token", time.Minute, io.Discard)
			client.BaseURL = server.URL

			err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
			if err == nil {
				t.Fatal("expected Apply to fail")
			}
			for _, call := range calls {
				if strings.Contains(call, "/teams/alpha/repos/acme/app") {
					t.Fatalf("parent grant downgraded after child preservation failed: %v", calls)
				}
			}
		})

		t.Run("guards UpdateTeam detaching child", func(t *testing.T) {
			head, live := declared(), matching()
			core := head.Teams["core"]
			core.Parent = ""
			head.Teams["core"] = core
			app := head.Repos["app"]
			app.Teams = map[string]string{"engineering": "push", "core": "push"}
			head.Repos["app"] = app
			live.Teams["engineering"].Repos["app"] = "push"
			plan := Build(head, live)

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

			err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
			if err == nil {
				t.Fatal("expected Apply to fail")
			}
			for _, call := range calls {
				if call == "PATCH /orgs/acme/teams/core" {
					t.Fatalf("child detached from parent after direct grant preservation failed: %v", calls)
				}
			}
		})

		t.Run("guards DeleteTeam when reparenting live child fails", func(t *testing.T) {
			head, live := declared(), matching()
			delete(head.Teams, "engineering")
			core := head.Teams["core"]
			core.Parent = ""
			head.Teams["core"] = core
			plan := Build(head, live)

			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/rate_limit" {
					io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
					return
				}
				calls = append(calls, r.Method+" "+r.URL.Path)
				if r.Method == http.MethodPatch && r.URL.Path == "/orgs/acme/teams/core" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.Method == http.MethodPost && r.URL.Path == "/orgs/acme/teams" {
					json.NewEncoder(w).Encode(map[string]any{"id": 99, "slug": "platform"})
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(server.Close)
			client := github.NewClient("token", time.Minute, io.Discard)
			client.BaseURL = server.URL

			err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
			if err == nil {
				t.Fatal("expected Apply to fail")
			}
			for _, call := range calls {
				if call == "DELETE /orgs/acme/teams/engineering" {
					t.Fatalf("parent team deleted after child reparenting failed: %v", calls)
				}
			}
		})

		t.Run("reparenting to parent receiving grant guards reparent and old parent revocation", func(t *testing.T) {
			head, live := declared(), matching()
			head.Teams["ops"] = config.Team{Name: "Ops"}
			core := head.Teams["core"]
			core.Parent = "ops"
			head.Teams["core"] = core
			app := head.Repos["app"]
			app.Teams = map[string]string{"ops": "push"}
			head.Repos["app"] = app
			live.Teams["engineering"].Repos["app"] = "push"
			live.Teams["ops"] = &github.Team{ID: 12, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}

			plan := Build(head, live)
			assertRequirementsOrdered(t, plan)
			if slices.ContainsFunc(plan.Changes, func(c Change) bool {
				return c.Op == SetTeamRepo && c.Team == "core"
			}) {
				t.Fatalf("gratuitous SetTeamRepo on child core when ops provides grant: %v", lines(plan))
			}

			for _, failTarget := range []string{"PUT /orgs/acme/teams/ops/repos/acme/app", "PATCH /orgs/acme/teams/core"} {
				t.Run(failTarget, func(t *testing.T) {
					var calls []string
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/rate_limit" {
							io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
							return
						}
						key := r.Method + " " + r.URL.Path
						calls = append(calls, key)
						if key == failTarget {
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
						t.Fatalf("old parent grant removed after %s failed: %v", failTarget, calls)
					}
					if failTarget == "PUT /orgs/acme/teams/ops/repos/acme/app" && slices.Contains(calls, "PATCH /orgs/acme/teams/core") {
						t.Fatalf("child reparented before new parent received grant: %v", calls)
					}
				})
			}
		})

		t.Run("three-level downgrade chain orders child before parent before grandparent removal", func(t *testing.T) {
			head, live := declared(), matching()
			head.Teams = map[string]config.Team{
				"alpha": {Name: "Alpha"},
				"beta":  {Name: "Beta", Parent: "alpha", Depth: 1},
				"gamma": {Name: "Gamma", Parent: "beta", Depth: 2},
			}
			app := head.Repos["app"]
			app.Teams = map[string]string{"beta": "pull", "gamma": "push"}
			head.Repos["app"] = app
			live.Teams = map[string]*github.Team{
				"alpha": {ID: 10, Slug: "alpha", Name: "Alpha", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{"app": "admin"}},
				"beta":  {ID: 11, Slug: "beta", Name: "Beta", Parent: "alpha", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{"app": "admin"}},
				"gamma": {ID: 12, Slug: "gamma", Name: "Gamma", Parent: "beta", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{"app": "admin"}},
			}

			plan := Build(head, live)
			assertRequirementsOrdered(t, plan)
			setGamma := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == SetTeamRepo && c.Team == "gamma" })
			setBeta := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == SetTeamRepo && c.Team == "beta" })
			remAlpha := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == RemoveTeamRepo && c.Team == "alpha" })
			if setGamma < 0 || setBeta < 0 || remAlpha < 0 || !(setGamma < setBeta && setBeta < remAlpha) {
				t.Fatalf("unexpected three-level order: %v", lines(plan))
			}

			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/rate_limit" {
					io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
					return
				}
				calls = append(calls, r.Method+" "+r.URL.Path)
				if r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/teams/gamma/repos/acme/app" {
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
			want := []string{"PUT /orgs/acme/teams/gamma/repos/acme/app"}
			if !slices.Equal(calls, want) {
				t.Fatalf("calls = %v, want %v", calls, want)
			}
		})
	})
}

func assertRequirementsOrdered(t *testing.T, plan *Plan) {
	t.Helper()
	index := map[string]int{}
	for i, c := range plan.Changes {
		if k := changeKey(c); k != "" {
			index[k] = i
		}
	}
	for i, c := range plan.Changes {
		for _, req := range c.requires {
			reqIdx, ok := index[req]
			if !ok {
				t.Fatalf("change %d (%s) requires missing key %q", i, c.Text, req)
			}
			if reqIdx >= i {
				t.Fatalf("change %d (%s) requires %q at later index %d", i, c.Text, req, reqIdx)
			}
		}
	}
}

func TestPartialExternalParent(t *testing.T) {
	head, live := declared(), matching()
	head.Management.Teams = config.Partial
	delete(head.Teams, "engineering")
	for _, parent := range []*github.Team{nil, {Slug: "engineering", Closed: false}, {Slug: "engineering", Closed: true, Parent: "core"}} {
		delete(live.Teams, "engineering")
		if parent != nil {
			live.Teams["engineering"] = parent
		}
		if plan := Build(head, live); len(plan.Blocked) == 0 {
			t.Errorf("accepted invalid parent %+v", parent)
		}
	}
}

func TestCyclicGrantPreservationBlocksApply(t *testing.T) {
	head, live := declared(), matching()
	live.Repos["r1"] = &github.Repo{Name: "r1", Direct: map[string]github.DirectAccess{}}
	live.Repos["r2"] = &github.Repo{Name: "r2", Direct: map[string]github.DirectAccess{}}
	live.Teams = map[string]*github.Team{
		"p1": {ID: 1, Slug: "p1", Name: "P1", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{}, Repos: map[string]string{"r1": "admin"}},
		"p2": {ID: 2, Slug: "p2", Name: "P2", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{}, Repos: map[string]string{"r2": "admin"}},
		"c1": {ID: 3, Slug: "c1", Name: "C1", Parent: "p1", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{"ann": {Login: "ann"}}, Repos: map[string]string{"r1": "admin"}},
		"c2": {ID: 4, Slug: "c2", Name: "C2", Parent: "p2", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{"boss": {Login: "boss"}}, Repos: map[string]string{"r2": "admin"}},
	}
	head.Teams = map[string]config.Team{
		"p1": {Name: "P1"},
		"p2": {Name: "P2"},
		"c1": {Name: "C1", Parent: "p2", Depth: 1, Members: []string{"ann"}},
		"c2": {Name: "C2", Parent: "p1", Depth: 1, Members: []string{"boss"}},
	}
	head.Repos = map[string]config.Repo{
		"r1": {Name: "r1", Teams: map[string]string{"p1": "pull", "p2": "push"}},
		"r2": {Name: "r2", Teams: map[string]string{"p2": "pull", "p1": "push"}},
	}

	plan := Build(head, live)
	if len(plan.Blocked) == 0 || !strings.Contains(plan.Blocked[0], "cannot safely sequence changes") {
		t.Fatalf("expected cycle blocker, got %v", lines(plan))
	}
}

func TestGrantIncreaseDependsOnDeparture(t *testing.T) {
	head, live := declared(), matching()
	core := head.Teams["core"]
	core.Members = nil
	head.Teams["core"] = core
	head.Repos["app"].Teams["core"] = "admin"
	plan := Build(head, live)
	if len(plan.Blocked) > 0 || len(plan.Changes) != 2 || plan.Changes[0].Op != RemoveTeamMember ||
		!slices.Contains(plan.Changes[1].requires, changeKey(plan.Changes[0])) {
		t.Fatalf("grant must wait for removal: %+v", plan)
	}
}
