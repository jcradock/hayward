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

func TestConvertMemberReconcilesOtherReposAndTeamAccess(t *testing.T) {
	t.Run("revokes undesired direct access on other managed repo", func(t *testing.T) {
		head, live := declared(), matching()
		head.Repos["secret"] = config.Repo{Name: "secret", Teams: map[string]string{"core": "push"}}
		live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		live.Repos["secret"] = &github.Repo{
			Name:   "secret",
			Direct: map[string]github.DirectAccess{"guest": {Login: "guest", Permission: "admin"}},
		}
		live.Teams["core"].Repos["secret"] = "push"

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		conv := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == ConvertMember && c.User == "guest"
		})
		rem := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == RemoveCollaborator && c.Repo == "secret" && c.User == "guest"
		})
		if conv < 0 || rem < 0 || conv > rem {
			t.Fatalf("expected ConvertMember before RemoveCollaborator on secret, got %v", lines(plan))
		}
	})

	t.Run("revokes team-derived grant retained on conversion on other managed repo", func(t *testing.T) {
		head, live := declared(), matching()
		head.Repos["secret"] = config.Repo{Name: "secret", Teams: map[string]string{"core": "push"}}
		live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		live.Teams["core"].Members["guest"] = github.TeamMember{Login: "guest"}
		live.Teams["core"].Repos["secret"] = "push"
		live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		conv := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == ConvertMember && c.User == "guest"
		})
		rem := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == RemoveCollaborator && c.Repo == "secret" && c.User == "guest"
		})
		if conv < 0 || rem < 0 || conv > rem {
			t.Fatalf("expected ConvertMember before RemoveCollaborator for team-derived access on secret, got %v", lines(plan))
		}
		if slices.ContainsFunc(plan.Changes, func(c Change) bool {
			return c.Op == RemoveTeamMember && c.User == "guest"
		}) {
			t.Fatalf("unexpected RemoveTeamMember for converted user: %v", lines(plan))
		}
	})

	t.Run("downgrades higher team-derived grant retained on declared collaborator repo", func(t *testing.T) {
		head, live := declared(), matching()
		live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		live.Teams["core"].Members["guest"] = github.TeamMember{Login: "guest"}
		live.Teams["core"].Repos["app"] = "push"

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		conv := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == ConvertMember && c.User == "guest"
		})
		set := slices.IndexFunc(plan.Changes, func(c Change) bool {
			return c.Op == SetCollaborator && c.Repo == "app" && c.User == "guest" && c.Permission == "pull" && c.Removal
		})
		if conv < 0 || set < 0 || conv > set {
			t.Fatalf("expected ConvertMember before downgrading SetCollaborator on app, got %v", lines(plan))
		}
	})

	t.Run("respects unmanaged repository and unmanaged teams scope", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management.Teams = config.Unmanaged
		head.Teams = nil
		head.Repos["secret"] = config.Repo{Name: "secret", Teams: map[string]string{"core": "push"}}
		live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		live.Teams["core"].Members["guest"] = github.TeamMember{Login: "guest"}
		live.Teams["core"].Repos["secret"] = "push"
		live.Teams["core"].Repos["side"] = "admin"
		live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}
		live.Repos["side"] = &github.Repo{
			Name:   "side",
			Direct: map[string]github.DirectAccess{"guest": {Login: "guest", Permission: "push"}},
		}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		if !slices.ContainsFunc(plan.Changes, func(c Change) bool {
			return c.Op == RemoveCollaborator && c.Repo == "secret" && c.User == "guest"
		}) {
			t.Fatalf("expected RemoveCollaborator on managed secret, got %v", lines(plan))
		}
		if slices.ContainsFunc(plan.Changes, func(c Change) bool {
			return c.Repo == "side"
		}) {
			t.Fatalf("must not modify unmanaged repository side: %v", lines(plan))
		}
		if !slices.ContainsFunc(plan.Undeclared, func(f Finding) bool {
			return strings.Contains(f.Text, "side: guest")
		}) {
			t.Fatalf("expected undeclared finding on unmanaged repository side, got %v", lines(plan))
		}
	})

	t.Run("blocks when conversion would retain undesired team access on archived managed repo", func(t *testing.T) {
		head, live := declared(), matching()
		head.Repos["archive"] = config.Repo{Name: "archive", Teams: map[string]string{"core": "push"}}
		live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		live.Teams["core"].Members["guest"] = github.TeamMember{Login: "guest"}
		live.Teams["core"].Repos["archive"] = "push"
		live.Repos["archive"] = &github.Repo{Name: "archive", Archived: true, Direct: map[string]github.DirectAccess{}}

		plan := Build(head, live)
		if !slices.ContainsFunc(plan.Blocked, func(s string) bool {
			return strings.Contains(s, "repository archive is archived")
		}) {
			t.Fatalf("expected archived blocker for retained team access, got %v", lines(plan))
		}
	})

	t.Run("blocks mismatched pending repo invitation for converted member", func(t *testing.T) {
		head, live := declared(), matching()
		delete(live.Repos["app"].Direct, "guest")
		live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		live.RepoInvitations["app"] = []github.RepoInvitation{
			{ID: 7, Login: "guest", Permission: "admin", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		}

		plan := Build(head, live)
		if !slices.ContainsFunc(plan.Blocked, func(s string) bool {
			return strings.Contains(s, "guest") && strings.Contains(s, "admin") && strings.Contains(s, "pull")
		}) {
			t.Fatalf("expected blocker for mismatched pending repo invitation on converted user, got %v", lines(plan))
		}
	})

	t.Run("sequences conversion ahead of ancestor reparenting that would grant access", func(t *testing.T) {
		head, live := declared(), matching()
		head.Teams = map[string]config.Team{
			"a": {Name: "A"},
			"b": {Name: "B", Parent: "a", Depth: 1},
			"z": {Name: "Z", Parent: "b", Depth: 2},
		}
		head.Repos["secret"] = config.Repo{Name: "secret", Teams: map[string]string{"a": "admin"}}
		app := head.Repos["app"]
		app.Teams = map[string]string{}
		head.Repos["app"] = app
		live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		live.Teams = map[string]*github.Team{
			"a": {ID: 10, Slug: "a", Name: "A", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{"secret": "admin"}},
			"b": {ID: 11, Slug: "b", Name: "B", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}},
			"z": {
				ID: 12, Slug: "z", Name: "Z", Parent: "b", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{"guest": {Login: "guest"}},
				Repos:   map[string]string{},
			},
		}
		live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		conv := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == ConvertMember && c.User == "guest" })
		upd := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == UpdateTeam && c.Team == "b" })
		if conv < 0 || upd < 0 || conv > upd {
			t.Fatalf("expected ConvertMember before UpdateTeam(b), got %v", lines(plan))
		}
	})

	t.Run("failed conversion guards dependent collaborator changes without blocking independent changes", func(t *testing.T) {
		head, live := declared(), matching()
		head.Repos["secret"] = config.Repo{Name: "secret", Teams: map[string]string{"core": "push"}}
		head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Members: []string{"ann", "boss"}}
		live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		live.Teams["core"].Members["guest"] = github.TeamMember{Login: "guest"}
		live.Teams["core"].Repos["secret"] = "push"
		live.Repos["secret"] = &github.Repo{
			Name:   "secret",
			Direct: map[string]github.DirectAccess{"guest": {Login: "guest", Permission: "admin"}},
		}

		plan := Build(head, live)
		if !slices.ContainsFunc(plan.Changes, func(c Change) bool {
			return c.Op == RemoveCollaborator && c.Repo == "secret" && c.User == "guest"
		}) {
			t.Fatalf("expected RemoveCollaborator on secret in plan: %v", lines(plan))
		}
		var calls []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rate_limit" {
				io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
			if r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/outside_collaborators/guest" {
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, `{"message":"outside collaborators disabled"}`)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(server.Close)
		client := github.NewClient("token", time.Minute, io.Discard)
		client.BaseURL = server.URL

		err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
		if err == nil {
			t.Fatal("expected Apply to fail when ConvertMember fails")
		}
		for _, call := range calls {
			if strings.Contains(call, "/collaborators/guest") {
				t.Fatalf("dependent collaborator write ran after failed ConvertMember: %v", calls)
			}
		}
		if !slices.Contains(calls, `PUT /orgs/acme/teams/core/memberships/boss {"role":"member"}`) {
			t.Fatalf("independent change should still apply: %v", calls)
		}
	})
}

func TestPendingInvitationPermissionMismatchesBlock(t *testing.T) {
	inviteTime := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	t.Run("org invitation excess privilege blocks and prevents writes", func(t *testing.T) {
		head, live := declared(), matching()
		head.Members["new"] = config.Member{Login: "new", Admin: false}
		live.Invitations = []github.Invitation{{ID: 1, Login: "new", Role: "admin", CreatedAt: inviteTime}}
		live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss"}

		plan := Build(head, live)
		if len(plan.Blocked) != 1 || !strings.Contains(plan.Blocked[0], "new") || !strings.Contains(plan.Blocked[0], "admin") {
			t.Fatalf("expected blocker for excess org invite privilege, got %v", lines(plan))
		}
		if len(plan.Waiting) != 0 {
			t.Fatalf("mismatched invite should not only wait: %v", lines(plan))
		}
		var calls []string
		err := Apply(context.Background(), recorder(t, &calls), plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
		if err == nil || len(calls) != 0 {
			t.Fatalf("blocked apply should fail with 0 writes: err=%v calls=%v", err, calls)
		}
	})

	t.Run("org invitation lower or non-standard role blocks", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			admin bool
			role  string
		}{
			{"direct_member declared admin", true, "direct_member"},
			{"billing_manager declared member", false, "billing_manager"},
			{"reinstate declared member", false, "reinstate"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				head, live := declared(), matching()
				head.Members["new"] = config.Member{Login: "new", Admin: tc.admin}
				live.Invitations = []github.Invitation{{ID: 1, Login: "new", Role: tc.role, CreatedAt: inviteTime}}

				plan := Build(head, live)
				if len(plan.Blocked) != 1 || len(plan.Waiting) != 0 {
					t.Fatalf("expected blocker without waiting for role %q, got %v", tc.role, lines(plan))
				}
			})
		}
	})

	t.Run("matching org invitations are preserved in waiting", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			admin bool
			role  string
		}{
			{"member matches direct_member", false, "direct_member"},
			{"admin matches admin", true, "admin"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				head, live := declared(), matching()
				head.Members["new"] = config.Member{Login: "new", Admin: tc.admin}
				live.Invitations = []github.Invitation{{ID: 1, Login: "new", Role: tc.role, CreatedAt: inviteTime}}

				plan := Build(head, live)
				if len(plan.Blocked) != 0 || len(plan.Changes) != 0 || len(plan.Waiting) != 1 {
					t.Fatalf("expected preserved waiting invitation, got %v", lines(plan))
				}
			})
		}
	})

	t.Run("repo invitation excess or lower privilege blocks and prevents writes", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			have string
			want string
		}{
			{"excess admin declared pull", "admin", "pull"},
			{"lower pull declared push", "pull", "push"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				head, live := declared(), matching()
				delete(live.Repos["app"].Direct, "guest")
				head.Repos["app"].Collaborators["guest"] = config.Collaborator{Login: "guest", Permission: tc.want}
				live.RepoInvitations["app"] = []github.RepoInvitation{{ID: 7, Login: "guest", Permission: tc.have, CreatedAt: inviteTime}}
				live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss"}

				plan := Build(head, live)
				if len(plan.Blocked) != 1 || !strings.Contains(plan.Blocked[0], "guest") || !strings.Contains(plan.Blocked[0], tc.have) {
					t.Fatalf("expected blocker for repo invite mismatch, got %v", lines(plan))
				}
				if len(plan.Waiting) != 0 {
					t.Fatalf("mismatched repo invite should not wait: %v", lines(plan))
				}
				var calls []string
				err := Apply(context.Background(), recorder(t, &calls), plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
				if err == nil || len(calls) != 0 {
					t.Fatalf("blocked apply should fail with 0 writes: err=%v calls=%v", err, calls)
				}
			})
		}
	})

	t.Run("matching repo invitation is preserved in waiting", func(t *testing.T) {
		head, live := declared(), matching()
		delete(live.Repos["app"].Direct, "guest")
		live.RepoInvitations["app"] = []github.RepoInvitation{{ID: 7, Login: "guest", Permission: "pull", CreatedAt: inviteTime}}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 || len(plan.Changes) != 0 || len(plan.Waiting) != 1 {
			t.Fatalf("expected preserved waiting repo invitation, got %v", lines(plan))
		}
	})
}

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

func TestBuildOnlyInvitesRespectsActualSeatsAndExistingTeams(t *testing.T) {
	t.Run("phantom seat from filtered member removal blocks invite", func(t *testing.T) {
		head, live := declared(), matching()
		head.Members["new"] = config.Member{Login: "new"}
		delete(head.Members, "ann")
		head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering"}
		live.FilledSeats = 10

		plan := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
		if len(plan.Changes) != 0 {
			t.Fatalf("expected 0 changes with 0 actual seats, got %v", lines(plan))
		}
		if !slices.ContainsFunc(plan.Blocked, func(s string) bool { return strings.Contains(s, "no seat left to invite new") }) {
			t.Fatalf("expected no-seat blocker, got %v", lines(plan))
		}
	})

	t.Run("phantom seat from filtered org invitation cancellation blocks invite", func(t *testing.T) {
		head, live := declared(), matching()
		head.Members["new"] = config.Member{Login: "new"}
		live.Invitations = []github.Invitation{{ID: 9, Login: "stale", Role: "direct_member", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}
		live.FilledSeats = 10

		plan := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
		if len(plan.Changes) != 0 {
			t.Fatalf("expected 0 changes with 0 actual seats, got %v", lines(plan))
		}
		if !slices.ContainsFunc(plan.Blocked, func(s string) bool { return strings.Contains(s, "no seat left to invite new") }) {
			t.Fatalf("expected no-seat blocker, got %v", lines(plan))
		}
	})

	t.Run("partial actual seats invites only up to actual free seats", func(t *testing.T) {
		head, live := declared(), matching()
		delete(head.Members, "ann")
		head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering"}
		head.Members["new1"] = config.Member{Login: "new1"}
		head.Members["new2"] = config.Member{Login: "new2"}
		live.UserIDs["new1"] = 31
		live.UserIDs["new2"] = 32
		live.FilledSeats = 9

		plan := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
		if len(plan.Changes) != 1 || plan.Changes[0].Op != Invite || plan.Changes[0].User != "new1" {
			t.Fatalf("expected only new1 invite for 1 actual free seat, got %v", lines(plan))
		}
		if len(plan.Blocked) != 1 || !strings.Contains(plan.Blocked[0], "no seat left to invite new2") {
			t.Fatalf("expected blocker for new2, got %v", lines(plan))
		}
	})

	t.Run("blocks missing team required by new invite and makes zero writes", func(t *testing.T) {
		head, live := declared(), matching()
		head.Members["new"] = config.Member{Login: "new"}
		head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Members: []string{"ann", "new"}}
		head.Teams["graviton"] = config.Team{Name: "Graviton", Members: []string{"new"}}

		plan := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
		if len(plan.Changes) != 0 {
			t.Fatalf("expected 0 changes when required team is missing, got %v", lines(plan))
		}
		if len(plan.Blocked) != 1 || !strings.Contains(plan.Blocked[0], "graviton") || !strings.Contains(plan.Blocked[0], "new") {
			t.Fatalf("expected actionable blocker mentioning new and graviton, got %v", lines(plan))
		}
		var calls []string
		err := Apply(context.Background(), recorder(t, &calls), plan, live, Limits{Changes: 10, Removals: 0}, io.Discard)
		if err == nil || len(calls) != 0 {
			t.Fatalf("expected blocked apply with 0 writes, got err=%v calls=%v", err, calls)
		}
	})

	t.Run("ignores unrelated missing teams and attaches existing teams for new invite", func(t *testing.T) {
		head, live := declared(), matching()
		head.Members["new"] = config.Member{Login: "new"}
		head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Members: []string{"ann", "new"}}
		head.Teams["graviton"] = config.Team{Name: "Graviton", Members: []string{"ann"}}

		plan := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
		if len(plan.Blocked) != 0 || len(plan.Changes) != 1 || !slices.Equal(plan.Changes[0].Teams, []string{"core"}) {
			t.Fatalf("expected invite joining existing team core with unrelated missing team out of scope, got %v (%+v)", lines(plan), plan.Changes)
		}
		var calls []string
		if err := Apply(context.Background(), recorder(t, &calls), plan, live, Limits{Changes: 10, Removals: 0}, io.Discard); err != nil {
			t.Fatalf("apply failed: %v", err)
		}
		want := []string{`POST /orgs/acme/invitations {"invitee_id":3,"role":"direct_member","team_ids":[11]}`}
		if !slices.Equal(calls, want) {
			t.Fatalf("calls = %v, want %v", calls, want)
		}
	})

	t.Run("pending org invitation role mismatch still blocks under only-invites", func(t *testing.T) {
		head, live := declared(), matching()
		head.Members["new"] = config.Member{Login: "new", Admin: false}
		live.Invitations = []github.Invitation{{ID: 1, Login: "new", Role: "admin", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}

		plan := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
		if len(plan.Blocked) != 1 || len(plan.Changes) != 0 {
			t.Fatalf("expected blocker on mismatched pending org invite, got %v", lines(plan))
		}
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

func TestRenamedMemberCollaborators(t *testing.T) {
	inviteTime := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	setupRenamed := func() (*config.Org, *github.Live) {
		head, live := declared(), matching()
		head.Members["oldlee"] = config.Member{Login: "oldlee", ID: 20}
		live.Members["lee"] = github.Member{Login: "Lee", ID: 20}
		return head, live
	}

	t.Run("matching grant on renamed member produces no changes or blockers", func(t *testing.T) {
		head, live := setupRenamed()
		head.Repos["app"].Collaborators["oldlee"] = config.Collaborator{Login: "oldlee", Permission: "pull"}
		live.Repos["app"].Direct["lee"] = github.DirectAccess{Login: "Lee", Permission: "pull"}
		live.MissingUsers["oldlee"] = true

		plan := Build(head, live)
		if len(plan.Changes) != 0 || len(plan.Blocked) != 0 {
			t.Fatalf("unexpected changes or blockers: %v", lines(plan))
		}
		if !slices.Equal(plan.Renamed, []string{"user oldlee is now Lee"}) {
			t.Fatalf("renamed = %v", plan.Renamed)
		}
	})

	t.Run("grant and upgrade target live login and never stale login", func(t *testing.T) {
		head, live := setupRenamed()
		head.Repos["app"].Collaborators["oldlee"] = config.Collaborator{Login: "oldlee", Permission: "push"}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 || len(plan.Changes) != 1 || plan.Changes[0].Op != SetCollaborator || plan.Changes[0].User != "Lee" {
			t.Fatalf("unexpected plan: %v (%+v)", lines(plan), plan.Changes)
		}
	})

	t.Run("partial revocation removes direct access and cancels repo invitation for renamed member", func(t *testing.T) {
		head, live := setupRenamed()
		head.Management.Repositories = config.Partial
		app := head.Repos["app"]
		app.RevokedCollaborators = map[string]bool{"oldlee": true}
		head.Repos["app"] = app
		live.Repos["app"].Direct["lee"] = github.DirectAccess{Login: "Lee", Permission: "pull"}
		live.RepoInvitations["app"] = []github.RepoInvitation{{ID: 9, Login: "Lee", Permission: "push", CreatedAt: inviteTime}}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 || len(plan.Changes) != 2 {
			t.Fatalf("unexpected plan: %v", lines(plan))
		}
		for _, c := range plan.Changes {
			if c.User != "Lee" {
				t.Fatalf("expected live login Lee, got %+v", c)
			}
		}
	})

	t.Run("pending repo invitation matches and blocks mismatches on live login", func(t *testing.T) {
		head, live := setupRenamed()
		head.Repos["app"].Collaborators["oldlee"] = config.Collaborator{Login: "oldlee", Permission: "pull"}
		live.RepoInvitations["app"] = []github.RepoInvitation{{ID: 9, Login: "Lee", Permission: "pull", CreatedAt: inviteTime}}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 || len(plan.Changes) != 0 || len(plan.Waiting) != 1 || !strings.Contains(plan.Waiting[0], "Lee") {
			t.Fatalf("expected waiting for Lee, got %v", lines(plan))
		}

		live.RepoInvitations["app"][0].Permission = "admin"
		plan = Build(head, live)
		if len(plan.Blocked) != 1 || !strings.Contains(plan.Blocked[0], "Lee") {
			t.Fatalf("expected mismatch blocker for Lee, got %v", lines(plan))
		}
	})

	t.Run("overall direct access on renamed member blocks even in partial repo mode", func(t *testing.T) {
		head, live := setupRenamed()
		head.Management.Repositories = config.Partial
		head.Repos["app"].Collaborators["oldlee"] = config.Collaborator{Login: "oldlee", Permission: "pull"}
		live.Repos["app"].Direct["lee"] = github.DirectAccess{Login: "Lee", Permission: "pull", Overall: true}

		plan := Build(head, live)
		if len(plan.Blocked) != 1 || !strings.Contains(plan.Blocked[0], "cannot verify direct access for Lee") {
			t.Fatalf("expected overall blocker for Lee, got %v", lines(plan))
		}
	})

	t.Run("reused old login is not classified as guest or given access", func(t *testing.T) {
		head, live := setupRenamed()
		head.Repos["app"].Collaborators["oldlee"] = config.Collaborator{Login: "oldlee", Permission: "pull"}
		live.Members["oldlee"] = github.Member{Login: "oldlee", ID: 99}
		live.Repos["app"].Direct["oldlee"] = github.DirectAccess{Login: "oldlee", Permission: "admin"}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", lines(plan))
		}
		if slices.ContainsFunc(plan.Changes, func(c Change) bool { return c.Op == ConvertMember && c.User == "oldlee" }) {
			t.Fatalf("reused old login must not be converted as guest: %v", lines(plan))
		}
		if !slices.ContainsFunc(plan.Changes, func(c Change) bool { return c.Op == RemoveMember && c.User == "oldlee" }) {
			t.Fatalf("reused old login should be removed from org: %v", lines(plan))
		}
		if !slices.ContainsFunc(plan.Changes, func(c Change) bool { return c.Op == SetCollaborator && c.User == "Lee" && c.Permission == "pull" }) {
			t.Fatalf("expected collaborator grant to Lee: %v", lines(plan))
		}
	})

	t.Run("conflicting collaborator aliases block without stale writes or removals", func(t *testing.T) {
		for name, edit := range map[string]func(*config.Org){
			"duplicate grants": func(head *config.Org) {
				head.Repos["app"].Collaborators["oldlee"] = config.Collaborator{Login: "oldlee", Permission: "pull"}
				head.Repos["app"].Collaborators["lee"] = config.Collaborator{Login: "lee", Permission: "push"}
			},
			"grant and revocation": func(head *config.Org) {
				head.Management.Repositories = config.Partial
				app := head.Repos["app"]
				app.Collaborators["oldlee"] = config.Collaborator{Login: "oldlee", Permission: "pull"}
				app.RevokedCollaborators = map[string]bool{"lee": true}
				head.Repos["app"] = app
			},
			"duplicate revocations": func(head *config.Org) {
				head.Management.Repositories = config.Partial
				app := head.Repos["app"]
				app.RevokedCollaborators = map[string]bool{"oldlee": true, "lee": true}
				head.Repos["app"] = app
			},
			"member rename conflict": func(head *config.Org) {
				head.Members["lee"] = config.Member{Login: "lee"}
				head.Repos["app"].Collaborators["oldlee"] = config.Collaborator{Login: "oldlee", Permission: "pull"}
			},
		} {
			t.Run(name, func(t *testing.T) {
				head, live := setupRenamed()
				live.Repos["app"].Direct["lee"] = github.DirectAccess{Login: "Lee", Permission: "pull"}
				edit(head)

				plan := Build(head, live)
				if len(plan.Blocked) == 0 {
					t.Fatalf("expected blocker, got %v", lines(plan))
				}
				for _, c := range plan.Changes {
					if strings.EqualFold(c.User, "oldlee") || strings.EqualFold(c.User, "lee") {
						t.Fatalf("unexpected write for conflicted user: %+v", c)
					}
				}
			})
		}
	})
}

func TestPartialExternalTeamParents(t *testing.T) {
	t.Run("creates nested teams under external parent in order and preserves parent", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Unmanaged, Teams: config.Partial, Repositories: config.Unmanaged}
		head.Members, head.Repos = nil, nil
		head.Teams = map[string]config.Team{
			"sub": {Name: "Sub", Parent: "platform-child"},
			"platform-child": {
				Name:    "Platform Child",
				Parent:  "platform",
				Members: []string{"ann"},
			},
		}
		live.Teams = map[string]*github.Team{
			"platform": {
				ID: 20, Slug: "platform", Name: "Platform", Description: "keep", Closed: true,
				Notifications: "notifications_disabled",
				Members:       map[string]github.TeamMember{"boss": {Login: "boss", Maintainer: true}},
				Repos:         map[string]string{"app": "admin"},
			},
		}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", lines(plan))
		}
		if len(plan.Changes) != 3 ||
			plan.Changes[0].Op != CreateTeam || plan.Changes[0].Team != "platform-child" ||
			plan.Changes[1].Op != CreateTeam || plan.Changes[1].Team != "sub" ||
			plan.Changes[2].Op != SetTeamMember || plan.Changes[2].Team != "platform-child" {
			t.Fatalf("unexpected plan order: %v", lines(plan))
		}
		if !slices.ContainsFunc(plan.Undeclared, func(f Finding) bool { return f.Kind == "undeclared teams" && f.Text == "team platform" }) {
			t.Fatalf("expected preserved platform in undeclared: %+v", plan.Undeclared)
		}

		var calls []string
		nextID := int64(30)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rate_limit" {
				io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
			if r.Method == http.MethodPost && r.URL.Path == "/orgs/acme/teams" {
				var req struct{ Name string }
				_ = json.Unmarshal(body, &req)
				nextID++
				slug := strings.ToLower(strings.ReplaceAll(req.Name, " ", "-"))
				json.NewEncoder(w).Encode(map[string]any{"id": nextID, "slug": slug})
			}
		}))
		t.Cleanup(server.Close)
		client := github.NewClient("token", time.Minute, io.Discard)
		client.BaseURL = server.URL

		if err := Apply(context.Background(), client, plan, live, Limits{Changes: 10}, io.Discard); err != nil {
			t.Fatalf("apply failed: %v", err)
		}
		want := []string{
			`POST /orgs/acme/teams {"name":"Platform Child","description":"","privacy":"closed","notification_setting":"notifications_enabled","parent_team_id":20}`,
			`POST /orgs/acme/teams {"name":"Sub","description":"","privacy":"closed","notification_setting":"notifications_enabled","parent_team_id":31}`,
			`PUT /orgs/acme/teams/platform-child/memberships/ann {"role":"member"}`,
		}
		if !slices.Equal(calls, want) {
			t.Fatalf("calls =\n  %s\nwant:\n  %s", strings.Join(calls, "\n  "), strings.Join(want, "\n  "))
		}
	})

	t.Run("moving under undeclared child of current parent is not a removal", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Unmanaged, Teams: config.Partial, Repositories: config.Unmanaged}
		head.Members, head.Repos = nil, nil
		head.Teams = map[string]config.Team{
			"core": {Name: "Core", Parent: "platform", Members: []string{"ann"}},
		}
		live.Teams["platform"] = &github.Team{ID: 20, Slug: "platform", Name: "Platform", Closed: true, Notifications: "notifications_enabled", Parent: "engineering"}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 || len(plan.Changes) != 1 || plan.Changes[0].Op != UpdateTeam || plan.Changes[0].Removal {
			t.Fatalf("expected non-removal UpdateTeam, got %v (%+v)", lines(plan), plan.Changes)
		}
	})

	t.Run("reparenting inversion across undeclared team orders detach before attach with dependency", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Unmanaged, Teams: config.Partial, Repositories: config.Unmanaged}
		head.Members, head.Repos = nil, nil
		head.Teams = map[string]config.Team{
			"a": {Name: "A"},
			"b": {Name: "B", Parent: "a"},
		}
		live.Teams = map[string]*github.Team{
			"a":   {ID: 10, Slug: "a", Name: "A", Closed: true, Notifications: "notifications_enabled", Parent: "ext"},
			"ext": {ID: 11, Slug: "ext", Name: "Ext", Closed: true, Notifications: "notifications_enabled", Parent: "b"},
			"b":   {ID: 12, Slug: "b", Name: "B", Closed: true, Notifications: "notifications_enabled"},
		}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 || len(plan.Changes) != 2 || plan.Changes[0].Team != "a" || plan.Changes[1].Team != "b" {
			t.Fatalf("expected UpdateTeam(a) before UpdateTeam(b), got %v", lines(plan))
		}
		assertRequirementsOrdered(t, plan)
		if !slices.Contains(plan.Changes[1].requires, changeKey(plan.Changes[0])) {
			t.Fatalf("expected UpdateTeam(b) to require UpdateTeam(a), got %+v", plan.Changes[1].requires)
		}
	})

	t.Run("validates existence privacy cycles and authoritative mode", func(t *testing.T) {
		for name, tc := range map[string]struct {
			mode        config.Mode
			headTeams   map[string]config.Team
			liveTeams   map[string]*github.Team
			wantBlocked string
		}{
			"missing external parent": {
				mode: config.Partial,
				headTeams: map[string]config.Team{
					"app": {Name: "App", Parent: "platform"},
					"sub": {Name: "Sub", Parent: "app"},
				},
				liveTeams:   map[string]*github.Team{},
				wantBlocked: "team app: parent team platform does not exist",
			},
			"secret external parent": {
				mode:      config.Partial,
				headTeams: map[string]config.Team{"app": {Name: "App", Parent: "platform"}},
				liveTeams: map[string]*github.Team{
					"platform": {ID: 20, Slug: "platform", Name: "Platform", Closed: false},
				},
				wantBlocked: "team app: parent team platform is secret",
			},
			"secret team with surviving undeclared child": {
				mode:      config.Partial,
				headTeams: map[string]config.Team{"eng": {Name: "Eng", Privacy: "secret"}},
				liveTeams: map[string]*github.Team{
					"eng": {ID: 10, Slug: "eng", Name: "Eng", Closed: true},
					"sub": {ID: 11, Slug: "sub", Name: "Sub", Closed: true, Parent: "eng"},
				},
				wantBlocked: "team eng: cannot be secret while child team sub has it as parent",
			},
			"cycle through live hierarchy": {
				mode:      config.Partial,
				headTeams: map[string]config.Team{"eng": {Name: "Eng", Parent: "infra"}},
				liveTeams: map[string]*github.Team{
					"eng":      {ID: 10, Slug: "eng", Name: "Eng", Closed: true},
					"platform": {ID: 11, Slug: "platform", Name: "Platform", Closed: true, Parent: "eng"},
					"infra":    {ID: 12, Slug: "infra", Name: "Infra", Closed: true, Parent: "platform"},
				},
				wantBlocked: "team eng: parent infra creates a cycle",
			},
			"multi-team cycle through live external team": {
				mode: config.Partial,
				headTeams: map[string]config.Team{
					"a": {Name: "A", Parent: "ext"},
					"b": {Name: "B", Parent: "a"},
				},
				liveTeams: map[string]*github.Team{
					"a":   {ID: 10, Slug: "a", Name: "A", Closed: true},
					"b":   {ID: 11, Slug: "b", Name: "B", Closed: true},
					"ext": {ID: 12, Slug: "ext", Name: "Ext", Closed: true, Parent: "b"},
				},
				wantBlocked: "creates a cycle",
			},
			"authoritative mode rejects undeclared external parent": {
				mode:      config.Authoritative,
				headTeams: map[string]config.Team{"app": {Name: "App", Parent: "platform"}},
				liveTeams: map[string]*github.Team{
					"platform": {ID: 20, Slug: "platform", Name: "Platform", Closed: true},
				},
				wantBlocked: "team app: parent team platform is not declared",
			},
		} {
			t.Run(name, func(t *testing.T) {
				head := &config.Org{
					Name:       "acme",
					Management: config.Management{Members: config.Unmanaged, Teams: tc.mode, Repositories: config.Unmanaged},
					Teams:      tc.headTeams,
				}
				live := &github.Live{Teams: tc.liveTeams}
				plan := Build(head, live)
				if !slices.ContainsFunc(plan.Blocked, func(s string) bool { return strings.Contains(s, tc.wantBlocked) }) {
					t.Fatalf("blocked = %v, want substring %q", plan.Blocked, tc.wantBlocked)
				}
				for _, c := range plan.Changes {
					if c.Op == CreateTeam || c.Op == UpdateTeam {
						t.Fatalf("unexpected team write on blocked hierarchy: %+v", c)
					}
				}
			})
		}
	})
}
