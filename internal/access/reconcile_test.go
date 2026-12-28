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

func TestRenamedCollaboratorConflict(t *testing.T) {
	head, live := declared(), matching()
	head.Members["old"] = config.Member{Login: "old", ID: 6}
	live.Members["new"] = github.Member{Login: "new", ID: 6}
	app := head.Repos["app"]
	app.Collaborators["old"] = config.Collaborator{Login: "old", Permission: "push"}
	app.RevokedCollaborators = map[string]bool{"new": true}
	head.Repos["app"] = app
	if plan := Build(head, live); len(plan.Blocked) != 1 || len(plan.Changes) != 0 {
		t.Fatalf("expected conflicting aliases to block: %v", lines(plan))
	}
}
