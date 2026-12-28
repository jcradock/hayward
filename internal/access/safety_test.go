package access

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestApplyPreflightRefusesUnsafeHandCraftedPlansWithZeroCalls(t *testing.T) {
	tests := []struct {
		name string
		plan *Plan
	}{
		{
			name: "remove sole owner directly",
			plan: &Plan{Org: "acme", Changes: []Change{{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"}}},
		},
		{
			name: "case-insensitive login match",
			plan: &Plan{Org: "acme", Changes: []Change{{Op: SetMemberRole, User: "BOSS", Permission: "member", Removal: true, Text: "demote BOSS"}}},
		},
		{
			name: "convert sole owner directly",
			plan: &Plan{Org: "acme", Changes: []Change{{Op: ConvertMember, User: "boss", Removal: true, Text: "convert boss"}}},
		},
		{
			name: "wrong order remove before promote",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
				{Op: SetMemberRole, User: "ann", Permission: "admin", Text: "promote ann"},
			}},
		},
		{
			name: "promoting a non-member does not create an active owner",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: SetMemberRole, User: "outsider", Permission: "admin", Text: "promote outsider"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "removing then re-promoting an active member does not create an active owner",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: RemoveMember, User: "ann", Removal: true, Text: "remove ann"},
				{Op: SetMemberRole, User: "ann", Permission: "admin", Text: "promote ann"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "duplicate promotion of sole owner does not double count",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: SetMemberRole, User: "boss", Permission: "admin", Text: "promote boss"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "invite admin then remove sole owner",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: Invite, User: "new", UserID: 3, Permission: "admin", Text: "invite new"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "conflicting planned and live account ids on promotion refused before API calls",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: SetMemberRole, User: "ann", UserID: 999, Permission: "admin", Text: "promote ann"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "blocked plan refused before any API calls",
			plan: &Plan{
				Org:     "acme",
				Changes: []Change{{Op: Invite, User: "new", UserID: 3, Permission: "admin", Text: "invite new"}},
				Blocked: []string{"cannot remove boss from the organisation: no active organisation owner would remain"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			live := matching()
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				w.WriteHeader(http.StatusInternalServerError)
			}))
			t.Cleanup(server.Close)
			client := github.NewClient("token", time.Minute, io.Discard)
			client.BaseURL = server.URL

			err := Apply(context.Background(), client, tc.plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
			if err == nil {
				t.Fatal("expected Apply to refuse unsafe plan")
			}
			if requests != 0 {
				t.Fatalf("expected 0 HTTP requests, got %d", requests)
			}
		})
	}

	t.Run("missing known account id on promotion refused before API calls", func(t *testing.T) {
		live := matching()
		live.Members["ann"] = github.Member{Login: "ann", ID: 0}
		plan := &Plan{Org: "acme", Changes: []Change{
			{Op: SetMemberRole, User: "ann", Permission: "admin", Text: "promote ann"},
			{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
		}}
		requests := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests++
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(server.Close)
		client := github.NewClient("token", time.Minute, io.Discard)
		client.BaseURL = server.URL

		if err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard); err == nil {
			t.Fatal("expected Apply to refuse promotion with missing known account id")
		}
		if requests != 0 {
			t.Fatalf("expected 0 HTTP requests, got %d", requests)
		}
	})
}

func TestPermissionDowngradesCountedAgainstRemovalLimits(t *testing.T) {
	tests := []struct {
		name         string
		edit         func(head *config.Org, live *github.Live)
		wantRemovals int
		wantChanges  int
	}{
		{
			name: "org admin demotion counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Members["carol"] = github.Member{Login: "carol", ID: 10, Admin: true}
				head.Members["carol"] = config.Member{Login: "carol", Admin: false}
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "org member promotion does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "team maintainer demotion counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["core"].Members["ann"] = github.TeamMember{Login: "ann", Maintainer: true}
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "team member promotion to maintainer does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Maintainers: []string{"ann"}}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "team repo downgrade admin to push counts as removal",
			edit: func(_ *config.Org, live *github.Live) {
				live.Teams["core"].Repos["app"] = "admin"
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "team repo downgrade maintain to triage counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["core"].Repos["app"] = "maintain"
				head.Repos["app"].Teams["core"] = "triage"
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "team repo upgrade push to admin does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Repos["app"].Teams["core"] = "admin"
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "team repo unknown custom role conservatively counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["core"].Repos["app"] = "release_manager"
				head.Repos["app"].Teams["core"] = "admin"
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "collaborator downgrade admin to pull counts as removal",
			edit: func(_ *config.Org, live *github.Live) {
				live.Repos["app"].Direct["guest"] = github.DirectAccess{Login: "guest", Permission: "admin"}
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "collaborator upgrade pull to push does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Repos["app"].Collaborators["guest"] = config.Collaborator{Login: "guest", Permission: "push"}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "new collaborator grant does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Repos["app"].Collaborators["new"] = config.Collaborator{Login: "new", Permission: "pull"}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "collaborator unknown custom role conservatively counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Repos["app"].Direct["guest"] = github.DirectAccess{Login: "guest", Permission: "security_reviewer"}
				head.Repos["app"].Collaborators["guest"] = config.Collaborator{Login: "guest", Permission: "push"}
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "removing team parent conservatively counts as removal",
			edit: func(head *config.Org, _ *github.Live) {
				core := head.Teams["core"]
				core.Parent = ""
				head.Teams["core"] = core
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "reparenting team to unrelated branch conservatively counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["ops"] = &github.Team{ID: 12, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}
				head.Teams["ops"] = config.Team{Name: "Ops"}
				core := head.Teams["core"]
				core.Parent = "ops"
				head.Teams["core"] = core
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "reparenting team upward away from intermediate parent conservatively counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["backend"] = &github.Team{ID: 12, Slug: "backend", Name: "Backend", Parent: "engineering", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}
				live.Teams["core"].Parent = "backend"
				head.Teams["backend"] = config.Team{Name: "Backend", Parent: "engineering"}
				core := head.Teams["core"]
				core.Parent = "engineering"
				head.Teams["core"] = core
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "reparenting team under descendant of existing parent does not count as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["backend"] = &github.Team{ID: 12, Slug: "backend", Name: "Backend", Parent: "engineering", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}
				head.Teams["backend"] = config.Team{Name: "Backend", Parent: "engineering"}
				core := head.Teams["core"]
				core.Parent = "backend"
				head.Teams["core"] = core
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "attaching parent to top-level team does not count as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["ops"] = &github.Team{ID: 12, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}
				head.Teams["ops"] = config.Team{Name: "Ops", Parent: "engineering"}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "team metadata update does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				eng := head.Teams["engineering"]
				eng.Description = "Core engineering org"
				head.Teams["engineering"] = eng
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "overlapping direct admin grant does not exempt team downgrade from removal limit",
			edit: func(head *config.Org, live *github.Live) {
				live.Repos["app"].Direct["ann"] = github.DirectAccess{Login: "ann", Permission: "admin"}
				head.Repos["app"].Collaborators["ann"] = config.Collaborator{Login: "ann", Permission: "admin"}
				live.Teams["core"].Repos["app"] = "admin"
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			head, live := declared(), matching()
			tc.edit(head, live)
			plan := Build(head, live)
			if len(plan.Blocked) != 0 {
				t.Fatalf("unexpected blockers: %v", plan.Blocked)
			}
			if len(plan.Changes) != tc.wantChanges {
				t.Fatalf("changes = %d (%v), want %d", len(plan.Changes), lines(plan), tc.wantChanges)
			}
			if got := plan.Removals(); got != tc.wantRemovals {
				t.Fatalf("Removals() = %d, want %d (changes: %v)", got, tc.wantRemovals, lines(plan))
			}

			// Verify Limits.Check enforces exact threshold.
			if err := (Limits{Changes: 10, Removals: tc.wantRemovals}).Check(plan); err != nil {
				t.Fatalf("expected limit %d to allow plan, got: %v", tc.wantRemovals, err)
			}
			if tc.wantRemovals > 0 {
				if err := (Limits{Changes: 10, Removals: tc.wantRemovals - 1}).Check(plan); err == nil || !strings.Contains(err.Error(), "--max-removals") {
					t.Fatalf("expected limit %d to reject plan, got: %v", tc.wantRemovals-1, err)
				}
			}
		})
	}
}

func TestApplyRefusesPermissionDowngradeWhenMaxRemovalsZero(t *testing.T) {
	head, live := declared(), matching()
	live.Teams["core"].Repos["app"] = "admin" // downgrade admin -> push

	var calls []string
	client := recorder(t, &calls)
	plan := Build(head, live)
	err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 0}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "planned removals (1) exceed --max-removals=0") {
		t.Fatalf("expected removal limit refusal, got: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected zero HTTP writes, got: %v", calls)
	}
}

func TestRenderMatchesConservativeRemovalCount(t *testing.T) {
	head, live := declared(), matching()
	live.Members["carol"] = github.Member{Login: "carol", ID: 10, Admin: true}
	head.Members["carol"] = config.Member{Login: "carol", Admin: false}                   // downgrade (-1)
	live.Teams["core"].Repos["app"] = "admin"                                             // downgrade (-1)
	live.Teams["core"].Members["ann"] = github.TeamMember{Login: "ann", Maintainer: true} // downgrade (-1)
	head.Members["new"] = config.Member{Login: "new"}                                     // additive (+0)

	plan := Build(head, live)
	if len(plan.Changes) != 4 || plan.Removals() != 3 {
		t.Fatalf("changes=%d removals=%d (%v)", len(plan.Changes), plan.Removals(), lines(plan))
	}
	var out strings.Builder
	plan.Render(&out, false, Limits{Changes: 10, Removals: 2})
	rendered := out.String()
	if !strings.Contains(rendered, "planned removals (3) exceed --max-removals=2") {
		t.Fatalf("expected limit warning in render output:\n%s", rendered)
	}
	if !strings.Contains(rendered, "1 addition, 0 modifications, 3 removals") {
		t.Fatalf("summary must match the removal limit count:\n%s", rendered)
	}
	minusLines := 0
	for _, line := range strings.Split(rendered, "\n") {
		if strings.HasPrefix(line, "  - ") {
			minusLines++
		}
	}
	if minusLines != plan.Removals() {
		t.Fatalf("rendered %d minus lines, want %d:\n%s", minusLines, plan.Removals(), rendered)
	}
}
