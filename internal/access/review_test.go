package access

import (
	"strings"
	"testing"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestReviewIDSemantics(t *testing.T) {
	base := func() (*config.Org, *github.Live) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops", Members: []string{"lee"}},
			},
		}
		live := baseEffectiveLive()
		live.Repos["api"] = &github.Repo{Name: "api", Direct: map[string]github.DirectAccess{}}
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"api": "pull"},
		}
		return head, live
	}

	h1, l1 := base()
	p1 := Build(h1, l1)
	id1 := p1.ReviewID()
	if !strings.HasPrefix(id1, "sha256:") || len(id1) != len("sha256:")+64 {
		t.Fatalf("unexpected review_id format: %q", id1)
	}
	if p1.ReviewID() != id1 {
		t.Fatal("review_id is not deterministic")
	}

	pTextChanged := Build(h1, l1)
	pTextChanged.Changes[0].Text = "rewritten prose"
	pTextChanged.EffectiveAccess.Changes[0].AfterSources[0].Label = "rewritten label"
	pTextChanged.EffectiveAccess.Notes = []string{"rewritten note"}
	pTextChanged.EffectiveAccess.Summary.Total = 999
	if pTextChanged.ReviewID() != id1 {
		t.Fatal("review_id must not depend on rendered text, labels, notes, or summary counts")
	}

	cases := []struct {
		name   string
		mutate func(h *config.Org, l *github.Live, opts *BuildOptions)
	}{
		{"identity id change", func(_ *config.Org, l *github.Live, _ *BuildOptions) {
			m := l.Members["lee"]
			m.ID = 999
			l.Members["lee"] = m
		}},
		{"team gains admin on same join", func(_ *config.Org, l *github.Live, _ *BuildOptions) {
			l.Teams["ops"].Repos["api"] = "admin"
		}},
		{"different repo", func(_ *config.Org, l *github.Live, _ *BuildOptions) {
			delete(l.Repos, "api")
			l.Repos["other"] = &github.Repo{Name: "other", Direct: map[string]github.DirectAccess{}}
			l.Teams["ops"].Repos = map[string]string{"other": "pull"}
		}},
		{"inheritance path change", func(h *config.Org, l *github.Live, _ *BuildOptions) {
			h.Teams["parent"] = config.Team{Name: "Parent"}
			ops := h.Teams["ops"]
			ops.Parent = "parent"
			h.Teams["ops"] = ops
			l.Teams["parent"] = &github.Team{
				ID: 11, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{},
				Repos:   map[string]string{"api": "pull"},
			}
			l.Teams["ops"].Parent = "parent"
		}},
		{"uncertainty change", func(_ *config.Org, l *github.Live, _ *BuildOptions) {
			l.Repos["api"].Direct["lee"] = github.DirectAccess{Login: "lee", ID: 2, Permission: "push", Overall: true}
		}},
		{"org change", func(h *config.Org, _ *github.Live, _ *BuildOptions) {
			h.Name = "beta"
		}},
		{"scope change", func(h *config.Org, _ *github.Live, _ *BuildOptions) {
			h.Management.Teams = config.Partial
		}},
		{"only-invites scope change", func(_ *config.Org, _ *github.Live, opts *BuildOptions) {
			opts.OnlyInvites = true
		}},
		{"team membership change on repo grant", func(h *config.Org, l *github.Live, _ *BuildOptions) {
			h.Management.Teams = config.Unmanaged
			h.Management.Repositories = config.Authoritative
			h.Teams = nil
			h.Repos = map[string]config.Repo{"api": {Name: "api", Teams: map[string]string{"ops": "admin"}}}
			l.Teams["ops"].Members["sam"] = github.TeamMember{Login: "sam"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, l := base()
			var opts BuildOptions
			tc.mutate(h, l, &opts)
			if got := BuildWithOptions(h, l, opts).ReviewID(); got == id1 {
				t.Fatalf("review_id did not change for %s", tc.name)
			}
		})
	}
}

func TestMaxAdminExposuresLimit(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Unmanaged},
		Members: map[string]config.Member{
			"alice":   {Login: "alice", Admin: true},
			"lee":     {Login: "lee"},
			"sam":     {Login: "sam"},
			"newuser": {Login: "newuser"},
		},
		Teams: map[string]config.Team{
			"parent": {Name: "Parent"},
			"leaf":   {Name: "Leaf", Members: []string{"lee"}},
			"ops":    {Name: "Ops", Members: []string{"newuser"}},
		},
	}
	live := baseEffectiveLive()
	live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
	live.Repos["api"] = &github.Repo{Name: "api", Direct: map[string]github.DirectAccess{}}
	live.Teams["parent"] = &github.Team{
		ID: 10, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{},
		Repos:   map[string]string{"app": "admin"},
	}
	live.Teams["leaf"] = &github.Team{
		ID: 11, Slug: "leaf", Name: "Leaf", Parent: "parent", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{},
		Repos:   map[string]string{"app": "admin"},
	}
	live.Teams["ops"] = &github.Team{
		ID: 12, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{},
		Repos:   map[string]string{"api": "admin"},
	}

	plan := Build(head, live)
	if got := plan.AdminExposures(); got != 2 {
		t.Fatalf("AdminExposures = %d, want 2 (1 pending + 1 possible)", got)
	}
	if err := (Limits{Changes: 25, Removals: 10}).Check(plan); err != nil {
		t.Fatalf("default unset limit should pass: %v", err)
	}
	if err := (Limits{Changes: 25, Removals: 10, MaxAdminExposures: intPtr(2)}).Check(plan); err != nil {
		t.Fatalf("exact cap should pass: %v", err)
	}
	if err := (Limits{Changes: 25, Removals: 10, MaxAdminExposures: intPtr(1)}).Check(plan); err == nil || !strings.Contains(err.Error(), "--max-admin-exposures=1") {
		t.Fatalf("expected cap=1 failure, got %v", err)
	}
	if err := (Limits{Changes: 25, Removals: 10, MaxAdminExposures: intPtr(0)}).Check(plan); err == nil || !strings.Contains(err.Error(), "--max-admin-exposures=0") {
		t.Fatalf("expected cap=0 failure, got %v", err)
	}
}
