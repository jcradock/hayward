package access

import (
	"slices"
	"testing"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestUnmanagedTeamMembersPreservesRosterAndManagesRest(t *testing.T) {
	live := &github.Live{
		Members: map[string]github.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"bob":   {Login: "bob", ID: 2},
			"carol": {Login: "carol", ID: 3},
		},
		Teams: map[string]*github.Team{
			"external": {
				ID: 10, Slug: "external", Name: "External", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{},
				Repos:   map[string]string{"legacy": "pull"},
			},
			"sso-eng": {
				ID: 11, Slug: "sso-eng", Name: "SSO Eng", Description: "Old", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{
					"alice": {Login: "alice", Maintainer: true},
					"bob":   {Login: "bob", Maintainer: false},
				},
				Repos: map[string]string{"app": "pull"},
			},
			"core": {
				ID: 12, Slug: "core", Name: "Core", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{"carol": {Login: "carol"}},
				Repos:   map[string]string{},
			},
		},
		Repos: map[string]*github.Repo{
			"app":    {ID: 100, Name: "app", Direct: map[string]github.DirectAccess{}},
			"legacy": {ID: 101, Name: "legacy", Direct: map[string]github.DirectAccess{}},
		},
		RoleIDs:   map[string]int64{"security": 50},
		TeamRoles: map[string][]string{},
		UserRoles: map[string][]string{},
	}
	head := &config.Org{
		Name: "acme",
		Management: config.Management{
			Members:      config.Unmanaged,
			Teams:        config.Partial,
			Repositories: config.Partial,
		},
		Teams: map[string]config.Team{
			"sso-eng": {
				Name:        "SSO Eng",
				Description: "Synced",
				Parent:      "external",
				Management:  config.TeamManagement{Members: config.Unmanaged},
				OrgRoles:    []string{"security"},
			},
			"core": {
				Name: "Core",
			},
		},
		Repos: map[string]config.Repo{
			"app": {Name: "app", Teams: map[string]string{"sso-eng": "admin"}},
		},
	}

	plan := Build(head, live)
	if len(plan.Blocked) != 0 {
		t.Fatalf("unexpected blockers: %v", plan.Blocked)
	}
	for _, c := range plan.Changes {
		if (c.Op == SetTeamMember || c.Op == RemoveTeamMember) && c.Team == "sso-eng" {
			t.Fatalf("unexpected roster write on unmanaged team: %+v", c)
		}
	}
	wantOps := []Op{UpdateTeam, RemoveTeamMember, AddTeamRole, SetTeamRepo}
	var gotOps []Op
	for _, c := range plan.Changes {
		gotOps = append(gotOps, c.Op)
	}
	if !slices.Equal(gotOps, wantOps) {
		t.Fatalf("ops = %v, want %v (%v)", gotOps, wantOps, lines(plan))
	}
	if plan.Changes[1].Team != "core" || plan.Changes[1].User != "carol" {
		t.Fatalf("expected default authoritative removal on sibling team core, got %+v", plan.Changes[1])
	}

	if plan.EffectiveAccess.Summary.AdminExposures != 1 {
		t.Fatalf("expected 1 admin exposure for bob via observed sso-eng roster, got %+v", plan.EffectiveAccess)
	}
	var bobApp, bobLegacy bool
	for _, ch := range plan.EffectiveAccess.Changes {
		if ch.User == "bob" && ch.Repo == "app" && ch.After == "admin" && ch.AdminExposure {
			bobApp = true
		}
		if ch.User == "bob" && ch.Repo == "legacy" && ch.Direction == AccessGain && ch.After == "pull" {
			bobLegacy = true
		}
	}
	if !bobApp || !bobLegacy {
		t.Fatalf("expected observed roster projections for repo grant and inherited parent grant, got %+v", plan.EffectiveAccess.Changes)
	}
}

func TestUnmanagedTeamMembersOrgSemanticsAndInvites(t *testing.T) {
	live := &github.Live{
		Members: map[string]github.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"bob":   {Login: "bob", ID: 2},
			"carol": {Login: "carol", ID: 3},
		},
		UserIDs: map[string]int64{"dave": 4},
		Teams: map[string]*github.Team{
			"sso-eng": {
				ID: 10, Slug: "sso-eng", Name: "SSO Eng", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{
					"alice": {Login: "alice", Maintainer: true},
					"bob":   {Login: "bob"},
					"carol": {Login: "carol"},
				},
				Repos: map[string]string{"app": "push"},
			},
			"core": {
				ID: 11, Slug: "core", Name: "Core", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{},
				Repos:   map[string]string{},
			},
		},
		Repos: map[string]*github.Repo{
			"app": {ID: 100, Name: "app", Direct: map[string]github.DirectAccess{}},
		},
	}
	head := &config.Org{
		Name: "acme",
		Management: config.Management{
			Members:      config.Authoritative,
			Teams:        config.Authoritative,
			Repositories: config.Authoritative,
		},
		Members: map[string]config.Member{
			"alice": {Login: "alice", ID: 1, Role: "admin", Admin: true},
			"dave":  {Login: "dave", ID: 4, Role: "member"},
		},
		Teams: map[string]config.Team{
			"sso-eng": {
				Name:       "SSO Eng",
				Management: config.TeamManagement{Members: config.Unmanaged},
				Members:    []string{"dave"},
			},
			"core": {
				Name:    "Core",
				Members: []string{"dave"},
			},
		},
		Repos: map[string]config.Repo{
			"app": {
				Name:          "app",
				Teams:         map[string]string{"sso-eng": "admin"},
				Collaborators: map[string]config.Collaborator{"carol": {Login: "carol", Permission: "pull"}},
			},
		},
	}

	plan := Build(head, live)
	if len(plan.Blocked) != 0 {
		t.Fatalf("unexpected blockers: %v", plan.Blocked)
	}

	remBob := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == RemoveMember && c.User == "bob" })
	convCarol := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == ConvertMember && c.User == "carol" })
	setApp := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == SetTeamRepo && c.Team == "sso-eng" && c.Permission == "admin" })
	invDave := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == Invite && c.User == "dave" })
	setCarolCollab := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == SetCollaborator && c.User == "carol" && c.Permission == "pull" })

	if remBob < 0 || convCarol < 0 || setApp < 0 || invDave < 0 || setCarolCollab < 0 {
		t.Fatalf("missing expected changes: %v", lines(plan))
	}
	if !slices.Equal(plan.Changes[invDave].Teams, []string{"core"}) {
		t.Fatalf("invite teams = %v, want [core] only", plan.Changes[invDave].Teams)
	}
	if !slices.Contains(plan.Changes[setApp].requires, changeKey(plan.Changes[remBob])) ||
		!slices.Contains(plan.Changes[setApp].requires, changeKey(plan.Changes[convCarol])) {
		t.Fatalf("grant increase must depend on departing observed members: %+v", plan.Changes[setApp])
	}
	if !plan.Changes[setCarolCollab].Removal {
		t.Fatalf("downgrading retained sso-eng push grant to pull on conversion should count as removal: %+v", plan.Changes[setCarolCollab])
	}

	delete(live.Teams, "sso-eng")
	inviteOnly := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
	if len(inviteOnly.Blocked) != 0 || len(inviteOnly.Changes) != 1 || !slices.Equal(inviteOnly.Changes[0].Teams, []string{"core"}) {
		t.Fatalf("only-invites unexpectedly included or blocked on unmanaged team: %+v", inviteOnly)
	}
}

func TestReviewScopeIncludesTeamMemberManagement(t *testing.T) {
	live := &github.Live{
		Members: map[string]github.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"bob":   {Login: "bob", ID: 2},
		},
		Teams: map[string]*github.Team{
			"alpha": {ID: 10, Slug: "alpha", Name: "Alpha", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{}},
			"beta":  {ID: 11, Slug: "beta", Name: "Beta", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{}},
		},
		Repos: map[string]*github.Repo{
			"app": {ID: 100, Name: "app", Direct: map[string]github.DirectAccess{}},
		},
	}
	head := &config.Org{
		Name: "acme",
		Management: config.Management{
			Members:      config.Unmanaged,
			Teams:        config.Authoritative,
			Repositories: config.Authoritative,
		},
		Teams: map[string]config.Team{
			"alpha": {Name: "Alpha"},
			"beta":  {Name: "Beta"},
		},
		Repos: map[string]config.Repo{
			"app": {Name: "app"},
		},
	}

	defaultID := Build(head, live).ReviewID()
	head.Teams["alpha"] = config.Team{Name: "Alpha", Management: config.TeamManagement{Members: config.Authoritative}}
	if got := Build(head, live).ReviewID(); got != defaultID {
		t.Fatalf("explicit authoritative changed review_id: %s != %s", got, defaultID)
	}

	head.Teams["alpha"] = config.Team{Name: "Alpha", Management: config.TeamManagement{Members: config.Unmanaged}}
	unmanagedID := Build(head, live).ReviewID()
	if unmanagedID == defaultID {
		t.Fatal("switching team to unmanaged members did not change review_id")
	}

	head.Teams["beta"] = config.Team{Name: "Beta", Management: config.TeamManagement{Members: config.Unmanaged}}
	if Build(head, live).ReviewID() != Build(head, live).ReviewID() {
		t.Fatal("review_id not deterministic with multiple unmanaged teams")
	}

	app := head.Repos["app"]
	app.Teams = map[string]string{"alpha": "push"}
	head.Repos["app"] = app
	beforeRosterChange := Build(head, live).ReviewID()
	live.Teams["alpha"].Members["bob"] = github.TeamMember{Login: "bob"}
	if Build(head, live).ReviewID() == beforeRosterChange {
		t.Fatal("external roster change affecting planned repo grant did not invalidate review_id")
	}
}
