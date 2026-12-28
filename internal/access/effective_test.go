package access

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func baseEffectiveLive() *github.Live {
	return &github.Live{
		Seats:       20,
		FilledSeats: 3,
		Members: map[string]github.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"lee":   {Login: "lee", ID: 2, Admin: false},
			"sam":   {Login: "sam", ID: 3, Admin: false},
		},
		Teams:           map[string]*github.Team{},
		Repos:           map[string]*github.Repo{},
		RoleIDs:         map[string]int64{"all_repo_read": 7},
		TeamRoles:       map[string][]string{},
		UserRoles:       map[string][]string{},
		RepoAliases:     map[string]string{},
		MissingUsers:    map[string]bool{},
		UserIDs:         map[string]int64{"newuser": 99},
		RepoInvitations: map[string][]github.RepoInvitation{},
	}
}

func findEffective(changes []EffectiveAccessChange, user, repo string, pending bool) (EffectiveAccessChange, bool) {
	for _, c := range changes {
		if c.User == user && c.Repo == repo && c.Pending == pending {
			return c, true
		}
	}
	return EffectiveAccessChange{}, false
}

func TestEffectiveAccessTeamsOnlyAdminExposure(t *testing.T) {
	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
		Teams: map[string]config.Team{
			"ops": {Name: "Ops", Members: []string{"lee"}},
		},
	}

	liveZero := baseEffectiveLive()
	liveZero.Teams["ops"] = &github.Team{
		ID:            10,
		Slug:          "ops",
		Name:          "Ops",
		Closed:        true,
		Notifications: "notifications_enabled",
		Members:       map[string]github.TeamMember{},
		Repos:         map[string]string{},
	}
	planZero := Build(head, liveZero)
	if planZero.EffectiveAccess.Summary.Total != 0 || planZero.EffectiveAccess.Summary.AdminExposures != 0 {
		t.Fatalf("0-repo ops summary = %+v, want zero impact", planZero.EffectiveAccess.Summary)
	}

	liveTwelve := baseEffectiveLive()
	opsRepos := map[string]string{}
	for i := 1; i <= 12; i++ {
		name := fmt.Sprintf("repo-%02d", i)
		liveTwelve.Repos[name] = &github.Repo{Name: name, Direct: map[string]github.DirectAccess{}}
		opsRepos[name] = "admin"
	}
	liveTwelve.Teams["ops"] = &github.Team{
		ID:            10,
		Slug:          "ops",
		Name:          "Ops",
		Closed:        true,
		Notifications: "notifications_enabled",
		Members:       map[string]github.TeamMember{},
		Repos:         opsRepos,
	}

	planTwelve := Build(head, liveTwelve)
	s := planTwelve.EffectiveAccess.Summary
	if s.People != 1 || s.Repositories != 12 || s.Total != 12 || s.Gains != 12 {
		t.Fatalf("unexpected summary: %+v", s)
	}
	if s.AdminExposures != 12 || s.KnownAdminPaths != 12 || s.DefiniteAdminEscalations != 0 || s.PendingAdminPaths != 0 {
		t.Fatalf("unexpected admin exposure counts: %+v", s)
	}
	if got := planTwelve.Summarize(); got.TotalChanges != 1 || got.Additions != 1 || got.Risky != 0 {
		t.Fatalf("operation summary changed unexpectedly: %+v", got)
	}

	first, ok := findEffective(planTwelve.EffectiveAccess.Changes, "lee", "repo-01", false)
	if !ok {
		t.Fatalf("missing lee/repo-01 entry in %+v", planTwelve.EffectiveAccess.Changes)
	}
	if first.Direction != AccessGain || first.Before != "" || first.After != "admin" || !first.AdminExposure || first.Certainty != CertaintyKnownPath {
		t.Fatalf("unexpected lee/repo-01 entry: %+v", first)
	}
	if len(first.AfterSources) != 1 || first.AfterSources[0].Kind != "team" || first.AfterSources[0].Team != "ops" || first.AfterSources[0].Label != "team:ops" {
		t.Fatalf("unexpected after sources: %+v", first.AfterSources)
	}
	if !slices.Equal(first.Uncertainties, []string{"org_base_permission", "org_roles"}) {
		t.Fatalf("unexpected uncertainties: %v", first.Uncertainties)
	}

	var compact, colored, full strings.Builder
	limits := Limits{Changes: 25, Removals: 10}
	planTwelve.RenderWithOptions(&compact, RenderOptions{All: false, Limits: limits, Color: false})
	planTwelve.RenderWithOptions(&colored, RenderOptions{All: false, Limits: limits, Color: true})
	planTwelve.RenderWithOptions(&full, RenderOptions{All: true, Limits: limits, Color: false})

	if stripANSI(colored.String()) != compact.String() {
		t.Fatalf("stripped colored differs from plain:\n%s\n---\n%s", stripANSI(colored.String()), compact.String())
	}
	for _, want := range []string{
		"EFFECTIVE ACCESS (1 person, 12 repositories; 12 known admin paths)",
		"  lee: gains admin on 12 repositories (repo-01, repo-02, repo-03, +9 more) via team:ops [known admin path]",
		"Run with --all to list all affected people and repositories.",
		"Effective access: 1 person, 12 repositories (12 known admin paths)",
		"Review the 12 known admin paths in EFFECTIVE ACCESS before applying.",
	} {
		if !strings.Contains(compact.String(), want) {
			t.Errorf("compact output missing %q:\n%s", want, compact.String())
		}
	}
	if strings.Contains(compact.String(), "repo-12") {
		t.Errorf("compact output should truncate beyond 3 repos:\n%s", compact.String())
	}
	for i := 1; i <= 12; i++ {
		name := fmt.Sprintf("repo-%02d", i)
		if !strings.Contains(full.String(), name) {
			t.Errorf("--all output missing %q:\n%s", name, full.String())
		}
	}
	if strings.Contains(full.String(), "Run with --all") {
		t.Errorf("--all output should not prompt for --all:\n%s", full.String())
	}

	r0 := BuildJSONReport(planZero, JSONOptions{Limits: limits}, nil, nil)
	r12 := BuildJSONReport(planTwelve, JSONOptions{Limits: limits}, nil, nil)
	var b0, b12 bytes.Buffer
	if err := WriteJSONReport(&b0, r0); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSONReport(&b12, r12); err != nil {
		t.Fatal(err)
	}
	if b0.String() == b12.String() {
		t.Fatal("0-repo and 12-repo JSON reports must differ")
	}
	var raw map[string]any
	if err := json.Unmarshal(b12.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	ea := raw["effective_access"].(map[string]any)
	if ea["changes"] == nil || ea["notes"] == nil {
		t.Fatalf("effective_access slices must not be null: %s", b12.String())
	}
	firstRaw := ea["changes"].([]any)[0].(map[string]any)
	for _, field := range []string{"before_sources", "after_sources", "uncertainties"} {
		if firstRaw[field] == nil {
			t.Fatalf("effective_access.changes[0].%s must be [] rather than null: %s", field, b12.String())
		}
	}
}

func TestEffectiveAccessKnownAdminPathVsDefiniteEscalation(t *testing.T) {
	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Authoritative},
		Repos: map[string]config.Repo{
			"app": {
				Name: "app",
				Teams: map[string]string{
					"core": "admin",
				},
				Collaborators: map[string]config.Collaborator{
					"guest":   {Login: "guest", Permission: "admin"},
					"partner": {Login: "partner", Permission: "push"},
				},
			},
		},
	}
	live := baseEffectiveLive()
	live.Teams["core"] = &github.Team{
		ID:            10,
		Slug:          "core",
		Name:          "Core",
		Closed:        true,
		Notifications: "notifications_enabled",
		Members:       map[string]github.TeamMember{"lee": {Login: "lee"}},
		Repos:         map[string]string{"app": "push"},
	}
	live.Repos["app"] = &github.Repo{
		Name: "app",
		Direct: map[string]github.DirectAccess{
			"guest":   {Login: "guest", Permission: "pull"},
			"partner": {Login: "partner", Permission: "pull"},
		},
	}

	plan := Build(head, live)
	s := plan.EffectiveAccess.Summary
	if s.AdminExposures != 2 || s.DefiniteAdminEscalations != 1 || s.KnownAdminPaths != 1 {
		t.Fatalf("unexpected admin breakdown: %+v", s)
	}

	guest, ok := findEffective(plan.EffectiveAccess.Changes, "guest", "app", false)
	if !ok || guest.Direction != AccessUpgrade || guest.Before != "pull" || guest.After != "admin" || !guest.AdminExposure || guest.Certainty != CertaintyDefinite || len(guest.Uncertainties) != 0 {
		t.Fatalf("unexpected guest entry: %+v", guest)
	}

	partner, ok := findEffective(plan.EffectiveAccess.Changes, "partner", "app", false)
	if !ok || partner.Direction != AccessUpgrade || partner.Before != "pull" || partner.After != "push" || partner.AdminExposure || partner.Certainty != CertaintyDefinite {
		t.Fatalf("unexpected partner entry: %+v", partner)
	}

	lee, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
	if !ok || lee.Direction != AccessUpgrade || lee.Before != "push" || lee.After != "admin" || !lee.AdminExposure || lee.Certainty != CertaintyKnownPath {
		t.Fatalf("unexpected lee entry: %+v", lee)
	}

	var out strings.Builder
	plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
	for _, want := range []string{
		"EFFECTIVE ACCESS (3 people, 1 repository; 1 definite admin escalation, 1 known admin path)",
		"guest: upgrades pull -> admin on app via direct [definite admin escalation]",
		"lee: upgrades push -> admin on app via team:core [known admin path]",
		"partner: upgrades pull -> push on app via direct [definite escalation]",
		"Review the 1 definite admin escalation and 1 known admin path in EFFECTIVE ACCESS before applying.",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}

func TestEffectiveAccessOverlappingPathsAndRetention(t *testing.T) {
	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
		Teams: map[string]config.Team{
			"ops":      {Name: "Ops", Members: []string{"alice"}},
			"platform": {Name: "Platform", Members: []string{"lee"}},
			"dev":      {Name: "Dev", Members: []string{"sam"}},
		},
	}
	live := baseEffectiveLive()
	live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
	live.Repos["billing"] = &github.Repo{Name: "billing", Direct: map[string]github.DirectAccess{}}
	live.Teams["ops"] = &github.Team{
		ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{"lee": {Login: "lee"}, "sam": {Login: "sam"}},
		Repos:   map[string]string{"app": "admin", "billing": "admin"},
	}
	live.Teams["platform"] = &github.Team{
		ID: 11, Slug: "platform", Name: "Platform", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
		Repos:   map[string]string{"app": "admin"},
	}
	live.Teams["dev"] = &github.Team{
		ID: 12, Slug: "dev", Name: "Dev", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{"sam": {Login: "sam"}},
		Repos:   map[string]string{"app": "push"},
	}

	plan := Build(head, live)

	if _, ok := findEffective(plan.EffectiveAccess.Changes, "alice", "app", false); ok {
		t.Fatalf("org owner alice already had admin; should not report gain: %+v", plan.EffectiveAccess.Changes)
	}

	leeApp, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
	if !ok || leeApp.Direction != AccessRetained || leeApp.Before != "admin" || leeApp.After != "admin" || leeApp.AdminExposure {
		t.Fatalf("expected lee to retain admin on app via platform: %+v", leeApp)
	}
	if len(leeApp.AfterSources) != 1 || leeApp.AfterSources[0].Label != "team:platform" {
		t.Fatalf("unexpected lee/app surviving sources: %+v", leeApp.AfterSources)
	}

	leeBilling, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "billing", false)
	if !ok || leeBilling.Direction != AccessLoss || leeBilling.Before != "admin" || leeBilling.After != "" {
		t.Fatalf("expected lee to lose known admin on billing: %+v", leeBilling)
	}

	samApp, ok := findEffective(plan.EffectiveAccess.Changes, "sam", "app", false)
	if !ok || samApp.Direction != AccessDowngrade || samApp.Before != "admin" || samApp.After != "push" {
		t.Fatalf("expected sam downgrade admin->push on app: %+v", samApp)
	}
	if len(samApp.AfterSources) != 1 || samApp.AfterSources[0].Label != "team:dev" {
		t.Fatalf("unexpected sam/app sources: %+v", samApp.AfterSources)
	}
}

func TestEffectiveAccessInheritanceMovementCreationDeletion(t *testing.T) {
	t.Run("multi-level inheritance and reparenting", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"gp":    {Name: "GP"},
				"eng-a": {Name: "Eng A"},
				"eng-b": {Name: "Eng B", Parent: "gp"},
				"child": {Name: "Child", Parent: "eng-b", Members: []string{"lee"}},
			},
		}
		live := baseEffectiveLive()
		live.Repos["repo-a"] = &github.Repo{Name: "repo-a", Direct: map[string]github.DirectAccess{}}
		live.Repos["repo-b"] = &github.Repo{Name: "repo-b", Direct: map[string]github.DirectAccess{}}
		live.Repos["shared"] = &github.Repo{Name: "shared", Direct: map[string]github.DirectAccess{}}
		live.Teams["gp"] = &github.Team{
			ID: 1, Slug: "gp", Name: "GP", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"repo-b": "admin"},
		}
		live.Teams["eng-a"] = &github.Team{
			ID: 2, Slug: "eng-a", Name: "Eng A", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"repo-a": "push", "shared": "maintain"},
		}
		live.Teams["eng-b"] = &github.Team{
			ID: 3, Slug: "eng-b", Name: "Eng B", Parent: "gp", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"repo-b": "admin", "shared": "maintain"},
		}
		live.Teams["child"] = &github.Team{
			ID: 4, Slug: "child", Name: "Child", Parent: "eng-a", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
			Repos:   map[string]string{"repo-a": "push", "shared": "maintain"},
		}

		plan := Build(head, live)

		uncertain, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "repo-a", false)
		if !ok || uncertain.Direction != AccessChange || uncertain.Before != "push" || uncertain.After != "" || !slices.Contains(uncertain.Uncertainties, "masked_team_grant") {
			t.Fatalf("expected repo-a uncertain masked team grant: %+v", uncertain)
		}
		if len(uncertain.BeforeSources) != 1 || uncertain.BeforeSources[0].Label != "team:child (inherited from eng-a)" {
			t.Fatalf("unexpected repo-a before source: %+v", uncertain.BeforeSources)
		}
		if len(uncertain.AfterSources) != 1 || uncertain.AfterSources[0].Kind != "masked_team" || uncertain.AfterSources[0].Label != "team:child (at most push)" {
			t.Fatalf("unexpected repo-a after source: %+v", uncertain.AfterSources)
		}

		retained, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "shared", false)
		if !ok || retained.Direction != AccessRetained || retained.After != "maintain" {
			t.Fatalf("expected shared retained: %+v", retained)
		}
		if len(retained.AfterSources) != 1 || retained.AfterSources[0].Label != "team:child (inherited from eng-b)" {
			t.Fatalf("unexpected shared after source: %+v", retained.AfterSources)
		}

		gain, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "repo-b", false)
		if !ok || gain.Direction != AccessGain || gain.After != "admin" || !gain.AdminExposure {
			t.Fatalf("expected repo-b admin gain: %+v", gain)
		}
		if len(gain.AfterSources) != 1 || gain.AfterSources[0].Kind != "inherited_team" ||
			!slices.Equal(gain.AfterSources[0].Path, []string{"child", "eng-b", "gp"}) ||
			gain.AfterSources[0].Label != "team:child (inherited from gp via eng-b)" {
			t.Fatalf("unexpected multi-hop source: %+v", gain.AfterSources)
		}
	})

	t.Run("team creation and deletion", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Authoritative},
			Teams: map[string]config.Team{
				"fresh": {Name: "Fresh", Members: []string{"lee"}},
			},
			Repos: map[string]config.Repo{
				"app": {Name: "app", Teams: map[string]string{"fresh": "admin"}},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Teams["legacy"] = &github.Team{
			ID: 10, Slug: "legacy", Name: "Legacy", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"sam": {Login: "sam"}},
			Repos:   map[string]string{"app": "push"},
		}

		plan := Build(head, live)
		leeGain, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeGain.Direction != AccessGain || leeGain.After != "admin" || !leeGain.AdminExposure {
			t.Fatalf("expected lee admin gain via created team: %+v", leeGain)
		}
		samLoss, ok := findEffective(plan.EffectiveAccess.Changes, "sam", "app", false)
		if !ok || samLoss.Direction != AccessLoss || samLoss.Before != "push" {
			t.Fatalf("expected sam loss via deleted team: %+v", samLoss)
		}
	})

	t.Run("compact truncation over many people", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams:      map[string]config.Team{},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		members := map[string]github.TeamMember{}
		for i := 1; i <= 15; i++ {
			login := fmt.Sprintf("user-%02d", i)
			live.Members[login] = github.Member{Login: login, ID: int64(100 + i)}
			members[login] = github.TeamMember{Login: login}
		}
		live.Teams["big"] = &github.Team{
			ID: 50, Slug: "big", Name: "Big", Closed: true, Notifications: "notifications_enabled",
			Members: members,
			Repos:   map[string]string{"app": "push"},
		}
		plan := Build(head, live)
		if plan.EffectiveAccess.Summary.People != 15 || plan.EffectiveAccess.Summary.Repositories != 1 {
			t.Fatalf("unexpected summary: %+v", plan.EffectiveAccess.Summary)
		}
		var compact, full strings.Builder
		plan.Render(&compact, false, Limits{Changes: 25, Removals: 10})
		plan.Render(&full, true, Limits{Changes: 25, Removals: 10})
		if !strings.Contains(compact.String(), "... 5 more entries omitted.") {
			t.Fatalf("expected compact group truncation:\n%s", compact.String())
		}
		if strings.Contains(full.String(), "omitted") || !strings.Contains(full.String(), "user-15:") {
			t.Fatalf("--all should list every person:\n%s", full.String())
		}
	})
}

func TestEffectiveAccessInvitationsOwnersConversionAndRemoval(t *testing.T) {
	t.Run("org invite and external collaborator are pending while cancellations have no active loss", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Authoritative},
			Members: map[string]config.Member{
				"alice":   {Login: "alice", Admin: true},
				"lee":     {Login: "lee"},
				"newuser": {Login: "newuser"},
			},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops", Members: []string{"newuser"}},
			},
			Repos: map[string]config.Repo{
				"app": {
					Name:          "app",
					Teams:         map[string]string{"ops": "admin"},
					Collaborators: map[string]config.Collaborator{"outsider": {Login: "outsider", Permission: "admin"}},
				},
			},
		}
		live := baseEffectiveLive()
		delete(live.Members, "sam")
		live.UserIDs["outsider"] = 101
		live.Invitations = []github.Invitation{
			{ID: 1, Login: "stale-org-invite", Role: "direct_member", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		}
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.RepoInvitations["app"] = []github.RepoInvitation{
			{ID: 2, Login: "stale-repo-invite", Permission: "admin", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		}

		plan := Build(head, live)
		s := plan.EffectiveAccess.Summary
		if s.Total != 2 || s.Pending != 2 || s.PendingAdminPaths != 2 || s.KnownAdminPaths != 0 || s.DefiniteAdminEscalations != 0 || s.Losses != 0 {
			t.Fatalf("unexpected pending summary: %+v (changes=%+v)", s, plan.EffectiveAccess.Changes)
		}
		invEntry, ok := findEffective(plan.EffectiveAccess.Changes, "newuser", "app", true)
		if !ok || invEntry.Certainty != CertaintyPending || !invEntry.AdminExposure || !slices.Contains(invEntry.Uncertainties, "pending_invitation") {
			t.Fatalf("unexpected org invite entry: %+v", invEntry)
		}
		colEntry, ok := findEffective(plan.EffectiveAccess.Changes, "outsider", "app", true)
		if !ok || colEntry.Certainty != CertaintyPending || !colEntry.AdminExposure {
			t.Fatalf("unexpected external collaborator entry: %+v", colEntry)
		}
		for _, ch := range plan.EffectiveAccess.Changes {
			if ch.User == "stale-org-invite" || ch.User == "stale-repo-invite" {
				t.Fatalf("cancelled invitation must not report active access loss: %+v", ch)
			}
		}
	})

	t.Run("owner promotion and demotion", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Unmanaged},
			Members: map[string]config.Member{
				"alice": {Login: "alice", Admin: false},
				"lee":   {Login: "lee", Admin: true},
				"sam":   {Login: "sam", Admin: false},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}
		live.Teams["core"] = &github.Team{
			ID: 10, Slug: "core", Name: "Core", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"alice": {Login: "alice"}},
			Repos:   map[string]string{"app": "push"},
		}
		plan := Build(head, live)

		leeApp, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeApp.Direction != AccessGain || leeApp.After != "admin" || !leeApp.AdminExposure || leeApp.Certainty != CertaintyKnownPath {
			t.Fatalf("expected lee owner promotion gain on app: %+v", leeApp)
		}
		if len(leeApp.AfterSources) != 1 || leeApp.AfterSources[0].Kind != "org_owner" {
			t.Fatalf("expected org_owner source: %+v", leeApp.AfterSources)
		}

		aliceApp, ok := findEffective(plan.EffectiveAccess.Changes, "alice", "app", false)
		if !ok || aliceApp.Direction != AccessDowngrade || aliceApp.Before != "admin" || aliceApp.After != "push" {
			t.Fatalf("expected alice demotion downgrade to team push on app: %+v", aliceApp)
		}
		aliceSecret, ok := findEffective(plan.EffectiveAccess.Changes, "alice", "secret", false)
		if !ok || aliceSecret.Direction != AccessLoss || aliceSecret.Before != "admin" || aliceSecret.After != "" {
			t.Fatalf("expected alice demotion loss on secret: %+v", aliceSecret)
		}
	})

	t.Run("member conversion retains unmanaged repo and reconciles managed repos", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Authoritative},
			Members: map[string]config.Member{
				"alice": {Login: "alice", Admin: true},
			},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops", Maintainers: []string{"alice"}},
			},
			Repos: map[string]config.Repo{
				"app": {
					Name:          "app",
					Teams:         map[string]string{"ops": "push"},
					Collaborators: map[string]config.Collaborator{"lee": {Login: "lee", Permission: "pull"}},
				},
				"secret": {
					Name:  "secret",
					Teams: map[string]string{"ops": "admin"},
				},
			},
		}
		live := baseEffectiveLive()
		delete(live.Members, "sam")
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"alice": {Login: "alice", Maintainer: true}, "lee": {Login: "lee"}},
			Repos:   map[string]string{"app": "push", "secret": "admin", "other": "admin"},
		}
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{"lee": {Login: "lee", Permission: "pull"}}}
		live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}
		live.Repos["other"] = &github.Repo{Name: "other", Direct: map[string]github.DirectAccess{}}

		plan := Build(head, live)

		appCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || appCh.Direction != AccessDowngrade || appCh.Before != "push" || appCh.After != "pull" || appCh.Certainty != CertaintyDefinite {
			t.Fatalf("unexpected lee/app conversion entry: %+v", appCh)
		}
		secretCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "secret", false)
		if !ok || secretCh.Direction != AccessLoss || secretCh.Before != "admin" || secretCh.After != "" {
			t.Fatalf("unexpected lee/secret conversion entry: %+v", secretCh)
		}
		otherCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "other", false)
		if !ok || otherCh.Direction != AccessRetained || otherCh.Before != "admin" || otherCh.After != "admin" {
			t.Fatalf("unexpected lee/other retained entry: %+v", otherCh)
		}
		if len(otherCh.AfterSources) != 1 || otherCh.AfterSources[0].Kind != "direct_retained" {
			t.Fatalf("expected direct_retained source on unmanaged other: %+v", otherCh.AfterSources)
		}
	})

	t.Run("active member removal removes direct and team routes", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Unmanaged},
			Members: map[string]config.Member{
				"alice": {Login: "alice", Admin: true},
				"sam":   {Login: "sam"},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{
			Name:   "app",
			Direct: map[string]github.DirectAccess{"lee": {Login: "lee", Permission: "admin"}},
		}
		plan := Build(head, live)
		loss, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || loss.Direction != AccessLoss || loss.Before != "admin" || loss.After != "" || !slices.Equal(loss.Uncertainties, []string{"repo_visibility"}) {
			t.Fatalf("unexpected member removal entry: %+v", loss)
		}
	})

	t.Run("inherited grant preservation retains child access while parent loses access", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Authoritative},
			Teams: map[string]config.Team{
				"eng":  {Name: "Eng", Members: []string{"sam"}},
				"core": {Name: "Core", Parent: "eng", Members: []string{"lee"}},
			},
			Repos: map[string]config.Repo{
				"app": {Name: "app", Teams: map[string]string{"core": "push"}},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Teams["eng"] = &github.Team{
			ID: 10, Slug: "eng", Name: "Eng", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"sam": {Login: "sam"}},
			Repos:   map[string]string{"app": "push"},
		}
		live.Teams["core"] = &github.Team{
			ID: 11, Slug: "core", Name: "Core", Parent: "eng", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
			Repos:   map[string]string{"app": "push"},
		}
		plan := Build(head, live)
		leeCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeCh.Direction != AccessRetained || leeCh.After != "push" || len(leeCh.AfterSources) != 1 || leeCh.AfterSources[0].Label != "team:core" {
			t.Fatalf("expected lee to retain push via team:core: %+v", leeCh)
		}
		samCh, ok := findEffective(plan.EffectiveAccess.Changes, "sam", "app", false)
		if !ok || samCh.Direction != AccessLoss || samCh.Before != "push" {
			t.Fatalf("expected sam to lose push on app: %+v", samCh)
		}
	})
}

func TestEffectiveAccessUncertaintiesAmbiguousCustomAndOrgRoles(t *testing.T) {
	t.Run("ambiguous direct access does not claim definite loss or definite retention", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops"},
			},
		}
		live := baseEffectiveLive()
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Repos["app"] = &github.Repo{
			Name: "app",
			Direct: map[string]github.DirectAccess{
				"lee": {Login: "lee", Permission: "admin", Overall: true},
			},
		}
		plan := Build(head, live)
		ch, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch.Direction != AccessChange || ch.Before != "admin" || ch.After != "" || ch.Certainty != CertaintyKnownPath {
			t.Fatalf("unexpected ambiguous entry: %+v", ch)
		}
		if !slices.Contains(ch.Uncertainties, "ambiguous_direct_access") {
			t.Fatalf("expected ambiguous_direct_access uncertainty: %+v", ch.Uncertainties)
		}
		var out strings.Builder
		plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
		if !strings.Contains(out.String(), "[ambiguous direct access]") {
			t.Fatalf("expected ambiguous tag in output:\n%s", out.String())
		}
	})

	t.Run("custom repository role reports uncertain rank", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Authoritative},
			Repos: map[string]config.Repo{
				"app": {
					Name: "app",
					Collaborators: map[string]config.Collaborator{
						"guest": {Login: "guest", Permission: "push"},
						"ops":   {Login: "ops", Permission: "admin"},
					},
				},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{
			Name: "app",
			Direct: map[string]github.DirectAccess{
				"guest": {Login: "guest", Permission: "incident-manager"},
				"ops":   {Login: "ops", Permission: "incident-manager"},
			},
		}
		plan := Build(head, live)
		guest, ok := findEffective(plan.EffectiveAccess.Changes, "guest", "app", false)
		if !ok || guest.Direction != AccessChange || guest.Before != "incident-manager" || guest.After != "push" || guest.Certainty != CertaintyKnownPath || !slices.Contains(guest.Uncertainties, "custom_role") {
			t.Fatalf("unexpected custom role entry: %+v", guest)
		}
		ops, ok := findEffective(plan.EffectiveAccess.Changes, "ops", "app", false)
		if !ok || ops.Direction != AccessChange || !ops.AdminExposure || ops.Certainty != CertaintyKnownPath || !slices.Contains(ops.Uncertainties, "custom_role") {
			t.Fatalf("unexpected custom role to admin entry: %+v", ops)
		}
	})

	t.Run("org role changes emit explicit caveat note", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Unmanaged},
			Members: map[string]config.Member{
				"alice": {Login: "alice", Admin: true},
				"lee":   {Login: "lee", OrgRoles: []string{"all_repo_read"}},
				"sam":   {Login: "sam"},
			},
		}
		live := baseEffectiveLive()
		plan := Build(head, live)
		if len(plan.EffectiveAccess.Changes) != 0 {
			t.Fatalf("expected no direct/team changes, got %+v", plan.EffectiveAccess.Changes)
		}
		if len(plan.EffectiveAccess.Notes) != 1 || !strings.Contains(plan.EffectiveAccess.Notes[0], "all_repo_read") {
			t.Fatalf("expected org role caveat note, got %+v", plan.EffectiveAccess.Notes)
		}
		var out strings.Builder
		plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
		if !strings.Contains(out.String(), "EFFECTIVE ACCESS") || !strings.Contains(out.String(), "all_repo_read") {
			t.Fatalf("expected EFFECTIVE ACCESS note in rendered output:\n%s", out.String())
		}
	})

	t.Run("non-access edits produce no effective access noise", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops", Description: "updated", Maintainers: []string{"lee"}},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee", Maintainer: false}},
			Repos:   map[string]string{"app": "admin"},
		}
		plan := Build(head, live)
		if len(plan.Changes) != 2 {
			t.Fatalf("expected description + maintainer changes, got %v", lines(plan))
		}
		if plan.EffectiveAccess.Summary.Total != 0 || len(plan.EffectiveAccess.Notes) != 0 {
			t.Fatalf("expected zero effective access impact, got %+v", plan.EffectiveAccess)
		}
	})
}

func TestEffectiveAccessMaskedChildTeamGrants(t *testing.T) {
	setupParentLeaf := func() *github.Live {
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Teams["parent"] = &github.Team{
			ID: 10, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"sam": {Login: "sam"}},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Teams["leaf"] = &github.Team{
			ID: 11, Slug: "leaf", Name: "Leaf", Parent: "parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
			Repos:   map[string]string{"app": "admin"},
		}
		return live
	}

	t.Run("disconnecting leaf surfaces possible masked grant instead of confirmed loss", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
				"leaf":   {Name: "Leaf", Members: []string{"lee"}},
			},
		}
		plan := Build(head, setupParentLeaf())
		ch, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch.Direction != AccessChange || ch.Before != "admin" || ch.After != "" || ch.Certainty != CertaintyKnownPath {
			t.Fatalf("unexpected disconnect entry: %+v", ch)
		}
		if ch.AdminExposure || ch.PossibleAdminExposure || plan.EffectiveAccess.Summary.PossibleAdminPaths != 0 {
			t.Fatalf("existing admin losing inherited grant must not be flagged as possible admin gain: %+v (summary=%+v)", ch, plan.EffectiveAccess.Summary)
		}
		if !slices.Contains(ch.Uncertainties, "masked_team_grant") {
			t.Fatalf("missing masked_team_grant uncertainty: %+v", ch.Uncertainties)
		}
		var out strings.Builder
		plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
		if strings.Contains(out.String(), "loses known admin") {
			t.Fatalf("must not claim confirmed loss when child survives:\n%s", out.String())
		}
		for _, want := range []string{
			"lee: uncertain admin -> team:leaf (at most admin) on app (was team:leaf (inherited from parent)) [possible masked team grant]",
			"Surviving child teams without an explicit repository update may retain direct grants",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q in:\n%s", want, out.String())
			}
		}
	})

	t.Run("reparenting leaf to lower parent surfaces possible masked grant instead of downgrade", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
				"other":  {Name: "Other"},
				"leaf":   {Name: "Leaf", Parent: "other", Members: []string{"lee"}},
			},
		}
		live := setupParentLeaf()
		live.Teams["other"] = &github.Team{
			ID: 12, Slug: "other", Name: "Other", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "push"},
		}
		plan := Build(head, live)
		ch, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch.Direction != AccessChange || ch.Before != "admin" || ch.After != "push" || !slices.Contains(ch.Uncertainties, "masked_team_grant") {
			t.Fatalf("unexpected reparent entry: %+v", ch)
		}
		var out strings.Builder
		plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
		if strings.Contains(out.String(), "downgrades admin -> push") {
			t.Fatalf("must not claim confirmed downgrade when child survives:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "lee: uncertain admin -> at least push on app via team:leaf (inherited from other), team:leaf (at most admin) (was team:leaf (inherited from parent)) [possible masked team grant]") {
			t.Fatalf("unexpected reparent text:\n%s", out.String())
		}
	})

	t.Run("parent grant reduction marks surviving child uncertain while parent member downgrades cleanly", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Authoritative},
			Repos: map[string]config.Repo{
				"app": {Name: "app", Teams: map[string]string{"parent": "push"}},
			},
		}
		plan := Build(head, setupParentLeaf())
		leeCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeCh.Direction != AccessChange || leeCh.Before != "admin" || leeCh.After != "push" || !slices.Contains(leeCh.Uncertainties, "masked_team_grant") {
			t.Fatalf("expected lee masked_team_grant uncertainty on parent reduction: %+v", leeCh)
		}
		samCh, ok := findEffective(plan.EffectiveAccess.Changes, "sam", "app", false)
		if !ok || samCh.Direction != AccessDowngrade || samCh.Before != "admin" || samCh.After != "push" || slices.Contains(samCh.Uncertainties, "masked_team_grant") {
			t.Fatalf("expected sam direct parent member to downgrade cleanly without masked_team_grant: %+v", samCh)
		}
	})

	t.Run("explicit replacement grant on child clears masked uncertainty", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Authoritative},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
				"leaf":   {Name: "Leaf", Members: []string{"lee"}},
			},
			Repos: map[string]config.Repo{
				"app": {Name: "app", Teams: map[string]string{"parent": "admin", "leaf": "push"}},
			},
		}
		plan := Build(head, setupParentLeaf())
		leeCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeCh.Direction != AccessDowngrade || leeCh.Before != "admin" || leeCh.After != "push" || slices.Contains(leeCh.Uncertainties, "masked_team_grant") {
			t.Fatalf("explicit SetTeamRepo on leaf should clear masked_team_grant: %+v", leeCh)
		}
	})

	t.Run("removing member from leaf or deleting leaf is not masked", func(t *testing.T) {
		headRemoveMember := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
				"leaf":   {Name: "Leaf", Parent: "parent"},
			},
		}
		planMember := Build(headRemoveMember, setupParentLeaf())
		ch1, ok := findEffective(planMember.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch1.Direction != AccessLoss || slices.Contains(ch1.Uncertainties, "masked_team_grant") {
			t.Fatalf("removing lee from leaf must report loss without masked_team_grant: %+v", ch1)
		}

		headDeleteLeaf := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
			},
		}
		planDelete := Build(headDeleteLeaf, setupParentLeaf())
		ch2, ok := findEffective(planDelete.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch2.Direction != AccessLoss || slices.Contains(ch2.Uncertainties, "masked_team_grant") {
			t.Fatalf("deleting leaf must report loss without masked_team_grant: %+v", ch2)
		}
	})

	t.Run("active and invited joins to detaching or reparented leaf surface possible admin gain", func(t *testing.T) {
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{
			Name:   "app",
			Direct: map[string]github.DirectAccess{"sam": {Login: "sam", Permission: "pull"}},
		}
		live.Teams["parent"] = &github.Team{
			ID: 10, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Teams["other"] = &github.Team{
			ID: 12, Slug: "other", Name: "Other", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "push"},
		}
		live.Teams["leaf"] = &github.Team{
			ID: 11, Slug: "leaf", Name: "Leaf", Parent: "parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "admin"},
		}

		headDetach := &config.Org{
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
				"other":  {Name: "Other"},
				"leaf":   {Name: "Leaf", Members: []string{"lee", "sam", "newuser"}},
			},
		}
		planDetach := Build(headDetach, live)
		s := planDetach.EffectiveAccess.Summary
		if s.AdminExposures != 0 || s.PossibleAdminPaths != 3 || s.Pending != 1 {
			t.Fatalf("unexpected detach-and-join summary: %+v (changes=%+v)", s, planDetach.EffectiveAccess.Changes)
		}

		leeCh, ok := findEffective(planDetach.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeCh.Direction != AccessChange || leeCh.Before != "" || leeCh.After != "" || leeCh.AdminExposure || !leeCh.PossibleAdminExposure || leeCh.Certainty != CertaintyKnownPath {
			t.Fatalf("unexpected active lee detach-and-join entry: %+v", leeCh)
		}
		samCh, ok := findEffective(planDetach.EffectiveAccess.Changes, "sam", "app", false)
		if !ok || samCh.Direction != AccessChange || samCh.Before != "pull" || samCh.After != "pull" || samCh.AdminExposure || !samCh.PossibleAdminExposure {
			t.Fatalf("unexpected active sam weaker-path entry: %+v", samCh)
		}
		invCh, ok := findEffective(planDetach.EffectiveAccess.Changes, "newuser", "app", true)
		if !ok || invCh.Direction != AccessChange || invCh.Before != "" || invCh.After != "" || !invCh.Pending || invCh.AdminExposure || !invCh.PossibleAdminExposure || invCh.Certainty != CertaintyPending || !slices.Contains(invCh.Uncertainties, "masked_team_grant") || !slices.Contains(invCh.Uncertainties, "pending_invitation") {
			t.Fatalf("unexpected pending detach-and-join entry: %+v", invCh)
		}

		var out strings.Builder
		planDetach.Render(&out, false, Limits{Changes: 25, Removals: 10})
		rendered := out.String()
		if strings.Contains(rendered, "uncertain  ->") {
			t.Fatalf("rendered broken empty before text:\n%s", rendered)
		}
		for _, want := range []string{
			"EFFECTIVE ACCESS (3 people, 1 repository; 3 possible masked admin paths)",
			"lee: possible access on app via team:leaf (at most admin) [possible masked admin path]",
			"sam: uncertain pull -> at least pull on app via direct, team:leaf (at most admin) [possible masked admin path]",
			"newuser: pending possible access on app via team:leaf (at most admin) [pending possible masked admin path]",
			"Review the 3 possible masked admin paths in EFFECTIVE ACCESS before applying.",
		} {
			if !strings.Contains(rendered, want) {
				t.Errorf("missing %q in:\n%s", want, rendered)
			}
		}

		headReparent := &config.Org{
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
				"other":  {Name: "Other"},
				"leaf":   {Name: "Leaf", Parent: "other", Members: []string{"lee", "newuser"}},
			},
		}
		planReparent := Build(headReparent, live)
		leeRep, ok := findEffective(planReparent.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeRep.Before != "" || leeRep.After != "push" || leeRep.AdminExposure || !leeRep.PossibleAdminExposure {
			t.Fatalf("unexpected active reparent-and-join entry: %+v", leeRep)
		}
		invRep, ok := findEffective(planReparent.EffectiveAccess.Changes, "newuser", "app", true)
		if !ok || invRep.Before != "" || invRep.After != "push" || !invRep.Pending || invRep.AdminExposure || !invRep.PossibleAdminExposure {
			t.Fatalf("unexpected pending reparent-and-join entry: %+v", invRep)
		}
		out.Reset()
		planReparent.Render(&out, false, Limits{Changes: 25, Removals: 10})
		for _, want := range []string{
			"lee: gains at least push on app via team:leaf (inherited from other), team:leaf (at most admin) [possible masked admin path]",
			"newuser: pending at least push on app via team:leaf (inherited from other), team:leaf (at most admin) [pending possible masked admin path]",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q in:\n%s", want, out.String())
			}
		}
	})

	t.Run("possible masked admin gains stay visible above compact truncation", func(t *testing.T) {
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Repos["docs"] = &github.Repo{Name: "docs", Direct: map[string]github.DirectAccess{}}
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
		live.Teams["readers"] = &github.Team{
			ID: 12, Slug: "readers", Name: "Readers", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"docs": "pull"},
		}
		readerMembers := make([]string, 0, 15)
		headMembers := map[string]config.Member{
			"alice":   {Login: "alice", Admin: true},
			"lee":     {Login: "lee"},
			"sam":     {Login: "sam"},
			"newuser": {Login: "newuser"},
		}
		for i := 1; i <= 15; i++ {
			login := fmt.Sprintf("aaa-reader-%02d", i)
			live.Members[login] = github.Member{Login: login, ID: int64(200 + i)}
			headMembers[login] = config.Member{Login: login}
			readerMembers = append(readerMembers, login)
		}
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Members:    headMembers,
			Teams: map[string]config.Team{
				"parent":  {Name: "Parent"},
				"leaf":    {Name: "Leaf", Members: []string{"lee", "newuser"}},
				"readers": {Name: "Readers", Members: readerMembers},
			},
		}
		plan := Build(head, live)
		var compact strings.Builder
		plan.Render(&compact, false, Limits{Changes: 25, Removals: 10})
		for _, want := range []string{
			"lee: possible access on app via team:leaf (at most admin) [possible masked admin path]",
			"newuser: pending possible access on app via team:leaf (at most admin) [pending possible masked admin path]",
			"... 7 more entries omitted.",
			"Review the 2 possible masked admin paths in EFFECTIVE ACCESS before applying.",
		} {
			if !strings.Contains(compact.String(), want) {
				t.Errorf("missing %q in compact truncated output:\n%s", want, compact.String())
			}
		}
	})
}
