package access

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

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
